use core::{
    fmt, mem,
    pin::Pin,
    str,
    task::{Context, Poll, ready},
    time::Duration,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, btree_map::Entry},
};

use proto::{
    IncomingPacket, MAX_PACKET_LEN, MessageType, Pretty, ProtoError, WriteState,
    auth::KeyOptions,
    channels::{
        ChannelClose, ChannelData, ChannelEof, ChannelOpen, ChannelOpenConfirmation,
        ChannelOpenFailure, ChannelRequest, ChannelRequestFailure, ChannelRequestSuccess,
        ChannelRequestType, ChannelWindowAdjust, PtyReq,
    },
    named::ChannelType,
};
use tokio::time::{self, Sleep};
use tracing::{debug, info, warn};

use crate::{Error, platform::Process};

#[derive(Default)]
pub(crate) struct Channels {
    next_id: u32,
    channels: BTreeMap<u32, Channel>,
}

impl Channels {
    /// Poll all channels to update state and write outgoing messages
    ///
    /// Every channel is polled once per call; yields `Ready` if any messages were encoded so that
    /// the caller can flush `write`, then call again to make further progress.
    pub(crate) fn poll(
        &mut self,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        let mut sent = false;
        for channel in self.channels.values_mut() {
            sent |= channel.poll(write, cx)?.is_ready();
        }

        match sent {
            true => Poll::Ready(Ok(())),
            false => Poll::Pending,
        }
    }

    /// Handle an incoming channel message, encoding any replies into `write`
    ///
    /// The `banner` (if any) is sent as channel data after a successful channel request.
    pub(crate) async fn handle(
        &mut self,
        message: IncomingChannelMessage<'_>,
        write: &mut WriteState,
        banner: Option<&str>,
        options: &KeyOptions,
    ) -> Result<(), Error> {
        debug!(message = %Pretty(&message), "handling channel message");
        match message {
            IncomingChannelMessage::Open(open) => self.open(open, write),
            IncomingChannelMessage::Request(request) => {
                self.request(request, write, banner, options)
            }
            IncomingChannelMessage::Data(data) => match self.data(&data, write)? {
                Some((process, data)) => Ok(process.write(data).await?),
                None => Ok(()),
            },
            IncomingChannelMessage::WindowAdjust(adjust) => Ok(self.adjust_window(&adjust)?),
            IncomingChannelMessage::Eof(eof) => Ok(self.eof(&eof)?),
            IncomingChannelMessage::Close(close) => self.close(&close, write),
        }
    }

    fn open(&mut self, open: ChannelOpen<'_>, write: &mut WriteState) -> Result<(), Error> {
        if open.r#type != ChannelType::Session {
            write.encode(&ChannelOpenFailure::unknown_type(open.sender_channel))?;
            return Ok(());
        }

        if self.channels.len() + 1 >= MAX_OPEN_CHANNELS_PER_SESSION {
            write.encode(&ChannelOpenFailure::connect_failed(open.sender_channel))?;
            return Ok(());
        }

        let local_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        let entry = match self.channels.entry(local_id) {
            Entry::Vacant(entry) => entry,
            Entry::Occupied(_) => {
                write.encode(&ChannelOpenFailure::duplicate_id(open.sender_channel))?;
                return Ok(());
            }
        };

        let channel = entry.insert(Channel {
            state: ChannelState {
                local_id,
                remote_id: open.sender_channel,
                send_window: open.initial_window_size,
                receive_window: 0,
                maximum_packet_size: open.maximum_packet_size,
                close_sent: false,
            },
            env: Vec::new(),
            pty: None,
            process: None,
        });

        write.encode(&channel.confirmation())?;
        Ok(())
    }

    fn request(
        &mut self,
        request: ChannelRequest<'_>,
        write: &mut WriteState,
        banner: Option<&str>,
        options: &KeyOptions,
    ) -> Result<(), Error> {
        let Some(channel) = self.channels.get_mut(&request.recipient_channel) else {
            return Err(ProtoError::InvalidPacket("channel request for unknown channel ID").into());
        };

        match request.r#type {
            ChannelRequestType::Shell | ChannelRequestType::Exec(_)
                if channel.process.is_some() =>
            {
                warn!(channel_id = %request.recipient_channel, "refusing request for channel with running shell");
                if request.want_reply {
                    write.encode(&channel.failure())?;
                }
                return Ok(());
            }
            ChannelRequestType::PtyReq(pty_req) => {
                channel.pty = Some(pty_req.into_owned());
            }
            ChannelRequestType::Env(env) => {
                const ALLOW_ENV: &[&str] = &["TZ", "LANG"];
                match ALLOW_ENV.contains(&env.name) || env.name.starts_with("LC_") {
                    true if channel.env.len() < MAX_ENV_VARIABLE_COUNT
                        && env.name.len() <= MAX_ENV_VARIABLE_NAME_LEN
                        && env.value.len() <= MAX_ENV_VARIABLE_VALUE_LEN =>
                    {
                        channel
                            .env
                            .push((env.name.to_owned(), env.value.to_owned()))
                    }
                    _ => {
                        debug!(name = env.name, "ignoring environment variable request");
                        if request.want_reply {
                            write.encode(&channel.failure())?;
                        }
                        return Ok(());
                    }
                }
            }
            ChannelRequestType::Shell => {
                let Some(pty_req) = channel.pty.take() else {
                    return Err(
                        ProtoError::InvalidPacket("shell request without prior pty-req").into(),
                    );
                };

                let command = options.command.as_deref();
                if let Some(command) = command {
                    info!(channel_id = %request.recipient_channel, command, "running forced command from authorized key");
                }

                channel.start_process(command, &pty_req, write)?;
            }
            ChannelRequestType::Exec(exec) => {
                let Ok(requested) = str::from_utf8(exec.command) else {
                    // TODO: support non-UTF-8 command
                    warn!(channel_id = %request.recipient_channel, "refusing exec request with non-UTF-8 command");
                    if request.want_reply {
                        write.encode(&channel.failure())?;
                    }
                    return Ok(());
                };

                let Some(pty_req) = channel.pty.take() else {
                    // TODO: support non-PTY exec channel also
                    warn!(channel_id = %request.recipient_channel, "refusing exec request without pending pty-req");
                    if request.want_reply {
                        write.encode(&channel.failure())?;
                    }
                    return Ok(());
                };

                let command = match options.command.as_deref() {
                    Some(command) => {
                        info!(channel_id = %request.recipient_channel, command, "running forced command from authorized key");
                        // Clients cannot set this themselves, see `ALLOW_ENV`
                        channel
                            .env
                            .push((ORIGINAL_COMMAND_ENV.to_owned(), requested.to_owned()));
                        command
                    }
                    None => requested,
                };

                channel.start_process(Some(command), &pty_req, write)?;
            }
            ChannelRequestType::WindowChange(window_change) => match &channel.process {
                Some(ProcessState::Running(process)) => process.resize(&window_change)?,
                _ => warn!("window-change request without running terminal"),
            },
            // Should be sent by the server only, ignore when received from clients
            ChannelRequestType::ExitStatus(status) => {
                debug!(channel_id = %request.recipient_channel, exit_status = %status, "received exit-status from client");
                if request.want_reply {
                    write.encode(&channel.failure())?;
                }
                return Ok(());
            }
            // Agent forwarding is not supported -- only reply when asked
            ChannelRequestType::AuthAgentReq | ChannelRequestType::Unknown(_) => {
                if request.want_reply {
                    write.encode(&channel.failure())?;
                }
                return Ok(());
            }
            _ => {
                warn!(request_type = ?request.r#type, "ignoring channel request");
                if request.want_reply {
                    write.encode(&channel.failure())?;
                }
                return Ok(());
            }
        }

        if request.want_reply {
            write.encode(&channel.success())?;
        }

        let Some(banner) = banner else {
            return Ok(());
        };

        channel.state.send_data(banner.as_bytes(), write)?;
        Ok(())
    }

    fn adjust_window(&mut self, adjust: &ChannelWindowAdjust) -> Result<(), ProtoError> {
        let Some(channel) = self.channels.get_mut(&adjust.recipient_channel) else {
            return Err(ProtoError::InvalidPacket(
                "channel window adjust for unknown channel ID",
            ));
        };

        if u32::MAX - channel.state.send_window < adjust.bytes_to_add {
            debug!(channel_id = %adjust.recipient_channel, "window adjust would overflow; capping");
        }

        channel.state.send_window = channel
            .state
            .send_window
            .saturating_add(adjust.bytes_to_add);
        Ok(())
    }

    fn data<'m, 's>(
        &'s mut self,
        data: &'m ChannelData<'m>,
        write: &mut WriteState,
    ) -> Result<Option<(&'s mut Process, &'m [u8])>, ProtoError> {
        let Some(channel) = self.channels.get_mut(&data.recipient_channel) else {
            return Err(ProtoError::InvalidPacket(
                "channel data for unknown channel ID",
            ));
        };

        match channel
            .state
            .receive_window
            .checked_sub(data.data.len() as u32)
        {
            Some(window) => channel.state.receive_window = window,
            None => {
                return Err(ProtoError::InvalidPacket(
                    "channel data exceeds receive window",
                ));
            }
        }

        if channel.state.receive_window < INITIAL_WINDOW_SIZE / 2 {
            debug!(channel_id = %data.recipient_channel, "receive window low; sending window adjust");
            let bytes_to_add = INITIAL_WINDOW_SIZE - channel.state.receive_window;
            channel.state.receive_window = INITIAL_WINDOW_SIZE;
            write.encode(&ChannelWindowAdjust {
                recipient_channel: channel.state.remote_id,
                bytes_to_add,
            })?;
        }

        debug!(len = %data.data.len(), "received channel data");
        Ok(match &mut channel.process {
            Some(ProcessState::Running(process)) => Some((process, &data.data)),
            _ => None,
        })
    }

    fn eof(&mut self, eof: &ChannelEof) -> Result<(), ProtoError> {
        let Some(_) = self.channels.get_mut(&eof.recipient_channel) else {
            return Err(ProtoError::InvalidPacket(
                "channel eof for unknown channel ID",
            ));
        };

        debug!(channel_id = %eof.recipient_channel, "received channel eof from client");
        Ok(())
    }

    fn close(&mut self, close: &ChannelClose, write: &mut WriteState) -> Result<(), Error> {
        let Some(channel) = self.channels.get_mut(&close.recipient_channel) else {
            warn!(channel_id = %close.recipient_channel, "channel close for unknown channel ID");
            return Ok(());
        };

        // Reply with our own close if we haven't sent one already.
        if !channel.state.close_sent {
            channel.state.send_close(write)?;
        }

        // The client is no longer listening for output or exit status, so kill the shell (if
        // any) and drop the channel. Tokio reaps the killed process in the background once the
        // `Process` is dropped.
        match &mut channel.process {
            Some(
                ProcessState::Running(process) | ProcessState::Exiting(Exiting { process, .. }),
            ) => {
                debug!(channel_id = %close.recipient_channel, "received channel close from client; killing shell");
                process.start_kill();
            }
            _ => {
                debug!(channel_id = %close.recipient_channel, "received channel close from client; removing")
            }
        }

        self.channels.remove(&close.recipient_channel);
        Ok(())
    }
}

#[derive(Debug)]
struct Channel {
    state: ChannelState,
    env: Vec<(String, String)>,
    pty: Option<PtyReq<'static>>,
    process: Option<ProcessState>,
}

impl Channel {
    /// Poll this channel to update state and forward outgoing messages
    ///
    /// Yields `Ready` as soon as messages have been encoded into `write`.
    fn poll(&mut self, write: &mut WriteState, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        let Some(state) = &mut self.process else {
            return Poll::Pending;
        };

        let process = match state {
            ProcessState::Running(process) => process,
            ProcessState::Closed => return Poll::Pending,
            ProcessState::Exiting(exiting) => {
                ready!(exiting.poll(&mut self.state, write, cx))?;
                self.process = Some(ProcessState::Closed);
                self.state.send_close(write)?;
                return Poll::Ready(Ok(()));
            }
        };

        let mut buf = [0u8; 4096];
        let writable = match self.state.send_limit() {
            0 => return Poll::Pending,
            limit if limit < buf.len() => &mut buf[..limit],
            _ => &mut buf,
        };

        match process.poll_read(writable, cx) {
            // The PTY can report EOF slightly before the shell becomes reapable, so
            // hold the channel open until the shell has been waited on; its exit
            // status must reach the client before the channel close. PTY EOF only
            // means all user fds were closed, not that the shell exited, so bound
            // the wait with a grace period after which the shell is killed.
            Poll::Ready(Ok(0)) => {
                if let ProcessState::Running(process) = mem::replace(state, ProcessState::Closed) {
                    *state = ProcessState::Exiting(Exiting::new(process));
                }

                self.state.send_eof(write)?;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                process.start_kill();
                warn!(%error, "error reading from process");
                Poll::Ready(Err(error.into()))
            }
            Poll::Ready(Ok(n)) => {
                self.state.send_data(&buf[..n], write)?;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn confirmation(&self) -> ChannelOpenConfirmation {
        ChannelOpenConfirmation {
            recipient_channel: self.state.remote_id,
            sender_channel: self.state.local_id,
            initial_window_size: 0,
            maximum_packet_size: MAX_PACKET_LEN - 64, // Leave some room for packet overhead
        }
    }

    /// Spawn the user's shell on a new PTY and open the receive window for its input
    ///
    /// The shell runs `command` if there is one, and is an interactive login shell otherwise.
    fn start_process(
        &mut self,
        command: Option<&str>,
        pty_req: &PtyReq<'_>,
        write: &mut WriteState,
    ) -> Result<(), Error> {
        self.process = Some(ProcessState::Running(Process::spawn(
            command, pty_req, &self.env,
        )?));

        self.state.receive_window = INITIAL_WINDOW_SIZE;
        write.encode(&ChannelWindowAdjust {
            recipient_channel: self.state.remote_id,
            bytes_to_add: INITIAL_WINDOW_SIZE,
        })?;
        Ok(())
    }

    fn success(&self) -> ChannelRequestSuccess {
        ChannelRequestSuccess {
            recipient_channel: self.state.remote_id,
        }
    }

    fn failure(&self) -> ChannelRequestFailure {
        ChannelRequestFailure {
            recipient_channel: self.state.remote_id,
        }
    }
}

#[derive(Debug)]
struct ChannelState {
    local_id: u32,
    remote_id: u32,
    send_window: u32,
    receive_window: u32,
    maximum_packet_size: u32,
    close_sent: bool,
}

impl ChannelState {
    /// Send `data` to the client, consuming send window
    ///
    /// `data` is dropped if it exceeds [`Self::send_limit()`].
    fn send_data(&mut self, data: &[u8], write: &mut WriteState) -> Result<(), ProtoError> {
        if data.len() > self.send_limit() {
            debug!(
                len = data.len(),
                limit = self.send_limit(),
                "dropping channel data that does not fit"
            );
            return Ok(());
        }

        self.send_window -= data.len() as u32;
        write.encode(&ChannelData {
            recipient_channel: self.remote_id,
            data: Cow::Borrowed(data),
        })
    }

    /// Close our side of the channel, which must happen at most once
    fn send_close(&mut self, write: &mut WriteState) -> Result<(), ProtoError> {
        debug_assert!(!self.close_sent);
        self.close_sent = true;
        write.encode(&ChannelClose {
            recipient_channel: self.remote_id,
        })
    }

    /// Send the exit status of the channel's process to the client
    fn send_exit_status(&self, status: u32, write: &mut WriteState) -> Result<(), ProtoError> {
        write.encode(&ChannelRequest {
            recipient_channel: self.remote_id,
            r#type: ChannelRequestType::ExitStatus(status),
            want_reply: false,
        })
    }

    /// Tell the client that no more data will be sent on this channel
    fn send_eof(&self, write: &mut WriteState) -> Result<(), ProtoError> {
        write.encode(&ChannelEof {
            recipient_channel: self.remote_id,
        })
    }

    /// Maximum amount of data that can be sent in a single packet right now
    ///
    /// Bounded by both the send window and the client's maximum packet size.
    fn send_limit(&self) -> usize {
        Ord::min(self.maximum_packet_size, self.send_window) as usize
    }
}

enum ProcessState {
    Running(Process),
    /// Waiting to reap the exited shell, until the deadline
    Exiting(Exiting),
    /// Exit status (if any) and close have been sent; waiting for the client's close
    Closed,
}

impl fmt::Debug for ProcessState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running(_) => f.debug_tuple("Running").field(&"...").finish(),
            Self::Exiting(exiting) => f.debug_tuple("Exiting").field(exiting).finish(),
            Self::Closed => f.debug_tuple("Closed").finish(),
        }
    }
}

/// A shell that is expected to close before a deadline
struct Exiting {
    process: Process,
    deadline: Pin<Box<Sleep>>,
}

impl Exiting {
    fn new(process: Process) -> Self {
        Self {
            process,
            deadline: Box::pin(time::sleep(EXIT_GRACE_PERIOD)),
        }
    }

    fn poll(
        &mut self,
        state: &mut ChannelState,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), ProtoError>> {
        match self.process.poll_wait(cx) {
            Poll::Ready(Ok(status)) => {
                if let Some(status) = status.code() {
                    state.send_exit_status(status as u32, write)?;
                }
            }
            Poll::Ready(Err(error)) => warn!(%error, "error waiting for shell to exit"),
            // A killed shell has no exit code to forward, so close the channel
            // right away. Tokio reaps the killed process in the background once
            // the `Process` is dropped.
            Poll::Pending => {
                ready!(self.deadline.as_mut().poll(cx));
                warn!(
                    channel = state.local_id,
                    "shell did not exit after PTY EOF; killing"
                );
                self.process.start_kill();
            }
        };

        Poll::Ready(Ok(()))
    }
}

impl fmt::Debug for Exiting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exiting")
            .field("deadline", &self.deadline.deadline())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub(crate) enum IncomingChannelMessage<'a> {
    Open(ChannelOpen<'a>),
    Request(ChannelRequest<'a>),
    Data(ChannelData<'a>),
    WindowAdjust(ChannelWindowAdjust),
    Eof(ChannelEof),
    Close(ChannelClose),
}

impl<'a> TryFrom<IncomingPacket<'a>> for IncomingChannelMessage<'a> {
    type Error = ProtoError;

    fn try_from(packet: IncomingPacket<'a>) -> Result<Self, Self::Error> {
        match packet.message_type {
            MessageType::ChannelOpen => {
                Ok(IncomingChannelMessage::Open(ChannelOpen::try_from(packet)?))
            }
            MessageType::ChannelRequest => Ok(IncomingChannelMessage::Request(
                ChannelRequest::try_from(packet)?,
            )),
            MessageType::ChannelData => {
                Ok(IncomingChannelMessage::Data(ChannelData::try_from(packet)?))
            }
            MessageType::ChannelWindowAdjust => Ok(IncomingChannelMessage::WindowAdjust(
                ChannelWindowAdjust::try_from(packet)?,
            )),
            MessageType::ChannelEof => {
                Ok(IncomingChannelMessage::Eof(ChannelEof::try_from(packet)?))
            }
            MessageType::ChannelClose => Ok(IncomingChannelMessage::Close(ChannelClose::try_from(
                packet,
            )?)),
            _ => Err(ProtoError::UnexpectedMessage(
                packet.message_type,
                &[
                    MessageType::ChannelOpen,
                    MessageType::ChannelRequest,
                    MessageType::ChannelData,
                    MessageType::ChannelWindowAdjust,
                    MessageType::ChannelEof,
                    MessageType::ChannelClose,
                ],
            )),
        }
    }
}

const INITIAL_WINDOW_SIZE: u32 = 16 * MAX_PACKET_LEN;
/// How long to wait for a shell to become reapable after its PTY reports EOF
const EXIT_GRACE_PERIOD: Duration = Duration::from_secs(5);

/// Environment variable holding the command requested by the client when a forced command runs
const ORIGINAL_COMMAND_ENV: &str = "SSH_ORIGINAL_COMMAND";

/// Maximum number of environment variables allowed
const MAX_ENV_VARIABLE_COUNT: usize = 128;
/// Maximum length of an environment variable name
const MAX_ENV_VARIABLE_NAME_LEN: usize = 256;
/// Maximum length of an environment variable value
const MAX_ENV_VARIABLE_VALUE_LEN: usize = 16 * 1024;

/// Maximum number of open channels per session
const MAX_OPEN_CHANNELS_PER_SESSION: usize = 256;
