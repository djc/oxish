use core::{
    fmt,
    future::Future,
    mem,
    pin::Pin,
    str,
    task::{Context, Poll},
    time::Duration,
};
use std::{
    borrow::Cow,
    collections::{BTreeMap, btree_map::Entry},
    time::Instant,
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
use tracing::{debug, info, warn};

use crate::{Error, platform::Terminal};

#[derive(Default)]
pub(crate) struct Channels {
    next_id: u32,
    channels: BTreeMap<u32, Channel>,
}

impl Channels {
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
                Some((terminal, data)) => Ok(terminal.write(data).await?),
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
            remote_id: open.sender_channel,
            send_window: open.initial_window_size,
            receive_window: 0,
            maximum_packet_size: open.maximum_packet_size,
            env: Vec::new(),
            terminal: None,
            close_sent: false,
        });

        write.encode(&channel.confirmation(local_id))?;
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
            ChannelRequestType::PtyReq(pty_req) => {
                channel.terminal = Some(TerminalState::Requested(pty_req.into_owned()));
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
                let Some(TerminalState::Requested(pty_req)) = channel.terminal.take() else {
                    return Err(
                        ProtoError::InvalidPacket("shell request without prior pty-req").into(),
                    );
                };

                let command = options.command.as_deref();
                if let Some(command) = command {
                    info!(channel_id = %request.recipient_channel, command, "running forced command from authorized key");
                }

                channel.start_terminal(command, &pty_req, write)?;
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

                let pty_req = match channel.terminal.take() {
                    Some(TerminalState::Requested(pty_req)) => pty_req,
                    state => {
                        channel.terminal = state;
                        // TODO: support non-PTY exec channel also
                        warn!(channel_id = %request.recipient_channel, "refusing exec request without pending pty-req");
                        if request.want_reply {
                            write.encode(&channel.failure())?;
                        }
                        return Ok(());
                    }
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

                channel.start_terminal(Some(command), &pty_req, write)?;
            }
            ChannelRequestType::WindowChange(window_change) => match &channel.terminal {
                Some(TerminalState::Running(terminal)) => terminal.resize(&window_change)?,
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

        let Some(window) = channel.send_window.checked_sub(banner.len() as u32) else {
            return Ok(());
        };

        channel.send_window = window;
        write.encode(&ChannelData {
            recipient_channel: channel.remote_id,
            data: Cow::Borrowed(banner.as_bytes()),
        })?;
        Ok(())
    }

    fn adjust_window(&mut self, adjust: &ChannelWindowAdjust) -> Result<(), ProtoError> {
        let Some(channel) = self.channels.get_mut(&adjust.recipient_channel) else {
            return Err(ProtoError::InvalidPacket(
                "channel window adjust for unknown channel ID",
            ));
        };

        if u32::MAX - channel.send_window < adjust.bytes_to_add {
            debug!(channel_id = %adjust.recipient_channel, "window adjust would overflow; capping");
        }

        channel.send_window = channel.send_window.saturating_add(adjust.bytes_to_add);
        Ok(())
    }

    fn data<'m, 's>(
        &'s mut self,
        data: &'m ChannelData<'m>,
        write: &mut WriteState,
    ) -> Result<Option<(&'s mut Terminal, &'m [u8])>, ProtoError> {
        let Some(channel) = self.channels.get_mut(&data.recipient_channel) else {
            return Err(ProtoError::InvalidPacket(
                "channel data for unknown channel ID",
            ));
        };

        match channel.receive_window.checked_sub(data.data.len() as u32) {
            Some(window) => channel.receive_window = window,
            None => {
                return Err(ProtoError::InvalidPacket(
                    "channel data exceeds receive window",
                ));
            }
        }

        if channel.receive_window < INITIAL_WINDOW_SIZE / 2 {
            debug!(channel_id = %data.recipient_channel, "receive window low; sending window adjust");
            let bytes_to_add = INITIAL_WINDOW_SIZE - channel.receive_window;
            channel.receive_window = INITIAL_WINDOW_SIZE;
            write.encode(&ChannelWindowAdjust {
                recipient_channel: channel.remote_id,
                bytes_to_add,
            })?;
        }

        debug!(len = %data.data.len(), "received channel data");
        Ok(match &mut channel.terminal {
            Some(TerminalState::Running(terminal)) => Some((terminal, &data.data)),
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
        if !channel.close_sent {
            channel.close_sent = true;
            write.encode(&ChannelClose {
                recipient_channel: channel.remote_id,
            })?;
        }

        // The client is no longer listening for output or exit status. Kill the shell,
        // but keep the channel around so `TerminalsFuture` can reap the process before
        // the channel is dropped.
        match channel.terminal.take() {
            Some(
                TerminalState::Running(mut terminal)
                | TerminalState::Exiting {
                    mut terminal,
                    deadline: _,
                },
            ) => {
                debug!(channel_id = %close.recipient_channel, "received channel close from client; killing shell");
                terminal.start_kill();
                channel.terminal = Some(TerminalState::Reaping {
                    terminal,
                    deadline: Instant::now() + EXIT_GRACE_PERIOD,
                });
            }
            state @ Some(TerminalState::Reaping { .. }) => channel.terminal = state,
            Some(
                TerminalState::Requested(_) | TerminalState::Exited(_) | TerminalState::Closing,
            )
            | None => {
                debug!(channel_id = %close.recipient_channel, "received channel close from client; removing");
                self.channels.remove(&close.recipient_channel);
            }
        }

        Ok(())
    }

    pub(crate) fn channels_mut(&mut self) -> &mut BTreeMap<u32, Channel> {
        &mut self.channels
    }
}

pub(crate) struct TerminalsFuture<'a> {
    channels: &'a mut BTreeMap<u32, Channel>,
    write: &'a mut WriteState,
}

impl<'a> TerminalsFuture<'a> {
    pub(crate) fn new(channels: &'a mut BTreeMap<u32, Channel>, write: &'a mut WriteState) -> Self {
        Self { channels, write }
    }
}

impl<'a> Future for TerminalsFuture<'a> {
    type Output = Result<(), Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Self { channels, write } = &mut *self;
        let mut remove = None;
        'channels: for (&local_id, channel) in channels.iter_mut() {
            let Some(state) = &mut channel.terminal else {
                continue;
            };

            let terminal = loop {
                match state {
                    TerminalState::Running(terminal) => break terminal,
                    TerminalState::Requested(_) => continue 'channels,
                    TerminalState::Exiting { terminal, deadline } => match terminal.poll_wait(cx) {
                        Poll::Ready(Ok(status)) => {
                            *state = match status.code() {
                                Some(code) => TerminalState::Exited(code as u32),
                                None => TerminalState::Closing,
                            };
                        }
                        Poll::Ready(Err(error)) => {
                            warn!(%error, "error waiting for shell to exit");
                            *state = TerminalState::Closing;
                        }
                        // No waker is registered for the deadline, so an expired
                        // grace period is only noticed on the next poll (driven by
                        // connection traffic).
                        Poll::Pending if Instant::now() < *deadline => continue 'channels,
                        Poll::Pending => {
                            warn!(
                                channel = local_id,
                                "shell did not exit after PTY EOF; killing"
                            );
                            // Stay in `Exiting`: once the kill takes effect the shell
                            // becomes reapable and the `Poll::Ready` arms above reap it
                            // and forward its (signal) status.
                            terminal.start_kill();
                            continue 'channels;
                        }
                    },
                    TerminalState::Exited(status) => {
                        let request = ChannelRequest {
                            recipient_channel: channel.remote_id,
                            r#type: ChannelRequestType::ExitStatus(*status),
                            want_reply: false,
                        };

                        *state = TerminalState::Closing;
                        if !channel.close_sent {
                            write.encode(&request)?;
                            return Poll::Ready(Ok(()));
                        }
                    }
                    TerminalState::Reaping { terminal, deadline } => match terminal.poll_wait(cx) {
                        Poll::Ready(result) => {
                            match result {
                                Ok(_) => {
                                    debug!(
                                        channel = local_id,
                                        "reaped killed shell; removing channel"
                                    )
                                }
                                Err(error) => {
                                    warn!(%error, "error reaping killed shell; removing channel")
                                }
                            }
                            remove = Some(local_id);
                            break 'channels;
                        }
                        // See `Exiting`: the deadline has no waker of its own.
                        Poll::Pending if Instant::now() < *deadline => continue 'channels,
                        Poll::Pending => {
                            warn!(
                                channel = local_id,
                                "killed shell did not exit; removing channel"
                            );
                            remove = Some(local_id);
                            break 'channels;
                        }
                    },
                    TerminalState::Closing => {
                        if channel.close_sent {
                            continue 'channels;
                        }

                        channel.close_sent = true;
                        write.encode(&ChannelClose {
                            recipient_channel: channel.remote_id,
                        })?;
                        return Poll::Ready(Ok(()));
                    }
                }
            };

            let mut buf = [0u8; 4096];
            let limit = Ord::min(channel.maximum_packet_size, channel.send_window) as usize;
            let writable = match limit {
                0 => continue,
                _ if limit < buf.len() => &mut buf[..limit],
                _ => &mut buf,
            };

            match terminal.poll_read(writable, cx) {
                // The PTY can report EOF slightly before the shell becomes reapable, so
                // hold the channel open until the shell has been waited on; its exit
                // status must reach the client before the channel close. PTY EOF only
                // means all user fds were closed, not that the shell exited, so bound
                // the wait with a grace period after which the shell is killed.
                Poll::Ready(Ok(0)) => {
                    if let TerminalState::Running(terminal) =
                        mem::replace(state, TerminalState::Closing)
                    {
                        *state = TerminalState::Exiting {
                            terminal,
                            deadline: Instant::now() + EXIT_GRACE_PERIOD,
                        };
                    }

                    write.encode(&ChannelEof {
                        recipient_channel: channel.remote_id,
                    })?;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => {
                    terminal.start_kill();
                    warn!(%error, "error reading from terminal");
                    return Poll::Ready(Err(error.into()));
                }
                Poll::Ready(Ok(n)) => {
                    channel.send_window = channel.send_window.saturating_sub(n as u32);
                    write.encode(&ChannelData {
                        recipient_channel: channel.remote_id,
                        data: Cow::Borrowed(&buf[..n]),
                    })?;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => continue,
            }
        }

        if let Some(local_id) = remove {
            channels.remove(&local_id);
            return Poll::Ready(Ok(()));
        }

        Poll::Pending
    }
}

#[derive(Debug)]
pub(crate) struct Channel {
    remote_id: u32,
    send_window: u32,
    receive_window: u32,
    maximum_packet_size: u32,
    env: Vec<(String, String)>,
    terminal: Option<TerminalState>,
    close_sent: bool,
}

impl Channel {
    fn confirmation(&self, local_id: u32) -> ChannelOpenConfirmation {
        ChannelOpenConfirmation {
            recipient_channel: self.remote_id,
            sender_channel: local_id,
            initial_window_size: 0,
            maximum_packet_size: MAX_PACKET_LEN - 64, // Leave some room for packet overhead
        }
    }

    /// Spawn the user's shell on a new PTY and open the receive window for its input
    ///
    /// The shell runs `command` if there is one, and is an interactive login shell otherwise.
    fn start_terminal(
        &mut self,
        command: Option<&str>,
        pty_req: &PtyReq<'_>,
        write: &mut WriteState,
    ) -> Result<(), Error> {
        self.terminal = Some(TerminalState::Running(Terminal::spawn(
            command, pty_req, &self.env,
        )?));

        self.receive_window = INITIAL_WINDOW_SIZE;
        write.encode(&ChannelWindowAdjust {
            recipient_channel: self.remote_id,
            bytes_to_add: INITIAL_WINDOW_SIZE,
        })?;
        Ok(())
    }

    fn success(&self) -> ChannelRequestSuccess {
        ChannelRequestSuccess {
            recipient_channel: self.remote_id,
        }
    }

    fn failure(&self) -> ChannelRequestFailure {
        ChannelRequestFailure {
            recipient_channel: self.remote_id,
        }
    }
}

enum TerminalState {
    Requested(PtyReq<'static>),
    Running(Terminal),
    /// Waiting to reap the exited shell, until the deadline
    Exiting {
        terminal: Terminal,
        deadline: Instant,
    },
    /// Shell exited with the given status, which still needs to be sent
    Exited(u32),
    /// Client closed the channel; reap the killed shell (until the deadline), then drop the channel
    Reaping {
        terminal: Terminal,
        deadline: Instant,
    },
    Closing,
}

impl fmt::Debug for TerminalState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Requested(req) => f.debug_tuple("Requested").field(req).finish(),
            Self::Running(_) => f.debug_tuple("Running").field(&"...").finish(),
            Self::Exiting {
                terminal: _,
                deadline,
            } => f.debug_tuple("Exiting").field(deadline).finish(),
            Self::Exited(status) => f.debug_tuple("Exited").field(status).finish(),
            Self::Reaping {
                terminal: _,
                deadline,
            } => f.debug_tuple("Reaping").field(deadline).finish(),
            Self::Closing => f.debug_tuple("Closing").finish(),
        }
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
/// or after it is killed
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
