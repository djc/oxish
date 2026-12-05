use core::{
    fmt, mem,
    task::{Context, Poll},
};
use std::{borrow::Cow, time::Instant};

use proto::{
    WriteState,
    channels::{ChannelClose, ChannelData, ChannelEof, ChannelRequest, ChannelRequestType, PtyReq},
};
use tracing::{debug, warn};

use super::{ChannelFlow, ChannelProgress, EXIT_GRACE_PERIOD};
use crate::{Error, platform::Terminal};

#[derive(Debug, Default)]
pub(super) struct SessionChannel {
    pub(super) env: Vec<(String, String)>,
    pub(super) terminal: Option<TerminalState>,
}

impl SessionChannel {
    pub(super) fn poll_io(
        &mut self,
        local_id: u32,
        flow: &mut ChannelFlow,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ChannelProgress, Error>> {
        let Some(state) = &mut self.terminal else {
            return Poll::Pending;
        };

        let terminal = loop {
            match state {
                TerminalState::Running(terminal) => break terminal,
                TerminalState::Requested(_) => return Poll::Pending,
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
                    Poll::Pending if Instant::now() < *deadline => return Poll::Pending,
                    Poll::Pending => {
                        warn!(
                            channel = local_id,
                            "shell did not exit after PTY EOF; killing"
                        );
                        // Stay in `Exiting`: once the kill takes effect the shell
                        // becomes reapable and the `Poll::Ready` arms above reap it
                        // and forward its (signal) status.
                        terminal.start_kill();
                        return Poll::Pending;
                    }
                },
                TerminalState::Exited(status) => {
                    let request = ChannelRequest {
                        recipient_channel: flow.remote_id,
                        r#type: ChannelRequestType::ExitStatus(*status),
                        want_reply: false,
                    };

                    *state = TerminalState::Closing;
                    if !flow.close_sent {
                        write.encode(&request)?;
                        return Poll::Ready(Ok(ChannelProgress::Keep));
                    }
                }
                TerminalState::Reaping { terminal, deadline } => match terminal.poll_wait(cx) {
                    Poll::Ready(result) => {
                        match result {
                            Ok(_) => {
                                debug!(channel = local_id, "reaped killed shell; removing channel")
                            }
                            Err(error) => {
                                warn!(%error, "error reaping killed shell; removing channel")
                            }
                        }
                        return Poll::Ready(Ok(ChannelProgress::Remove));
                    }
                    // See `Exiting`: the deadline has no waker of its own.
                    Poll::Pending if Instant::now() < *deadline => return Poll::Pending,
                    Poll::Pending => {
                        warn!(
                            channel = local_id,
                            "killed shell did not exit; removing channel"
                        );
                        return Poll::Ready(Ok(ChannelProgress::Remove));
                    }
                },
                TerminalState::Closing => {
                    if flow.close_sent {
                        return Poll::Pending;
                    }

                    flow.close_sent = true;
                    write.encode(&ChannelClose {
                        recipient_channel: flow.remote_id,
                    })?;
                    return Poll::Ready(Ok(ChannelProgress::Keep));
                }
            }
        };

        let mut buf = [0u8; 4096];
        let limit = Ord::min(flow.maximum_packet_size, flow.send_window) as usize;
        let writable = match limit {
            0 => return Poll::Pending,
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
                    recipient_channel: flow.remote_id,
                })?;
                Poll::Ready(Ok(ChannelProgress::Keep))
            }
            Poll::Ready(Err(error)) => {
                terminal.start_kill();
                warn!(%error, "error reading from terminal");
                Poll::Ready(Err(error.into()))
            }
            Poll::Ready(Ok(n)) => {
                flow.send_window = flow.send_window.saturating_sub(n as u32);
                write.encode(&ChannelData {
                    recipient_channel: flow.remote_id,
                    data: Cow::Borrowed(&buf[..n]),
                })?;
                Poll::Ready(Ok(ChannelProgress::Keep))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

pub(super) enum TerminalState {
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
