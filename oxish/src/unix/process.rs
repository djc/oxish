use core::{
    future::Future,
    ops::ControlFlow,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use std::{
    collections::BTreeMap,
    env, io,
    os::fd::{AsFd, OwnedFd},
    pin::pin,
    task::ready,
};

use bitflags::Flags;
use proto::{
    WriteState,
    channels::{Mode, PtyReq, WindowChange},
};
use rustix::{
    fs::OFlags,
    io::read,
    process::{ioctl_tiocsctty, setsid},
    pty::{self, OpenptFlags},
    stdio::{dup2_stderr, dup2_stdin, dup2_stdout},
    termios::{
        self, ControlModes, InputModes, LocalModes, OptionalActions, OutputModes, SpecialCodeIndex,
        Winsize,
    },
};
use tokio::{
    io::unix::AsyncFd,
    process::{Child, Command},
    time::{self, Sleep},
};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::{Error, session::ChannelState};

pub(crate) struct Process {
    io: Io,
    child: Child,
    /// Data from the client that has not been written to the process yet
    ///
    /// Bounded by the channel's receive window, which is only reopened as this drains.
    input: Zeroizing<Vec<u8>>,
    /// When to kill the process if it has not exited by then
    ///
    /// Set once the process has closed its output, after which its I/O is no longer used.
    deadline: Option<Pin<Box<Sleep>>>,
}

impl Process {
    pub(crate) fn spawn(
        command: Option<&str>,
        req: &PtyReq<'_>,
        env: &[(String, String)],
    ) -> io::Result<Self> {
        debug!(?req, ?env, "spawning new session with PTY");
        let controller = pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)?;
        pty::grantpt(&controller)?;
        pty::unlockpt(&controller)?;

        let user_path = pty::ptsname(&controller, Vec::new())?;
        let user_fd = rustix::fs::open(
            &user_path,
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?;

        termios::tcsetwinsize(
            &user_fd,
            Winsize {
                ws_col: req.cols as u16,
                ws_row: req.rows as u16,
                ws_xpixel: req.width_px as u16,
                ws_ypixel: req.height_px as u16,
            },
        )?;
        apply_terminal_modes(&user_fd, &req.terminal_modes)?;

        let shell = env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
        let mut cmd = Command::new(&shell);
        match command {
            Some(command) => cmd.arg("-c").arg(command),
            None => cmd.arg("-l"),
        };

        for (k, v) in env {
            cmd.env(k, v);
        }
        if !req.term.is_empty() {
            cmd.env("TERM", req.term.as_ref());
        }

        // SAFETY: pre_exec runs after fork but before exec.
        // We only use async-signal-safe operations.
        unsafe {
            cmd.pre_exec(move || {
                setsid()?;
                ioctl_tiocsctty(&user_fd)?;

                dup2_stdin(&user_fd)?;
                dup2_stdout(&user_fd)?;
                dup2_stderr(&user_fd)?;

                Ok(())
            });
        }

        let child = cmd.spawn()?;
        rustix::fs::fcntl_setfl(&controller, OFlags::NONBLOCK)?;
        Ok(Self {
            // SAFETY: `controller` is an open `OwnedFd` that the `AsyncFd` takes ownership of,
            // so it stays open until dropped; we never swap it out via `get_mut()`.
            io: Io::Pty(unsafe { AsyncFd::register(controller)? }),
            child,
            input: Zeroizing::default(),
            deadline: None,
        })
    }

    /// Resize the PTY window (in response to a window-change request)
    pub(crate) fn resize(&self, size: &WindowChange) -> io::Result<()> {
        if self.deadline.is_some() {
            return Ok(());
        }

        let Io::Pty(pty) = &self.io;
        let winsize = Winsize {
            ws_col: size.cols as u16,
            ws_row: size.rows as u16,
            ws_xpixel: size.width_px as u16,
            ws_ypixel: size.height_px as u16,
        };

        debug!(?size, "resizing PTY window");
        termios::tcsetwinsize(pty.get_ref(), winsize)?;
        Ok(())
    }

    /// Drive the process forward, forwarding its input, output and exit status
    ///
    /// Yields `Continue` if messages have been encoded into `write`, or `Break` once the process
    /// is done. In the latter case, the caller should drop the `Process` and close the channel.
    pub(crate) fn poll(
        &mut self,
        state: &mut ChannelState,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ControlFlow<()>, Error>> {
        if self.deadline.is_some() {
            ready!(self.poll_exit(state, write, cx))?;
            return Poll::Ready(Ok(ControlFlow::Break(())));
        }

        // Always poll both directions, so that neither can hold up the other
        let input = self.poll_input(state, write, cx)?;
        let output = self.poll_output(state, write, cx)?;
        match input.is_ready() || output.is_ready() {
            true => Poll::Ready(Ok(ControlFlow::Continue(()))),
            false => Poll::Pending,
        }
    }

    /// Write queued input to the process, reopening the channel's receive window as it drains
    ///
    /// Yields `Ready` if a window adjustment has been encoded into `write`.
    fn poll_input(
        &mut self,
        channel: &mut ChannelState,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        let Io::Pty(pty) = &mut self.io;
        let mut written = 0;
        while written < self.input.len() {
            let mut guard = match pty.poll_write_ready_mut(cx) {
                Poll::Ready(result) => result?,
                Poll::Pending => break,
            };

            let closed = guard.ready().is_write_closed();
            let result = guard.try_io(|inner| {
                rustix::io::write(inner.get_ref(), &self.input[written..])
                    .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))
            });

            match result {
                Ok(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero).into()));
                }
                Ok(Ok(len)) => written += len,
                // The process has closed the PTY, so nothing will read the remaining input.
                // `poll_output()` takes care of forwarding any remaining output and the EOF.
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => written = self.input.len(),
                Ok(Err(error)) => return Poll::Ready(Err(error.into())),
                // On Linux, writes to a closed PTY can fail with `EAGAIN` instead. Tokio never
                // clears the closed state, so trying again would spin.
                Err(_would_block) if closed => written = self.input.len(),
                Err(_would_block) => continue,
            }
        }

        self.input.drain(..written);
        channel
            .adjust_window(self.input.len(), write)
            .map_err(Error::from)
    }

    /// Forward output from the process to the client, as far as the channel's send window allows
    fn poll_output(
        &mut self,
        channel: &mut ChannelState,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        let mut buf = [0u8; 4096];
        let writable = match channel.send_limit() {
            0 => return Poll::Pending,
            limit if limit < buf.len() => &mut buf[..limit],
            _ => &mut buf,
        };

        match ready!(self.poll_read(writable, cx)) {
            // The PTY can report EOF slightly before the shell becomes reapable, so hold the
            // channel open until the shell has been waited on; its exit status must reach the
            // client before the channel close. PTY EOF only means all user fds were closed, not
            // that the shell exited, so bound the wait with a grace period after which the shell
            // is killed.
            Ok(0) => {
                self.deadline = Some(Box::pin(time::sleep(EXIT_GRACE_PERIOD)));
                channel.send_eof(write)?;
                Poll::Ready(Ok(()))
            }
            Ok(n) => {
                channel.send_data(&buf[..n], write)?;
                Poll::Ready(Ok(()))
            }
            Err(error) => {
                self.start_kill();
                warn!(%error, "error reading from process");
                Poll::Ready(Err(error.into()))
            }
        }
    }

    /// Read output from the process
    fn poll_read(&mut self, buf: &mut [u8], cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let Io::Pty(pty) = &mut self.io;
        loop {
            let mut guard = match ready!(pty.poll_read_ready_mut(cx)) {
                Ok(guard) => guard,
                Err(err) => return Poll::Ready(Err(err)),
            };

            let result = guard.try_io(|inner| {
                read(inner.get_ref(), &mut *buf)
                    .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))
            });

            match result {
                Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => return Poll::Ready(Ok(0)),
                Ok(result) => return Poll::Ready(result),
                Err(_would_block) => continue,
            }
        }
    }

    /// Wait for the process to exit and send its exit status, killing it after the deadline
    fn poll_exit(
        &mut self,
        state: &mut ChannelState,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Error>> {
        let result = pin!(self.child.wait()).poll(cx);
        match result {
            Poll::Ready(Ok(status)) => {
                if let Some(status) = status.code() {
                    state.send_exit_status(status as u32, write)?;
                }
            }
            Poll::Ready(Err(error)) => warn!(%error, "error waiting for shell to exit"),
            // A killed shell has no exit code to forward, so finish right away. Tokio
            // reaps the killed process in the background once the `Process` is dropped.
            Poll::Pending => {
                if let Some(deadline) = &mut self.deadline {
                    ready!(deadline.as_mut().poll(cx));
                }

                warn!(
                    channel = state.local_id,
                    "shell did not exit after PTY EOF; killing"
                );
                self.start_kill();
            }
        }

        Poll::Ready(Ok(()))
    }

    /// Queue data for the process's input, to be written by [`Self::poll()`]
    ///
    /// `data` is dropped if the process has already closed its output.
    pub(crate) fn queue_input(&mut self, data: &[u8]) {
        if self.deadline.is_none() {
            self.input.extend_from_slice(data);
        }
    }

    /// Send `SIGKILL` to the shell process
    ///
    /// Tokio reaps the zombie process in the background once `self` is dropped.
    pub(crate) fn start_kill(&mut self) {
        if let Err(error) = self.child.start_kill() {
            warn!(%error, "error killing process");
        }
    }
}

/// How the process's standard I/O is connected
enum Io {
    /// Input and output both go through the controller side of a PTY
    Pty(AsyncFd<OwnedFd>),
}

/// Apply SSH terminal modes to a PTY.
///
/// Maps SSH terminal mode opcodes (RFC 4254) to POSIX termios settings.
fn apply_terminal_modes(fd: impl AsFd, modes: &BTreeMap<Mode, u32>) -> io::Result<()> {
    if modes.is_empty() {
        return Ok(());
    }

    let mut tio = termios::tcgetattr(&fd)?;
    for (&mode, &value) in modes {
        match mode {
            // Special characters (control characters)
            Mode::VIntr => tio.special_codes[SpecialCodeIndex::VINTR] = value as u8,
            Mode::VQuit => tio.special_codes[SpecialCodeIndex::VQUIT] = value as u8,
            Mode::VErase => tio.special_codes[SpecialCodeIndex::VERASE] = value as u8,
            Mode::VKill => tio.special_codes[SpecialCodeIndex::VKILL] = value as u8,
            Mode::VEof => tio.special_codes[SpecialCodeIndex::VEOF] = value as u8,
            Mode::VEol => tio.special_codes[SpecialCodeIndex::VEOL] = value as u8,
            Mode::VEol2 => tio.special_codes[SpecialCodeIndex::VEOL2] = value as u8,
            Mode::VStart => tio.special_codes[SpecialCodeIndex::VSTART] = value as u8,
            Mode::VStop => tio.special_codes[SpecialCodeIndex::VSTOP] = value as u8,
            Mode::VSusp => tio.special_codes[SpecialCodeIndex::VSUSP] = value as u8,
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            Mode::VDSusp => tio.special_codes[SpecialCodeIndex::VDSUSP] = value as u8,
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "openbsd",
                target_os = "netbsd"
            )))]
            Mode::VDSusp => {} // Not available on Linux
            Mode::VReprint => tio.special_codes[SpecialCodeIndex::VREPRINT] = value as u8,
            Mode::VWErase => tio.special_codes[SpecialCodeIndex::VWERASE] = value as u8,
            Mode::VLNext => tio.special_codes[SpecialCodeIndex::VLNEXT] = value as u8,
            Mode::VFlush | Mode::VDiscard => {
                tio.special_codes[SpecialCodeIndex::VDISCARD] = value as u8
            }
            #[cfg(target_os = "linux")]
            Mode::VSwtch => tio.special_codes[SpecialCodeIndex::VSWTC] = value as u8,
            #[cfg(not(target_os = "linux"))]
            Mode::VSwtch => {} // VSWTC not available on macOS/BSDs
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            Mode::VStatus => tio.special_codes[SpecialCodeIndex::VSTATUS] = value as u8,
            #[cfg(not(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "dragonfly",
                target_os = "openbsd",
                target_os = "netbsd"
            )))]
            Mode::VStatus => {} // Not available on Linux

            // Input modes
            Mode::IgnPar => set_flag(&mut tio.input_modes, InputModes::IGNPAR, value),
            Mode::ParMrk => set_flag(&mut tio.input_modes, InputModes::PARMRK, value),
            Mode::INPck => set_flag(&mut tio.input_modes, InputModes::INPCK, value),
            Mode::IStrip => set_flag(&mut tio.input_modes, InputModes::ISTRIP, value),
            Mode::INlCr => set_flag(&mut tio.input_modes, InputModes::INLCR, value),
            Mode::IgnCr => set_flag(&mut tio.input_modes, InputModes::IGNCR, value),
            Mode::ICrNl => set_flag(&mut tio.input_modes, InputModes::ICRNL, value),
            #[cfg(target_os = "linux")]
            Mode::IUcLc => set_flag(&mut tio.input_modes, InputModes::IUCLC, value),
            #[cfg(not(target_os = "linux"))]
            Mode::IUcLc => {} // Not available on macOS/BSDs
            Mode::IxOn => set_flag(&mut tio.input_modes, InputModes::IXON, value),
            Mode::IxAny => set_flag(&mut tio.input_modes, InputModes::IXANY, value),
            Mode::IxOff => set_flag(&mut tio.input_modes, InputModes::IXOFF, value),
            Mode::IMaxBel => set_flag(&mut tio.input_modes, InputModes::IMAXBEL, value),
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "ios"))]
            Mode::IUtf8 => set_flag(&mut tio.input_modes, InputModes::IUTF8, value),
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "ios")))]
            Mode::IUtf8 => {} // Not available on some platforms

            // Local modes
            Mode::ISig => set_flag(&mut tio.local_modes, LocalModes::ISIG, value),
            Mode::ICanon => set_flag(&mut tio.local_modes, LocalModes::ICANON, value),
            #[cfg(target_os = "linux")]
            Mode::XCase => set_flag(&mut tio.local_modes, LocalModes::XCASE, value),
            #[cfg(not(target_os = "linux"))]
            Mode::XCase => {} // Not available on macOS/BSDs
            Mode::Echo => set_flag(&mut tio.local_modes, LocalModes::ECHO, value),
            Mode::EchoE => set_flag(&mut tio.local_modes, LocalModes::ECHOE, value),
            Mode::EchoK => set_flag(&mut tio.local_modes, LocalModes::ECHOK, value),
            Mode::EchoNl => set_flag(&mut tio.local_modes, LocalModes::ECHONL, value),
            Mode::NoFlsh => set_flag(&mut tio.local_modes, LocalModes::NOFLSH, value),
            Mode::TOStop => set_flag(&mut tio.local_modes, LocalModes::TOSTOP, value),
            Mode::IExten => set_flag(&mut tio.local_modes, LocalModes::IEXTEN, value),
            Mode::EchoCtl => set_flag(&mut tio.local_modes, LocalModes::ECHOCTL, value),
            Mode::EchoKe => set_flag(&mut tio.local_modes, LocalModes::ECHOKE, value),
            Mode::Pendin => set_flag(&mut tio.local_modes, LocalModes::PENDIN, value),

            // Output modes
            Mode::OPost => set_flag(&mut tio.output_modes, OutputModes::OPOST, value),
            #[cfg(target_os = "linux")]
            Mode::OLcUc => set_flag(&mut tio.output_modes, OutputModes::OLCUC, value),
            #[cfg(not(target_os = "linux"))]
            Mode::OLcUc => {} // Not available on macOS/BSDs
            Mode::ONlCr => set_flag(&mut tio.output_modes, OutputModes::ONLCR, value),
            Mode::OCrNl => set_flag(&mut tio.output_modes, OutputModes::OCRNL, value),
            Mode::ONoCr => set_flag(&mut tio.output_modes, OutputModes::ONOCR, value),
            Mode::ONlRet => set_flag(&mut tio.output_modes, OutputModes::ONLRET, value),

            // Control modes
            Mode::Cs7 => {
                tio.control_modes.remove(ControlModes::CSIZE);
                tio.control_modes.insert(ControlModes::CS7);
            }
            Mode::Cs8 => {
                tio.control_modes.remove(ControlModes::CSIZE);
                tio.control_modes.insert(ControlModes::CS8);
            }
            Mode::ParenB => set_flag(&mut tio.control_modes, ControlModes::PARENB, value),
            Mode::ParOdd => set_flag(&mut tio.control_modes, ControlModes::PARODD, value),

            // Baud rates
            Mode::TtyOpISpeed => {
                let _ = tio.set_input_speed(value);
            }
            Mode::TtyOpOSpeed => {
                let _ = tio.set_output_speed(value);
            }
        }
    }

    termios::tcsetattr(&fd, OptionalActions::Now, &tio)?;
    Ok(())
}

fn set_flag<T: Flags>(flags: &mut T, flag: T, value: u32) {
    match value {
        0 => flags.remove(flag),
        _ => flags.insert(flag),
    }
}

/// How long to wait for a shell to become reapable after its PTY reports EOF
const EXIT_GRACE_PERIOD: Duration = Duration::from_secs(5);
