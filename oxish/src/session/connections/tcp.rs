use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use std::{borrow::Cow, collections::VecDeque, io};

use proto::{
    ProtoError, WriteState,
    channels::{
        ChannelData, ChannelEof, ChannelOpenConfirmation, ChannelOpenFailure, ChannelWindowAdjust,
        DirectTcpip,
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};
use tracing::debug;

use crate::Error;

use super::{ChannelFlow, ChannelProgress};

pub(super) enum TcpConnection {
    Connecting(Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>),
    Connected(TcpForward<TcpStream>),
    Closed,
}

impl TcpConnection {
    pub(super) fn valid_destination(
        destination: &DirectTcpip<'_>,
        maximum_packet_size: u32,
    ) -> bool {
        !destination.host.is_empty()
            && destination.port <= u16::MAX as u32
            && destination.originator_port <= u16::MAX as u32
            && maximum_packet_size != 0
    }

    pub(super) fn receive_close(
        &mut self,
        flow: &mut ChannelFlow,
        write: &mut WriteState,
    ) -> Result<ChannelProgress, Error> {
        match self {
            Self::Connecting(_) => {
                Err(ProtoError::InvalidPacket("channel close before confirmation").into())
            }
            Self::Connected(forward) if !forward.pending.is_empty() => {
                forward.client_close = true;
                Ok(ChannelProgress::Keep)
            }
            Self::Connected(_) | Self::Closed => {
                flow.send_close(write)?;
                Ok(ChannelProgress::Remove)
            }
        }
    }

    pub(super) fn poll_io(
        &mut self,
        local_id: u32,
        confirmation: &mut ChannelOpenConfirmation,
        flow: &mut ChannelFlow,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ChannelProgress, Error>> {
        match self {
            Self::Connecting(future) => match future.as_mut().poll(cx) {
                Poll::Ready(Ok(stream)) => {
                    *self = Self::Connected(TcpForward {
                        stream,
                        pending: VecDeque::new(),
                        tcp_eof: false,
                        write_state: TcpWriteState::Open,
                        client_close: false,
                    });
                    flow.receive_window = TCP_RECEIVE_WINDOW;
                    confirmation.initial_window_size = TCP_RECEIVE_WINDOW;
                    write.encode(confirmation)?;
                    Poll::Ready(Ok(ChannelProgress::Keep))
                }
                Poll::Ready(Err(error)) => {
                    debug!(channel = local_id, %error, "TCP connection failed");
                    write.encode(&ChannelOpenFailure::destination_failed(
                        confirmation.recipient_channel,
                    ))?;
                    Poll::Ready(Ok(ChannelProgress::Remove))
                }
                Poll::Pending => Poll::Pending,
            },
            Self::Connected(forward) => match forward.poll_io(flow, write, cx) {
                Poll::Ready(Err(Error::Io(error))) => {
                    debug!(channel = local_id, %error, "TCP socket I/O failed");
                    let client_close = forward.client_close;
                    flow.send_close(write)?;
                    *self = Self::Closed;
                    Poll::Ready(Ok(if client_close {
                        ChannelProgress::Remove
                    } else {
                        ChannelProgress::Keep
                    }))
                }
                Poll::Ready(Ok(ChannelProgress::Keep))
                    if forward.tcp_eof && forward.write_state == TcpWriteState::Shutdown =>
                {
                    flow.send_close(write)?;
                    *self = Self::Closed;
                    Poll::Ready(Ok(ChannelProgress::Keep))
                }
                result => result,
            },
            Self::Closed => Poll::Pending,
        }
    }
}

pub(super) struct TcpForward<T> {
    stream: T,
    /// queue of bytes to be written to TCP socket
    pub(super) pending: VecDeque<u8>,
    /// `true` when FIN packet received from the TCP socket
    tcp_eof: bool,
    pub(super) write_state: TcpWriteState,
    /// `true` when SSH_MSG_CHANNEL_CLOSE received from ssh-client
    /// After SSH_MSG_CHANNEL_CLOSE is received, no data is sent to ssh-client
    pub(super) client_close: bool,
}

#[derive(PartialEq)]
pub(super) enum TcpWriteState {
    Open,
    Draining,
    Shutdown,
}

impl<T: AsyncRead + AsyncWrite + Unpin> TcpForward<T> {
    fn poll_io(
        &mut self,
        flow: &mut ChannelFlow,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ChannelProgress, Error>> {
        let written = self.poll_write(flow, write, cx)?;
        if self.client_close {
            if self.pending.is_empty() {
                flow.send_close(write)?;
                return Poll::Ready(Ok(ChannelProgress::Remove));
            }

            return written.map(Ok);
        }
        let read = self.poll_read(flow, write, cx)?;
        if written.is_ready() || read.is_ready() {
            Poll::Ready(Ok(ChannelProgress::Keep))
        } else {
            Poll::Pending
        }
    }

    fn poll_read(
        &mut self,
        flow: &mut ChannelFlow,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ChannelProgress, Error>> {
        let limit = TCP_READ_LIMIT.min(flow.send_window.min(flow.maximum_packet_size) as usize);
        if self.tcp_eof || limit == 0 {
            return Poll::Pending;
        }
        let mut bytes = [0; TCP_READ_LIMIT];
        let mut buffer = ReadBuf::new(&mut bytes[..limit]);
        core::task::ready!(Pin::new(&mut self.stream).poll_read(cx, &mut buffer))?;
        let data = buffer.filled();
        if data.is_empty() {
            self.tcp_eof = true;
            write.encode(&ChannelEof {
                recipient_channel: flow.remote_id,
            })?;
            return Poll::Ready(Ok(ChannelProgress::Keep));
        }
        write.encode(&ChannelData {
            recipient_channel: flow.remote_id,
            data: Cow::Borrowed(data),
        })?;
        flow.send_window -= data.len() as u32;
        Poll::Ready(Ok(ChannelProgress::Keep))
    }

    fn poll_write(
        &mut self,
        flow: &mut ChannelFlow,
        write: &mut WriteState,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ChannelProgress, Error>> {
        if self.pending.is_empty() {
            if self.write_state == TcpWriteState::Draining {
                core::task::ready!(Pin::new(&mut self.stream).poll_shutdown(cx))?;
                self.write_state = TcpWriteState::Shutdown;
                return Poll::Ready(Ok(ChannelProgress::Keep));
            }
            return Poll::Pending;
        }

        let (bytes, _) = self.pending.as_slices();
        let bytes = &bytes[..bytes.len().min(4096)];
        match Pin::new(&mut self.stream).poll_write(cx, bytes) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero).into()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(count)) => {
                self.pending.drain(..count);
                if !self.client_close {
                    let count = count as u32;
                    flow.receive_window += count;
                    write.encode(&ChannelWindowAdjust {
                        recipient_channel: flow.remote_id,
                        bytes_to_add: count,
                    })?;
                }
                Poll::Ready(Ok(ChannelProgress::Keep))
            }
        }
    }
}

const TCP_RECEIVE_WINDOW: u32 = 64 * 1024;
const TCP_READ_LIMIT: usize = 32 * 1024;
