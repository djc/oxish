use core::{
    future,
    ops::ControlFlow,
    str::{self, FromStr},
    task::Poll,
};

#[cfg(debug_assertions)]
use proto::SessionHostKey;
use proto::{
    Disconnect, GlobalRequest, MessageType, PacketHeader, Pretty, ProtoError,
    auth::KeyOptions,
    channels::{
        ChannelClose, ChannelData, ChannelEof, ChannelOpen, ChannelRequest, ChannelRequestType,
        ChannelWindowAdjust,
    },
    crypto::CryptoProvider,
    key_exchange::{RekeyState, Rekeyed},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info, instrument, trace, warn};

#[cfg(debug_assertions)]
use crate::KeyExchangeOutput;
use crate::{Connection, Error, Reader};

mod channels;
pub(crate) use channels::{ChannelState, Channels};

/// A single SSH session's state
///
/// Call [`Session::run()`] to drive the session forward.
pub struct Session<T> {
    pub(crate) provider: &'static dyn CryptoProvider,
    pub(crate) conn: Connection<T>,
    pub(crate) kx: RekeyState,
    pub(crate) channels: Channels,
    pub(crate) post_quantum_kx: bool,
    pub(crate) options: KeyOptions,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Session<T> {
    #[cfg(debug_assertions)]
    pub(crate) fn new(
        kx: KeyExchangeOutput<'_>,
        conn: Connection<T>,
        provider: &'static dyn CryptoProvider,
        options: KeyOptions,
    ) -> Result<Self, Error> {
        Ok(Self {
            provider,
            conn,
            kx: RekeyState::new(
                kx.session_id,
                kx.strict_kx,
                kx.identities,
                SessionHostKey::from_server(kx.host_key, provider)?,
            ),
            post_quantum_kx: kx.post_quantum_kx,
            channels: Channels::default(),
            options,
        })
    }

    /// Run the session, driving the connection forward and handling channel messages
    ///
    /// This function never returns unless the connection is closed or an error occurs.
    #[instrument(name = "connection", skip(self), fields(addr = %self.conn.addr))]
    pub async fn run(mut self) -> Result<(), Error> {
        loop {
            let future = future::poll_fn(|cx| -> Poll<Result<Option<PacketHeader>, Error>> {
                // No channel traffic may be sent while a key exchange is in progress
                let channels = match self.kx.in_progress() {
                    false => self.channels.poll(&mut self.conn.write, cx)?,
                    true => Poll::Pending,
                };

                match Reader::new(&mut self.conn.stream, &mut self.conn.read).poll_header(cx)? {
                    Poll::Ready(packet) => Poll::Ready(Ok(Some(packet))),
                    Poll::Pending => channels.map(|()| Ok(None)),
                }
            });

            if let Some(header) = future.await? {
                if let ControlFlow::Break(()) = self.receive(header)? {
                    return Ok(());
                }
            }

            self.conn.flush().await?;
        }
    }

    /// Handle a received packet, yielding `Break` once the client has disconnected
    ///
    /// Transport-layer messages are handled here; channel messages are dispatched to the
    /// relevant [`Channels`] method. Replies are encoded into the connection's write buffer, which
    /// the caller is expected to flush.
    fn receive(&mut self, header: PacketHeader) -> Result<ControlFlow<()>, Error> {
        let packet = self.conn.read.decode(header)?;
        let kx = packet.message_type == MessageType::KeyExchangeInit || self.kx.in_progress();
        match packet.message_type {
            MessageType::Ignore | MessageType::Debug => {
                trace!(?packet.message_type, "ignoring transport-layer message");
            }
            MessageType::Disconnect => {
                match Disconnect::try_from(packet) {
                    Ok(disconnect) => {
                        info!(
                            ?disconnect,
                            "received disconnect packet, closing connection"
                        )
                    }
                    Err(error) => warn!(%error, "failed to read disconnect packet"),
                }
                return Ok(ControlFlow::Break(()));
            }
            _ if kx => {
                let rekeyed = self
                    .kx
                    .handle(packet, &mut self.conn.write, self.provider)?;
                if let Some(Rekeyed {
                    update,
                    post_quantum_kx,
                }) = rekeyed
                {
                    update.apply(&mut self.conn.write, &mut self.conn.read)?;
                    self.post_quantum_kx = post_quantum_kx;
                    debug!("completed client-initiated rekey");
                }
            }
            MessageType::GlobalRequest => {
                let request = GlobalRequest::try_from(packet)?;
                debug!(name = %String::from_utf8_lossy(request.name), "refusing unsupported global request");
                if request.want_reply {
                    self.conn.write.encode(&MessageType::RequestFailure)?;
                }
            }
            MessageType::RequestSuccess | MessageType::RequestFailure => {
                trace!(?packet.message_type, "ignoring unexpected global request reply");
            }
            MessageType::ChannelOpen => {
                let open = ChannelOpen::try_from(packet)?;
                debug!(message = %Pretty(&open), "handling channel message");
                self.channels.open(open, &mut self.conn.write)?;
            }
            MessageType::ChannelRequest => {
                let request = ChannelRequest::try_from(packet)?;
                debug!(message = %Pretty(&request), "handling channel message");
                // Warn about non-post-quantum key exchange when the client requests a PTY
                let banner = banner(&request, self.kx.client_identity(), self.post_quantum_kx);
                self.channels.request(
                    request,
                    &mut self.conn.write,
                    banner.as_deref(),
                    &self.options,
                )?;
            }
            MessageType::ChannelData => {
                let data = ChannelData::try_from(packet)?;
                debug!(message = %Pretty(&data), "handling channel message");
                self.channels.data(&data)?;
            }
            MessageType::ChannelWindowAdjust => {
                let adjust = ChannelWindowAdjust::try_from(packet)?;
                debug!(message = %Pretty(&adjust), "handling channel message");
                self.channels.adjust_window(&adjust)?;
            }
            MessageType::ChannelEof => {
                let eof = ChannelEof::try_from(packet)?;
                debug!(message = %Pretty(&eof), "handling channel message");
                self.channels.eof(&eof)?;
            }
            MessageType::ChannelClose => {
                let close = ChannelClose::try_from(packet)?;
                debug!(message = %Pretty(&close), "handling channel message");
                self.channels.close(&close, &mut self.conn.write)?;
            }
            _ => {
                return Err(ProtoError::UnexpectedMessage(
                    packet.message_type,
                    &[
                        MessageType::Ignore,
                        MessageType::Debug,
                        MessageType::Disconnect,
                        MessageType::KeyExchangeInit,
                        MessageType::GlobalRequest,
                        MessageType::RequestSuccess,
                        MessageType::RequestFailure,
                        MessageType::ChannelOpen,
                        MessageType::ChannelRequest,
                        MessageType::ChannelData,
                        MessageType::ChannelWindowAdjust,
                        MessageType::ChannelEof,
                        MessageType::ChannelClose,
                    ],
                )
                .into());
            }
        }

        Ok(ControlFlow::Continue(()))
    }
}

fn banner(
    request: &ChannelRequest<'_>,
    client_identity: &[u8],
    post_quantum_kx: bool,
) -> Option<String> {
    if post_quantum_kx {
        return None;
    }

    let width = match &request.r#type {
        // A zero dimension means the client left it unspecified (RFC 4254 section 6.2)
        ChannelRequestType::PtyReq(pty) => match pty.cols {
            0 => 80,
            cols => Ord::max(40, cols as usize),
        },
        _ => return None,
    };

    let mut banner = String::with_capacity(PREFIX.len() + NO_PQ_WARNING.len());
    banner.push_str(PREFIX);
    let mut left = width.saturating_sub(PREFIX.len());
    for token in NO_PQ_WARNING.split(' ') {
        if token.len() + 1 >= left {
            banner.push_str("\r\n");
            banner.push_str(PREFIX);
            left = width.saturating_sub(PREFIX.len());
        }

        banner.push_str(token);
        banner.push(' ');
        left = left.saturating_sub(token.len() + 1);
    }

    banner.push_str("\r\n");
    let Some(version) = client_identity.strip_prefix(b"SSH-2.0-OpenSSH_") else {
        return Some(banner);
    };

    let Ok(version) = str::from_utf8(version) else {
        return Some(banner);
    };

    let Some((major, minor)) = version.split_once('.') else {
        return Some(banner);
    };

    let minor = match minor.split_once(|c: char| !c.is_ascii_digit()) {
        Some((minor, _)) => minor,
        None => minor,
    };

    let (Ok(major), Ok(minor)) = (u8::from_str(major), u8::from_str(minor)) else {
        return Some(banner);
    };

    if (major, minor) < (9, 9) {
        banner.push_str(PREFIX);
        banner.push_str(NO_PQ_WARNING_OPENSSH);
        banner.push_str("\r\n");
    }

    Some(banner)
}

const PREFIX: &str = "WARNING: ";
const NO_PQ_WARNING: &str = "the client negotiated a key exchange algorithm that is not post-quantum secure; your session may be decrypted by a cryptographically relevant quantum computer in the future";
const NO_PQ_WARNING_OPENSSH: &str =
    "consider upgrading your client version to OpenSSH 9.9 or newer";

#[cfg(test)]
mod tests {
    use std::{borrow::Cow, collections::BTreeMap};

    use proto::channels::PtyReq;

    use super::*;

    #[test]
    fn banner_at_80_columns() {
        let banner = banner(&pty_request(80), b"SSH-2.0-OpenSSH_10.0", false).unwrap();
        assert_eq!(
            banner,
            "WARNING: the client negotiated a key exchange algorithm that is not \r\n\
             WARNING: post-quantum secure; your session may be decrypted by a \r\n\
             WARNING: cryptographically relevant quantum computer in the future \r\n"
        );
        assert!(banner.lines().all(|line| line.len() <= 80));
    }

    #[test]
    fn banner_at_80_columns_with_openssh_warning() {
        let banner = banner(&pty_request(80), b"SSH-2.0-OpenSSH_9.8p1", false).unwrap();
        assert_eq!(
            banner,
            "WARNING: the client negotiated a key exchange algorithm that is not \r\n\
             WARNING: post-quantum secure; your session may be decrypted by a \r\n\
             WARNING: cryptographically relevant quantum computer in the future \r\n\
             WARNING: consider upgrading your client version to OpenSSH 9.9 or newer\r\n"
        );
        assert!(banner.lines().all(|line| line.len() <= 80));
    }

    fn pty_request(cols: u32) -> ChannelRequest<'static> {
        ChannelRequest {
            recipient_channel: 0,
            r#type: ChannelRequestType::PtyReq(PtyReq {
                term: Cow::Borrowed("xterm-256color"),
                cols,
                rows: 24,
                width_px: 0,
                height_px: 0,
                terminal_modes: BTreeMap::new(),
            }),
            want_reply: true,
        }
    }
}
