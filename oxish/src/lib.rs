//! OxiSH: a modern, memory-safe SSH server implementation

#![warn(missing_docs)]

use core::{
    fmt, future,
    net::SocketAddr,
    pin::{Pin, pin},
    str::FromStr,
    task::{Context, Poll},
};
use std::{io, str, task::ready};

use anyhow::Context as _;
/// Default cryptography provider, as determined based on the enabled features
#[cfg(any(feature = "aws-lc", feature = "aws-lc-fips"))]
pub use aws_lc::DEFAULT_PROVIDER;
/// Default cryptography provider, as determined based on the enabled features
#[cfg(all(
    feature = "graviola",
    not(feature = "aws-lc"),
    not(feature = "aws-lc-fips")
))]
pub use graviola::DEFAULT_PROVIDER;
use proto::{
    Completion, Decode, Decoded, Encode, HostKeys, Identification, IdentificationError, Ignore,
    IncomingPacket, PROTOCOL, PacketHeader, ProtoError, ReadState, ServerHostKey, SessionHostKey,
    WriteState,
    auth::KeyOptions,
    crypto::{CryptoError, CryptoProvider, Digest, HandshakeBuffer, KeyLengths, KeySourceSide},
    key_exchange::{
        Established, Identities, InitialKeyExchangeState, KeyExchangeOutput, StrictKeyExchange,
    },
    named::EncryptionAlgorithm,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, trace, warn};
#[cfg(all(
    not(feature = "aws-lc"),
    not(feature = "aws-lc-fips"),
    not(feature = "graviola")
))]
compile_error!("no crypto providers enabled -- enable at least one to fix this error");

mod authentication;
pub use authentication::{AuthError, User, UserStore, Username};
mod session;
pub use session::Session;
mod penalty;
mod server;
pub use server::{Config, RootPolicy, Server};
#[cfg(unix)]
mod unix;
pub use platform::{DefaultStore, resume};
#[cfg(unix)]
use unix as platform;

#[cfg(test)]
mod tests;

/// Core connection state and logic for an SSH session
struct Connection<T> {
    stream: T,
    addr: SocketAddr,
    read: ReadState,
    write: WriteState,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Connection<T> {
    /// Perform the SSH handshake and key exchange, returning the session ID
    async fn exchange_keys<'h>(
        &mut self,
        host_keys: &'h HostKeys,
        provider: &dyn CryptoProvider,
    ) -> anyhow::Result<KeyExchangeOutput<'h>> {
        let (exchange, identities) = self.identify().await.context("identification failed")?;

        // Drive the key exchange to completion, one packet at a time.
        let mut kx = InitialKeyExchangeState::new(exchange, identities, host_keys);
        loop {
            let packet = Reader::new(&mut self.stream, &mut self.read)
                .receive()
                .await?;
            let Some(output) = kx.handle(packet, &mut self.write, provider)? else {
                self.flush().await?;
                continue;
            };

            let Established {
                update,
                output,
                ext_info,
            } = output;
            update.apply(&mut self.write, &mut self.read)?;

            // Extension info and the closing `SSH_MSG_IGNORE` are sent under the new keys.
            if let Some(ext_info) = &ext_info {
                self.write.encode(ext_info)?;
            }

            self.write.encode(&Ignore::default())?;
            self.flush().await?;
            return Ok(output);
        }
    }

    async fn identify(&mut self) -> Result<(HandshakeBuffer, Identities), Error> {
        let mut reader = Reader::new(&mut self.stream, &mut self.read);
        let (buf, Decoded { value: ident, next }) = loop {
            let bytes = reader.buffer().await?;
            match Identification::decode(bytes) {
                Ok(Completion::Complete(decoded)) => break (bytes, decoded),
                Ok(Completion::Incomplete(_length)) => continue,
                Err(error) => return Err(error.into()),
            }
        };

        debug!(?ident, "received identification");
        if ident.protocol != PROTOCOL {
            warn!(?ident, "unsupported protocol version");
            return Err(ProtoError::from(IdentificationError::UnsupportedVersion(
                ident.protocol.to_owned(),
            ))
            .into());
        }

        let mut identities = Identities {
            client: Vec::new(),
            server: Vec::new(),
        };

        let mut exchange = HandshakeBuffer::default();
        let rest = next.len();
        let v_c_len = buf.len() - rest - 2;
        if let Some(v_c) = buf.get(..v_c_len) {
            exchange.prefixed(v_c);
            identities.client = v_c.to_vec();
        }

        let last_length = buf.len() - rest;
        self.read.set_last_length(last_length);

        let ident = Identification {
            protocol: PROTOCOL,
            software: SOFTWARE,
            comments: "",
        };

        let server_ident_bytes = self.write.encoded(&ident);
        if let Err(error) = self.stream.write_all(server_ident_bytes).await {
            warn!(%error, "failed to send version exchange");
            return Err(error.into());
        }

        let v_s_len = server_ident_bytes.len() - 2;
        if let Some(v_s) = server_ident_bytes.get(..v_s_len) {
            exchange.prefixed(v_s);
            identities.server = v_s.to_vec();
        }

        // The ident was written to the stream directly, so drop it from the outgoing buffer
        self.write.clear();
        Ok((exchange, identities))
    }

    async fn flush(&mut self) -> Result<(), Error> {
        future::poll_fn(|cx| {
            while !self.write.buffered().is_empty() {
                self.write.written(ready!(
                    Pin::new(&mut self.stream).poll_write(cx, self.write.buffered())
                ))?;
            }

            Pin::new(&mut self.stream)
                .poll_flush(cx)
                .map_err(Error::from)
        })
        .await
    }
}

/// The state needed to resume an authenticated connection in a session process
struct SessionState<H> {
    addr: SocketAddr,
    host_key: H,
    identities: Identities,
    post_quantum_kx: bool,
    strict_kx: Option<StrictKeyExchange>,
    session_id: Digest,
    read: SideState,
    write: SideState,
    /// Residual inbound bytes already drained from the socket (pipelined packets)
    read_buf: Vec<u8>,
    options: KeyOptions,
}

impl Encode for SessionState<ServerHostKey<'_>> {
    fn encode(&self, buf: &mut Vec<u8>) {
        let Self {
            addr,
            host_key,
            identities,
            post_quantum_kx,
            strict_kx,
            session_id,
            read,
            write,
            read_buf,
            options,
        } = self;

        addr.to_string().as_bytes().encode(buf);
        host_key.encode(buf);
        identities.encode(buf);
        post_quantum_kx.encode(buf);
        strict_kx.encode(buf);
        session_id.as_ref().encode(buf);
        read.encode(buf);
        write.encode(buf);
        read_buf.encode(buf);
        options.encode(buf);
    }
}

impl SessionState<SessionHostKey> {
    fn decode<'a>(
        bytes: &'a [u8],
        provider: &dyn CryptoProvider,
    ) -> Result<Decoded<'a, Self>, ProtoError> {
        let Decoded { value: addr, next } = <&[u8]>::decode(bytes)?;
        let Ok(addr) = str::from_utf8(addr) else {
            return Err(ProtoError::InvalidPacket("invalid UTF-8 in peer address"));
        };

        let Ok(addr) = SocketAddr::from_str(addr) else {
            return Err(ProtoError::InvalidPacket("invalid peer address"));
        };

        let Decoded {
            value: host_key,
            next,
        } = SessionHostKey::decode(next, provider)?;

        let Decoded {
            value: identities,
            next,
        } = Identities::decode(next)?;

        let Decoded {
            value: post_quantum_kx,
            next,
        } = bool::decode(next)?;

        let Decoded {
            value: strict_kx,
            next,
        } = Option::<StrictKeyExchange>::decode(next)?;

        let Decoded {
            value: session_id,
            next,
        } = <&[u8]>::decode(next)?;

        let Decoded { value: read, next } = SideState::decode(next)?;
        let Decoded { value: write, next } = SideState::decode(next)?;
        let Decoded {
            value: read_buf,
            next,
        } = <&[u8]>::decode(next)?;

        let Decoded {
            value: options,
            next,
        } = KeyOptions::decode(next)?;

        Ok(Decoded {
            value: Self {
                addr,
                host_key,
                identities,
                post_quantum_kx,
                strict_kx,
                session_id: Digest::new(session_id),
                read,
                write,
                read_buf: read_buf.to_vec(),
                options,
            },
            next,
        })
    }
}

impl<H> fmt::Debug for SessionState<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("addr", &self.addr)
            .field("read", &self.read)
            .field("write", &self.write)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct SideState {
    source: KeySourceSide,
    counter: u64,
    seq: u32,
}

impl Encode for SideState {
    fn encode(&self, buf: &mut Vec<u8>) {
        let Self {
            source:
                KeySourceSide {
                    algorithm,
                    encryption_key,
                    initial_iv,
                },
            counter,
            seq,
        } = self;

        algorithm.encode(buf);
        encryption_key.encode(buf);
        initial_iv.encode(buf);
        counter.encode(buf);
        seq.encode(buf);
    }
}

impl Decode<'_> for SideState {
    fn decode(bytes: &[u8]) -> Result<Decoded<'_, Self>, ProtoError> {
        let Decoded {
            value: algorithm,
            next,
        } = EncryptionAlgorithm::decode(bytes)?;

        let Some(KeyLengths { key_len, iv_len }) = algorithm.lengths() else {
            return Err(ProtoError::InvalidPacket(
                "unsupported encryption algorithm",
            ));
        };

        let Decoded {
            value: encryption_key,
            next,
        } = <&[u8]>::decode(next)?;
        if encryption_key.len() != key_len {
            return Err(ProtoError::InvalidPacket("invalid encryption key length"));
        }

        let Decoded {
            value: initial_iv,
            next,
        } = <&[u8]>::decode(next)?;
        if initial_iv.len() != iv_len {
            return Err(ProtoError::InvalidPacket("invalid IV length"));
        }

        let Decoded {
            value: counter,
            next,
        } = u64::decode(next)?;

        let Decoded { value: seq, next } = u32::decode(next)?;

        Ok(Decoded {
            value: Self {
                source: KeySourceSide {
                    algorithm: algorithm.to_owned(),
                    initial_iv: initial_iv.to_owned(),
                    encryption_key: encryption_key.to_owned(),
                },
                counter,
                seq,
            },
            next,
        })
    }
}

struct Reader<'a, T: AsyncRead + Unpin> {
    stream: &'a mut T,
    state: &'a mut ReadState,
}

impl<'a, T: AsyncRead + Unpin> Reader<'a, T> {
    fn new(stream: &'a mut T, state: &'a mut ReadState) -> Self {
        Self { stream, state }
    }

    /// Receive the next packet from the stream
    async fn receive(mut self) -> Result<IncomingPacket<'a>, Error> {
        let header = future::poll_fn(|cx| self.poll_header(cx)).await?;
        Ok(self.state.decode(header)?)
    }

    /// Read from the stream until a complete packet has been buffered
    ///
    /// Yields the packet's [`PacketHeader`] for use with [`ReadState::decode()`];
    /// the packet itself stays in the read state's buffer. This leaves the caller free to borrow
    /// other state (like the connection's [`WriteState`]) alongside the decoded packet.
    fn poll_header(&mut self, cx: &mut Context<'_>) -> Poll<Result<PacketHeader, Error>> {
        loop {
            match self.state.decrypt() {
                Ok(Completion::Complete(header)) => return Poll::Ready(Ok(header)),
                Ok(Completion::Incomplete(_amount)) | Err(ProtoError::Incomplete(_amount)) => {
                    ready!(self.poll_buffer(cx))?;
                }
                Err(error) => return Poll::Ready(Err(error.into())),
            }
        }
    }

    /// Read more data from the stream into the read state's buffer, yielding the buffer
    async fn buffer(&mut self) -> Result<&[u8], Error> {
        future::poll_fn(|cx| self.poll_buffer(cx)).await?;
        Ok(&self.state.buf)
    }

    /// Read more data from the stream into the read state's buffer
    ///
    /// Yields the number of bytes read, or an error if the stream has reached EOF.
    fn poll_buffer(&mut self, cx: &mut Context<'_>) -> Poll<Result<usize, Error>> {
        // The `read_buf()` future holds no state of its own, so it is fine to create a new one
        // for every poll.
        let future = self.stream.read_buf(&mut self.state.buf);
        let pinned = pin!(future);
        let read = ready!(pinned.poll(cx))?;

        trace!(read, "read from stream");
        Poll::Ready(match read {
            0 => Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF",
            ))),
            _ => Ok(read),
        })
    }
}

/// Error type for SSH connections
#[derive(Debug, Error)]
pub enum Error {
    /// Authentication errors
    #[error("authentication error: {0}")]
    Auth(#[from] AuthError),
    /// Invalid state encountered during SSH session
    #[error("invalid state: {0}")]
    InvalidState(&'static str),
    /// Invalid username provided during authentication
    #[error("invalid user name")]
    InvalidUsername,
    /// I/O errors
    #[error("IO error: {0}")]
    Io(#[from] io::Error),
    /// Protocol errors
    #[error("proto: {0}")]
    Proto(#[from] ProtoError),
}

impl From<CryptoError> for Error {
    fn from(error: CryptoError) -> Self {
        Self::Proto(ProtoError::Crypto(error))
    }
}

const SOFTWARE: &str = concat!("OxiSH/", env!("CARGO_PKG_VERSION"));
