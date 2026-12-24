use core::{fmt, ops::Deref, time::Duration};
use std::{borrow::Cow, ffi::CStr, io, path::PathBuf, str};

use proto::{
    Disconnect, DisconnectReason, IncomingPacket, MessageType, ProtoError, WriteState,
    auth::{
        AuthorizedKey, KeyOptions, Method, ServiceAccept, ServiceRequest, SignatureData,
        UserAuthFailure, UserAuthPkOk, UserAuthRequest,
    },
    crypto::{CryptoError, CryptoProvider, Digest},
    named::{MethodName, PublicKeyAlgorithm, ServiceName},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::spawn_blocking,
    time::timeout,
};
use tracing::{debug, error, info, instrument, warn};

use crate::{Connection, Error, Reader, RootPolicy, penalty::PendingPenalty};

#[instrument(name = "authentication", skip(session_id, conn, penalty, store, provider), fields(addr = %conn.addr))]
pub(crate) async fn authenticate<T: AsyncRead + AsyncWrite + Unpin>(
    session_id: &Digest,
    conn: &mut Connection<T>,
    penalty: &mut PendingPenalty<'_>,
    store: &dyn UserStore,
    root_policy: RootPolicy,
    provider: &dyn CryptoProvider,
) -> anyhow::Result<Authenticated> {
    let mut state = AuthenticationState::default();
    let future = async {
        loop {
            let packet = Reader::new(&mut conn.stream, &mut conn.read)
                .receive()
                .await?;
            let handled = state
                .handle(
                    packet,
                    session_id,
                    &mut conn.write,
                    penalty,
                    store,
                    root_policy,
                    provider,
                )
                .await;

            match (handled, conn.flush().await) {
                (Ok(AuthenticationState::Complete(auth)), Ok(())) => return Ok(auth),
                (Ok(next), Ok(())) => state = next,
                (Err(error), _) | (_, Err(error)) => return Err(error),
            }
        }
    };

    let (error, disconnect) = match timeout(Duration::from_secs(60), future).await {
        Ok(Ok(auth)) => return Ok(auth),
        Ok(Err(error)) => {
            let disconnect = match &error {
                Error::Auth(AuthError::TooManyAttempts) => Disconnect {
                    reason_code: DisconnectReason::ByApplication,
                    description: "too many authentication attempts",
                },
                Error::InvalidState(description) => Disconnect {
                    reason_code: DisconnectReason::ByApplication,
                    description,
                },
                Error::InvalidUsername => Disconnect {
                    reason_code: DisconnectReason::IllegalUserName,
                    description: "invalid username",
                },
                Error::Proto(ProtoError::ServiceNotAvailable(description)) => Disconnect {
                    reason_code: DisconnectReason::ServiceNotAvailable,
                    description,
                },
                _ => Disconnect {
                    reason_code: DisconnectReason::ByApplication,
                    description: "authentication failed",
                },
            };

            (error, disconnect)
        }
        Err(_) => {
            penalty.timed_out();
            (
                Error::Io(io::Error::from(io::ErrorKind::TimedOut)),
                Disconnect {
                    reason_code: DisconnectReason::ByApplication,
                    description: "authentication timed out",
                },
            )
        }
    };

    conn.write.encode(&disconnect)?;
    let _ = timeout(Duration::from_secs(1), conn.flush()).await;
    Err(error.into())
}

#[derive(Default)]
enum AuthenticationState {
    #[default]
    AwaitServiceRequest,
    AwaitAuthRequest {
        cached: Option<CachedUser>,
        attempts: u8,
    },
    Complete(Authenticated),
}

impl AuthenticationState {
    #[expect(clippy::too_many_arguments)]
    pub(crate) async fn handle(
        self,
        packet: IncomingPacket<'_>,
        session_id: &Digest,
        write: &mut WriteState,
        penalty: &mut PendingPenalty<'_>,
        store: &dyn UserStore,
        root_policy: RootPolicy,
        provider: &dyn CryptoProvider,
    ) -> Result<Self, Error> {
        match (self, packet.message_type) {
            (state, MessageType::Ignore | MessageType::Debug) => Ok(state),
            (_, MessageType::Disconnect) => Err(AuthError::Canceled.into()),
            (Self::AwaitServiceRequest, MessageType::ServiceRequest) => {
                match ServiceRequest::try_from(packet)?.service_name {
                    ServiceName::UserAuth => {
                        write.encode(&ServiceAccept {
                            service_name: ServiceName::UserAuth,
                        })?;
                        Ok(Self::AwaitAuthRequest {
                            cached: None,
                            attempts: 6,
                        })
                    }
                    service_name => {
                        error!(?service_name, "unsupported service requested");
                        Err(ProtoError::ServiceNotAvailable(
                            "only user authentication service is supported",
                        )
                        .into())
                    }
                }
            }
            (
                Self::AwaitAuthRequest {
                    mut cached,
                    mut attempts,
                },
                MessageType::UserAuthRequest,
            ) => {
                penalty.attempted();
                attempts -= 1;
                if attempts == 0 {
                    error!("too many authentication attempts");
                    return Err(AuthError::TooManyAttempts.into());
                }

                let user_auth_request = UserAuthRequest::try_from(packet)?;
                debug!(?user_auth_request, "received user auth request");
                if user_auth_request.service_name != ServiceName::Connection {
                    // Like OpenSSH, treat requests for other services as coming from an invalid
                    // user
                    penalty.invalid_user();
                    error!(
                        service_name = ?user_auth_request.service_name,
                        "unsupported service requested"
                    );

                    return Err(ProtoError::ServiceNotAvailable(
                        "only connection service is supported",
                    )
                    .into());
                }

                let Method::PublicKey(public_key) = user_auth_request.method else {
                    warn!(
                        method = ?user_auth_request.method,
                        "unsupported authentication method requested"
                    );
                    send_auth_failed(write)?;
                    return Ok(Self::AwaitAuthRequest { cached, attempts });
                };

                let user = match &mut cached {
                    Some(user) if &*user.data.name == user_auth_request.user_name => user,
                    _ => {
                        let Ok(name) = Username::try_from(user_auth_request.user_name.to_owned())
                        else {
                            penalty.invalid_user();
                            send_auth_failed(write)?;
                            return Ok(Self::AwaitAuthRequest { cached, attempts });
                        };

                        cached.insert(match store.lookup(name.clone(), root_policy) {
                            Some(user) => {
                                let keys = store.keys(&user, provider);
                                CachedUser { data: user, keys }
                            }
                            // To signature be still checked against `fake_key()` below
                            None => {
                                penalty.invalid_user();
                                CachedUser::fake(name)
                            }
                        })
                    }
                };

                let authorized_key = user.keys.iter().find(|key| key.matches(&public_key));
                let (sig, authorized_key) = match (public_key.signature, authorized_key) {
                    // Signature, authorized key => verify signature
                    (Some(sig), Some(key)) if &sig.algorithm == key.algorithm() => {
                        (sig, key.clone())
                    }
                    // Signature, no authorized key => verify signature against fake key
                    (Some(sig), None) => (
                        sig,
                        match fake_key(&public_key.algorithm, provider) {
                            Ok(key) => key,
                            Err(_) => {
                                warn!(algorithm = ?public_key.algorithm, "unsupported public key algorithm");
                                send_auth_failed(write)?;
                                return Ok(Self::AwaitAuthRequest { cached, attempts });
                            }
                        },
                    ),
                    // Signature, authorized key but mismatched algorithms => fail authentication
                    // without verifying signature
                    (Some(_), Some(_)) => {
                        warn!(
                            algorithm = ?public_key.algorithm,
                            "mismatched signature algorithm in authentication request"
                        );
                        send_auth_failed(write)?;
                        return Ok(Self::AwaitAuthRequest { cached, attempts });
                    }
                    // No signature, authorized key => send pk-ok and wait for signature
                    (None, Some(_)) => {
                        let pk_ok = UserAuthPkOk {
                            algorithm: public_key.algorithm.to_owned(),
                            key_blob: Cow::Owned(public_key.key_blob.to_vec()),
                        };
                        debug!(ok = ?pk_ok, "sending pk-ok for user");
                        write.encode(&pk_ok)?;
                        return Ok(Self::AwaitAuthRequest { cached, attempts });
                    }
                    // No signature, no authorized key => fail authentication
                    (None, None) => {
                        send_auth_failed(write)?;
                        return Ok(Self::AwaitAuthRequest { cached, attempts });
                    }
                };

                let message = SignatureData {
                    session_id: session_id.as_ref(),
                    user_name: &user.data.name,
                    service_name: user_auth_request.service_name,
                    algorithm: public_key.algorithm,
                    public_key: public_key.key_blob,
                }
                .encode();

                let signature = match sig.encode() {
                    Ok(signature) => signature,
                    Err(error) => {
                        debug!(%error, "failed to encode signature");
                        send_auth_failed(write)?;
                        return Ok(Self::AwaitAuthRequest { cached, attempts });
                    }
                };

                let options = authorized_key.options.clone();
                match spawn_blocking(move || authorized_key.verify(message, signature)).await {
                    Ok(Ok(())) => {
                        let Some(user) = cached else {
                            return Err(ProtoError::Unreachable("must have cached user").into());
                        };
                        info!(user = %user.data.name, "authentication successful");

                        write.encode(&MessageType::UserAuthSuccess)?;
                        Ok(Self::Complete(Authenticated {
                            user: user.data,
                            options,
                        }))
                    }
                    Err(error) if error.is_panic() => {
                        error!("signature verification panicked");
                        penalty.crashed();
                        send_auth_failed(write)?;
                        Ok(Self::AwaitAuthRequest { cached, attempts })
                    }
                    _ => {
                        send_auth_failed(write)?;
                        Ok(Self::AwaitAuthRequest { cached, attempts })
                    }
                }
            }
            (_, _) => {
                error!(
                    message_type = ?packet.message_type,
                    "unexpected packet received during authentication"
                );
                Err(Error::InvalidState(
                    "unexpected packet received during authentication",
                ))
            }
        }
    }
}

/// Build a fake key for the given `algorithm` to mitigate timing attacks
///
/// We want to execute a signature verification even when the user does not have a matching
/// authorized key, so we build a fake key for the requested algorithm and verify the
/// signature against it. This ensures that the response time is consistent regardless of
/// whether the user has a matching authorized key.
fn fake_key(
    algorithm: &PublicKeyAlgorithm<'_>,
    provider: &dyn CryptoProvider,
) -> Result<AuthorizedKey, CryptoError> {
    AuthorizedKey::from_str(
        match algorithm {
            PublicKeyAlgorithm::EcdsaSha2Nistp256 => "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBE4MlZd759Tv7GElTKPf1D0FCmDWB9LEkkWyaP3E8T0H/fKyFnA0e0yBm/XpkG9erfxrcgMkAu1CM3e19g9bZWg=",
            PublicKeyAlgorithm::EcdsaSha2Nistp384 => "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBH1hdA8Cjq27F0/hElvtPxR2iHDUOgFsw9b1A8r3pnR0pQkTSdNEMIoJxaKOo4HzUyQ+0qbpSX4UtwycNy8WYsNLH7dHr50nqKdW4oJ/i5oFoGHLi914XR6PewEMP93GMQ==",
            PublicKeyAlgorithm::Ed25519 => "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDX+GNCeikghR3A2bLB0KmlovqxdC+BUHAfYhYGcUJxA",
            _ => return Err(CryptoError::UnknownAlgorithm),
        },
        provider,
    )
    .ok_or(CryptoError::KeyRejected)
}

/// Encode a `SSH_MSG_USERAUTH_FAILURE` message
fn send_auth_failed(write: &mut WriteState) -> Result<(), ProtoError> {
    write.encode(&UserAuthFailure {
        can_continue: SUPPORTED_METHODS,
        partial_success: false,
    })
}

/// User store that only contains a single user
pub(crate) struct SingleUser(pub(crate) CachedUser);

impl SingleUser {
    #[cfg(test)]
    pub(crate) fn with_keys(data: User, keys: Vec<AuthorizedKey>) -> Self {
        Self(CachedUser { data, keys })
    }
}

impl UserStore for SingleUser {
    fn lookup(&self, name: Username, _: RootPolicy) -> Option<User> {
        match self.0.data.name == name {
            true => Some(self.0.data.clone()),
            false => {
                warn!(
                    requested = %name,
                    authorized = %self.0.data.name,
                    "requested user does not match authorized user",
                );
                None
            }
        }
    }

    fn keys(&self, _: &User, _: &dyn CryptoProvider) -> Vec<AuthorizedKey> {
        self.0.keys.clone()
    }

    fn drop_privileges(&self) -> bool {
        false
    }
}

/// A user store resolves a username to a `User` type containing data used for authentication
pub trait UserStore: Send + Sync + 'static {
    /// Lookup a user by name, returning `None` if the user does not exist or cannot be retrieved
    fn lookup(&self, name: Username, root_policy: RootPolicy) -> Option<User>;

    /// Lookup the authorized keys for a user
    fn keys(&self, user: &User, provider: &dyn CryptoProvider) -> Vec<AuthorizedKey>;

    /// Whether the user store should set the UID of the process to the authenticated user
    fn drop_privileges(&self) -> bool;
}

pub(crate) struct CachedUser {
    pub(crate) data: User,
    pub(crate) keys: Vec<AuthorizedKey>,
}

impl CachedUser {
    /// fake user with empty key
    #[cfg(unix)]
    fn fake(name: Username) -> Self {
        Self {
            data: User {
                name,
                id: u32::MAX,
                gid: u32::MAX,
                home_dir: PathBuf::from("/var/empty"),
                shell: PathBuf::from("/bin/sh"),
            },
            keys: Vec::new(),
        }
    }
}

/// A successfully authenticated user, together with the options on the key they authenticated with
pub(crate) struct Authenticated {
    /// The authenticated user
    pub(crate) user: User,
    /// Options from the `authorized_keys` entry that matched
    pub(crate) options: KeyOptions,
}

/// User data as retrieved from the system database
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct User {
    /// The user's name
    pub name: Username,
    /// The user's UID
    pub id: u32,
    /// The user's GID
    pub gid: u32,
    /// The user's home directory
    pub home_dir: PathBuf,
    /// The user's shell
    pub shell: PathBuf,
}

impl User {
    /// Is unknown user returned by `UserLookup::resolve()`
    #[cfg(unix)]
    pub(crate) fn is_unknown(&self) -> bool {
        self.id == u32::MAX || self.gid == u32::MAX
    }
}

/// A validated username
///
/// Must be valid UTF-8 without any ASCII control characters or slashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Username(String);

impl Username {
    pub(crate) fn nobody() -> Self {
        Self("nobody".to_owned())
    }
}

impl TryFrom<&CStr> for Username {
    type Error = Error;

    fn try_from(value: &CStr) -> Result<Self, Self::Error> {
        let Ok(name) = value.to_str() else {
            return Err(Error::InvalidUsername);
        };

        Self::try_from(name.to_owned())
    }
}

impl TryFrom<String> for Username {
    type Error = Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.chars().any(|c| c.is_control() || c == '/') {
            true => Err(Error::InvalidUsername),
            false => Ok(Self(value)),
        }
    }
}

impl Deref for Username {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for Username {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Errors that can occur during authentication
#[derive(Debug, Error)]
pub enum AuthError {
    /// The client canceled the authentication process
    #[error("canceled by the client")]
    Canceled,
    /// Too many authentication attempts for a single connection
    #[error("too many authentication attempts")]
    TooManyAttempts,
}

const SUPPORTED_METHODS: &[MethodName<'_>] = &[MethodName::PublicKey];

#[cfg(test)]
mod tests {
    use core::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use proto::{
        Encode, ReadState,
        crypto::{
            Hash, KeyExchange, KeySourceSide, OpeningKey, SealingKey, SecureRandom, SigningKey,
            SupportedAlgorithms, VerifyingKey,
        },
        named::KeyExchangeAlgorithm,
    };
    use tokio::io::{AsyncWriteExt, duplex};

    use super::*;
    use crate::{
        DEFAULT_PROVIDER,
        penalty::{Penalties, Penalty},
    };

    #[test]
    fn parse_fake_keys() {
        fake_key(&PublicKeyAlgorithm::EcdsaSha2Nistp256, DEFAULT_PROVIDER).unwrap();
        fake_key(&PublicKeyAlgorithm::EcdsaSha2Nistp384, DEFAULT_PROVIDER).unwrap();
        fake_key(&PublicKeyAlgorithm::Ed25519, DEFAULT_PROVIDER).unwrap();
    }

    #[tokio::test]
    async fn no_attempt() {
        assert_eq!(
            penalty(&[service_request()], DEFAULT_PROVIDER).await,
            Some(Penalty::NoAuth)
        );
    }

    #[tokio::test]
    async fn failed_attempt() {
        let messages = [
            service_request(),
            auth_request(USER, "ssh-connection", None),
        ];
        assert_eq!(
            penalty(&messages, DEFAULT_PROVIDER).await,
            Some(Penalty::AuthFail)
        );
    }

    #[tokio::test]
    async fn unknown_user() {
        let messages = [
            service_request(),
            auth_request("unknown", "ssh-connection", None),
        ];
        assert_eq!(
            penalty(&messages, DEFAULT_PROVIDER).await,
            Some(Penalty::InvalidUser)
        );
    }

    #[tokio::test]
    async fn invalid_user_name() {
        let messages = [
            service_request(),
            auth_request("invalid/name", "ssh-connection", None),
        ];
        assert_eq!(
            penalty(&messages, DEFAULT_PROVIDER).await,
            Some(Penalty::InvalidUser)
        );
    }

    /// Like OpenSSH, requests for services other than `ssh-connection` count as an invalid user
    #[tokio::test]
    async fn unsupported_service() {
        let messages = [service_request(), auth_request(USER, "ssh-other", None)];
        assert_eq!(
            penalty(&messages, DEFAULT_PROVIDER).await,
            Some(Penalty::InvalidUser)
        );
    }

    /// A panic while verifying a signature is penalized as a crash
    #[tokio::test]
    async fn verify_panic() {
        let messages = [
            service_request(),
            auth_request(USER, "ssh-connection", Some(&[0; 64])),
        ];
        assert_eq!(
            penalty(&messages, &PanicOnVerify).await,
            Some(Penalty::Crash)
        );
    }

    /// Authenticate a client that sends `messages` and then closes the connection
    ///
    /// Returns the penalty for the connection at the end of authentication. The only user is
    /// [`USER`], with [`KEY`] as its authorized key.
    async fn penalty(
        messages: &[Vec<u8>],
        provider: &'static dyn CryptoProvider,
    ) -> Option<Penalty> {
        let user = User {
            name: Username::try_from(USER.to_owned()).unwrap(),
            id: 1000,
            gid: 1000,
            home_dir: PathBuf::from("/var/empty"),
            shell: PathBuf::from("/bin/sh"),
        };
        let key = AuthorizedKey::from_str(KEY, provider).unwrap();
        let store = SingleUser::with_keys(user, vec![key]);

        let mut client = WriteState::new(provider.secure_random());
        for message in messages {
            client.encode(&Raw(message)).unwrap();
        }

        let (mut stream, server) = duplex(65_536);
        stream.write_all(client.buffered()).await.unwrap();
        stream.shutdown().await.unwrap();

        let mut conn = Connection {
            stream: server,
            addr: SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 22)),
            read: ReadState::default(),
            write: WriteState::new(provider.secure_random()),
        };

        let penalties = Penalties::default();
        let mut penalty = penalties.pending(conn.addr.ip());
        let session_id = Digest::new(&[0; 32]);
        let result = authenticate(
            &session_id,
            &mut conn,
            &mut penalty,
            &store,
            RootPolicy::Deny,
            provider,
        )
        .await;
        assert!(result.is_err());
        penalty.reason()
    }

    fn service_request() -> Vec<u8> {
        let mut buf = vec![u8::from(MessageType::ServiceRequest)];
        b"ssh-userauth"[..].encode(&mut buf);
        buf
    }

    /// Build a `publickey` authentication request for [`KEY`]
    fn auth_request(user: &str, service: &str, signature: Option<&[u8]>) -> Vec<u8> {
        let mut buf = vec![u8::from(MessageType::UserAuthRequest)];
        user.as_bytes().encode(&mut buf);
        service.as_bytes().encode(&mut buf);
        b"publickey"[..].encode(&mut buf);
        buf.push(u8::from(signature.is_some()));
        b"ssh-ed25519"[..].encode(&mut buf);
        let blob = data_encoding::BASE64.decode(KEY.split(' ').nth(1).unwrap().as_bytes());
        blob.unwrap().encode(&mut buf);
        if let Some(signature) = signature {
            let mut encoded = Vec::new();
            b"ssh-ed25519"[..].encode(&mut encoded);
            signature.encode(&mut encoded);
            encoded.encode(&mut buf);
        }
        buf
    }

    /// A message payload that is already encoded
    #[derive(Debug)]
    struct Raw<'a>(&'a [u8]);

    impl Encode for Raw<'_> {
        fn encode(&self, buf: &mut Vec<u8>) {
            buf.extend_from_slice(self.0);
        }
    }

    /// Provider that panics when verifying a signature
    struct PanicOnVerify;

    impl CryptoProvider for PanicOnVerify {
        fn generate_signing_key(
            &self,
            algorithm: &PublicKeyAlgorithm<'_>,
        ) -> Result<(Box<dyn SigningKey>, Vec<u8>), CryptoError> {
            DEFAULT_PROVIDER.generate_signing_key(algorithm)
        }

        fn signing_key_from_pkcs8(&self, pkcs8: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
            DEFAULT_PROVIDER.signing_key_from_pkcs8(pkcs8)
        }

        fn verifying_key(
            &self,
            _: &[u8],
            _: &PublicKeyAlgorithm<'_>,
        ) -> Result<Arc<dyn VerifyingKey>, CryptoError> {
            Ok(Arc::new(Self))
        }

        fn opening_key(
            &self,
            counter: u64,
            source: &KeySourceSide,
        ) -> Result<Box<dyn OpeningKey>, CryptoError> {
            DEFAULT_PROVIDER.opening_key(counter, source)
        }

        fn sealing_key(
            &self,
            counter: u64,
            source: &KeySourceSide,
        ) -> Result<Box<dyn SealingKey>, CryptoError> {
            DEFAULT_PROVIDER.sealing_key(counter, source)
        }

        fn key_exchange(
            &self,
            algorithm: &KeyExchangeAlgorithm<'_>,
        ) -> Result<&'static dyn KeyExchange, CryptoError> {
            DEFAULT_PROVIDER.key_exchange(algorithm)
        }

        fn hash(
            &self,
            algorithm: &KeyExchangeAlgorithm<'_>,
        ) -> Result<&'static dyn Hash, CryptoError> {
            DEFAULT_PROVIDER.hash(algorithm)
        }

        fn supported_algorithms(&self) -> SupportedAlgorithms {
            DEFAULT_PROVIDER.supported_algorithms()
        }

        fn secure_random(&self) -> &'static dyn SecureRandom {
            DEFAULT_PROVIDER.secure_random()
        }
    }

    impl VerifyingKey for PanicOnVerify {
        fn verify(&self, _: &[u8], _: &[u8]) -> Result<(), CryptoError> {
            panic!("signature verification failed unexpectedly");
        }
    }

    const USER: &str = "oxish";
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDX+GNCeikghR3A2bLB0KmlovqxdC+BUHAfYhYGcUJxA";
}
