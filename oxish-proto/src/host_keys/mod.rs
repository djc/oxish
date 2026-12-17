use core::str::{self, FromStr};
use std::{fs, path::Path};

use tracing::warn;
use zeroize::Zeroizing;

use crate::{
    Decode, Decoded, Encode, ProtoError, PublicKeyAlgorithm,
    crypto::{CryptoError, CryptoProvider, SigningKey},
    key_exchange::{Negotiated, encode_mpint},
    named::Named,
};

/// The server's host keys, used to authenticate the key exchange
#[expect(clippy::type_complexity)]
pub struct HostKeys(Vec<(Zeroizing<Vec<u8>>, Box<dyn SigningKey>)>);

impl HostKeys {
    /// Create host keys from a list of OpenSSH-format private key files
    ///
    /// Files that cannot be read or parsed are skipped. Only supports
    /// unencrypted keys for now.
    pub fn from_files(
        paths: impl Iterator<Item = impl AsRef<Path>>,
        provider: &dyn CryptoProvider,
    ) -> Result<Self, ProtoError> {
        let mut keys = Vec::new();
        for path in paths {
            let path = path.as_ref();

            // FIXME avoid read_to_string() leaving key material in reallocated buffers
            let pem = match fs::read_to_string(path) {
                Ok(pem) => Zeroizing::new(pem),
                Err(error) => {
                    warn!(?path, %error, "skipping unreadable host key file");
                    continue;
                }
            };

            match OpenSshKeyV1::from_str(&pem) {
                Ok(openssh) => keys.extend(openssh.keys.iter().map(SshPrivateKey::to_pkcs8)),
                Err(error) => warn!(?path, %error, "skipping host key file with invalid format"),
            }
        }

        Self::new(keys.into_iter(), provider)
    }

    /// Create a new set of host keys from the given PKCS#8 private keys
    ///
    /// `pkcs8` must have more than 0 and less than 16 elements.
    pub fn new(
        pkcs8: impl Iterator<Item = Zeroizing<Vec<u8>>>,
        provider: &dyn CryptoProvider,
    ) -> Result<Self, ProtoError> {
        let mut keys = Vec::new();
        for pkcs8 in pkcs8 {
            let signing_key = provider.signing_key_from_pkcs8(&pkcs8)?;
            keys.push((pkcs8, signing_key));

            if keys.len() >= Self::MAX_KEYS {
                return Err(ProtoError::TooManyHostKeys);
            }
        }

        if keys.is_empty() {
            return Err(ProtoError::NoHostKeys);
        }

        Ok(Self(keys))
    }

    /// Select the host key matching the negotiated algorithm
    pub fn key<'a>(&'a self, negotiated: &Negotiated) -> Result<ServerHostKey<'a>, CryptoError> {
        let mut iter = self.0.iter();
        match iter.find(|(_, key)| key.algorithm() == negotiated.server_host_key) {
            Some((pkcs8, key)) => Ok(ServerHostKey {
                pkcs8,
                key: key.as_ref(),
            }),
            None => Err(CryptoError::UnknownAlgorithm),
        }
    }

    /// The public key algorithms of the held host keys
    pub fn algorithms(&self) -> impl Iterator<Item = PublicKeyAlgorithm<'static>> + '_ {
        self.0.iter().map(|(_, key)| key.algorithm())
    }

    /// The number of host keys
    #[expect(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    const MAX_KEYS: usize = 16;
}

/// A borrowed single host key, used to sign the key exchange output
pub struct ServerHostKey<'a> {
    pkcs8: &'a Zeroizing<Vec<u8>>,
    pub(crate) key: &'a dyn SigningKey,
}

impl Encode for ServerHostKey<'_> {
    fn encode(&self, buf: &mut Vec<u8>) {
        let Self { pkcs8, key: _ } = self;
        pkcs8.encode(buf);
    }
}

#[doc(hidden)] // for testing
impl<'a> From<(&'a Zeroizing<Vec<u8>>, &'a dyn SigningKey)> for ServerHostKey<'a> {
    fn from((pkcs8, key): (&'a Zeroizing<Vec<u8>>, &'a dyn SigningKey)) -> Self {
        Self { pkcs8, key }
    }
}

/// A single host key, used to sign rekeying exchanges
pub struct SessionHostKey(pub(crate) Box<dyn SigningKey>);

impl SessionHostKey {
    /// Create a new session host key from a borrowed server host key
    pub fn from_server(
        host_key: ServerHostKey<'_>,
        provider: &dyn CryptoProvider,
    ) -> Result<Self, ProtoError> {
        Ok(Self(provider.signing_key_from_pkcs8(host_key.pkcs8)?))
    }

    /// Decode a host key from encoded PKCS#8 bytes
    pub fn decode<'a>(
        buf: &'a [u8],
        provider: &dyn CryptoProvider,
    ) -> Result<Decoded<'a, Self>, ProtoError> {
        let Decoded { value: pkcs8, next } = <&[u8]>::decode(buf)?;
        Ok(Decoded {
            value: Self(provider.signing_key_from_pkcs8(pkcs8)?),
            next,
        })
    }

    /// The public key algorithm of this host key
    pub fn algorithm(&self) -> PublicKeyAlgorithm<'static> {
        self.0.algorithm()
    }
}

/// Private keys held in an unencrypted OpenSSH-format private key file
///
/// Only supports unencrypted keys for now.
pub struct OpenSshKeyV1 {
    keys: Vec<SshPrivateKey>,
}

impl OpenSshKeyV1 {
    /// Create an OpenSSH-format private key file holding the given keys
    ///
    /// Returns `None` if `keys` is empty, as the format requires at least one key.
    pub fn new(keys: impl IntoIterator<Item = SshPrivateKey>) -> Option<Self> {
        let keys = keys.into_iter().collect::<Vec<_>>();
        if keys.is_empty() {
            return None;
        }
        Some(Self { keys })
    }

    /// Encode as an SSH wire format
    pub fn to_bytes(
        &self,
        provider: &dyn CryptoProvider,
    ) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
        let mut check = [0; 4];
        provider.secure_random().fill(&mut check)?;

        let mut blob = Zeroizing::new(b"openssh-key-v1\0".to_vec());
        b"none".encode(&mut blob); // ciphername
        b"none".encode(&mut blob); // kdfname
        b"".encode(&mut blob); // kdfoptions
        (self.keys.len() as u32).encode(&mut blob);

        let mut private = Zeroizing::new(Vec::new());
        private.extend_from_slice(&check);
        private.extend_from_slice(&check);
        for key in &self.keys {
            let mut public = Vec::new();
            key.algorithm().name().as_bytes().encode(&mut public); // key type
            match key {
                SshPrivateKey::Ed25519(key) => key.public.encode(&mut public),
                SshPrivateKey::EcdsaSha2Nistp256(key) | SshPrivateKey::EcdsaSha2Nistp384(key) => {
                    key.curve.name().encode(&mut public); // curve identifier
                    key.public.encode(&mut public);
                }
                SshPrivateKey::MlDsa44Ed25519(key) => key.public.encode(&mut public),
                SshPrivateKey::MlDsa87P384(key) => {
                    SshMlDsa87P384Key::encode_public(&*key.public, &mut public)
                }
            }

            public.encode(&mut blob);
            key.encode(&mut private);
            b"".encode(&mut private); // comment
        }

        // Pad to the cipher block size (8 for "none", per OpenSSH's cipher.c)
        // with 1, 2, 3, ...
        for i in 1..=(8 - private.len() % 8) % 8 {
            private.push(i as u8);
        }
        private.encode(&mut blob);

        Ok(blob)
    }
}

/// Encode given SSH wire format data to private key file
pub fn pem_encode(label: &str, data: &[u8]) -> Zeroizing<String> {
    let base64 = Zeroizing::new(data_encoding::BASE64.encode(data));
    let mut pem = Zeroizing::new(format!("-----BEGIN {label}-----\n"));

    for line in base64.as_bytes().chunks(70) {
        pem.push_str(str::from_utf8(line).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem
}

// Format:
//
// 	byte[]	"openssh-key-v1"
// 	string	ciphername
// 	string	kdfname
// 	string	kdfoptions
// 	uint32	number of keys N
// 	string	publickey1
// 	string	publickey2
// 	...
// 	string	publickeyN
// 	string	encrypted, padded list of private keys
//
// Unencrypted private keys:
//
// 	uint32	checkint
// 	uint32	checkint
// 	byte[]	privatekey1
// 	string	comment1
// 	byte[]	privatekey2
// 	string	comment2
// 	...
// 	byte[]	privatekeyN
// 	string	commentN
// 	byte	1
// 	byte	2
// 	byte	3
// 	...
// 	byte	padlen % 255
impl FromStr for OpenSshKeyV1 {
    type Err = ProtoError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let mut lines = input.lines();
        if lines.next() != Some("-----BEGIN OPENSSH PRIVATE KEY-----") {
            return Err(ProtoError::InvalidHostKey("missing PEM header"));
        }

        let mut base64 = Zeroizing::new(String::new());
        let mut footer = false;
        for line in lines {
            if line == "-----END OPENSSH PRIVATE KEY-----" {
                footer = true;
                break;
            }

            base64.push_str(line);
        }

        if !footer {
            return Err(ProtoError::InvalidHostKey("missing PEM footer"));
        }

        let Ok(blob) = data_encoding::BASE64.decode(base64.as_bytes()) else {
            return Err(ProtoError::InvalidHostKey("invalid base64"));
        };

        let blob = Zeroizing::new(blob);
        let Some(next) = blob.strip_prefix(b"openssh-key-v1\0") else {
            return Err(ProtoError::InvalidHostKey("invalid magic"));
        };

        let Decoded {
            value: cipher,
            next,
        } = <&[u8]>::decode(next)?;
        let Decoded { value: kdf, next } = <&[u8]>::decode(next)?;
        let Decoded { next, .. } = <&[u8]>::decode(next)?;
        if cipher != b"none" || kdf != b"none" {
            return Err(ProtoError::InvalidHostKey(
                "encrypted keys are not supported",
            ));
        }

        let Decoded {
            value: key_count,
            next,
        } = u32::decode(next)?;
        if key_count == 0 {
            return Err(ProtoError::InvalidHostKey("no keys found"));
        }

        let mut next = next;
        for _ in 0..key_count {
            next = <&[u8]>::decode(next)?.next;
        }

        let Decoded {
            value: private,
            next,
        } = <&[u8]>::decode(next)?;
        if !next.is_empty() {
            return Err(ProtoError::InvalidHostKey(
                "trailing data after private key section",
            ));
        }

        let Decoded {
            value: check1,
            next,
        } = u32::decode(private)?;
        let Decoded {
            value: check2,
            next,
        } = u32::decode(next)?;
        if check1 != check2 {
            return Err(ProtoError::InvalidHostKey("check values do not match"));
        }

        let mut keys = Vec::with_capacity(key_count as usize);
        let mut next_key = next;
        for _ in 0..key_count {
            let Decoded { value, next } = SshPrivateKey::decode(next_key)?;
            keys.push(value);
            next_key = <&[u8]>::decode(next)?.next;
        }

        for (i, &byte) in next_key.iter().enumerate() {
            if byte != (i + 1) as u8 {
                return Err(ProtoError::InvalidHostKey("invalid padding"));
            }
        }

        Ok(Self { keys })
    }
}

/// A private key held in an OpenSSH-format private key file
#[non_exhaustive]
pub enum SshPrivateKey {
    /// An `ssh-ed25519` key
    Ed25519(SshEd25519Key),
    /// An `ecdsa-sha2-nistp256` key
    EcdsaSha2Nistp256(SshEcdsaKey),
    /// An `ecdsa-sha2-nistp384` key
    EcdsaSha2Nistp384(SshEcdsaKey),
    /// An `ssh-mldsa44-ed25519` key
    MlDsa44Ed25519(SshMlDsa44Ed25519Key),
    /// An `ssh-mldsa87-p384` key
    MlDsa87P384(SshMlDsa87P384Key),
}

impl SshPrivateKey {
    /// From PKCS#8 document
    pub fn from_pkcs8(pkcs8: &[u8], key: &dyn SigningKey) -> Result<Self, ProtoError> {
        match key.algorithm() {
            PublicKeyAlgorithm::Ed25519 => Ok(Self::Ed25519(SshEd25519Key::from_pkcs8(
                pkcs8,
                key.public_key(),
            )?)),
            algorithm @ (PublicKeyAlgorithm::EcdsaSha2Nistp256
            | PublicKeyAlgorithm::EcdsaSha2Nistp384) => {
                Self::ecdsa(SshEcdsaKey::from_pkcs8(pkcs8)?, &algorithm)
            }
            PublicKeyAlgorithm::MlDsa44Ed25519 => Ok(Self::MlDsa44Ed25519(
                SshMlDsa44Ed25519Key::from_pkcs8(pkcs8, key.public_key())?,
            )),
            PublicKeyAlgorithm::MlDsa87P384 => Ok(Self::MlDsa87P384(
                SshMlDsa87P384Key::from_pkcs8(pkcs8, key.public_key())?,
            )),
            PublicKeyAlgorithm::Unknown(_) => {
                Err(ProtoError::InvalidHostKey("unsupported key type"))
            }
        }
    }

    /// Wrap an ECDSA key in the variant for its curve, which must match `algorithm`
    fn ecdsa(key: SshEcdsaKey, algorithm: &PublicKeyAlgorithm<'_>) -> Result<Self, ProtoError> {
        if key.curve.algorithm() != *algorithm {
            return Err(ProtoError::InvalidHostKey(
                "ecdsa curve does not match key type",
            ));
        }

        Ok(match key.curve {
            EcdsaCurve::Nistp256 => Self::EcdsaSha2Nistp256(key),
            EcdsaCurve::Nistp384 => Self::EcdsaSha2Nistp384(key),
        })
    }

    fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Ed25519(key) => key.to_pkcs8(),
            Self::EcdsaSha2Nistp256(key) | Self::EcdsaSha2Nistp384(key) => key.to_pkcs8(),
            Self::MlDsa44Ed25519(key) => key.to_pkcs8(),
            Self::MlDsa87P384(key) => key.to_pkcs8(),
        }
    }

    fn algorithm(&self) -> PublicKeyAlgorithm<'static> {
        match self {
            Self::Ed25519(_) => PublicKeyAlgorithm::Ed25519,
            Self::EcdsaSha2Nistp256(_) => PublicKeyAlgorithm::EcdsaSha2Nistp256,
            Self::EcdsaSha2Nistp384(_) => PublicKeyAlgorithm::EcdsaSha2Nistp384,
            Self::MlDsa44Ed25519(_) => PublicKeyAlgorithm::MlDsa44Ed25519,
            Self::MlDsa87P384(_) => PublicKeyAlgorithm::MlDsa87P384,
        }
    }
}

impl Encode for SshPrivateKey {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.algorithm().name().as_bytes().encode(buf);
        match self {
            Self::Ed25519(key) => key.encode(buf),
            Self::EcdsaSha2Nistp256(key) | Self::EcdsaSha2Nistp384(key) => key.encode(buf),
            Self::MlDsa44Ed25519(key) => key.encode(buf),
            Self::MlDsa87P384(key) => key.encode(buf),
        }
    }
}

impl<'a> Decode<'a> for SshPrivateKey {
    fn decode(input: &'a [u8]) -> Result<Decoded<'a, Self>, ProtoError> {
        let Decoded {
            value: key_type,
            next,
        } = <&[u8]>::decode(input)?;
        let Ok(key_type) = str::from_utf8(key_type) else {
            return Err(ProtoError::InvalidHostKey("invalid key type"));
        };

        match PublicKeyAlgorithm::typed(key_type) {
            PublicKeyAlgorithm::Ed25519 => {
                let Decoded { value, next } = SshEd25519Key::decode(next)?;
                Ok(Decoded {
                    value: Self::Ed25519(value),
                    next,
                })
            }
            algorithm @ (PublicKeyAlgorithm::EcdsaSha2Nistp256
            | PublicKeyAlgorithm::EcdsaSha2Nistp384) => {
                let Decoded { value, next } = SshEcdsaKey::decode(next)?;
                Ok(Decoded {
                    value: Self::ecdsa(value, &algorithm)?,
                    next,
                })
            }
            PublicKeyAlgorithm::MlDsa44Ed25519 => {
                let Decoded { value, next } = SshMlDsa44Ed25519Key::decode(next)?;
                Ok(Decoded {
                    value: Self::MlDsa44Ed25519(value),
                    next,
                })
            }
            PublicKeyAlgorithm::MlDsa87P384 => {
                let Decoded { value, next } = SshMlDsa87P384Key::decode(next)?;
                Ok(Decoded {
                    value: Self::MlDsa87P384(value),
                    next,
                })
            }
            PublicKeyAlgorithm::Unknown(_) => {
                Err(ProtoError::InvalidHostKey("unsupported key type"))
            }
        }
    }
}

/// An ECDSA private key on the NIST P-256 or P-384 curve
pub struct SshEcdsaKey {
    curve: EcdsaCurve,
    /// Big-endian, left-padded to the curve's scalar length
    scalar: Zeroizing<Vec<u8>>,
    /// The uncompressed public point
    public: Vec<u8>,
}

impl SshEcdsaKey {
    /// Copy the scalar and public point from a PKCS#8 v1 document
    ///
    /// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.2.840.10045.2.1, OID <curve> },
    /// OCTET STRING { SEQUENCE { INTEGER 1, OCTET STRING (scalar), [1] { BIT STRING (point) } } }
    /// }`
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, ProtoError> {
        for curve in [EcdsaCurve::Nistp256, EcdsaCurve::Nistp384] {
            let Some(rest) = pkcs8.strip_prefix(curve.pkcs8_prefix()) else {
                continue;
            };

            // Layout after the prefix:
            //
            //   0        scalar_len      + middle.len()      + point_len
            //   +--------+---------------+--------------------+
            //   | scalar | PKCS8 middle  |    public point    |
            //   +--------+---------------+--------------------+
            let (scalar_len, middle) = (curve.scalar_len(), curve.pkcs8_middle());
            if rest.len() != scalar_len + middle.len() + curve.point_len()
                || rest[scalar_len..scalar_len + middle.len()] != *middle
            {
                break;
            }

            return Ok(Self {
                curve,
                scalar: Zeroizing::new(rest[..scalar_len].to_vec()),
                public: rest[scalar_len + middle.len()..].to_vec(),
            });
        }

        Err(ProtoError::InvalidHostKey("unexpected ecdsa pkcs8 layout"))
    }

    fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        let (prefix, middle) = (self.curve.pkcs8_prefix(), self.curve.pkcs8_middle());
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(
            prefix.len() + self.scalar.len() + middle.len() + self.public.len(),
        ));
        pkcs8.extend_from_slice(prefix);
        pkcs8.extend_from_slice(&self.scalar);
        pkcs8.extend_from_slice(middle);
        pkcs8.extend_from_slice(&self.public);
        pkcs8
    }
}

impl Encode for SshEcdsaKey {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.curve.name().encode(buf);
        self.public.encode(buf);
        encode_mpint(&self.scalar, buf);
    }
}

impl<'a> Decode<'a> for SshEcdsaKey {
    fn decode(input: &'a [u8]) -> Result<Decoded<'a, Self>, ProtoError> {
        let Decoded { value: curve, next } = <&[u8]>::decode(input)?;
        let Some(curve) = EcdsaCurve::from_name(curve) else {
            return Err(ProtoError::InvalidHostKey("unsupported ecdsa curve"));
        };

        let Decoded {
            value: public,
            next,
        } = <&[u8]>::decode(next)?;
        let Decoded {
            value: scalar,
            next,
        } = <&[u8]>::decode(next)?;

        let mut scalar = scalar;
        while let [0, rest @ ..] = scalar {
            scalar = rest;
        }

        let scalar_len = curve.scalar_len();
        if public.len() != curve.point_len() || scalar.is_empty() || scalar.len() > scalar_len {
            return Err(ProtoError::InvalidHostKey("invalid ecdsa key data"));
        }

        // Left-pad the big-endian scalar with zeros:
        //
        //   0                len - scalar.len()   len
        //   +----------------+--------------------+
        //   |   00 ... 00    |       scalar       |
        //   +----------------+--------------------+
        let mut padded = Zeroizing::new(vec![0; scalar_len]);
        padded[scalar_len - scalar.len()..].copy_from_slice(scalar);

        let key = Self {
            curve,
            scalar: padded,
            public: public.to_vec(),
        };
        Ok(Decoded { value: key, next })
    }
}

/// A NIST curve supported for ECDSA keys
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EcdsaCurve {
    Nistp256,
    Nistp384,
}

impl EcdsaCurve {
    fn from_name(name: &[u8]) -> Option<Self> {
        match name {
            b"nistp256" => Some(Self::Nistp256),
            b"nistp384" => Some(Self::Nistp384),
            _ => None,
        }
    }

    /// The curve identifier (RFC 5656 section 6.1)
    fn name(self) -> &'static [u8] {
        match self {
            Self::Nistp256 => b"nistp256",
            Self::Nistp384 => b"nistp384",
        }
    }

    fn algorithm(self) -> PublicKeyAlgorithm<'static> {
        match self {
            Self::Nistp256 => PublicKeyAlgorithm::EcdsaSha2Nistp256,
            Self::Nistp384 => PublicKeyAlgorithm::EcdsaSha2Nistp384,
        }
    }

    /// Length of the big-endian scalar
    fn scalar_len(self) -> usize {
        match self {
            Self::Nistp256 => 32,
            Self::Nistp384 => 48,
        }
    }

    /// Length of the uncompressed public point: the marker byte and both coordinates
    fn point_len(self) -> usize {
        1 + 2 * self.scalar_len()
    }

    /// PKCS#8 v1 prefix for an ECDSA private key (RFC 5915), up to the scalar
    ///
    /// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.2.840.10045.2.1, OID <curve> },
    /// OCTET STRING { SEQUENCE { INTEGER 1, OCTET STRING ... } } }`
    fn pkcs8_prefix(self) -> &'static [u8] {
        match self {
            // Curve OID 1.2.840.10045.3.1.7
            Self::Nistp256 => &[
                0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
                0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04,
                0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
            ],
            // Curve OID 1.3.132.0.34
            Self::Nistp384 => &[
                0x30, 0x81, 0xb6, 0x02, 0x01, 0x00, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
                0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x04, 0x81, 0x9e, 0x30,
                0x81, 0x9b, 0x02, 0x01, 0x01, 0x04, 0x30,
            ],
        }
    }

    /// Continuation of [`Self::pkcs8_prefix()`] between the scalar and the public point
    ///
    /// `[1] { BIT STRING }`
    fn pkcs8_middle(self) -> &'static [u8] {
        match self {
            Self::Nistp256 => &[0xa1, 0x44, 0x03, 0x42, 0x00],
            Self::Nistp384 => &[0xa1, 0x64, 0x03, 0x62, 0x00],
        }
    }
}

/// An Ed25519 private key
pub struct SshEd25519Key {
    public: [u8; 32],
    seed: Zeroizing<[u8; 32]>,
}

impl SshEd25519Key {
    /// Copy the seed from a PKCS#8 v1 or v2 (RFC 5958) document
    ///
    /// The v2 layout accepted here differs from v1 only in the outer length,
    /// the version and a trailing `[1] IMPLICIT BIT STRING` holding the public
    /// key. `public` is taken separately since v1 does not hold it; for v2 it
    /// must match the embedded one.
    pub fn from_pkcs8(pkcs8: &[u8], public: &[u8]) -> Result<Self, ProtoError> {
        let header: &[u8] = match pkcs8.len() {
            // v1
            48 => &Self::PKCS8_PREFIX[..5],
            // v2
            83 if pkcs8[48..51] == [0x81, 0x21, 0x00] && pkcs8[51..] == *public => {
                &[0x30, 0x51, 0x02, 0x01, 0x01]
            }
            _ => {
                return Err(ProtoError::InvalidHostKey(
                    "unexpected ed25519 pkcs8 layout",
                ));
            }
        };

        if public.len() != 32 || pkcs8[..5] != *header || pkcs8[5..16] != Self::PKCS8_PREFIX[5..] {
            return Err(ProtoError::InvalidHostKey(
                "unexpected ed25519 pkcs8 layout",
            ));
        }

        let mut key = Self {
            public: [0; 32],
            seed: Zeroizing::new([0; 32]),
        };
        key.public.copy_from_slice(public);
        key.seed.copy_from_slice(&pkcs8[16..48]);
        Ok(key)
    }

    fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(Self::PKCS8_PREFIX.len() + 32));
        pkcs8.extend_from_slice(Self::PKCS8_PREFIX);
        pkcs8.extend_from_slice(&*self.seed);
        pkcs8
    }

    /// PKCS#8 v1 (RFC 5208) prefix for an Ed25519 private key (RFC 8410), up to the 32-byte seed
    ///
    /// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING } }`
    const PKCS8_PREFIX: &'static [u8] = &[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
}

impl Encode for SshEd25519Key {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.public.encode(buf);
        // OpenSSH stores the 64-byte `seed || public` form as the private key
        64u32.encode(buf);
        buf.extend_from_slice(&*self.seed);
        buf.extend_from_slice(&self.public);
    }
}

impl<'a> Decode<'a> for SshEd25519Key {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>, ProtoError> {
        let Decoded {
            value: public,
            next,
        } = <&[u8]>::decode(bytes)?;

        let Decoded {
            value: private,
            next,
        } = <&[u8]>::decode(next)?;

        if public.len() != 32 || private.len() != 64 || private[32..] != *public {
            return Err(ProtoError::InvalidHostKey("invalid ed25519 key data"));
        }

        let mut key = Self {
            public: [0; 32],
            seed: Zeroizing::new([0; 32]),
        };
        key.public.copy_from_slice(public); // Checked public.len() is 32
        key.seed.copy_from_slice(&private[..32]);
        Ok(Decoded { value: key, next })
    }
}

/// An ML-DSA-44 and Ed25519 composite private key
///
/// See <https://www.rfc-editor.org/rfc/rfc10073> for the composite signature scheme.
pub struct SshMlDsa44Ed25519Key {
    /// The ML-DSA-44 public key followed by the Ed25519 public key
    public: Box<[u8; Self::PUBLIC_LEN]>,
    /// The ML-DSA-44 seed followed by the Ed25519 seed
    seeds: Zeroizing<[u8; Self::SEEDS_LEN]>,
}

impl SshMlDsa44Ed25519Key {
    /// Copy the seeds from a PKCS#8 v1 document
    ///
    /// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.6.1.5.5.7.6.39 }, OCTET STRING (64) }`
    ///
    /// The private key holds the 32-byte ML-DSA-44 seed followed by the 32-byte Ed25519
    /// seed (RFC 10073 section 4.2). `public` is taken separately since the document
    /// does not hold it.
    pub fn from_pkcs8(pkcs8: &[u8], public: &[u8]) -> Result<Self, ProtoError> {
        let Some(seeds) = pkcs8.strip_prefix(Self::PKCS8_PREFIX) else {
            return Err(ProtoError::InvalidHostKey(
                "unexpected mldsa44-ed25519 pkcs8 layout",
            ));
        };

        if seeds.len() != Self::SEEDS_LEN || public.len() != Self::PUBLIC_LEN {
            return Err(ProtoError::InvalidHostKey(
                "unexpected mldsa44-ed25519 pkcs8 layout",
            ));
        }

        let mut key = Self {
            public: Box::new([0; Self::PUBLIC_LEN]),
            seeds: Zeroizing::new([0; Self::SEEDS_LEN]),
        };
        key.public.copy_from_slice(public);
        key.seeds.copy_from_slice(seeds);
        Ok(key)
    }

    fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(
            Self::PKCS8_PREFIX.len() + Self::SEEDS_LEN,
        ));
        pkcs8.extend_from_slice(Self::PKCS8_PREFIX);
        pkcs8.extend_from_slice(&*self.seeds);
        pkcs8
    }

    /// PKCS#8 v1 (RFC 5208) prefix for an `id-MLDSA44-Ed25519-SHA512` private key
    /// (RFC 10073), up to the 64-byte composite private key
    ///
    /// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.6.1.5.5.7.6.39 }, OCTET STRING }`
    pub const PKCS8_PREFIX: &'static [u8] = &[
        0x30, 0x51, 0x02, 0x01, 0x00, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
        0x06, 0x27, 0x04, 0x40,
    ];

    /// Length of the composite public key: 1312 bytes of ML-DSA-44 and 32 bytes of Ed25519
    pub const PUBLIC_LEN: usize = 1312 + 32;

    /// Length of the composite private key: two 32-byte seeds
    pub const SEEDS_LEN: usize = 32 + 32;
}

impl Encode for SshMlDsa44Ed25519Key {
    fn encode(&self, buf: &mut Vec<u8>) {
        self.public.encode(buf);
        self.seeds.encode(buf);
    }
}

impl<'a> Decode<'a> for SshMlDsa44Ed25519Key {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>, ProtoError> {
        let Decoded {
            value: public,
            next,
        } = <&[u8]>::decode(bytes)?;

        let Decoded { value: seeds, next } = <&[u8]>::decode(next)?;

        if public.len() != Self::PUBLIC_LEN || seeds.len() != Self::SEEDS_LEN {
            return Err(ProtoError::InvalidHostKey(
                "invalid mldsa44-ed25519 key data",
            ));
        }

        let mut key = Self {
            public: Box::new([0; Self::PUBLIC_LEN]),
            seeds: Zeroizing::new([0; Self::SEEDS_LEN]),
        };
        key.public.copy_from_slice(public);
        key.seeds.copy_from_slice(seeds);
        Ok(Decoded { value: key, next })
    }
}

/// An ML-DSA-87 and ECDSA P-384 composite private key
///
/// See <https://www.rfc-editor.org/rfc/rfc10073> for the composite signature scheme.
pub struct SshMlDsa87P384Key {
    /// The ML-DSA-87 public key followed by the uncompressed P-384 point
    public: Box<[u8; Self::PUBLIC_LEN]>,
    /// The ML-DSA-87 seed
    seed: Zeroizing<[u8; 32]>,
    /// The P-384 scalar, big-endian, left-padded to 48 bytes
    scalar: Zeroizing<[u8; 48]>,
}

impl SshMlDsa87P384Key {
    /// Copy the seed and scalar from a PKCS#8 v1 document
    ///
    /// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.6.1.5.5.7.6.49 }, OCTET STRING (96) }`
    ///
    /// The private key holds the 32-byte ML-DSA-87 seed followed by a P-384 `ECPrivateKey`
    /// without the public key (RFC 10073 section 4.2). `public` is taken separately since
    /// the document does not hold it.
    pub fn from_pkcs8(pkcs8: &[u8], public: &[u8]) -> Result<Self, ProtoError> {
        let Some(private) = pkcs8.strip_prefix(Self::PKCS8_PREFIX) else {
            return Err(ProtoError::InvalidHostKey(
                "unexpected mldsa87-p384 pkcs8 layout",
            ));
        };

        // Layout of the composite private key:
        //
        //   0      32               39       87               96
        //   +------+----------------+--------+----------------+
        //   | seed | PKCS8_MIDDLE   | scalar | PKCS8_SUFFIX   |
        //   +------+----------------+--------+----------------+
        if private.len() != Self::PRIVATE_LEN
            || private[32..39] != *Self::PKCS8_MIDDLE
            || private[87..] != *Self::PKCS8_SUFFIX
            || public.len() != Self::PUBLIC_LEN
        {
            return Err(ProtoError::InvalidHostKey(
                "unexpected mldsa87-p384 pkcs8 layout",
            ));
        }

        let mut key = Self {
            public: Box::new([0; Self::PUBLIC_LEN]),
            seed: Zeroizing::new([0; 32]),
            scalar: Zeroizing::new([0; 48]),
        };
        key.public.copy_from_slice(public);
        key.seed.copy_from_slice(&private[..32]);
        key.scalar.copy_from_slice(&private[39..87]);
        Ok(key)
    }

    fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
        let mut pkcs8 = Zeroizing::new(Vec::with_capacity(
            Self::PKCS8_PREFIX.len() + Self::PRIVATE_LEN,
        ));
        pkcs8.extend_from_slice(Self::PKCS8_PREFIX);
        pkcs8.extend_from_slice(&*self.seed);
        pkcs8.extend_from_slice(Self::PKCS8_MIDDLE);
        pkcs8.extend_from_slice(&*self.scalar);
        pkcs8.extend_from_slice(Self::PKCS8_SUFFIX);
        pkcs8
    }

    /// Encode the composite public key `public` as an SSH string
    ///
    /// The SSH encoding carries the P-384 point `Q` as a string after the ML-DSA-87 public key
    /// (draft-ietf-sshm-composite-sigs section 4.1.2.1).
    pub(crate) fn encode_public(public: &[u8], buf: &mut Vec<u8>) {
        let (mldsa, q) = public.split_at(public.len().min(Self::MLDSA_PUBLIC_LEN));
        let mut composite = Vec::with_capacity(public.len() + 4);
        composite.extend_from_slice(mldsa);
        q.encode(&mut composite);
        composite.encode(buf);
    }

    /// Decode the SSH encoding of the composite public key, the inverse of
    /// [`Self::encode_public()`] without the outer string
    pub(crate) fn decode_public(composite: &[u8]) -> Option<Box<[u8; Self::PUBLIC_LEN]>> {
        let (mldsa, next) = composite.split_at_checked(Self::MLDSA_PUBLIC_LEN)?;
        let Decoded { value: q, next } = <&[u8]>::decode(next).ok()?;
        if !next.is_empty() || q.len() != Self::PUBLIC_LEN - Self::MLDSA_PUBLIC_LEN {
            return None;
        }

        let mut public = Box::new([0; Self::PUBLIC_LEN]);
        public[..Self::MLDSA_PUBLIC_LEN].copy_from_slice(mldsa);
        public[Self::MLDSA_PUBLIC_LEN..].copy_from_slice(q);
        Some(public)
    }

    /// PKCS#8 v1 (RFC 5208) prefix for an `id-MLDSA87-ECDSA-P384-SHA512` private key
    /// (RFC 10073), up to the 96-byte composite private key
    ///
    /// `SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.6.1.5.5.7.6.49 }, OCTET STRING }`
    pub const PKCS8_PREFIX: &'static [u8] = &[
        0x30, 0x71, 0x02, 0x01, 0x00, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07,
        0x06, 0x31, 0x04, 0x60,
    ];

    /// Continuation of [`Self::PKCS8_PREFIX`] between the 32-byte ML-DSA-87 seed and the
    /// 48-byte P-384 scalar
    ///
    /// `ECPrivateKey` (RFC 5915): `SEQUENCE { INTEGER 1, OCTET STRING ... }`
    pub const PKCS8_MIDDLE: &'static [u8] = &[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];

    /// Continuation of [`Self::PKCS8_MIDDLE`] after the P-384 scalar
    ///
    /// `[0] { OID 1.3.132.0.34 }`, naming the P-384 curve
    pub const PKCS8_SUFFIX: &'static [u8] = &[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

    /// Length of the composite public key: 2592 bytes of ML-DSA-87 and the 97-byte
    /// uncompressed P-384 point
    pub const PUBLIC_LEN: usize = Self::MLDSA_PUBLIC_LEN + 97;

    /// Length of the composite private key: the 32-byte seed and the 64-byte `ECPrivateKey`
    pub const PRIVATE_LEN: usize = 32 + 64;

    /// Length of an ML-DSA-87 public key
    const MLDSA_PUBLIC_LEN: usize = 2592;

    /// Length of an ML-DSA-87 signature
    pub(crate) const MLDSA_SIGNATURE_LEN: usize = 4627;
}

impl Encode for SshMlDsa87P384Key {
    fn encode(&self, buf: &mut Vec<u8>) {
        Self::encode_public(&*self.public, buf);

        // draft-ietf-sshm-composite-sigs section 4.1.2.2: the seed followed by the scalar
        // as an mpint
        let mut private = Zeroizing::new(Vec::with_capacity(32 + 4 + 49));
        private.extend_from_slice(&*self.seed);
        encode_mpint(&*self.scalar, &mut private);
        private.encode(buf);
    }
}

impl<'a> Decode<'a> for SshMlDsa87P384Key {
    fn decode(bytes: &'a [u8]) -> Result<Decoded<'a, Self>, ProtoError> {
        let Decoded {
            value: public,
            next,
        } = <&[u8]>::decode(bytes)?;

        let Decoded {
            value: private,
            next,
        } = <&[u8]>::decode(next)?;

        let Some(public) = Self::decode_public(public) else {
            return Err(ProtoError::InvalidHostKey("invalid mldsa87-p384 key data"));
        };

        let Some((seed, scalar)) = private.split_at_checked(32) else {
            return Err(ProtoError::InvalidHostKey("invalid mldsa87-p384 key data"));
        };

        let Decoded {
            value: mut scalar,
            next: rest,
        } = <&[u8]>::decode(scalar)?;
        while let [0, rest @ ..] = scalar {
            scalar = rest;
        }

        if !rest.is_empty() || scalar.is_empty() || scalar.len() > 48 {
            return Err(ProtoError::InvalidHostKey("invalid mldsa87-p384 key data"));
        }

        let mut key = Self {
            public,
            seed: Zeroizing::new([0; 32]),
            scalar: Zeroizing::new([0; 48]),
        };
        key.seed.copy_from_slice(seed);
        // Left-pad the big-endian scalar with zeros, as for `SshEcdsaKey`
        key.scalar[48 - scalar.len()..].copy_from_slice(scalar);
        Ok(Decoded { value: key, next })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_ed25519_key() {
        let keys = OpenSshKeyV1::from_str(ED25519_KEY).unwrap();
        let expected = data_encoding::HEXLOWER
            .decode(b"302e020100300506032b657004220420973548d5e2993b158ba0bd0d3582c155560e68ff3a0950f650939cc87aab45ba")
            .unwrap();
        assert_eq!(*keys.keys[0].to_pkcs8(), expected);
    }

    #[test]
    fn openssh_ecdsa_key() {
        let keys = OpenSshKeyV1::from_str(ECDSA_KEY).unwrap();
        let expected = data_encoding::HEXLOWER
            .decode(b"308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b020101042018a3b62a37e956048f449849d41825b8491a6d1d0091589bcf0146edbf517464a1440342000470c85a09c02960bc0da257d4437611c3f0bc4abb10cb6ef0e858cad06b44e40d54be0a8bf1007192ef04802672dc9f88f0a3b813a9545b9d9de797492eaf46ab")
            .unwrap();
        assert_eq!(*keys.keys[0].to_pkcs8(), expected);
    }

    #[test]
    fn openssh_ecdsa_p384_key() {
        let keys = OpenSshKeyV1::from_str(ECDSA_P384_KEY).unwrap();
        let expected = data_encoding::HEXLOWER
            .decode(b"3081b6020100301006072a8648ce3d020106052b8104002204819e30819b0201010430b963490b1cc1a9059fa16a2bb9614a90d8024540081ab046b54baeebae691d51491c18f5ff5d7c5abc1e5701c301c5b1a164036200046d98036f97e86c5d2d8df3b0656c97fa0f8f2631073d92562f332706a5a8a730f207563338da31c1525fa143fca91be7c19aee414b93dd2ebd1e503c1369aa83fba3377d088939c1234c685c576752901cf109fb0ac09dede96c5a214d762246")
            .unwrap();
        assert_eq!(*keys.keys[0].to_pkcs8(), expected);
    }

    #[test]
    fn ecdsa_curve_mismatch() {
        // A P-256 key labeled with the P-384 key type
        let SshPrivateKey::EcdsaSha2Nistp256(key) =
            OpenSshKeyV1::from_str(ECDSA_KEY).unwrap().keys.remove(0)
        else {
            panic!("expected a P-256 key");
        };

        let mut buf = Vec::new();
        b"ecdsa-sha2-nistp384".encode(&mut buf);
        key.encode(&mut buf);
        assert!(SshPrivateKey::decode(&buf).is_err());
    }

    #[test]
    fn openssh_mldsa44_ed25519_key() {
        let keys = OpenSshKeyV1::from_str(ML_DSA_44_ED25519_KEY).unwrap();
        let expected = data_encoding::HEXLOWER
            .decode(b"3051020100300a06082b0601050507062704407653e062e98ae9dc387c3c501288f4533e5369a2aec64460e702d9cd33945ad07b90c43655382ca5f565a1e5c84a7e467ce05daa8af5e0e059321382344cebce")
            .unwrap();
        assert_eq!(*keys.keys[0].to_pkcs8(), expected);
    }

    #[test]
    fn openssh_mldsa87_p384_key() {
        let keys = OpenSshKeyV1::from_str(ML_DSA_87_P384_KEY).unwrap();
        let expected = data_encoding::HEXLOWER
            .decode(b"3071020100300a06082b0601050507063104606892e5d6802b31b0f8e2f1ff554184aa0f2c54688da7596c12c555617e7c8e54303e020101043095374a69aad621a53534d711fc4c394ba4303529982091bfd21ac46a4892a2e34da5e4378a0c3851da644e19be64e6d2a00706052b81040022")
            .unwrap();
        assert_eq!(*keys.keys[0].to_pkcs8(), expected);
    }

    #[test]
    fn roundtrip_private_section() {
        for pem in [
            ED25519_KEY,
            ECDSA_KEY,
            ECDSA_P384_KEY,
            ML_DSA_44_ED25519_KEY,
            ML_DSA_87_P384_KEY,
        ] {
            let key = OpenSshKeyV1::from_str(pem).unwrap().keys.remove(0);
            let blob = data_encoding::BASE64
                .decode(
                    pem.lines()
                        .skip(1)
                        .take_while(|l| !l.starts_with("-----"))
                        .collect::<String>()
                        .as_bytes(),
                )
                .unwrap();

            // The last occurrence of the key type is in the private section;
            // the entry starts at its length prefix
            let algorithm = key.algorithm();
            let name = algorithm.name();
            let start = blob
                .windows(name.len())
                .rposition(|w| w == name.as_bytes())
                .unwrap()
                - 4;
            let Decoded { next, .. } = SshPrivateKey::decode(&blob[start..]).unwrap();
            let expected = &blob[start..blob.len() - next.len()];

            let pkcs8 = key.to_pkcs8();
            let rebuilt = match &key {
                SshPrivateKey::Ed25519(key) => {
                    SshPrivateKey::Ed25519(SshEd25519Key::from_pkcs8(&pkcs8, &key.public).unwrap())
                }
                SshPrivateKey::EcdsaSha2Nistp256(_) => {
                    SshPrivateKey::EcdsaSha2Nistp256(SshEcdsaKey::from_pkcs8(&pkcs8).unwrap())
                }
                SshPrivateKey::EcdsaSha2Nistp384(_) => {
                    SshPrivateKey::EcdsaSha2Nistp384(SshEcdsaKey::from_pkcs8(&pkcs8).unwrap())
                }
                SshPrivateKey::MlDsa44Ed25519(key) => SshPrivateKey::MlDsa44Ed25519(
                    SshMlDsa44Ed25519Key::from_pkcs8(&pkcs8, &*key.public).unwrap(),
                ),
                SshPrivateKey::MlDsa87P384(key) => SshPrivateKey::MlDsa87P384(
                    SshMlDsa87P384Key::from_pkcs8(&pkcs8, &*key.public).unwrap(),
                ),
            };
            let mut out = Vec::new();
            rebuilt.encode(&mut out);
            assert_eq!(out, expected, "{name}");
        }
    }

    const ED25519_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDXl3FOtNA7kAGgEi9HtmxhmtlqWxHTZmfFXnKiYhsdPwAAAJB+4DeLfuA3
iwAAAAtzc2gtZWQyNTUxOQAAACDXl3FOtNA7kAGgEi9HtmxhmtlqWxHTZmfFXnKiYhsdPw
AAAECXNUjV4pk7FYugvQ01gsFVVg5o/zoJUPZQk5zIeqtFuteXcU600DuQAaASL0e2bGGa
2WpbEdNmZ8VecqJiGx0/AAAAB2ZpeHR1cmUBAgMEBQY=
-----END OPENSSH PRIVATE KEY-----
";

    const ECDSA_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRwyFoJwClgvA2iV9RDdhHD8LxKuxDL
bvDoWMrQa0TkDVS+CovxAHGS7wSAJnLcn4jwo7gTqVRbnZ3nl0kur0arAAAAmOhdh/voXY
f7AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHDIWgnAKWC8DaJX
1EN2EcPwvEq7EMtu8OhYytBrROQNVL4Ki/EAcZLvBIAmctyfiPCjuBOpVFudneeXSS6vRq
sAAAAgGKO2KjfpVgSPRJhJ1BgluEkabR0AkVibzwFG7b9RdGQAAAAA
-----END OPENSSH PRIVATE KEY-----
";

    const ECDSA_P384_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAiAAAABNlY2RzYS
1zaGEyLW5pc3RwMzg0AAAACG5pc3RwMzg0AAAAYQRtmANvl+hsXS2N87BlbJf6D48mMQc9
klYvMycGpainMPIHVjM42jHBUl+hQ/ypG+fBmu5BS5PdLr0eUDwTaaqD+6M3fQiJOcEjTG
hcV2dSkBzxCfsKwJ3t6WxaIU12IkYAAADQglkibYJZIm0AAAATZWNkc2Etc2hhMi1uaXN0
cDM4NAAAAAhuaXN0cDM4NAAAAGEEbZgDb5fobF0tjfOwZWyX+g+PJjEHPZJWLzMnBqWopz
DyB1YzONoxwVJfoUP8qRvnwZruQUuT3S69HlA8E2mqg/ujN30IiTnBI0xoXFdnUpAc8Qn7
CsCd7elsWiFNdiJGAAAAMQC5Y0kLHMGpBZ+haiu5YUqQ2AJFQAgasEa1S67rrmkdUUkcGP
X/XXxavB5XAcMBxbEAAAAAAQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
";

    // From OpenSSH regress/unittests/sshkey/testdata/mldsa44_ed25519_1
    const ML_DSA_44_ED25519_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
N0IGtleSAjMQEC
-----END OPENSSH PRIVATE KEY-----
";

    // The example key from the appendix of draft-ietf-sshm-composite-sigs-01, wrapped in the
    // OpenSSH private key format
    const ML_DSA_87_P384_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
BsZSBrZXkBAgME
-----END OPENSSH PRIVATE KEY-----
";
}
