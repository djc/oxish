use alloc::{boxed::Box, vec::Vec};

use zeroize::Zeroizing;

use crate::{Decode, Decoded, Encode, ProtoError, key_exchange::encode_mpint};

/// An ML-DSA-44 and Ed25519 composite private key
///
/// See <https://www.rfc-editor.org/rfc/rfc10073> for the composite signature scheme.
pub struct SshMlDsa44Ed25519Key {
    /// The ML-DSA-44 public key followed by the Ed25519 public key
    pub(super) public: Box<[u8; Self::PUBLIC_LEN]>,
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

    #[cfg(any(feature = "std", test))]
    pub(super) fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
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
    pub(super) public: Box<[u8; Self::PUBLIC_LEN]>,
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

    #[cfg(any(feature = "std", test))]
    pub(super) fn to_pkcs8(&self) -> Zeroizing<Vec<u8>> {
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
pub(super) mod tests {
    use core::str::FromStr;

    use crate::host_keys::OpenSshKeyV1;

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

    // From OpenSSH regress/unittests/sshkey/testdata/mldsa44_ed25519_1
    pub(crate) const ML_DSA_44_ED25519_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
N0IGtleSAjMQEC
-----END OPENSSH PRIVATE KEY-----
";

    // The example key from the appendix of draft-ietf-sshm-composite-sigs-01, wrapped in the
    // OpenSSH private key format
    pub(crate) const ML_DSA_87_P384_KEY: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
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
BsZSBrZXkBAgME
-----END OPENSSH PRIVATE KEY-----
";
}
