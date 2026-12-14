use std::sync::Arc;

use ::aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    agreement::{self, EphemeralPrivateKey, X25519},
    digest,
    kem::ML_KEM_768,
    rand,
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, UnparsedPublicKey},
};
use aws_lc_rs::kem::EncapsulationKey;
use proto::{
    crypto::{
        ActiveKeyExchange, AgreedKey, CryptoError, CryptoProvider, Digest, Hash, HashContext,
        KeyExchange, KeySourceSide, OpeningKey, SealingKey, SecureRandom, SharedSecret, SigningKey,
        SupportedAlgorithms, VerifyingKey,
    },
    named::{EncryptionAlgorithm, KeyExchangeAlgorithm, MacAlgorithm, PublicKeyAlgorithm},
};

pub const DEFAULT_PROVIDER: &'static dyn CryptoProvider = &Provider;

/// The aws-lc-rs [`CryptoProvider`].
#[derive(Clone, Copy, Debug)]
struct Provider;

impl CryptoProvider for Provider {
    fn generate_signing_key(
        &self,
        algorithm: &PublicKeyAlgorithm<'_>,
    ) -> Result<(Box<dyn SigningKey>, Vec<u8>), CryptoError> {
        match algorithm {
            PublicKeyAlgorithm::Ed25519 => {
                let key_pair =
                    Ed25519KeyPair::generate().map_err(|_| CryptoError::KeyGenerationFailed)?;

                let pkcs8 = key_pair
                    .to_pkcs8v1()
                    .map_err(|_| CryptoError::Unspecified)?
                    .as_ref()
                    .to_vec();

                Ok((Box::new(Ed25519SigningKey::new(key_pair)), pkcs8))
            }
            PublicKeyAlgorithm::EcdsaSha2Nistp256 => {
                let key_pair = EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING)
                    .map_err(|_| CryptoError::KeyGenerationFailed)?;

                let pkcs8 = key_pair
                    .to_pkcs8v1()
                    .map_err(|_| CryptoError::Unspecified)?
                    .as_ref()
                    .to_vec();

                Ok((Box::new(EcdsaP256SigningKey::new(key_pair)), pkcs8))
            }
            #[cfg(all(feature = "unstable", not(feature = "fips")))]
            PublicKeyAlgorithm::MlDsa44Ed25519 => {
                let (key, pkcs8) = unstable::MlDsa44Ed25519SigningKey::generate(&SystemRandom)?;
                Ok((Box::new(key), pkcs8))
            }
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn signing_key_from_pkcs8(&self, pkcs8: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        // The PKCS#8 algorithm identifier distinguishes the key type; each loader
        // validates it, so try Ed25519 first and fall back to ECDSA P-256.
        #[cfg(all(feature = "unstable", not(feature = "fips")))]
        if pkcs8.starts_with(proto::SshMlDsa44Ed25519Key::PKCS8_PREFIX) {
            return Ok(Box::new(unstable::MlDsa44Ed25519SigningKey::from_pkcs8(
                pkcs8,
            )?));
        }

        if let Ok(key_pair) = Ed25519KeyPair::from_pkcs8(pkcs8) {
            return Ok(Box::new(Ed25519SigningKey::new(key_pair)));
        }

        let key_pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
            .map_err(|_| CryptoError::KeyRejected)?;
        Ok(Box::new(EcdsaP256SigningKey::new(key_pair)))
    }

    fn verifying_key(
        &self,
        key: &[u8],
        algorithm: &PublicKeyAlgorithm<'_>,
    ) -> Result<Arc<dyn VerifyingKey>, CryptoError> {
        match algorithm {
            PublicKeyAlgorithm::EcdsaSha2Nistp256 => Ok(Arc::new(EcdsaP256VerifyingKey {
                key: UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, key.to_owned()),
            })),
            PublicKeyAlgorithm::Ed25519 => Ok(Arc::new(Ed25519VerifyingKey {
                key: UnparsedPublicKey::new(&signature::ED25519, key.to_owned()),
            })),
            #[cfg(all(feature = "unstable", not(feature = "fips")))]
            PublicKeyAlgorithm::MlDsa44Ed25519 => {
                Ok(Arc::new(unstable::MlDsa44Ed25519VerifyingKey::new(key)?))
            }
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn opening_key(
        &self,
        counter: u64,
        source: &KeySourceSide,
    ) -> Result<Box<dyn OpeningKey>, CryptoError> {
        match source.algorithm {
            EncryptionAlgorithm::Aes128Gcm => {
                Ok(Box::new(Aes128GcmOpener(GcmState::new(counter, source)?)))
            }
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn sealing_key(
        &self,
        counter: u64,
        source: &KeySourceSide,
    ) -> Result<Box<dyn SealingKey>, CryptoError> {
        match source.algorithm {
            EncryptionAlgorithm::Aes128Gcm => {
                Ok(Box::new(Aes128GcmSealer(GcmState::new(counter, source)?)))
            }
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn key_exchange(
        &self,
        algorithm: &KeyExchangeAlgorithm<'_>,
    ) -> Result<&'static dyn KeyExchange, CryptoError> {
        match algorithm {
            KeyExchangeAlgorithm::MlKem768X25519Sha256 => Ok(&Mlkem768X25519Kx),
            KeyExchangeAlgorithm::Curve25519Sha256 => Ok(&X25519Kx),
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn hash(&self, algorithm: &KeyExchangeAlgorithm<'_>) -> Result<&'static dyn Hash, CryptoError> {
        match algorithm {
            KeyExchangeAlgorithm::MlKem768X25519Sha256 | KeyExchangeAlgorithm::Curve25519Sha256 => {
                Ok(&Sha256)
            }
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn supported_algorithms(&self) -> SupportedAlgorithms {
        SupportedAlgorithms {
            key_exchange: &[
                KeyExchangeAlgorithm::MlKem768X25519Sha256,
                KeyExchangeAlgorithm::Curve25519Sha256,
            ],
            public_key: &[
                #[cfg(all(feature = "unstable", not(feature = "fips")))]
                PublicKeyAlgorithm::MlDsa44Ed25519,
                PublicKeyAlgorithm::EcdsaSha2Nistp256,
                PublicKeyAlgorithm::Ed25519,
            ],
            encryption: &[EncryptionAlgorithm::Aes128Gcm],
            mac: &[MacAlgorithm::None],
        }
    }

    fn secure_random(&self) -> &'static dyn SecureRandom {
        &SystemRandom
    }
}

struct Aes128GcmSealer(GcmState);

impl SealingKey for Aes128GcmSealer {
    fn seal_in_place(
        &mut self,
        _seq: u32,
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), CryptoError> {
        let nonce = self.0.nonce()?;
        let Some((length, plaintext)) = data.split_at_mut_checked(4) else {
            return Err(CryptoError::InvalidLength);
        };

        let computed = self
            .0
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(length), plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        tag.copy_from_slice(computed.as_ref());
        Ok(())
    }

    fn counter(&self) -> u64 {
        self.0.counter
    }

    fn block_len(&self) -> usize {
        16
    }

    fn tag_len(&self) -> usize {
        self.0.key.algorithm().tag_len()
    }
}

struct Aes128GcmOpener(GcmState);

impl OpeningKey for Aes128GcmOpener {
    fn open_in_place(&mut self, _seq: u32, data: &mut [u8], tag: &[u8]) -> Result<(), CryptoError> {
        let nonce = self.0.nonce()?;
        let Some((length, ciphertext)) = data.split_at_mut_checked(4) else {
            return Err(CryptoError::InvalidLength);
        };

        self.0
            .key
            .open_in_place_separate_tag(nonce, Aad::from(&length[..]), tag, ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(())
    }

    fn decrypt_packet_length(&mut self, _seq: u32, encrypted: [u8; 4]) -> [u8; 4] {
        // The packet length is transmitted in cleartext (authenticated as AAD).
        encrypted
    }

    fn counter(&self) -> u64 {
        self.0.counter
    }

    fn tag_len(&self) -> usize {
        self.0.key.algorithm().tag_len()
    }
}

/// Shared AES-128-GCM state: the key and the current 12-byte nonce
struct GcmState {
    key: LessSafeKey,
    nonce: [u8; NONCE_LEN],
    counter: u64,
}

impl GcmState {
    fn new(counter: u64, source: &KeySourceSide) -> Result<Self, CryptoError> {
        let Ok(nonce) = <&[u8; NONCE_LEN]>::try_from(source.initial_iv.as_slice()) else {
            return Err(CryptoError::InvalidLength);
        };

        let mut new = Self {
            key: LessSafeKey::new(
                UnboundKey::new(&AES_128_GCM, &source.encryption_key)
                    .map_err(|_| CryptoError::InvalidLength)?,
            ),
            nonce: *nonce,
            counter: 0,
        };

        new.increment(counter)?;
        Ok(new)
    }

    /// Return the nonce for the next packet and advance the invocation counter
    ///
    /// <https://www.rfc-editor.org/rfc/rfc5647#section-7.1>: the low 8 bytes form a
    /// big-endian invocation counter that is incremented after each packet.
    fn nonce(&mut self) -> Result<Nonce, CryptoError> {
        let nonce = Nonce::assume_unique_for_key(self.nonce);
        self.increment(1)?;
        Ok(nonce)
    }

    fn increment(&mut self, delta: u64) -> Result<(), CryptoError> {
        let Some(counter_dst) = self.nonce.last_chunk_mut::<8>() else {
            return Err(CryptoError::InvalidLength);
        };

        let Some(new) = u64::from_be_bytes(*counter_dst).checked_add(delta) else {
            return Err(CryptoError::NonceOverflow);
        };

        *counter_dst = new.to_be_bytes();
        self.counter += delta;
        Ok(())
    }
}

/// The `mlkem768x25519-sha256` key exchange
struct Mlkem768X25519Kx;

impl KeyExchange for Mlkem768X25519Kx {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(Mlkem768X25519KeyExchange))
    }
}

struct Mlkem768X25519KeyExchange;

impl Mlkem768X25519KeyExchange {
    /// Length of an ML-KEM-768 encapsulation key
    const MLKEM768_ENCAPS_KEY_LEN: usize = 1184;
}

impl ActiveKeyExchange for Mlkem768X25519KeyExchange {
    fn complete(self: Box<Self>, peer_public_key: &[u8]) -> Result<AgreedKey, CryptoError> {
        // `C_INIT` = ML-KEM-768 encapsulation key || X25519 public key
        let Some((encaps_key, peer_x25519)) =
            peer_public_key.split_at_checked(Self::MLKEM768_ENCAPS_KEY_LEN)
        else {
            return Err(CryptoError::InvalidLength);
        };

        let encaps_key =
            EncapsulationKey::new(&ML_KEM_768, encaps_key).map_err(|_| CryptoError::KeyRejected)?;
        let (ciphertext, pq_secret) = encaps_key
            .encapsulate()
            .map_err(|_| CryptoError::KeyAgreementFailed)?;

        let random = rand::SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(&X25519, &random)
            .map_err(|_| CryptoError::KeyGenerationFailed)?;
        let classic_public_key = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::Unspecified)?
            .as_ref()
            .to_vec();

        let mut context = digest::Context::new(&digest::SHA256);
        context.update(pq_secret.as_ref());

        let peer = agreement::UnparsedPublicKey::new(&X25519, peer_x25519);
        agreement::agree_ephemeral(
            private_key,
            peer,
            CryptoError::KeyAgreementFailed,
            |shared_secret| {
                context.update(shared_secret);
                Ok(())
            },
        )?;

        let shared_secret = SharedSecret::from(context.finish().as_ref().to_vec());

        // `S_REPLY` = ML-KEM-768 ciphertext || X25519 public key
        let mut public_key =
            Vec::with_capacity(ciphertext.as_ref().len() + classic_public_key.len());
        public_key.extend_from_slice(ciphertext.as_ref());
        public_key.extend_from_slice(&classic_public_key);

        Ok(AgreedKey {
            public_key,
            shared_secret,
        })
    }
}

/// The `curve25519-sha256` key exchange
struct X25519Kx;

impl KeyExchange for X25519Kx {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(X25519KeyExchange))
    }
}

struct X25519KeyExchange;

impl ActiveKeyExchange for X25519KeyExchange {
    fn complete(self: Box<Self>, peer_public_key: &[u8]) -> Result<AgreedKey, CryptoError> {
        let random = rand::SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(&X25519, &random)
            .map_err(|_| CryptoError::KeyGenerationFailed)?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::Unspecified)?
            .as_ref()
            .to_vec();

        let peer = agreement::UnparsedPublicKey::new(&X25519, peer_public_key);
        let shared_secret = agreement::agree_ephemeral(
            private_key,
            peer,
            CryptoError::KeyAgreementFailed,
            |shared_secret| Ok(SharedSecret::from(shared_secret.to_vec())),
        )?;

        Ok(AgreedKey {
            public_key,
            shared_secret,
        })
    }
}

#[cfg(all(feature = "unstable", not(feature = "fips")))]
mod unstable {
    use aws_lc_rs::signature::{
        ML_DSA_44, ML_DSA_44_SIGNING, ParsedPublicKey, PqdsaKeyPair, PqdsaVerifier,
    };
    use proto::SshMlDsa44Ed25519Key;

    use super::*;

    pub(super) struct MlDsa44Ed25519SigningKey {
        mldsa: PqdsaKeyPair,
        ed25519: Ed25519KeyPair,
        public_key: Vec<u8>,
    }

    impl MlDsa44Ed25519SigningKey {
        pub(super) fn generate(random: &dyn SecureRandom) -> Result<(Self, Vec<u8>), CryptoError> {
            let mut pkcs8 = SshMlDsa44Ed25519Key::PKCS8_PREFIX.to_vec();
            pkcs8.resize(pkcs8.len() + SshMlDsa44Ed25519Key::SEEDS_LEN, 0);
            random.fill(&mut pkcs8[SshMlDsa44Ed25519Key::PKCS8_PREFIX.len()..])?;

            let key = Self::from_pkcs8(&pkcs8).map_err(|_| CryptoError::KeyGenerationFailed)?;
            Ok((key, pkcs8))
        }

        pub(crate) fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, CryptoError> {
            let Some(seeds) = pkcs8.strip_prefix(SshMlDsa44Ed25519Key::PKCS8_PREFIX) else {
                return Err(CryptoError::KeyRejected);
            };

            if seeds.len() != SshMlDsa44Ed25519Key::SEEDS_LEN {
                return Err(CryptoError::KeyRejected);
            }

            let (mldsa, ed25519) = seeds.split_at(seeds.len() / 2);
            let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, mldsa)
                .map_err(|_| CryptoError::KeyRejected)?;
            let ed25519 = Ed25519KeyPair::from_seed_unchecked(ed25519)
                .map_err(|_| CryptoError::KeyRejected)?;

            let mut public_key = Vec::with_capacity(SshMlDsa44Ed25519Key::PUBLIC_LEN);
            public_key.extend_from_slice(mldsa.public_key().as_ref());
            public_key.extend_from_slice(ed25519.public_key().as_ref());

            Ok(Self {
                mldsa,
                ed25519,
                public_key,
            })
        }
    }

    impl SigningKey for MlDsa44Ed25519SigningKey {
        fn sign(&self, message: &[u8]) -> Vec<u8> {
            let message = message_representative(message);
            let mut signature = vec![0; ML_DSA_44_SIGNING.signature_len()];
            if self
                .mldsa
                .sign_with_context(&message, LABEL, &mut signature)
                .is_err()
            {
                return Vec::new();
            }

            signature.extend_from_slice(self.ed25519.sign(&message).as_ref());
            signature
        }

        fn public_key(&self) -> &[u8] {
            &self.public_key
        }

        fn algorithm(&self) -> PublicKeyAlgorithm<'static> {
            PublicKeyAlgorithm::MlDsa44Ed25519
        }
    }

    #[cfg(feature = "unstable")]
    pub(crate) struct MlDsa44Ed25519VerifyingKey {
        mldsa: PqdsaVerifier,
        ed25519: UnparsedPublicKey<Vec<u8>>,
    }

    #[cfg(feature = "unstable")]
    impl MlDsa44Ed25519VerifyingKey {
        pub(crate) fn new(key: &[u8]) -> Result<Self, CryptoError> {
            if key.len() != SshMlDsa44Ed25519Key::PUBLIC_LEN {
                return Err(CryptoError::KeyRejected);
            }

            let (mldsa, ed25519) = key.split_at(ML_DSA_44_SIGNING.public_key_len());
            let mldsa =
                ParsedPublicKey::new(&ML_DSA_44, mldsa).map_err(|_| CryptoError::KeyRejected)?;
            let mldsa = PqdsaVerifier::new(&mldsa).map_err(|_| CryptoError::KeyRejected)?;

            Ok(Self {
                mldsa,
                ed25519: UnparsedPublicKey::new(&signature::ED25519, ed25519.to_vec()),
            })
        }
    }

    #[cfg(feature = "unstable")]
    impl VerifyingKey for MlDsa44Ed25519VerifyingKey {
        fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
            let Some((mldsa, ed25519)) =
                signature.split_at_checked(ML_DSA_44_SIGNING.signature_len())
            else {
                return Err(CryptoError::VerificationFailed);
            };

            let message = message_representative(message);
            self.mldsa
                .verify_with_context(&message, LABEL, mldsa)
                .map_err(|_| CryptoError::VerificationFailed)?;
            self.ed25519
                .verify(&message, ed25519)
                .map_err(|_| CryptoError::VerificationFailed)
        }
    }

    /// Compute the message representative `M'` (RFC 10073 section 4.2)
    ///
    /// `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)`, with an empty `ctx`.
    fn message_representative(message: &[u8]) -> Vec<u8> {
        let hash = digest::digest(&digest::SHA512, message);
        let mut representative =
            Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + hash.as_ref().len());
        representative.extend_from_slice(PREFIX);
        representative.extend_from_slice(LABEL);
        representative.push(0);
        representative.extend_from_slice(hash.as_ref());
        representative
    }

    const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
    const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
}

struct Ed25519SigningKey {
    key_pair: Ed25519KeyPair,
    public_key: Vec<u8>,
}

impl Ed25519SigningKey {
    fn new(key_pair: Ed25519KeyPair) -> Self {
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
        }
    }
}

impl SigningKey for Ed25519SigningKey {
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key_pair.sign(message).as_ref().to_vec()
    }

    fn algorithm(&self) -> PublicKeyAlgorithm<'static> {
        PublicKeyAlgorithm::Ed25519
    }
}

struct EcdsaP256SigningKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
}

impl EcdsaP256SigningKey {
    fn new(key_pair: EcdsaKeyPair) -> Self {
        // `public_key()` returns the point in X9.62 uncompressed form.
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
        }
    }
}

impl SigningKey for EcdsaP256SigningKey {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        // The fixed-format algorithm yields a 64-byte `r || s` signature; the SSH mpint framing
        // is applied by the protocol layer. aws-lc-rs ignores the supplied RNG for ECDSA signing.
        match self.key_pair.sign(&rand::SystemRandom::new(), message) {
            Ok(signature) => signature.as_ref().to_vec(),
            Err(_) => Vec::new(),
        }
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> PublicKeyAlgorithm<'static> {
        PublicKeyAlgorithm::EcdsaSha2Nistp256
    }
}

struct EcdsaP256VerifyingKey {
    key: UnparsedPublicKey<Vec<u8>>,
}

impl VerifyingKey for EcdsaP256VerifyingKey {
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        self.key
            .verify(message, signature)
            .map_err(|_| CryptoError::VerificationFailed)
    }
}

struct Ed25519VerifyingKey {
    key: UnparsedPublicKey<Vec<u8>>,
}

impl VerifyingKey for Ed25519VerifyingKey {
    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        self.key
            .verify(message, signature)
            .map_err(|_| CryptoError::VerificationFailed)
    }
}

struct Sha256;

impl Hash for Sha256 {
    fn start(&self) -> Box<dyn HashContext> {
        Box::new(Sha256Context(digest::Context::new(&digest::SHA256)))
    }

    fn output_len(&self) -> usize {
        digest::SHA256.output_len()
    }
}

struct Sha256Context(digest::Context);

impl HashContext for Sha256Context {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn fork(&self) -> Box<dyn HashContext> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> Digest {
        Digest::new(self.0.finish().as_ref())
    }
}

struct SystemRandom;

impl SecureRandom for SystemRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        rand::fill(buf).map_err(|_| CryptoError::NoRandomness)
    }
}
