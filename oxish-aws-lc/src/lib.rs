use std::sync::Arc;

use ::aws_lc_rs::{
    aead::{AES_128_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    agreement::{self, ECDH_P384, EphemeralPrivateKey, X25519},
    digest,
    kem::ML_KEM_768,
    rand,
    signature::{
        self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair, UnparsedPublicKey,
    },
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
            PublicKeyAlgorithm::EcdsaSha2Nistp256 => EcdsaSigningKey::generate(
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                PublicKeyAlgorithm::EcdsaSha2Nistp256,
            ),
            PublicKeyAlgorithm::EcdsaSha2Nistp384 => EcdsaSigningKey::generate(
                &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                PublicKeyAlgorithm::EcdsaSha2Nistp384,
            ),
            #[cfg(all(feature = "unstable", not(feature = "fips")))]
            PublicKeyAlgorithm::MlDsa44Ed25519 => {
                let (key, pkcs8) = unstable::CompositeSigningKey::generate(
                    unstable::Composite::MlDsa44Ed25519,
                    &SystemRandom,
                )?;
                Ok((Box::new(key), pkcs8))
            }
            #[cfg(all(feature = "unstable", not(feature = "fips")))]
            PublicKeyAlgorithm::MlDsa87P384 => {
                let (key, pkcs8) = unstable::CompositeSigningKey::generate(
                    unstable::Composite::MlDsa87P384,
                    &SystemRandom,
                )?;
                Ok((Box::new(key), pkcs8))
            }
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn signing_key_from_pkcs8(&self, pkcs8: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        // The PKCS#8 algorithm identifier distinguishes the key type; each loader
        // validates it, so try Ed25519 first and fall back to ECDSA P-256 and P-384.
        #[cfg(all(feature = "unstable", not(feature = "fips")))]
        if let Some((composite, private)) = unstable::Composite::from_pkcs8(pkcs8) {
            return Ok(Box::new(unstable::CompositeSigningKey::new(
                composite, private,
            )?));
        }

        if let Ok(key_pair) = Ed25519KeyPair::from_pkcs8(pkcs8) {
            return Ok(Box::new(Ed25519SigningKey::new(key_pair)));
        }

        if let Ok(key_pair) =
            EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8)
        {
            return Ok(Box::new(EcdsaSigningKey::new(
                key_pair,
                PublicKeyAlgorithm::EcdsaSha2Nistp256,
            )));
        }

        let key_pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8)
            .map_err(|_| CryptoError::KeyRejected)?;
        Ok(Box::new(EcdsaSigningKey::new(
            key_pair,
            PublicKeyAlgorithm::EcdsaSha2Nistp384,
        )))
    }

    fn verifying_key(
        &self,
        key: &[u8],
        algorithm: &PublicKeyAlgorithm<'_>,
    ) -> Result<Arc<dyn VerifyingKey>, CryptoError> {
        match algorithm {
            PublicKeyAlgorithm::EcdsaSha2Nistp256 => Ok(Arc::new(EcdsaVerifyingKey {
                key: UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, key.to_owned()),
            })),
            PublicKeyAlgorithm::EcdsaSha2Nistp384 => Ok(Arc::new(EcdsaVerifyingKey {
                key: UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, key.to_owned()),
            })),
            PublicKeyAlgorithm::Ed25519 => Ok(Arc::new(Ed25519VerifyingKey {
                key: UnparsedPublicKey::new(&signature::ED25519, key.to_owned()),
            })),
            #[cfg(all(feature = "unstable", not(feature = "fips")))]
            PublicKeyAlgorithm::MlDsa44Ed25519 => Ok(Arc::new(
                unstable::CompositeVerifyingKey::new(unstable::Composite::MlDsa44Ed25519, key)?,
            )),
            #[cfg(all(feature = "unstable", not(feature = "fips")))]
            PublicKeyAlgorithm::MlDsa87P384 => Ok(Arc::new(unstable::CompositeVerifyingKey::new(
                unstable::Composite::MlDsa87P384,
                key,
            )?)),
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
            KeyExchangeAlgorithm::EcdhSha2Nistp384 => Ok(&P384Kx),
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn hash(&self, algorithm: &KeyExchangeAlgorithm<'_>) -> Result<&'static dyn Hash, CryptoError> {
        match algorithm {
            KeyExchangeAlgorithm::MlKem768X25519Sha256 | KeyExchangeAlgorithm::Curve25519Sha256 => {
                Ok(&Sha256)
            }
            KeyExchangeAlgorithm::EcdhSha2Nistp384 => Ok(&Sha384),
            _ => Err(CryptoError::UnknownAlgorithm),
        }
    }

    fn supported_algorithms(&self) -> SupportedAlgorithms {
        SupportedAlgorithms {
            key_exchange: &[
                KeyExchangeAlgorithm::MlKem768X25519Sha256,
                KeyExchangeAlgorithm::Curve25519Sha256,
                KeyExchangeAlgorithm::EcdhSha2Nistp384,
            ],
            public_key: &[
                #[cfg(all(feature = "unstable", not(feature = "fips")))]
                PublicKeyAlgorithm::MlDsa44Ed25519,
                #[cfg(all(feature = "unstable", not(feature = "fips")))]
                PublicKeyAlgorithm::MlDsa87P384,
                PublicKeyAlgorithm::EcdsaSha2Nistp256,
                PublicKeyAlgorithm::EcdsaSha2Nistp384,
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
        Ok(Box::new(EcdhKeyExchange(&X25519)))
    }
}

/// The `ecdh-sha2-nistp384` key exchange
struct P384Kx;

impl KeyExchange for P384Kx {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        Ok(Box::new(EcdhKeyExchange(&ECDH_P384)))
    }
}

struct EcdhKeyExchange(&'static agreement::Algorithm);

impl ActiveKeyExchange for EcdhKeyExchange {
    fn complete(self: Box<Self>, peer_public_key: &[u8]) -> Result<AgreedKey, CryptoError> {
        let random = rand::SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(self.0, &random)
            .map_err(|_| CryptoError::KeyGenerationFailed)?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| CryptoError::Unspecified)?
            .as_ref()
            .to_vec();

        let peer = agreement::UnparsedPublicKey::new(self.0, peer_public_key);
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
    use aws_lc_rs::{
        encoding::AsBigEndian,
        signature::{
            ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, ML_DSA_44, ML_DSA_44_SIGNING,
            ML_DSA_87, ML_DSA_87_SIGNING, ParsedPublicKey, PqdsaKeyPair, PqdsaSigningAlgorithm,
            PqdsaVerificationAlgorithm, PqdsaVerifier, VerificationAlgorithm,
        },
    };
    use proto::{SshMlDsa44Ed25519Key, SshMlDsa87P384Key};

    use super::*;

    pub(super) struct CompositeSigningKey {
        composite: Composite,
        mldsa: PqdsaKeyPair,
        classic: ClassicKeyPair,
        public_key: Vec<u8>,
    }

    impl CompositeSigningKey {
        pub(super) fn generate(
            composite: Composite,
            random: &dyn SecureRandom,
        ) -> Result<(Self, Vec<u8>), CryptoError> {
            let mut pkcs8 = composite.pkcs8_prefix().to_vec();
            let start = pkcs8.len();
            match composite {
                Composite::MlDsa44Ed25519 => {
                    pkcs8.resize(start + SshMlDsa44Ed25519Key::SEEDS_LEN, 0);
                    random.fill(&mut pkcs8[start..])?;
                }
                Composite::MlDsa87P384 => {
                    pkcs8.resize(start + MLDSA_SEED_LEN, 0);
                    random.fill(&mut pkcs8[start..])?;

                    let ecdsa = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
                        .map_err(|_| CryptoError::KeyGenerationFailed)?;
                    let scalar = ecdsa
                        .private_key()
                        .as_be_bytes()
                        .map_err(|_| CryptoError::KeyGenerationFailed)?;

                    pkcs8.extend_from_slice(SshMlDsa87P384Key::PKCS8_MIDDLE);
                    pkcs8.extend_from_slice(scalar.as_ref());
                    pkcs8.extend_from_slice(SshMlDsa87P384Key::PKCS8_SUFFIX);
                }
            }

            let key = Self::new(composite, &pkcs8[start..])
                .map_err(|_| CryptoError::KeyGenerationFailed)?;
            Ok((key, pkcs8))
        }

        /// Load a key from the composite private key (RFC 10073 section 4.2)
        ///
        /// That is, the ML-DSA seed followed by the classic private key.
        pub(super) fn new(composite: Composite, private: &[u8]) -> Result<Self, CryptoError> {
            if private.len() != composite.private_len() {
                return Err(CryptoError::KeyRejected);
            }

            let (mldsa, classic) = private.split_at(MLDSA_SEED_LEN);
            let mldsa = PqdsaKeyPair::from_seed(composite.mldsa_signing(), mldsa)
                .map_err(|_| CryptoError::KeyRejected)?;
            let classic = match composite {
                Composite::MlDsa44Ed25519 => ClassicKeyPair::Ed25519(
                    Ed25519KeyPair::from_seed_unchecked(classic)
                        .map_err(|_| CryptoError::KeyRejected)?,
                ),
                Composite::MlDsa87P384 => ClassicKeyPair::EcdsaP384(
                    EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_FIXED_SIGNING, classic)
                        .map_err(|_| CryptoError::KeyRejected)?,
                ),
            };

            let mut public_key = Vec::with_capacity(composite.public_len());
            public_key.extend_from_slice(mldsa.public_key().as_ref());
            public_key.extend_from_slice(match &classic {
                ClassicKeyPair::Ed25519(key) => key.public_key().as_ref(),
                ClassicKeyPair::EcdsaP384(key) => key.public_key().as_ref(),
            });

            Ok(Self {
                composite,
                mldsa,
                classic,
                public_key,
            })
        }
    }

    impl SigningKey for CompositeSigningKey {
        fn sign(&self, message: &[u8]) -> Vec<u8> {
            let message = self.composite.message_representative(message);
            let mut signature = vec![0; self.composite.mldsa_signing().signature_len()];
            if self
                .mldsa
                .sign_with_context(&message, self.composite.label(), &mut signature)
                .is_err()
            {
                return Vec::new();
            }

            match &self.classic {
                ClassicKeyPair::Ed25519(key) => {
                    signature.extend_from_slice(key.sign(&message).as_ref())
                }
                // The fixed-format algorithm yields a 96-byte `r || s` signature; the SSH mpint
                // framing is applied by the protocol layer. aws-lc-rs ignores the supplied RNG
                // for ECDSA signing.
                ClassicKeyPair::EcdsaP384(key) => {
                    match key.sign(&rand::SystemRandom::new(), &message) {
                        Ok(ecdsa) => signature.extend_from_slice(ecdsa.as_ref()),
                        Err(_) => return Vec::new(),
                    }
                }
            }

            signature
        }

        fn public_key(&self) -> &[u8] {
            &self.public_key
        }

        fn algorithm(&self) -> PublicKeyAlgorithm<'static> {
            self.composite.algorithm()
        }
    }

    enum ClassicKeyPair {
        Ed25519(Ed25519KeyPair),
        EcdsaP384(EcdsaKeyPair),
    }

    pub(super) struct CompositeVerifyingKey {
        composite: Composite,
        mldsa: PqdsaVerifier,
        classic: UnparsedPublicKey<Vec<u8>>,
    }

    impl CompositeVerifyingKey {
        pub(super) fn new(composite: Composite, key: &[u8]) -> Result<Self, CryptoError> {
            if key.len() != composite.public_len() {
                return Err(CryptoError::KeyRejected);
            }

            let (mldsa, classic) = key.split_at(composite.mldsa_signing().public_key_len());
            let mldsa = ParsedPublicKey::new(composite.mldsa_verification(), mldsa)
                .map_err(|_| CryptoError::KeyRejected)?;
            let mldsa = PqdsaVerifier::new(&mldsa).map_err(|_| CryptoError::KeyRejected)?;

            Ok(Self {
                composite,
                mldsa,
                classic: UnparsedPublicKey::new(composite.classic_verification(), classic.to_vec()),
            })
        }
    }

    impl VerifyingKey for CompositeVerifyingKey {
        fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
            let Some((mldsa, classic)) =
                signature.split_at_checked(self.composite.mldsa_signing().signature_len())
            else {
                return Err(CryptoError::VerificationFailed);
            };

            let message = self.composite.message_representative(message);
            self.mldsa
                .verify_with_context(&message, self.composite.label(), mldsa)
                .map_err(|_| CryptoError::VerificationFailed)?;
            self.classic
                .verify(&message, classic)
                .map_err(|_| CryptoError::VerificationFailed)
        }
    }

    /// A composite ML-DSA signature algorithm (RFC 10073)
    #[derive(Clone, Copy)]
    pub(super) enum Composite {
        MlDsa44Ed25519,
        MlDsa87P384,
    }

    impl Composite {
        /// Identify the algorithm from a PKCS#8 document and return its composite private key
        pub(super) fn from_pkcs8(pkcs8: &[u8]) -> Option<(Self, &[u8])> {
            [Self::MlDsa44Ed25519, Self::MlDsa87P384]
                .into_iter()
                .find_map(|composite| {
                    let private = pkcs8.strip_prefix(composite.pkcs8_prefix())?;
                    Some((composite, private))
                })
        }

        /// Compute the message representative `M'` (RFC 10073 section 4.2)
        ///
        /// `M' = Prefix || Label || len(ctx) || ctx || SHA512(M)`, with an empty `ctx`.
        fn message_representative(self, message: &[u8]) -> Vec<u8> {
            let hash = digest::digest(&digest::SHA512, message);
            let label = self.label();
            let mut representative =
                Vec::with_capacity(PREFIX.len() + label.len() + 1 + hash.as_ref().len());
            representative.extend_from_slice(PREFIX);
            representative.extend_from_slice(label);
            representative.push(0);
            representative.extend_from_slice(hash.as_ref());
            representative
        }

        fn mldsa_signing(self) -> &'static PqdsaSigningAlgorithm {
            match self {
                Self::MlDsa44Ed25519 => &ML_DSA_44_SIGNING,
                Self::MlDsa87P384 => &ML_DSA_87_SIGNING,
            }
        }

        fn mldsa_verification(self) -> &'static PqdsaVerificationAlgorithm {
            match self {
                Self::MlDsa44Ed25519 => &ML_DSA_44,
                Self::MlDsa87P384 => &ML_DSA_87,
            }
        }

        fn classic_verification(self) -> &'static dyn VerificationAlgorithm {
            match self {
                Self::MlDsa44Ed25519 => &signature::ED25519,
                Self::MlDsa87P384 => &ECDSA_P384_SHA384_FIXED,
            }
        }

        fn label(self) -> &'static [u8] {
            match self {
                Self::MlDsa44Ed25519 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
                Self::MlDsa87P384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            }
        }

        fn pkcs8_prefix(self) -> &'static [u8] {
            match self {
                Self::MlDsa44Ed25519 => SshMlDsa44Ed25519Key::PKCS8_PREFIX,
                Self::MlDsa87P384 => SshMlDsa87P384Key::PKCS8_PREFIX,
            }
        }

        fn private_len(self) -> usize {
            match self {
                Self::MlDsa44Ed25519 => SshMlDsa44Ed25519Key::SEEDS_LEN,
                Self::MlDsa87P384 => SshMlDsa87P384Key::PRIVATE_LEN,
            }
        }

        fn public_len(self) -> usize {
            match self {
                Self::MlDsa44Ed25519 => SshMlDsa44Ed25519Key::PUBLIC_LEN,
                Self::MlDsa87P384 => SshMlDsa87P384Key::PUBLIC_LEN,
            }
        }

        fn algorithm(self) -> PublicKeyAlgorithm<'static> {
            match self {
                Self::MlDsa44Ed25519 => PublicKeyAlgorithm::MlDsa44Ed25519,
                Self::MlDsa87P384 => PublicKeyAlgorithm::MlDsa87P384,
            }
        }
    }

    const MLDSA_SEED_LEN: usize = 32;
    const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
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

struct EcdsaSigningKey {
    key_pair: EcdsaKeyPair,
    public_key: Vec<u8>,
    algorithm: PublicKeyAlgorithm<'static>,
}

impl EcdsaSigningKey {
    fn generate(
        signing: &'static EcdsaSigningAlgorithm,
        algorithm: PublicKeyAlgorithm<'static>,
    ) -> Result<(Box<dyn SigningKey>, Vec<u8>), CryptoError> {
        let key_pair =
            EcdsaKeyPair::generate(signing).map_err(|_| CryptoError::KeyGenerationFailed)?;

        let pkcs8 = key_pair
            .to_pkcs8v1()
            .map_err(|_| CryptoError::Unspecified)?
            .as_ref()
            .to_vec();

        Ok((Box::new(Self::new(key_pair, algorithm)), pkcs8))
    }

    fn new(key_pair: EcdsaKeyPair, algorithm: PublicKeyAlgorithm<'static>) -> Self {
        // `public_key()` returns the point in X9.62 uncompressed form.
        let public_key = key_pair.public_key().as_ref().to_vec();
        Self {
            key_pair,
            public_key,
            algorithm,
        }
    }
}

impl SigningKey for EcdsaSigningKey {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        // The fixed-format algorithm yields a fixed-length `r || s` signature; the SSH mpint
        // framing is applied by the protocol layer. aws-lc-rs ignores the supplied RNG for
        // ECDSA signing.
        match self.key_pair.sign(&rand::SystemRandom::new(), message) {
            Ok(signature) => signature.as_ref().to_vec(),
            Err(_) => Vec::new(),
        }
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn algorithm(&self) -> PublicKeyAlgorithm<'static> {
        self.algorithm.clone()
    }
}

struct EcdsaVerifyingKey {
    key: UnparsedPublicKey<Vec<u8>>,
}

impl VerifyingKey for EcdsaVerifyingKey {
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
        Box::new(Context(digest::Context::new(&digest::SHA256)))
    }

    fn output_len(&self) -> usize {
        digest::SHA256.output_len()
    }
}

struct Sha384;

impl Hash for Sha384 {
    fn start(&self) -> Box<dyn HashContext> {
        Box::new(Context(digest::Context::new(&digest::SHA384)))
    }

    fn output_len(&self) -> usize {
        digest::SHA384.output_len()
    }
}

struct Context(digest::Context);

impl HashContext for Context {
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
