//! Signature algorithms
//!
//! Provides Ed25519 and ML-DSA-65 signature implementations.

use std::sync::OnceLock;

use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use oqs::sig::{Algorithm as OqsSignatureAlgorithm, Sig as OqsSignature};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const ML_DSA65_PUBLIC_KEY_BYTES: usize = 1_952;
const ML_DSA65_SECRET_KEY_BYTES: usize = 4_032;
const ML_DSA65_SIGNATURE_BYTES: usize = 3_309;
const KEYPAIR_VALIDATION_CHALLENGE: &[u8] = b"SkyBridge persisted signing keypair validation v1";

/// Signature algorithm identifiers
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureAlgorithm {
    /// Ed25519 (classic, RFC 8032)
    Ed25519,
    /// ML-DSA-65 (post-quantum, NIST FIPS 204)
    MlDsa65,
    /// P-256 ECDSA (legacy compatibility / SE PoP)
    P256Ecdsa,
}

impl SignatureAlgorithm {
    /// Wire protocol ID for the algorithm
    pub fn wire_id(&self) -> u8 {
        match self {
            SignatureAlgorithm::Ed25519 => 0x01,
            SignatureAlgorithm::MlDsa65 => 0x02,
            SignatureAlgorithm::P256Ecdsa => 0x03,
        }
    }

    /// Parse from wire ID
    pub fn from_wire_id(id: u8) -> Option<Self> {
        match id {
            0x01 => Some(SignatureAlgorithm::Ed25519),
            0x02 => Some(SignatureAlgorithm::MlDsa65),
            0x03 => Some(SignatureAlgorithm::P256Ecdsa),
            _ => None,
        }
    }

    /// Get the public key size in bytes
    pub fn public_key_size(&self) -> usize {
        match self {
            SignatureAlgorithm::Ed25519 => 32,
            SignatureAlgorithm::MlDsa65 => ML_DSA65_PUBLIC_KEY_BYTES,
            SignatureAlgorithm::P256Ecdsa => 65,
        }
    }

    /// Get the signature size in bytes
    pub fn signature_size(&self) -> usize {
        match self {
            SignatureAlgorithm::Ed25519 => 64,
            SignatureAlgorithm::MlDsa65 => ML_DSA65_SIGNATURE_BYTES,
            SignatureAlgorithm::P256Ecdsa => 72,
        }
    }

    /// Is this a post-quantum algorithm?
    pub fn is_pqc(&self) -> bool {
        matches!(self, SignatureAlgorithm::MlDsa65)
    }

    /// Cross-platform current-path protocol label used by Apple clients and the
    /// signaling control plane.
    pub fn protocol_name(&self) -> &'static str {
        match self {
            SignatureAlgorithm::Ed25519 => "Ed25519",
            SignatureAlgorithm::MlDsa65 => "ML-DSA-65",
            SignatureAlgorithm::P256Ecdsa => "P-256-ECDSA",
        }
    }

    /// Parse an Apple-compatible protocol label.
    pub fn from_protocol_name(value: &str) -> Option<Self> {
        match value.trim() {
            "Ed25519" => Some(SignatureAlgorithm::Ed25519),
            "ML-DSA-65" => Some(SignatureAlgorithm::MlDsa65),
            "P-256-ECDSA" => Some(SignatureAlgorithm::P256Ecdsa),
            _ => None,
        }
    }
}

/// Legacy discovery / pre-current-path fingerprint used by older Ubuntu code.
pub fn compute_legacy_public_key_fingerprint(public_key: &[u8]) -> String {
    hex::encode(Sha256::digest(public_key))
}

/// Current-path authoritative fingerprint compatible with Apple clients.
///
/// This is intentionally distinct from the legacy `sha256(pubkey)` fingerprint:
/// it includes the signing algorithm label and key length in the hash preimage.
pub fn compute_authoritative_public_key_fingerprint(
    algorithm: SignatureAlgorithm,
    public_key: &[u8],
) -> String {
    let tag = algorithm.protocol_name().as_bytes();
    let mut data = Vec::with_capacity(2 + tag.len() + 4 + public_key.len());
    data.extend_from_slice(&(tag.len() as u16).to_le_bytes());
    data.extend_from_slice(tag);
    data.extend_from_slice(&(public_key.len() as u32).to_le_bytes());
    data.extend_from_slice(public_key);
    hex::encode(Sha256::digest(&data))
}

/// Signature errors
#[derive(Debug, Error)]
pub enum SignatureError {
    /// Invalid key length
    #[error("Invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength {
        /// Required serialized key length for the selected signature algorithm.
        expected: usize,
        /// Supplied serialized key length.
        got: usize,
    },

    /// Invalid signature
    #[error("Invalid signature")]
    InvalidSignature,

    /// Verification failed
    #[error("Signature verification failed")]
    VerificationFailed,

    /// Key generation failed
    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),

    /// Cryptographic backend unavailable or incompatible with the wire contract
    #[error("Signature backend unavailable: {0}")]
    BackendUnavailable(String),

    /// Signature generation failed
    #[error("Signature generation failed: {0}")]
    SigningFailed(String),
}

/// Signature provider trait
#[async_trait]
pub trait SignatureProvider: Send + Sync {
    /// Get the algorithm type
    fn algorithm(&self) -> SignatureAlgorithm;

    /// Generate a new key pair
    fn generate_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), SignatureError>;

    /// Validate that serialized private and public keys form one exact keypair.
    fn validate_keypair(
        &self,
        private_key: &[u8],
        public_key: &[u8],
    ) -> Result<bool, SignatureError>;

    /// Sign data with a private key
    async fn sign(&self, data: &[u8], private_key: &[u8]) -> Result<Vec<u8>, SignatureError>;

    /// Verify a signature
    async fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, SignatureError>;
}

/// Ed25519 signature provider
pub struct Ed25519Provider;

impl Ed25519Provider {
    /// Create a new Ed25519 provider
    pub fn new() -> Self {
        Self
    }
}

impl Default for Ed25519Provider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SignatureProvider for Ed25519Provider {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Ed25519
    }

    fn generate_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), SignatureError> {
        let mut secret = [0u8; 32];
        rand::rng().fill(&mut secret);
        let signing_key = SigningKey::from_bytes(&secret);
        let verifying_key = signing_key.verifying_key();

        Ok((
            signing_key.to_bytes().to_vec(),
            verifying_key.to_bytes().to_vec(),
        ))
    }

    fn validate_keypair(
        &self,
        private_key: &[u8],
        public_key: &[u8],
    ) -> Result<bool, SignatureError> {
        let private_bytes: [u8; 32] =
            private_key
                .try_into()
                .map_err(|_| SignatureError::InvalidKeyLength {
                    expected: 32,
                    got: private_key.len(),
                })?;
        if public_key.len() != 32 {
            return Err(SignatureError::InvalidKeyLength {
                expected: 32,
                got: public_key.len(),
            });
        }
        let signing_key = SigningKey::from_bytes(&private_bytes);
        Ok(signing_key.verifying_key().to_bytes().as_slice() == public_key)
    }

    async fn sign(&self, data: &[u8], private_key: &[u8]) -> Result<Vec<u8>, SignatureError> {
        let key_bytes: [u8; 32] =
            private_key
                .try_into()
                .map_err(|_| SignatureError::InvalidKeyLength {
                    expected: 32,
                    got: private_key.len(),
                })?;

        let signing_key = SigningKey::from_bytes(&key_bytes);
        let signature: Signature = signing_key.sign(data);

        Ok(signature.to_bytes().to_vec())
    }

    async fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, SignatureError> {
        let key_bytes: [u8; 32] =
            public_key
                .try_into()
                .map_err(|_| SignatureError::InvalidKeyLength {
                    expected: 32,
                    got: public_key.len(),
                })?;

        let sig_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| SignatureError::InvalidSignature)?;

        let verifying_key =
            VerifyingKey::from_bytes(&key_bytes).map_err(|_| SignatureError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);

        Ok(verifying_key.verify(data, &sig).is_ok())
    }
}

/// ML-DSA-65 signature provider.
///
/// IMPORTANT: this uses the standardized ML-DSA-65 implementation, not the
/// pre-standardization Dilithium3 API. Apple's current PQC stack verifies the
/// FIPS 204 form, and the older Dilithium3 signatures are not wire-compatible.
pub struct MlDsa65Provider;

impl MlDsa65Provider {
    /// Create a new ML-DSA-65 provider
    pub fn new() -> Self {
        Self
    }
}

impl Default for MlDsa65Provider {
    fn default() -> Self {
        Self::new()
    }
}

fn oqs_mldsa65() -> Result<&'static OqsSignature, SignatureError> {
    static OQS_MLDSA65: OnceLock<Result<OqsSignature, String>> = OnceLock::new();
    match OQS_MLDSA65.get_or_init(|| {
        oqs::init();
        let scheme = OqsSignature::new(OqsSignatureAlgorithm::MlDsa65)
            .map_err(|err| format!("failed to initialize ML-DSA-65: {err:?}"))?;
        let actual_lengths = (
            scheme.length_public_key(),
            scheme.length_secret_key(),
            scheme.length_signature(),
        );
        let expected_lengths = (
            ML_DSA65_PUBLIC_KEY_BYTES,
            ML_DSA65_SECRET_KEY_BYTES,
            ML_DSA65_SIGNATURE_BYTES,
        );
        if actual_lengths != expected_lengths {
            return Err(format!(
                "ML-DSA-65 length contract mismatch: expected {expected_lengths:?}, got {actual_lengths:?}"
            ));
        }
        Ok(scheme)
    }) {
        Ok(scheme) => Ok(scheme),
        Err(message) => Err(SignatureError::BackendUnavailable(message.clone())),
    }
}

#[async_trait]
impl SignatureProvider for MlDsa65Provider {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::MlDsa65
    }

    fn generate_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), SignatureError> {
        let scheme = oqs_mldsa65()?;
        let (public_key, secret_key) = scheme
            .keypair()
            .map_err(|err| SignatureError::KeyGenerationFailed(format!("{err:?}")))?;
        Ok((secret_key.into_vec(), public_key.into_vec()))
    }

    fn validate_keypair(
        &self,
        private_key: &[u8],
        public_key: &[u8],
    ) -> Result<bool, SignatureError> {
        let scheme = oqs_mldsa65()?;
        let secret_key =
            scheme
                .secret_key_from_bytes(private_key)
                .ok_or(SignatureError::InvalidKeyLength {
                    expected: ML_DSA65_SECRET_KEY_BYTES,
                    got: private_key.len(),
                })?;
        let public_key =
            scheme
                .public_key_from_bytes(public_key)
                .ok_or(SignatureError::InvalidKeyLength {
                    expected: ML_DSA65_PUBLIC_KEY_BYTES,
                    got: public_key.len(),
                })?;
        let signature = scheme
            .sign(KEYPAIR_VALIDATION_CHALLENGE, secret_key)
            .map_err(|error| SignatureError::SigningFailed(format!("{error:?}")))?;
        Ok(scheme
            .verify(KEYPAIR_VALIDATION_CHALLENGE, &signature, public_key)
            .is_ok())
    }

    async fn sign(&self, data: &[u8], private_key: &[u8]) -> Result<Vec<u8>, SignatureError> {
        let scheme = oqs_mldsa65()?;
        let secret_key =
            scheme
                .secret_key_from_bytes(private_key)
                .ok_or(SignatureError::InvalidKeyLength {
                    expected: ML_DSA65_SECRET_KEY_BYTES,
                    got: private_key.len(),
                })?;
        let signature = scheme
            .sign(data, secret_key)
            .map_err(|err| SignatureError::SigningFailed(format!("{err:?}")))?
            .into_vec();
        if signature.len() != ML_DSA65_SIGNATURE_BYTES {
            return Err(SignatureError::SigningFailed(format!(
                "expected {} bytes, got {}",
                ML_DSA65_SIGNATURE_BYTES,
                signature.len()
            )));
        }
        Ok(signature)
    }

    async fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, SignatureError> {
        let scheme = oqs_mldsa65()?;
        let public_key =
            scheme
                .public_key_from_bytes(public_key)
                .ok_or(SignatureError::InvalidKeyLength {
                    expected: ML_DSA65_PUBLIC_KEY_BYTES,
                    got: public_key.len(),
                })?;
        if signature.len() != ML_DSA65_SIGNATURE_BYTES {
            return Err(SignatureError::InvalidSignature);
        }
        let signature = scheme
            .signature_from_bytes(signature)
            .ok_or(SignatureError::InvalidSignature)?;
        Ok(scheme.verify(data, signature, public_key).is_ok())
    }
}

/// P-256 ECDSA signature provider
pub struct P256EcdsaProvider;

impl P256EcdsaProvider {
    /// Create a new P-256 ECDSA provider
    pub fn new() -> Self {
        Self
    }
}

impl Default for P256EcdsaProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SignatureProvider for P256EcdsaProvider {
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::P256Ecdsa
    }

    fn generate_keypair(&self) -> Result<(Vec<u8>, Vec<u8>), SignatureError> {
        let signing_key = loop {
            let mut secret = [0u8; 32];
            rand::rng().fill(&mut secret);
            if let Ok(sk) = P256SigningKey::from_bytes((&secret).into()) {
                break sk;
            }
        };
        let public_key = signing_key
            .verifying_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec();
        Ok((signing_key.to_bytes().to_vec(), public_key))
    }

    fn validate_keypair(
        &self,
        private_key: &[u8],
        public_key: &[u8],
    ) -> Result<bool, SignatureError> {
        let key_bytes: [u8; 32] =
            private_key
                .try_into()
                .map_err(|_| SignatureError::InvalidKeyLength {
                    expected: 32,
                    got: private_key.len(),
                })?;
        if public_key.len() != 65 {
            return Err(SignatureError::InvalidKeyLength {
                expected: 65,
                got: public_key.len(),
            });
        }
        let signing_key = P256SigningKey::from_bytes((&key_bytes).into())
            .map_err(|_| SignatureError::InvalidSignature)?;
        Ok(signing_key.verifying_key().to_sec1_point(false).as_bytes() == public_key)
    }

    async fn sign(&self, data: &[u8], private_key: &[u8]) -> Result<Vec<u8>, SignatureError> {
        let key_bytes: [u8; 32] =
            private_key
                .try_into()
                .map_err(|_| SignatureError::InvalidKeyLength {
                    expected: 32,
                    got: private_key.len(),
                })?;
        let signing_key = P256SigningKey::from_bytes((&key_bytes).into())
            .map_err(|_| SignatureError::InvalidSignature)?;
        let signature: P256Signature = signing_key.sign(data);
        Ok(signature.to_der().as_bytes().to_vec())
    }

    async fn verify(
        &self,
        data: &[u8],
        signature: &[u8],
        public_key: &[u8],
    ) -> Result<bool, SignatureError> {
        if public_key.len() != 65 && public_key.len() != 33 {
            return Err(SignatureError::InvalidKeyLength {
                expected: 65,
                got: public_key.len(),
            });
        }

        let verifying_key = P256VerifyingKey::from_sec1_bytes(public_key)
            .map_err(|_| SignatureError::InvalidSignature)?;

        let parsed_signature = if signature.len() == 64 {
            P256Signature::from_slice(signature).map_err(|_| SignatureError::InvalidSignature)?
        } else {
            P256Signature::from_der(signature).map_err(|_| SignatureError::InvalidSignature)?
        };

        Ok(verifying_key.verify(data, &parsed_signature).is_ok())
    }
}

/// Verify signature data with a specific algorithm.
pub async fn verify_with_algorithm(
    algorithm: SignatureAlgorithm,
    data: &[u8],
    signature: &[u8],
    public_key: &[u8],
) -> Result<bool, SignatureError> {
    match algorithm {
        SignatureAlgorithm::Ed25519 => {
            Ed25519Provider::new()
                .verify(data, signature, public_key)
                .await
        }
        SignatureAlgorithm::MlDsa65 => {
            MlDsa65Provider::new()
                .verify(data, signature, public_key)
                .await
        }
        SignatureAlgorithm::P256Ecdsa => {
            P256EcdsaProvider::new()
                .verify(data, signature, public_key)
                .await
        }
    }
}

/// Validate that persisted signing keys form one exact keypair for `algorithm`.
pub(crate) fn validate_keypair_with_algorithm(
    algorithm: SignatureAlgorithm,
    private_key: &[u8],
    public_key: &[u8],
) -> Result<bool, SignatureError> {
    match algorithm {
        SignatureAlgorithm::Ed25519 => {
            Ed25519Provider::new().validate_keypair(private_key, public_key)
        }
        SignatureAlgorithm::MlDsa65 => {
            MlDsa65Provider::new().validate_keypair(private_key, public_key)
        }
        SignatureAlgorithm::P256Ecdsa => {
            P256EcdsaProvider::new().validate_keypair(private_key, public_key)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ed25519_sign_verify() {
        let provider = Ed25519Provider::new();
        let (private_key, public_key) = provider.generate_keypair().unwrap();

        let message = b"Hello, SkyBridge!";
        let signature = provider.sign(message, &private_key).await.unwrap();

        assert!(
            provider
                .verify(message, &signature, &public_key)
                .await
                .unwrap()
        );

        // Test with wrong message
        let wrong_message = b"Wrong message";
        assert!(
            !provider
                .verify(wrong_message, &signature, &public_key)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_ml_dsa65_sign_verify() {
        let provider = MlDsa65Provider::new();
        let (private_key, public_key) = provider.generate_keypair().unwrap();

        let message = b"Hello, Quantum World!";
        let signature = provider.sign(message, &private_key).await.unwrap();

        assert_eq!(private_key.len(), ML_DSA65_SECRET_KEY_BYTES);
        assert_eq!(public_key.len(), ML_DSA65_PUBLIC_KEY_BYTES);
        assert_eq!(signature.len(), ML_DSA65_SIGNATURE_BYTES);

        assert!(
            provider
                .verify(message, &signature, &public_key)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn ml_dsa65_rejects_invalid_lengths_and_tampering() {
        let provider = MlDsa65Provider::new();
        let (private_key, public_key) = provider.generate_keypair().unwrap();
        let message = b"provider contract";
        let signature = provider.sign(message, &private_key).await.unwrap();

        let mut tampered_signature = signature.clone();
        tampered_signature[0] ^= 0x80;
        assert!(
            !provider
                .verify(message, &tampered_signature, &public_key)
                .await
                .unwrap()
        );
        assert!(
            !provider
                .verify(b"tampered message", &signature, &public_key)
                .await
                .unwrap()
        );

        let short_private_key = &private_key[..private_key.len() - 1];
        assert!(matches!(
            provider.sign(message, short_private_key).await,
            Err(SignatureError::InvalidKeyLength {
                expected: ML_DSA65_SECRET_KEY_BYTES,
                got
            }) if got == short_private_key.len()
        ));

        let short_public_key = &public_key[..public_key.len() - 1];
        assert!(matches!(
            provider.verify(message, &signature, short_public_key).await,
            Err(SignatureError::InvalidKeyLength {
                expected: ML_DSA65_PUBLIC_KEY_BYTES,
                got
            }) if got == short_public_key.len()
        ));

        assert!(matches!(
            provider
                .verify(message, &signature[..signature.len() - 1], &public_key)
                .await,
            Err(SignatureError::InvalidSignature)
        ));
    }

    #[tokio::test]
    async fn test_p256_ecdsa_sign_verify() {
        let provider = P256EcdsaProvider::new();
        let (private_key, public_key) = provider.generate_keypair().unwrap();

        let message = b"Hello, Legacy P-256!";
        let signature = provider.sign(message, &private_key).await.unwrap();

        assert!(
            provider
                .verify(message, &signature, &public_key)
                .await
                .unwrap()
        );

        assert!(
            !provider
                .verify(b"wrong message", &signature, &public_key)
                .await
                .unwrap()
        );
    }
}
