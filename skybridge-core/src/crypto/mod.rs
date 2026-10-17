//! Cryptography module
//!
//! Provides cryptographic primitives and protocols compatible with
//! macOS/Android implementations, including post-quantum algorithms.

pub mod aead;
pub mod kem;
pub mod provider;
pub mod qperiapt;
pub mod signature;
pub mod suite;

pub use aead::{AeadProvider, AesGcmProvider, ChaChaPolyProvider};
pub use kem::{KemProvider, MlKem768Provider, X25519Provider, XWingProvider};
pub use provider::{CryptoProvider, HpkeSealedBox};
pub use signature::{Ed25519Provider, MlDsa65Provider, SignatureAlgorithm, SignatureProvider};
pub use suite::{CryptoSuite, CryptoSuiteId};

/// Key derivation with HKDF-SHA256
pub mod kdf {
    use hkdf::Hkdf;
    use sha2::Sha256;

    use super::provider::CryptoError;

    /// Independent keys for the control, video, and file channels, in that order.
    ///
    /// The alias preserves the existing public tuple contract while giving the
    /// compound return type one protocol-level name.
    pub type SessionKeys = (Vec<u8>, Vec<u8>, Vec<u8>);

    /// Derive a key using HKDF-SHA256
    pub fn derive_key(
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: &[u8],
        output_len: usize,
    ) -> Result<Vec<u8>, CryptoError> {
        let hkdf = Hkdf::<Sha256>::new(salt, ikm);
        let mut output = vec![0u8; output_len];
        hkdf.expand(info, &mut output)
            .map_err(|_| CryptoError::KeyDerivationFailed)?;
        Ok(output)
    }

    /// Derive multiple keys from the same IKM
    pub fn derive_session_keys(
        shared_secret: &[u8],
        transcript: &[u8],
    ) -> Result<SessionKeys, CryptoError> {
        let salt = crate::domain_separator::KEY_DERIVATION;

        // Derive keys for different channels
        let control_key = derive_key(
            shared_secret,
            Some(salt),
            &[transcript, b"control"].concat(),
            32,
        )?;
        let video_key = derive_key(
            shared_secret,
            Some(salt),
            &[transcript, b"video"].concat(),
            32,
        )?;
        let file_key = derive_key(
            shared_secret,
            Some(salt),
            &[transcript, b"file"].concat(),
            32,
        )?;

        Ok((control_key, video_key, file_key))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn oversized_hkdf_output_is_a_typed_error() {
            let result = derive_key(b"input", None, b"test", 255 * 32 + 1);

            assert!(matches!(result, Err(CryptoError::KeyDerivationFailed)));
        }

        #[test]
        fn session_keys_are_channel_separated() {
            let (control, video, file) =
                derive_session_keys(b"shared secret", b"authenticated transcript")
                    .expect("valid HKDF inputs must derive session keys");

            assert_eq!(control.len(), 32);
            assert_eq!(video.len(), 32);
            assert_eq!(file.len(), 32);
            assert_ne!(control, video);
            assert_ne!(control, file);
            assert_ne!(video, file);
        }
    }
}
