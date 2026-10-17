//! SkyBridge realtime-media key schedule.
//!
//! Byte-compatible with the Apple `SkyBridgeMediaKeyMaterial` implementation:
//! one HKDF-SHA256 expansion per wire direction produces a 32-byte AES-256-GCM
//! key followed by the 4-byte nonce salt used by [`super::packet`].
//!
//! The schedule is deliberately direction-asymmetric. An initiator and a
//! responder that share the same exported secrets still derive different keys
//! for each direction, so a reflected datagram never authenticates.

use sha2::{Digest, Sha256};

use crate::crypto::kdf;
use crate::crypto::provider::CryptoError;

/// HKDF `info` prefix shared with macOS, iOS, and Android.
const MEDIA_INFO_PREFIX: &[u8] = b"skybridge-media-v1";

/// Domain separator for the transcript prefix carried in every media header.
const MEDIA_TRANSCRIPT_DOMAIN: &[u8] = b"SkyBridge-Media-Transcript-v1|";

/// Bytes drawn from HKDF per direction: 32 key bytes plus a 4-byte nonce salt.
const DIRECTION_OKM_LEN: usize = 36;

/// Local endpoint role in the authenticated handshake that produced the secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaEndpointRole {
    /// The peer that sent the first handshake message.
    Initiator,
    /// The peer that answered the first handshake message.
    Responder,
}

/// On-the-wire direction byte carried at header offset 8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MediaWireDirection {
    /// Traffic flowing from the initiator to the responder.
    InitiatorToResponder = 1,
    /// Traffic flowing from the responder to the initiator.
    ResponderToInitiator = 2,
}

impl MediaWireDirection {
    /// Wire byte for this direction.
    pub const fn wire_value(self) -> u8 {
        self as u8
    }

    /// Parses the wire byte, rejecting every value outside the shared enum.
    pub const fn from_wire_value(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::InitiatorToResponder),
            2 => Some(Self::ResponderToInitiator),
            _ => None,
        }
    }
}

/// Sealing or opening material for exactly one direction and one key epoch.
///
/// The struct owns its key bytes and zeroes them on drop. It intentionally does
/// not implement `Clone`: a duplicated direction key is a nonce-reuse hazard.
pub struct MediaDirectionKeys {
    key: [u8; 32],
    nonce_salt: [u8; 4],
    epoch: u32,
    wire_direction: MediaWireDirection,
    transcript_prefix: u64,
}

impl MediaDirectionKeys {
    /// Builds direction keys from already-derived material.
    ///
    /// Used by tests and by callers that received the expansion from another
    /// component; production code should prefer [`MediaKeyMaterial::derive`].
    pub fn new(
        key: [u8; 32],
        nonce_salt: [u8; 4],
        epoch: u32,
        wire_direction: MediaWireDirection,
        transcript_prefix: u64,
    ) -> Self {
        Self {
            key,
            nonce_salt,
            epoch,
            wire_direction,
            transcript_prefix,
        }
    }

    /// AES-256-GCM key bytes.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// First four nonce bytes; the remaining eight are the header nonce counter.
    pub fn nonce_salt(&self) -> &[u8; 4] {
        &self.nonce_salt
    }

    /// Key epoch these keys are bound to.
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Wire direction these keys are bound to.
    pub fn wire_direction(&self) -> MediaWireDirection {
        self.wire_direction
    }

    /// Transcript prefix these keys are bound to.
    pub fn transcript_prefix(&self) -> u64 {
        self.transcript_prefix
    }
}

impl std::fmt::Debug for MediaDirectionKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MediaDirectionKeys")
            .field("epoch", &self.epoch)
            .field("wire_direction", &self.wire_direction)
            .field("transcript_prefix", &self.transcript_prefix)
            .finish_non_exhaustive()
    }
}

impl Drop for MediaDirectionKeys {
    fn drop(&mut self) {
        // Overwrite through a volatile write so the compiler cannot elide it.
        for byte in &mut self.key {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        for byte in &mut self.nonce_salt {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Both directions of a media session at one key epoch.
#[derive(Debug)]
pub struct MediaKeyMaterial {
    /// Keys used to seal locally originated packets.
    pub send: MediaDirectionKeys,
    /// Keys used to open packets received from the peer.
    pub receive: MediaDirectionKeys,
}

impl MediaKeyMaterial {
    /// Derives both directions from the handshake-exported secrets.
    ///
    /// `send_secret` and `receive_secret` are the same exported secrets the
    /// Apple client feeds to `SkyBridgeMediaKeyMaterial.derive`. `session_id` is
    /// the textual session identifier, and `transcript_hash` is the handshake
    /// transcript hash used as the HKDF salt (empty when the caller has none).
    pub fn derive(
        send_secret: &[u8],
        receive_secret: &[u8],
        session_id: &str,
        transcript_hash: &[u8],
        epoch: u32,
        local_role: MediaEndpointRole,
    ) -> Result<Self, CryptoError> {
        let (send_direction, receive_direction) = match local_role {
            MediaEndpointRole::Initiator => (
                MediaWireDirection::InitiatorToResponder,
                MediaWireDirection::ResponderToInitiator,
            ),
            MediaEndpointRole::Responder => (
                MediaWireDirection::ResponderToInitiator,
                MediaWireDirection::InitiatorToResponder,
            ),
        };
        let prefix = transcript_prefix(transcript_hash);
        Ok(Self {
            send: derive_direction(
                send_secret,
                session_id,
                transcript_hash,
                epoch,
                send_direction,
                prefix,
            )?,
            receive: derive_direction(
                receive_secret,
                session_id,
                transcript_hash,
                epoch,
                receive_direction,
                prefix,
            )?,
        })
    }
}

/// Expands one direction of the key schedule.
fn derive_direction(
    base_key: &[u8],
    session_id: &str,
    transcript_hash: &[u8],
    epoch: u32,
    wire_direction: MediaWireDirection,
    transcript_prefix: u64,
) -> Result<MediaDirectionKeys, CryptoError> {
    let mut info = Vec::with_capacity(MEDIA_INFO_PREFIX.len() + session_id.len() + 8);
    info.extend_from_slice(MEDIA_INFO_PREFIX);
    info.push(0);
    info.extend_from_slice(session_id.as_bytes());
    info.push(0);
    info.push(wire_direction.wire_value());
    info.push(0);
    info.extend_from_slice(&epoch.to_be_bytes());

    let okm = kdf::derive_key(base_key, Some(transcript_hash), &info, DIRECTION_OKM_LEN)?;

    let mut key = [0u8; 32];
    key.copy_from_slice(&okm[..32]);
    let mut nonce_salt = [0u8; 4];
    nonce_salt.copy_from_slice(&okm[32..DIRECTION_OKM_LEN]);

    Ok(MediaDirectionKeys::new(
        key,
        nonce_salt,
        epoch,
        wire_direction,
        transcript_prefix,
    ))
}

/// Truncated, domain-separated transcript commitment carried in every header.
pub fn transcript_prefix(transcript_hash: &[u8]) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(MEDIA_TRANSCRIPT_DOMAIN);
    hasher.update(transcript_hash);
    let digest = hasher.finalize();
    u64::from_be_bytes(
        digest[..8]
            .try_into()
            .expect("SHA-256 always yields at least eight bytes"),
    )
}

/// Truncated hash of the textual session identifier carried at header offset 17.
pub fn session_id_hash(session_id: &str) -> u64 {
    let digest = Sha256::digest(session_id.as_bytes());
    u64::from_be_bytes(
        digest[..8]
            .try_into()
            .expect("SHA-256 always yields at least eight bytes"),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        MediaEndpointRole, MediaKeyMaterial, MediaWireDirection, session_id_hash, transcript_prefix,
    };

    #[test]
    fn wire_direction_round_trips_only_defined_values() {
        assert_eq!(
            MediaWireDirection::from_wire_value(1),
            Some(MediaWireDirection::InitiatorToResponder)
        );
        assert_eq!(
            MediaWireDirection::from_wire_value(2),
            Some(MediaWireDirection::ResponderToInitiator)
        );
        assert_eq!(MediaWireDirection::from_wire_value(0), None);
        assert_eq!(MediaWireDirection::from_wire_value(3), None);
    }

    #[test]
    fn initiator_and_responder_agree_on_both_directions() {
        let alpha = b"alpha-secret-bytes";
        let beta = b"beta-secret-bytes";
        let transcript = [7u8; 32];

        let initiator = MediaKeyMaterial::derive(
            alpha,
            beta,
            "session-42",
            &transcript,
            0,
            MediaEndpointRole::Initiator,
        )
        .expect("initiator derivation must succeed");
        let responder = MediaKeyMaterial::derive(
            beta,
            alpha,
            "session-42",
            &transcript,
            0,
            MediaEndpointRole::Responder,
        )
        .expect("responder derivation must succeed");

        assert_eq!(initiator.send.key(), responder.receive.key());
        assert_eq!(initiator.send.nonce_salt(), responder.receive.nonce_salt());
        assert_eq!(initiator.receive.key(), responder.send.key());
        assert_eq!(
            initiator.send.wire_direction(),
            MediaWireDirection::InitiatorToResponder
        );
        assert_eq!(
            responder.send.wire_direction(),
            MediaWireDirection::ResponderToInitiator
        );
    }

    #[test]
    fn direction_keys_differ_within_one_session() {
        let secret = b"identical-secret";
        let material = MediaKeyMaterial::derive(
            secret,
            secret,
            "session-42",
            &[],
            0,
            MediaEndpointRole::Initiator,
        )
        .expect("derivation must succeed");

        assert_ne!(material.send.key(), material.receive.key());
    }

    #[test]
    fn epoch_change_rotates_keys() {
        let secret = b"epoch-secret";
        let first = MediaKeyMaterial::derive(
            secret,
            secret,
            "session-42",
            &[],
            0,
            MediaEndpointRole::Initiator,
        )
        .expect("derivation must succeed");
        let second = MediaKeyMaterial::derive(
            secret,
            secret,
            "session-42",
            &[],
            1,
            MediaEndpointRole::Initiator,
        )
        .expect("derivation must succeed");

        assert_ne!(first.send.key(), second.send.key());
        assert_eq!(first.send.epoch(), 0);
        assert_eq!(second.send.epoch(), 1);
    }

    #[test]
    fn session_id_hash_matches_apple_truncation() {
        // SHA-256("session-42") truncated to its first eight bytes, big-endian.
        let expected = {
            use sha2::{Digest, Sha256};
            let digest = Sha256::digest(b"session-42");
            u64::from_be_bytes(digest[..8].try_into().expect("eight bytes"))
        };
        assert_eq!(session_id_hash("session-42"), expected);
    }

    #[test]
    fn transcript_prefix_is_domain_separated() {
        assert_ne!(transcript_prefix(&[]), transcript_prefix(&[0u8; 32]));
    }
}
