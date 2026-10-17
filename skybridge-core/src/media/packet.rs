//! SBMA v2 realtime-media datagram codec.
//!
//! Byte-compatible with the Apple `SkyBridgeMediaPacketCodec`. One datagram is:
//!
//! ```text
//! offset  size  field
//!      0     4  magic          0x53_42_4D_41 ("SBMA"), big-endian
//!      4     1  version        2
//!      5     1  header length  61
//!      6     2  flags          big-endian
//!      8     1  wire direction 1 = initiator->responder, 2 = responder->initiator
//!      9     8  transcript prefix   big-endian
//!     17     8  session id hash     big-endian
//!     25     4  stream id           big-endian
//!     29     8  sequence            big-endian
//!     37     8  timestamp (samples) big-endian
//!     45     4  key epoch           big-endian
//!     49     8  nonce counter       big-endian
//!     57     4  payload length      big-endian
//!     61     N  AES-256-GCM ciphertext
//!   61+N    16  AES-256-GCM tag
//! ```
//!
//! The full 61-byte header is the AEAD associated data, so every routing field
//! is authenticated. The nonce is `nonce_salt || nonce_counter`, which keeps the
//! 96-bit nonce unique for as long as the sender never reuses a counter within
//! one epoch.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use thiserror::Error;

use super::keys::{MediaDirectionKeys, MediaWireDirection};

/// Magic prefix identifying a SkyBridge media datagram.
pub const MEDIA_PACKET_MAGIC: u32 = 0x5342_4D41;

/// Wire version implemented by this codec.
pub const MEDIA_PACKET_VERSION: u8 = 2;

/// Fixed header length in bytes.
pub const MEDIA_PACKET_HEADER_LEN: usize = 61;

/// AES-256-GCM tag length in bytes.
pub const MEDIA_PACKET_TAG_LEN: usize = 16;

/// Largest plaintext payload one datagram may carry.
///
/// Chosen so a sealed packet stays inside a conservative 1200-byte path MTU
/// even after the header, the tag, and IPv6 plus UDP overhead.
pub const MEDIA_PACKET_MAX_PAYLOAD: usize = 1_100;

/// Smallest byte count that can possibly be a valid packet.
pub const MEDIA_PACKET_MIN_LEN: usize = MEDIA_PACKET_HEADER_LEN + MEDIA_PACKET_TAG_LEN;

/// Largest byte count a valid packet can reach.
pub const MEDIA_PACKET_MAX_LEN: usize = MEDIA_PACKET_MIN_LEN + MEDIA_PACKET_MAX_PAYLOAD;

/// Default stream identifier for the primary audio stream.
pub const MEDIA_DEFAULT_STREAM_ID: u32 = 1;

/// Failures raised while sealing or opening a media datagram.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MediaPacketError {
    /// The plaintext payload exceeds [`MEDIA_PACKET_MAX_PAYLOAD`].
    #[error("media payload too large: {0} bytes")]
    PayloadTooLarge(usize),

    /// The datagram is structurally invalid: short, truncated, or over-long.
    #[error("malformed media packet")]
    Malformed,

    /// The datagram does not start with [`MEDIA_PACKET_MAGIC`].
    #[error("unsupported media magic: {0:#010x}")]
    UnsupportedMagic(u32),

    /// The datagram declares a version this build does not implement.
    #[error("unsupported media version: {0}")]
    UnsupportedVersion(u8),

    /// The datagram belongs to a different key epoch than the supplied keys.
    #[error("media key epoch mismatch: expected {expected}, got {actual}")]
    EpochMismatch {
        /// Epoch the supplied keys are bound to.
        expected: u32,
        /// Epoch carried in the packet header.
        actual: u32,
    },

    /// The datagram belongs to a different session than the caller expected.
    #[error("media session mismatch: expected {expected:#018x}, got {actual:#018x}")]
    SessionMismatch {
        /// Session hash the caller expected.
        expected: u64,
        /// Session hash carried in the packet header.
        actual: u64,
    },

    /// The datagram belongs to a different stream than the caller expected.
    #[error("media stream mismatch: expected {expected}, got {actual}")]
    StreamMismatch {
        /// Stream identifier the caller expected.
        expected: u32,
        /// Stream identifier carried in the packet header.
        actual: u32,
    },

    /// The datagram travels in a direction the supplied keys cannot open.
    ///
    /// This is the check that rejects reflected packets.
    #[error("media direction mismatch: expected {expected}, got {actual}")]
    DirectionMismatch {
        /// Direction byte the supplied keys are bound to.
        expected: u8,
        /// Direction byte carried in the packet header.
        actual: u8,
    },

    /// The datagram commits to a different handshake transcript.
    #[error("media transcript mismatch: expected {expected:#018x}, got {actual:#018x}")]
    TranscriptMismatch {
        /// Transcript prefix the supplied keys are bound to.
        expected: u64,
        /// Transcript prefix carried in the packet header.
        actual: u64,
    },

    /// The AEAD tag did not verify.
    #[error("media packet authentication failed")]
    AuthenticationFailed,
}

/// Parsed, authenticated media header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaPacketHeader {
    /// Truncated hash of the textual session identifier.
    pub session_id_hash: u64,
    /// Logical stream inside the session.
    pub stream_id: u32,
    /// Monotonic per-direction packet counter used for reorder and replay logic.
    pub sequence: u64,
    /// Presentation timestamp in codec samples.
    pub timestamp_samples: u64,
    /// Codec-defined flag bits.
    pub flags: u16,
    /// Direction this packet travels in.
    pub wire_direction: MediaWireDirection,
    /// Truncated commitment to the handshake transcript.
    pub transcript_prefix: u64,
    /// Key epoch this packet was sealed under.
    pub key_epoch: u32,
    /// AEAD nonce counter; must never repeat within one epoch and direction.
    pub nonce_counter: u64,
}

impl MediaPacketHeader {
    /// Builds a header for the primary stream with no flags set.
    pub fn new(
        session_id_hash: u64,
        sequence: u64,
        timestamp_samples: u64,
        wire_direction: MediaWireDirection,
        transcript_prefix: u64,
        key_epoch: u32,
        nonce_counter: u64,
    ) -> Self {
        Self {
            session_id_hash,
            stream_id: MEDIA_DEFAULT_STREAM_ID,
            sequence,
            timestamp_samples,
            flags: 0,
            wire_direction,
            transcript_prefix,
            key_epoch,
            nonce_counter,
        }
    }

    /// Serializes the authenticated 61-byte header.
    fn encode(&self, payload_len: u32) -> [u8; MEDIA_PACKET_HEADER_LEN] {
        let mut header = [0u8; MEDIA_PACKET_HEADER_LEN];
        header[0..4].copy_from_slice(&MEDIA_PACKET_MAGIC.to_be_bytes());
        header[4] = MEDIA_PACKET_VERSION;
        header[5] = MEDIA_PACKET_HEADER_LEN as u8;
        header[6..8].copy_from_slice(&self.flags.to_be_bytes());
        header[8] = self.wire_direction.wire_value();
        header[9..17].copy_from_slice(&self.transcript_prefix.to_be_bytes());
        header[17..25].copy_from_slice(&self.session_id_hash.to_be_bytes());
        header[25..29].copy_from_slice(&self.stream_id.to_be_bytes());
        header[29..37].copy_from_slice(&self.sequence.to_be_bytes());
        header[37..45].copy_from_slice(&self.timestamp_samples.to_be_bytes());
        header[45..49].copy_from_slice(&self.key_epoch.to_be_bytes());
        header[49..57].copy_from_slice(&self.nonce_counter.to_be_bytes());
        header[57..61].copy_from_slice(&payload_len.to_be_bytes());
        header
    }
}

/// A datagram that has been opened and authenticated.
#[derive(Debug, Clone)]
pub struct OpenedMediaPacket {
    /// Authenticated routing metadata.
    pub header: MediaPacketHeader,
    /// Recovered plaintext payload, typically one Opus frame.
    pub payload: Vec<u8>,
}

/// Seals one payload into a complete SBMA v2 datagram.
///
/// The header binding checks run before the AEAD call so a caller that mixes up
/// epochs, directions, or transcripts fails loudly instead of emitting a packet
/// the peer would silently drop.
pub fn seal(
    payload: &[u8],
    header: &MediaPacketHeader,
    keys: &MediaDirectionKeys,
) -> Result<Vec<u8>, MediaPacketError> {
    if payload.len() > MEDIA_PACKET_MAX_PAYLOAD {
        return Err(MediaPacketError::PayloadTooLarge(payload.len()));
    }
    if header.key_epoch != keys.epoch() {
        return Err(MediaPacketError::EpochMismatch {
            expected: keys.epoch(),
            actual: header.key_epoch,
        });
    }
    if header.wire_direction != keys.wire_direction() {
        return Err(MediaPacketError::DirectionMismatch {
            expected: keys.wire_direction().wire_value(),
            actual: header.wire_direction.wire_value(),
        });
    }
    if header.transcript_prefix != keys.transcript_prefix() {
        return Err(MediaPacketError::TranscriptMismatch {
            expected: keys.transcript_prefix(),
            actual: header.transcript_prefix,
        });
    }

    let encoded_header = header.encode(payload.len() as u32);
    let cipher = Aes256Gcm::new_from_slice(keys.key())
        .map_err(|_| MediaPacketError::AuthenticationFailed)?;
    let nonce_bytes = Nonce::from(nonce(keys.nonce_salt(), header.nonce_counter));
    let sealed = cipher
        .encrypt(
            &nonce_bytes,
            Payload {
                msg: payload,
                aad: &encoded_header,
            },
        )
        .map_err(|_| MediaPacketError::AuthenticationFailed)?;

    let mut packet = Vec::with_capacity(MEDIA_PACKET_HEADER_LEN + sealed.len());
    packet.extend_from_slice(&encoded_header);
    packet.extend_from_slice(&sealed);
    Ok(packet)
}

/// Parses the header without authenticating the payload.
///
/// Callers use this to route a datagram to the right session before spending an
/// AEAD open. It validates every structural invariant, so a header that parses
/// is safe to index into, but it proves nothing about authenticity.
pub fn peek_header(packet: &[u8]) -> Result<MediaPacketHeader, MediaPacketError> {
    if packet.len() < MEDIA_PACKET_MIN_LEN || packet.len() > MEDIA_PACKET_MAX_LEN {
        return Err(MediaPacketError::Malformed);
    }
    let magic = read_u32(packet, 0);
    if magic != MEDIA_PACKET_MAGIC {
        return Err(MediaPacketError::UnsupportedMagic(magic));
    }
    let version = packet[4];
    if version != MEDIA_PACKET_VERSION {
        return Err(MediaPacketError::UnsupportedVersion(version));
    }
    if usize::from(packet[5]) != MEDIA_PACKET_HEADER_LEN {
        return Err(MediaPacketError::Malformed);
    }
    let direction_raw = packet[8];
    let Some(wire_direction) = MediaWireDirection::from_wire_value(direction_raw) else {
        return Err(MediaPacketError::DirectionMismatch {
            expected: 0,
            actual: direction_raw,
        });
    };
    let payload_len = read_u32(packet, 57) as usize;
    if payload_len > MEDIA_PACKET_MAX_PAYLOAD
        || packet.len() != MEDIA_PACKET_HEADER_LEN + payload_len + MEDIA_PACKET_TAG_LEN
    {
        return Err(MediaPacketError::Malformed);
    }

    Ok(MediaPacketHeader {
        session_id_hash: read_u64(packet, 17),
        stream_id: read_u32(packet, 25),
        sequence: read_u64(packet, 29),
        timestamp_samples: read_u64(packet, 37),
        flags: read_u16(packet, 6),
        wire_direction,
        transcript_prefix: read_u64(packet, 9),
        key_epoch: read_u32(packet, 45),
        nonce_counter: read_u64(packet, 49),
    })
}

/// Authenticates and decrypts one SBMA v2 datagram.
///
/// `expected_session_id_hash` and `expected_stream_id` are optional narrowing
/// checks; supply them whenever the caller already knows which session and
/// stream the socket belongs to.
pub fn open(
    packet: &[u8],
    keys: &MediaDirectionKeys,
    expected_session_id_hash: Option<u64>,
    expected_stream_id: Option<u32>,
) -> Result<OpenedMediaPacket, MediaPacketError> {
    let header = peek_header(packet)?;
    if header.key_epoch != keys.epoch() {
        return Err(MediaPacketError::EpochMismatch {
            expected: keys.epoch(),
            actual: header.key_epoch,
        });
    }
    if let Some(expected) = expected_session_id_hash
        && header.session_id_hash != expected
    {
        return Err(MediaPacketError::SessionMismatch {
            expected,
            actual: header.session_id_hash,
        });
    }
    if let Some(expected) = expected_stream_id
        && header.stream_id != expected
    {
        return Err(MediaPacketError::StreamMismatch {
            expected,
            actual: header.stream_id,
        });
    }
    if header.wire_direction != keys.wire_direction() {
        return Err(MediaPacketError::DirectionMismatch {
            expected: keys.wire_direction().wire_value(),
            actual: header.wire_direction.wire_value(),
        });
    }
    if header.transcript_prefix != keys.transcript_prefix() {
        return Err(MediaPacketError::TranscriptMismatch {
            expected: keys.transcript_prefix(),
            actual: header.transcript_prefix,
        });
    }

    let cipher = Aes256Gcm::new_from_slice(keys.key())
        .map_err(|_| MediaPacketError::AuthenticationFailed)?;
    let nonce_bytes = Nonce::from(nonce(keys.nonce_salt(), header.nonce_counter));
    let payload = cipher
        .decrypt(
            &nonce_bytes,
            Payload {
                msg: &packet[MEDIA_PACKET_HEADER_LEN..],
                aad: &packet[..MEDIA_PACKET_HEADER_LEN],
            },
        )
        .map_err(|_| MediaPacketError::AuthenticationFailed)?;

    Ok(OpenedMediaPacket { header, payload })
}

/// Returns true when the datagram looks like a SkyBridge media packet.
///
/// The media socket also carries JSON relay-control frames, which always start
/// with `{`. Discriminating on the magic keeps the two framings apart without
/// parsing either one.
pub fn looks_like_media_packet(datagram: &[u8]) -> bool {
    datagram.len() >= 4 && read_u32(datagram, 0) == MEDIA_PACKET_MAGIC
}

/// Builds the 96-bit AEAD nonce from the direction salt and the header counter.
fn nonce(salt: &[u8; 4], counter: u64) -> [u8; 12] {
    let mut bytes = [0u8; 12];
    bytes[..4].copy_from_slice(salt);
    bytes[4..].copy_from_slice(&counter.to_be_bytes());
    bytes
}

fn read_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

fn read_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn read_u64(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&data[offset..offset + 8]);
    u64::from_be_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::{
        MEDIA_PACKET_HEADER_LEN, MEDIA_PACKET_MAGIC, MEDIA_PACKET_MAX_PAYLOAD,
        MEDIA_PACKET_TAG_LEN, MEDIA_PACKET_VERSION, MediaPacketError, MediaPacketHeader, open,
        peek_header, seal,
    };
    use crate::media::keys::{
        MediaDirectionKeys, MediaEndpointRole, MediaKeyMaterial, MediaWireDirection,
    };

    fn material(role: MediaEndpointRole) -> MediaKeyMaterial {
        let (send, receive) = match role {
            MediaEndpointRole::Initiator => (b"alpha".as_slice(), b"beta".as_slice()),
            MediaEndpointRole::Responder => (b"beta".as_slice(), b"alpha".as_slice()),
        };
        MediaKeyMaterial::derive(send, receive, "session-42", &[9u8; 32], 3, role)
            .expect("derivation must succeed")
    }

    fn header_for(keys: &MediaDirectionKeys, sequence: u64) -> MediaPacketHeader {
        MediaPacketHeader::new(
            crate::media::keys::session_id_hash("session-42"),
            sequence,
            sequence * 960,
            keys.wire_direction(),
            keys.transcript_prefix(),
            keys.epoch(),
            sequence,
        )
    }

    #[test]
    fn seal_open_round_trips_between_roles() {
        let initiator = material(MediaEndpointRole::Initiator);
        let responder = material(MediaEndpointRole::Responder);
        let payload = b"opus-frame-bytes";

        let packet = seal(payload, &header_for(&initiator.send, 1), &initiator.send)
            .expect("seal must succeed");
        let opened = open(&packet, &responder.receive, None, None).expect("open must succeed");

        assert_eq!(opened.payload, payload);
        assert_eq!(opened.header.sequence, 1);
        assert_eq!(opened.header.timestamp_samples, 960);
        assert_eq!(opened.header.key_epoch, 3);
    }

    #[test]
    fn wire_layout_matches_the_apple_header() {
        let initiator = material(MediaEndpointRole::Initiator);
        let payload = [0xABu8; 40];
        let packet =
            seal(&payload, &header_for(&initiator.send, 7), &initiator.send).expect("seal");

        assert_eq!(
            packet.len(),
            MEDIA_PACKET_HEADER_LEN + payload.len() + MEDIA_PACKET_TAG_LEN
        );
        assert_eq!(
            u32::from_be_bytes(packet[0..4].try_into().expect("four bytes")),
            MEDIA_PACKET_MAGIC
        );
        assert_eq!(packet[4], MEDIA_PACKET_VERSION);
        assert_eq!(usize::from(packet[5]), MEDIA_PACKET_HEADER_LEN);
        assert_eq!(
            packet[8],
            MediaWireDirection::InitiatorToResponder.wire_value()
        );
        assert_eq!(
            u64::from_be_bytes(packet[29..37].try_into().expect("eight bytes")),
            7
        );
        assert_eq!(
            u32::from_be_bytes(packet[57..61].try_into().expect("four bytes")) as usize,
            payload.len()
        );
    }

    #[test]
    fn reflected_packet_is_rejected() {
        let initiator = material(MediaEndpointRole::Initiator);
        let packet =
            seal(b"payload", &header_for(&initiator.send, 1), &initiator.send).expect("seal");

        // Feeding a locally sealed packet back into the local receive keys must
        // fail on the direction binding, never on the AEAD tag.
        let error = open(&packet, &initiator.receive, None, None).expect_err("must reject");
        assert!(matches!(error, MediaPacketError::DirectionMismatch { .. }));
    }

    #[test]
    fn tampered_header_fails_authentication() {
        let initiator = material(MediaEndpointRole::Initiator);
        let responder = material(MediaEndpointRole::Responder);
        let mut packet =
            seal(b"payload", &header_for(&initiator.send, 1), &initiator.send).expect("seal");

        // Flip one bit inside the authenticated flags field.
        packet[6] ^= 0x01;

        assert_eq!(
            open(&packet, &responder.receive, None, None).expect_err("must reject"),
            MediaPacketError::AuthenticationFailed
        );
    }

    #[test]
    fn epoch_mismatch_is_reported_before_decryption() {
        let initiator = material(MediaEndpointRole::Initiator);
        let responder = MediaKeyMaterial::derive(
            b"beta",
            b"alpha",
            "session-42",
            &[9u8; 32],
            4,
            MediaEndpointRole::Responder,
        )
        .expect("derivation");
        let packet =
            seal(b"payload", &header_for(&initiator.send, 1), &initiator.send).expect("seal");

        assert_eq!(
            open(&packet, &responder.receive, None, None).expect_err("must reject"),
            MediaPacketError::EpochMismatch {
                expected: 4,
                actual: 3
            }
        );
    }

    #[test]
    fn session_and_stream_narrowing_are_enforced() {
        let initiator = material(MediaEndpointRole::Initiator);
        let responder = material(MediaEndpointRole::Responder);
        let packet =
            seal(b"payload", &header_for(&initiator.send, 1), &initiator.send).expect("seal");

        assert!(matches!(
            open(&packet, &responder.receive, Some(0), None).expect_err("must reject"),
            MediaPacketError::SessionMismatch { .. }
        ));
        assert!(matches!(
            open(&packet, &responder.receive, None, Some(9)).expect_err("must reject"),
            MediaPacketError::StreamMismatch {
                expected: 9,
                actual: 1
            }
        ));
    }

    #[test]
    fn oversized_payload_is_refused() {
        let initiator = material(MediaEndpointRole::Initiator);
        let payload = vec![0u8; MEDIA_PACKET_MAX_PAYLOAD + 1];

        assert_eq!(
            seal(&payload, &header_for(&initiator.send, 1), &initiator.send)
                .expect_err("must reject"),
            MediaPacketError::PayloadTooLarge(MEDIA_PACKET_MAX_PAYLOAD + 1)
        );
    }

    #[test]
    fn truncated_and_overlong_packets_are_malformed() {
        let initiator = material(MediaEndpointRole::Initiator);
        let packet =
            seal(b"payload", &header_for(&initiator.send, 1), &initiator.send).expect("seal");

        assert_eq!(
            peek_header(&packet[..packet.len() - 1]).expect_err("must reject"),
            MediaPacketError::Malformed
        );

        let mut padded = packet.clone();
        padded.push(0);
        assert_eq!(
            peek_header(&padded).expect_err("must reject"),
            MediaPacketError::Malformed
        );
    }

    #[test]
    fn foreign_magic_and_version_are_reported_distinctly() {
        let initiator = material(MediaEndpointRole::Initiator);
        let mut packet =
            seal(b"payload", &header_for(&initiator.send, 1), &initiator.send).expect("seal");

        let mut foreign = packet.clone();
        foreign[0] = 0x7B;
        assert!(matches!(
            peek_header(&foreign).expect_err("must reject"),
            MediaPacketError::UnsupportedMagic(_)
        ));

        packet[4] = 1;
        assert_eq!(
            peek_header(&packet).expect_err("must reject"),
            MediaPacketError::UnsupportedVersion(1)
        );
    }

    #[test]
    fn json_relay_control_frames_are_not_media_packets() {
        assert!(!super::looks_like_media_packet(
            br#"{"type":"bind-result"}"#
        ));
        assert!(!super::looks_like_media_packet(b"{"));

        let initiator = material(MediaEndpointRole::Initiator);
        let packet =
            seal(b"payload", &header_for(&initiator.send, 1), &initiator.send).expect("seal");
        assert!(super::looks_like_media_packet(&packet));
    }
}
