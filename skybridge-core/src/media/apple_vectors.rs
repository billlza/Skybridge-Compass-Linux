//! Cross-language golden vectors for the realtime-media wire format.
//!
//! The expected values were produced by compiling the macOS/iOS implementation
//! (`Sources/SkyBridgeRealtimeMedia/{MediaKeys,MediaPacket,MediaProfile}.swift`)
//! against CryptoKit and printing its output, then pasting the bytes here. They
//! are therefore evidence about the Apple implementation itself, not about this
//! crate's own understanding of it: if the Rust key schedule or header layout
//! drifts by a single byte, these tests fail.
//!
//! Generator inputs, so the vectors can be regenerated:
//!
//! - session id: `session-42`
//! - transcript hash: 32 bytes of `0x09` (and, separately, empty)
//! - send secret: `alpha`, receive secret: `beta`
//! - epoch: 3 (and, separately, 0)
//! - local role: initiator
//! - header: stream 1, sequence 7, timestamp 6720, flags `0x0001`,
//!   direction initiator-to-responder, nonce counter `0x0102030405060708`
//! - payload: 40 bytes where `payload[i] == (i * 7 + 3) & 0xff`

use super::keys::{MediaEndpointRole, MediaKeyMaterial, MediaWireDirection, session_id_hash};
use super::packet::{self, MediaPacketHeader};

const SESSION_ID: &str = "session-42";
const SEND_SECRET: &[u8] = b"alpha";
const RECEIVE_SECRET: &[u8] = b"beta";
const TRANSCRIPT: [u8; 32] = [0x09; 32];
const EPOCH: u32 = 3;

const APPLE_SEND_KEY: &str = "62f79e0ee778636ffd20cd349ffcfb85e12f43db54b6d8e2ae9dcc3df7d8b66f";
const APPLE_SEND_NONCE_SALT: &str = "8d37e9db";
const APPLE_RECEIVE_KEY: &str = "5ccefeb43a8306a5581c331afbe215f78aee8fd51d9bee2d1b86570606d5aa4a";
const APPLE_RECEIVE_NONCE_SALT: &str = "435773c2";
const APPLE_TRANSCRIPT_PREFIX: u64 = 0x5a1e_d8f2_3491_0b9d;
const APPLE_SESSION_ID_HASH: u64 = 0x92e7_6c73_2d82_ec49;

const APPLE_PAYLOAD: &str =
    "030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d14";
const APPLE_PACKET: &str = concat!(
    "53424d41023d0001015a1ed8f234910b9d92e76c732d82ec49",
    "0000000100000000000000070000000000001a4000000003",
    "010203040506070800000028",
    "631d41f8396ecf48a275b58078a9d1338f5b306e024991b5101af734146ca3a3b6a30acbe5a9e6c8",
    "98d919df181da9cd6fb6af9bc84bfdb9",
);

const APPLE_EMPTY_TRANSCRIPT_SEND_KEY: &str =
    "6c15ad14d33ff2953542722949ae01fe1ec1d217ad884a492fde27dce9103c99";
const APPLE_EMPTY_TRANSCRIPT_SEND_NONCE_SALT: &str = "18a0a8c6";
const APPLE_EMPTY_TRANSCRIPT_PREFIX: u64 = 0x6550_9a0e_04e1_a28e;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16).expect("golden vector must be hex")
        })
        .collect()
}

fn initiator_material() -> MediaKeyMaterial {
    MediaKeyMaterial::derive(
        SEND_SECRET,
        RECEIVE_SECRET,
        SESSION_ID,
        &TRANSCRIPT,
        EPOCH,
        MediaEndpointRole::Initiator,
    )
    .expect("derivation must succeed")
}

#[test]
fn key_schedule_matches_the_apple_implementation() {
    let material = initiator_material();

    assert_eq!(hex(material.send.key()), APPLE_SEND_KEY);
    assert_eq!(hex(material.send.nonce_salt()), APPLE_SEND_NONCE_SALT);
    assert_eq!(hex(material.receive.key()), APPLE_RECEIVE_KEY);
    assert_eq!(hex(material.receive.nonce_salt()), APPLE_RECEIVE_NONCE_SALT);
    assert_eq!(material.send.transcript_prefix(), APPLE_TRANSCRIPT_PREFIX);
    assert_eq!(
        material.receive.transcript_prefix(),
        APPLE_TRANSCRIPT_PREFIX
    );
}

#[test]
fn session_id_hash_matches_the_apple_implementation() {
    assert_eq!(session_id_hash(SESSION_ID), APPLE_SESSION_ID_HASH);
}

#[test]
fn an_empty_transcript_hash_derives_the_apple_keys() {
    // CryptoKit treats an empty salt as absent, and so does RFC 5869; this
    // vector pins that the two agree rather than assuming it.
    let material = MediaKeyMaterial::derive(
        SEND_SECRET,
        RECEIVE_SECRET,
        SESSION_ID,
        &[],
        0,
        MediaEndpointRole::Initiator,
    )
    .expect("derivation must succeed");

    assert_eq!(hex(material.send.key()), APPLE_EMPTY_TRANSCRIPT_SEND_KEY);
    assert_eq!(
        hex(material.send.nonce_salt()),
        APPLE_EMPTY_TRANSCRIPT_SEND_NONCE_SALT
    );
    assert_eq!(
        material.send.transcript_prefix(),
        APPLE_EMPTY_TRANSCRIPT_PREFIX
    );
}

#[test]
fn sealing_reproduces_the_apple_datagram_byte_for_byte() {
    let material = initiator_material();
    let header = MediaPacketHeader {
        session_id_hash: APPLE_SESSION_ID_HASH,
        stream_id: 1,
        sequence: 7,
        timestamp_samples: 6_720,
        flags: 0x0001,
        wire_direction: MediaWireDirection::InitiatorToResponder,
        transcript_prefix: APPLE_TRANSCRIPT_PREFIX,
        key_epoch: EPOCH,
        nonce_counter: 0x0102_0304_0506_0708,
    };

    let sealed = packet::seal(&unhex(APPLE_PAYLOAD), &header, &material.send).expect("seal");

    assert_eq!(hex(&sealed), APPLE_PACKET);
    assert_eq!(sealed.len(), 117);
}

#[test]
fn opening_the_apple_datagram_recovers_the_payload() {
    // The responder derives the mirror-image schedule, so its receive keys must
    // open a datagram that the Apple initiator sealed.
    let responder = MediaKeyMaterial::derive(
        RECEIVE_SECRET,
        SEND_SECRET,
        SESSION_ID,
        &TRANSCRIPT,
        EPOCH,
        MediaEndpointRole::Responder,
    )
    .expect("derivation must succeed");

    let opened = packet::open(
        &unhex(APPLE_PACKET),
        &responder.receive,
        Some(APPLE_SESSION_ID_HASH),
        Some(1),
    )
    .expect("the Apple datagram must open");

    assert_eq!(hex(&opened.payload), APPLE_PAYLOAD);
    assert_eq!(opened.header.sequence, 7);
    assert_eq!(opened.header.timestamp_samples, 6_720);
    assert_eq!(opened.header.flags, 0x0001);
    assert_eq!(opened.header.key_epoch, EPOCH);
    assert_eq!(opened.header.nonce_counter, 0x0102_0304_0506_0708);
}

#[test]
fn the_apple_header_fields_land_at_the_documented_offsets() {
    let bytes = unhex(APPLE_PACKET);

    assert_eq!(&bytes[0..4], b"SBMA");
    assert_eq!(bytes[4], 2, "version");
    assert_eq!(bytes[5], 61, "header length");
    assert_eq!(&bytes[6..8], &[0x00, 0x01], "flags");
    assert_eq!(bytes[8], 1, "wire direction");
    assert_eq!(
        u64::from_be_bytes(bytes[9..17].try_into().expect("eight bytes")),
        APPLE_TRANSCRIPT_PREFIX
    );
    assert_eq!(
        u64::from_be_bytes(bytes[17..25].try_into().expect("eight bytes")),
        APPLE_SESSION_ID_HASH
    );
    assert_eq!(
        u32::from_be_bytes(bytes[25..29].try_into().expect("four bytes")),
        1,
        "stream id"
    );
    assert_eq!(
        u64::from_be_bytes(bytes[29..37].try_into().expect("eight bytes")),
        7,
        "sequence"
    );
    assert_eq!(
        u64::from_be_bytes(bytes[37..45].try_into().expect("eight bytes")),
        6_720,
        "timestamp samples"
    );
    assert_eq!(
        u32::from_be_bytes(bytes[45..49].try_into().expect("four bytes")),
        EPOCH
    );
    assert_eq!(
        u64::from_be_bytes(bytes[49..57].try_into().expect("eight bytes")),
        0x0102_0304_0506_0708,
        "nonce counter"
    );
    assert_eq!(
        u32::from_be_bytes(bytes[57..61].try_into().expect("four bytes")),
        40,
        "payload length"
    );
}
