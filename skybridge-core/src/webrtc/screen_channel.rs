//! Framing on Apple's reliable, ordered `skybridge-screen` DataChannel.
//! These headers are not application authentication. A completed payload must
//! still pass SBWC authentication, the remote-desktop lane and replay admission.
use crate::p2p::{DEFAULT_MAX_FRAME_SIZE, FrameDecoder, P2PError};
use std::time::{Duration, Instant};

pub(super) const MAX_SCREEN_MESSAGE_BYTES: usize = 256 * 1024;
const HEADER_BYTES: usize = 36;
const MAX_CHUNKS: u32 = 4096;
const ASSEMBLY_DEADLINE: Duration = Duration::from_secs(10);

struct Assembly {
    id: u64,
    count: u32,
    total: usize,
    next: u32,
    bytes: Vec<u8>,
}

pub(super) struct ScreenChannelDecoder {
    framed: FrameDecoder,
    assembly: Option<Assembly>,
    started: Option<Instant>,
}

fn invalid(reason: &str) -> P2PError {
    P2PError::InvalidMessage(format!("screen channel: {reason}"))
}
fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

impl ScreenChannelDecoder {
    pub fn new() -> Self {
        Self {
            framed: FrameDecoder::with_limit(DEFAULT_MAX_FRAME_SIZE),
            assembly: None,
            started: None,
        }
    }

    fn clear(&mut self) {
        self.framed.clear();
        self.assembly = None;
        self.started = None;
    }

    pub fn expire(&mut self, now: Instant) -> Result<(), P2PError> {
        if self
            .started
            .is_some_and(|started| now.saturating_duration_since(started) >= ASSEMBLY_DEADLINE)
        {
            self.clear();
            return Err(invalid("incomplete frame exceeded its assembly deadline"));
        }
        Ok(())
    }

    pub fn push(&mut self, bytes: &[u8], now: Instant) -> Result<Vec<Vec<u8>>, P2PError> {
        self.expire(now)?;
        if bytes.is_empty() || bytes.len() > MAX_SCREEN_MESSAGE_BYTES {
            self.clear();
            return Err(invalid("invalid DataChannel message length"));
        }
        // A legacy length frame may itself span messages. Never reinterpret its
        // interior ciphertext as a header because it happens to start with SBC2.
        let result = if !self.framed.has_pending() && bytes.starts_with(b"SBC2") {
            self.push_chunk(bytes)
        } else if self.assembly.is_some() {
            Err(invalid("wire format changed inside an incomplete frame"))
        } else {
            self.framed.push(bytes)
        };
        match result {
            Ok(frames) => {
                if self.assembly.is_some() || self.framed.has_pending() {
                    if !frames.is_empty() {
                        self.started = Some(now);
                    } else {
                        self.started.get_or_insert(now);
                    }
                } else {
                    self.started = None;
                }
                Ok(frames)
            }
            Err(error) => {
                self.clear();
                Err(error)
            }
        }
    }

    fn push_chunk(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, P2PError> {
        if bytes.len() < HEADER_BYTES || bytes[4] != 1 || bytes[6..8] != [0, HEADER_BYTES as u8] {
            return Err(invalid("invalid SBC2 version or header length"));
        }
        let id = u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let index = u32_at(bytes, 16);
        let count = u32_at(bytes, 20);
        let total = u32_at(bytes, 24) as usize;
        let offset = u32_at(bytes, 28) as usize;
        let length = u32_at(bytes, 32) as usize;
        if count == 0
            || count > MAX_CHUNKS
            || index >= count
            || total == 0
            || total > DEFAULT_MAX_FRAME_SIZE
            || length == 0
            || length != bytes.len() - HEADER_BYTES
            || offset > total
            || length > total - offset
        {
            return Err(invalid("invalid SBC2 size, count or range"));
        }
        let flags = u8::from(index == 0) | (u8::from(index == count - 1) << 1);
        if bytes[5] != flags {
            return Err(invalid("invalid SBC2 flags"));
        }
        if index == 0 {
            if self.assembly.is_some() || offset != 0 {
                return Err(invalid("new SBC2 frame before prior completion"));
            }
            self.assembly = Some(Assembly {
                id,
                count,
                total,
                next: 0,
                bytes: Vec::new(),
            });
        }
        let assembly = self
            .assembly
            .as_mut()
            .ok_or_else(|| invalid("SBC2 continuation without a start"))?;
        if assembly.id != id
            || assembly.count != count
            || assembly.total != total
            || assembly.next != index
            || assembly.bytes.len() != offset
        {
            return Err(invalid("SBC2 frame identity, order or offset mismatch"));
        }
        // Retain at most the declared byte budget, without preallocating a large
        // attacker-declared frame for a tiny first chunk.
        if assembly.bytes.capacity() - assembly.bytes.len() < length {
            let capacity = assembly
                .bytes
                .capacity()
                .max(4096)
                .saturating_mul(2)
                .max(assembly.bytes.len() + length)
                .min(assembly.total);
            assembly
                .bytes
                .try_reserve_exact(capacity - assembly.bytes.len())
                .map_err(|_| invalid("screen assembly allocation failed"))?;
        }
        assembly.bytes.extend_from_slice(&bytes[HEADER_BYTES..]);
        assembly.next += 1;
        if assembly.next == assembly.count {
            let assembly = self
                .assembly
                .take()
                .ok_or_else(|| invalid("missing completed frame owner"))?;
            if assembly.bytes.len() != assembly.total {
                return Err(invalid("SBC2 final length mismatch"));
            }
            return Ok(vec![assembly.bytes]);
        }
        if assembly.bytes.len() >= assembly.total {
            return Err(invalid("SBC2 payload completed before final chunk"));
        }
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(index: u32, count: u32, total: u32, offset: u32, payload: &[u8]) -> Vec<u8> {
        let mut bytes = b"SBC2".to_vec();
        bytes.extend_from_slice(&[
            1,
            u8::from(index == 0) | (u8::from(index == count - 1) << 1),
            0,
            36,
        ]);
        bytes.extend_from_slice(&7u64.to_be_bytes());
        for value in [index, count, total, offset, payload.len() as u32] {
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn consumes_vectors_emitted_by_the_verbatim_apple_encoder() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/apple-screen-chunks.json"
        ))
        .unwrap();
        for frame in vectors["frames"].as_array().unwrap() {
            let mut decoder = ScreenChannelDecoder::new();
            let chunks = frame["chunks_hex"].as_array().unwrap();
            let expected = hex::decode(frame["payload_hex"].as_str().unwrap()).unwrap();
            for (index, chunk) in chunks.iter().enumerate() {
                let bytes = hex::decode(chunk.as_str().unwrap()).unwrap();
                let decoded = decoder.push(&bytes, Instant::now()).unwrap();
                if index + 1 == chunks.len() {
                    assert_eq!(decoded.as_slice(), std::slice::from_ref(&expected));
                } else {
                    assert!(
                        decoded.is_empty(),
                        "no incomplete ciphertext can be delivered"
                    );
                }
            }
        }
    }

    #[test]
    fn reassembles_chunks_and_legacy_frames_without_mixing_ciphertext() {
        let mut decoder = ScreenChannelDecoder::new();
        let now = Instant::now();
        assert!(
            decoder
                .push(&chunk(0, 2, 5, 0, b"ab"), now)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            decoder.push(&chunk(1, 2, 5, 2, b"cde"), now).unwrap(),
            [b"abcde".to_vec()]
        );
        // The subtype may change at a frame boundary, never inside a frame.
        assert!(
            decoder
                .push(&[0, 0, 0, 6, b'a', b'b'], now)
                .unwrap()
                .is_empty()
        );
        assert_eq!(decoder.push(b"SBC2", now).unwrap(), [b"abSBC2".to_vec()]);
    }

    #[test]
    fn rejects_malformed_order_flags_ranges_and_allocation_budgets() {
        let now = Instant::now();
        let good = chunk(0, 1, 3, 0, b"abc");
        for (index, value) in [
            (4, 2),
            (5, 0x83),
            (7, 37),
            (19, 1),
            (27, 2),
            (31, 1),
            (35, 4),
        ] {
            let mut malformed = good.clone();
            malformed[index] = value;
            assert!(
                ScreenChannelDecoder::new().push(&malformed, now).is_err(),
                "byte {index}"
            );
        }
        for malformed in [
            good[..35].to_vec(),
            chunk(0, 1, DEFAULT_MAX_FRAME_SIZE as u32 + 1, 0, b"a"),
            chunk(0, MAX_CHUNKS + 1, 3, 0, b"a"),
            chunk(1, 2, 3, 1, b"bc"),
        ] {
            assert!(ScreenChannelDecoder::new().push(&malformed, now).is_err());
        }
        let mut decoder = ScreenChannelDecoder::new();
        decoder.push(&chunk(0, 2, 3, 0, b"a"), now).unwrap();
        assert!(decoder.push(&chunk(1, 2, 3, 0, b"bc"), now).is_err());
        assert!(decoder.assembly.is_none());
    }

    #[test]
    fn completing_a_legacy_frame_starts_a_new_deadline_for_its_partial_successor() {
        let now = Instant::now();
        let mut decoder = ScreenChannelDecoder::new();
        decoder.push(&[0, 0, 0, 2, b'a'], now).unwrap();
        assert_eq!(
            decoder
                .push(&[b'b', 0, 0, 0, 2, b'c'], now + Duration::from_secs(9))
                .unwrap(),
            [b"ab".to_vec()]
        );
        assert!(decoder.expire(now + Duration::from_secs(10)).is_ok());
        assert_eq!(
            decoder.push(b"d", now + Duration::from_secs(11)).unwrap(),
            [b"cd".to_vec()]
        );
    }

    #[test]
    fn incomplete_frames_have_an_absolute_deadline_and_release_memory() {
        let now = Instant::now();
        let mut decoder = ScreenChannelDecoder::new();
        decoder.push(&chunk(0, 3, 3, 0, b"a"), now).unwrap();
        decoder
            .push(&chunk(1, 3, 3, 1, b"b"), now + Duration::from_secs(9))
            .unwrap();
        assert!(decoder.expire(now + ASSEMBLY_DEADLINE).is_err());
        assert!(decoder.assembly.is_none());
        assert!(decoder.started.is_none());
        let mut legacy = ScreenChannelDecoder::new();
        legacy.push(&[0, 0, 0, 3, 1], now).unwrap();
        assert!(legacy.expire(now + ASSEMBLY_DEADLINE).is_err());
        assert!(!legacy.framed.has_pending());
    }
}
