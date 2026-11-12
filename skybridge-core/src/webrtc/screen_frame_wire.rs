//! Apple's SBRF v1/v2 binary screen frames inside an authenticated SBWC packet.

use super::ScreenDataWire;

/// Maximum admitted screen dimension, shared by parsing and native decoding.
pub const MAX_SCREEN_DIMENSION: usize = 5_120;
/// Maximum admitted pixel count, shared by parsing and native decoding.
pub const MAX_SCREEN_PIXELS: usize = 5_120 * 2_880;
/// Maximum retained encoded bytes for one screen frame.
pub const MAX_SCREEN_ENCODED_BYTES: usize = 8 * 1_024 * 1_024;

/// Failure to decode a binary screen frame without allocating unbounded data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScreenFrameWireError {
    /// Header, flags, version, codec or exact declared length is invalid.
    #[error("malformed or unsupported binary screen frame")]
    Malformed,
    /// Dimensions or encoded bytes exceed the native decoder's bounds.
    #[error("binary screen frame exceeds the native media budget")]
    ResourceLimit,
}

/// Decode a complete binary screen frame after SBWC authentication and replay admission.
///
/// This function never accepts SBC2 fragments: those belong to the transport's
/// bounded assembly layer. The decoded type enters the existing video worker.
pub fn decode_binary_screen_frame(bytes: &[u8]) -> Result<ScreenDataWire, ScreenFrameWireError> {
    use ScreenFrameWireError::{Malformed, ResourceLimit};
    if bytes.len() < 28 || &bytes[..4] != b"SBRF" {
        return Err(Malformed);
    }
    let header_len = match bytes[4] {
        1 => 28,
        2 => 36,
        _ => return Err(Malformed),
    };
    if bytes.len() < header_len {
        return Err(Malformed);
    }
    let format = match bytes[5] {
        0 => None,
        1 => Some("jpeg"),
        2 => Some("h264"),
        3 => Some("hevc"),
        4 => Some("bgra"),
        _ => return Err(Malformed),
    };
    let flags = u16::from_be_bytes(bytes[6..8].try_into().map_err(|_| Malformed)?);
    if flags & !1 != 0 {
        return Err(Malformed);
    }
    let width = read_u32(bytes, 8)? as usize;
    let height = read_u32(bytes, 12)? as usize;
    let payload_len = read_u32(bytes, header_len - 4)? as usize;
    if width == 0
        || height == 0
        || width > MAX_SCREEN_DIMENSION
        || height > MAX_SCREEN_DIMENSION
        || width
            .checked_mul(height)
            .is_none_or(|pixels| pixels > MAX_SCREEN_PIXELS)
        || payload_len > MAX_SCREEN_ENCODED_BYTES
    {
        return Err(ResourceLimit);
    }
    if payload_len == 0 || bytes.len() - header_len != payload_len {
        return Err(Malformed);
    }
    let timestamp_micros = read_u64(bytes, 16)?;
    let sequence_number = if header_len == 36 {
        Some(read_u64(bytes, 24)?)
    } else {
        None
    };
    Ok(ScreenDataWire {
        width: i32::try_from(width).map_err(|_| ResourceLimit)?,
        height: i32::try_from(height).map_err(|_| ResourceLimit)?,
        image_data: bytes[header_len..].to_vec(),
        timestamp: timestamp_micros as f64 / 1_000_000.0,
        format: format.map(str::to_owned),
        is_sync_frame: Some(flags & 1 != 0),
        sequence_number,
    })
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, ScreenFrameWireError> {
    Ok(u32::from_be_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(ScreenFrameWireError::Malformed)?
            .try_into()
            .map_err(|_| ScreenFrameWireError::Malformed)?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, ScreenFrameWireError> {
    Ok(u64::from_be_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or(ScreenFrameWireError::Malformed)?
            .try_into()
            .map_err(|_| ScreenFrameWireError::Malformed)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apple_frames() -> serde_json::Value {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/apple-screen-frame-wire.json"
        ))
        .unwrap()
    }

    #[test]
    fn decodes_frames_emitted_by_the_unmodified_apple_codec() {
        for vector in apple_frames()["frames"].as_array().unwrap() {
            let bytes = hex::decode(vector["hex"].as_str().unwrap()).unwrap();
            let frame = decode_binary_screen_frame(&bytes).unwrap();
            assert_eq!(frame.width, vector["width"].as_i64().unwrap() as i32);
            assert_eq!(frame.height, vector["height"].as_i64().unwrap() as i32);
            assert_eq!(frame.timestamp, vector["timestamp"].as_f64().unwrap());
            assert_eq!(frame.format.as_deref(), vector["format"].as_str());
            assert_eq!(frame.is_sync_frame, vector["is_sync_frame"].as_bool());
            assert_eq!(
                frame.sequence_number,
                vector["sequence_number"]
                    .as_str()
                    .map(|n| n.parse().unwrap())
            );
            assert_eq!(
                hex::encode(frame.image_data),
                vector["payload_hex"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn rejects_truncation_trailing_data_unknown_headers_and_excessive_dimensions() {
        let vectors = apple_frames();
        let valid = hex::decode(vectors["frames"][1]["hex"].as_str().unwrap()).unwrap();
        for end in 0..valid.len() {
            assert!(
                decode_binary_screen_frame(&valid[..end]).is_err(),
                "truncation at {end}"
            );
        }
        for (offset, value) in [(4, 3), (5, 255), (6, 1), (7, 2)] {
            let mut packet = valid.clone();
            packet[offset] = value;
            assert!(decode_binary_screen_frame(&packet).is_err());
        }
        let mut packet = valid.clone();
        packet.push(0);
        assert!(decode_binary_screen_frame(&packet).is_err());
        let mut packet = valid.clone();
        packet[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            decode_binary_screen_frame(&packet).unwrap_err(),
            ScreenFrameWireError::ResourceLimit
        );
        let mut packet = valid;
        packet[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            decode_binary_screen_frame(&packet).unwrap_err(),
            ScreenFrameWireError::ResourceLimit
        );
    }
}
