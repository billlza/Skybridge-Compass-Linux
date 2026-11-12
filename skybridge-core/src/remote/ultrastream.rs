//! UltraStream (USTR) receiver for macOS 26+ interoperability.
//!
//! This module implements:
//! - USTR v1 header parsing (28 bytes, big-endian fields)
//! - Frame reassembly from chunks
//! - AES-GCM decryption using PQC-derived session keys
//! - A pluggable decode chain

use std::collections::HashMap;
use std::time::{Duration, Instant};

#[cfg(all(target_os = "linux", feature = "ffmpeg"))]
use ffmpeg::software::scaling;
#[cfg(all(target_os = "linux", feature = "ffmpeg"))]
use ffmpeg::util::format::pixel::Pixel;
#[cfg(all(target_os = "linux", feature = "ffmpeg"))]
use ffmpeg_next as ffmpeg;
#[cfg(all(target_os = "linux", feature = "ffmpeg"))]
use libc::{EAGAIN, EWOULDBLOCK};
#[cfg(target_os = "linux")]
use openh264::formats::YUVSource;

use crate::crypto::aead::{AeadProvider, AesGcmProvider, EncryptedData};

const USTR_MAGIC: u32 = 0x5553_5452; // "USTR"
const USTR_HEADER_LEN: usize = 28;
const USTR_NONCE_LEN: usize = 12;
const USTR_TAG_LEN: usize = 16;
const USTR_VERSION: u8 = 1;
const USTR_DEFAULT_MAX_PAYLOAD: usize = 1024;
const USTR_MAX_DIMENSION: usize = 5_120;
const USTR_MAX_PIXEL_COUNT: usize = 5_120 * 2_880;
const USTR_MAX_ENCODED_FRAME_BYTES: usize = 8 * 1_024 * 1_024;
const USTR_MAX_ENCRYPTED_FRAME_BYTES: usize =
    USTR_MAX_ENCODED_FRAME_BYTES + USTR_NONCE_LEN + USTR_TAG_LEN;
// Keep the default 1 KiB chunking capable of carrying the full encoded-frame
// budget plus AES-GCM nonce/tag overhead, while still bounding attacker input.
const USTR_MAX_CHUNK_COUNT: usize =
    USTR_MAX_ENCRYPTED_FRAME_BYTES.div_ceil(USTR_DEFAULT_MAX_PAYLOAD);
const USTR_MAX_CONCURRENT_ASSEMBLIES: usize = 32;
const USTR_MAX_RETAINED_BYTES: usize = 4 * USTR_MAX_ENCRYPTED_FRAME_BYTES;
const USTR_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy)]
struct UltraStreamLimits {
    max_encrypted_frame_bytes: usize,
    max_chunk_count: usize,
    max_concurrent_assemblies: usize,
    max_retained_bytes: usize,
    frame_timeout: Duration,
}

impl Default for UltraStreamLimits {
    fn default() -> Self {
        Self {
            max_encrypted_frame_bytes: USTR_MAX_ENCRYPTED_FRAME_BYTES,
            max_chunk_count: USTR_MAX_CHUNK_COUNT,
            max_concurrent_assemblies: USTR_MAX_CONCURRENT_ASSEMBLIES,
            max_retained_bytes: USTR_MAX_RETAINED_BYTES,
            frame_timeout: USTR_FRAME_TIMEOUT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Video codec identifier carried by an UltraStream frame.
pub enum UltraStreamCodec {
    /// H.264/AVC encoded video.
    H264,
    /// H.265/HEVC encoded video.
    Hevc,
    /// Codec identifier not understood by this implementation.
    Unknown(u8),
}

impl UltraStreamCodec {
    fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::H264,
            2 => Self::Hevc,
            other => Self::Unknown(other),
        }
    }

    fn to_raw(self) -> u8 {
        match self {
            Self::H264 => 1,
            Self::Hevc => 2,
            Self::Unknown(raw) => raw,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Raw UltraStream header flags.
pub struct UltraStreamFlags {
    raw: u8,
}

impl UltraStreamFlags {
    /// Marks a protocol handshake packet rather than media data.
    pub const HANDSHAKE: u8 = 1 << 0;
    /// Marks an independently decodable video key frame.
    pub const KEY_FRAME: u8 = 1 << 1;

    /// Wraps a raw flags byte for later validation and inspection.
    pub fn from_raw(raw: u8) -> Self {
        Self { raw }
    }

    /// Returns whether the handshake bit is set.
    pub fn is_handshake(&self) -> bool {
        self.raw & Self::HANDSHAKE != 0
    }

    /// Returns the unmodified wire flags byte.
    pub fn raw(&self) -> u8 {
        self.raw
    }
}

#[derive(Clone)]
/// Parsed 28-byte USTR v1 packet header.
pub struct UltraStreamHeader {
    /// UltraStream protocol version.
    pub version: u8,
    /// Packet flags.
    pub flags: UltraStreamFlags,
    /// Raw codec identifier from the wire.
    pub codec_raw: u8,
    /// Reserved byte, which must be zero in USTR v1.
    pub reserved: u8,
    /// Sender-assigned frame identifier shared by all frame chunks.
    pub frame_id: u32,
    /// Sender media timestamp in milliseconds.
    pub timestamp_ms: u32,
    /// Encoded frame width in pixels.
    pub width: u16,
    /// Encoded frame height in pixels.
    pub height: u16,
    /// Zero-based chunk index within the encrypted frame.
    pub chunk_index: u16,
    /// Total number of chunks in the encrypted frame.
    pub chunk_count: u16,
    /// Payload byte length following this header.
    pub payload_len: u32,
}

impl UltraStreamHeader {
    /// Parses a USTR v1 header and validates version, flags, and reserved fields.
    pub fn decode(data: &[u8]) -> Result<Self, UltraStreamError> {
        let header = Self::decode_fields(data)?;
        header.validate_common_fields()?;
        Ok(header)
    }

    fn decode_fields(data: &[u8]) -> Result<Self, UltraStreamError> {
        if data.len() < USTR_HEADER_LEN {
            return Err(UltraStreamError::InvalidPacket("short header".to_string()));
        }

        let mut offset = 0;
        let magic = read_u32_be(data, &mut offset);
        if magic != USTR_MAGIC {
            return Err(UltraStreamError::InvalidPacket("bad magic".to_string()));
        }

        let version = data[offset];
        offset += 1;
        let flags = UltraStreamFlags::from_raw(data[offset]);
        offset += 1;
        let codec_raw = data[offset];
        offset += 1;
        let reserved = data[offset];
        offset += 1;

        let frame_id = read_u32_be(data, &mut offset);
        let timestamp_ms = read_u32_be(data, &mut offset);
        let width = read_u16_be(data, &mut offset);
        let height = read_u16_be(data, &mut offset);
        let chunk_index = read_u16_be(data, &mut offset);
        let chunk_count = read_u16_be(data, &mut offset);
        let payload_len = read_u32_be(data, &mut offset);

        Ok(Self {
            version,
            flags,
            codec_raw,
            reserved,
            frame_id,
            timestamp_ms,
            width,
            height,
            chunk_index,
            chunk_count,
            payload_len,
        })
    }

    fn validate_common_fields(&self) -> Result<(), UltraStreamError> {
        if self.version != USTR_VERSION {
            return Err(UltraStreamError::InvalidPacket(format!(
                "unsupported version {}",
                self.version
            )));
        }
        if self.flags.raw() & !(UltraStreamFlags::HANDSHAKE | UltraStreamFlags::KEY_FRAME) != 0 {
            return Err(UltraStreamError::InvalidPacket(format!(
                "unsupported flags 0x{:02x}",
                self.flags.raw()
            )));
        }
        if self.reserved != 0 {
            return Err(UltraStreamError::InvalidPacket(
                "reserved header byte must be zero".to_string(),
            ));
        }
        Ok(())
    }

    /// Encodes the frame-stable header fields used as AEAD associated data.
    pub fn aad_data_for_frame(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 1 + 1 + 1 + 1 + 4 + 4 + 2 + 2 + 2 + 2);
        out.extend_from_slice(&USTR_MAGIC.to_be_bytes());
        out.push(self.version);
        out.push(self.flags.raw());
        out.push(self.codec_raw);
        out.push(self.reserved);
        out.extend_from_slice(&self.frame_id.to_be_bytes());
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // chunkIndex for AAD
        out.extend_from_slice(&0u16.to_be_bytes()); // chunkCount for AAD
        out
    }
}

fn encode_header(header: &UltraStreamHeader) -> Vec<u8> {
    let mut out = Vec::with_capacity(USTR_HEADER_LEN);
    out.extend_from_slice(&USTR_MAGIC.to_be_bytes());
    out.push(header.version);
    out.push(header.flags.raw());
    out.push(header.codec_raw);
    out.push(header.reserved);
    out.extend_from_slice(&header.frame_id.to_be_bytes());
    out.extend_from_slice(&header.timestamp_ms.to_be_bytes());
    out.extend_from_slice(&header.width.to_be_bytes());
    out.extend_from_slice(&header.height.to_be_bytes());
    out.extend_from_slice(&header.chunk_index.to_be_bytes());
    out.extend_from_slice(&header.chunk_count.to_be_bytes());
    out.extend_from_slice(&header.payload_len.to_be_bytes());
    out
}

#[derive(Clone)]
/// Fully reassembled and authenticated encoded UltraStream frame.
pub struct UltraStreamFrame {
    /// Video codec used by `data`.
    pub codec: UltraStreamCodec,
    /// Sender-assigned frame identifier.
    pub frame_id: u32,
    /// Sender media timestamp in milliseconds.
    pub timestamp_ms: u32,
    /// Encoded frame width in pixels.
    pub width: u16,
    /// Encoded frame height in pixels.
    pub height: u16,
    /// Authenticated encoded-video bytes.
    pub data: Vec<u8>,
}

impl std::fmt::Debug for UltraStreamFrame {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("UltraStreamFrame")
            .field("codec", &self.codec)
            .field("frame_id", &self.frame_id)
            .field("timestamp_ms", &self.timestamp_ms)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("data_bytes", &self.data.len())
            .finish()
    }
}

/// Output produced by an UltraStream decoder.
pub enum UltraStreamDecodedFrame {
    /// Validated encoded data retained without pixel decoding.
    Encoded(UltraStreamFrame),
    /// Decoded four-byte BGRA pixels.
    Bgra {
        /// Decoded width in pixels.
        width: u16,
        /// Decoded height in pixels.
        height: u16,
        /// Tightly packed BGRA bytes in row-major order.
        data: Vec<u8>,
    },
}

impl std::fmt::Debug for UltraStreamDecodedFrame {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encoded(frame) => formatter
                .debug_tuple("UltraStreamDecodedFrame::Encoded")
                .field(frame)
                .finish(),
            Self::Bgra {
                width,
                height,
                data,
            } => formatter
                .debug_struct("UltraStreamDecodedFrame::Bgra")
                .field("width", width)
                .field("height", height)
                .field("data_bytes", &data.len())
                .finish(),
        }
    }
}

fn validated_bgra_len(width: usize, height: usize) -> Result<usize, UltraStreamError> {
    if width == 0 || height == 0 {
        return Err(UltraStreamError::InvalidPacket(
            "frame dimensions must be non-zero".to_string(),
        ));
    }

    let largest_dimension = width.max(height);
    if largest_dimension > USTR_MAX_DIMENSION {
        return Err(UltraStreamError::ResourceLimitExceeded {
            resource: "frame dimension",
            actual: largest_dimension,
            maximum: USTR_MAX_DIMENSION,
        });
    }

    let pixel_count = width
        .checked_mul(height)
        .ok_or(UltraStreamError::ResourceLimitExceeded {
            resource: "frame pixels",
            actual: usize::MAX,
            maximum: USTR_MAX_PIXEL_COUNT,
        })?;
    if pixel_count > USTR_MAX_PIXEL_COUNT {
        return Err(UltraStreamError::ResourceLimitExceeded {
            resource: "frame pixels",
            actual: pixel_count,
            maximum: USTR_MAX_PIXEL_COUNT,
        });
    }

    pixel_count
        .checked_mul(4)
        .ok_or(UltraStreamError::ResourceLimitExceeded {
            resource: "decoded BGRA bytes",
            actual: usize::MAX,
            maximum: USTR_MAX_PIXEL_COUNT * 4,
        })
}

fn validate_encoded_frame_len(byte_count: usize) -> Result<(), UltraStreamError> {
    if byte_count == 0 {
        return Err(UltraStreamError::InvalidPacket(
            "encoded frame must not be empty".to_string(),
        ));
    }
    if byte_count > USTR_MAX_ENCODED_FRAME_BYTES {
        return Err(UltraStreamError::ResourceLimitExceeded {
            resource: "encoded frame bytes",
            actual: byte_count,
            maximum: USTR_MAX_ENCODED_FRAME_BYTES,
        });
    }
    Ok(())
}

fn validate_decoded_frame(
    decoded: &UltraStreamDecodedFrame,
    expected_width: u16,
    expected_height: u16,
) -> Result<(), UltraStreamError> {
    match decoded {
        UltraStreamDecodedFrame::Encoded(frame) => {
            validated_bgra_len(frame.width as usize, frame.height as usize)?;
            if frame.width != expected_width || frame.height != expected_height {
                return Err(UltraStreamError::DecodedDimensionMismatch {
                    expected_width,
                    expected_height,
                    actual_width: frame.width,
                    actual_height: frame.height,
                });
            }
            validate_encoded_frame_len(frame.data.len())
        }
        UltraStreamDecodedFrame::Bgra {
            width,
            height,
            data,
        } => {
            let expected_len = validated_bgra_len(*width as usize, *height as usize)?;
            if *width != expected_width || *height != expected_height {
                return Err(UltraStreamError::DecodedDimensionMismatch {
                    expected_width,
                    expected_height,
                    actual_width: *width,
                    actual_height: *height,
                });
            }
            if data.len() != expected_len {
                return Err(UltraStreamError::DecodedBgraLengthMismatch {
                    expected: expected_len,
                    actual: data.len(),
                });
            }
            Ok(())
        }
    }
}

/// Decodes authenticated encoded UltraStream frames.
pub trait UltraStreamDecoder {
    /// Decodes or validates one complete encoded frame.
    fn decode(
        &mut self,
        frame: &UltraStreamFrame,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError>;
}

/// Decoder that validates frame bounds and leaves encoded bytes unchanged.
pub struct PassthroughDecoder;

impl UltraStreamDecoder for PassthroughDecoder {
    fn decode(
        &mut self,
        frame: &UltraStreamFrame,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
        validated_bgra_len(frame.width as usize, frame.height as usize)?;
        validate_encoded_frame_len(frame.data.len())?;
        Ok(UltraStreamDecodedFrame::Encoded(frame.clone()))
    }
}

#[cfg(any(target_os = "linux", test))]
fn looks_like_annexb(data: &[u8]) -> bool {
    data.starts_with(&[0x00, 0x00, 0x00, 0x01]) || data.starts_with(&[0x00, 0x00, 0x01])
}

/// Convert H.264/H.265 AVCC-style length-prefixed NAL units into Annex-B start code bytestream.
///
/// Returns `None` if the input is not a valid length-prefixed stream.
#[cfg(any(target_os = "linux", test))]
fn avcc_to_annexb(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 4 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() + 4);
    let mut offset = 0usize;
    while offset + 4 <= data.len() {
        let len = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize;
        offset += 4;
        if len == 0 || offset + len > data.len() {
            return None;
        }
        out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        out.extend_from_slice(&data[offset..offset + len]);
        offset += len;
    }
    if offset != data.len() {
        return None;
    }
    Some(out)
}

#[cfg(any(target_os = "linux", test))]
fn split_annexb_nals(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut i;

    fn find_start_code(data: &[u8], from: usize) -> Option<(usize, usize)> {
        let mut j = from;
        while j + 3 <= data.len() {
            if j + 4 <= data.len() && data[j..j + 4] == [0, 0, 0, 1] {
                return Some((j, 4));
            }
            if data[j..j + 3] == [0, 0, 1] {
                return Some((j, 3));
            }
            j += 1;
        }
        None
    }

    let Some((mut start, mut start_len)) = find_start_code(data, 0) else {
        return out;
    };
    i = start + start_len;

    while let Some((next, next_len)) = find_start_code(data, i) {
        if i < next {
            out.push(&data[i..next]);
        }
        start = next;
        start_len = next_len;
        i = start + start_len;
    }
    if i < data.len() {
        out.push(&data[i..]);
    }
    out
}

#[cfg(any(target_os = "linux", test))]
fn normalize_h264_bytestream(data: &[u8]) -> Result<Vec<u8>, UltraStreamError> {
    let normalized = if looks_like_annexb(data) {
        data.to_vec()
    } else {
        avcc_to_annexb(data).ok_or_else(|| {
            UltraStreamError::Decode(
                "H.264 access unit is neither Annex-B nor valid length-prefixed AVCC".to_string(),
            )
        })?
    };
    if split_annexb_nals(&normalized).is_empty() {
        return Err(UltraStreamError::Decode(
            "H.264 access unit contains no NAL units".to_string(),
        ));
    }
    Ok(normalized)
}

#[cfg(target_os = "linux")]
/// Linux OpenH264 decoder that emits tightly packed BGRA frames.
pub struct OpenH264Decoder {
    decoder: openh264::decoder::Decoder,
    cached_param_sets: Option<Vec<u8>>,
}

#[cfg(target_os = "linux")]
impl OpenH264Decoder {
    /// Initializes the OpenH264 decoder.
    pub fn new() -> Result<Self, UltraStreamError> {
        let decoder = openh264::decoder::Decoder::new()
            .map_err(|err| UltraStreamError::Decode(err.to_string()))?;
        Ok(Self {
            decoder,
            cached_param_sets: None,
        })
    }

    fn decoded_to_frame(
        yuv: openh264::decoder::DecodedYUV<'_>,
        expected_width: u16,
        expected_height: u16,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
        let (width, height) = yuv.dimensions();
        let bgra_len = validated_bgra_len(width, height)?;
        let actual_width = width as u16;
        let actual_height = height as u16;
        if actual_width != expected_width || actual_height != expected_height {
            return Err(UltraStreamError::DecodedDimensionMismatch {
                expected_width,
                expected_height,
                actual_width,
                actual_height,
            });
        }
        let rgb_len = width
            .checked_mul(height)
            .and_then(|pixels| pixels.checked_mul(3))
            .ok_or(UltraStreamError::ResourceLimitExceeded {
                resource: "decoded RGB bytes",
                actual: usize::MAX,
                maximum: USTR_MAX_PIXEL_COUNT * 3,
            })?;
        let mut rgb = vec![0u8; rgb_len];
        yuv.write_rgb8(&mut rgb);

        let mut bgra = Vec::with_capacity(bgra_len);
        for chunk in rgb.as_chunks::<3>().0 {
            let r = chunk[0];
            let g = chunk[1];
            let b = chunk[2];
            bgra.extend_from_slice(&[b, g, r, 255]);
        }

        Ok(UltraStreamDecodedFrame::Bgra {
            width: actual_width,
            height: actual_height,
            data: bgra,
        })
    }
}

#[cfg(target_os = "linux")]
impl UltraStreamDecoder for OpenH264Decoder {
    fn decode(
        &mut self,
        frame: &UltraStreamFrame,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
        if frame.codec != UltraStreamCodec::H264 {
            return Err(UltraStreamError::UnsupportedCodec(format!(
                "{:?}",
                frame.codec
            )));
        }
        validated_bgra_len(frame.width as usize, frame.height as usize)?;
        validate_encoded_frame_len(frame.data.len())?;

        // macOS VideoToolbox commonly outputs AVCC (length-prefixed) H.264.
        // Convert to Annex-B for OpenH264 and cache SPS/PPS when present.
        let mut decode_bytes = normalize_h264_bytestream(&frame.data)?;
        let has_param_in_frame = {
            let nals = split_annexb_nals(&decode_bytes);
            let mut saw_param = false;
            let mut param_out: Vec<u8> = Vec::new();
            for nal in &nals {
                let Some(first) = nal.first() else {
                    continue;
                };
                let nal_type = first & 0x1F;
                if nal_type == 7 || nal_type == 8 {
                    saw_param = true;
                    param_out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                    param_out.extend_from_slice(nal);
                }
            }
            if saw_param && !param_out.is_empty() {
                self.cached_param_sets = Some(param_out);
            }
            nals.iter().any(|nal| {
                nal.first()
                    .is_some_and(|b| (b & 0x1F) == 7 || (b & 0x1F) == 8)
            })
        };
        if !has_param_in_frame && let Some(ps) = self.cached_param_sets.as_ref() {
            let mut merged = Vec::with_capacity(ps.len() + decode_bytes.len());
            merged.extend_from_slice(ps);
            merged.extend_from_slice(&decode_bytes);
            decode_bytes = merged;
        }

        for packet in openh264::nal_units(&decode_bytes) {
            match self.decoder.decode(packet) {
                Ok(Some(yuv)) => {
                    return Self::decoded_to_frame(yuv, frame.width, frame.height);
                }
                Ok(None) => {}
                Err(err) => return Err(UltraStreamError::Decode(err.to_string())),
            }
        }

        match self.decoder.decode(&decode_bytes) {
            Ok(Some(yuv)) => Self::decoded_to_frame(yuv, frame.width, frame.height),
            Ok(None) => Err(UltraStreamError::FrameIncomplete),
            Err(err) => Err(UltraStreamError::Decode(err.to_string())),
        }
    }
}

#[cfg(all(target_os = "linux", feature = "ffmpeg"))]
/// FFmpeg-backed Linux HEVC decoder that emits tightly packed BGRA frames.
pub struct HevcDecoder {
    decoder: ffmpeg::decoder::Video,
    scaler: Option<scaling::Context>,
}

#[cfg(all(target_os = "linux", feature = "ffmpeg"))]
impl HevcDecoder {
    /// Initializes FFmpeg and opens an HEVC video decoder.
    pub fn new() -> Result<Self, UltraStreamError> {
        ffmpeg::init().map_err(|err| UltraStreamError::Decode(err.to_string()))?;
        let codec = ffmpeg::codec::decoder::find(ffmpeg::codec::Id::HEVC).ok_or_else(|| {
            UltraStreamError::UnsupportedCodec("HEVC decoder not found".to_string())
        })?;
        let context = ffmpeg::codec::Context::new();
        let decoder = context
            .decoder()
            .open_as(codec)
            .map_err(|err| UltraStreamError::Decode(err.to_string()))?
            .video()
            .map_err(|err| UltraStreamError::Decode(err.to_string()))?;

        Ok(Self {
            decoder,
            scaler: None,
        })
    }

    fn decode_packet(
        &mut self,
        packet_data: &[u8],
        expected_width: u16,
        expected_height: u16,
    ) -> Result<Option<UltraStreamDecodedFrame>, UltraStreamError> {
        let packet = ffmpeg::Packet::copy(packet_data);
        self.decoder
            .send_packet(&packet)
            .map_err(|err| UltraStreamError::Decode(err.to_string()))?;

        let mut decoded = ffmpeg::frame::Video::empty();
        match self.decoder.receive_frame(&mut decoded) {
            Ok(()) => Ok(Some(self.decode_to_bgra(
                decoded,
                expected_width,
                expected_height,
            )?)),
            Err(err) if is_ffmpeg_again(&err) || matches!(err, ffmpeg::Error::Eof) => Ok(None),
            Err(err) => Err(UltraStreamError::Decode(err.to_string())),
        }
    }

    fn decode_to_bgra(
        &mut self,
        decoded: ffmpeg::frame::Video,
        expected_width: u16,
        expected_height: u16,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
        let width = decoded.width();
        let height = decoded.height();
        let bgra_len = validated_bgra_len(width as usize, height as usize)?;
        let actual_width = width as u16;
        let actual_height = height as u16;
        if actual_width != expected_width || actual_height != expected_height {
            return Err(UltraStreamError::DecodedDimensionMismatch {
                expected_width,
                expected_height,
                actual_width,
                actual_height,
            });
        }
        let src_format = decoded.format();

        let needs_scaler = self.scaler.as_ref().is_none_or(|ctx| {
            ctx.input().format != src_format
                || ctx.input().width != width
                || ctx.input().height != height
        });
        if needs_scaler {
            self.scaler = Some(
                scaling::Context::get(
                    src_format,
                    width,
                    height,
                    Pixel::BGRA,
                    width,
                    height,
                    scaling::Flags::FAST_BILINEAR,
                )
                .map_err(|err| UltraStreamError::Decode(err.to_string()))?,
            );
        }

        let scaler = self
            .scaler
            .as_mut()
            .ok_or_else(|| UltraStreamError::Decode("scaler unavailable".to_string()))?;
        let mut output = ffmpeg::frame::Video::new(Pixel::BGRA, width, height);
        scaler
            .run(&decoded, &mut output)
            .map_err(|err| UltraStreamError::Decode(err.to_string()))?;

        let stride = output.stride(0);
        let row_bytes = width as usize * 4;
        if stride < row_bytes {
            return Err(UltraStreamError::Decode("invalid BGRA stride".to_string()));
        }

        let data = output.data(0);
        let required_source_len =
            stride
                .checked_mul(height as usize)
                .ok_or(UltraStreamError::ResourceLimitExceeded {
                    resource: "decoded frame stride bytes",
                    actual: usize::MAX,
                    maximum: USTR_MAX_PIXEL_COUNT * 4,
                })?;
        if data.len() < required_source_len {
            return Err(UltraStreamError::Decode(
                "decoded BGRA plane is shorter than its stride".to_string(),
            ));
        }
        let mut bgra = vec![0u8; bgra_len];
        for y in 0..height as usize {
            let src_offset = y * stride;
            let dst_offset = y * row_bytes;
            let src_row = &data[src_offset..src_offset + row_bytes];
            let dst_row = &mut bgra[dst_offset..dst_offset + row_bytes];
            dst_row.copy_from_slice(src_row);
        }

        Ok(UltraStreamDecodedFrame::Bgra {
            width: actual_width,
            height: actual_height,
            data: bgra,
        })
    }
}

#[cfg(all(target_os = "linux", feature = "ffmpeg"))]
impl UltraStreamDecoder for HevcDecoder {
    fn decode(
        &mut self,
        frame: &UltraStreamFrame,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
        if frame.codec != UltraStreamCodec::Hevc {
            return Err(UltraStreamError::UnsupportedCodec(format!(
                "{:?}",
                frame.codec
            )));
        }
        validated_bgra_len(frame.width as usize, frame.height as usize)?;
        validate_encoded_frame_len(frame.data.len())?;

        let mut decoded = None;
        for packet in openh264::nal_units(&frame.data) {
            if let Some(frame) = self.decode_packet(packet, frame.width, frame.height)? {
                decoded = Some(frame);
            }
        }

        if decoded.is_none() {
            decoded = self.decode_packet(&frame.data, frame.width, frame.height)?;
        }

        decoded.ok_or(UltraStreamError::FrameIncomplete)
    }
}

#[cfg(all(target_os = "linux", feature = "ffmpeg"))]
fn is_ffmpeg_again(err: &ffmpeg::Error) -> bool {
    matches!(
        err,
        ffmpeg::Error::Other { errno }
            if *errno == EAGAIN || *errno == EWOULDBLOCK
    )
}

#[cfg(not(all(target_os = "linux", feature = "ffmpeg")))]
/// Unavailable HEVC decoder placeholder for builds without Linux FFmpeg support.
pub struct HevcDecoder;

#[cfg(not(all(target_os = "linux", feature = "ffmpeg")))]
impl HevcDecoder {
    /// Reports that HEVC decoding requires the Linux `ffmpeg` feature.
    pub fn new() -> Result<Self, UltraStreamError> {
        Err(UltraStreamError::UnsupportedCodec(
            "HEVC decoder requires ffmpeg feature".to_string(),
        ))
    }
}

#[cfg(not(all(target_os = "linux", feature = "ffmpeg")))]
impl UltraStreamDecoder for HevcDecoder {
    fn decode(
        &mut self,
        _frame: &UltraStreamFrame,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
        Err(UltraStreamError::UnsupportedCodec(
            "HEVC decoder requires ffmpeg feature".to_string(),
        ))
    }
}

/// Codec-selecting decoder backed by every decoder available in this build.
pub struct AutoDecoder {
    h264: Option<OpenH264Decoder>,
    hevc: Option<HevcDecoder>,
}

impl AutoDecoder {
    /// Initializes all available decoders and fails when the build supports none.
    pub fn new() -> Result<Self, UltraStreamError> {
        let h264 = OpenH264Decoder::new().ok();
        let hevc = HevcDecoder::new().ok();
        if h264.is_none() && hevc.is_none() {
            return Err(UltraStreamError::UnsupportedCodec(
                "no video decoders available".to_string(),
            ));
        }
        Ok(Self { h264, hevc })
    }
}

impl UltraStreamDecoder for AutoDecoder {
    fn decode(
        &mut self,
        frame: &UltraStreamFrame,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
        validated_bgra_len(frame.width as usize, frame.height as usize)?;
        validate_encoded_frame_len(frame.data.len())?;
        match frame.codec {
            UltraStreamCodec::H264 => self
                .h264
                .as_mut()
                .ok_or_else(|| {
                    UltraStreamError::UnsupportedCodec("H264 decoder unavailable".to_string())
                })?
                .decode(frame),
            UltraStreamCodec::Hevc => self
                .hevc
                .as_mut()
                .ok_or_else(|| {
                    UltraStreamError::UnsupportedCodec("HEVC decoder unavailable".to_string())
                })?
                .decode(frame),
            UltraStreamCodec::Unknown(raw) => Err(UltraStreamError::UnsupportedCodec(format!(
                "unknown codec {}",
                raw
            ))),
        }
    }
}

#[cfg(not(target_os = "linux"))]
/// Unavailable OpenH264 decoder placeholder for non-Linux builds.
pub struct OpenH264Decoder;

#[cfg(not(target_os = "linux"))]
impl OpenH264Decoder {
    /// Reports that OpenH264 decoding is only available on Linux.
    pub fn new() -> Result<Self, UltraStreamError> {
        Err(UltraStreamError::UnsupportedCodec(
            "OpenH264 decoder is only available on Linux".to_string(),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
impl UltraStreamDecoder for OpenH264Decoder {
    fn decode(
        &mut self,
        _frame: &UltraStreamFrame,
    ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
        Err(UltraStreamError::UnsupportedCodec(
            "OpenH264 decoder is only available on Linux".to_string(),
        ))
    }
}

/// Consumer of validated decoded UltraStream frames.
pub trait UltraStreamSink {
    /// Accepts one decoded frame or reports a sink-specific failure.
    fn on_frame(&mut self, frame: UltraStreamDecodedFrame) -> Result<(), UltraStreamError>;
}

/// Sink that intentionally discards every validated frame.
pub struct NullSink;

impl UltraStreamSink for NullSink {
    fn on_frame(&mut self, _frame: UltraStreamDecodedFrame) -> Result<(), UltraStreamError> {
        Ok(())
    }
}

/// Stateful receiver that validates, bounds, reassembles, and decrypts USTR packets.
pub struct UltraStreamReceiver {
    key: Vec<u8>,
    assemblies: HashMap<u32, FrameAssembly>,
    retained_bytes: usize,
    limits: UltraStreamLimits,
}

/// Stateful sender that encrypts encoded frames and fragments them into USTR packets.
pub struct UltraStreamSender {
    key: Vec<u8>,
    frame_id: u32,
    max_payload: usize,
}

impl UltraStreamSender {
    /// Creates a sender from an exact 256-bit AES-GCM video key.
    pub fn new(key: Vec<u8>) -> Result<Self, UltraStreamError> {
        if key.len() != 32 {
            return Err(UltraStreamError::InvalidKeyLength);
        }
        Ok(Self {
            key,
            frame_id: 0,
            max_payload: USTR_DEFAULT_MAX_PAYLOAD,
        })
    }

    /// Creates a sender from the outbound video key of an authenticated P2P session.
    pub fn new_with_session_keys(keys: &crate::p2p::SessionKeys) -> Result<Self, UltraStreamError> {
        Self::new(keys.send_video_key.clone())
    }

    /// Sets the maximum packet payload size, clamped to at least one byte.
    pub fn set_max_payload(&mut self, max_payload: usize) {
        self.max_payload = max_payload.max(1);
    }

    /// Returns the configured maximum packet payload size.
    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Validates and encrypts one encoded frame, returning its ordered USTR packets.
    pub fn encode_frame(
        &mut self,
        codec: UltraStreamCodec,
        width: u16,
        height: u16,
        timestamp_ms: u32,
        data: &[u8],
    ) -> Result<Vec<Vec<u8>>, UltraStreamError> {
        if let UltraStreamCodec::Unknown(raw) = codec {
            return Err(UltraStreamError::UnsupportedCodec(format!(
                "unknown codec {raw}"
            )));
        }
        validated_bgra_len(width as usize, height as usize)?;
        validate_encoded_frame_len(data.len())?;

        let frame_id = self.frame_id;

        let base_header = UltraStreamHeader {
            version: USTR_VERSION,
            flags: UltraStreamFlags::from_raw(0),
            codec_raw: codec.to_raw(),
            reserved: 0,
            frame_id,
            timestamp_ms,
            width,
            height,
            chunk_index: 0,
            chunk_count: 0,
            payload_len: 0,
        };
        let aad = base_header.aad_data_for_frame();
        let encrypted = encrypt_payload(data, &aad, &self.key)?;
        let combined = encrypted.to_bytes();
        if combined.len() > USTR_MAX_ENCRYPTED_FRAME_BYTES {
            return Err(UltraStreamError::ResourceLimitExceeded {
                resource: "encrypted frame bytes",
                actual: combined.len(),
                maximum: USTR_MAX_ENCRYPTED_FRAME_BYTES,
            });
        }

        let total_chunks = combined.len().div_ceil(self.max_payload);
        if total_chunks > USTR_MAX_CHUNK_COUNT {
            return Err(UltraStreamError::ResourceLimitExceeded {
                resource: "frame chunk count",
                actual: total_chunks,
                maximum: USTR_MAX_CHUNK_COUNT,
            });
        }

        let mut packets = Vec::with_capacity(total_chunks);
        for idx in 0..total_chunks {
            let start = idx * self.max_payload;
            let end = (start + self.max_payload).min(combined.len());
            let payload = if start < end {
                &combined[start..end]
            } else {
                &[][..]
            };
            let header = UltraStreamHeader {
                version: USTR_VERSION,
                flags: UltraStreamFlags::from_raw(0),
                codec_raw: codec.to_raw(),
                reserved: 0,
                frame_id,
                timestamp_ms,
                width,
                height,
                chunk_index: idx as u16,
                chunk_count: total_chunks as u16,
                payload_len: payload.len() as u32,
            };
            let mut packet = encode_header(&header);
            packet.extend_from_slice(payload);
            packets.push(packet);
        }

        self.frame_id = self.frame_id.wrapping_add(1);
        Ok(packets)
    }
}

impl UltraStreamReceiver {
    /// Creates a receiver from an exact 256-bit AES-GCM video key.
    pub fn new(key: Vec<u8>) -> Result<Self, UltraStreamError> {
        Self::new_with_limits_inner(key, UltraStreamLimits::default())
    }

    fn new_with_limits_inner(
        key: Vec<u8>,
        limits: UltraStreamLimits,
    ) -> Result<Self, UltraStreamError> {
        if key.len() != 32 {
            return Err(UltraStreamError::InvalidKeyLength);
        }
        Ok(Self {
            key,
            assemblies: HashMap::new(),
            retained_bytes: 0,
            limits,
        })
    }

    #[cfg(test)]
    fn new_with_limits(key: Vec<u8>, limits: UltraStreamLimits) -> Result<Self, UltraStreamError> {
        Self::new_with_limits_inner(key, limits)
    }

    /// Creates a receiver from the inbound video key of an authenticated P2P session.
    pub fn new_with_session_keys(keys: &crate::p2p::SessionKeys) -> Result<Self, UltraStreamError> {
        Self::new(keys.recv_video_key.clone())
    }

    /// Processes one USTR packet and returns a frame only when reassembly completes.
    pub fn handle_packet(
        &mut self,
        packet: &[u8],
    ) -> Result<Option<UltraStreamFrame>, UltraStreamError> {
        self.handle_packet_at(packet, Instant::now())
    }

    fn handle_packet_at(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Result<Option<UltraStreamFrame>, UltraStreamError> {
        self.prune_expired_at(now)?;
        let header = UltraStreamHeader::decode_fields(packet)?;
        if let Err(err) = header.validate_common_fields() {
            self.remove_assembly(header.frame_id)?;
            return Err(err);
        }
        let payload = match extract_payload(packet, header.payload_len as usize) {
            Ok(payload) => payload,
            Err(err) => {
                self.remove_assembly(header.frame_id)?;
                return Err(err);
            }
        };
        if header.flags.is_handshake() {
            if header.chunk_count != 1 || header.chunk_index != 0 {
                return Err(UltraStreamError::InvalidPacket(
                    "handshake packets must use exactly one chunk".to_string(),
                ));
            }
            return Ok(None);
        }

        if let Err(err) = self.validate_media_header(&header, payload.len()) {
            self.remove_assembly(header.frame_id)?;
            return Err(err);
        }

        if self
            .assemblies
            .get(&header.frame_id)
            .is_some_and(|assembly| !assembly.matches_header(&header))
        {
            self.remove_assembly(header.frame_id)?;
            return Err(UltraStreamError::FrameHeaderMismatch {
                frame_id: header.frame_id,
            });
        }

        if let Some(existing) = self
            .assemblies
            .get(&header.frame_id)
            .and_then(|assembly| assembly.chunks.get(&header.chunk_index))
        {
            if existing.as_slice() == payload {
                return Ok(None);
            }
            self.remove_assembly(header.frame_id)?;
            return Err(UltraStreamError::ConflictingChunk {
                frame_id: header.frame_id,
                chunk_index: header.chunk_index,
            });
        }

        let is_new_assembly = !self.assemblies.contains_key(&header.frame_id);
        if is_new_assembly && self.assemblies.len() >= self.limits.max_concurrent_assemblies {
            return Err(UltraStreamError::ResourceLimitExceeded {
                resource: "concurrent frame assemblies",
                actual: self.assemblies.len() + 1,
                maximum: self.limits.max_concurrent_assemblies,
            });
        }

        let current_frame_bytes = self
            .assemblies
            .get(&header.frame_id)
            .map_or(0, |assembly| assembly.retained_bytes);
        let next_frame_bytes = current_frame_bytes.checked_add(payload.len()).ok_or(
            UltraStreamError::ResourceLimitExceeded {
                resource: "encrypted frame bytes",
                actual: usize::MAX,
                maximum: self.limits.max_encrypted_frame_bytes,
            },
        )?;
        if next_frame_bytes > self.limits.max_encrypted_frame_bytes {
            self.remove_assembly(header.frame_id)?;
            return Err(UltraStreamError::ResourceLimitExceeded {
                resource: "encrypted frame bytes",
                actual: next_frame_bytes,
                maximum: self.limits.max_encrypted_frame_bytes,
            });
        }

        let next_retained_bytes = self.retained_bytes.checked_add(payload.len()).ok_or(
            UltraStreamError::ResourceLimitExceeded {
                resource: "retained encrypted frame bytes",
                actual: usize::MAX,
                maximum: self.limits.max_retained_bytes,
            },
        )?;
        if next_retained_bytes > self.limits.max_retained_bytes {
            self.remove_assembly(header.frame_id)?;
            return Err(UltraStreamError::ResourceLimitExceeded {
                resource: "retained encrypted frame bytes",
                actual: next_retained_bytes,
                maximum: self.limits.max_retained_bytes,
            });
        }

        if is_new_assembly {
            self.assemblies
                .insert(header.frame_id, FrameAssembly::new(&header, now));
        }
        let assembly = self
            .assemblies
            .get_mut(&header.frame_id)
            .ok_or(UltraStreamError::FrameIncomplete)?;
        assembly.insert(header.chunk_index, payload.to_vec())?;
        self.retained_bytes = next_retained_bytes;

        if !assembly.is_complete() {
            return Ok(None);
        }

        let assembly = self
            .take_assembly(header.frame_id)?
            .ok_or(UltraStreamError::FrameIncomplete)?;
        let frame_meta = (
            assembly.codec_raw,
            assembly.frame_id,
            assembly.timestamp_ms,
            assembly.width,
            assembly.height,
        );
        let aad = assembly.aad_data();
        let combined = assembly.into_combined()?;
        if combined.len() < USTR_NONCE_LEN + USTR_TAG_LEN {
            return Err(UltraStreamError::InvalidPacket(
                "encrypted frame is shorter than its nonce and authentication tag".to_string(),
            ));
        }

        let decrypted = decrypt_payload(&combined, &aad, &self.key)?;
        validate_encoded_frame_len(decrypted.len())?;
        let frame = UltraStreamFrame {
            codec: UltraStreamCodec::from_raw(frame_meta.0),
            frame_id: frame_meta.1,
            timestamp_ms: frame_meta.2,
            width: frame_meta.3,
            height: frame_meta.4,
            data: decrypted,
        };

        Ok(Some(frame))
    }

    /// Processes one packet and decodes a newly completed frame with `decoder`.
    pub fn handle_packet_with_decoder<D: UltraStreamDecoder + ?Sized>(
        &mut self,
        packet: &[u8],
        decoder: &mut D,
    ) -> Result<Option<UltraStreamDecodedFrame>, UltraStreamError> {
        if let Some(frame) = self.handle_packet(packet)? {
            let decoded = decoder.decode(&frame)?;
            validate_decoded_frame(&decoded, frame.width, frame.height)?;
            return Ok(Some(decoded));
        }
        Ok(None)
    }

    fn validate_media_header(
        &self,
        header: &UltraStreamHeader,
        payload_len: usize,
    ) -> Result<(), UltraStreamError> {
        if matches!(
            UltraStreamCodec::from_raw(header.codec_raw),
            UltraStreamCodec::Unknown(_)
        ) {
            return Err(UltraStreamError::UnsupportedCodec(format!(
                "unknown codec {}",
                header.codec_raw
            )));
        }
        validated_bgra_len(header.width as usize, header.height as usize)?;
        if header.chunk_count == 0 || header.chunk_index >= header.chunk_count {
            return Err(UltraStreamError::InvalidPacket(format!(
                "invalid chunk index {} of {}",
                header.chunk_index, header.chunk_count
            )));
        }
        if header.chunk_count as usize > self.limits.max_chunk_count {
            return Err(UltraStreamError::ResourceLimitExceeded {
                resource: "frame chunk count",
                actual: header.chunk_count as usize,
                maximum: self.limits.max_chunk_count,
            });
        }
        if payload_len == 0 {
            return Err(UltraStreamError::InvalidPacket(
                "media chunks must not be empty".to_string(),
            ));
        }
        if payload_len > self.limits.max_encrypted_frame_bytes {
            return Err(UltraStreamError::ResourceLimitExceeded {
                resource: "encrypted frame bytes",
                actual: payload_len,
                maximum: self.limits.max_encrypted_frame_bytes,
            });
        }
        Ok(())
    }

    fn prune_expired_at(&mut self, now: Instant) -> Result<(), UltraStreamError> {
        let expired: Vec<u32> = self
            .assemblies
            .iter()
            .filter_map(|(id, assembly)| {
                if now.duration_since(assembly.created_at) >= self.limits.frame_timeout {
                    Some(*id)
                } else {
                    None
                }
            })
            .collect();
        for id in expired {
            self.remove_assembly(id)?;
        }
        Ok(())
    }

    fn take_assembly(&mut self, frame_id: u32) -> Result<Option<FrameAssembly>, UltraStreamError> {
        let Some(assembly) = self.assemblies.remove(&frame_id) else {
            return Ok(None);
        };
        let retained_bytes = self
            .retained_bytes
            .checked_sub(assembly.retained_bytes)
            .ok_or(UltraStreamError::RetainedByteAccounting {
                retained: self.retained_bytes,
                released: assembly.retained_bytes,
            })?;
        self.retained_bytes = retained_bytes;
        Ok(Some(assembly))
    }

    fn remove_assembly(&mut self, frame_id: u32) -> Result<(), UltraStreamError> {
        self.take_assembly(frame_id).map(|_| ())
    }
}

/// Typed receive-decode-sink pipeline using statically selected components.
pub struct UltraStreamPipeline<D: UltraStreamDecoder, S: UltraStreamSink> {
    receiver: UltraStreamReceiver,
    decoder: D,
    sink: S,
}

impl<D: UltraStreamDecoder, S: UltraStreamSink> UltraStreamPipeline<D, S> {
    /// Creates a pipeline from an initialized receiver, decoder, and sink.
    pub fn new(receiver: UltraStreamReceiver, decoder: D, sink: S) -> Self {
        Self {
            receiver,
            decoder,
            sink,
        }
    }

    /// Processes one packet and forwards a newly decoded frame to the sink.
    pub fn handle_packet(&mut self, packet: &[u8]) -> Result<(), UltraStreamError> {
        if let Some(frame) = self
            .receiver
            .handle_packet_with_decoder(packet, &mut self.decoder)?
        {
            self.sink.on_frame(frame)?;
        }
        Ok(())
    }
}

/// Runtime-polymorphic receive-decode-sink UltraStream session.
pub struct UltraStreamSession {
    receiver: UltraStreamReceiver,
    decoder: Box<dyn UltraStreamDecoder + Send>,
    sink: Box<dyn UltraStreamSink + Send>,
}

impl UltraStreamSession {
    /// Creates a session with dynamically selected decoder and sink implementations.
    pub fn new(
        receiver: UltraStreamReceiver,
        decoder: Box<dyn UltraStreamDecoder + Send>,
        sink: Box<dyn UltraStreamSink + Send>,
    ) -> Self {
        Self {
            receiver,
            decoder,
            sink,
        }
    }

    /// Processes one packet and forwards a newly decoded frame to the sink.
    pub fn handle_packet(&mut self, packet: &[u8]) -> Result<(), UltraStreamError> {
        if let Some(frame) = self
            .receiver
            .handle_packet_with_decoder(packet, &mut *self.decoder)?
        {
            self.sink.on_frame(frame)?;
        }
        Ok(())
    }
}

struct FrameAssembly {
    version: u8,
    flags_raw: u8,
    frame_id: u32,
    codec_raw: u8,
    reserved: u8,
    timestamp_ms: u32,
    width: u16,
    height: u16,
    total_chunks: u16,
    chunks: HashMap<u16, Vec<u8>>,
    retained_bytes: usize,
    created_at: Instant,
}

impl FrameAssembly {
    fn new(header: &UltraStreamHeader, created_at: Instant) -> Self {
        Self {
            version: header.version,
            flags_raw: header.flags.raw(),
            frame_id: header.frame_id,
            codec_raw: header.codec_raw,
            reserved: header.reserved,
            timestamp_ms: header.timestamp_ms,
            width: header.width,
            height: header.height,
            total_chunks: header.chunk_count,
            chunks: HashMap::new(),
            retained_bytes: 0,
            created_at,
        }
    }

    fn insert(&mut self, idx: u16, data: Vec<u8>) -> Result<(), UltraStreamError> {
        let retained_bytes = self.retained_bytes.checked_add(data.len()).ok_or(
            UltraStreamError::ResourceLimitExceeded {
                resource: "assembly retained bytes",
                actual: usize::MAX,
                maximum: USTR_MAX_ENCRYPTED_FRAME_BYTES,
            },
        )?;
        self.retained_bytes = retained_bytes;
        self.chunks.insert(idx, data);
        Ok(())
    }

    fn matches_header(&self, header: &UltraStreamHeader) -> bool {
        self.version == header.version
            && self.flags_raw == header.flags.raw()
            && self.frame_id == header.frame_id
            && self.codec_raw == header.codec_raw
            && self.reserved == header.reserved
            && self.timestamp_ms == header.timestamp_ms
            && self.width == header.width
            && self.height == header.height
            && self.total_chunks == header.chunk_count
    }

    fn is_complete(&self) -> bool {
        self.chunks.len() == self.total_chunks as usize
    }

    fn into_combined(mut self) -> Result<Vec<u8>, UltraStreamError> {
        if !self.is_complete() {
            return Err(UltraStreamError::FrameIncomplete);
        }
        let mut out = Vec::with_capacity(self.retained_bytes);
        for idx in 0..self.total_chunks {
            let mut chunk = self
                .chunks
                .remove(&idx)
                .ok_or(UltraStreamError::FrameIncomplete)?;
            out.append(&mut chunk);
        }
        Ok(out)
    }

    fn aad_data(&self) -> Vec<u8> {
        let header = UltraStreamHeader {
            version: self.version,
            flags: UltraStreamFlags::from_raw(self.flags_raw),
            codec_raw: self.codec_raw,
            reserved: self.reserved,
            frame_id: self.frame_id,
            timestamp_ms: self.timestamp_ms,
            width: self.width,
            height: self.height,
            chunk_index: 0,
            chunk_count: 0,
            payload_len: 0,
        };
        header.aad_data_for_frame()
    }
}

fn decrypt_payload(combined: &[u8], aad: &[u8], key: &[u8]) -> Result<Vec<u8>, UltraStreamError> {
    let encrypted = EncryptedData::from_bytes(combined, USTR_NONCE_LEN)
        .ok_or_else(|| UltraStreamError::InvalidPacket("missing nonce".to_string()))?;
    let provider = AesGcmProvider::new();
    provider
        .decrypt(key, &encrypted, aad)
        .map_err(|e| UltraStreamError::Crypto(e.to_string()))
}

fn encrypt_payload(
    plaintext: &[u8],
    aad: &[u8],
    key: &[u8],
) -> Result<EncryptedData, UltraStreamError> {
    let provider = AesGcmProvider::new();
    provider
        .encrypt(key, plaintext, aad)
        .map_err(|e| UltraStreamError::Crypto(e.to_string()))
}

fn extract_payload(packet: &[u8], payload_len: usize) -> Result<&[u8], UltraStreamError> {
    let expected_len = USTR_HEADER_LEN
        .checked_add(payload_len)
        .ok_or_else(|| UltraStreamError::InvalidPacket("payload length overflow".to_string()))?;
    if packet.len() != expected_len {
        return Err(UltraStreamError::InvalidPacket(format!(
            "packet length mismatch: expected {expected_len} bytes, got {}",
            packet.len()
        )));
    }
    Ok(&packet[USTR_HEADER_LEN..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: [u8; 32] = [0x42; 32];

    #[test]
    fn ultrastream_debug_redacts_encoded_and_decoded_frame_bytes() {
        let encoded_sentinel = b"ultrastream-private-encoded".to_vec();
        let encoded = UltraStreamFrame {
            codec: UltraStreamCodec::H264,
            frame_id: 1,
            timestamp_ms: 2,
            width: 3,
            height: 4,
            data: encoded_sentinel.clone(),
        };
        let encoded_debug = format!("{encoded:?}");
        assert!(!encoded_debug.contains(std::str::from_utf8(&encoded_sentinel).unwrap()));
        assert!(encoded_debug.contains("data_bytes: 27"));

        let decoded_sentinel = b"ultrastream-private-bgra".to_vec();
        let decoded = UltraStreamDecodedFrame::Bgra {
            width: 1,
            height: 1,
            data: decoded_sentinel.clone(),
        };
        let decoded_debug = format!("{decoded:?}");
        assert!(!decoded_debug.contains(std::str::from_utf8(&decoded_sentinel).unwrap()));
        assert!(decoded_debug.contains("data_bytes: 24"));
    }

    fn raw_media_packet(
        frame_id: u32,
        chunk_index: u16,
        chunk_count: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let header = UltraStreamHeader {
            version: USTR_VERSION,
            flags: UltraStreamFlags::from_raw(0),
            codec_raw: UltraStreamCodec::H264.to_raw(),
            reserved: 0,
            frame_id,
            timestamp_ms: 7,
            width: 1,
            height: 1,
            chunk_index,
            chunk_count,
            payload_len: payload.len() as u32,
        };
        let mut packet = encode_header(&header);
        packet.extend_from_slice(payload);
        packet
    }

    fn compact_limits() -> UltraStreamLimits {
        UltraStreamLimits {
            max_encrypted_frame_bytes: 8,
            max_chunk_count: 3,
            max_concurrent_assemblies: 3,
            max_retained_bytes: 7,
            frame_timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn avcc_to_annexb_converts_length_prefixed() {
        // Two fake NAL units: [0x65, 0x01] and [0x41]
        let mut avcc = Vec::new();
        avcc.extend_from_slice(&(2u32.to_be_bytes()));
        avcc.extend_from_slice(&[0x65, 0x01]);
        avcc.extend_from_slice(&(1u32.to_be_bytes()));
        avcc.extend_from_slice(&[0x41]);

        let annexb = avcc_to_annexb(&avcc).unwrap();
        assert_eq!(annexb, vec![0, 0, 0, 1, 0x65, 0x01, 0, 0, 0, 1, 0x41]);
    }

    #[test]
    fn avcc_to_annexb_rejects_trailing_bytes() {
        let mut avcc = Vec::new();
        avcc.extend_from_slice(&(1u32.to_be_bytes()));
        avcc.extend_from_slice(&[0x65]);
        avcc.push(0x00); // trailing garbage
        assert!(avcc_to_annexb(&avcc).is_none());
    }

    #[test]
    fn h264_normalization_rejects_arbitrary_or_empty_annexb_payloads() {
        assert!(normalize_h264_bytestream(b"not-a-h264-access-unit").is_err());
        assert!(normalize_h264_bytestream(&[0, 0, 0, 1]).is_err());
    }

    #[test]
    fn h264_normalization_accepts_annexb_and_complete_avcc() {
        let annexb = vec![0, 0, 0, 1, 0x65, 0x01];
        assert_eq!(normalize_h264_bytestream(&annexb).unwrap(), annexb);

        let avcc = vec![0, 0, 0, 2, 0x65, 0x01];
        assert_eq!(
            normalize_h264_bytestream(&avcc).unwrap(),
            vec![0, 0, 0, 1, 0x65, 0x01]
        );
    }

    #[test]
    fn sender_receiver_round_trip_releases_completed_assembly() {
        let mut sender = UltraStreamSender::new(TEST_KEY.to_vec()).expect("sender");
        sender.set_max_payload(16);
        let encoded = vec![0x55; 96];
        let packets = sender
            .encode_frame(UltraStreamCodec::H264, 16, 9, 123, &encoded)
            .expect("encode frame");
        assert!(packets.len() > 1);

        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");
        let mut decoded = None;
        for packet in packets.iter().rev() {
            if let Some(frame) = receiver.handle_packet(packet).expect("receive chunk") {
                decoded = Some(frame);
            }
        }

        let frame = decoded.expect("completed frame");
        assert_eq!(frame.data, encoded);
        assert_eq!((frame.width, frame.height), (16, 9));
        assert!(receiver.assemblies.is_empty());
        assert_eq!(receiver.retained_bytes, 0);
    }

    #[test]
    fn duplicate_is_idempotent_but_conflicting_duplicate_drops_frame() {
        let mut sender = UltraStreamSender::new(TEST_KEY.to_vec()).expect("sender");
        sender.set_max_payload(16);
        let packets = sender
            .encode_frame(UltraStreamCodec::H264, 1, 1, 0, &[0x11; 64])
            .expect("encode frame");
        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");

        assert!(
            receiver
                .handle_packet(&packets[0])
                .expect("first")
                .is_none()
        );
        let retained = receiver.retained_bytes;
        assert!(
            receiver
                .handle_packet(&packets[0])
                .expect("identical duplicate")
                .is_none()
        );
        assert_eq!(receiver.retained_bytes, retained);

        let mut conflicting = packets[0].clone();
        let last = conflicting.len() - 1;
        conflicting[last] ^= 0x01;
        assert!(matches!(
            receiver.handle_packet(&conflicting),
            Err(UltraStreamError::ConflictingChunk { .. })
        ));
        assert!(receiver.assemblies.is_empty());
        assert_eq!(receiver.retained_bytes, 0);
    }

    #[test]
    fn changed_frame_header_is_terminal_and_releases_budget() {
        let mut sender = UltraStreamSender::new(TEST_KEY.to_vec()).expect("sender");
        sender.set_max_payload(16);
        let packets = sender
            .encode_frame(UltraStreamCodec::H264, 2, 2, 99, &[0x22; 64])
            .expect("encode frame");
        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");
        receiver.handle_packet(&packets[0]).expect("first chunk");

        let mut changed = packets[1].clone();
        changed[16..18].copy_from_slice(&3u16.to_be_bytes());
        assert!(matches!(
            receiver.handle_packet(&changed),
            Err(UltraStreamError::FrameHeaderMismatch { .. })
        ));
        assert!(receiver.assemblies.is_empty());
        assert_eq!(receiver.retained_bytes, 0);

        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");
        receiver.handle_packet(&packets[0]).expect("first chunk");
        let mut changed_version = packets[1].clone();
        changed_version[4] = USTR_VERSION + 1;
        assert!(matches!(
            receiver.handle_packet(&changed_version),
            Err(UltraStreamError::InvalidPacket(_))
        ));
        assert!(receiver.assemblies.is_empty());
        assert_eq!(receiver.retained_bytes, 0);
    }

    #[test]
    fn assembly_ttl_is_anchored_to_first_chunk() {
        let mut sender = UltraStreamSender::new(TEST_KEY.to_vec()).expect("sender");
        sender.set_max_payload(16);
        let packets = sender
            .encode_frame(UltraStreamCodec::H264, 1, 1, 0, &[0x33; 64])
            .expect("encode frame");
        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");
        let started = Instant::now();

        receiver
            .handle_packet_at(&packets[0], started)
            .expect("first chunk");
        receiver
            .handle_packet_at(&packets[0], started + Duration::from_secs(4))
            .expect("duplicate before expiry");
        receiver
            .handle_packet_at(&packets[1], started + Duration::from_secs(5))
            .expect("late next chunk starts a new assembly");

        let assembly = receiver.assemblies.get(&0).expect("replacement assembly");
        assert_eq!(assembly.created_at, started + Duration::from_secs(5));
        assert_eq!(assembly.chunks.len(), 1);
        receiver
            .prune_expired_at(started + Duration::from_secs(10))
            .unwrap();
        assert!(receiver.assemblies.is_empty());
        assert_eq!(receiver.retained_bytes, 0);
    }

    #[test]
    fn chunk_frame_and_aggregate_limits_fail_closed_with_exact_release() {
        let mut receiver =
            UltraStreamReceiver::new_with_limits(TEST_KEY.to_vec(), compact_limits())
                .expect("receiver");

        assert!(matches!(
            receiver.handle_packet(&raw_media_packet(1, 0, 4, &[1])),
            Err(UltraStreamError::ResourceLimitExceeded {
                resource: "frame chunk count",
                ..
            })
        ));
        assert_eq!(receiver.retained_bytes, 0);

        receiver
            .handle_packet(&raw_media_packet(2, 0, 3, &[1, 2, 3, 4]))
            .expect("first frame chunk");
        assert!(matches!(
            receiver.handle_packet(&raw_media_packet(2, 1, 3, &[5, 6, 7, 8, 9])),
            Err(UltraStreamError::ResourceLimitExceeded {
                resource: "encrypted frame bytes",
                ..
            })
        ));
        assert!(!receiver.assemblies.contains_key(&2));
        assert_eq!(receiver.retained_bytes, 0);

        receiver
            .handle_packet(&raw_media_packet(3, 0, 3, &[1, 2, 3, 4]))
            .expect("retain four bytes");
        receiver
            .handle_packet(&raw_media_packet(4, 0, 3, &[5, 6, 7]))
            .expect("retain seven bytes");
        assert_eq!(receiver.retained_bytes, 7);
        assert!(matches!(
            receiver.handle_packet(&raw_media_packet(5, 0, 3, &[8])),
            Err(UltraStreamError::ResourceLimitExceeded {
                resource: "retained encrypted frame bytes",
                ..
            })
        ));
        assert_eq!(receiver.retained_bytes, 7);
        assert!(!receiver.assemblies.contains_key(&5));
    }

    #[test]
    fn concurrent_assembly_limit_is_checked_before_insertion() {
        let limits = UltraStreamLimits {
            max_encrypted_frame_bytes: 32,
            max_chunk_count: 3,
            max_concurrent_assemblies: 2,
            max_retained_bytes: 32,
            frame_timeout: Duration::from_secs(5),
        };
        let mut receiver =
            UltraStreamReceiver::new_with_limits(TEST_KEY.to_vec(), limits).expect("receiver");
        receiver
            .handle_packet(&raw_media_packet(1, 0, 2, &[1]))
            .expect("assembly one");
        receiver
            .handle_packet(&raw_media_packet(2, 0, 2, &[2]))
            .expect("assembly two");
        assert!(matches!(
            receiver.handle_packet(&raw_media_packet(3, 0, 2, &[3])),
            Err(UltraStreamError::ResourceLimitExceeded {
                resource: "concurrent frame assemblies",
                ..
            })
        ));
        assert_eq!(receiver.assemblies.len(), 2);
        assert!(!receiver.assemblies.contains_key(&3));
    }

    #[test]
    fn malformed_chunking_dimensions_and_packet_lengths_are_rejected() {
        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");
        assert!(matches!(
            receiver.handle_packet(&raw_media_packet(1, 0, 0, &[1])),
            Err(UltraStreamError::InvalidPacket(_))
        ));
        assert!(matches!(
            receiver.handle_packet(&raw_media_packet(1, 2, 2, &[1])),
            Err(UltraStreamError::InvalidPacket(_))
        ));

        let mut zero_width = raw_media_packet(2, 0, 2, &[1]);
        zero_width[16..18].copy_from_slice(&0u16.to_be_bytes());
        assert!(matches!(
            receiver.handle_packet(&zero_width),
            Err(UltraStreamError::InvalidPacket(_))
        ));

        let mut oversized_dimension = raw_media_packet(2, 0, 2, &[1]);
        oversized_dimension[16..18].copy_from_slice(&5_121u16.to_be_bytes());
        assert!(matches!(
            receiver.handle_packet(&oversized_dimension),
            Err(UltraStreamError::ResourceLimitExceeded {
                resource: "frame dimension",
                ..
            })
        ));

        let mut oversized_pixel_count = raw_media_packet(2, 0, 2, &[1]);
        oversized_pixel_count[16..18].copy_from_slice(&4_000u16.to_be_bytes());
        oversized_pixel_count[18..20].copy_from_slice(&4_000u16.to_be_bytes());
        assert!(matches!(
            receiver.handle_packet(&oversized_pixel_count),
            Err(UltraStreamError::ResourceLimitExceeded {
                resource: "frame pixels",
                ..
            })
        ));

        let mut trailing = raw_media_packet(3, 0, 2, &[1]);
        trailing.push(2);
        assert!(matches!(
            receiver.handle_packet(&trailing),
            Err(UltraStreamError::InvalidPacket(_))
        ));

        let mut unknown_codec = raw_media_packet(4, 0, 2, &[1]);
        unknown_codec[6] = 0xff;
        assert!(matches!(
            receiver.handle_packet(&unknown_codec),
            Err(UltraStreamError::UnsupportedCodec(_))
        ));
        assert_eq!(receiver.retained_bytes, 0);
    }

    #[test]
    fn decrypt_failure_does_not_retain_completed_frame() {
        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");
        let packet = raw_media_packet(1, 0, 1, &[0; USTR_NONCE_LEN + USTR_TAG_LEN]);
        assert!(matches!(
            receiver.handle_packet(&packet),
            Err(UltraStreamError::Crypto(_))
        ));
        assert!(receiver.assemblies.is_empty());
        assert_eq!(receiver.retained_bytes, 0);
    }

    struct MismatchedDecoder;

    impl UltraStreamDecoder for MismatchedDecoder {
        fn decode(
            &mut self,
            _frame: &UltraStreamFrame,
        ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
            Ok(UltraStreamDecodedFrame::Bgra {
                width: 1,
                height: 1,
                data: vec![0; 4],
            })
        }
    }

    struct WrongLengthDecoder;

    impl UltraStreamDecoder for WrongLengthDecoder {
        fn decode(
            &mut self,
            frame: &UltraStreamFrame,
        ) -> Result<UltraStreamDecodedFrame, UltraStreamError> {
            Ok(UltraStreamDecodedFrame::Bgra {
                width: frame.width,
                height: frame.height,
                data: vec![0; 3],
            })
        }
    }

    #[test]
    fn decoded_dimensions_must_match_wire_dimensions() {
        let mut sender = UltraStreamSender::new(TEST_KEY.to_vec()).expect("sender");
        let packets = sender
            .encode_frame(UltraStreamCodec::H264, 2, 2, 0, &[0x44; 8])
            .expect("encode frame");
        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");
        let mut decoder = MismatchedDecoder;
        let result = receiver.handle_packet_with_decoder(&packets[0], &mut decoder);
        assert!(matches!(
            result,
            Err(UltraStreamError::DecodedDimensionMismatch { .. })
        ));
        assert_eq!(receiver.retained_bytes, 0);
    }

    #[test]
    fn decoded_bgra_length_must_match_pixel_count() {
        let mut sender = UltraStreamSender::new(TEST_KEY.to_vec()).expect("sender");
        let packets = sender
            .encode_frame(UltraStreamCodec::H264, 2, 2, 0, &[0x44; 8])
            .expect("encode frame");
        let mut receiver = UltraStreamReceiver::new(TEST_KEY.to_vec()).expect("receiver");
        let mut decoder = WrongLengthDecoder;
        let result = receiver.handle_packet_with_decoder(&packets[0], &mut decoder);
        assert!(matches!(
            result,
            Err(UltraStreamError::DecodedBgraLengthMismatch { .. })
        ));
        assert_eq!(receiver.retained_bytes, 0);
    }

    #[test]
    fn encoded_frame_limit_accepts_boundary_and_rejects_boundary_plus_one() {
        assert!(validate_encoded_frame_len(USTR_MAX_ENCODED_FRAME_BYTES).is_ok());
        assert!(matches!(
            validate_encoded_frame_len(USTR_MAX_ENCODED_FRAME_BYTES + 1),
            Err(UltraStreamError::ResourceLimitExceeded {
                resource: "encoded frame bytes",
                ..
            })
        ));
    }
}

fn read_u16_be(data: &[u8], offset: &mut usize) -> u16 {
    let value = u16::from_be_bytes([data[*offset], data[*offset + 1]]);
    *offset += 2;
    value
}

fn read_u32_be(data: &[u8], offset: &mut usize) -> u32 {
    let value = u32::from_be_bytes([
        data[*offset],
        data[*offset + 1],
        data[*offset + 2],
        data[*offset + 3],
    ]);
    *offset += 4;
    value
}

#[derive(Debug, thiserror::Error)]
/// Errors reported while parsing, decrypting, decoding, or delivering UltraStream frames.
pub enum UltraStreamError {
    /// A packet was malformed or violated the USTR protocol.
    #[error("invalid packet: {0}")]
    InvalidPacket(String),
    /// A sender or receiver key was not exactly 256 bits.
    #[error("invalid key length")]
    InvalidKeyLength,
    /// AEAD encryption or authentication failed.
    #[error("crypto error: {0}")]
    Crypto(String),
    /// A decoder or reassembler needs more frame data.
    #[error("frame incomplete")]
    FrameIncomplete,
    /// The frame requested a codec unavailable to this build or decoder.
    #[error("unsupported codec: {0}")]
    UnsupportedCodec(String),
    /// A codec backend failed to decode validly bounded input.
    #[error("decode error: {0}")]
    Decode(String),
    /// Untrusted input exceeded a configured allocation or concurrency bound.
    #[error("resource limit exceeded for {resource}: actual {actual}, maximum {maximum}")]
    ResourceLimitExceeded {
        /// Name of the bounded resource.
        resource: &'static str,
        /// Observed or requested amount.
        actual: usize,
        /// Maximum permitted amount.
        maximum: usize,
    },
    /// Chunks for one frame disagreed on frame-stable header fields.
    #[error("frame {frame_id} header changed while reassembling")]
    FrameHeaderMismatch {
        /// Identifier of the affected frame assembly.
        frame_id: u32,
    },
    /// A repeated chunk index carried different bytes.
    #[error("frame {frame_id} chunk {chunk_index} conflicts with an earlier chunk")]
    ConflictingChunk {
        /// Identifier of the affected frame assembly.
        frame_id: u32,
        /// Conflicting zero-based chunk index.
        chunk_index: u16,
    },
    /// Decoder output dimensions disagreed with the authenticated frame header.
    #[error(
        "decoded dimensions mismatch: expected {expected_width}x{expected_height}, got {actual_width}x{actual_height}"
    )]
    DecodedDimensionMismatch {
        /// Width authenticated by the frame header.
        expected_width: u16,
        /// Height authenticated by the frame header.
        expected_height: u16,
        /// Width reported by the decoder.
        actual_width: u16,
        /// Height reported by the decoder.
        actual_height: u16,
    },
    /// Decoded BGRA byte count did not match the validated dimensions.
    #[error("decoded BGRA length mismatch: expected {expected} bytes, got {actual}")]
    DecodedBgraLengthMismatch {
        /// Required tightly packed BGRA byte count.
        expected: usize,
        /// Byte count returned by the decoder.
        actual: usize,
    },
    /// Internal retained-byte accounting could not release a completed assembly.
    #[error(
        "retained-byte accounting underflow: retained {retained} bytes, releasing {released} bytes"
    )]
    RetainedByteAccounting {
        /// Total bytes recorded before release.
        retained: usize,
        /// Bytes owned by the assembly being released.
        released: usize,
    },
}
