use uuid::Uuid;

use super::{BluetoothRoute, OpusBuffering, OpusFormat, OpusSource, PcmEncoding, PcmFormat};

/// Complete SBAU header size, before the message body.
pub const HEADER_BYTES: usize = 28;
/// Maximum complete SBAU message, excluding the authenticated carrier envelope.
pub const MAX_MESSAGE_BYTES: usize = 12_288;
/// Maximum unconverted PCM bytes in one message.
pub const MAX_PCM_PAYLOAD_BYTES: usize = MAX_MESSAGE_BYTES - HEADER_BYTES - 8;
/// Largest receiver window declared by this wire contract.
pub const MAX_RECEIVE_WINDOW_BYTES: u32 = 1_048_576;
/// Wire file-size ceiling; a native file receiver may impose a smaller bound.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_COUNTER: u64 = i64::MAX as u64;
const MAX_OPUS_PRE_SKIP_FRAMES: u16 = 3840;
/// Packet counter bound shared with platforms using signed 64-bit arithmetic.
pub const MAX_OPUS_PACKET_COUNT: u64 = MAX_COUNTER / 960;

/// Explicit decoding or encoding failure; no default format or fallback is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AudioWireError {
    /// Missing/trailing bytes, invalid magic, or a nonzero reserved field.
    #[error("Malformed audio message")]
    Malformed,
    /// Complete message exceeds the requested carrier limit.
    #[error("Audio message exceeds the carrier limit")]
    Oversized,
    /// A required identifier was the all-zero UUID.
    #[error("Zero audio identifier")]
    InvalidIdentifier,
    /// A declared sample format or compressed profile is invalid.
    #[error("Invalid audio format")]
    InvalidFormat,
    /// A counter, size, port, window or caller-supplied limit is outside its range.
    #[error("Audio value is outside the contract range")]
    InvalidRange,
    /// The version byte is not supported.
    #[error("Unsupported audio version {0}")]
    UnsupportedVersion(u8),
    /// The opcode is not defined by this contract.
    #[error("Unknown audio opcode {0}")]
    UnknownOpcode(u8),
    /// The PCM representation is not defined by this contract.
    #[error("Unknown PCM encoding {0}")]
    UnknownEncoding(u8),
    /// The terminal reason is not defined by this contract.
    #[error("Unknown audio stop reason {0}")]
    UnknownReason(u16),
}

/// A peer's terminal report; not independent evidence of permission or device state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum StopReason {
    /// User stopped the stream.
    UserStopped = 1,
    /// Capture or playback permission was revoked.
    PermissionRevoked = 2,
    /// Source delivery failed.
    SourceFailed = 3,
    /// The output does not meet the required format contract.
    UnsupportedOutput = 4,
    /// Bounded queue capacity was exceeded.
    QueueOverflow = 5,
    /// The admitted output was lost.
    OutputLost = 6,
    /// Stream protocol validation failed.
    ProtocolViolation = 7,
    /// Account membership authority was revoked.
    AccountRevoked = 8,
    /// The exact authenticated session was replaced.
    SessionReplaced = 9,
    /// The operation exceeded its deadline.
    TimedOut = 10,
    /// Content did not match its authenticated commitment.
    ContentMismatch = 11,
    /// The receiver cannot accept the offered source.
    UnsupportedSource = 12,
    /// The receiver declined the request.
    ReceiverDeclined = 13,
}

impl StopReason {
    fn from_wire(value: u16) -> Result<Self, AudioWireError> {
        match value {
            1 => Ok(Self::UserStopped),
            2 => Ok(Self::PermissionRevoked),
            3 => Ok(Self::SourceFailed),
            4 => Ok(Self::UnsupportedOutput),
            5 => Ok(Self::QueueOverflow),
            6 => Ok(Self::OutputLost),
            7 => Ok(Self::ProtocolViolation),
            8 => Ok(Self::AccountRevoked),
            9 => Ok(Self::SessionReplaced),
            10 => Ok(Self::TimedOut),
            11 => Ok(Self::ContentMismatch),
            12 => Ok(Self::UnsupportedSource),
            13 => Ok(Self::ReceiverDeclined),
            value => Err(AudioWireError::UnknownReason(value)),
        }
    }
}

/// Typed bodies from the shared original-file/PCM and explicit Bluetooth extensions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioBody {
    /// Exact original-file commitment, carried by the separately authorized file protocol.
    FileOffer {
        /// Exact transfer authorized for this stream.
        transfer_id: Uuid,
        /// Complete original file length.
        length: u64,
        /// SHA-256 commitment to the original file bytes.
        sha256: [u8; 32],
    },
    /// Source PCM declaration, not an assertion about an original music application's format.
    CaptureOffer(PcmFormat),
    /// Bounded receiver credit; zero is structurally valid for file mode only.
    Accept {
        /// Granted queue capacity in bytes.
        receive_window_bytes: u32,
    },
    /// Exact PCM bytes; session validation must also enforce alignment and contiguous offsets.
    PcmData {
        /// Absolute offset in source PCM bytes.
        byte_offset: u64,
        /// Unconverted little-endian sample bytes.
        bytes: Vec<u8>,
    },
    /// Absolute bytes retired from the receiver's PCM queue.
    Credit {
        /// Total retired bytes, not an increment.
        retired_bytes: u64,
    },
    /// Final PCM commitment; no subsequent data is allowed by the stream state machine.
    End {
        /// Complete PCM byte count.
        total_bytes: u64,
        /// SHA-256 of PCM bytes.
        sha256: [u8; 32],
    },
    /// Receiver's content-verification report, separate from output readiness.
    ContentVerified {
        /// Verified complete byte count.
        total_bytes: u64,
        /// Verified SHA-256 commitment.
        sha256: [u8; 32],
    },
    /// Receiver's report of the exact native output format it opened.
    OutputReady(PcmFormat),
    /// Final device-progress report, not inferred from bytes submitted to a queue.
    PlaybackComplete {
        /// Frames originating from the source.
        source_frames: u64,
        /// Explicit trailing padding submitted by the receiver.
        trailing_padding_frames: u32,
    },
    /// Terminal failure or cancellation, never successful completion.
    Stop(StopReason),
    /// Existing compatible Bluetooth offer (opcode 11).
    OpusOffer {
        /// Sender's claimed source kind.
        source: OpusSource,
        /// Explicit lossy profile.
        format: OpusFormat,
    },
    /// Encoder-instance delay, sent exactly once before compressed data.
    OpusConfiguration {
        /// Actual pre-skip in 48 kHz frames.
        pre_skip_frames: u16,
    },
    /// One constant-size compressed packet with its absolute sequence.
    OpusData {
        /// Packet sequence, starting at zero.
        sequence: u64,
        /// Unmodified encoded bytes.
        bytes: Vec<u8>,
    },
    /// Final compressed-stream counters and commitment.
    OpusEnd {
        /// Source frames before encoder delay/padding.
        source_frames: u64,
        /// Complete packet count.
        packet_count: u64,
        /// Complete compressed byte count.
        total_encoded_bytes: u64,
        /// SHA-256 of compressed packet bytes.
        sha256: [u8; 32],
    },
    /// Compatible renderer readiness; does not assert original-format hardware output.
    OpusOutputReady,
    /// Authenticated MAIN route for a separately bound Bluetooth child connection.
    BluetoothRoute(BluetoothRoute),
    /// Apple USB return-listener port (opcode 17); no peer-supplied host is accepted.
    UsbFileRoute {
        /// Nonzero port on the exact already-bound USB device.
        port: u16,
    },
    /// Selected-file compatible profile with the larger bounded queue (opcode 18).
    BufferedOpusFileOffer(OpusFormat),
}

impl AudioBody {
    /// The fixed contract opcode, independent of Rust variant ordering.
    pub const fn opcode(&self) -> u8 {
        match self {
            Self::FileOffer { .. } => 1,
            Self::CaptureOffer(_) => 2,
            Self::Accept { .. } => 3,
            Self::PcmData { .. } => 4,
            Self::Credit { .. } => 5,
            Self::End { .. } => 6,
            Self::ContentVerified { .. } => 7,
            Self::OutputReady(_) => 8,
            Self::PlaybackComplete { .. } => 9,
            Self::Stop(_) => 10,
            Self::OpusOffer { .. } => 11,
            Self::OpusConfiguration { .. } => 12,
            Self::OpusData { .. } => 13,
            Self::OpusEnd { .. } => 14,
            Self::OpusOutputReady => 15,
            Self::BluetoothRoute(_) => 16,
            Self::UsbFileRoute { .. } => 17,
            Self::BufferedOpusFileOffer(_) => 18,
        }
    }

    /// Return an offer's explicit complete policy; other message kinds are not offers.
    pub fn opus_parameters(&self) -> Option<(OpusSource, OpusFormat, OpusBuffering)> {
        match self {
            Self::OpusOffer { source, format } => Some((*source, *format, OpusBuffering::Legacy)),
            Self::BufferedOpusFileOffer(format) => Some((
                OpusSource::OriginalFile,
                *format,
                OpusBuffering::BufferedFile,
            )),
            _ => None,
        }
    }

    fn validated_size(&self) -> Result<usize, AudioWireError> {
        match self {
            Self::FileOffer {
                transfer_id,
                length,
                ..
            } => {
                nonzero(*transfer_id)?;
                range((1..=MAX_FILE_BYTES).contains(length))?;
                Ok(56)
            }
            Self::CaptureOffer(_)
            | Self::OutputReady(_)
            | Self::OpusOffer { .. }
            | Self::BufferedOpusFileOffer(_) => Ok(16),
            Self::Accept {
                receive_window_bytes,
            } => {
                range(*receive_window_bytes <= MAX_RECEIVE_WINDOW_BYTES)?;
                Ok(4)
            }
            Self::PcmData { byte_offset, bytes } => {
                range((1..=MAX_PCM_PAYLOAD_BYTES).contains(&bytes.len()))?;
                count_and_sum(
                    *byte_offset,
                    u64::try_from(bytes.len()).map_err(|_| AudioWireError::InvalidRange)?,
                )?;
                Ok(8 + bytes.len())
            }
            Self::Credit { retired_bytes } => {
                count(*retired_bytes)?;
                Ok(8)
            }
            Self::End { total_bytes, .. } | Self::ContentVerified { total_bytes, .. } => {
                count(*total_bytes)?;
                Ok(40)
            }
            Self::PlaybackComplete {
                source_frames,
                trailing_padding_frames,
            } => {
                count_and_sum(*source_frames, u64::from(*trailing_padding_frames))?;
                Ok(12)
            }
            Self::Stop(_) => Ok(4),
            Self::OpusConfiguration { pre_skip_frames } => {
                range(*pre_skip_frames <= MAX_OPUS_PRE_SKIP_FRAMES)?;
                Ok(4)
            }
            Self::OpusData { sequence, bytes } => {
                range(*sequence < MAX_OPUS_PACKET_COUNT && [320, 480, 640].contains(&bytes.len()))?;
                Ok(8 + bytes.len())
            }
            Self::OpusEnd {
                source_frames,
                packet_count,
                total_encoded_bytes,
                ..
            } => {
                range(
                    (1..=MAX_COUNTER - u64::from(MAX_OPUS_PRE_SKIP_FRAMES)).contains(source_frames)
                        && (1..=MAX_OPUS_PACKET_COUNT).contains(packet_count)
                        && (1..=MAX_COUNTER).contains(total_encoded_bytes),
                )?;
                range(
                    total_encoded_bytes % packet_count == 0
                        && [320, 480, 640].contains(&(total_encoded_bytes / packet_count)),
                )?;
                Ok(56)
            }
            Self::OpusOutputReady => Ok(0),
            Self::BluetoothRoute(_) => Ok(36),
            Self::UsbFileRoute { port } => {
                range(*port != 0)?;
                Ok(4)
            }
        }
    }
}

/// One unencrypted SBAU message. Its enclosing authenticated carrier is mandatory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioMessage {
    /// Stream generation, recreated for each source or format change.
    pub stream_id: Uuid,
    /// Strictly typed control or byte payload.
    pub body: AudioBody,
}

impl AudioMessage {
    /// Encode with the full contract size bound.
    pub fn encode(&self) -> Result<Vec<u8>, AudioWireError> {
        self.encode_with_limit(MAX_MESSAGE_BYTES)
    }

    /// Encode within a smaller carrier limit; the contract ceiling cannot be widened.
    pub fn encode_with_limit(&self, limit: usize) -> Result<Vec<u8>, AudioWireError> {
        validate_limit(limit)?;
        nonzero(self.stream_id)?;
        let body_len = self.body.validated_size()?;
        if HEADER_BYTES + body_len > limit {
            return Err(AudioWireError::Oversized);
        }
        let mut out = Vec::with_capacity(HEADER_BYTES + body_len);
        out.extend_from_slice(b"SBAU");
        out.extend_from_slice(&[1, self.body.opcode(), 0, 0]);
        out.extend_from_slice(self.stream_id.as_bytes());
        out.extend_from_slice(
            &u32::try_from(body_len)
                .map_err(|_| AudioWireError::Oversized)?
                .to_be_bytes(),
        );
        match &self.body {
            AudioBody::FileOffer {
                transfer_id,
                length,
                sha256,
            } => {
                out.extend_from_slice(transfer_id.as_bytes());
                out.extend_from_slice(&length.to_be_bytes());
                out.extend_from_slice(sha256);
            }
            AudioBody::CaptureOffer(format) | AudioBody::OutputReady(format) => {
                put_format(&mut out, *format)
            }
            AudioBody::Accept {
                receive_window_bytes,
            } => out.extend_from_slice(&receive_window_bytes.to_be_bytes()),
            AudioBody::PcmData { byte_offset, bytes } => {
                out.extend_from_slice(&byte_offset.to_be_bytes());
                out.extend_from_slice(bytes);
            }
            AudioBody::Credit { retired_bytes } => {
                out.extend_from_slice(&retired_bytes.to_be_bytes())
            }
            AudioBody::End {
                total_bytes,
                sha256,
            }
            | AudioBody::ContentVerified {
                total_bytes,
                sha256,
            } => {
                out.extend_from_slice(&total_bytes.to_be_bytes());
                out.extend_from_slice(sha256);
            }
            AudioBody::PlaybackComplete {
                source_frames,
                trailing_padding_frames,
            } => {
                out.extend_from_slice(&source_frames.to_be_bytes());
                out.extend_from_slice(&trailing_padding_frames.to_be_bytes());
            }
            AudioBody::Stop(reason) => {
                out.extend_from_slice(&(*reason as u16).to_be_bytes());
                out.extend_from_slice(&[0, 0]);
            }
            AudioBody::OpusOffer { source, format } => put_opus_format(&mut out, *source, *format),
            AudioBody::BufferedOpusFileOffer(format) => {
                put_opus_format(&mut out, OpusSource::OriginalFile, *format)
            }
            AudioBody::OpusConfiguration { pre_skip_frames } => {
                out.extend_from_slice(&pre_skip_frames.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
            }
            AudioBody::OpusData { sequence, bytes } => {
                out.extend_from_slice(&sequence.to_be_bytes());
                out.extend_from_slice(bytes);
            }
            AudioBody::OpusEnd {
                source_frames,
                packet_count,
                total_encoded_bytes,
                sha256,
            } => {
                out.extend_from_slice(&source_frames.to_be_bytes());
                out.extend_from_slice(&packet_count.to_be_bytes());
                out.extend_from_slice(&total_encoded_bytes.to_be_bytes());
                out.extend_from_slice(sha256);
            }
            AudioBody::OpusOutputReady => {}
            AudioBody::BluetoothRoute(route) => {
                out.extend_from_slice(&route.psm().to_be_bytes());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(route.service_id().as_bytes());
                out.extend_from_slice(route.publication_id().as_bytes());
            }
            AudioBody::UsbFileRoute { port } => {
                out.extend_from_slice(&port.to_be_bytes());
                out.extend_from_slice(&[0, 0]);
            }
        }
        Ok(out)
    }

    /// Decode within the full contract size bound, without interpreting PCM numerically.
    pub fn decode(bytes: &[u8]) -> Result<Self, AudioWireError> {
        Self::decode_with_limit(bytes, MAX_MESSAGE_BYTES)
    }

    /// Validate lengths before body allocation. Trailing bytes and widened limits fail.
    pub fn decode_with_limit(bytes: &[u8], limit: usize) -> Result<Self, AudioWireError> {
        validate_limit(limit)?;
        if bytes.len() > limit {
            return Err(AudioWireError::Oversized);
        }
        if bytes.len() < HEADER_BYTES {
            return Err(AudioWireError::Malformed);
        }
        let mut input = Reader(bytes);
        if input.array::<4>()? != *b"SBAU" {
            return Err(AudioWireError::Malformed);
        }
        let version = input.u8()?;
        if version != 1 {
            return Err(AudioWireError::UnsupportedVersion(version));
        }
        let opcode = input.u8()?;
        if !(1..=18).contains(&opcode) {
            return Err(AudioWireError::UnknownOpcode(opcode));
        }
        input.zero16()?;
        let stream_id = input.uuid()?;
        nonzero(stream_id)?;
        let body_len = input.u32()?;
        if u64::from(body_len) != input.0.len() as u64 {
            return Err(AudioWireError::Malformed);
        }
        let fixed = match opcode {
            1 | 14 => Some(56),
            2 | 8 | 11 | 18 => Some(16),
            3 | 10 | 12 | 17 => Some(4),
            5 => Some(8),
            6 | 7 => Some(40),
            9 => Some(12),
            15 => Some(0),
            16 => Some(36),
            _ => None,
        };
        if let Some(size) = fixed {
            if body_len != size {
                return Err(AudioWireError::Malformed);
            }
        } else if body_len < 9 || (opcode == 13 && ![328, 488, 648].contains(&body_len)) {
            return Err(AudioWireError::Malformed);
        }
        let body = match opcode {
            1 => AudioBody::FileOffer {
                transfer_id: input.uuid()?,
                length: input.u64()?,
                sha256: input.array()?,
            },
            2 => AudioBody::CaptureOffer(input.format()?),
            3 => AudioBody::Accept {
                receive_window_bytes: input.u32()?,
            },
            4 => AudioBody::PcmData {
                byte_offset: input.u64()?,
                bytes: input.rest().to_vec(),
            },
            5 => AudioBody::Credit {
                retired_bytes: input.u64()?,
            },
            6 => AudioBody::End {
                total_bytes: input.u64()?,
                sha256: input.array()?,
            },
            7 => AudioBody::ContentVerified {
                total_bytes: input.u64()?,
                sha256: input.array()?,
            },
            8 => AudioBody::OutputReady(input.format()?),
            9 => AudioBody::PlaybackComplete {
                source_frames: input.u64()?,
                trailing_padding_frames: input.u32()?,
            },
            10 => {
                let reason = StopReason::from_wire(input.u16()?)?;
                input.zero16()?;
                AudioBody::Stop(reason)
            }
            11 | 18 => {
                let (source, format) = input.opus_format()?;
                if opcode == 18 {
                    if source != OpusSource::OriginalFile {
                        return Err(AudioWireError::InvalidFormat);
                    }
                    AudioBody::BufferedOpusFileOffer(format)
                } else {
                    AudioBody::OpusOffer { source, format }
                }
            }
            12 => {
                let pre_skip_frames = input.u16()?;
                input.zero16()?;
                AudioBody::OpusConfiguration { pre_skip_frames }
            }
            13 => AudioBody::OpusData {
                sequence: input.u64()?,
                bytes: input.rest().to_vec(),
            },
            14 => AudioBody::OpusEnd {
                source_frames: input.u64()?,
                packet_count: input.u64()?,
                total_encoded_bytes: input.u64()?,
                sha256: input.array()?,
            },
            15 => AudioBody::OpusOutputReady,
            16 => {
                let psm = input.u16()?;
                input.zero16()?;
                AudioBody::BluetoothRoute(BluetoothRoute::new(input.uuid()?, input.uuid()?, psm)?)
            }
            17 => {
                let port = input.u16()?;
                input.zero16()?;
                AudioBody::UsbFileRoute { port }
            }
            _ => return Err(AudioWireError::UnknownOpcode(opcode)),
        };
        if !input.0.is_empty() {
            return Err(AudioWireError::Malformed);
        }
        body.validated_size()?;
        Ok(Self { stream_id, body })
    }
}

fn validate_limit(limit: usize) -> Result<(), AudioWireError> {
    range((HEADER_BYTES..=MAX_MESSAGE_BYTES).contains(&limit))
}
fn range(valid: bool) -> Result<(), AudioWireError> {
    if valid {
        Ok(())
    } else {
        Err(AudioWireError::InvalidRange)
    }
}
fn nonzero(id: Uuid) -> Result<(), AudioWireError> {
    if id.is_nil() {
        Err(AudioWireError::InvalidIdentifier)
    } else {
        Ok(())
    }
}
fn count(value: u64) -> Result<(), AudioWireError> {
    range(value <= MAX_COUNTER)
}
fn count_and_sum(value: u64, increment: u64) -> Result<(), AudioWireError> {
    count(value)?;
    range(increment <= MAX_COUNTER - value)
}
fn put_format(out: &mut Vec<u8>, format: PcmFormat) {
    out.extend_from_slice(&format.sample_rate_hz().to_be_bytes());
    out.extend_from_slice(&format.channels().to_be_bytes());
    out.extend_from_slice(&[
        format.encoding() as u8,
        format.valid_bits(),
        u8::from(format.wave_channel_mask().is_some()),
        0,
        0,
        0,
    ]);
    out.extend_from_slice(&format.wave_channel_mask().unwrap_or(0).to_be_bytes());
}
fn put_opus_format(out: &mut Vec<u8>, source: OpusSource, format: OpusFormat) {
    out.extend_from_slice(&[1, source as u8, format.channels(), 0]);
    out.extend_from_slice(&format.sample_rate_hz().to_be_bytes());
    out.extend_from_slice(&format.packet_frames().to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&format.bitrate().to_be_bytes());
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], AudioWireError> {
        let (value, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(AudioWireError::Malformed)?;
        self.0 = rest;
        Ok(*value)
    }
    fn u8(&mut self) -> Result<u8, AudioWireError> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16, AudioWireError> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32, AudioWireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, AudioWireError> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn uuid(&mut self) -> Result<Uuid, AudioWireError> {
        Ok(Uuid::from_bytes(self.array()?))
    }
    fn zero16(&mut self) -> Result<(), AudioWireError> {
        if self.u16()? == 0 {
            Ok(())
        } else {
            Err(AudioWireError::Malformed)
        }
    }
    fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
    fn format(&mut self) -> Result<PcmFormat, AudioWireError> {
        let rate = self.u32()?;
        let channels = self.u16()?;
        let encoding = PcmEncoding::from_wire(self.u8()?)?;
        let valid_bits = self.u8()?;
        let present = self.u8()?;
        if present > 1 || self.array::<3>()? != [0, 0, 0] {
            return Err(AudioWireError::Malformed);
        }
        let mask = self.u32()?;
        if present == 0 && mask != 0 {
            return Err(AudioWireError::Malformed);
        }
        PcmFormat::new(
            rate,
            channels,
            encoding,
            valid_bits,
            (present == 1).then_some(mask),
        )
    }
    fn opus_format(&mut self) -> Result<(OpusSource, OpusFormat), AudioWireError> {
        if self.u8()? != 1 {
            return Err(AudioWireError::InvalidFormat);
        }
        let source = match self.u8()? {
            1 => OpusSource::OriginalFile,
            2 => OpusSource::SystemCapture,
            _ => return Err(AudioWireError::InvalidFormat),
        };
        let channels = self.u8()?;
        if self.u8()? != 0 || self.u32()? != 48_000 || self.u16()? != 960 {
            return Err(AudioWireError::InvalidFormat);
        }
        self.zero16()?;
        Ok((source, OpusFormat::new(channels, self.u32()?)?))
    }
}
