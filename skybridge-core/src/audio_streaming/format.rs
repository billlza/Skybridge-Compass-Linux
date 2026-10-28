use uuid::Uuid;

use super::AudioWireError;

/// The interleaved, little-endian sample representation, not a quality ranking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PcmEncoding {
    /// Unsigned eight-bit integer samples.
    Unsigned8 = 1,
    /// Signed sixteen-bit integer samples.
    Signed16 = 2,
    /// Packed signed twenty-four-bit integer samples.
    Signed24 = 3,
    /// Signed thirty-two-bit integer containers.
    Signed32 = 4,
    /// Signed sixty-four-bit integer containers.
    Signed64 = 5,
    /// IEEE 754 binary32 samples.
    Float32 = 6,
    /// IEEE 754 binary64 samples.
    Float64 = 7,
}

impl PcmEncoding {
    /// Width of the representation, including any unused integer bits.
    pub const fn container_bits(self) -> u8 {
        match self {
            Self::Unsigned8 => 8,
            Self::Signed16 => 16,
            Self::Signed24 => 24,
            Self::Signed32 | Self::Float32 => 32,
            Self::Signed64 | Self::Float64 => 64,
        }
    }

    /// Whether valid bits describe a floating-point representation width.
    pub const fn is_floating_point(self) -> bool {
        matches!(self, Self::Float32 | Self::Float64)
    }

    pub(super) fn from_wire(value: u8) -> Result<Self, AudioWireError> {
        match value {
            1 => Ok(Self::Unsigned8),
            2 => Ok(Self::Signed16),
            3 => Ok(Self::Signed24),
            4 => Ok(Self::Signed32),
            5 => Ok(Self::Signed64),
            6 => Ok(Self::Float32),
            7 => Ok(Self::Float64),
            value => Err(AudioWireError::UnknownEncoding(value)),
        }
    }
}

/// An immutable source declaration; construction does not qualify an output device.
///
/// Integer valid bits are high-aligned in the container. Floating-point valid
/// bits are its representation width, not a claim of integer precision. A missing
/// WAVE channel mask stays unknown; `Some(0)` stays explicit DIRECTOUT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcmFormat {
    sample_rate_hz: u32,
    channels: u16,
    encoding: PcmEncoding,
    valid_bits: u8,
    wave_channel_mask: Option<u32>,
    frame_bytes: u16,
    byte_rate: u32,
}

impl PcmFormat {
    /// Validate the same WAVE-sized ranges used by the Apple and Android contract.
    pub fn new(
        sample_rate_hz: u32,
        channels: u16,
        encoding: PcmEncoding,
        valid_bits: u8,
        wave_channel_mask: Option<u32>,
    ) -> Result<Self, AudioWireError> {
        let frame_bytes = channels
            .checked_mul(u16::from(encoding.container_bits() / 8))
            .filter(|value| *value != 0)
            .ok_or(AudioWireError::InvalidFormat)?;
        let byte_rate = sample_rate_hz
            .checked_mul(u32::from(frame_bytes))
            .filter(|value| *value != 0)
            .ok_or(AudioWireError::InvalidFormat)?;
        if valid_bits == 0
            || valid_bits > encoding.container_bits()
            || (encoding.is_floating_point() && valid_bits != encoding.container_bits())
        {
            return Err(AudioWireError::InvalidFormat);
        }
        Ok(Self {
            sample_rate_hz,
            channels,
            encoding,
            valid_bits,
            wave_channel_mask,
            frame_bytes,
            byte_rate,
        })
    }

    /// Declared sample rate, without conversion to a preferred device rate.
    pub const fn sample_rate_hz(self) -> u32 {
        self.sample_rate_hz
    }
    /// Number of interleaved channels.
    pub const fn channels(self) -> u16 {
        self.channels
    }
    /// Exact container representation.
    pub const fn encoding(self) -> PcmEncoding {
        self.encoding
    }
    /// Declared valid bits, kept separate from container width.
    pub const fn valid_bits(self) -> u8 {
        self.valid_bits
    }
    /// WAVE speaker mask, preserving unknown versus explicit DIRECTOUT.
    pub const fn wave_channel_mask(self) -> Option<u32> {
        self.wave_channel_mask
    }
    /// Exact bytes occupied by one complete interleaved frame.
    pub const fn bytes_per_frame(self) -> u16 {
        self.frame_bytes
    }
    /// Declared uncompressed byte rate, checked for WAVE-range overflow.
    pub const fn bytes_per_second(self) -> u32 {
        self.byte_rate
    }
}

/// Explicit lossy Bluetooth profile; never an original-format output guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpusFormat {
    channels: u8,
    bitrate: u32,
    packet_bytes: u16,
}

impl OpusFormat {
    /// Admit only the existing mono/stereo constant-bitrate profiles.
    pub fn new(channels: u8, bitrate: u32) -> Result<Self, AudioWireError> {
        if !(1..=2).contains(&channels) {
            return Err(AudioWireError::InvalidFormat);
        }
        let packet_bytes = match bitrate {
            128_000 => 320,
            192_000 => 480,
            256_000 => 640,
            _ => return Err(AudioWireError::InvalidFormat),
        };
        Ok(Self {
            channels,
            bitrate,
            packet_bytes,
        })
    }
    /// Mono or stereo mapping-family-zero channels.
    pub const fn channels(self) -> u8 {
        self.channels
    }
    /// Explicit compressed bits per second.
    pub const fn bitrate(self) -> u32 {
        self.bitrate
    }
    /// Every profile uses 48 kHz; this is not the original source rate.
    pub const fn sample_rate_hz(self) -> u32 {
        48_000
    }
    /// Samples per channel in a twenty-millisecond packet.
    pub const fn packet_frames(self) -> u16 {
        960
    }
    /// Required constant-bitrate packet length.
    pub const fn packet_bytes(self) -> u16 {
        self.packet_bytes
    }
}

/// Sender's source claim; it does not prove capture permission or source fidelity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OpusSource {
    /// The sender explicitly selected a file.
    OriginalFile = 1,
    /// The sender captures audio delivered by the operating system.
    SystemCapture = 2,
}

/// Buffering selected by the authenticated offer, never inferred from bitrate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpusBuffering {
    /// Existing live-source policy.
    Legacy,
    /// Larger bounded prefill for a selected file (opcode 18).
    BufferedFile,
}

impl OpusBuffering {
    /// Maximum number of admitted packets in the queue.
    pub const fn window_packets(self) -> u32 {
        match self {
            Self::Legacy => 16,
            Self::BufferedFile => 64,
        }
    }
    /// Required source frames before starting compatible playback.
    pub const fn minimum_prefill_frames(self) -> u32 {
        match self {
            Self::Legacy => 9_600,
            Self::BufferedFile => 46_080,
        }
    }
    /// Queue capacity expressed as source frames.
    pub const fn capacity_frames(self) -> u32 {
        self.window_packets() * 960
    }
}

/// A route received over authenticated MAIN, not an account or playback authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BluetoothRoute {
    service_id: Uuid,
    publication_id: Uuid,
    psm: u16,
}

impl BluetoothRoute {
    /// Validate nonzero publication identifiers and the LE PSM range.
    pub fn new(service_id: Uuid, publication_id: Uuid, psm: u16) -> Result<Self, AudioWireError> {
        if service_id.is_nil() || publication_id.is_nil() {
            return Err(AudioWireError::InvalidIdentifier);
        }
        if !(1..=255).contains(&psm) {
            return Err(AudioWireError::InvalidRange);
        }
        Ok(Self {
            service_id,
            publication_id,
            psm,
        })
    }
    /// Bluetooth service identifier in RFC/network byte order.
    pub const fn service_id(self) -> Uuid {
        self.service_id
    }
    /// Exact publication generation, independently of its reusable PSM.
    pub const fn publication_id(self) -> Uuid {
        self.publication_id
    }
    /// LE credit-based channel multiplexer.
    pub const fn psm(self) -> u16 {
        self.psm
    }
}
