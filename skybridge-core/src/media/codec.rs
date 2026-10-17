//! Opus encode and decode for the SkyBridge realtime audio path.
//!
//! Settings are derived from the negotiated [`AudioProfile`] exactly as the
//! Apple sender derives them, so a Ubuntu encoder and a macOS decoder agree on
//! frame geometry without any extra signalling:
//!
//! | setting | value |
//! |---|---|
//! | sample rate | profile (48 kHz) |
//! | channels | profile (2) |
//! | frame duration | profile (20 ms) |
//! | bitrate | profile target |
//! | complexity | profile |
//! | expected packet loss | 3 % |
//! | in-band FEC | profile |
//! | DTX | off |
//! | application | `RESTRICTED_LOWDELAY` for low latency, `AUDIO` otherwise |
//! | signal | `MUSIC` |

use opus::{Application, Bitrate, Channels, Signal};
use thiserror::Error;

use super::packet::MEDIA_PACKET_MAX_PAYLOAD;
use super::profile::{AudioMode, AudioProfile};

/// Expected packet-loss percentage handed to the Opus rate controller.
///
/// A fixed 3 % matches the Apple sender; it biases the encoder toward FEC
/// headroom without collapsing quality on a clean path.
pub const EXPECTED_PACKET_LOSS_PERCENT: i32 = 3;

/// Failures raised by the audio codec.
#[derive(Debug, Error)]
pub enum AudioCodecError {
    /// The profile requests a sample rate Opus does not implement.
    #[error("unsupported sample rate: {0} Hz")]
    UnsupportedSampleRate(u32),

    /// The profile requests a channel count Opus does not implement.
    #[error("unsupported channel count: {0}")]
    UnsupportedChannelCount(u8),

    /// A PCM buffer did not contain exactly one frame for the active profile.
    #[error("expected {expected} interleaved samples, got {actual}")]
    PcmFrameSizeMismatch {
        /// Interleaved sample count one frame must contain.
        expected: usize,
        /// Interleaved sample count the caller supplied.
        actual: usize,
    },

    /// A libopus call failed.
    #[error("opus {operation} failed: {source}")]
    Opus {
        /// Operation that failed, for log correlation.
        operation: &'static str,
        /// Underlying libopus error.
        #[source]
        source: opus::Error,
    },
}

impl AudioCodecError {
    fn opus(operation: &'static str) -> impl FnOnce(opus::Error) -> Self {
        move |source| Self::Opus { operation, source }
    }
}

/// Validates the profile geometry and maps it onto libopus enums.
fn opus_channels(profile: &AudioProfile) -> Result<Channels, AudioCodecError> {
    match profile.channels {
        1 => Ok(Channels::Mono),
        2 => Ok(Channels::Stereo),
        other => Err(AudioCodecError::UnsupportedChannelCount(other)),
    }
}

fn validate_sample_rate(profile: &AudioProfile) -> Result<(), AudioCodecError> {
    match profile.sample_rate {
        8_000 | 12_000 | 16_000 | 24_000 | 48_000 => Ok(()),
        other => Err(AudioCodecError::UnsupportedSampleRate(other)),
    }
}

/// Opus encoder bound to one negotiated profile.
pub struct AudioEncoder {
    encoder: opus::Encoder,
    profile: AudioProfile,
    mode: AudioMode,
    bitrate: u32,
}

impl AudioEncoder {
    /// Creates an encoder for the canonical profile of `mode`.
    pub fn new(mode: AudioMode) -> Result<Self, AudioCodecError> {
        Self::with_profile(mode, AudioProfile::for_mode(mode))
    }

    /// Creates an encoder for an explicitly supplied profile.
    ///
    /// `mode` still selects the Opus application, because a low-latency session
    /// uses the restricted low-delay mode even when the caller has adjusted the
    /// bitrate bounds.
    pub fn with_profile(mode: AudioMode, profile: AudioProfile) -> Result<Self, AudioCodecError> {
        validate_sample_rate(&profile)?;
        let channels = opus_channels(&profile)?;
        let application = match mode {
            AudioMode::LowLatency => Application::LowDelay,
            AudioMode::HighFidelity => Application::Audio,
        };
        let mut encoder = opus::Encoder::new(profile.sample_rate, channels, application)
            .map_err(AudioCodecError::opus("encoder_create"))?;

        encoder
            .set_bitrate(Bitrate::Bits(profile.target_bitrate as i32))
            .map_err(AudioCodecError::opus("set_bitrate"))?;
        encoder
            .set_complexity(i32::from(profile.opus_complexity))
            .map_err(AudioCodecError::opus("set_complexity"))?;
        encoder
            .set_inband_fec(profile.in_band_fec_enabled)
            .map_err(AudioCodecError::opus("set_inband_fec"))?;
        encoder
            .set_packet_loss_perc(EXPECTED_PACKET_LOSS_PERCENT)
            .map_err(AudioCodecError::opus("set_packet_loss_perc"))?;
        encoder
            .set_dtx(false)
            .map_err(AudioCodecError::opus("set_dtx"))?;
        encoder
            .set_signal(Signal::Music)
            .map_err(AudioCodecError::opus("set_signal"))?;

        Ok(Self {
            encoder,
            profile,
            mode,
            bitrate: profile.target_bitrate,
        })
    }

    /// Active profile.
    pub fn profile(&self) -> &AudioProfile {
        &self.profile
    }

    /// Active mode.
    pub fn mode(&self) -> AudioMode {
        self.mode
    }

    /// Current encoder bitrate in bits per second.
    pub fn bitrate(&self) -> u32 {
        self.bitrate
    }

    /// Interleaved sample count one call to [`Self::encode`] must be handed.
    pub fn frame_sample_count(&self) -> usize {
        self.profile.interleaved_sample_count()
    }

    /// Retargets the encoder bitrate, clamped to the profile bounds.
    ///
    /// This is the single knob the congestion controller turns; the frame
    /// geometry never changes mid-session, so the peer needs no renegotiation.
    pub fn set_bitrate(&mut self, bits_per_second: u32) -> Result<u32, AudioCodecError> {
        let clamped = bits_per_second.clamp(self.profile.min_bitrate, self.profile.max_bitrate);
        self.encoder
            .set_bitrate(Bitrate::Bits(clamped as i32))
            .map_err(AudioCodecError::opus("set_bitrate"))?;
        self.bitrate = clamped;
        Ok(clamped)
    }

    /// Encodes exactly one frame of interleaved 16-bit PCM.
    ///
    /// The output is capped at [`MEDIA_PACKET_MAX_PAYLOAD`] so a frame can
    /// always be sealed into one SBMA datagram.
    pub fn encode(&mut self, pcm16_interleaved: &[i16]) -> Result<Vec<u8>, AudioCodecError> {
        let expected = self.frame_sample_count();
        if pcm16_interleaved.len() != expected {
            return Err(AudioCodecError::PcmFrameSizeMismatch {
                expected,
                actual: pcm16_interleaved.len(),
            });
        }
        self.encoder
            .encode_vec(pcm16_interleaved, MEDIA_PACKET_MAX_PAYLOAD)
            .map_err(AudioCodecError::opus("encode"))
    }

    /// Encodes one frame from interleaved little-endian PCM bytes.
    pub fn encode_bytes(&mut self, pcm16_le: &[u8]) -> Result<Vec<u8>, AudioCodecError> {
        if pcm16_le.len() != self.profile.pcm_byte_count() {
            return Err(AudioCodecError::PcmFrameSizeMismatch {
                expected: self.frame_sample_count(),
                actual: pcm16_le.len() / 2,
            });
        }
        let samples: Vec<i16> = pcm16_le
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| i16::from_le_bytes(*pair))
            .collect();
        self.encode(&samples)
    }
}

impl std::fmt::Debug for AudioEncoder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AudioEncoder")
            .field("mode", &self.mode)
            .field("bitrate", &self.bitrate)
            .field("frame_sample_count", &self.frame_sample_count())
            .finish()
    }
}

/// Opus decoder bound to one negotiated profile.
pub struct AudioDecoder {
    decoder: opus::Decoder,
    profile: AudioProfile,
}

impl AudioDecoder {
    /// Creates a decoder for the canonical profile of `mode`.
    pub fn new(mode: AudioMode) -> Result<Self, AudioCodecError> {
        Self::with_profile(AudioProfile::for_mode(mode))
    }

    /// Creates a decoder for an explicitly supplied profile.
    pub fn with_profile(profile: AudioProfile) -> Result<Self, AudioCodecError> {
        validate_sample_rate(&profile)?;
        let channels = opus_channels(&profile)?;
        let decoder = opus::Decoder::new(profile.sample_rate, channels)
            .map_err(AudioCodecError::opus("decoder_create"))?;
        Ok(Self { decoder, profile })
    }

    /// Active profile.
    pub fn profile(&self) -> &AudioProfile {
        &self.profile
    }

    /// Interleaved sample count one decoded frame contains.
    pub fn frame_sample_count(&self) -> usize {
        self.profile.interleaved_sample_count()
    }

    /// Decodes one Opus packet into interleaved 16-bit PCM.
    pub fn decode(&mut self, packet: &[u8]) -> Result<Vec<i16>, AudioCodecError> {
        self.decode_inner(packet, false)
    }

    /// Reconstructs the previous frame from the in-band FEC of `packet`.
    ///
    /// Call this when exactly one packet was lost and the next one arrived: it
    /// recovers a low-rate copy of the missing frame instead of concealing it.
    pub fn decode_fec(&mut self, packet: &[u8]) -> Result<Vec<i16>, AudioCodecError> {
        self.decode_inner(packet, true)
    }

    /// Produces one concealment frame for a sequence that will never arrive.
    pub fn conceal(&mut self) -> Result<Vec<i16>, AudioCodecError> {
        self.decode_inner(&[], false)
    }

    fn decode_inner(&mut self, packet: &[u8], fec: bool) -> Result<Vec<i16>, AudioCodecError> {
        let channels = usize::from(self.profile.channels);
        let mut pcm = vec![0i16; self.frame_sample_count()];
        let samples_per_channel = self
            .decoder
            .decode(packet, &mut pcm, fec)
            .map_err(AudioCodecError::opus("decode"))?;
        pcm.truncate(samples_per_channel * channels);
        Ok(pcm)
    }

    /// Decodes one packet into interleaved little-endian PCM bytes.
    pub fn decode_bytes(&mut self, packet: &[u8]) -> Result<Vec<u8>, AudioCodecError> {
        Ok(pcm_to_le_bytes(&self.decode(packet)?))
    }
}

impl std::fmt::Debug for AudioDecoder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AudioDecoder")
            .field("frame_sample_count", &self.frame_sample_count())
            .finish()
    }
}

/// Converts interleaved samples to the little-endian byte layout used by
/// PipeWire and by the legacy chunked audio path.
pub fn pcm_to_le_bytes(samples: &[i16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(samples.len() * 2);
    for sample in samples {
        bytes.extend_from_slice(&sample.to_le_bytes());
    }
    bytes
}

/// Converts interleaved little-endian PCM bytes to samples, dropping a trailing
/// odd byte rather than panicking on a short read from the capture device.
pub fn pcm_from_le_bytes(bytes: &[u8]) -> Vec<i16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| i16::from_le_bytes(*pair))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{AudioDecoder, AudioEncoder, pcm_from_le_bytes, pcm_to_le_bytes};
    use crate::media::packet::MEDIA_PACKET_MAX_PAYLOAD;
    use crate::media::profile::{AudioMode, AudioProfile};

    /// A 440 Hz stereo tone, which encodes to a realistic packet size.
    fn tone(profile: &AudioProfile) -> Vec<i16> {
        let samples_per_channel = profile.samples_per_channel();
        let mut pcm = Vec::with_capacity(profile.interleaved_sample_count());
        for index in 0..samples_per_channel {
            let phase =
                2.0 * std::f64::consts::PI * 440.0 * index as f64 / profile.sample_rate as f64;
            let sample = (phase.sin() * 12_000.0) as i16;
            for _ in 0..profile.channels {
                pcm.push(sample);
            }
        }
        pcm
    }

    #[test]
    fn round_trip_preserves_frame_geometry() {
        for mode in AudioMode::all() {
            let profile = AudioProfile::for_mode(mode);
            let mut encoder = AudioEncoder::new(mode).expect("encoder");
            let mut decoder = AudioDecoder::new(mode).expect("decoder");

            let packet = encoder.encode(&tone(&profile)).expect("encode");
            assert!(!packet.is_empty(), "{mode:?} must produce a packet");
            assert!(
                packet.len() <= MEDIA_PACKET_MAX_PAYLOAD,
                "{mode:?} packet must fit one datagram"
            );

            let decoded = decoder.decode(&packet).expect("decode");
            assert_eq!(decoded.len(), profile.interleaved_sample_count());
        }
    }

    #[test]
    fn concealment_produces_a_full_frame() {
        let profile = AudioProfile::for_mode(AudioMode::LowLatency);
        let mut encoder = AudioEncoder::new(AudioMode::LowLatency).expect("encoder");
        let mut decoder = AudioDecoder::new(AudioMode::LowLatency).expect("decoder");

        let packet = encoder.encode(&tone(&profile)).expect("encode");
        decoder.decode(&packet).expect("decode");

        let concealed = decoder.conceal().expect("conceal");
        assert_eq!(concealed.len(), profile.interleaved_sample_count());
    }

    #[test]
    fn wrong_frame_size_is_rejected_before_libopus() {
        let mut encoder = AudioEncoder::new(AudioMode::LowLatency).expect("encoder");
        let error = encoder.encode(&[0i16; 16]).expect_err("must reject");
        assert!(matches!(
            error,
            super::AudioCodecError::PcmFrameSizeMismatch { actual: 16, .. }
        ));
    }

    #[test]
    fn bitrate_is_clamped_to_the_profile_bounds() {
        let profile = AudioProfile::for_mode(AudioMode::LowLatency);
        let mut encoder = AudioEncoder::new(AudioMode::LowLatency).expect("encoder");

        assert_eq!(
            encoder.set_bitrate(1_000).expect("clamp"),
            profile.min_bitrate
        );
        assert_eq!(
            encoder.set_bitrate(10_000_000).expect("clamp"),
            profile.max_bitrate
        );
        assert_eq!(encoder.bitrate(), profile.max_bitrate);
    }

    #[test]
    fn byte_oriented_helpers_round_trip() {
        let samples: Vec<i16> = vec![0, 1, -1, i16::MAX, i16::MIN];
        assert_eq!(pcm_from_le_bytes(&pcm_to_le_bytes(&samples)), samples);
        // A trailing odd byte from a short device read is dropped, not fatal.
        assert_eq!(pcm_from_le_bytes(&[1, 0, 2]), vec![1i16]);
    }

    #[test]
    fn byte_frames_encode_identically_to_sample_frames() {
        let profile = AudioProfile::for_mode(AudioMode::HighFidelity);
        let pcm = tone(&profile);
        let mut from_samples = AudioEncoder::new(AudioMode::HighFidelity).expect("encoder");
        let mut from_bytes = AudioEncoder::new(AudioMode::HighFidelity).expect("encoder");

        let a = from_samples.encode(&pcm).expect("encode");
        let b = from_bytes
            .encode_bytes(&pcm_to_le_bytes(&pcm))
            .expect("encode");
        assert_eq!(a, b);
    }
}
