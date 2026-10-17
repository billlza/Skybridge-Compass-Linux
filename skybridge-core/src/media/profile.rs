//! Negotiated audio profiles and media telemetry.
//!
//! Values mirror the Apple `SkyBridgeMediaAudioProfile` table so both ends of a
//! session pick identical Opus parameters from the same mode name.

use serde::{Deserialize, Serialize};

/// Transport identifier for the authenticated SBMA v2 datagram path.
pub const AUDIO_TRANSPORT_PQC_V1: &str = "pqc-media-v1";

/// Transport identifier for the legacy chunked audio path.
pub const AUDIO_TRANSPORT_LEGACY_CHUNK_V1: &str = "legacy-chunk-v1";

/// Transport identifier used when a peer declines audio entirely.
pub const AUDIO_TRANSPORT_DISABLED: &str = "disabled";

/// Negotiated audio mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AudioMode {
    /// Conversational profile: lower delay, lower bitrate.
    LowLatency,
    /// Listening profile: higher delay budget, higher bitrate.
    HighFidelity,
}

impl AudioMode {
    /// Wire spelling used by macOS, iOS, and Android.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::LowLatency => "low-latency",
            Self::HighFidelity => "high-fidelity",
        }
    }

    /// Parses the wire spelling, rejecting anything outside the shared enum.
    pub fn from_wire_name(value: &str) -> Option<Self> {
        match value {
            "low-latency" => Some(Self::LowLatency),
            "high-fidelity" => Some(Self::HighFidelity),
            _ => None,
        }
    }

    /// Every mode, in negotiation preference order.
    pub const fn all() -> [Self; 2] {
        [Self::LowLatency, Self::HighFidelity]
    }
}

/// Complete Opus and buffering parameters for one negotiated mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AudioProfile {
    /// Sample rate in hertz.
    pub sample_rate: u32,
    /// Channel count.
    pub channels: u8,
    /// Frame duration in milliseconds.
    pub frame_duration_ms: u32,
    /// Lower bound the rate controller may fall to.
    pub min_bitrate: u32,
    /// Steady-state bitrate.
    pub target_bitrate: u32,
    /// Upper bound the rate controller may rise to.
    pub max_bitrate: u32,
    /// Playout delay the jitter buffer aims for.
    pub jitter_target_ms: u32,
    /// Hard ceiling on jitter-buffer delay.
    pub jitter_max_ms: u32,
    /// Opus complexity setting, 0 through 10.
    pub opus_complexity: u8,
    /// Whether Opus in-band forward error correction is enabled.
    pub in_band_fec_enabled: bool,
}

impl AudioProfile {
    /// Returns the canonical profile for a negotiated mode.
    pub const fn for_mode(mode: AudioMode) -> Self {
        match mode {
            AudioMode::LowLatency => Self {
                sample_rate: 48_000,
                channels: 2,
                frame_duration_ms: 20,
                min_bitrate: 96_000,
                target_bitrate: 128_000,
                max_bitrate: 160_000,
                jitter_target_ms: 40,
                jitter_max_ms: 100,
                opus_complexity: 7,
                in_band_fec_enabled: true,
            },
            AudioMode::HighFidelity => Self {
                sample_rate: 48_000,
                channels: 2,
                frame_duration_ms: 20,
                min_bitrate: 160_000,
                target_bitrate: 224_000,
                max_bitrate: 256_000,
                jitter_target_ms: 140,
                jitter_max_ms: 360,
                opus_complexity: 10,
                in_band_fec_enabled: true,
            },
        }
    }

    /// Samples per channel in one packet.
    pub const fn samples_per_channel(&self) -> usize {
        (self.sample_rate as usize * self.frame_duration_ms as usize) / 1_000
    }

    /// Interleaved sample count in one packet.
    pub const fn interleaved_sample_count(&self) -> usize {
        self.samples_per_channel() * self.channels as usize
    }

    /// Interleaved 16-bit PCM byte count in one packet.
    pub const fn pcm_byte_count(&self) -> usize {
        self.interleaved_sample_count() * 2
    }

    /// Timestamp increment per packet, expressed in samples per channel.
    pub const fn timestamp_increment(&self) -> u64 {
        self.samples_per_channel() as u64
    }
}

/// Counters describing the health of one audio session.
///
/// The field set matches the Apple `SkyBridgeMediaTelemetrySnapshot` so both
/// platforms can be compared directly in a support bundle.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaTelemetry {
    /// PCM frames pulled from the capture device.
    pub captured_packets: u64,
    /// Frames the encoder produced.
    pub encoded_packets: u64,
    /// Datagrams handed to the transport.
    pub sent_packets: u64,
    /// Datagrams the relay confirmed forwarding.
    pub relayed_packets: u64,
    /// Datagrams received from the peer.
    pub received_packets: u64,
    /// Frames the decoder produced.
    pub decoded_packets: u64,
    /// Frames handed to the playback device.
    pub played_packets: u64,
    /// Sequences confirmed lost.
    pub lost_packets: u64,
    /// Frames that arrived after their playout slot.
    pub late_packets: u64,
    /// Datagrams the replay window rejected.
    pub replay_rejected_packets: u64,
    /// Frames the decoder concealed.
    pub plc_frames: u64,
    /// Current jitter estimate in milliseconds.
    pub jitter_ms: f64,
    /// Human-readable description of the active playback route.
    pub playback_route: String,
}

impl MediaTelemetry {
    /// Creates an empty snapshot with an explicit playback route label.
    pub fn new(playback_route: impl Into<String>) -> Self {
        Self {
            playback_route: playback_route.into(),
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AudioMode, AudioProfile, MediaTelemetry};

    #[test]
    fn mode_wire_names_round_trip() {
        for mode in AudioMode::all() {
            assert_eq!(AudioMode::from_wire_name(mode.wire_name()), Some(mode));
        }
        assert_eq!(AudioMode::from_wire_name("ultra"), None);
    }

    #[test]
    fn mode_serializes_with_the_shared_kebab_spelling() {
        let json = serde_json::to_string(&AudioMode::HighFidelity).expect("serialize");
        assert_eq!(json, "\"high-fidelity\"");
        let parsed: AudioMode = serde_json::from_str("\"low-latency\"").expect("parse");
        assert_eq!(parsed, AudioMode::LowLatency);
    }

    #[test]
    fn low_latency_profile_matches_the_shared_table() {
        let profile = AudioProfile::for_mode(AudioMode::LowLatency);
        assert_eq!(profile.sample_rate, 48_000);
        assert_eq!(profile.channels, 2);
        assert_eq!(profile.frame_duration_ms, 20);
        assert_eq!(profile.min_bitrate, 96_000);
        assert_eq!(profile.target_bitrate, 128_000);
        assert_eq!(profile.max_bitrate, 160_000);
        assert_eq!(profile.jitter_target_ms, 40);
        assert_eq!(profile.jitter_max_ms, 100);
        assert_eq!(profile.opus_complexity, 7);
        assert!(profile.in_band_fec_enabled);
    }

    #[test]
    fn high_fidelity_profile_matches_the_shared_table() {
        let profile = AudioProfile::for_mode(AudioMode::HighFidelity);
        assert_eq!(profile.min_bitrate, 160_000);
        assert_eq!(profile.target_bitrate, 224_000);
        assert_eq!(profile.max_bitrate, 256_000);
        assert_eq!(profile.jitter_target_ms, 140);
        assert_eq!(profile.jitter_max_ms, 360);
        assert_eq!(profile.opus_complexity, 10);
    }

    #[test]
    fn packet_geometry_is_derived_from_the_profile() {
        let profile = AudioProfile::for_mode(AudioMode::LowLatency);
        assert_eq!(profile.samples_per_channel(), 960);
        assert_eq!(profile.interleaved_sample_count(), 1_920);
        assert_eq!(profile.pcm_byte_count(), 3_840);
        assert_eq!(profile.timestamp_increment(), 960);
    }

    #[test]
    fn telemetry_serializes_with_camel_case_keys() {
        let telemetry = MediaTelemetry::new("pipewire");
        let json = serde_json::to_value(&telemetry).expect("serialize");
        assert!(json.get("replayRejectedPackets").is_some());
        assert!(json.get("plcFrames").is_some());
        assert_eq!(
            json.get("playbackRoute").and_then(|v| v.as_str()),
            Some("pipewire")
        );
    }
}
