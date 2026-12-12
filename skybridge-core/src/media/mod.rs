//! Realtime media: authenticated audio datagrams shared with macOS, iOS, and Android.
//!
//! The module implements the SkyBridge realtime-media stack that the Apple and
//! Android clients already ship, so an Ubuntu peer can join an audio session
//! rather than negotiate it away:
//!
//! - [`keys`] derives the per-direction AES-256-GCM key schedule from the
//!   handshake-exported secrets;
//! - [`packet`] seals and opens SBMA v2 datagrams with the full header as
//!   associated data;
//! - [`replay`] rejects replayed and stale sequence numbers;
//! - [`jitter`] reorders arrivals and reports confirmed losses to the decoder;
//! - [`profile`] holds the negotiated Opus and buffering parameters;
//! - [`codec`] wraps libopus (behind the `audio` feature);
//! - [`device`] opens capture and playback devices (behind the `audio` feature);
//! - [`transport`] carries datagrams over UDP, including relay lease binding
//!   (behind the `audio` feature);
//! - [`session`] joins the pieces into a deterministic send and receive
//!   pipeline (behind the `audio` feature);
//! - [`runtime`] drives that pipeline over real devices and sockets (behind the
//!   `audio` feature).
//!
//! Everything except [`codec`], [`transport`], and [`session`] is pure Rust and
//! compiles without libopus, so wire-format tests run in every configuration.

#[cfg(test)]
mod apple_vectors;
pub mod jitter;
pub mod keys;
pub mod packet;
#[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
pub mod playback;
pub mod profile;
pub mod replay;

#[cfg(feature = "audio")]
pub mod codec;
#[cfg(feature = "audio")]
pub mod device;
#[cfg(feature = "audio")]
pub mod runtime;
#[cfg(feature = "audio")]
pub mod session;
#[cfg(all(feature = "audio", target_os = "linux"))]
pub mod system_capture;
#[cfg(feature = "audio")]
pub mod transport;

pub use jitter::{JitterBuffer, JitterFrame, JitterInsertResult, JitterPop};
pub use keys::{
    MediaDirectionKeys, MediaEndpointRole, MediaKeyMaterial, MediaWireDirection, session_id_hash,
    transcript_prefix,
};
pub use packet::{
    MEDIA_DEFAULT_STREAM_ID, MEDIA_PACKET_HEADER_LEN, MEDIA_PACKET_MAGIC, MEDIA_PACKET_MAX_LEN,
    MEDIA_PACKET_MAX_PAYLOAD, MEDIA_PACKET_MIN_LEN, MEDIA_PACKET_TAG_LEN, MEDIA_PACKET_VERSION,
    MediaPacketError, MediaPacketHeader, OpenedMediaPacket, looks_like_media_packet, open,
    peek_header, seal,
};
pub use profile::{
    AUDIO_TRANSPORT_DISABLED, AUDIO_TRANSPORT_LEGACY_CHUNK_V1, AUDIO_TRANSPORT_PQC_V1, AudioMode,
    AudioProfile, MediaTelemetry,
};
pub use replay::{DEFAULT_REPLAY_WINDOW, MediaReplayWindow};

#[cfg(feature = "audio")]
pub use codec::{AudioCodecError, AudioDecoder, AudioEncoder};
#[cfg(feature = "audio")]
pub use device::{AudioCaptureStream, AudioDeviceError, AudioPlaybackStream};
#[cfg(feature = "audio")]
pub use runtime::{
    AudioFlow, AudioRuntimeError, AudioRuntimeState, AudioRuntimeTelemetry, AudioSessionRuntime,
};
#[cfg(feature = "audio")]
pub use session::{
    AudioReceiver, AudioSender, AudioSessionConfig, AudioSessionError, MediaSessionRole,
};
#[cfg(feature = "audio")]
pub use transport::{
    MediaEndpoint, MediaTransportError, RelayBindPolicy, UdpMediaTransport, relay_bind_frame,
};

/// Media flag bits carried at header offset 6.
///
/// The sender stamps the negotiated mode into every packet so a receiver can
/// detect a mode change without waiting for a control message.
pub mod flags {
    /// The sender is running the low-latency profile.
    pub const LOW_LATENCY: u16 = 0x0001;
    /// The sender is running the high-fidelity profile.
    pub const HIGH_FIDELITY: u16 = 0x0002;

    /// Returns the flag bits for a negotiated mode.
    pub const fn for_mode(mode: super::AudioMode) -> u16 {
        match mode {
            super::AudioMode::LowLatency => LOW_LATENCY,
            super::AudioMode::HighFidelity => HIGH_FIDELITY,
        }
    }

    /// Recovers the mode a sender stamped into a header, if it set one.
    pub const fn mode_from_flags(flags: u16) -> Option<super::AudioMode> {
        match flags & (LOW_LATENCY | HIGH_FIDELITY) {
            LOW_LATENCY => Some(super::AudioMode::LowLatency),
            HIGH_FIDELITY => Some(super::AudioMode::HighFidelity),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AudioMode, flags};

    #[test]
    fn mode_flags_round_trip() {
        for mode in AudioMode::all() {
            assert_eq!(flags::mode_from_flags(flags::for_mode(mode)), Some(mode));
        }
    }

    #[test]
    fn mode_flags_match_the_apple_bit_values() {
        assert_eq!(flags::for_mode(AudioMode::LowLatency), 0x0001);
        assert_eq!(flags::for_mode(AudioMode::HighFidelity), 0x0002);
    }

    #[test]
    fn unset_and_conflicting_mode_bits_yield_no_mode() {
        assert_eq!(flags::mode_from_flags(0), None);
        assert_eq!(
            flags::mode_from_flags(flags::LOW_LATENCY | flags::HIGH_FIDELITY),
            None
        );
    }
}
