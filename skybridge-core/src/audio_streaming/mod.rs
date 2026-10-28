//! The shared SBAU v1 mobile-audio contract.
//!
//! These bounded messages preserve declared PCM representation and payload bytes.
//! They neither authenticate a carrier nor grant account, capture, file or output
//! authority. In particular, a decoded completion is a peer report, not proof of
//! playback. Session ownership, approval, immutable format, offsets, credit and
//! native output remain separate admission requirements.
//!
//! This is distinct from remote-desktop SBMA/Opus in [`crate::media`]. A codec alone
//! must not cause this application to advertise an audio receiver capability.

mod format;
mod wire;

pub use format::{BluetoothRoute, OpusBuffering, OpusFormat, OpusSource, PcmEncoding, PcmFormat};
pub use wire::{
    AudioBody, AudioMessage, AudioWireError, HEADER_BYTES, MAX_FILE_BYTES, MAX_MESSAGE_BYTES,
    MAX_OPUS_PACKET_COUNT, MAX_PCM_PAYLOAD_BYTES, MAX_RECEIVE_WINDOW_BYTES, StopReason,
};

#[cfg(test)]
mod tests;
