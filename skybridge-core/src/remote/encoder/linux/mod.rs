//! Linux-specific video encoder implementations
//!
//! Provides OpenH264 software encoder and VAAPI hardware encoder.

mod openh264;
mod vaapi;

// Real VA-API encode session (ffmpeg-next + libavutil hwcontext). Only compiled
// for the `vaapi-real` Linux build; referenced from `vaapi.rs` as `super::real`.
#[cfg(all(target_os = "linux", feature = "vaapi-real"))]
mod real;

pub use openh264::OpenH264Encoder;
pub use vaapi::VaapiEncoder;

/// Linux software encoder implementation backed by OpenH264.
pub type SoftwareEncoder = OpenH264Encoder;
