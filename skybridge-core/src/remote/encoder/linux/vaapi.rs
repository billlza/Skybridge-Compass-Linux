//! VAAPI Hardware Encoder
//!
//! Hardware-accelerated H.264 encoding on Intel/AMD GPUs via VA-API.
//!
//! Two compile-time paths live in this file, selected by the `vaapi-real`
//! cargo feature:
//!
//! * **`feature = "vaapi-real"` (Linux): the REAL encoder.** Uses `ffmpeg-next`'s
//!   `h264_vaapi` encoder. `initialize()` actually creates a libavutil VAAPI
//!   hardware-device context (`av_hwdevice_ctx_create`) bound to the DRI render
//!   node, allocates a VAAPI hardware-frames pool, opens the `h264_vaapi`
//!   `AVCodecContext`, and wires `hw_frames_ctx`. `encode()` uploads the captured
//!   RGBA frame (converted to NV12 in a sws scaler) into a hardware surface
//!   (`av_hwframe_transfer_data`) and runs a genuine `send_frame` /
//!   `receive_packet` encode loop — the returned bytes are a real Annex-B
//!   H.264 elementary stream.
//!
//! * **default / no feature: the legacy STUB** (unchanged behaviour). It does
//!   NOT call into libva at all — `encode()` emits a hand-fabricated NAL stream
//!   (fake SPS/PPS + zero-filled slice body) and `initialize()`/`check_vaapi()`
//!   only `stat` the DRI node and shell out to `vainfo`. The bytes it returns
//!   are NOT decodable video. Because of this, `HardwareEncoder::detect()` will
//!   not auto-select VAAPI in the stub build; it is reachable only when the
//!   operator sets `SKYBRIDGE_ENABLE_STUB_HW_ENCODE=1` (see
//!   `remote/encoder.rs::HardwareEncoder::stub_hw_opt_in`).
//!
//! ## Linux build + validation (the real path will NOT compile on macOS)
//!
//! On a Linux box with `libva-dev`, the VA-API driver for the GPU
//! (`intel-media-va-driver` / `mesa-va-drivers`), and ffmpeg dev libs
//! (`libavcodec-dev libavutil-dev libavformat-dev libswscale-dev`) installed:
//!
//! ```text
//! cargo build  -p skybridge-core --features vaapi-real --target x86_64-unknown-linux-gnu
//! cargo test   -p skybridge-core --features vaapi-real --target x86_64-unknown-linux-gnu \
//!     remote::encoder::linux::vaapi
//! ```
//!
//! Round-trip smoke (capture -> VAAPI encode -> decode): encode a few frames
//! with `VaapiEncoder`, write the concatenated `EncodedFrame::data` to
//! `out.h264`, then confirm it decodes:
//!
//! ```text
//! ffprobe -hide_banner out.h264          # must report h264 / yuv420p, N frames
//! ffmpeg  -i out.h264 -f null -           # must decode with 0 errors
//! ```
//!
//! Once the round-trip is verified on real hardware, remove the
//! `stub_hw_opt_in` gate in `HardwareEncoder::detect`/`probe` for the
//! `vaapi-real` build.

use std::path::PathBuf;

use crate::remote::capture::CapturedFrame;
use crate::remote::encoder::{
    EncodedFrame, EncoderConfig, EncoderError, EncoderStats, FrameType, HardwareEncoder,
    VideoEncoder,
};
// Only the STUB encode path converts frames to YUV (for representative timing);
// the real path uses libswscale internally, so this import would be unused there.
#[cfg(not(all(target_os = "linux", feature = "vaapi-real")))]
use crate::remote::encoder::frame_to_yuv420p;

#[cfg(all(target_os = "linux", feature = "vaapi-real"))]
use super::real;

/// VAAPI hardware encoder
pub struct VaapiEncoder {
    config: EncoderConfig,
    device_path: PathBuf,
    width: u32,
    height: u32,
    initialized: bool,
    stats: EncoderStats,
    frame_count: u64,
    force_keyframe: bool,

    /// Real ffmpeg-next/libva encode session (only present in the
    /// `vaapi-real` Linux build, after a successful `initialize()`).
    #[cfg(all(target_os = "linux", feature = "vaapi-real"))]
    session: Option<real::VaapiSession>,
}

impl VaapiEncoder {
    /// Create a new VAAPI encoder
    pub fn new(config: EncoderConfig) -> Self {
        Self {
            config,
            device_path: PathBuf::from("/dev/dri/renderD128"),
            width: 0,
            height: 0,
            initialized: false,
            stats: EncoderStats::default(),
            frame_count: 0,
            force_keyframe: true,
            #[cfg(all(target_os = "linux", feature = "vaapi-real"))]
            session: None,
        }
    }

    /// Set the DRI device path
    pub fn with_device(mut self, path: PathBuf) -> Self {
        self.device_path = path;
        self
    }

    /// Check if VAAPI is available by probing the DRI node + `vainfo`.
    ///
    /// This is a cheap pre-flight used in BOTH builds. In the real build a
    /// successful `vaInitialize` happens inside the libavutil hwdevice
    /// creation in `initialize()`; this only fails fast on an obviously
    /// missing device so we surface a clean error before touching ffmpeg.
    fn check_vaapi(&self) -> Result<(), EncoderError> {
        if !self.device_path.exists() {
            return Err(EncoderError::HardwareNotAvailable(format!(
                "VAAPI device not found: {:?}",
                self.device_path
            )));
        }

        // Check if vainfo is available to verify VAAPI encode support. Absent
        // vainfo is non-fatal for the real build (the driver may still be
        // present); only treat an explicit "no encode entrypoint" as fatal.
        let output = std::process::Command::new("vainfo")
            .arg("--display")
            .arg("drm")
            .arg("--device")
            .arg(&self.device_path)
            .output();

        match output {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if stdout.contains("VAEntrypointEncSlice") {
                    Ok(())
                } else {
                    Err(EncoderError::HardwareNotAvailable(
                        "VAAPI encoding (VAEntrypointEncSlice) not supported on this device"
                            .to_string(),
                    ))
                }
            }
            // vainfo missing or failed to run: don't hard-fail here. The real
            // hwdevice create below is the authoritative availability check.
            #[cfg(all(target_os = "linux", feature = "vaapi-real"))]
            _ => Ok(()),
            #[cfg(not(all(target_os = "linux", feature = "vaapi-real")))]
            _ => Err(EncoderError::HardwareNotAvailable(
                "Failed to query VAAPI capabilities".to_string(),
            )),
        }
    }
}

impl Default for VaapiEncoder {
    fn default() -> Self {
        Self::new(EncoderConfig::default())
    }
}

#[async_trait::async_trait]
impl VideoEncoder for VaapiEncoder {
    async fn initialize(&mut self, width: u32, height: u32) -> Result<(), EncoderError> {
        self.check_vaapi()?;

        self.width = width;
        self.height = height;

        #[cfg(all(target_os = "linux", feature = "vaapi-real"))]
        {
            // REAL path: actually open the h264_vaapi codec + hw contexts.
            let session = real::VaapiSession::open(&self.device_path, width, height, &self.config)?;
            self.session = Some(session);
            self.initialized = true;
            tracing::info!(
                "VAAPI(h264_vaapi) encoder initialized: {}x{} @ {}fps using {:?}",
                width,
                height,
                self.config.framerate,
                self.device_path
            );
            return Ok(());
        }

        #[cfg(not(all(target_os = "linux", feature = "vaapi-real")))]
        {
            // STUB path: no codec is opened. Mark initialized only so the
            // opt-in dev/test flow keeps working; encode() emits fabricated
            // NAL units and must never be auto-selected (see encoder.rs).
            self.initialized = true;
            tracing::warn!(
                "VAAPI encoder initialized in STUB mode ({}x{} @ {}fps, {:?}); \
                 output is fabricated NAL units, NOT real H.264. Rebuild with \
                 --features vaapi-real for genuine hardware encode.",
                width,
                height,
                self.config.framerate,
                self.device_path
            );
            Ok(())
        }
    }

    async fn encode(&mut self, frame: &CapturedFrame) -> Result<EncodedFrame, EncoderError> {
        if !self.initialized {
            return Err(EncoderError::NotInitialized);
        }

        if frame.width != self.width || frame.height != self.height {
            return Err(EncoderError::InvalidFrame(format!(
                "Frame size mismatch: expected {}x{}, got {}x{}",
                self.width, self.height, frame.width, frame.height
            )));
        }

        let start = std::time::Instant::now();

        let is_keyframe = self.force_keyframe
            || self
                .frame_count
                .is_multiple_of(self.config.keyframe_interval as u64);

        #[cfg(all(target_os = "linux", feature = "vaapi-real"))]
        let encoded_data = {
            let session = self.session.as_mut().ok_or(EncoderError::NotInitialized)?;
            // Genuine hardware encode: RGBA -> NV12 -> hw surface -> h264_vaapi.
            session.encode_frame(frame, self.force_keyframe, self.frame_count)?
        };

        #[cfg(not(all(target_os = "linux", feature = "vaapi-real")))]
        let encoded_data = {
            // STUB: convert (so timing/realism is representative) then fabricate
            // an undecodable NAL stream. This is the path the detect() gate
            // exists to keep out of production.
            let _yuv_data = frame_to_yuv420p(frame);
            fabricate_stub_nal(frame, is_keyframe)
        };

        let encode_time = start.elapsed().as_micros() as u64;

        self.stats.frames_encoded += 1;
        self.stats.bytes_output += encoded_data.len() as u64;
        self.stats.avg_encode_time_us = if self.stats.frames_encoded == 1 {
            encode_time
        } else {
            (self.stats.avg_encode_time_us * (self.stats.frames_encoded - 1) + encode_time)
                / self.stats.frames_encoded
        };

        if is_keyframe {
            self.stats.keyframes += 1;
            self.force_keyframe = false;
        }

        let pts = self.frame_count;
        self.frame_count += 1;

        Ok(EncodedFrame {
            data: encoded_data,
            codec: self.config.codec,
            pts,
            dts: pts,
            is_keyframe,
            frame_type: if is_keyframe {
                FrameType::I
            } else {
                FrameType::P
            },
            width: frame.width,
            height: frame.height,
        })
    }

    fn request_keyframe(&mut self) {
        self.force_keyframe = true;
    }

    fn update_config(&mut self, config: &EncoderConfig) -> Result<(), EncoderError> {
        self.config = config.clone();
        // Note: live bitrate retune would re-open the codec (VAAPI rate-control
        // params are set at AVCodecContext open). For now the new config takes
        // effect on the next initialize(); force a keyframe so a re-opened
        // stream starts clean.
        #[cfg(all(target_os = "linux", feature = "vaapi-real"))]
        {
            self.force_keyframe = true;
        }
        Ok(())
    }

    fn stats(&self) -> EncoderStats {
        self.stats.clone()
    }

    fn encoder_type(&self) -> HardwareEncoder {
        HardwareEncoder::Vaapi
    }

    async fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncoderError> {
        #[cfg(all(target_os = "linux", feature = "vaapi-real"))]
        {
            if let Some(session) = self.session.as_mut() {
                let tail = session.flush(self.frame_count)?;
                let mut out = Vec::new();
                for (data, pts, is_keyframe) in tail {
                    self.stats.frames_encoded += 1;
                    self.stats.bytes_output += data.len() as u64;
                    out.push(EncodedFrame {
                        data,
                        codec: self.config.codec,
                        pts,
                        dts: pts,
                        is_keyframe,
                        frame_type: if is_keyframe {
                            FrameType::I
                        } else {
                            FrameType::P
                        },
                        width: self.width,
                        height: self.height,
                    });
                }
                return Ok(out);
            }
        }
        Ok(Vec::new())
    }

    async fn shutdown(&mut self) -> Result<(), EncoderError> {
        #[cfg(all(target_os = "linux", feature = "vaapi-real"))]
        {
            // Dropping the session frees the AVCodecContext + hw contexts
            // (av_buffer_unref / avcodec_free_context happen in Drop).
            self.session = None;
        }
        self.initialized = false;
        tracing::info!("VAAPI encoder shutdown");
        Ok(())
    }
}

/// Build the legacy fabricated (undecodable) NAL stream used by the STUB build.
/// Kept isolated so the real build does not compile it.
#[cfg(not(all(target_os = "linux", feature = "vaapi-real")))]
fn fabricate_stub_nal(frame: &CapturedFrame, is_keyframe: bool) -> Vec<u8> {
    if is_keyframe {
        let mut data = Vec::with_capacity(frame.width as usize * frame.height as usize / 4);
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        data.extend_from_slice(&[0x67, 0x42, 0x00, 0x1e, 0x95, 0xa8, 0x28, 0x28]);
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        data.extend_from_slice(&[0x68, 0xce, 0x38, 0x80]);
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        data.extend_from_slice(&[0x65]);
        data.resize(frame.width as usize * frame.height as usize / 4, 0x00);
        data
    } else {
        let mut data = Vec::with_capacity(frame.width as usize * frame.height as usize / 16);
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        data.extend_from_slice(&[0x41]);
        data.resize(frame.width as usize * frame.height as usize / 16, 0x00);
        data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vaapi_encoder_creation() {
        let encoder = VaapiEncoder::new(EncoderConfig::default());
        assert!(!encoder.initialized);
        assert_eq!(encoder.encoder_type(), HardwareEncoder::Vaapi);
    }

    #[test]
    fn test_vaapi_device_path() {
        let encoder = VaapiEncoder::new(EncoderConfig::default())
            .with_device(PathBuf::from("/dev/dri/renderD129"));
        assert_eq!(encoder.device_path, PathBuf::from("/dev/dri/renderD129"));
    }
}
