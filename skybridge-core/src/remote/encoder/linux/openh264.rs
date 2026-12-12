//! OpenH264 Software Encoder
//!
//! Uses the OpenH264 library for H.264 encoding.

use openh264::OpenH264API;
use openh264::encoder::{
    BitRate, Encoder, EncoderConfig as H264Config, FrameRate, FrameType as H264FrameType,
    RateControlMode, UsageType,
};
use openh264::formats::YUVBuffer;

use crate::remote::capture::CapturedFrame;
use crate::remote::encoder::{
    EncodedFrame, EncoderConfig, EncoderError, EncoderStats, FrameType, HardwareEncoder,
    VideoEncoder, frame_to_yuv420p,
};

/// OpenH264 software encoder
pub struct OpenH264Encoder {
    config: EncoderConfig,
    encoder: Option<Encoder>,
    width: u32,
    height: u32,
    initialized: bool,
    stats: EncoderStats,
    frame_count: u64,
    force_keyframe: bool,
}

impl OpenH264Encoder {
    /// Create a new OpenH264 encoder
    pub fn new(config: EncoderConfig) -> Self {
        Self {
            config,
            encoder: None,
            width: 0,
            height: 0,
            initialized: false,
            stats: EncoderStats::default(),
            frame_count: 0,
            force_keyframe: true,
        }
    }

    fn build_encoder(config: &EncoderConfig) -> Result<Encoder, EncoderError> {
        let tune_for_screen = config.tune_screen;
        let h264_config = H264Config::new()
            .bitrate(BitRate::from_bps(config.bitrate))
            .max_frame_rate(FrameRate::from_hz(config.framerate as f32))
            .rate_control_mode(RateControlMode::Bitrate)
            .usage_type(if tune_for_screen {
                UsageType::ScreenContentRealTime
            } else {
                UsageType::CameraVideoRealTime
            })
            .adaptive_quantization(!tune_for_screen)
            .background_detection(!tune_for_screen);

        Encoder::with_api_config(OpenH264API::from_source(), h264_config)
            .map_err(|e| EncoderError::Codec(format!("Failed to create OpenH264 encoder: {}", e)))
    }
}

impl Default for OpenH264Encoder {
    fn default() -> Self {
        Self::new(EncoderConfig::default())
    }
}

#[async_trait::async_trait]
impl VideoEncoder for OpenH264Encoder {
    async fn initialize(&mut self, width: u32, height: u32) -> Result<(), EncoderError> {
        let encoder = Self::build_encoder(&self.config)?;
        self.width = width;
        self.height = height;
        self.encoder = Some(encoder);
        self.force_keyframe = true;
        self.initialized = true;

        tracing::info!(
            "OpenH264 encoder initialized: {}x{} @ {}fps, {}kbps",
            width,
            height,
            self.config.framerate,
            self.config.bitrate / 1000
        );
        Ok(())
    }

    async fn encode(&mut self, frame: &CapturedFrame) -> Result<EncodedFrame, EncoderError> {
        if !self.initialized {
            return Err(EncoderError::NotInitialized);
        }

        let encoder = self.encoder.as_mut().ok_or(EncoderError::NotInitialized)?;

        if frame.width != self.width || frame.height != self.height {
            return Err(EncoderError::InvalidFrame(format!(
                "Frame size mismatch: expected {}x{}, got {}x{}",
                self.width, self.height, frame.width, frame.height
            )));
        }

        let start = std::time::Instant::now();

        // Convert frame to YUV420P
        let yuv_data = frame_to_yuv420p(frame);

        // Create YUV buffer
        let yuv_buffer = YUVBuffer::from_vec(yuv_data, self.width as usize, self.height as usize);

        // Only count emitted pictures. A skipped input must not consume a
        // refresh request, a periodic IDR boundary, or a wire sequence number.
        let period = u64::from(self.config.keyframe_interval);
        if period != 0 && self.frame_count.is_multiple_of(period) {
            self.force_keyframe = true;
        }
        if self.force_keyframe {
            encoder.force_intra_frame();
        }

        // Encode frame
        let bitstream = encoder
            .encode(&yuv_buffer)
            .map_err(|e| EncoderError::Encoding(e.to_string()))?;

        let encode_time = start.elapsed().as_micros() as u64;

        // A requested intra picture is not proof of a random-access point.
        // Wire readers can reset their H.264 reference history only on IDR.
        let (frame_type, is_keyframe) = match bitstream.frame_type() {
            H264FrameType::IDR => (FrameType::I, true),
            H264FrameType::I => (FrameType::I, false),
            H264FrameType::P => (FrameType::P, false),
            H264FrameType::Skip => {
                self.stats.dropped_frames += 1;
                return Err(EncoderError::FrameSkipped);
            }
            kind @ (H264FrameType::Invalid | H264FrameType::IPMixed) => {
                return Err(EncoderError::Encoding(format!(
                    "unexpected OpenH264 frame type: {kind:?}"
                )));
            }
        };
        let encoded_data = bitstream.to_vec();
        if encoded_data.is_empty() {
            return Err(EncoderError::Encoding(
                "OpenH264 produced an empty picture".into(),
            ));
        }

        // Update stats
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
            frame_type,
            width: frame.width,
            height: frame.height,
        })
    }

    fn request_keyframe(&mut self) {
        self.force_keyframe = true;
    }

    fn update_config(&mut self, config: &EncoderConfig) -> Result<(), EncoderError> {
        if self.initialized {
            self.encoder = Some(Self::build_encoder(config)?);
            self.force_keyframe = true;
        }
        self.config = config.clone();

        Ok(())
    }

    fn stats(&self) -> EncoderStats {
        self.stats.clone()
    }

    fn encoder_type(&self) -> HardwareEncoder {
        HardwareEncoder::Software
    }

    async fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncoderError> {
        // OpenH264 doesn't have a flush mechanism like other encoders
        Ok(Vec::new())
    }

    async fn shutdown(&mut self) -> Result<(), EncoderError> {
        self.encoder = None;
        self.initialized = false;
        tracing::info!("OpenH264 encoder shutdown");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::capture::PixelFormat;

    #[tokio::test]
    async fn test_openh264_encoder_init() {
        let mut encoder = OpenH264Encoder::new(EncoderConfig::default());
        let result = encoder.initialize(640, 480).await;
        assert!(result.is_ok());
        assert!(encoder.initialized);
    }

    #[tokio::test]
    async fn test_openh264_encode_frame() {
        let mut encoder = OpenH264Encoder::new(EncoderConfig::default());
        encoder.initialize(320, 240).await.unwrap();

        let frame = CapturedFrame {
            width: 320,
            height: 240,
            format: PixelFormat::Rgba8888,
            data: vec![128u8; 320 * 240 * 4], // Gray pixels
            timestamp: 0,
            frame_number: 0,
            capture_latency_us: 0,
        };

        let encoded = encoder.encode(&frame).await;
        assert!(encoded.is_ok());

        let encoded = encoded.unwrap();
        assert!(encoded.is_keyframe); // First frame should be keyframe
        assert!(!encoded.data.is_empty());
    }

    #[tokio::test]
    async fn advertised_sync_frames_match_annex_b_after_periodic_and_requested_refreshes() {
        let mut config = EncoderConfig {
            keyframe_interval: 30,
            ..EncoderConfig::default()
        };
        let mut encoder = OpenH264Encoder::new(config.clone());
        encoder.initialize(320, 240).await.unwrap();
        let mut frame = CapturedFrame {
            width: 320,
            height: 240,
            format: PixelFormat::Rgba8888,
            data: vec![128; 320 * 240 * 4],
            timestamp: 0,
            frame_number: 0,
            capture_latency_us: 0,
        };
        let mut keyframes = 0;
        for n in 0..70 {
            if n == 35 {
                encoder.request_keyframe();
            }
            if n == 38 {
                config.bitrate /= 2;
                encoder.update_config(&config).unwrap();
            }
            frame.frame_number = n;
            let encoded = encoder.encode(&frame).await.unwrap();
            let kinds: Vec<_> = openh264::nal_units(&encoded.data)
                .map(|nal| {
                    let contents = nal
                        .strip_prefix(&[0, 0, 0, 1])
                        .or_else(|| nal.strip_prefix(&[0, 0, 1]))
                        .expect("Annex B prefix");
                    contents[0] & 0x1f
                })
                .collect();
            let idr = kinds.contains(&5);
            assert!(idr || kinds.contains(&1), "no slice at {n}: {kinds:?}");
            assert_eq!(encoded.is_keyframe, idr, "NAL types at {n}: {kinds:?}");
            if matches!(n, 0 | 30 | 35 | 38 | 60) {
                assert!(idr, "missing refresh at {n}");
            }
            if idr {
                assert!(kinds.contains(&7) && kinds.contains(&8));
                keyframes += 1;
            }
        }
        assert_eq!(encoder.stats().keyframes, keyframes);
        assert_eq!(encoder.stats().frames_encoded, 70);
    }

    #[tokio::test]
    async fn rate_control_skip_keeps_sequence_and_invalid_capture_errors_visible() {
        use crate::remote::encoder::UnifiedEncoder;
        let config = EncoderConfig {
            keyframe_interval: 0,
            bitrate: 96_000,
            hardware: HardwareEncoder::Software,
            ..EncoderConfig::default()
        };
        let mut encoder = UnifiedEncoder::new(config).unwrap();
        encoder.initialize(320, 240).await.unwrap();
        let mut frame = CapturedFrame {
            width: 320,
            height: 240,
            format: PixelFormat::Rgba8888,
            data: vec![0; 320 * 240 * 4],
            timestamp: 0,
            frame_number: 0,
            capture_latency_us: 0,
        };
        // High motion at a low bitrate drives the real codec's rate controller.
        let mut pixels = 23_u32;
        let (mut sent, mut skipped) = (0, 0);
        for n in 0..75 {
            for pixel in frame.data.as_chunks_mut::<4>().0 {
                pixels = pixels.wrapping_mul(1664525).wrapping_add(1013904223);
                *pixel = pixels.to_le_bytes();
            }
            frame.frame_number = n;
            match encoder.encode_for_stream(&frame).await.unwrap() {
                Some(picture) => {
                    assert!(!picture.data.is_empty());
                    assert_eq!(picture.pts, sent);
                    if sent == 0 {
                        assert!(picture.is_keyframe);
                    }
                    sent += 1;
                }
                None => skipped += 1,
            }
        }
        assert!(sent > 1 && skipped > 0, "sent={sent}, skipped={skipped}");
        assert_eq!(encoder.stats().frames_encoded, sent);
        assert_eq!(encoder.stats().dropped_frames, skipped);
        frame.width -= 2;
        assert!(matches!(
            encoder.encode_for_stream(&frame).await,
            Err(EncoderError::InvalidFrame(_))
        ));
    }
}
