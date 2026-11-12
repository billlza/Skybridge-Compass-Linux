//! Exercise real X11 capture, software H.264, decoding and resource teardown.
//! Run only inside the isolated Xvfb session created by native-runtime-check.sh.

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();
    use anyhow::{Context, ensure};
    use skybridge_core::remote::ultrastream::{UltraStreamDecoder, UltraStreamFrame};
    use skybridge_core::remote::{
        AutoDecoder, CaptureConfig, CaptureState, EncoderConfig, HardwareEncoder, ScreenCapturer,
        UltraStreamCodec, UltraStreamDecodedFrame, UnifiedEncoder, VideoCodec,
    };
    use std::time::Duration;
    use x11rb::connection::Connection;
    use x11rb::protocol::xproto::{ConnectionExt, CreateWindowAux, WindowClass};

    ensure!(
        std::env::var("SKYBRIDGE_ISOLATED_DISPLAY").as_deref() == Ok("1"),
        "this probe requires an isolated test display"
    );
    let (connection, screen_index) = x11rb::connect(None)?;
    let screen = &connection.setup().roots[screen_index];
    let window = connection.generate_id()?;
    connection
        .create_window(
            screen.root_depth,
            window,
            screen.root,
            0,
            0,
            128,
            128,
            0,
            WindowClass::INPUT_OUTPUT,
            screen.root_visual,
            &CreateWindowAux::new().background_pixel(0x00cc2244),
        )?
        .check()?;
    connection.map_window(window)?.check()?;
    // A server round trip establishes that the mapped window exists before capture.
    ensure!(connection.get_geometry(window)?.reply()?.width == 128);
    let mut capturer = ScreenCapturer::new()?;
    capturer.initialize().await?;
    let mut encoder = UnifiedEncoder::new(EncoderConfig {
        codec: VideoCodec::H264,
        hardware: HardwareEncoder::Software,
        framerate: 5,
        ..EncoderConfig::default()
    })?;
    let result: anyhow::Result<serde_json::Value> = async {
        ensure!(!capturer.get_screens().await?.is_empty(), "no X11 screen");
        let mut frames = capturer
            .start(&CaptureConfig {
                target_fps: 5,
                capture_cursor: false,
                hardware_accel: false,
                ..CaptureConfig::default()
            })
            .await?;
        let frame = tokio::time::timeout(Duration::from_secs(5), frames.recv())
            .await?
            .context("capture stream closed before its first frame")?;
        ensure!(frame.width >= 128 && frame.height >= 128);
        ensure!(frame.data.len() == frame.data_size());
        let rgba = frame.to_rgba();
        let pixel_offset = (32 * frame.width as usize + 32) * 4;
        ensure!(
            rgba[pixel_offset..pixel_offset + 3] == [0xcc, 0x22, 0x44],
            "capture did not observe the native X11 window"
        );
        encoder.initialize(frame.width, frame.height).await?;
        let encoded = encoder.encode(&frame).await?;
        ensure!(!encoded.data.is_empty(), "encoder produced no bytes");
        let encoded_bytes = encoded.data.len();
        // Exercise the production authenticated-subsystem router with a complete
        // SBRF v2 frame containing pixels encoded by the native H.264 backend.
        let mut wire = Vec::with_capacity(36 + encoded.data.len());
        wire.extend_from_slice(b"SBRF");
        wire.extend_from_slice(&[2, 2, 0, 1]);
        wire.extend_from_slice(&encoded.width.to_be_bytes());
        wire.extend_from_slice(&encoded.height.to_be_bytes());
        wire.extend_from_slice(&0_u64.to_be_bytes());
        wire.extend_from_slice(&1_u64.to_be_bytes());
        wire.extend_from_slice(&u32::try_from(encoded.data.len())?.to_be_bytes());
        wire.extend_from_slice(&encoded.data);
        let skybridge_core::webrtc::DecodedApplicationPayload::Screen(screen_frame) =
            skybridge_core::webrtc::decode_application_payload(
                skybridge_core::webrtc::AppSecurePacketType::RemoteDesktop,
                &wire,
            )?
        else {
            anyhow::bail!("native video was routed to a different subsystem");
        };
        let mut decoder = AutoDecoder::new()?;
        let decoded = decoder.decode(&UltraStreamFrame {
            codec: UltraStreamCodec::H264,
            frame_id: 1,
            timestamp_ms: 0,
            width: encoded.width.try_into()?,
            height: encoded.height.try_into()?,
            data: screen_frame.image_data,
        })?;
        let UltraStreamDecodedFrame::Bgra {
            width,
            height,
            data,
        } = decoded
        else {
            anyhow::bail!("decoder did not return a displayable frame");
        };
        ensure!(u32::from(width) == frame.width && u32::from(height) == frame.height);
        ensure!(data.len() == width as usize * height as usize * 4);
        // Verify decoded content, not just a nonempty or fabricated frame.
        let expected_bgr = [0x44_u8, 0x22, 0xcc];
        for (observed, expected) in data[pixel_offset..pixel_offset + 3]
            .iter()
            .zip(expected_bgr)
        {
            ensure!(observed.abs_diff(expected) <= 15, "decoded color mismatch");
        }
        Ok(serde_json::json!({
            "capture": "x11-mit-shm", "codec": "h264-software",
            "width": width, "height": height, "encoded_bytes": encoded_bytes,
            "decoded_bytes": data.len(), "native_pixels_verified": true, "screen_wire": "SBRF-v2"
        }))
    }
    .await;
    // Both owners must be shut down even when validation failed.
    let capture_cleanup = capturer.stop().await;
    let encoder_cleanup = encoder.shutdown().await;
    connection.destroy_window(window)?.check()?;
    capture_cleanup?;
    encoder_cleanup?;
    ensure!(capturer.state() == CaptureState::Stopped);
    println!("{}", result?);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("desktop runtime verification requires Linux")
}
