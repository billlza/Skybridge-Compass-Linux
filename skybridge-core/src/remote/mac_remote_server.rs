//! macOS Pro-release compatible remote-control server.
//!
//! Wire format (matches SkyBridge Compass Pro `RemoteControlServer`):
//! - TCP: 5901 (by default)
//! - Frame: u32 length (big-endian) + JSON(RemoteMessage)
//! - RemoteMessage.payload is base64 of inner JSON bytes (Swift `Data` JSON encoding)

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::remote::capture::{CaptureConfig, ScreenCapturer};
use crate::remote::input::{KeyEvent, MouseButton, MouseEvent, UnifiedInputHandler};
use crate::remote::mac_remote::{
    RemoteKeyboardEvent, RemoteMessage, RemoteMessageType, RemoteMouseEvent, ScreenData,
};

const MAX_OUTBOUND_SCREEN_FRAME_BYTES: usize = 32_000_000;
const MAX_INBOUND_CONTROL_FRAME_BYTES: usize = 64 * 1024;
const MAX_INBOUND_CONTROL_PAYLOAD_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_REMOTE_CLIENTS: usize = 4;
const REMOTE_CLIENT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
/// Errors reported while serving the Apple-compatible remote-control protocol.
pub enum MacRemoteControlServerError {
    /// A listener or client I/O operation failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// A control message could not be encoded or decoded as JSON.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// Screen capture initialization or frame delivery failed.
    #[error("capture: {0}")]
    Capture(#[from] crate::remote::capture::CaptureError),
    /// Injecting an approved input event failed.
    #[error("input: {0}")]
    Input(#[from] crate::remote::input::InputError),
    /// A captured frame could not be JPEG-encoded.
    #[error("jpeg: {0}")]
    Jpeg(String),
    /// The peer violated the remote-control wire protocol or server policy.
    #[error("protocol: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Configuration for an Apple-compatible remote-control server.
pub struct MacRemoteControlServerConfig {
    /// Socket address to listen on; unauthenticated service is restricted to loopback.
    pub bind_addr: SocketAddr,
    /// Human-readable server name advertised to clients.
    pub name: String,
    /// Requested screen-capture frame rate.
    pub target_fps: u32,
    /// JPEG quality used for transmitted screen frames.
    pub jpeg_quality: u8,
    /// Whether captured frames should include the local cursor.
    pub capture_cursor: bool,
    /// Whether remote keyboard and pointer events may be injected.
    pub allow_input: bool,
}

impl Default for MacRemoteControlServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 5901)),
            name: "SkyBridge Remote".to_string(),
            target_fps: 15,
            jpeg_quality: 55,
            capture_cursor: true,
            allow_input: false,
        }
    }
}

/// Apple-compatible remote-control TCP server.
pub struct MacRemoteControlServer {
    config: MacRemoteControlServerConfig,
}

impl MacRemoteControlServer {
    /// Creates a server with the supplied listener and capture configuration.
    pub fn new(config: MacRemoteControlServerConfig) -> Self {
        Self { config }
    }

    /// Binds the configured endpoint and serves clients until an error occurs.
    pub async fn serve(&self) -> Result<(), MacRemoteControlServerError> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let result = self.serve_with_shutdown(shutdown_rx).await;
        drop(shutdown_tx);
        result
    }

    /// Serve until the exact owner requests shutdown, then await every client.
    pub async fn serve_with_shutdown(
        &self,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), MacRemoteControlServerError> {
        if !self.config.bind_addr.ip().is_loopback() {
            return Err(MacRemoteControlServerError::Protocol(
                "the unauthenticated macOS compatibility server is restricted to loopback"
                    .to_string(),
            ));
        }
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let mut clients = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown) => break,
                completed = clients.join_next(), if !clients.is_empty() => {
                    let Some(completed) = completed else {
                        return Err(MacRemoteControlServerError::Protocol(
                            "mac remote client supervisor ended unexpectedly".to_string(),
                        ));
                    };
                    if let Err(primary_error) = observe_client_result(completed) {
                        return abort_clients_after_error(&mut clients, primary_error).await;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, peer_addr) = match accepted {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            return abort_clients_after_error(
                                &mut clients,
                                MacRemoteControlServerError::Io(error),
                            )
                            .await;
                        }
                    };
                    if clients.len() >= MAX_CONCURRENT_REMOTE_CLIENTS {
                        tracing::warn!(%peer_addr, "mac remote client rejected at concurrency limit");
                        drop(stream);
                        continue;
                    }
                    let cfg = self.config.clone();
                    let client_shutdown = shutdown.clone();
                    clients.spawn(async move {
                        handle_client(stream, cfg, client_shutdown)
                            .await
                            .map_err(|error| (peer_addr, error))
                    });
                }
            }
        }
        shutdown_client_tasks(&mut clients).await
    }
}

async fn abort_clients_after_error(
    clients: &mut JoinSet<Result<(), (SocketAddr, MacRemoteControlServerError)>>,
    primary_error: MacRemoteControlServerError,
) -> Result<(), MacRemoteControlServerError> {
    clients.abort_all();
    let mut cleanup_errors = Vec::new();
    while let Some(result) = clients.join_next().await {
        match result {
            Err(error) if error.is_cancelled() => {}
            other => {
                if let Err(error) = observe_client_result(other) {
                    cleanup_errors.push(error.to_string());
                }
            }
        }
    }
    if cleanup_errors.is_empty() {
        return Err(primary_error);
    }
    Err(MacRemoteControlServerError::Protocol(format!(
        "{primary_error}; additional client cleanup failures: {}",
        cleanup_errors.join("; ")
    )))
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

fn observe_client_result(
    result: Result<Result<(), (SocketAddr, MacRemoteControlServerError)>, tokio::task::JoinError>,
) -> Result<(), MacRemoteControlServerError> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err((peer_addr, error))) => {
            tracing::warn!(%peer_addr, %error, "mac remote session ended");
            Ok(())
        }
        Err(error) => Err(MacRemoteControlServerError::Protocol(format!(
            "mac remote client task failed: {error}"
        ))),
    }
}

async fn shutdown_client_tasks(
    clients: &mut JoinSet<Result<(), (SocketAddr, MacRemoteControlServerError)>>,
) -> Result<(), MacRemoteControlServerError> {
    shutdown_client_tasks_with_timeout(clients, REMOTE_CLIENT_SHUTDOWN_TIMEOUT).await
}

async fn shutdown_client_tasks_with_timeout(
    clients: &mut JoinSet<Result<(), (SocketAddr, MacRemoteControlServerError)>>,
    timeout: Duration,
) -> Result<(), MacRemoteControlServerError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut first_error: Option<MacRemoteControlServerError> = None;
    let mut aborting = false;
    while !clients.is_empty() && !aborting {
        match tokio::time::timeout_at(deadline, clients.join_next()).await {
            Ok(Some(result)) => {
                if let Err(error) = observe_client_result(result) {
                    first_error = Some(error);
                    clients.abort_all();
                    aborting = true;
                }
            }
            Ok(None) => break,
            Err(_) => {
                first_error = Some(MacRemoteControlServerError::Protocol(
                    "mac remote client tasks exceeded the shutdown deadline".to_string(),
                ));
                clients.abort_all();
                aborting = true;
            }
        }
    }
    while let Some(result) = clients.join_next().await {
        match result {
            Err(error) if error.is_cancelled() && aborting => {}
            other => {
                if let Err(error) = observe_client_result(other)
                    && first_error.is_none()
                {
                    first_error = Some(error);
                }
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn handle_client(
    stream: tokio::net::TcpStream,
    config: MacRemoteControlServerConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), MacRemoteControlServerError> {
    stream.set_nodelay(true)?;

    let mut capturer = ScreenCapturer::new()?;
    capturer.initialize().await?;
    let capture_config = CaptureConfig {
        target_fps: config.target_fps.max(1),
        capture_cursor: config.capture_cursor,
        ..Default::default()
    };
    let mut frame_rx = capturer.start(&capture_config).await?;

    let mut input = if config.allow_input {
        let mut h = UnifiedInputHandler::new()?;
        h.initialize().await?;
        Some(h)
    } else {
        None
    };

    let (mut rd, mut wr) = stream.into_split();

    // Sender-side frame counter, so a receiver can detect drops on this path.
    let mut frame_sequence: u64 = 0;

    let session_result = async {
        loop {
        tokio::select! {
            _ = wait_for_shutdown(&mut shutdown) => break,
            frame = frame_rx.recv() => {
                let Some(frame) = frame else { break; };
                let width = u16::try_from(frame.width).map_err(|_| {
                    MacRemoteControlServerError::Protocol(format!(
                        "captured frame width is outside the compatibility wire range: {}",
                        frame.width
                    ))
                })?;
                let height = u16::try_from(frame.height).map_err(|_| {
                    MacRemoteControlServerError::Protocol(format!(
                        "captured frame height is outside the compatibility wire range: {}",
                        frame.height
                    ))
                })?;
                let jpeg = encode_frame_to_jpeg(&frame.data, width, height, frame.format, config.jpeg_quality)?;

                let sd = ScreenData {
                    width: frame.width as i32,
                    height: frame.height as i32,
                    image_data: jpeg,
                    timestamp: (frame.timestamp as f64) / 1_000_000_000.0,
                    format: Some("jpeg".to_string()),
                    // Every JPEG frame stands alone, so a receiver that waits
                    // for a decodable reference can start on the first one.
                    is_sync_frame: Some(true),
                    sequence_number: Some(frame_sequence),
                };
                frame_sequence = frame_sequence.wrapping_add(1);
                let inner = serde_json::to_vec(&sd)?;
                let msg = RemoteMessage {
                    message_type: RemoteMessageType::ScreenData,
                    payload: inner,
                };
                let outer = serde_json::to_vec(&msg)?;
                send_framed(&mut wr, &outer).await?;
            }
            msg = read_next_message(&mut rd) => {
                let Some(msg) = msg? else { break; };
                let h = input.as_mut().ok_or_else(|| {
                    MacRemoteControlServerError::Protocol(
                        "inbound control is disabled for this compatibility session".to_string(),
                    )
                })?;
                handle_inbound_control_message(h, msg).await?;
            }
        }
        }
        Ok(())
    }
    .await;

    let stop_result = capturer
        .stop()
        .await
        .map_err(MacRemoteControlServerError::from);
    match (session_result, stop_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(session_error), Ok(())) => Err(session_error),
        (Ok(()), Err(stop_error)) => Err(stop_error),
        (Err(session_error), Err(stop_error)) => {
            Err(MacRemoteControlServerError::Protocol(format!(
                "remote session failed ({session_error}); capture cleanup failed ({stop_error})"
            )))
        }
    }
}

async fn handle_inbound_control_message(
    handler: &mut UnifiedInputHandler,
    msg: RemoteMessage,
) -> Result<(), MacRemoteControlServerError> {
    match msg.message_type {
        RemoteMessageType::MouseEvent => {
            let evt = serde_json::from_slice::<RemoteMouseEvent>(&msg.payload)?;
            let x = evt.x as i32;
            let y = evt.y as i32;
            match evt.r#type.as_str() {
                "mouseMoved" => handler.send_mouse(&MouseEvent::move_to(x, y)).await?,
                "leftMouseDown" => {
                    handler
                        .send_mouse(&MouseEvent::button_down(MouseButton::Left, x, y))
                        .await?;
                }
                "leftMouseUp" => {
                    handler
                        .send_mouse(&MouseEvent::button_up(MouseButton::Left, x, y))
                        .await?;
                }
                "rightMouseDown" => {
                    handler
                        .send_mouse(&MouseEvent::button_down(MouseButton::Right, x, y))
                        .await?;
                }
                "rightMouseUp" => {
                    handler
                        .send_mouse(&MouseEvent::button_up(MouseButton::Right, x, y))
                        .await?;
                }
                "scrollUp" => {
                    handler.send_mouse(&MouseEvent::scroll(0, -1, x, y)).await?;
                }
                "scrollDown" => {
                    handler.send_mouse(&MouseEvent::scroll(0, 1, x, y)).await?;
                }
                other => {
                    return Err(MacRemoteControlServerError::Protocol(format!(
                        "unsupported mouse event type: {other}"
                    )));
                }
            }
        }
        RemoteMessageType::KeyboardEvent => {
            let evt = serde_json::from_slice::<RemoteKeyboardEvent>(&msg.payload)?;
            let keysym = evt.key_code.max(0) as u32;
            let ev = match evt.r#type.as_str() {
                "keyDown" => KeyEvent::key_down(keysym, Default::default()),
                "keyUp" => KeyEvent::key_up(keysym, Default::default()),
                other => {
                    return Err(MacRemoteControlServerError::Protocol(format!(
                        "unsupported keyboard event type: {other}"
                    )));
                }
            };
            handler.send_key(&ev).await?;
        }
        RemoteMessageType::ScreenData => {
            return Err(MacRemoteControlServerError::Protocol(
                "screen data is not valid on the inbound control channel".to_string(),
            ));
        }
    }
    Ok(())
}

fn encode_frame_to_jpeg(
    data: &[u8],
    width: u16,
    height: u16,
    format: crate::remote::capture::PixelFormat,
    quality: u8,
) -> Result<Vec<u8>, MacRemoteControlServerError> {
    use jpeg_encoder::{ColorType, Encoder};

    if width == 0 || height == 0 {
        return Err(MacRemoteControlServerError::Protocol(
            "captured frame dimensions must be non-zero".to_string(),
        ));
    }
    let bytes_per_pixel = match format {
        crate::remote::capture::PixelFormat::Rgb888
        | crate::remote::capture::PixelFormat::Bgr888 => 3usize,
        crate::remote::capture::PixelFormat::Rgba8888
        | crate::remote::capture::PixelFormat::Bgra8888 => 4usize,
    };
    let expected_len = usize::from(width)
        .checked_mul(usize::from(height))
        .and_then(|pixels| pixels.checked_mul(bytes_per_pixel))
        .ok_or_else(|| {
            MacRemoteControlServerError::Protocol(
                "captured frame byte length overflowed".to_string(),
            )
        })?;
    if data.len() != expected_len {
        return Err(MacRemoteControlServerError::Protocol(format!(
            "captured frame byte length mismatch: expected {expected_len}, got {}",
            data.len()
        )));
    }

    let rgb = match format {
        crate::remote::capture::PixelFormat::Rgb888 => data.to_vec(),
        crate::remote::capture::PixelFormat::Bgr888 => {
            let mut out = Vec::with_capacity(data.len());
            for chunk in data.as_chunks::<3>().0 {
                out.push(chunk[2]);
                out.push(chunk[1]);
                out.push(chunk[0]);
            }
            out
        }
        crate::remote::capture::PixelFormat::Rgba8888 => {
            let mut out = Vec::with_capacity((data.len() / 4) * 3);
            for chunk in data.as_chunks::<4>().0 {
                out.push(chunk[0]);
                out.push(chunk[1]);
                out.push(chunk[2]);
            }
            out
        }
        crate::remote::capture::PixelFormat::Bgra8888 => {
            let mut out = Vec::with_capacity((data.len() / 4) * 3);
            for chunk in data.as_chunks::<4>().0 {
                out.push(chunk[2]);
                out.push(chunk[1]);
                out.push(chunk[0]);
            }
            out
        }
    };

    let mut out = Vec::new();
    let enc = Encoder::new(&mut out, quality.clamp(1, 100));
    enc.encode(&rgb, width, height, ColorType::Rgb)
        .map_err(|e| MacRemoteControlServerError::Jpeg(format!("{e}")))?;
    Ok(out)
}

async fn send_framed<W>(wr: &mut W, payload: &[u8]) -> Result<(), MacRemoteControlServerError>
where
    W: AsyncWrite + Unpin,
{
    if payload.is_empty() {
        return Err(MacRemoteControlServerError::Protocol(
            "empty frame payload".to_string(),
        ));
    }
    if payload.len() > MAX_OUTBOUND_SCREEN_FRAME_BYTES {
        return Err(MacRemoteControlServerError::Protocol(format!(
            "frame too large: {}",
            payload.len()
        )));
    }
    let len = (payload.len() as u32).to_be_bytes();
    wr.write_all(&len).await?;
    wr.write_all(payload).await?;
    wr.flush().await?;
    Ok(())
}

async fn read_next_message<R>(
    rd: &mut R,
) -> Result<Option<RemoteMessage>, MacRemoteControlServerError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    match rd.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_INBOUND_CONTROL_FRAME_BYTES {
        return Err(MacRemoteControlServerError::Protocol(format!(
            "invalid frame length: {len}"
        )));
    }
    let mut payload = vec![0u8; len];
    match rd.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let message: RemoteMessage = serde_json::from_slice(&payload)?;
    if message.payload.len() > MAX_INBOUND_CONTROL_PAYLOAD_BYTES {
        return Err(MacRemoteControlServerError::Protocol(format!(
            "decoded control payload exceeds limit: {}",
            message.payload.len()
        )));
    }
    if message.message_type == RemoteMessageType::ScreenData {
        return Err(MacRemoteControlServerError::Protocol(
            "screen data is not valid on the inbound control channel".to_string(),
        ));
    }
    Ok(Some(message))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    use super::*;

    #[test]
    fn default_is_loopback_and_view_only() {
        let config = MacRemoteControlServerConfig::default();
        assert!(config.bind_addr.ip().is_loopback());
        assert!(!config.allow_input);
    }

    #[test]
    fn jpeg_encoder_rejects_zero_dimensions_and_mismatched_buffers() {
        let zero = encode_frame_to_jpeg(&[], 0, 1, crate::remote::capture::PixelFormat::Rgb888, 55);
        assert!(matches!(
            zero,
            Err(MacRemoteControlServerError::Protocol(_))
        ));

        let mismatch = encode_frame_to_jpeg(
            &[0; 5],
            2,
            1,
            crate::remote::capture::PixelFormat::Rgb888,
            55,
        );
        assert!(matches!(
            mismatch,
            Err(MacRemoteControlServerError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn shutdown_signal_stops_the_listener_supervisor() {
        let config = MacRemoteControlServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..MacRemoteControlServerConfig::default()
        };
        let server = MacRemoteControlServer::new(config);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx.send_replace(true);
        server
            .serve_with_shutdown(shutdown_rx)
            .await
            .expect("listener should stop without detached clients");
    }

    #[tokio::test]
    async fn legacy_serve_keeps_its_internal_shutdown_owner_alive() {
        let config = MacRemoteControlServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..MacRemoteControlServerConfig::default()
        };
        let server = MacRemoteControlServer::new(config);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), server.serve())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn timed_out_client_tasks_are_aborted_and_awaited() {
        struct DropMarker(Arc<AtomicBool>);
        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let task_marker = Arc::clone(&dropped);
        let mut clients = JoinSet::new();
        clients.spawn(async move {
            let _marker = DropMarker(task_marker);
            std::future::pending::<Result<(), (SocketAddr, MacRemoteControlServerError)>>().await
        });

        let error = shutdown_client_tasks_with_timeout(&mut clients, Duration::from_millis(1))
            .await
            .expect_err("pending client must hit the shutdown deadline");
        assert!(matches!(error, MacRemoteControlServerError::Protocol(_)));
        assert!(dropped.load(Ordering::Acquire));
        assert!(clients.is_empty());
    }

    #[tokio::test]
    async fn panicked_client_aborts_and_awaits_every_sibling() {
        struct DropMarker(Arc<AtomicBool>);
        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let task_marker = Arc::clone(&dropped);
        let mut clients = JoinSet::new();
        clients.spawn(async move {
            let _marker = DropMarker(task_marker);
            std::future::pending::<Result<(), (SocketAddr, MacRemoteControlServerError)>>().await
        });
        clients.spawn(async move { panic!("synthetic client failure") });
        tokio::task::yield_now().await;

        let error = shutdown_client_tasks_with_timeout(&mut clients, Duration::from_secs(1))
            .await
            .expect_err("a panicked client must fail the supervisor");
        assert!(matches!(error, MacRemoteControlServerError::Protocol(_)));
        assert!(dropped.load(Ordering::Acquire));
        assert!(clients.is_empty());
    }

    #[tokio::test]
    async fn framed_wire_has_exactly_one_length_prefix() {
        let payload = br#"{"type":"mouseEvent"}"#;
        let (mut writer, mut reader) = duplex(128);
        send_framed(&mut writer, payload).await.unwrap();
        let mut length = [0u8; 4];
        reader.read_exact(&mut length).await.unwrap();
        assert_eq!(u32::from_be_bytes(length) as usize, payload.len());
        let mut body = vec![0; payload.len()];
        reader.read_exact(&mut body).await.unwrap();
        assert_eq!(body, payload);
        assert_eq!(body[0], b'{');
    }

    #[tokio::test]
    async fn oversized_inbound_frame_fails_before_body_read() {
        let (mut writer, mut reader) = duplex(16);
        writer
            .write_all(&((MAX_INBOUND_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        let result = read_next_message(&mut reader).await;
        assert!(matches!(
            result,
            Err(MacRemoteControlServerError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn oversized_decoded_control_payload_is_rejected() {
        let message = RemoteMessage {
            message_type: RemoteMessageType::MouseEvent,
            payload: vec![0; MAX_INBOUND_CONTROL_PAYLOAD_BYTES + 1],
        };
        let outer = serde_json::to_vec(&message).unwrap();
        assert!(outer.len() < MAX_INBOUND_CONTROL_FRAME_BYTES);
        let (mut writer, mut reader) = duplex(outer.len() + 4);
        writer
            .write_all(&(outer.len() as u32).to_be_bytes())
            .await
            .unwrap();
        writer.write_all(&outer).await.unwrap();
        let result = read_next_message(&mut reader).await;
        assert!(matches!(
            result,
            Err(MacRemoteControlServerError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn inbound_screen_data_is_rejected() {
        let message = RemoteMessage {
            message_type: RemoteMessageType::ScreenData,
            payload: b"{}".to_vec(),
        };
        let outer = serde_json::to_vec(&message).unwrap();
        let (mut writer, mut reader) = duplex(outer.len() + 4);
        writer
            .write_all(&(outer.len() as u32).to_be_bytes())
            .await
            .unwrap();
        writer.write_all(&outer).await.unwrap();
        let result = read_next_message(&mut reader).await;
        assert!(matches!(
            result,
            Err(MacRemoteControlServerError::Protocol(_))
        ));
    }
}
