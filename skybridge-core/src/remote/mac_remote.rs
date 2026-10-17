//! macOS Pro-release compatible remote-control client.
//!
//! Wire format (matches SkyBridge Compass Pro `RemoteControlServer`):
//! - TCP: 5901 (by default)
//! - Frame: u32 length (big-endian) + JSON(RemoteMessage)
//! - RemoteMessage.payload is base64 of inner JSON bytes (Swift `Data` JSON encoding)

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_FRAME_BYTES: usize = 32_000_000;

mod serde_base64 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::Deserialize;

    pub fn serialize<S>(bytes: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let encoded = STANDARD.encode(bytes);
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Error)]
/// Errors reported by the Apple-compatible remote-control client.
pub enum MacRemoteControlError {
    /// An underlying TCP read or write failed.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// A wire message or its nested payload was not valid JSON.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// The peer closed the connection before a complete frame arrived.
    #[error("connection closed")]
    ConnectionClosed,
    /// A frame declared an empty or over-limit payload length.
    #[error("invalid frame length: {0}")]
    InvalidFrameLength(usize),
    /// A screen-data read received a different remote-message type.
    #[error("unexpected remote message type: {0}")]
    UnexpectedMessageType(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Discriminator for messages on the Apple-compatible remote-control wire.
pub enum RemoteMessageType {
    /// Encoded screen image and associated dimensions.
    ScreenData,
    /// Pointer movement or button input.
    MouseEvent,
    /// Keyboard input.
    KeyboardEvent,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Length-prefixed outer message exchanged with the macOS remote-control peer.
pub struct RemoteMessage {
    /// Kind of nested payload carried by this message.
    #[serde(rename = "type")]
    pub message_type: RemoteMessageType,
    /// JSON-encoded nested payload, represented as base64 in the outer JSON object.
    #[serde(with = "serde_base64")]
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for RemoteMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteMessage")
            .field("message_type", &self.message_type)
            .field("payload_bytes", &self.payload.len())
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// One encoded screen frame received from a macOS remote-control server.
pub struct ScreenData {
    /// Frame width in pixels.
    pub width: i32,
    /// Frame height in pixels.
    pub height: i32,
    /// Encoded image bytes, represented as base64 in JSON.
    #[serde(with = "serde_base64")]
    pub image_data: Vec<u8>,
    /// Sender-provided frame timestamp.
    pub timestamp: f64,
    /// Image format identifier, such as `jpeg`, when supplied by the sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Whether this frame decodes without any earlier frame.
    ///
    /// Every JPEG frame is self-contained, so this compatibility server always
    /// sets it. A receiver that gates on sync frames needs the flag to start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_sync_frame: Option<bool>,
    /// Monotonic sender frame counter, so a receiver can detect drops.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<u64>,
}

impl std::fmt::Debug for ScreenData {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScreenData")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("image_bytes", &self.image_data.len())
            .field("timestamp", &self.timestamp)
            .field("format", &self.format)
            .field("is_sync_frame", &self.is_sync_frame)
            .field("sequence_number", &self.sequence_number)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Pointer event sent to a macOS remote-control server.
pub struct RemoteMouseEvent {
    /// Wire event name, such as a move, button, or scroll event.
    pub r#type: String,
    /// Horizontal pointer coordinate in the sender's coordinate space.
    pub x: f64,
    /// Vertical pointer coordinate in the sender's coordinate space.
    pub y: f64,
    /// Sender-provided event timestamp.
    pub timestamp: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Keyboard event sent to a macOS remote-control server.
pub struct RemoteKeyboardEvent {
    /// Wire event name identifying key press or release.
    pub r#type: String,
    /// macOS-compatible numeric key code.
    pub key_code: i32,
    /// Sender-provided event timestamp.
    pub timestamp: f64,
}

/// TCP client for the Apple-compatible length-prefixed remote-control protocol.
pub struct MacRemoteControlClient {
    stream: TcpStream,
}

impl MacRemoteControlClient {
    /// Connects to a remote-control endpoint and enables low-latency TCP writes.
    pub async fn connect(addr: SocketAddr) -> Result<Self, MacRemoteControlError> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(Self { stream })
    }

    /// Consumes the client and returns its connected TCP stream.
    pub fn into_inner(self) -> TcpStream {
        self.stream
    }

    /// Reads and decodes one length-prefixed outer remote-control message.
    pub async fn read_message(&mut self) -> Result<RemoteMessage, MacRemoteControlError> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return Err(MacRemoteControlError::InvalidFrameLength(len));
        }
        if len > MAX_FRAME_BYTES {
            return Err(MacRemoteControlError::InvalidFrameLength(len));
        }

        let mut payload = vec![0u8; len];
        match self.stream.read_exact(&mut payload).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(MacRemoteControlError::ConnectionClosed);
            }
            Err(err) => return Err(err.into()),
        }

        Ok(serde_json::from_slice(&payload)?)
    }

    /// Reads the next message and decodes its payload as screen data.
    pub async fn read_next_screen_data(&mut self) -> Result<ScreenData, MacRemoteControlError> {
        let msg = self.read_message().await?;
        match msg.message_type {
            RemoteMessageType::ScreenData => {
                let screen: ScreenData = serde_json::from_slice(&msg.payload)?;
                Ok(screen)
            }
            other => Err(MacRemoteControlError::UnexpectedMessageType(format!(
                "{other:?}"
            ))),
        }
    }

    /// Encodes and sends one pointer event.
    pub async fn send_mouse_event(
        &mut self,
        event: &RemoteMouseEvent,
    ) -> Result<(), MacRemoteControlError> {
        let event_bytes = serde_json::to_vec(event)?;
        let msg = RemoteMessage {
            message_type: RemoteMessageType::MouseEvent,
            payload: event_bytes,
        };
        self.send_message(&msg).await
    }

    /// Encodes and sends one keyboard event.
    pub async fn send_keyboard_event(
        &mut self,
        event: &RemoteKeyboardEvent,
    ) -> Result<(), MacRemoteControlError> {
        let event_bytes = serde_json::to_vec(event)?;
        let msg = RemoteMessage {
            message_type: RemoteMessageType::KeyboardEvent,
            payload: event_bytes,
        };
        self.send_message(&msg).await
    }

    /// Serializes and sends one outer remote-control message.
    pub async fn send_message(&mut self, msg: &RemoteMessage) -> Result<(), MacRemoteControlError> {
        let json = serde_json::to_vec(msg)?;
        self.send_raw_frame(&json).await
    }

    /// Sends an already serialized payload as one length-prefixed frame.
    pub async fn send_raw_frame(&mut self, payload: &[u8]) -> Result<(), MacRemoteControlError> {
        if payload.is_empty() {
            return Err(MacRemoteControlError::InvalidFrameLength(0));
        }
        let len = payload.len();
        if len > MAX_FRAME_BYTES {
            return Err(MacRemoteControlError::InvalidFrameLength(len));
        }

        let mut header = (len as u32).to_be_bytes().to_vec();
        header.extend_from_slice(payload);
        self.stream.write_all(&header).await?;
        self.stream.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_media_debug_redacts_payload_bytes() {
        let outer_sentinel = b"remote-message-private-payload".to_vec();
        let outer = RemoteMessage {
            message_type: RemoteMessageType::ScreenData,
            payload: outer_sentinel.clone(),
        };
        let outer_debug = format!("{outer:?}");
        assert!(!outer_debug.contains(std::str::from_utf8(&outer_sentinel).unwrap()));
        assert!(outer_debug.contains("payload_bytes: 30"));

        let image_sentinel = b"remote-screen-private-image".to_vec();
        let screen = ScreenData {
            width: 1,
            height: 1,
            image_data: image_sentinel.clone(),
            timestamp: 1.0,
            format: Some("jpeg".to_string()),
            is_sync_frame: Some(true),
            sequence_number: Some(3),
        };
        let screen_debug = format!("{screen:?}");
        assert!(!screen_debug.contains(std::str::from_utf8(&image_sentinel).unwrap()));
        assert!(screen_debug.contains("image_bytes: 27"));
    }

    #[test]
    fn remote_message_payload_is_base64_in_json() {
        let msg = RemoteMessage {
            message_type: RemoteMessageType::MouseEvent,
            payload: vec![0x01, 0x02, 0x03],
        };
        let json = serde_json::to_string(&msg).expect("json");
        assert!(json.contains("\"payload\":\"AQID\""));
        assert!(json.contains("\"type\":\"mouseEvent\""));
    }

    #[test]
    fn screen_data_payload_roundtrip() {
        let screen = ScreenData {
            width: 10,
            height: 20,
            image_data: vec![0xFF, 0xD8, 0xFF],
            timestamp: 1.0,
            format: Some("jpeg".to_string()),
            is_sync_frame: Some(true),
            sequence_number: Some(5),
        };
        let inner = serde_json::to_vec(&screen).expect("inner json");
        let msg = RemoteMessage {
            message_type: RemoteMessageType::ScreenData,
            payload: inner,
        };

        let outer = serde_json::to_vec(&msg).expect("outer json");
        let decoded: RemoteMessage = serde_json::from_slice(&outer).expect("decode outer");
        assert_eq!(decoded.message_type, RemoteMessageType::ScreenData);

        let decoded_screen: ScreenData =
            serde_json::from_slice(&decoded.payload).expect("decode inner");
        assert_eq!(decoded_screen.width, 10);
        assert_eq!(decoded_screen.height, 20);
        assert_eq!(decoded_screen.format.as_deref(), Some("jpeg"));
        assert_eq!(decoded_screen.image_data, vec![0xFF, 0xD8, 0xFF]);
    }
}
