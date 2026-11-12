use serde::{Deserialize, Serialize};

/// Remote desktop/control message wrapper (JSON).
///
/// Mirrors the macOS/iOS "RemoteMessageWire" shape:
/// - `type` string enum
/// - `payload` is `Data` (base64 in JSON)
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteMessageWire {
    /// Payload discriminator matching Apple's camel-case message names.
    #[serde(rename = "type")]
    pub msg_type: RemoteMessageTypeWire,
    /// Canonical base64-decoded message-specific payload.
    #[serde(with = "super::serde_bytes_flex::bytes")]
    pub payload: Vec<u8>,
}

impl std::fmt::Debug for RemoteMessageWire {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteMessageWire")
            .field("msg_type", &self.msg_type)
            .field("payload_bytes", &self.payload.len())
            .finish()
    }
}

/// Remote-control payload discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RemoteMessageTypeWire {
    /// Encoded screen-frame payload.
    ScreenData,
    /// Pointer input payload.
    MouseEvent,
    /// Keyboard input payload.
    KeyboardEvent,
    /// Clipboard synchronization payload.
    Clipboard,
    /// Stream capability or configuration payload.
    StreamConfiguration,
    /// Acknowledgement of an accepted stream configuration.
    ///
    /// Apple's sender waits for this before it starts, or restarts, a stream.
    /// Without the variant the whole envelope fails to decode, taking the rest
    /// of the control channel with it.
    StreamConfigurationAck,
    /// Receiver damage-region feedback.
    DamageReport,
    /// Cursor image or position update.
    CursorUpdate,
    /// Auxiliary overlay update.
    OverlayUpdate,
}

/// Encoded screen frame and its presentation metadata.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScreenDataWire {
    /// Frame width in pixels.
    pub width: i32,
    /// Frame height in pixels.
    pub height: i32,
    /// Encoded image or video bytes.
    #[serde(with = "super::serde_bytes_flex::bytes")]
    pub image_data: Vec<u8>,
    /// Sender presentation timestamp in seconds.
    pub timestamp: f64,
    /// Optional negotiated encoding identifier.
    ///
    /// Absent rather than `null` when unset, matching Swift's `encodeIfPresent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Whether this frame can be decoded without any earlier frame.
    ///
    /// Apple's `MacWebRTCScreenFrameWorker` sets this on every frame it emits.
    /// Because [`ScreenDataWire`] denies unknown fields, omitting it here made
    /// every populated Apple frame fail to decode, which is the shape of an
    /// interop run that ends with zero decoded frames.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_sync_frame: Option<bool>,
    /// Monotonic sender frame counter, used to detect drops and reordering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence_number: Option<u64>,
}

impl std::fmt::Debug for ScreenDataWire {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScreenDataWire")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("image_bytes", &self.image_data.len())
            .field("timestamp", &self.timestamp)
            .field("is_sync_frame", &self.is_sync_frame)
            .field("sequence_number", &self.sequence_number)
            .finish_non_exhaustive()
    }
}

/// Pointer event kind used by the Apple wire schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MouseEventTypeWire {
    /// Primary button press.
    LeftMouseDown,
    /// Primary button release.
    LeftMouseUp,
    /// Secondary button press.
    RightMouseDown,
    /// Secondary button release.
    RightMouseUp,
    /// Absolute pointer movement.
    MouseMoved,
    /// Upward scroll step.
    ScrollUp,
    /// Downward scroll step.
    ScrollDown,
}

/// Absolute pointer event normalized to the remote display.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MouseEventWire {
    /// Pointer event discriminator.
    #[serde(rename = "type")]
    pub event_type: MouseEventTypeWire,
    /// Normalized horizontal coordinate.
    pub x: f64,
    /// Normalized vertical coordinate.
    pub y: f64,
    /// Sender event timestamp in seconds.
    pub timestamp: f64,
}

/// Keyboard transition kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyboardEventTypeWire {
    /// Key press transition.
    KeyDown,
    /// Key release transition.
    KeyUp,
}

/// Key transition with an explicit namespace once canonical keyboard support is negotiated.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyboardEventWire {
    /// Keyboard transition discriminator.
    #[serde(rename = "type")]
    pub event_type: KeyboardEventTypeWire,
    /// Native Apple code for legacy peers, or a usage in the negotiated namespace.
    pub key_code: i32,
    /// Absence denotes the legacy Apple virtual-key contract, never a Linux code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_code_namespace: Option<String>,
    /// Sender event timestamp in seconds.
    pub timestamp: f64,
}

/// Keyboard admission failures occur before the platform input handler is called.
#[derive(Debug, thiserror::Error)]
pub enum KeyboardWireError {
    /// Both configuration and event must identify the supported namespace.
    #[error("canonical keyboard namespace was not negotiated")]
    UnnegotiatedNamespace,
    /// The event timestamp is not finite.
    #[error("invalid keyboard event timestamp")]
    InvalidTimestamp,
    /// The signed integer is outside the HID usage space.
    #[error("keyboard usage is outside the wire range")]
    InvalidCode,
    /// The key has no shared physical mapping.
    #[error(transparent)]
    UnsupportedKey(#[from] crate::remote::keyboard::UnsupportedHidKey),
}

impl KeyboardEventWire {
    /// Decode only the namespace accepted by this exact stream transaction.
    pub fn physical_key(
        &self,
        negotiated_namespace: Option<&str>,
    ) -> Result<crate::remote::keyboard::HidKey, KeyboardWireError> {
        use crate::remote::keyboard::{HidKey, KEYBOARD_NAMESPACE};
        if negotiated_namespace != Some(KEYBOARD_NAMESPACE)
            || self.key_code_namespace.as_deref() != Some(KEYBOARD_NAMESPACE)
        {
            return Err(KeyboardWireError::UnnegotiatedNamespace);
        }
        if !self.timestamp.is_finite() {
            return Err(KeyboardWireError::InvalidTimestamp);
        }
        let usage = u16::try_from(self.key_code).map_err(|_| KeyboardWireError::InvalidCode)?;
        Ok(HidKey::try_from(usage)?)
    }

    /// Encode an admitted physical key. The caller must hold negotiated input authority.
    pub fn physical(
        key: crate::remote::keyboard::HidKey,
        event_type: KeyboardEventTypeWire,
        timestamp: f64,
    ) -> Result<Self, KeyboardWireError> {
        if !timestamp.is_finite() {
            return Err(KeyboardWireError::InvalidTimestamp);
        }
        Ok(Self {
            event_type,
            key_code: i32::from(key.usage()),
            key_code_namespace: Some(crate::remote::keyboard::KEYBOARD_NAMESPACE.to_string()),
            timestamp,
        })
    }
}

/// Clipboard bytes on the authenticated remote-control lane.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RemoteClipboardWire {
    /// Exact supported MIME type; no external references are followed.
    pub mime_type: String,
    /// Bounded raw clipboard bytes, represented as canonical base64 on the wire.
    #[serde(with = "clipboard_data")]
    pub data: Vec<u8>,
    /// Unix timestamp, not used as authority or a replay counter.
    pub sent_at: f64,
}
/// Shared Apple clipboard payload limit.
pub const MAX_CLIPBOARD_BYTES: usize = 8 * 1024 * 1024;
impl RemoteClipboardWire {
    /// Validate before touching the native clipboard. Images also require bounded
    /// decoding in the UI process before application.
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.sent_at.is_finite() || self.data.len() > MAX_CLIPBOARD_BYTES {
            return Err("clipboard payload exceeds its limit or has an invalid timestamp");
        }
        match self.mime_type.as_str() {
            "text/plain" | "text/plain;charset=utf-8" | "text/uri-list" => {
                std::str::from_utf8(&self.data).map_err(|_| "clipboard text is not UTF-8")?;
                if self.data.contains(&0) {
                    return Err("clipboard text contains a NUL byte");
                }
            }
            "image/png" | "image/jpeg" | "image/tiff" if !self.data.is_empty() => {}
            _ => return Err("unsupported clipboard MIME type"),
        }
        Ok(())
    }
    /// Canonical text MIME for echo detection across the Apple and GTK backends.
    pub fn canonical_mime(&self) -> &str {
        if self.mime_type.starts_with("text/") {
            "text/plain"
        } else {
            &self.mime_type
        }
    }
}
impl std::fmt::Debug for RemoteClipboardWire {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteClipboardWire")
            .field("bytes", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// Decode the AppMessage clipboard variant with the same strict limit as the
/// remote-control clipboard envelope. Diagnostic errors never echo content.
pub fn decode_clipboard_base64(encoded: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let base64 = base64::engine::general_purpose::STANDARD;
    if encoded.len() > MAX_CLIPBOARD_BYTES.div_ceil(3) * 4 {
        return Err("clipboard exceeds its encoded limit".into());
    }
    let data = base64
        .decode(encoded)
        .map_err(|_| "invalid clipboard base64")?;
    if data.len() > MAX_CLIPBOARD_BYTES || base64.encode(&data) != encoded {
        return Err("clipboard is oversized or not canonical base64".into());
    }
    Ok(data)
}
mod clipboard_data {
    use super::*;
    use base64::Engine;
    pub fn serialize<S: serde::Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        if bytes.len() > MAX_CLIPBOARD_BYTES {
            return Err(serde::ser::Error::custom("clipboard exceeds its limit"));
        }
        serializer.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(deserializer)?;
        decode_clipboard_base64(&encoded).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboard_requires_the_exact_negotiated_namespace() {
        use crate::remote::keyboard::{HidKey, KEYBOARD_NAMESPACE};
        let event = KeyboardEventWire::physical(
            HidKey::try_from(4).unwrap(),
            KeyboardEventTypeWire::KeyDown,
            1234.5,
        )
        .unwrap();
        assert_eq!(
            event
                .physical_key(Some(KEYBOARD_NAMESPACE))
                .unwrap()
                .evdev_code(),
            30
        );
        assert!(event.physical_key(None).is_err());
        assert!(event.physical_key(Some("native-mac")).is_err());
        let legacy: KeyboardEventWire =
            serde_json::from_str(r#"{"type":"keyDown","keyCode":0,"timestamp":1234.5}"#).unwrap();
        assert!(legacy.physical_key(Some(KEYBOARD_NAMESPACE)).is_err());
        for code in [-1, 0, 65536, i32::MAX] {
            let mut invalid = event.clone();
            invalid.key_code = code;
            assert!(invalid.physical_key(Some(KEYBOARD_NAMESPACE)).is_err());
        }
        let mut invalid = event;
        invalid.timestamp = f64::NAN;
        assert!(invalid.physical_key(Some(KEYBOARD_NAMESPACE)).is_err());
    }

    #[test]
    fn remote_payload_serializes_as_base64_string() {
        let msg = RemoteMessageWire {
            msg_type: RemoteMessageTypeWire::MouseEvent,
            payload: vec![0x01, 0x02, 0x03],
        };
        let json = serde_json::to_string(&msg).expect("json");
        assert!(json.contains("\"payload\":\"AQID\""));
        assert!(json.contains("\"type\":\"mouseEvent\""));
    }

    #[test]
    fn remote_payload_deserializes_from_array_or_base64() {
        let array_json = r#"{"type":"mouseEvent","payload":[1,2,3]}"#;
        let msg: RemoteMessageWire = serde_json::from_str(array_json).expect("array decode");
        assert_eq!(msg.payload, vec![1, 2, 3]);

        let b64_json = r#"{"type":"mouseEvent","payload":"AQID"}"#;
        let msg: RemoteMessageWire = serde_json::from_str(b64_json).expect("b64 decode");
        assert_eq!(msg.payload, vec![1, 2, 3]);
    }

    #[test]
    fn remote_payload_accepts_extended_apple_message_types() {
        for raw in [
            r#"{"type":"clipboard","payload":"AQID"}"#,
            r#"{"type":"streamConfiguration","payload":"AQID"}"#,
            r#"{"type":"streamConfigurationAck","payload":"AQID"}"#,
            r#"{"type":"damageReport","payload":"AQID"}"#,
            r#"{"type":"cursorUpdate","payload":"AQID"}"#,
            r#"{"type":"overlayUpdate","payload":"AQID"}"#,
        ] {
            let msg: RemoteMessageWire = serde_json::from_str(raw).expect("decode");
            assert_eq!(msg.payload, vec![1, 2, 3]);
        }
    }

    #[test]
    fn screen_data_image_data_is_base64() {
        let sd = ScreenDataWire {
            width: 10,
            height: 20,
            image_data: vec![0xFF, 0xD8, 0xFF],
            timestamp: 1.0,
            format: Some("jpeg".to_string()),
            is_sync_frame: Some(true),
            sequence_number: Some(7),
        };
        let json = serde_json::to_string(&sd).expect("json");
        assert!(json.contains("\"imageData\":\"/9j/\""));
    }

    #[test]
    fn media_debug_reports_lengths_without_payload_content() {
        let remote = RemoteMessageWire {
            msg_type: RemoteMessageTypeWire::Clipboard,
            payload: b"remote-payload-sentinel".to_vec(),
        };
        let remote_debug = format!("{remote:?}");
        assert!(remote_debug.contains("payload_bytes: 23"));
        assert!(!remote_debug.contains("remote-payload-sentinel"));

        let screen = ScreenDataWire {
            width: 10,
            height: 20,
            image_data: b"screen-image-sentinel".to_vec(),
            timestamp: 1.0,
            format: Some("private-codec-sentinel".to_string()),
            is_sync_frame: None,
            sequence_number: None,
        };
        let screen_debug = format!("{screen:?}");
        assert!(screen_debug.contains("image_bytes: 21"));
        assert!(!screen_debug.contains("screen-image-sentinel"));
        assert!(!screen_debug.contains("private-codec-sentinel"));
    }

    /// Captured by encoding the Apple `ScreenDataWire` with `JSONEncoder`.
    ///
    /// Swift synthesises `encodeIfPresent` for optional properties, so a frame
    /// with a sync flag and a sequence number carries both keys, and a frame
    /// without them omits the keys entirely rather than sending `null`.
    const APPLE_POPULATED_SCREEN_DATA: &str = concat!(
        r#"{"format":"h264","height":1080,"imageData":"\/9j\/","isSyncFrame":true,"#,
        r#""sequenceNumber":42,"timestamp":12.5,"width":1920}"#,
    );

    const APPLE_SPARSE_SCREEN_DATA: &str =
        r#"{"height":480,"imageData":"AQID","timestamp":0.25,"width":640}"#;

    #[test]
    fn an_apple_populated_screen_frame_decodes() {
        let screen: ScreenDataWire =
            serde_json::from_str(APPLE_POPULATED_SCREEN_DATA).expect("apple frame must decode");

        assert_eq!(screen.width, 1920);
        assert_eq!(screen.height, 1080);
        assert_eq!(screen.image_data, vec![0xFF, 0xD8, 0xFF]);
        assert_eq!(screen.timestamp, 12.5);
        assert_eq!(screen.format.as_deref(), Some("h264"));
        assert_eq!(screen.is_sync_frame, Some(true));
        assert_eq!(screen.sequence_number, Some(42));
    }

    #[test]
    fn an_apple_sparse_screen_frame_decodes() {
        let screen: ScreenDataWire =
            serde_json::from_str(APPLE_SPARSE_SCREEN_DATA).expect("apple frame must decode");

        assert_eq!(screen.width, 640);
        assert_eq!(screen.format, None);
        assert_eq!(screen.is_sync_frame, None);
        assert_eq!(screen.sequence_number, None);
    }

    #[test]
    fn absent_optional_fields_are_not_serialized() {
        // Matching Swift's `encodeIfPresent` keeps a peer that also denies
        // unknown fields from rejecting our frames for the mirror-image reason.
        let screen = ScreenDataWire {
            width: 640,
            height: 480,
            image_data: vec![1, 2, 3],
            timestamp: 0.25,
            format: None,
            is_sync_frame: None,
            sequence_number: None,
        };
        let json = serde_json::to_string(&screen).expect("json");

        assert!(!json.contains("isSyncFrame"), "{json}");
        assert!(!json.contains("sequenceNumber"), "{json}");
        assert!(!json.contains("format"), "{json}");
    }

    #[test]
    fn the_stream_configuration_ack_envelope_round_trips() {
        let raw = r#"{"payload":"AQID","type":"streamConfigurationAck"}"#;
        let message: RemoteMessageWire = serde_json::from_str(raw).expect("ack must decode");

        assert_eq!(
            message.msg_type,
            RemoteMessageTypeWire::StreamConfigurationAck
        );
        assert_eq!(message.payload, vec![1, 2, 3]);

        let encoded = serde_json::to_string(&message).expect("json");
        assert!(
            encoded.contains(r#""type":"streamConfigurationAck""#),
            "{encoded}"
        );
    }

    #[test]
    fn security_sensitive_remote_wires_reject_unknown_fields() {
        for raw in [
            r#"{"type":"mouseEvent","payload":"AQID","extra":true}"#,
            r#"{"width":10,"height":20,"imageData":"AQID","timestamp":1.0,"format":"jpeg","extra":true}"#,
            r#"{"type":"mouseMoved","x":1.0,"y":2.0,"timestamp":3.0,"extra":true}"#,
            r#"{"type":"keyDown","keyCode":42,"timestamp":3.0,"extra":true}"#,
        ] {
            assert!(serde_json::from_str::<serde_json::Value>(raw).is_ok());
        }

        assert!(
            serde_json::from_str::<RemoteMessageWire>(
                r#"{"type":"mouseEvent","payload":"AQID","extra":true}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ScreenDataWire>(
                r#"{"width":10,"height":20,"imageData":"AQID","timestamp":1.0,"format":"jpeg","extra":true}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<MouseEventWire>(
                r#"{"type":"mouseMoved","x":1.0,"y":2.0,"timestamp":3.0,"extra":true}"#,
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<KeyboardEventWire>(
                r#"{"type":"keyDown","keyCode":42,"timestamp":3.0,"extra":true}"#,
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod clipboard_tests {
    use super::*;
    #[test]
    fn unicode_empty_text_and_canonical_bytes_round_trip_without_content_in_debug() {
        for text in ["", "SkyBridge 跨平台剪贴板 🧭\n第二行"] {
            let wire = RemoteClipboardWire {
                mime_type: "text/plain;charset=utf-8".into(),
                data: text.as_bytes().to_vec(),
                sent_at: 123.0,
            };
            wire.validate().unwrap();
            let decoded: RemoteClipboardWire =
                serde_json::from_slice(&serde_json::to_vec(&wire).unwrap()).unwrap();
            assert_eq!(wire, decoded);
            assert_eq!(decoded.canonical_mime(), "text/plain");
            assert!(!format!("{wire:?}").contains("跨平台"));
        }
    }
    #[test]
    fn malformed_or_oversized_clipboards_are_rejected_before_native_application() {
        let mut wire = RemoteClipboardWire {
            mime_type: "text/plain".into(),
            data: vec![0xff],
            sent_at: 1.0,
        };
        assert!(wire.validate().is_err());
        wire.data = vec![0];
        assert!(wire.validate().is_err());
        wire.data = vec![b'a'; MAX_CLIPBOARD_BYTES + 1];
        assert!(wire.validate().is_err());
        assert!(serde_json::to_vec(&wire).is_err());
        wire.data.clear();
        wire.mime_type = "application/x-shellscript".into();
        assert!(wire.validate().is_err());
        assert!(decode_clipboard_base64("YQ").is_err());
        assert!(decode_clipboard_base64("YR==").is_err());
        assert!(
            serde_json::from_str::<RemoteClipboardWire>(
                r#"{"mimeType":"text/plain","data":[65],"sentAt":1}"#
            )
            .is_err()
        );
    }
}
