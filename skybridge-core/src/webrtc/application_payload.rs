//! JSON routing constrained by the authenticated SBWC subsystem.
use super::{
    AppSecurePacketType, CrossNetworkFileTransferMessage, RemoteMessageTypeWire, RemoteMessageWire,
};
use crate::p2p::AppMessage;

/// A parsed payload whose schema matches its authenticated subsystem.
pub enum DecodedApplicationPayload {
    /// Session control, identity exchange or liveness.
    Control(AppMessage),
    /// File-transfer transaction message.
    FileTransfer(CrossNetworkFileTransferMessage),
    /// Remote video or control message.
    Remote(RemoteMessageWire),
    /// Video frame, decoded from Apple's binary or legacy JSON wire.
    Screen(super::ScreenDataWire),
}

/// Failure to bind a payload schema to its authenticated subsystem.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApplicationPayloadError {
    /// JSON did not match the admitted subsystem's wire schema.
    #[error("malformed authenticated application payload")]
    Malformed,
    /// Remote message kind and authenticated subsystem disagree.
    #[error("authenticated packet type does not match the remote message kind")]
    PacketTypeMismatch,
    /// This router has no admitted audio handler.
    #[error("authenticated audio requires an active negotiated audio receiver")]
    AudioReceiverRequired,
    /// Invalid binary screen data; this cannot fall back to JSON parsing.
    #[error(transparent)]
    ScreenFrame(#[from] super::ScreenFrameWireError),
}

impl RemoteMessageWire {
    /// SBWC subsystem required by this remote-message kind.
    pub fn app_secure_packet_type(&self) -> AppSecurePacketType {
        match self.msg_type {
            RemoteMessageTypeWire::ScreenData => AppSecurePacketType::RemoteDesktop,
            _ => AppSecurePacketType::RemoteControl,
        }
    }
}

// Only fixed protocol labels may enter diagnostics. Serde error text can contain
// peer-supplied values, including clipboard contents or identity material.
fn control_message_diagnostic_kind(bytes: &[u8]) -> &'static str {
    const KINDS: &[&str] = &[
        "clipboard",
        "textMessage",
        "textMessageReceipt",
        "pairingIdentityExchange",
        "kemRefreshRequest",
        "signedKEMRefresh",
        "kemRefreshFailure",
        "protocolIdentityBindingRequest",
        "signedProtocolIdentityBinding",
        "protocolIdentityBindingConfirm",
        "signedProtocolIdentityBindingFinalAck",
        "usbPeerDiscoveryRequest",
        "usbPeerDiscoveryResponse",
        "handshakeConfigurationRequest",
        "handshakeConfigurationResponse",
        "heartbeat",
        "authenticatedRouteBinding",
        "peerDisconnecting",
        "ping",
        "pong",
    ];
    let Ok(serde_json::Value::Object(envelope)) = serde_json::from_slice(bytes) else {
        return "invalid-envelope";
    };
    if envelope.len() != 1 {
        return "invalid-envelope";
    }
    KINDS
        .iter()
        .copied()
        .find(|kind| envelope.contains_key(*kind))
        .unwrap_or("unknown-message")
}

/// Parse only the schema admitted by the authenticated packet type.
///
/// Authentication and replay admission must run before this function. It never
/// guesses another subsystem after a parse failure and never echoes payload data.
pub fn decode_application_payload(
    packet_type: AppSecurePacketType,
    bytes: &[u8],
) -> Result<DecodedApplicationPayload, ApplicationPayloadError> {
    match packet_type {
        AppSecurePacketType::AppControl => serde_json::from_slice(bytes)
            .map(DecodedApplicationPayload::Control)
            .map_err(|error| {
                tracing::warn!(
                    packet_type = ?packet_type,
                    message_kind = control_message_diagnostic_kind(bytes),
                    category = ?error.classify(),
                    payload_bytes = bytes.len(),
                    "Authenticated control payload rejected by its schema"
                );
                ApplicationPayloadError::Malformed
            }),
        AppSecurePacketType::FileTransfer => serde_json::from_slice(bytes)
            .map(DecodedApplicationPayload::FileTransfer)
            .map_err(|_| ApplicationPayloadError::Malformed),
        AppSecurePacketType::RemoteControl | AppSecurePacketType::RemoteDesktop => {
            if packet_type == AppSecurePacketType::RemoteDesktop && bytes.starts_with(b"SBRF") {
                return super::decode_binary_screen_frame(bytes)
                    .map(DecodedApplicationPayload::Screen)
                    .map_err(ApplicationPayloadError::from);
            }
            let message: RemoteMessageWire =
                serde_json::from_slice(bytes).map_err(|_| ApplicationPayloadError::Malformed)?;
            if message.app_secure_packet_type() != packet_type {
                return Err(ApplicationPayloadError::PacketTypeMismatch);
            }
            if message.msg_type == RemoteMessageTypeWire::ScreenData {
                serde_json::from_slice(&message.payload)
                    .map(DecodedApplicationPayload::Screen)
                    .map_err(|_| ApplicationPayloadError::Malformed)
            } else {
                Ok(DecodedApplicationPayload::Remote(message))
            }
        }
        AppSecurePacketType::RemoteDesktopAudio => {
            Err(ApplicationPayloadError::AudioReceiverRequired)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_control_diagnostics_never_echo_peer_values() {
        assert_eq!(
            control_message_diagnostic_kind(br#"{"authenticatedRouteBinding":{"nonce":"secret"}}"#),
            "authenticatedRouteBinding"
        );
        for bytes in [
            br#"{"secret-clipboard-text":{"data":"secret"}}"#.as_slice(),
            br#"{"ping":{},"secret-key":{}}"#,
            br#"["secret"]"#,
            br#"{"ping":"secret""#,
        ] {
            let kind = control_message_diagnostic_kind(bytes);
            assert!(matches!(kind, "unknown-message" | "invalid-envelope"));
        }
    }

    #[test]
    fn authenticated_packet_type_cannot_be_reinterpreted_by_json_shape() {
        let control =
            serde_json::to_vec(&AppMessage::Ping(crate::p2p::PingPayload { id: 7 })).unwrap();
        assert!(matches!(
            decode_application_payload(AppSecurePacketType::AppControl, &control),
            Ok(DecodedApplicationPayload::Control(AppMessage::Ping(_)))
        ));
        assert!(decode_application_payload(AppSecurePacketType::FileTransfer, &control).is_err());
        let file = serde_json::to_vec(&CrossNetworkFileTransferMessage::new(
            super::super::CrossNetworkFileTransferOp::CompleteAck,
            "transfer".to_owned(),
        ))
        .unwrap();
        assert!(matches!(
            decode_application_payload(AppSecurePacketType::FileTransfer, &file),
            Ok(DecodedApplicationPayload::FileTransfer(_))
        ));
        assert!(decode_application_payload(AppSecurePacketType::AppControl, &file).is_err());
        let screen = serde_json::to_vec(&RemoteMessageWire {
            msg_type: RemoteMessageTypeWire::ScreenData,
            payload: serde_json::to_vec(&super::super::ScreenDataWire {
                width: 1,
                height: 1,
                image_data: vec![1, 2, 3, 255],
                timestamp: 1.0,
                format: Some("bgra".to_owned()),
                is_sync_frame: Some(true),
                sequence_number: Some(1),
            })
            .unwrap(),
        })
        .unwrap();
        assert!(matches!(
            decode_application_payload(AppSecurePacketType::RemoteDesktop, &screen),
            Ok(DecodedApplicationPayload::Screen(_))
        ));
        assert!(matches!(
            decode_application_payload(AppSecurePacketType::RemoteControl, &screen),
            Err(ApplicationPayloadError::PacketTypeMismatch)
        ));
        assert!(
            decode_application_payload(AppSecurePacketType::RemoteDesktopAudio, &control).is_err()
        );
    }
    #[test]
    fn apple_binary_video_is_admitted_only_by_its_authenticated_lane() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/apple-screen-frame-wire.json"
        ))
        .unwrap();
        let bytes = hex::decode(vectors["frames"][1]["hex"].as_str().unwrap()).unwrap();
        assert!(
            matches!(decode_application_payload(AppSecurePacketType::RemoteDesktop, &bytes),
            Ok(DecodedApplicationPayload::Screen(frame)) if frame.width == 3 && frame.height == 2)
        );
        for packet_type in [
            AppSecurePacketType::AppControl,
            AppSecurePacketType::FileTransfer,
            AppSecurePacketType::RemoteControl,
        ] {
            assert!(decode_application_payload(packet_type, &bytes).is_err());
        }
        assert!(matches!(
            decode_application_payload(AppSecurePacketType::RemoteDesktop, &bytes[..8]),
            Err(ApplicationPayloadError::ScreenFrame(_))
        ));
    }
}
