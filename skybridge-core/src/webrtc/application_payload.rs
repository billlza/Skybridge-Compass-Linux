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
            .map_err(|_| ApplicationPayloadError::Malformed),
        AppSecurePacketType::FileTransfer => serde_json::from_slice(bytes)
            .map(DecodedApplicationPayload::FileTransfer)
            .map_err(|_| ApplicationPayloadError::Malformed),
        AppSecurePacketType::RemoteControl | AppSecurePacketType::RemoteDesktop => {
            let message: RemoteMessageWire =
                serde_json::from_slice(bytes).map_err(|_| ApplicationPayloadError::Malformed)?;
            if message.app_secure_packet_type() != packet_type {
                return Err(ApplicationPayloadError::PacketTypeMismatch);
            }
            Ok(DecodedApplicationPayload::Remote(message))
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
            payload: vec![1, 2, 3],
        })
        .unwrap();
        assert!(matches!(
            decode_application_payload(AppSecurePacketType::RemoteDesktop, &screen),
            Ok(DecodedApplicationPayload::Remote(_))
        ));
        assert!(matches!(
            decode_application_payload(AppSecurePacketType::RemoteControl, &screen),
            Err(ApplicationPayloadError::PacketTypeMismatch)
        ));
        assert!(
            decode_application_payload(AppSecurePacketType::RemoteDesktopAudio, &control).is_err()
        );
    }
}
