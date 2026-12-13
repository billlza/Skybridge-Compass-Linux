//! A paired LAN desktop owns one direct media epoch. The control socket
//! supplies both addresses, roles and secrets. Only the peer's receive port
//! comes from the accepted audio request.
use super::PairedDesktop;
use crate::{
    media::{AudioMode, AudioSessionRuntime, MediaEndpointRole, MediaKeyMaterial},
    p2p::{HandshakeRole, P2PError},
};

impl PairedDesktop {
    pub(super) fn claim_audio(
        &mut self,
        expected: HandshakeRole,
    ) -> Result<MediaKeyMaterial, P2PError> {
        self.require_current()?;
        if self.keys.role() != expected || self.audio_claimed {
            return Err(P2PError::TrustPolicyViolation(
                "desktop audio requires the original role and a fresh desktop handshake".into(),
            ));
        }
        self.audio_claimed = true;
        let role = match expected {
            HandshakeRole::Initiator => MediaEndpointRole::Initiator,
            HandshakeRole::Responder => MediaEndpointRole::Responder,
        };
        // Initial SBMA epoch zero is independent of the control channel's epoch.
        Ok(MediaKeyMaterial::derive(
            &self.keys.send_control_key,
            &self.keys.recv_control_key,
            &self.keys.session_id(),
            self.keys.transcript_hash(),
            0,
            role,
        )?)
    }

    /// Prepare playback on the authenticated interface. Activate only after
    /// validating the receipt and the host's viewing grant.
    pub async fn prepare_audio_receiver(
        &mut self,
        mode: AudioMode,
        permission: tokio::sync::watch::Receiver<()>,
    ) -> Result<AudioSessionRuntime, P2PError> {
        let keys = self.claim_audio(HandshakeRole::Initiator)?;
        AudioSessionRuntime::paired_viewer(
            self.keys.session_id(),
            mode,
            keys,
            self.stream.local_addr()?,
            self.stream.peer_addr()?,
            permission,
        )
        .await
        .map_err(|e| P2PError::Protocol(format!("desktop audio output unavailable: {e}")))
    }
}
