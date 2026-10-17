use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tracing::warn;

use crate::crypto::signature::SignatureAlgorithm;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Transport that delivered an incoming transfer request.
pub enum IncomingTransferSource {
    /// Apple-compatible length-prefixed JSON over the local TCP service.
    MacLanJson,
    /// SkyBridge's binary quantum-wire transfer protocol.
    QuantumWire,
    /// A WebRTC data channel.
    WebRtcDataChannel,
}

/// Provenance of the sender identity attached to an incoming transfer.
/// Wire metadata is never upgraded to an authenticated identity by matching a
/// string in the trust store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncomingTransferPeerEvidence {
    /// Unauthenticated identity strings supplied by the remote peer.
    UnauthenticatedClaim {
        /// Device identifier claimed in unauthenticated wire metadata.
        claimed_device_id: Option<String>,
        /// Device name claimed in unauthenticated wire metadata.
        claimed_device_name: Option<String>,
    },
    /// Identity established by the authenticated session that carries the transfer.
    Authenticated {
        /// Authenticated peer device identifier.
        device_id: String,
        /// Display name associated with the authenticated peer, when known.
        device_name: Option<String>,
        /// Signature algorithm used to authenticate the peer.
        signing_algorithm: SignatureAlgorithm,
        /// Fingerprint of the authenticated peer's signing public key.
        public_key_fingerprint: String,
    },
}

impl IncomingTransferPeerEvidence {
    /// Creates evidence containing only untrusted, peer-claimed identity strings.
    pub fn claimed(claimed_device_id: Option<String>, claimed_device_name: Option<String>) -> Self {
        Self::UnauthenticatedClaim {
            claimed_device_id,
            claimed_device_name,
        }
    }

    /// Creates authenticated peer evidence when both the device ID and fingerprint are non-empty.
    pub fn authenticated(
        device_id: String,
        device_name: Option<String>,
        signing_algorithm: SignatureAlgorithm,
        public_key_fingerprint: String,
    ) -> Option<Self> {
        if device_id.trim().is_empty() || public_key_fingerprint.trim().is_empty() {
            return None;
        }
        Some(Self::Authenticated {
            device_id,
            device_name,
            signing_algorithm,
            public_key_fingerprint,
        })
    }

    /// Returns the authenticated or claimed device identifier, if present.
    ///
    /// Call [`Self::authenticated_device_id`] when authorization requires an
    /// identity proven by the carrying session.
    pub fn device_id(&self) -> Option<&str> {
        match self {
            Self::UnauthenticatedClaim {
                claimed_device_id, ..
            } => claimed_device_id.as_deref(),
            Self::Authenticated { device_id, .. } => Some(device_id),
        }
    }

    /// Returns the authenticated or claimed display name, if present.
    pub fn device_name(&self) -> Option<&str> {
        match self {
            Self::UnauthenticatedClaim {
                claimed_device_name,
                ..
            } => claimed_device_name.as_deref(),
            Self::Authenticated { device_name, .. } => device_name.as_deref(),
        }
    }

    /// Returns the device identifier only when the carrying session authenticated it.
    pub fn authenticated_device_id(&self) -> Option<&str> {
        match self {
            Self::Authenticated { device_id, .. } => Some(device_id),
            Self::UnauthenticatedClaim { .. } => None,
        }
    }

    /// Returns whether the evidence was established by an authenticated session.
    pub const fn is_authenticated(&self) -> bool {
        matches!(self, Self::Authenticated { .. })
    }
}

#[derive(Debug, Clone)]
/// User-facing request describing an inbound transfer awaiting a decision.
pub struct IncomingTransferRequest {
    /// Transport that delivered the request.
    pub source: IncomingTransferSource,
    /// Protocol transfer identifier.
    pub transfer_id: String,
    /// Validated file name proposed by the sender.
    pub file_name: String,
    /// Declared file size in bytes.
    pub file_size: u64,
    /// Authenticated or explicitly untrusted sender identity evidence.
    pub peer_evidence: IncomingTransferPeerEvidence,
    /// Default destination directory proposed by the receiver.
    pub target_dir: PathBuf,
}

#[derive(Debug, Clone)]
/// Receiver decision for a pending incoming transfer.
pub struct IncomingTransferDecision {
    /// Whether the receiver accepts the transfer.
    pub accept: bool,
    /// Optional explicit destination path selected by the receiver.
    pub save_path: Option<PathBuf>,
    /// Whether an existing destination may be replaced.
    pub overwrite: bool,
}

impl IncomingTransferDecision {
    /// Creates a decision that declines the transfer without choosing a path.
    pub fn decline() -> Self {
        Self {
            accept: false,
            save_path: None,
            overwrite: false,
        }
    }
}

#[derive(Debug, Clone)]
/// Completion event emitted after an incoming transfer finishes or fails.
pub struct IncomingTransferCompleted {
    /// Transport that delivered the transfer.
    pub source: IncomingTransferSource,
    /// Protocol transfer identifier.
    pub transfer_id: String,
    /// Validated file name proposed by the sender.
    pub file_name: String,
    /// Final destination path when one was selected.
    pub save_path: Option<PathBuf>,
    /// Whether the transfer committed successfully.
    pub success: bool,
    /// Number of payload bytes accepted before completion or failure.
    pub received_bytes: u64,
    /// Human-readable failure detail when the transfer did not succeed.
    pub error: Option<String>,
    /// Authenticated sender device identifier, when available.
    pub sender_device_id: Option<String>,
    /// Sender display name, when available.
    pub sender_device_name: Option<String>,
}

/// Prompt request paired with the channel used to return a receiver decision.
pub struct IncomingTransferPromptRequest {
    /// Transfer details presented to the receiver.
    pub request: IncomingTransferRequest,
    /// One-shot channel on which the receiver returns its decision.
    pub decision_tx: oneshot::Sender<IncomingTransferDecision>,
}

#[derive(Debug, Clone)]
/// Channels and timeout used to integrate transfer admission with a user prompt.
pub struct IncomingTransferPromptConfig {
    /// Bounded channel used to publish incoming prompt requests.
    pub request_tx: mpsc::Sender<IncomingTransferPromptRequest>,
    /// Optional bounded channel used to publish terminal transfer events.
    pub completed_tx: Option<mpsc::Sender<IncomingTransferCompleted>>,
    /// Maximum time to wait for the receiver's decision.
    pub decision_timeout: Duration,
}

impl IncomingTransferPromptConfig {
    pub(crate) async fn request_decision(
        &self,
        request: IncomingTransferRequest,
    ) -> IncomingTransferDecision {
        let transfer_id = request.transfer_id.clone();
        let (decision_tx, decision_rx) = oneshot::channel();
        match self.request_tx.try_send(IncomingTransferPromptRequest {
            request,
            decision_tx,
        }) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                warn!(
                    transfer_id,
                    "incoming transfer prompt queue is full; declining request"
                );
                return IncomingTransferDecision::decline();
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                warn!(
                    transfer_id,
                    "incoming transfer prompt queue is closed; declining request"
                );
                return IncomingTransferDecision::decline();
            }
        }

        match tokio::time::timeout(self.decision_timeout, decision_rx).await {
            Ok(Ok(decision)) => decision,
            Ok(Err(_)) => {
                warn!(
                    transfer_id,
                    "incoming transfer decision owner closed; declining request"
                );
                IncomingTransferDecision::decline()
            }
            Err(_) => {
                warn!(
                    transfer_id,
                    "incoming transfer decision deadline expired; declining request"
                );
                IncomingTransferDecision::decline()
            }
        }
    }

    pub(crate) fn publish_completion(&self, completion: IncomingTransferCompleted) {
        let Some(sender) = self.completed_tx.as_ref() else {
            return;
        };
        let transfer_id = completion.transfer_id.clone();
        match sender.try_send(completion) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                warn!(
                    transfer_id,
                    "incoming transfer completion queue is full; completion was not delivered"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                warn!(
                    transfer_id,
                    "incoming transfer completion queue is closed; completion was not delivered"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transfer_request(transfer_id: &str) -> IncomingTransferRequest {
        IncomingTransferRequest {
            source: IncomingTransferSource::QuantumWire,
            transfer_id: transfer_id.to_string(),
            file_name: "payload.bin".to_string(),
            file_size: 1,
            peer_evidence: IncomingTransferPeerEvidence::claimed(None, None),
            target_dir: PathBuf::from("/tmp"),
        }
    }

    fn prompt_config(
        request_tx: mpsc::Sender<IncomingTransferPromptRequest>,
        completed_tx: Option<mpsc::Sender<IncomingTransferCompleted>>,
    ) -> IncomingTransferPromptConfig {
        IncomingTransferPromptConfig {
            request_tx,
            completed_tx,
            decision_timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn claimed_device_id_is_never_authenticated() {
        let evidence = IncomingTransferPeerEvidence::claimed(
            Some("trusted-device".to_string()),
            Some("Claimed Name".to_string()),
        );
        assert_eq!(evidence.device_id(), Some("trusted-device"));
        assert_eq!(evidence.authenticated_device_id(), None);
        assert!(!evidence.is_authenticated());
    }

    #[test]
    fn authenticated_evidence_requires_device_and_fingerprint() {
        assert!(
            IncomingTransferPeerEvidence::authenticated(
                String::new(),
                None,
                SignatureAlgorithm::Ed25519,
                "fingerprint".to_string(),
            )
            .is_none()
        );
        assert!(
            IncomingTransferPeerEvidence::authenticated(
                "device".to_string(),
                None,
                SignatureAlgorithm::Ed25519,
                String::new(),
            )
            .is_none()
        );
        let evidence = IncomingTransferPeerEvidence::authenticated(
            "device".to_string(),
            None,
            SignatureAlgorithm::Ed25519,
            "fingerprint".to_string(),
        )
        .unwrap();
        assert_eq!(evidence.authenticated_device_id(), Some("device"));
        assert!(evidence.is_authenticated());
    }

    #[tokio::test]
    async fn bounded_prompt_queue_fails_closed_when_full_or_closed() {
        let (request_tx, mut request_rx) = mpsc::channel(1);
        let (occupied_decision_tx, _occupied_decision_rx) = oneshot::channel();
        request_tx
            .try_send(IncomingTransferPromptRequest {
                request: transfer_request("occupied"),
                decision_tx: occupied_decision_tx,
            })
            .unwrap();
        let config = prompt_config(request_tx.clone(), None);
        assert!(
            !config
                .request_decision(transfer_request("full"))
                .await
                .accept
        );

        assert!(request_rx.try_recv().is_ok());
        drop(request_rx);
        assert!(
            !config
                .request_decision(transfer_request("closed"))
                .await
                .accept
        );
    }

    #[test]
    fn bounded_completion_queue_never_overwrites_an_older_event() {
        let (request_tx, _request_rx) = mpsc::channel(1);
        let (completed_tx, mut completed_rx) = mpsc::channel(1);
        let config = prompt_config(request_tx, Some(completed_tx));
        let completion = |transfer_id: &str| IncomingTransferCompleted {
            source: IncomingTransferSource::QuantumWire,
            transfer_id: transfer_id.to_string(),
            file_name: "payload.bin".to_string(),
            save_path: None,
            success: false,
            received_bytes: 0,
            error: Some("declined".to_string()),
            sender_device_id: None,
            sender_device_name: None,
        };

        config.publish_completion(completion("first"));
        config.publish_completion(completion("second"));
        assert_eq!(
            completed_rx.try_recv().unwrap().transfer_id,
            "first".to_string()
        );
        assert!(completed_rx.try_recv().is_err());
    }
}
