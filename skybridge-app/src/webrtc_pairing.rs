//! One consensus owner per authenticated WebRTC handshake.
use super::*;
use skybridge_core::p2p::{WebRtcSasComparison, WebRtcSasVote};
use skybridge_core::webrtc::{AppSecurePacketType, WebRtcCrossNetworkHandle};

enum LocalDecision {
    Waiting,
    Once,
    Remember(Box<ApprovedPeerTrustTransaction>),
    Remembered,
}

pub(super) struct Consent {
    pub binding: PendingPairingAuthorityBinding,
    pub mutual: bool,
    comparison: Option<WebRtcSasComparison>,
    local: LocalDecision,
    stamp: Option<skybridge_core::p2p::PairingStamp>,
    finalized: bool,
    deadline: tokio::time::Instant,
}

impl Consent {
    pub fn new(
        binding: PendingPairingAuthorityBinding,
        mutual: bool,
        stamp: Option<skybridge_core::p2p::PairingStamp>,
    ) -> Result<Self, String> {
        let comparison = mutual
            .then(|| WebRtcSasComparison::new(&binding.transcript))
            .transpose()?;
        Ok(Self {
            binding,
            stamp,
            mutual,
            comparison,
            local: LocalDecision::Waiting,
            finalized: false,
            deadline: tokio::time::Instant::now() + INBOUND_APPROVAL_DEADLINE,
        })
    }

    pub fn timed_out(&self) -> bool {
        !self.finalized && tokio::time::Instant::now() >= self.deadline
    }

    pub async fn choose(
        &mut self,
        handle: &Arc<WebRtcCrossNetworkHandle>,
        state: &WebRtcSessionState,
        remember: bool,
        transaction: Option<Box<ApprovedPeerTrustTransaction>>,
    ) -> Result<(), String> {
        if self.timed_out() {
            return Err("device comparison timed out".into());
        }
        let (peer, transcript) = handle
            .current_pairing_owner()
            .await
            .ok_or("pairing session ended")?;
        if !self.binding.matches(&peer, &transcript) || state.closed.load(Ordering::Acquire) {
            return Err("pairing owner changed during review".into());
        }
        if !matches!(self.local, LocalDecision::Waiting) {
            return Err("duplicate local decision".into());
        }
        self.local = match (transaction, remember, self.mutual) {
            (Some(transaction), true, true) => LocalDecision::Remember(transaction),
            (Some(_), false, _) => LocalDecision::Once,
            (None, false, true)
                if TrustStore::load()
                    .map_err(|e| e.to_string())?
                    .remembers_webrtc_authority(&peer)
                    .map_err(|e| e.to_string())? =>
            {
                LocalDecision::Remembered
            }
            _ => return Err("invalid local pairing decision".into()),
        };
        self.send_vote(handle, true).await?;
        self.finish(handle, state).await
    }

    pub async fn send_vote(
        &mut self,
        handle: &WebRtcCrossNetworkHandle,
        accepted: bool,
    ) -> Result<(), String> {
        if let Some(comparison) = &mut self.comparison {
            let vote = comparison.local_vote(accepted)?;
            handle
                .send_app_payload_and_wait(
                    serde_json::to_vec(&vote).map_err(|e| e.to_string())?,
                    AppSecurePacketType::AppControl,
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub async fn receive(
        &mut self,
        vote: WebRtcSasVote,
        handle: &Arc<WebRtcCrossNetworkHandle>,
        state: &WebRtcSessionState,
    ) -> Result<(), String> {
        self.comparison
            .as_mut()
            .ok_or("peer voted without negotiating mutual pairing")?
            .receive(vote)?;
        self.finish(handle, state).await
    }

    async fn finish(
        &mut self,
        handle: &Arc<WebRtcCrossNetworkHandle>,
        state: &WebRtcSessionState,
    ) -> Result<(), String> {
        if self.finalized || matches!(self.local, LocalDecision::Waiting) {
            return Ok(());
        }
        let proof = self
            .comparison
            .as_ref()
            .and_then(WebRtcSasComparison::proof);
        if self.mutual && proof.is_none() {
            return Ok(());
        }
        if self.timed_out() {
            return Err("device comparison timed out".into());
        }
        let (peer, transcript) = handle
            .current_pairing_owner()
            .await
            .ok_or("pairing session ended")?;
        if !self.binding.matches(&peer, &transcript)
            || state.closed.load(Ordering::Acquire)
            || handle.is_closed()
        {
            return Err("pairing owner changed before confirmation".into());
        }
        state.runtime_settings.require_current()?;
        let mut store = TrustStore::load().map_err(|e| e.to_string())?;
        if self.stamp != store.pairing_stamp(&peer.device_id) {
            return Err("pairing changed during device comparison".into());
        }
        let remembered = store
            .remembers_webrtc_authority(&peer)
            .map_err(|e| e.to_string())?;
        let requires_memory = match std::mem::replace(&mut self.local, LocalDecision::Waiting) {
            LocalDecision::Remember(transaction) => {
                store
                    .commit_mutual_webrtc_peer(
                        *transaction,
                        proof.ok_or("missing mutual confirmation")?,
                    )
                    .map_err(|e| e.to_string())?;
                true
            }
            LocalDecision::Remembered if remembered => true,
            LocalDecision::Once => false,
            _ => return Err("approved device record changed during confirmation".into()),
        };
        *state.pairing_trust.lock().await = PairingTrustStatus::Trusted(
            self.binding.clone(),
            requires_memory,
            store.pairing_stamp(&peer.device_id),
        );
        self.finalized = true;
        Ok(())
    }
}
