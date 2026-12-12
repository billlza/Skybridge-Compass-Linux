//! First-use LAN signing identity binding. The four-message transaction and
//! human comparison grant only a signing pin. SKR and the normal authenticated
//! control handshake must still complete before any application session exists.
mod outbound;
mod preview;
mod proof;
mod responder;
mod wire;

use super::{
    PendingPairingAuthority, TcpControlCallback, TcpControlEvent, await_pairing_decision_until,
};
use crate::crypto::signature::SignatureAlgorithm;
use crate::p2p::{
    ApprovedPeerTrustTransaction, ConnectionSecurityPolicy, ConnectionSecurityPolicyPublisher,
    INBOUND_APPROVAL_DEADLINE, LocalIdentity, P2PError, PairingApprovalDecision, TrustStore,
    ValidatedPairingIdentity,
};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

pub(super) use outbound::strict_policy;
pub use preview::PairingCodePreview;
pub(super) use responder::Responder;
pub(super) use wire::Envelope;
use wire::{Ack, Candidate, Confirm, Request};
type Result<T> = std::result::Result<T, P2PError>;

fn invalid(reason: &str) -> P2PError {
    P2PError::TrustPolicyViolation(reason.to_string())
}

/// Require the same live policy and ML-DSA authority before each commit. The
/// USB and ordinary handshake trust checks continue to run independently.
fn require_current(
    publisher: &ConnectionSecurityPolicyPublisher,
    policy: ConnectionSecurityPolicy,
) -> Result<()> {
    let current = publisher.policy_for_new_handshake()?;
    if current != policy {
        return Err(invalid("connection policy changed during identity binding"));
    }
    Ok(())
}

fn preflight(id: &str, pin: &str, policy: ConnectionSecurityPolicy) -> Result<bool> {
    let store = TrustStore::load()?;
    if !store.is_trusted(id) {
        if policy.trust.block_unknown || policy.trust.require_verification {
            return Err(invalid(
                "identity binding requires an existing trust record under this policy",
            ));
        }
        return Ok(false);
    }
    if !store
        .peer_pinned_fingerprint_for_algorithm(id, SignatureAlgorithm::MlDsa65)
        .is_some_and(|fp| fp.eq_ignore_ascii_case(pin))
    {
        return Err(invalid(
            "the selected signing identity changed; rotation is required",
        ));
    }
    Ok(true)
}

struct Approved {
    decision: ApprovedPeerTrustTransaction,
    watch: crate::p2p::security_policy::PairingPolicyWatch,
}

struct Pending {
    watch: crate::p2p::security_policy::PairingPolicyWatch,
    expected: PendingPairingAuthority,
    transcript: Vec<u8>,
    deadline: Instant,
    answer: oneshot::Receiver<PairingApprovalDecision>,
}

impl Pending {
    fn ask(
        pairing: ValidatedPairingIdentity,
        watch: crate::p2p::security_policy::PairingPolicyWatch,
        callback: Option<&TcpControlCallback>,
    ) -> Result<Self> {
        let submit = callback.ok_or_else(|| invalid("no local pairing prompt is available"))?;
        watch.check()?;
        if pairing.expires_at <= Instant::now() {
            return Err(invalid("the identity comparison has expired"));
        }
        let (decision_tx, answer) = oneshot::channel();
        let pending = Self {
            watch,
            expected: PendingPairingAuthority::from(&pairing),
            transcript: pairing.transcript_hash().to_vec(),
            deadline: pairing
                .expires_at
                .min(Instant::now() + INBOUND_APPROVAL_DEADLINE),
            answer,
        };
        submit(TcpControlEvent::IdentityBindingApprovalRequired {
            pairing,
            decision_tx,
        });
        Ok(pending)
    }

    async fn approve(mut self, remaining: Duration) -> Result<Approved> {
        self.watch.check()?;
        let deadline = self.deadline.min(Instant::now() + remaining);
        let answer = tokio::select! {
            biased;
            _ = self.watch.invalidated() => return Err(invalid("policy changed during identity comparison")),
            result = await_pairing_decision_until(&mut self.answer, deadline.into()) => result?,
        };
        let PairingApprovalDecision::Approved(approved) = answer else {
            return Err(invalid("local operator declined the identity comparison"));
        };
        if PendingPairingAuthority::from(&approved.pairing) != self.expected
            || approved.pairing.transcript_hash() != self.transcript
            || Instant::now() >= deadline
        {
            return Err(invalid(
                "the operator decision does not belong to this live identity binding",
            ));
        }
        self.watch.check()?;
        Ok(Approved {
            decision: *approved,
            watch: self.watch,
        })
    }
}

fn commit(
    approval: Approved,
    publisher: &ConnectionSecurityPolicyPublisher,
    policy: ConnectionSecurityPolicy,
    expiry: Duration,
) -> Result<()> {
    require_current(publisher, policy)?;
    let Approved {
        decision: mut approved,
        watch,
    } = approval;
    watch.check()?;
    approved.pairing.expires_at = approved.pairing.expires_at.min(Instant::now() + expiry);
    let peer = approved.pairing.peer();
    let device = peer.device_id.clone();
    let fingerprint = peer.public_key_fingerprint.clone();
    preflight(&device, &fingerprint, policy)?;
    let mut store = TrustStore::load()?;
    store.commit_protocol_identity(approved, || {
        watch.check()?;
        require_current(publisher, policy)
    })?;
    if !preflight(&device, &fingerprint, policy)? {
        return Err(invalid(
            "confirmed protocol identity is not available after commit",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
