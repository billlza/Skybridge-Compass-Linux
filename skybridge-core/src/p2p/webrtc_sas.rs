//! Mutual decisions on the six digits derived from an authenticated WebRTC transcript.
use serde::{Deserialize, Serialize};

/// Capability negotiated only on a final PQC session with authenticated signing keys.
pub const WEBRTC_SAS_CAPABILITY: &str = "webrtc_pairing_sas_v1";

/// The Apple and Android app-control envelope. No extra keys or Swift wrapper.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebRtcSasVote {
    #[serde(rename = "pairingSASDecision")]
    decision: Decision,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Decision {
    version: u8,
    transcript_hash_hex: String,
    accepted: bool,
}

/// Signed-session owner of this comparison. A denial is terminal.
pub struct WebRtcSasComparison {
    transcript: Vec<u8>,
    local: Option<bool>,
    remote: Option<bool>,
}

/// Proof that both authenticated endpoints confirmed exactly the same transcript.
pub struct MutualWebRtcApproval(pub(super) Vec<u8>);

impl WebRtcSasComparison {
    /// Bind a new pair of decisions to one SHA-256 handshake transcript.
    pub fn new(transcript: &[u8]) -> Result<Self, &'static str> {
        if transcript.len() != 32 {
            return Err("invalid WebRTC pairing transcript");
        }
        Ok(Self {
            transcript: transcript.to_vec(),
            local: None,
            remote: None,
        })
    }

    /// Produce the decision for transport on this authenticated session.
    pub fn local_vote(&mut self, accepted: bool) -> Result<WebRtcSasVote, &'static str> {
        if self.remote == Some(false) || self.local.is_some_and(|old| old != accepted) {
            return Err("WebRTC pairing decision is terminal");
        }
        self.local = Some(accepted);
        Ok(WebRtcSasVote {
            decision: Decision {
                version: 1,
                transcript_hash_hex: hex::encode(&self.transcript),
                accepted,
            },
        })
    }

    /// Consume a decision received on the same authenticated app-control owner.
    pub fn receive(&mut self, vote: WebRtcSasVote) -> Result<(), &'static str> {
        let v = vote.decision;
        if v.version != 1 || v.transcript_hash_hex != hex::encode(&self.transcript) {
            return Err("WebRTC pairing decision does not match the current transcript");
        }
        if self.local == Some(false) || self.remote.is_some_and(|old| old != v.accepted) {
            return Err("WebRTC pairing decision is terminal");
        }
        self.remote = Some(v.accepted);
        if v.accepted {
            Ok(())
        } else {
            Err("peer rejected the six digits")
        }
    }

    /// A single participant can never produce the capability for persistent trust.
    pub fn proof(&self) -> Option<MutualWebRtcApproval> {
        (self.local == Some(true) && self.remote == Some(true))
            .then(|| MutualWebRtcApproval(self.transcript.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_both_current_transcript_votes_can_authorize() {
        let mut a = WebRtcSasComparison::new(&[1; 32]).unwrap();
        let mut b = WebRtcSasComparison::new(&[1; 32]).unwrap();
        let mut different = WebRtcSasComparison::new(&[2; 32]).unwrap();
        a.local_vote(true).unwrap();
        assert!(a.proof().is_none());
        assert!(a.receive(different.local_vote(true).unwrap()).is_err());
        assert!(a.proof().is_none());
        a.receive(b.local_vote(true).unwrap()).unwrap();
        assert!(a.proof().is_some());
        let mut c = WebRtcSasComparison::new(&[1; 32]).unwrap();
        let mut denied = WebRtcSasComparison::new(&[1; 32]).unwrap();
        assert!(c.receive(denied.local_vote(false).unwrap()).is_err());
        assert!(c.local_vote(true).is_err());
        assert!(c.proof().is_none());
    }
    #[test]
    fn wire_uses_strict_canonical_decision_shape() {
        let mut comparison = WebRtcSasComparison::new(&[0; 32]).unwrap();
        let json = serde_json::to_value(comparison.local_vote(true).unwrap()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"pairingSASDecision":{"version":1,"transcriptHashHex":"00".repeat(32),"accepted":true}})
        );
        assert!(
            serde_json::from_value::<WebRtcSasVote>(
                serde_json::json!({"pairingSASDecision":{"_0":json}})
            )
            .is_err()
        );
    }
}
