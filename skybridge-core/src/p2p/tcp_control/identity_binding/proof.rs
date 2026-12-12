//! Message binding, signing and verification. No network access or persistence.
use super::{
    Result, invalid,
    wire::{Ack, Candidate, Confirm, Request},
};
use crate::{
    crypto::{
        CryptoProvider,
        signature::{
            SignatureAlgorithm, compute_authoritative_public_key_fingerprint, verify_with_algorithm,
        },
        suite::CryptoSuiteId,
    },
    device_id::validate_local_device_id,
    discovery::Platform,
    p2p::{LocalIdentity, P2PError, PeerIdentity, SwiftDateSeconds, ValidatedPairingIdentity},
};
use rand::RngExt;
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
use uuid::Uuid;

const ML: SignatureAlgorithm = SignatureAlgorithm::MlDsa65;
pub(super) const TTL: Duration = Duration::from_secs(300);

fn nonce() -> Vec<u8> {
    let mut value = vec![0; 24];
    rand::rng().fill(value.as_mut_slice());
    value
}

pub(super) fn same_device(left: &str, right: &str) -> bool {
    let bare = |s: &str| s.strip_prefix("id:").unwrap_or(s).to_ascii_lowercase();
    bare(left) == bare(right)
}

fn valid_device(id: &str) -> bool {
    let bare = id.strip_prefix("id:").unwrap_or(id);
    validate_local_device_id(id).is_ok() && !bare.contains(':') && bare.parse::<IpAddr>().is_err()
}

pub(super) fn now() -> Result<i64> {
    SwiftDateSeconds::now()
        .unix_millis()
        .ok_or_else(|| invalid("invalid local clock"))
}

fn millis(time: SwiftDateSeconds) -> Result<i64> {
    time.unix_millis()
        .ok_or_else(|| invalid("unrepresentable identity binding timestamp"))
}

pub(super) fn live(
    sent: SwiftDateSeconds,
    expiry: SwiftDateSeconds,
    parent: Option<SwiftDateSeconds>,
) -> Result<Duration> {
    let start = millis(sent)?;
    let end = millis(expiry)?;
    let n = now()?;
    if end <= start
        || end <= n
        || start > n.saturating_add(30_000)
        || end.saturating_sub(start) > 300_000
        || expiry.0 - sent.0 > 300.0
        || parent.is_some_and(|p| expiry > p)
    {
        return Err(invalid("expired or inconsistent identity binding window"));
    }
    Ok(Duration::from_millis(end.saturating_sub(n) as u64).min(TTL))
}

fn check_policy(pqc: bool, classic: bool, route: &str) -> Result<()> {
    if !pqc || classic || route != "lan" {
        return Err(invalid("identity binding requires strict LAN PQC"));
    }
    Ok(())
}

fn hash_text(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn public(identity: &LocalIdentity) -> Result<&[u8]> {
    identity
        .signing_public_key(ML)
        .ok_or_else(|| invalid("ML-DSA-65 local identity is unavailable"))
}

pub(super) fn fingerprint(key: &[u8]) -> String {
    compute_authoritative_public_key_fingerprint(ML, key)
}

async fn sign(identity: &LocalIdentity, bytes: &[u8]) -> Result<Vec<u8>> {
    let key = identity
        .signing_private_key(ML)
        .ok_or_else(|| invalid("ML-DSA-65 signer missing"))?;
    Ok(CryptoProvider::new(CryptoSuiteId::MlKem768Aes256GcmMlDsa65)
        .sign(bytes, key)
        .await?)
}

async fn verify(key: &[u8], signature: &[u8], message: &[u8]) -> Result<()> {
    if key.len() != ML.public_key_size()
        || signature.len() != ML.signature_size()
        || !verify_with_algorithm(ML, message, signature, key)
            .await
            .map_err(|_| P2PError::SignatureVerificationFailed)?
    {
        return Err(P2PError::SignatureVerificationFailed);
    }
    Ok(())
}

impl Request {
    pub(super) async fn create(identity: &LocalIdentity, target: &str) -> Result<Self> {
        let key = public(identity)?;
        let mut r = Self {
            version: 3,
            transaction_id: Uuid::new_v4(),
            requester_device_id: identity.device_id().into(),
            target_device_id: target.into(),
            requested_protocol_signing_algorithms: vec![ML.protocol_name().into()],
            requester_protocol_signing_algorithm: ML.protocol_name().into(),
            requester_protocol_identity_public_key: key.into(),
            requester_protocol_identity_fingerprint: fingerprint(key),
            requester_signature: Vec::new(),
            nonce: nonce(),
            sent_at: SwiftDateSeconds::now(),
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            route_scope: "lan".into(),
            bonjour_endpoint_digest: None,
        };
        r.shape()?;
        r.requester_signature = sign(identity, &r.text()?).await?;
        Ok(r)
    }

    pub(super) fn shape(&self) -> Result<()> {
        check_policy(
            self.policy_require_pqc,
            self.policy_allow_classic_fallback,
            &self.route_scope,
        )?;
        let n = now()?;
        let sent = millis(self.sent_at)?;
        let algorithms = &self.requested_protocol_signing_algorithms;
        if self.version != 3
            || !valid_device(&self.requester_device_id)
            || !valid_device(&self.target_device_id)
            || same_device(&self.requester_device_id, &self.target_device_id)
            || self.requester_protocol_signing_algorithm != ML.protocol_name()
            || !algorithms.iter().any(|a| a == ML.protocol_name())
            || algorithms.len() > 2
            || algorithms.iter().enumerate().any(|(i, a)| {
                !matches!(a.as_str(), "ML-DSA-65" | "Ed25519") || algorithms[..i].contains(a)
            })
            || !(16..=128).contains(&self.nonce.len())
            || self.requester_protocol_identity_public_key.len() != ML.public_key_size()
            || self.requester_protocol_identity_fingerprint
                != fingerprint(&self.requester_protocol_identity_public_key)
            || self
                .bonjour_endpoint_digest
                .as_deref()
                .is_some_and(|v| !hash_text(v))
            || sent > n.saturating_add(30_000)
            || n.saturating_sub(sent) > 120_000
        {
            return Err(invalid("invalid or stale identity binding request"));
        }
        Ok(())
    }

    pub(super) async fn verify_request(&self, identity: &LocalIdentity) -> Result<()> {
        self.shape()?;
        if !same_device(identity.device_id(), &self.target_device_id)
            || self.requester_protocol_identity_public_key == public(identity)?
        {
            return Err(invalid("identity binding target or sender mismatch"));
        }
        verify(
            &self.requester_protocol_identity_public_key,
            &self.requester_signature,
            &self.text()?,
        )
        .await
    }
}

impl Candidate {
    pub(super) async fn create(r: &Request, identity: &LocalIdentity) -> Result<Self> {
        let key = public(identity)?;
        let sent = SwiftDateSeconds::now();
        let mut c = Self {
            version: 2,
            transaction_id: r.transaction_id,
            device_id: r.target_device_id.clone(),
            aliases: vec![],
            protocol_signing_algorithm: ML.protocol_name().into(),
            protocol_identity_public_key: key.into(),
            protocol_identity_fingerprint: fingerprint(key),
            device_name: None,
            sent_at: sent,
            expires_at: SwiftDateSeconds(sent.0 + 299.0),
            request_nonce: r.nonce.clone(),
            request_hash_hex: r.hash()?,
            signature: Vec::new(),
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            route_scope: "lan".into(),
            bonjour_endpoint_digest: r.bonjour_endpoint_digest.clone(),
        };
        c.signature = sign(identity, &c.text()?).await?;
        Ok(c)
    }

    pub(super) async fn verify_candidate(&self, r: &Request, pin: &str) -> Result<()> {
        r.shape()?;
        check_policy(
            self.policy_require_pqc,
            self.policy_allow_classic_fallback,
            &self.route_scope,
        )?;
        live(self.sent_at, self.expires_at, None)?;
        let bounded = |s: &str| {
            s.trim() == s
                && s.encode_utf16().count() <= 256
                && !s.contains('=')
                && !s.chars().any(char::is_control)
        };
        if self.version != 2
            || self.transaction_id != r.transaction_id
            || !valid_device(&self.device_id)
            || !same_device(&self.device_id, &r.target_device_id)
            || (self.device_id != r.target_device_id && !self.aliases.contains(&r.target_device_id))
            || self.aliases.len() > 32
            || self.aliases.iter().enumerate().any(|(i, a)| {
                a.is_empty() || !bounded(a) || a.contains(',') || self.aliases[..i].contains(a)
            })
            || self.device_name.as_ref().is_some_and(|name| !bounded(name))
            || self.protocol_signing_algorithm != ML.protocol_name()
            || self.protocol_identity_public_key == r.requester_protocol_identity_public_key
            || !self.protocol_identity_fingerprint.eq_ignore_ascii_case(pin)
            || self.protocol_identity_fingerprint != fingerprint(&self.protocol_identity_public_key)
            || self.request_nonce != r.nonce
            || self.request_hash_hex != r.hash()?
            || self.bonjour_endpoint_digest != r.bonjour_endpoint_digest
        {
            return Err(invalid(
                "identity binding candidate does not match the selected peer",
            ));
        }
        verify(
            &self.protocol_identity_public_key,
            &self.signature,
            &self.text()?,
        )
        .await
    }

    pub(super) fn approval(
        &self,
        r: &Request,
        initiating: bool,
    ) -> Result<ValidatedPairingIdentity> {
        let transcript = self.sas(r)?;
        let code = u32::from_be_bytes([transcript[0], transcript[1], transcript[2], transcript[3]])
            % 1_000_000;
        let (id, key) = if initiating {
            (&r.target_device_id, &self.protocol_identity_public_key)
        } else {
            (
                &r.requester_device_id,
                &r.requester_protocol_identity_public_key,
            )
        };
        Ok(ValidatedPairingIdentity {
            peer: PeerIdentity {
                device_id: id.clone(),
                public_key_fingerprint: fingerprint(key),
                signing_algorithm: ML,
                signing_public_key: key.clone(),
                kem_public_key: Vec::new(),
                platform: Platform::Unknown,
                protocol_version: "3".into(),
            },
            transcript_hash: transcript.into(),
            kem_public_keys: Default::default(),
            verification_code: format!("{code:06}"),
            expires_at: Instant::now() + live(self.sent_at, self.expires_at, None)?,
        })
    }
}

impl Confirm {
    pub(super) fn unsigned(
        r: &Request,
        c: &Candidate,
        sent: SwiftDateSeconds,
        expiry: SwiftDateSeconds,
        confirmation_nonce: Vec<u8>,
    ) -> Result<Self> {
        Ok(Self {
            version: 3,
            transaction_id: r.transaction_id,
            requester_device_id: r.requester_device_id.clone(),
            responder_device_id: c.device_id.clone(),
            requester_protocol_identity_fingerprint: r
                .requester_protocol_identity_fingerprint
                .clone(),
            responder_protocol_identity_fingerprint: c.protocol_identity_fingerprint.clone(),
            request_nonce: r.nonce.clone(),
            request_hash_hex: r.hash()?,
            candidate_hash_hex: c.hash()?,
            sas_transcript_hash_hex: hex::encode(c.sas(r)?),
            confirmation_nonce,
            sent_at: sent,
            expires_at: expiry,
            requester_signature: vec![],
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            route_scope: "lan".into(),
        })
    }
    pub(super) async fn create(
        r: &Request,
        c: &Candidate,
        identity: &LocalIdentity,
    ) -> Result<Self> {
        live(c.sent_at, c.expires_at, None)?;
        let sent = SwiftDateSeconds::now();
        let mut confirm = Self::unsigned(
            r,
            c,
            sent,
            SwiftDateSeconds(c.expires_at.0.min(sent.0 + 299.0)),
            nonce(),
        )?;
        confirm.requester_signature = sign(identity, &confirm.text()?).await?;
        Ok(confirm)
    }
    pub(super) fn check(&self, r: &Request, c: &Candidate) -> Result<Duration> {
        live(c.sent_at, c.expires_at, None)?;
        let remaining = live(self.sent_at, self.expires_at, Some(c.expires_at))?;
        if !(16..=128).contains(&self.confirmation_nonce.len()) {
            return Err(invalid("invalid confirmation nonce"));
        }
        let mut expected = Self::unsigned(
            r,
            c,
            self.sent_at,
            self.expires_at,
            self.confirmation_nonce.clone(),
        )?;
        expected
            .requester_signature
            .clone_from(&self.requester_signature);
        if &expected != self {
            return Err(invalid(
                "identity binding confirmation changed the transcript",
            ));
        }
        Ok(remaining)
    }
    pub(super) async fn verify_confirm(&self, r: &Request, c: &Candidate) -> Result<()> {
        self.check(r, c)?;
        verify(
            &r.requester_protocol_identity_public_key,
            &self.requester_signature,
            &self.text()?,
        )
        .await
    }
}

impl Ack {
    pub(super) fn unsigned(
        v: &Confirm,
        sent: SwiftDateSeconds,
        expiry: SwiftDateSeconds,
    ) -> Result<Self> {
        Ok(Self {
            version: 3,
            transaction_id: v.transaction_id,
            requester_device_id: v.requester_device_id.clone(),
            responder_device_id: v.responder_device_id.clone(),
            requester_protocol_identity_fingerprint: v
                .requester_protocol_identity_fingerprint
                .clone(),
            responder_protocol_identity_fingerprint: v
                .responder_protocol_identity_fingerprint
                .clone(),
            request_nonce: v.request_nonce.clone(),
            confirmation_nonce: v.confirmation_nonce.clone(),
            request_hash_hex: v.request_hash_hex.clone(),
            candidate_hash_hex: v.candidate_hash_hex.clone(),
            confirm_hash_hex: v.hash()?,
            sas_transcript_hash_hex: v.sas_transcript_hash_hex.clone(),
            accepted: true,
            sent_at: sent,
            expires_at: expiry,
            responder_signature: vec![],
            policy_require_pqc: true,
            policy_allow_classic_fallback: false,
            route_scope: "lan".into(),
        })
    }
    pub(super) async fn create(v: &Confirm, identity: &LocalIdentity) -> Result<Self> {
        let sent = SwiftDateSeconds::now();
        let mut ack = Self::unsigned(
            v,
            sent,
            SwiftDateSeconds(v.expires_at.0.min(sent.0 + 299.0)),
        )?;
        ack.responder_signature = sign(identity, &ack.text()?).await?;
        Ok(ack)
    }
    pub(super) async fn verify_ack(&self, r: &Request, c: &Candidate, v: &Confirm) -> Result<()> {
        v.check(r, c)?;
        live(self.sent_at, self.expires_at, Some(v.expires_at))?;
        let mut expected = Self::unsigned(v, self.sent_at, self.expires_at)?;
        expected
            .responder_signature
            .clone_from(&self.responder_signature);
        if &expected != self {
            return Err(invalid(
                "peer rejected or changed the identity confirmation",
            ));
        }
        verify(
            &c.protocol_identity_public_key,
            &self.responder_signature,
            &self.text()?,
        )
        .await
    }
}
