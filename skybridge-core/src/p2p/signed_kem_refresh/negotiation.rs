//! SKR-3 uses the complete signed intersection, including a signed *empty*
//! intersection. Neither a negative result nor a diagnostic is a new pin.
use super::{KemRefreshRequestPayload, SignedKemRefreshError};
use crate::crypto::{signature::SignatureAlgorithm, suite::CryptoSuiteId};
use crate::p2p::{
    ConnectionSecurityPolicy, LocalIdentity, driver::HandshakeDriver, local_ubuntu_version_id,
    qperiapt_is_enabled_for_local_runtime, qperiapt_peer_app_platform_is_eligible,
};

pub(super) const Q: u16 = CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65 as u16;
pub(super) const ORDER: [u16; 3] = [
    Q,
    CryptoSuiteId::XWingAes256GcmMlDsa65 as u16,
    CryptoSuiteId::MlKem768Aes256GcmMlDsa65 as u16,
];

fn metadata(value: Option<&str>) -> bool {
    value.is_some_and(|s| {
        !s.is_empty()
            && s == s.trim()
            && s.encode_utf16().count() <= 256
            && !s.bytes().any(|b| b.is_ascii_control() || b == b'=')
    })
}

fn valid_q_profile(value: &str) -> bool {
    let mut fields = value.split('/');
    let digest = |part: Option<&str>| {
        part.is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    };
    fields.next() == Some("q-periapt-abi2-policy-v1")
        && digest(fields.next())
        && digest(fields.next())
        && fields
            .next()
            .is_some_and(|v| v.parse::<u64>().is_ok_and(|n| n.to_string() == v))
        && digest(fields.next())
        && fields.next().is_none()
}

pub(super) fn capabilities(
    ids: &[u16],
    platform: Option<&str>,
    version: Option<&str>,
    profile: Option<&str>,
    response: bool,
) -> bool {
    (response || !ids.is_empty())
        && ids.len() <= ORDER.len()
        && ids
            .iter()
            .enumerate()
            .all(|(i, id)| ORDER.contains(id) && !ids[..i].contains(id))
        && (!response || ids.is_sorted())
        && metadata(platform)
        && metadata(version)
        && if ids.contains(&Q) {
            qperiapt_peer_app_platform_is_eligible(platform, version)
                && profile.is_some_and(valid_q_profile)
        } else {
            profile.is_none()
        }
}

pub(super) fn intersection(
    request: &KemRefreshRequestPayload,
    permitted: &[u16],
    profile: Option<&str>,
) -> Vec<u16> {
    ORDER
        .into_iter()
        .filter(|id| {
            request.requested_suite_wire_ids.contains(id)
                && permitted.contains(id)
                && (*id != Q || request.q_periapt_auth_profile.as_deref() == profile)
        })
        .collect()
}

pub(super) fn canonical_ids(ids: &[u16]) -> String {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.iter()
        .map(|id| format!("0x{id:04X}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn active_q_profile() -> Result<String, SignedKemRefreshError> {
    if !qperiapt_is_enabled_for_local_runtime() {
        return Err(SignedKemRefreshError::RequestedKemUnavailable);
    }
    let session = crate::crypto::qperiapt::runtime_session()
        .map_err(|e| SignedKemRefreshError::Crypto(e.to_string()))?
        .ok_or(SignedKemRefreshError::RequestedKemUnavailable)?;
    Ok(session.auth_profile().to_owned())
}

pub(crate) fn matches_local_q_profile(profile: Option<&str>) -> bool {
    active_q_profile().is_ok_and(|active| Some(active.as_str()) == profile)
}

pub(super) struct Inventory {
    pub(super) ids: Vec<u16>,
    pub(super) platform: String,
    pub(super) version: String,
    pub(super) profile: Option<String>,
}

impl Inventory {
    pub(super) fn capture(
        identity: &LocalIdentity,
        algorithm: SignatureAlgorithm,
        policy: ConnectionSecurityPolicy,
    ) -> Result<Self, SignedKemRefreshError> {
        // Use exactly the runtime tiers used for MessageA. A persisted hybrid
        // key alone must never enable that suite on an older Ubuntu system.
        let advertised = HandshakeDriver::runtime_advertised_crypto_suites();
        let allowed = policy
            .local_crypto_suite_policy
            .control_path_suite_allowlist();
        let mut ids: Vec<_> = advertised
            .into_iter()
            .filter(|suite| {
                algorithm == SignatureAlgorithm::MlDsa65
                    && allowed.contains(suite)
                    && policy.handshake.allows_suite(*suite)
                    && identity.supports_suite(*suite)
                    && identity.key_share_for_suite(*suite).is_some()
            })
            .map(|suite| suite.canonical_kem_suite().wire_id())
            .filter(|id| ORDER.contains(id))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        let profile = ids.contains(&Q).then(active_q_profile).transpose()?;
        let (platform, version) = if let Some(version) = local_ubuntu_version_id() {
            ("Ubuntu".to_owned(), version)
        } else {
            // A non-Ubuntu Linux peer may use ordinary PQC, never the Ubuntu Q gate.
            let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map_err(|_| SignedKemRefreshError::RequestedKemUnavailable)?;
            ("Linux".to_owned(), release.trim().to_owned())
        };
        if !capabilities(
            &ids,
            Some(&platform),
            Some(&version),
            profile.as_deref(),
            true,
        ) {
            return Err(SignedKemRefreshError::RequestedKemUnavailable);
        }
        Ok(Self {
            ids,
            platform,
            version,
            profile,
        })
    }
}
