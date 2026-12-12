//! Coherent live security policy for new P2P handshakes.

use tokio::sync::watch;

use super::{ConnectionTrustPolicy, HandshakePolicy, P2PError};
use crate::crypto::signature::SignatureAlgorithm;
use crate::crypto::suite::CryptoSuite;
use crate::crypto::suite::CryptoSuiteId;

/// Preference applied within the locally permitted PQC suite family.
///
/// This is a local capability/ordering decision. It is deliberately separate
/// from [`HandshakePolicy`], whose serialized value is authenticated on the
/// wire and describes the peer-visible downgrade floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcSuitePreference {
    /// Prefer a hybrid KEM before pure ML-KEM variants.
    HybridFirst,
    /// Prefer ML-KEM variants before a hybrid KEM.
    MlKemFirst,
}

/// Transport-neutral local cryptographic suite policy.
///
/// The policy is intersected with the persistent identity, runtime provider
/// availability, the authenticated wire [`HandshakePolicy`], and any narrower
/// per-session allowlist. It never mutates persistent identity key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalCryptoSuitePolicy {
    /// Permit only classic suites and never advertise PQC KEM material.
    ClassicOnly,
    /// Match exactly the canonical ML-KEM-768 wire suite.
    MlKemOnly,
    /// Match exactly the X-Wing hybrid wire suite.
    XWingOnly,
    /// Explicit Q-Periapt ABI2 beta attempt. This authority is single-suite and
    /// never falls back to another PQC or classic provider.
    QPeriaptBetaOnly,
    /// Attempt PQC first while permitting an explicit classic fallback.
    PqcPreferred {
        /// Ordering within the PQC suite family.
        preference: PqcSuitePreference,
    },
    /// Require a PQC suite and reject classic negotiation.
    PqcRequired {
        /// Ordering within the PQC suite family.
        preference: PqcSuitePreference,
    },
}

impl LocalCryptoSuitePolicy {
    /// Compatibility mapping for callers that have not yet supplied an
    /// explicit local policy. New settings boundaries should construct the
    /// desired local policy directly.
    #[cfg(test)]
    pub(crate) fn from_handshake_policy(handshake: HandshakePolicy) -> Self {
        if handshake.minimum_tier == super::CryptoTier::QPeriaptPqc {
            Self::QPeriaptBetaOnly
        } else if handshake.require_pqc || handshake.minimum_tier != super::CryptoTier::Classic {
            Self::PqcRequired {
                preference: PqcSuitePreference::HybridFirst,
            }
        } else {
            Self::PqcPreferred {
                preference: PqcSuitePreference::HybridFirst,
            }
        }
    }

    /// Availability for the next launch. A beta selection can only be
    /// offered after admission, even before the preference has been enabled.
    pub fn runtime_supports_choice(suite: CryptoSuiteId) -> bool {
        if suite.requires_runtime_admission() {
            return super::qperiapt_runtime_admitted();
        }
        super::HandshakeDriver::runtime_advertised_crypto_suites().contains(&suite)
    }

    /// Whether this local policy permits a concrete negotiable suite.
    pub fn allows_suite(self, suite: CryptoSuiteId) -> bool {
        match self {
            Self::ClassicOnly => !suite.is_pqc(),
            Self::MlKemOnly => suite == CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
            Self::XWingOnly => suite == CryptoSuiteId::XWingAes256GcmMlDsa65,
            Self::QPeriaptBetaOnly => {
                suite == CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65
            }
            Self::PqcPreferred { .. } => true,
            Self::PqcRequired { .. } => suite.is_pqc(),
        }
    }

    /// Whether this policy permits a classic handshake attempt.
    pub fn allows_classic(self) -> bool {
        matches!(self, Self::ClassicOnly | Self::PqcPreferred { .. })
    }

    /// Whether this policy permits PQC negotiation or rekey.
    pub fn allows_pqc(self) -> bool {
        !matches!(self, Self::ClassicOnly)
    }

    /// Protocol signing algorithm used by a single-authority control path.
    ///
    /// A control-plane lease carries exactly one authority. Preferred mode is
    /// therefore pinned to its PQC attempt for that lease; it cannot silently
    /// cross into an Ed25519 fallback without acquiring a new authority-bound
    /// lease.
    pub fn control_path_signing_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::ClassicOnly => SignatureAlgorithm::Ed25519,
            Self::QPeriaptBetaOnly
            | Self::XWingOnly
            | Self::MlKemOnly
            | Self::PqcPreferred { .. }
            | Self::PqcRequired { .. } => SignatureAlgorithm::MlDsa65,
        }
    }

    /// Whether a suite is permitted and bound to this policy's single control-path authority.
    pub fn allows_control_path_suite(self, suite: CryptoSuiteId) -> bool {
        self.allows_suite(suite)
            && CryptoSuite::from_id(suite).signature == self.control_path_signing_algorithm()
    }

    /// Ordered negotiable suite family bound to one control-path authority.
    pub fn control_path_suite_allowlist(self) -> Vec<CryptoSuiteId> {
        self.preferred_suite_order()
            .iter()
            .copied()
            .filter(|suite| suite.is_negotiable() && self.allows_control_path_suite(*suite))
            .collect()
    }

    fn for_control_path_signing_algorithm(
        self,
        signing_algorithm: SignatureAlgorithm,
    ) -> Result<Self, P2PError> {
        match (self, signing_algorithm) {
            (Self::ClassicOnly, SignatureAlgorithm::Ed25519) => Ok(Self::ClassicOnly),
            (
                Self::QPeriaptBetaOnly | Self::XWingOnly | Self::MlKemOnly,
                SignatureAlgorithm::MlDsa65,
            ) => Ok(self),
            (Self::PqcPreferred { preference }, SignatureAlgorithm::MlDsa65)
            | (Self::PqcRequired { preference }, SignatureAlgorithm::MlDsa65) => {
                Ok(Self::PqcRequired { preference })
            }
            (Self::PqcPreferred { .. }, SignatureAlgorithm::Ed25519) => Ok(Self::ClassicOnly),
            _ => Err(P2PError::NoCommonSuite),
        }
    }

    pub(crate) fn preferred_suite_order(self) -> &'static [CryptoSuiteId] {
        match self {
            Self::ClassicOnly => CryptoSuiteId::classic(),
            Self::QPeriaptBetaOnly => CryptoSuiteId::qperiapt_beta(),
            Self::MlKemOnly => &[CryptoSuiteId::MlKem768Aes256GcmMlDsa65],
            Self::XWingOnly => &[CryptoSuiteId::XWingAes256GcmMlDsa65],
            Self::PqcPreferred {
                preference: PqcSuitePreference::HybridFirst,
            }
            | Self::PqcRequired {
                preference: PqcSuitePreference::HybridFirst,
            } => CryptoSuiteId::all(),
            Self::PqcPreferred {
                preference: PqcSuitePreference::MlKemFirst,
            }
            | Self::PqcRequired {
                preference: PqcSuitePreference::MlKemFirst,
            } => &[
                CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65,
                CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
                CryptoSuiteId::XWingAes256GcmMlDsa65,
                CryptoSuiteId::X25519Aes256GcmEd25519,
            ],
        }
    }
}

impl Default for LocalCryptoSuitePolicy {
    fn default() -> Self {
        Self::PqcPreferred {
            preference: PqcSuitePreference::HybridFirst,
        }
    }
}

/// Complete transport-neutral security policy frozen by each new TCP, QUIC,
/// or WebRTC handshake.
///
/// Publishing a replacement affects only handshakes that have not yet
/// started. Established sessions retain the policy that authenticated them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionSecurityPolicy {
    /// Cryptographic suite and downgrade policy.
    pub handshake: HandshakePolicy,
    /// Local suite capability and preference policy.
    pub local_crypto_suite_policy: LocalCryptoSuitePolicy,
    /// Persistent-peer admission requirements applied after authentication.
    pub trust: ConnectionTrustPolicy,
}

impl ConnectionSecurityPolicy {
    /// Combines cryptographic negotiation and trust admission into one atomic
    /// snapshot, deriving the legacy local behavior from the wire policy.
    #[cfg(test)]
    pub(crate) fn new(handshake: HandshakePolicy, trust: ConnectionTrustPolicy) -> Self {
        Self {
            handshake,
            local_crypto_suite_policy: LocalCryptoSuitePolicy::from_handshake_policy(handshake),
            trust,
        }
    }

    /// Combines an explicit local suite policy, authenticated wire policy, and
    /// trust admission into one atomic snapshot.
    pub fn with_local_crypto_suite_policy(
        handshake: HandshakePolicy,
        local_crypto_suite_policy: LocalCryptoSuitePolicy,
        trust: ConnectionTrustPolicy,
    ) -> Self {
        Self {
            handshake,
            local_crypto_suite_policy,
            trust,
        }
    }

    /// Narrow this frozen policy for one control-path signing authority.
    ///
    /// A signaling lease carries exactly one algorithm-scoped authority. A
    /// preferred policy may therefore use either its PQC family or its classic
    /// family for a particular lease, but it cannot cross algorithms inside
    /// that lease. The global snapshot and authenticated wire policy remain
    /// unchanged.
    pub fn for_control_path_signing_algorithm(
        self,
        signing_algorithm: SignatureAlgorithm,
    ) -> Result<(Self, Vec<CryptoSuiteId>), P2PError> {
        let local_crypto_suite_policy = self
            .local_crypto_suite_policy
            .for_control_path_signing_algorithm(signing_algorithm)?;
        let suite_allowlist = local_crypto_suite_policy
            .preferred_suite_order()
            .iter()
            .copied()
            .filter(|suite| {
                suite.is_negotiable()
                    && local_crypto_suite_policy.allows_suite(*suite)
                    && self.handshake.allows_suite(*suite)
                    && CryptoSuite::from_id(*suite).signature == signing_algorithm
            })
            .collect::<Vec<_>>();
        if suite_allowlist.is_empty() {
            return Err(P2PError::NoCommonSuite);
        }
        Ok((
            Self {
                handshake: self.handshake,
                local_crypto_suite_policy,
                trust: self.trust,
            },
            suite_allowlist,
        ))
    }
}

#[derive(Debug, Clone, Copy)]
enum ConnectionSecurityPolicySnapshot {
    Valid(ConnectionSecurityPolicy),
    Invalid,
}

/// A pending human comparison cannot survive a security policy replacement,
/// even when the previous settings are subsequently restored.
#[derive(Clone)]
pub(super) struct PairingPolicyWatch(watch::Receiver<ConnectionSecurityPolicySnapshot>);

impl PairingPolicyWatch {
    pub(super) async fn invalidated(&self) {
        // A new generation and a dropped publisher both end this comparison.
        // Waiting on a clone keeps the original watch pinned to its generation.
        let mut observed = self.0.clone();
        let _ = observed.changed().await;
    }

    pub(super) fn check(&self) -> Result<(), P2PError> {
        if !matches!(self.0.has_changed(), Ok(false)) {
            return Err(P2PError::TrustPolicyViolation(
                "policy changed during identity comparison".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Shared owner used by the settings boundary and all P2P transports.
#[derive(Clone)]
pub struct ConnectionSecurityPolicyPublisher {
    state: watch::Sender<ConnectionSecurityPolicySnapshot>,
}

impl ConnectionSecurityPolicyPublisher {
    /// Creates a live policy source with an initially valid snapshot.
    pub fn new(initial: ConnectionSecurityPolicy) -> Self {
        let (state, _receiver) = watch::channel(ConnectionSecurityPolicySnapshot::Valid(initial));
        Self { state }
    }

    /// Makes a complete policy available to subsequent handshakes.
    pub fn publish_valid(&self, policy: ConnectionSecurityPolicy) {
        // Periodic reloads of identical settings are not policy changes.
        self.state.send_if_modified(|previous| {
            if matches!(previous,ConnectionSecurityPolicySnapshot::Valid(old) if *old==policy) {
                return false;
            }
            *previous = ConnectionSecurityPolicySnapshot::Valid(policy);
            true
        });
    }

    /// Disables subsequent handshakes until a valid snapshot is published.
    pub fn publish_invalid(&self) {
        self.state
            .send_replace(ConnectionSecurityPolicySnapshot::Invalid);
    }

    pub(super) fn pairing_watch(&self) -> PairingPolicyWatch {
        PairingPolicyWatch(self.state.subscribe())
    }

    pub(crate) fn policy_for_new_handshake(&self) -> Result<ConnectionSecurityPolicy, P2PError> {
        match *self.state.borrow() {
            ConnectionSecurityPolicySnapshot::Valid(policy) => Ok(policy),
            ConnectionSecurityPolicySnapshot::Invalid => Err(P2PError::TrustPolicyViolation(
                "connection security policy is unavailable; new handshakes are disabled"
                    .to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::CryptoTier;

    #[test]
    fn invalid_and_recovered_snapshots_are_coherent() {
        let initial = ConnectionSecurityPolicy::new(
            HandshakePolicy::default_policy(),
            ConnectionTrustPolicy::default(),
        );
        let publisher = ConnectionSecurityPolicyPublisher::new(initial);
        assert!(publisher.policy_for_new_handshake().is_ok());

        publisher.publish_invalid();
        assert!(matches!(
            publisher.policy_for_new_handshake(),
            Err(P2PError::TrustPolicyViolation(_))
        ));

        let strict = ConnectionSecurityPolicy::new(
            HandshakePolicy::strict_pqc(),
            ConnectionTrustPolicy {
                block_unknown: true,
                require_verification: true,
            },
        );
        publisher.publish_valid(strict);
        let recovered = publisher.policy_for_new_handshake().unwrap();
        assert!(recovered.handshake.require_pqc);
        assert!(matches!(
            recovered.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::PqcRequired { .. }
        ));
        assert!(recovered.trust.block_unknown);
        assert!(recovered.trust.require_verification);
    }

    #[test]
    fn local_policy_is_independent_from_wire_policy_and_orders_pqc_explicitly() {
        let preferred = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            HandshakePolicy::default_policy(),
            LocalCryptoSuitePolicy::PqcPreferred {
                preference: PqcSuitePreference::MlKemFirst,
            },
            ConnectionTrustPolicy::default(),
        );
        assert!(
            preferred
                .local_crypto_suite_policy
                .allows_suite(CryptoSuiteId::X25519Aes256GcmEd25519)
        );
        assert_eq!(
            preferred.local_crypto_suite_policy.preferred_suite_order()[0],
            CryptoSuiteId::MlKem768FsCompatAes256GcmMlDsa65
        );

        let classic = LocalCryptoSuitePolicy::ClassicOnly;
        assert!(classic.allows_classic());
        assert!(!classic.allows_pqc());
        assert!(!classic.allows_suite(CryptoSuiteId::XWingAes256GcmMlDsa65));
    }

    #[test]
    fn qperiapt_policy_is_one_suite_one_authority_and_has_no_fallback() {
        let policy = LocalCryptoSuitePolicy::QPeriaptBetaOnly;
        let suite = CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65;

        assert_eq!(policy.preferred_suite_order(), &[suite]);
        assert_eq!(policy.control_path_suite_allowlist(), vec![suite]);
        assert!(policy.allows_suite(suite));
        assert!(policy.allows_pqc());
        assert!(!policy.allows_classic());
        assert!(!policy.allows_suite(CryptoSuiteId::XWingAes256GcmMlDsa65));
        assert!(!policy.allows_suite(CryptoSuiteId::X25519Aes256GcmEd25519));
        assert_eq!(
            policy.control_path_signing_algorithm(),
            SignatureAlgorithm::MlDsa65
        );
    }

    #[test]
    fn legacy_wire_fallback_flag_does_not_imply_a_local_classic_maximum() {
        let legacy_wire = HandshakePolicy {
            require_pqc: false,
            allow_classic_fallback: false,
            minimum_tier: CryptoTier::Classic,
            require_secure_enclave_pop: false,
        };
        assert_eq!(
            LocalCryptoSuitePolicy::from_handshake_policy(legacy_wire),
            LocalCryptoSuitePolicy::PqcPreferred {
                preference: PqcSuitePreference::HybridFirst,
            }
        );

        let explicit_classic = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            legacy_wire,
            LocalCryptoSuitePolicy::ClassicOnly,
            ConnectionTrustPolicy::default(),
        );
        assert_eq!(
            explicit_classic.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::ClassicOnly
        );
    }

    #[test]
    fn wire_policy_floor_and_encoding_remain_independent_from_local_policy() {
        let classic_only_wire = HandshakePolicy {
            require_pqc: false,
            allow_classic_fallback: false,
            minimum_tier: CryptoTier::Classic,
            require_secure_enclave_pop: false,
        };
        assert!(classic_only_wire.allows_suite(CryptoSuiteId::X25519Aes256GcmEd25519));

        let pqc_floor_with_fallback_flag = HandshakePolicy {
            require_pqc: false,
            allow_classic_fallback: true,
            minimum_tier: CryptoTier::LiboqsPqc,
            require_secure_enclave_pop: true,
        };
        assert!(!pqc_floor_with_fallback_flag.allows_suite(CryptoSuiteId::X25519Aes256GcmEd25519));
        let encoded = pqc_floor_with_fallback_flag.encode_bytes();
        let decoded = HandshakePolicy::decode_bytes(&encoded).expect("valid wire policy");
        assert_eq!(
            decoded.require_pqc,
            pqc_floor_with_fallback_flag.require_pqc
        );
        assert_eq!(
            decoded.allow_classic_fallback,
            pqc_floor_with_fallback_flag.allow_classic_fallback
        );
        assert_eq!(
            decoded.minimum_tier,
            pqc_floor_with_fallback_flag.minimum_tier
        );
        assert_eq!(
            decoded.require_secure_enclave_pop,
            pqc_floor_with_fallback_flag.require_secure_enclave_pop
        );
    }

    #[test]
    fn strict_desktop_choice_survives_control_path_binding_and_rejects_aliases() {
        for (local, suite) in [
            (
                LocalCryptoSuitePolicy::MlKemOnly,
                CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
            ),
            (
                LocalCryptoSuitePolicy::XWingOnly,
                CryptoSuiteId::XWingAes256GcmMlDsa65,
            ),
            (
                LocalCryptoSuitePolicy::QPeriaptBetaOnly,
                CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65,
            ),
        ] {
            assert!(!local.allows_classic());
            assert_eq!(local.control_path_suite_allowlist(), [suite]);
            let policy = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
                HandshakePolicy::strict_pqc(),
                local,
                ConnectionTrustPolicy::default(),
            );
            let (signed, ids) = policy
                .for_control_path_signing_algorithm(SignatureAlgorithm::MlDsa65)
                .unwrap();
            assert_eq!(signed, policy);
            assert_eq!(ids, [suite]);
            assert!(
                policy
                    .for_control_path_signing_algorithm(SignatureAlgorithm::Ed25519)
                    .is_err()
            );
            for id in CryptoSuiteId::all()
                .iter()
                .chain(CryptoSuiteId::qperiapt_beta())
            {
                assert_eq!(local.allows_suite(*id), *id == suite);
            }
        }
    }

    #[test]
    fn single_authority_control_path_never_crosses_signature_algorithms() {
        let wire = HandshakePolicy::default_policy();
        let preferred = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            wire,
            LocalCryptoSuitePolicy::PqcPreferred {
                preference: PqcSuitePreference::MlKemFirst,
            },
            ConnectionTrustPolicy::default(),
        );
        let wire_bytes = preferred.handshake.encode_bytes();
        let (frozen, suites) = preferred
            .for_control_path_signing_algorithm(SignatureAlgorithm::MlDsa65)
            .unwrap();
        assert!(matches!(
            frozen.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::PqcRequired {
                preference: PqcSuitePreference::MlKemFirst
            }
        ));
        assert_eq!(frozen.handshake.encode_bytes(), wire_bytes);
        assert_eq!(
            frozen
                .local_crypto_suite_policy
                .control_path_signing_algorithm(),
            SignatureAlgorithm::MlDsa65
        );
        assert!(!suites.is_empty());
        assert!(suites.iter().all(|suite| {
            CryptoSuite::from_id(*suite).signature == SignatureAlgorithm::MlDsa65
        }));

        let (classic_lease, suites) = preferred
            .for_control_path_signing_algorithm(SignatureAlgorithm::Ed25519)
            .unwrap();
        assert!(matches!(
            classic_lease.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::ClassicOnly
        ));
        assert_eq!(classic_lease.handshake.encode_bytes(), wire_bytes);
        assert_eq!(suites, CryptoSuiteId::classic());

        let classic = ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            wire,
            LocalCryptoSuitePolicy::ClassicOnly,
            ConnectionTrustPolicy::default(),
        );
        let (classic, suites) = classic
            .for_control_path_signing_algorithm(SignatureAlgorithm::Ed25519)
            .unwrap();
        assert_eq!(
            classic
                .local_crypto_suite_policy
                .control_path_signing_algorithm(),
            SignatureAlgorithm::Ed25519
        );
        assert_eq!(suites, CryptoSuiteId::classic());
        assert!(
            classic
                .for_control_path_signing_algorithm(SignatureAlgorithm::MlDsa65)
                .is_err()
        );

        let required = ConnectionSecurityPolicy::new(
            HandshakePolicy::strict_pqc(),
            ConnectionTrustPolicy::default(),
        );
        assert!(
            required
                .for_control_path_signing_algorithm(SignatureAlgorithm::Ed25519)
                .is_err()
        );
    }
}
