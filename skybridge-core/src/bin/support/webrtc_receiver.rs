use anyhow::{Context, Result, anyhow, bail};
use skybridge_core::crypto::suite::CryptoSuiteId;
use skybridge_core::p2p::{
    CryptoTier, HandshakePolicy, LocalCryptoSuitePolicy, PairingIdentityExchangePayload,
    PeerIdentity, PqcSuitePreference,
};
use skybridge_core::webrtc::{CrossNetworkEvent, WebRtcCrossNetworkHandle};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

pub(crate) const CROSS_NETWORK_EVENT_QUEUE_ITEMS: usize = 4;
pub(crate) const CONNECTION_CODE_ENVIRONMENT: &str = "SKYBRIDGE_CONNECTION_CODE";
pub(crate) const CLIENT_API_KEY_ENVIRONMENT: &str = "SKYBRIDGE_CLIENT_API_KEY";
const RECEIVER_SESSION_CLOSE_TIMEOUT: Duration = Duration::from_secs(25);

pub(crate) struct ReceiverCryptoMode {
    pub(crate) identity_suites: &'static [CryptoSuiteId],
    pub(crate) policy: HandshakePolicy,
    pub(crate) local_crypto_suite_policy: LocalCryptoSuitePolicy,
    pub(crate) exact_offered_suites: Option<Vec<CryptoSuiteId>>,
}

pub(crate) fn optional_nonempty_environment(name: &str) -> Result<Option<String>> {
    normalize_environment_value(name, std::env::var(name))
}

pub(crate) fn environment_or_default(name: &str, default: &str) -> Result<String> {
    Ok(optional_nonempty_environment(name)?.unwrap_or_else(|| default.to_string()))
}

pub(crate) fn required_secret_environment(name: &str) -> Result<String> {
    normalize_required_environment_value(name, std::env::var(name))
}

pub(crate) fn reject_secret_argument(argument: &str) -> Result<()> {
    for (flag, environment) in [
        ("--code", CONNECTION_CODE_ENVIRONMENT),
        ("--client-api-key", CLIENT_API_KEY_ENVIRONMENT),
    ] {
        let is_inline_value = argument
            .strip_prefix(flag)
            .is_some_and(|suffix| suffix.starts_with('='));
        if argument == flag || is_inline_value {
            bail!("{flag} is not accepted; set {environment}");
        }
    }
    Ok(())
}

pub(crate) fn parse_positive_u64_argument(flag: &str, value: Option<String>) -> Result<u64> {
    let value = value.ok_or_else(|| anyhow!("missing value for {flag}"))?;
    let parsed = value
        .parse::<u64>()
        .with_context(|| format!("parse {flag} as a positive integer"))?;
    if parsed == 0 {
        bail!("{flag} must be greater than zero");
    }
    Ok(parsed)
}

pub(crate) fn validate_crypto_mode_flags(require_pqc: bool, classic_only: bool) -> Result<()> {
    if require_pqc && classic_only {
        bail!("--require-pqc and --classic-only are mutually exclusive");
    }
    Ok(())
}

pub(crate) fn receiver_crypto_mode(
    require_pqc: bool,
    classic_only: bool,
) -> Result<ReceiverCryptoMode> {
    validate_crypto_mode_flags(require_pqc, classic_only)?;
    let policy = if require_pqc {
        HandshakePolicy::strict_pqc()
    } else if classic_only {
        HandshakePolicy {
            require_pqc: false,
            allow_classic_fallback: false,
            minimum_tier: CryptoTier::Classic,
            require_secure_enclave_pop: false,
        }
    } else {
        HandshakePolicy::default_policy()
    };
    let identity_suites = if classic_only {
        CryptoSuiteId::classic()
    } else {
        CryptoSuiteId::all()
    };
    let local_crypto_suite_policy = if classic_only {
        LocalCryptoSuitePolicy::ClassicOnly
    } else if require_pqc {
        LocalCryptoSuitePolicy::PqcRequired {
            preference: PqcSuitePreference::HybridFirst,
        }
    } else {
        LocalCryptoSuitePolicy::PqcPreferred {
            preference: PqcSuitePreference::HybridFirst,
        }
    };
    let exact_offered_suites = classic_only.then(|| CryptoSuiteId::classic().to_vec());
    Ok(ReceiverCryptoMode {
        identity_suites,
        policy,
        local_crypto_suite_policy,
        exact_offered_suites,
    })
}

pub(crate) async fn require_pairing_matches_authenticated_peer(
    handle: &WebRtcCrossNetworkHandle,
    payload: &PairingIdentityExchangePayload,
) -> Result<()> {
    let peer_identity = handle
        .peer_identity()
        .await
        .ok_or_else(|| anyhow!("pairing arrived without an authenticated peer"))?;
    validate_pairing_identity_fields(&peer_identity, payload)?;
    handle
        .validate_pairing_identity(payload)
        .await
        .context("bind pairing identity to the authenticated WebRTC session")?;
    Ok(())
}

pub(crate) async fn finish_receiver_session<T, PublishSuccess>(
    primary_result: Result<T>,
    handle: &WebRtcCrossNetworkHandle,
    publish_success: PublishSuccess,
) -> Result<()>
where
    PublishSuccess: FnOnce(T) -> Result<()>,
{
    let close_result =
        match tokio::time::timeout(RECEIVER_SESSION_CLOSE_TIMEOUT, handle.close()).await {
            Ok(result) => result.context("close WebRTC receiver session"),
            Err(_) => Err(anyhow!(
                "close WebRTC receiver session exceeded its {}ms deadline",
                RECEIVER_SESSION_CLOSE_TIMEOUT.as_millis()
            )),
        };
    finish_receiver_session_after_close(primary_result, close_result, publish_success)
}

fn finish_receiver_session_after_close<T, PublishSuccess>(
    primary_result: Result<T>,
    close_result: Result<()>,
    publish_success: PublishSuccess,
) -> Result<()>
where
    PublishSuccess: FnOnce(T) -> Result<()>,
{
    let success = merge_receiver_and_close_results(primary_result, close_result)?;
    publish_success(success)
}

fn merge_receiver_and_close_results<T>(
    primary_result: Result<T>,
    close_result: Result<()>,
) -> Result<T> {
    match (primary_result, close_result) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(primary), Ok(())) => Err(primary),
        (Ok(_), Err(close)) => Err(close),
        (Err(primary), Err(close)) => {
            Err(primary.context(format!("WebRTC receiver cleanup also failed: {close:#}")))
        }
    }
}

fn validate_pairing_identity_fields(
    peer_identity: &PeerIdentity,
    payload: &PairingIdentityExchangePayload,
) -> Result<()> {
    if peer_identity.device_id.trim().is_empty()
        || peer_identity.public_key_fingerprint.trim().is_empty()
        || payload.device_id != peer_identity.device_id
    {
        bail!("pairing identity does not match the authenticated peer");
    }
    Ok(())
}

pub(crate) fn receiver_deadline_after(now: Instant, timeout_seconds: u64) -> Result<Instant> {
    now.checked_add(Duration::from_secs(timeout_seconds))
        .ok_or_else(|| anyhow!("receiver timeout exceeds the supported monotonic-clock range"))
}

pub(crate) fn ensure_event_mailbox_healthy(
    terminal: &mut watch::Receiver<Option<&'static str>>,
) -> Result<()> {
    loop {
        if let Some(reason) = *terminal.borrow_and_update() {
            bail!(reason);
        }
        match terminal.has_changed() {
            Ok(true) => continue,
            Ok(false) => return Ok(()),
            Err(_) => bail!("cross-network event terminal owner closed"),
        }
    }
}

fn normalize_environment_value(
    name: &str,
    value: Result<String, std::env::VarError>,
) -> Result<Option<String>> {
    match value {
        Ok(value) if value.trim().is_empty() => bail!("{name} must not be empty"),
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} contains non-Unicode data"),
    }
}

fn normalize_required_environment_value(
    name: &str,
    value: Result<String, std::env::VarError>,
) -> Result<String> {
    normalize_environment_value(name, value)?.ok_or_else(|| anyhow!("{name} is required"))
}

#[derive(Clone)]
pub(crate) struct CrossNetworkEventMailbox {
    events: mpsc::Sender<CrossNetworkEvent>,
    terminal: watch::Sender<Option<&'static str>>,
}

impl CrossNetworkEventMailbox {
    pub(crate) fn bounded() -> (
        Self,
        mpsc::Receiver<CrossNetworkEvent>,
        watch::Receiver<Option<&'static str>>,
    ) {
        let (events, receiver) = mpsc::channel(CROSS_NETWORK_EVENT_QUEUE_ITEMS);
        let (terminal, terminal_receiver) = watch::channel(None);
        (Self { events, terminal }, receiver, terminal_receiver)
    }

    pub(crate) fn try_send(&self, event: CrossNetworkEvent) {
        if let Err(error) = self.events.try_send(event) {
            let reason = match error {
                mpsc::error::TrySendError::Full(_) => {
                    "cross-network event queue exceeded its bounded capacity"
                }
                mpsc::error::TrySendError::Closed(_) => "cross-network event consumer closed",
            };
            self.terminal.send_replace(Some(reason));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    use skybridge_core::crypto::SignatureAlgorithm;
    use skybridge_core::discovery::Platform;
    use skybridge_core::p2p::SwiftDateSeconds;

    fn status(index: usize) -> CrossNetworkEvent {
        CrossNetworkEvent::Status {
            session_id: "bounded-test-session".to_string(),
            message: format!("event-{index}"),
        }
    }

    fn pairing_payload(device_id: &str) -> PairingIdentityExchangePayload {
        PairingIdentityExchangePayload {
            file_transfer_port: None,
            capabilities: None,
            account_display_name: None,
            nebula_id: None,
            protocol_identity_public_keys: None,
            device_id: device_id.to_string(),
            kem_public_keys: Vec::new(),
            device_name: None,
            model_name: None,
            platform: None,
            os_version: None,
            chip: None,
            remote_video_formats: None,
            sent_at: SwiftDateSeconds(0.0),
        }
    }

    #[test]
    fn exact_capacity_plus_one_fails_closed() {
        let (mailbox, _events, terminal) = CrossNetworkEventMailbox::bounded();
        for index in 0..CROSS_NETWORK_EVENT_QUEUE_ITEMS {
            mailbox.try_send(status(index));
            assert!(terminal.borrow().is_none());
        }
        mailbox.try_send(status(CROSS_NETWORK_EVENT_QUEUE_ITEMS));
        assert_eq!(
            *terminal.borrow(),
            Some("cross-network event queue exceeded its bounded capacity")
        );
    }

    #[test]
    fn closed_consumer_fails_closed() {
        let (mailbox, events, terminal) = CrossNetworkEventMailbox::bounded();
        drop(events);
        mailbox.try_send(status(0));
        assert_eq!(
            *terminal.borrow(),
            Some("cross-network event consumer closed")
        );
    }

    #[test]
    fn receiver_result_preserves_primary_and_close_failures() {
        let combined = merge_receiver_and_close_results::<()>(
            Err(anyhow!("primary-sentinel")),
            Err(anyhow!("close-sentinel")),
        )
        .unwrap_err();
        let rendered = format!("{combined:#}");
        assert!(rendered.contains("primary-sentinel"));
        assert!(rendered.contains("close-sentinel"));

        let close_only =
            merge_receiver_and_close_results(Ok(7_u8), Err(anyhow!("close-only"))).unwrap_err();
        assert!(format!("{close_only:#}").contains("close-only"));
        assert_eq!(
            merge_receiver_and_close_results(Ok(7_u8), Ok(())).unwrap(),
            7
        );
    }

    #[test]
    fn receiver_success_is_published_only_after_close_succeeds() {
        let mut published = false;
        let close_failure =
            finish_receiver_session_after_close(Ok(7_u8), Err(anyhow!("close-failed")), |_| {
                published = true;
                Ok(())
            });
        assert!(close_failure.is_err());
        assert!(!published);

        finish_receiver_session_after_close(Ok(7_u8), Ok(()), |value| {
            assert_eq!(value, 7);
            published = true;
            Ok(())
        })
        .unwrap();
        assert!(published);
    }

    #[test]
    fn pairing_fields_must_match_the_authenticated_peer_exactly() {
        let mut peer = PeerIdentity {
            device_id: "authenticated-peer".to_string(),
            public_key_fingerprint: "fingerprint".to_string(),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1; 32],
            kem_public_key: Vec::new(),
            platform: Platform::Ubuntu,
            protocol_version: "1".to_string(),
        };
        assert!(
            validate_pairing_identity_fields(&peer, &pairing_payload("authenticated-peer")).is_ok()
        );
        assert!(
            validate_pairing_identity_fields(&peer, &pairing_payload("different-peer")).is_err()
        );
        peer.public_key_fingerprint.clear();
        assert!(
            validate_pairing_identity_fields(&peer, &pairing_payload("authenticated-peer"))
                .is_err()
        );
    }

    #[test]
    fn environment_values_default_only_when_absent() {
        assert_eq!(
            normalize_environment_value("TEST_ENV", Err(std::env::VarError::NotPresent)).unwrap(),
            None
        );
        assert!(
            normalize_environment_value("TEST_ENV", Ok("  ".to_string())).is_err(),
            "an explicitly empty value must not select a default"
        );
        assert!(
            normalize_environment_value(
                "TEST_ENV",
                Err(std::env::VarError::NotUnicode(OsString::from("invalid"))),
            )
            .is_err(),
            "non-Unicode configuration must fail closed"
        );
    }

    #[test]
    fn required_secret_environment_fails_closed_without_echoing_values() {
        let secret = "never-echo-this-secret";
        for name in [CONNECTION_CODE_ENVIRONMENT, CLIENT_API_KEY_ENVIRONMENT] {
            let missing =
                normalize_required_environment_value(name, Err(std::env::VarError::NotPresent))
                    .unwrap_err()
                    .to_string();
            assert_eq!(missing, format!("{name} is required"));

            for empty_value in ["", " \t\n"] {
                let empty = normalize_required_environment_value(name, Ok(empty_value.to_string()))
                    .unwrap_err()
                    .to_string();
                assert_eq!(empty, format!("{name} must not be empty"));
                assert!(!empty.contains(secret));
            }

            assert_eq!(
                normalize_required_environment_value(name, Ok(secret.to_string())).unwrap(),
                secret
            );

            #[cfg(unix)]
            let non_unicode = {
                use std::os::unix::ffi::OsStringExt;

                normalize_required_environment_value(
                    name,
                    Err(std::env::VarError::NotUnicode(OsString::from_vec(vec![
                        0xff,
                    ]))),
                )
                .unwrap_err()
                .to_string()
            };
            #[cfg(unix)]
            assert_eq!(non_unicode, format!("{name} contains non-Unicode data"));
        }
    }

    #[test]
    fn secret_arguments_are_rejected_without_echoing_inline_values() {
        let secret = "never-echo-this-secret";
        for argument in [
            "--code",
            "--client-api-key",
            "--code=never-echo-this-secret",
            "--client-api-key=never-echo-this-secret",
        ] {
            let error = reject_secret_argument(argument).unwrap_err().to_string();
            assert!(error.contains("is not accepted"));
            assert!(!error.contains(secret));
        }
        assert!(reject_secret_argument("--device-name").is_ok());
    }

    #[test]
    fn positive_u64_arguments_enforce_zero_and_numeric_boundaries() {
        assert!(parse_positive_u64_argument("--timeout", None).is_err());
        assert!(parse_positive_u64_argument("--timeout", Some("0".to_string())).is_err());
        assert_eq!(
            parse_positive_u64_argument("--timeout", Some("1".to_string())).unwrap(),
            1
        );
        assert_eq!(
            parse_positive_u64_argument("--timeout", Some(u64::MAX.to_string())).unwrap(),
            u64::MAX
        );
        assert!(
            parse_positive_u64_argument("--timeout", Some("18446744073709551616".to_string()),)
                .is_err()
        );
    }

    #[test]
    fn crypto_mode_flags_have_one_canonical_mutual_exclusion_rule() {
        assert!(validate_crypto_mode_flags(false, false).is_ok());
        assert!(validate_crypto_mode_flags(true, false).is_ok());
        assert!(validate_crypto_mode_flags(false, true).is_ok());
        assert!(validate_crypto_mode_flags(true, true).is_err());
    }

    #[test]
    fn receiver_crypto_modes_bind_policy_and_exact_session_suites() {
        let strict = receiver_crypto_mode(true, false).unwrap();
        assert_eq!(strict.identity_suites, CryptoSuiteId::all());
        assert!(strict.policy.require_pqc);
        assert!(!strict.policy.allow_classic_fallback);
        assert!(matches!(
            strict.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::PqcRequired { .. }
        ));
        assert!(strict.exact_offered_suites.is_none());

        let default = receiver_crypto_mode(false, false).unwrap();
        assert_eq!(default.identity_suites, CryptoSuiteId::all());
        assert!(!default.policy.require_pqc);
        assert!(default.policy.allow_classic_fallback);
        assert!(matches!(
            default.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::PqcPreferred { .. }
        ));
        assert!(default.exact_offered_suites.is_none());

        let classic = receiver_crypto_mode(false, true).unwrap();
        assert_eq!(classic.identity_suites, CryptoSuiteId::classic());
        assert!(!classic.policy.require_pqc);
        assert!(!classic.policy.allow_classic_fallback);
        assert_eq!(classic.policy.minimum_tier, CryptoTier::Classic);
        assert_eq!(
            classic.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::ClassicOnly
        );
        assert_eq!(
            classic.exact_offered_suites.as_deref(),
            Some(CryptoSuiteId::classic())
        );
        let exact_classic = classic
            .exact_offered_suites
            .as_deref()
            .expect("classic mode exact allowlist");
        assert!(exact_classic.contains(&CryptoSuiteId::X25519Aes256GcmEd25519));
        assert!(!exact_classic.contains(&CryptoSuiteId::MlKem768Aes256GcmMlDsa65));
        assert!(receiver_crypto_mode(true, true).is_err());
    }

    #[test]
    fn receiver_deadline_rejects_instant_overflow() {
        let now = Instant::now();
        assert!(receiver_deadline_after(now, 1).is_ok());
        assert!(receiver_deadline_after(now, u64::MAX).is_err());
    }

    #[test]
    fn terminal_mailbox_state_wins_over_an_already_queued_success_event() {
        let (mailbox, mut events, mut terminal) = CrossNetworkEventMailbox::bounded();
        mailbox.try_send(CrossNetworkEvent::HandshakeEstablished {
            session_id: "redacted-session".to_string(),
            peer_device_id: Some("0123456789._:-ab".to_string()),
        });
        for index in 1..CROSS_NETWORK_EVENT_QUEUE_ITEMS {
            mailbox.try_send(status(index));
        }
        mailbox.try_send(status(CROSS_NETWORK_EVENT_QUEUE_ITEMS));

        assert!(ensure_event_mailbox_healthy(&mut terminal).is_err());
        assert!(matches!(
            events.try_recv(),
            Ok(CrossNetworkEvent::HandshakeEstablished { .. })
        ));
    }

    #[test]
    fn closed_terminal_owner_fails_the_success_gate() {
        let (mailbox, _events, mut terminal) = CrossNetworkEventMailbox::bounded();
        drop(mailbox);
        assert!(ensure_event_mailbox_healthy(&mut terminal).is_err());
    }
}
