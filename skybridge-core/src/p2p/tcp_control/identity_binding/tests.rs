use super::*;
use crate::crypto::suite::CryptoSuiteId;
use crate::p2p::{
    ConnectionTrustPolicy, HandshakePolicy, PairingAdmissionCoordinator, SwiftDateSeconds,
};
use uuid::Uuid;

const ML: CryptoSuiteId = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
fn participant() -> LocalIdentity {
    LocalIdentity::generate(Uuid::new_v4().to_string(), &[ML]).unwrap()
}
fn policy() -> ConnectionSecurityPolicy {
    ConnectionSecurityPolicy::new(
        HandshakePolicy::default_policy(),
        ConnectionTrustPolicy::default(),
    )
}

#[test]
fn canonical_bytes_match_apple_and_windows_but_the_golden_never_grants_a_pin() {
    let now = SwiftDateSeconds(721_692_800.);
    let later = SwiftDateSeconds(now.0 + 300.);
    let r = Request {
        version: 3,
        transaction_id: Uuid::parse_str("00112233-4455-6677-8899-AABBCCDDEEFF").unwrap(),
        requester_device_id: "id:ios-golden".into(),
        target_device_id: "id:mac-golden".into(),
        requested_protocol_signing_algorithms: vec!["Ed25519".into()],
        requester_protocol_signing_algorithm: "Ed25519".into(),
        requester_protocol_identity_public_key: vec![0x22; 32],
        requester_protocol_identity_fingerprint: "a".repeat(64),
        requester_signature: vec![0x11; 64],
        nonce: (0..24).collect(),
        sent_at: now,
        policy_require_pqc: true,
        policy_allow_classic_fallback: false,
        route_scope: "lan".into(),
        bonjour_endpoint_digest: Some("c".repeat(64)),
    };
    let c = Candidate {
        version: 2,
        transaction_id: r.transaction_id,
        device_id: r.target_device_id.clone(),
        aliases: vec!["id:mac-golden".into(), "bonjour:mac-golden@local.".into()],
        protocol_signing_algorithm: "Ed25519".into(),
        protocol_identity_public_key: vec![0x44; 32],
        protocol_identity_fingerprint: "b".repeat(64),
        device_name: Some("Golden Mac".into()),
        sent_at: now,
        expires_at: later,
        request_nonce: r.nonce.clone(),
        request_hash_hex: r.hash().unwrap(),
        signature: vec![0x33; 64],
        policy_require_pqc: true,
        policy_allow_classic_fallback: false,
        route_scope: "lan".into(),
        bonjour_endpoint_digest: r.bonjour_endpoint_digest.clone(),
    };
    let mut v = Confirm::unsigned(&r, &c, now, later, vec![0x55; 24]).unwrap();
    v.requester_signature = vec![0x66; 64];
    let ack = Ack::unsigned(&v, now, later).unwrap();
    assert_eq!(
        r.hash().unwrap(),
        "0b57a8713f6eba3c41061d38c1b33dcfa11750885976f0d5828916d3ac8f01ad"
    );
    assert_eq!(
        c.hash().unwrap(),
        "4cbf643a7041361d658f6ba4d7960ec42a962e76275e38098de6a09ebf581e1a"
    );
    assert_eq!(
        hex::encode(c.sas(&r).unwrap()),
        "724f79895460bfcb6e7136e637998b22285dca087573ed257678293c95ecd950"
    );
    assert_eq!(
        v.hash().unwrap(),
        "78a1f5b29b7535479de0ea576fb778624b5bab359483e3024bbb61acf223566a"
    );
    assert_eq!(
        crate::p2p::signed_kem_refresh::sha256_hex(&ack.text().unwrap()),
        "f6edad1347d9b1bd805e326491ca5a4fe52870dbfed233af6fc56ee38a89f760"
    );
    assert!(r.shape().is_err());
}

#[tokio::test]
async fn all_four_signatures_and_the_whole_transcript_are_required() {
    let a = participant();
    let b = participant();
    let r = Request::create(&a, b.device_id()).await.unwrap();
    r.verify_request(&b).await.unwrap();
    let c = Candidate::create(&r, &b).await.unwrap();
    let pin = &c.protocol_identity_fingerprint;
    c.verify_candidate(&r, pin).await.unwrap();
    let v = Confirm::create(&r, &c, &a).await.unwrap();
    v.verify_confirm(&r, &c).await.unwrap();
    let ack = Ack::create(&v, &b).await.unwrap();
    ack.verify_ack(&r, &c, &v).await.unwrap();
    let mut bad = r.clone();
    bad.requester_signature[0] ^= 1;
    assert!(bad.verify_request(&b).await.is_err());
    assert!(r.verify_request(&participant()).await.is_err());
    let mut bad = c.clone();
    bad.signature[0] ^= 1;
    assert!(bad.verify_candidate(&r, pin).await.is_err());
    assert!(c.verify_candidate(&r, &"0".repeat(64)).await.is_err());
    let mut bad = v.clone();
    bad.requester_signature[0] ^= 1;
    assert!(bad.verify_confirm(&r, &c).await.is_err());
    let mut bad = v.clone();
    bad.confirmation_nonce[0] ^= 1;
    assert!(ack.verify_ack(&r, &c, &bad).await.is_err());
    let mut bad = ack.clone();
    bad.responder_signature[0] ^= 1;
    assert!(bad.verify_ack(&r, &c, &v).await.is_err());
    let mut bad = ack.clone();
    bad.accepted = false;
    assert!(bad.verify_ack(&r, &c, &v).await.is_err());
    let mut bad = ack;
    bad.expires_at = SwiftDateSeconds(v.expires_at.0 + 1.);
    assert!(bad.verify_ack(&r, &c, &v).await.is_err());
    let mut bad = r;
    bad.policy_allow_classic_fallback = true;
    assert!(bad.shape().is_err());
}

#[tokio::test]
async fn responder_requires_live_policy_and_the_exact_local_decision_before_writing() {
    let b = participant();
    let policies = ConnectionSecurityPolicyPublisher::new(policy());
    let responder = Responder::new(policies.clone());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let prompt: TcpControlCallback = std::sync::Arc::new(move |event| tx.send(event).unwrap());
    for scenario in ["reject", "policy", "unrelated", "restored", "approve"] {
        let a = participant();
        let r = Request::create(&a, b.device_id()).await.unwrap();
        let request =
            || responder.process(Envelope::Request(r.clone()), &b, policy(), Some(&prompt));
        let first = request().await.unwrap();
        let bytes = first.encode().unwrap();
        let retry = request().await.unwrap();
        assert_eq!(bytes, retry.encode().unwrap());
        let Envelope::Candidate(c) = serde_json::from_slice(&bytes).unwrap() else {
            panic!("expected candidate")
        };
        assert!(
            rx.try_recv().is_err(),
            "unsent candidate displayed a number"
        );
        let mut other_candidate = c.clone();
        other_candidate.signature[0] ^= 1;
        responder
            .sent(&Envelope::Candidate(other_candidate), Some(&prompt))
            .unwrap();
        assert!(
            rx.try_recv().is_err(),
            "a different candidate displayed the code"
        );
        responder.sent(&first, Some(&prompt)).unwrap();
        responder.sent(&retry, Some(&prompt)).unwrap();
        let event = rx.try_recv().unwrap();
        let debug = format!("{event:?}");
        let TcpControlEvent::IdentityBindingCode { preview } = event else {
            panic!("receiver requested a decision before verifying the signed confirmation")
        };
        assert!(rx.try_recv().is_err());
        let pin = c.protocol_identity_fingerprint.clone();
        c.verify_candidate(&r, &pin).await.unwrap();
        let other = c.approval(&r, true).unwrap();
        let code = other.verification_code().to_owned();
        assert!(preview.wait_until_visible().await);
        assert!(preview.visible() == Some((a.device_id(), code.as_str())));
        assert!(!debug.contains(&code) && !debug.contains(a.device_id()));
        assert!(!TrustStore::load().unwrap().is_trusted(a.device_id()));
        let v = Confirm::create(&r, &c, &a).await.unwrap();
        let mut bad = v.clone();
        bad.requester_signature[0] ^= 1;
        assert!(
            responder
                .process(Envelope::Confirm(bad), &b, policy(), Some(&prompt))
                .await
                .is_err()
        );
        assert!(preview.visible().is_some() && rx.try_recv().is_err());
        let confirm =
            || responder.process(Envelope::Confirm(v.clone()), &b, policy(), Some(&prompt));
        let decide = async {
            let TcpControlEvent::IdentityBindingApprovalRequired {
                pairing,
                decision_tx,
            } = tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap()
                .unwrap()
            else {
                panic!("expected signed approval")
            };
            assert!(preview.visible().is_none());
            responder.sent(&retry, Some(&prompt)).unwrap();
            assert!(rx.try_recv().is_err());
            assert!(!TrustStore::load().unwrap().is_trusted(a.device_id()));
            assert!(pairing.verification_code() == code);
            let decision = match scenario {
                "reject" => PairingApprovalDecision::Denied,
                _ => PairingApprovalDecision::Approved(Box::new(
                    PairingAdmissionCoordinator::confirm_persistent_trust(
                        if scenario == "unrelated" {
                            other
                        } else {
                            pairing
                        },
                        &code,
                    )
                    .unwrap(),
                )),
            };
            decision_tx.send(decision).unwrap();
            if matches!(scenario, "policy" | "restored") {
                policies.publish_invalid();
            }
            // Identical policy reloads should preserve a comparison in progress.
            if scenario != "policy" {
                policies.publish_valid(policy());
            }
        };
        let (outcome, ()) = tokio::join!(confirm(), decide);
        responder.sent(&retry, Some(&prompt)).unwrap();
        assert!(rx.try_recv().is_err() && preview.visible().is_none());
        policies.publish_valid(policy());
        let store = TrustStore::load().unwrap();
        if scenario == "approve" {
            let reply = outcome.unwrap().encode().unwrap();
            let Envelope::Ack(ack) = serde_json::from_slice(&reply).unwrap() else {
                panic!("expected final acknowledgement")
            };
            ack.verify_ack(&r, &c, &v).await.unwrap();
            assert!(store.is_trusted(a.device_id()));
            assert!(store.peer_kem_keys(a.device_id()).is_empty());
            assert_eq!(reply, confirm().await.unwrap().encode().unwrap());
            assert!(rx.try_recv().is_err());
            TrustStore::load()
                .unwrap()
                .remove_peer(a.device_id())
                .unwrap();
            assert!(confirm().await.is_err());
        } else {
            assert!(outcome.is_err());
            assert!(!store.is_trusted(a.device_id()));
        }
    }
}

#[tokio::test]
async fn candidate_display_expires_and_remembered_visibility_does_not_grant_a_decision() {
    use tokio::time::timeout;
    let a = participant();
    let b = participant();
    let policies = ConnectionSecurityPolicyPublisher::new(policy());
    let r = Request::create(&a, b.device_id()).await.unwrap();
    let c = Candidate::create(&r, &b).await.unwrap();
    let mut pairing = c.approval(&r, false).unwrap();
    let (owner, display) = tokio::sync::watch::channel(());
    let preview = PairingCodePreview::new(&pairing, true, policies.pairing_watch(), display);
    assert!(preview.visible().is_none());
    assert!(
        timeout(Duration::from_secs(6), preview.wait_until_visible())
            .await
            .unwrap()
    );
    assert!(preview.visible() == Some((a.device_id(), pairing.verification_code())));
    drop(owner);
    timeout(Duration::from_secs(1), preview.wait_until_retired())
        .await
        .unwrap();
    assert!(preview.visible().is_none());

    let (_owner, display) = tokio::sync::watch::channel(());
    pairing.expires_at = Instant::now() + Duration::from_millis(150);
    let expiring = PairingCodePreview::new(&pairing, false, policies.pairing_watch(), display);
    assert!(expiring.visible().is_some());
    timeout(Duration::from_secs(2), expiring.wait_until_retired())
        .await
        .unwrap();
    assert!(expiring.visible().is_none());
    assert!(!TrustStore::load().unwrap().is_trusted(a.device_id()));
}

#[tokio::test]
async fn confirmation_never_replaces_an_unrelated_number_or_revives_a_revoked_policy() {
    let a = participant();
    let b = participant();
    let policies = ConnectionSecurityPolicyPublisher::new(policy());
    let responder = Responder::new(policies.clone());
    let (tx, mut events) = tokio::sync::mpsc::unbounded_channel();
    let prompt: TcpControlCallback = std::sync::Arc::new(move |event| tx.send(event).unwrap());
    let mut open = Vec::new();
    for _ in 0..2 {
        let request = Request::create(&a, b.device_id()).await.unwrap();
        let reply = responder
            .process(
                Envelope::Request(request.clone()),
                &b,
                policy(),
                Some(&prompt),
            )
            .await
            .unwrap();
        responder.sent(&reply, Some(&prompt)).unwrap();
        let Envelope::Candidate(candidate) = reply else {
            panic!("no signed candidate")
        };
        let TcpControlEvent::IdentityBindingCode { preview } = events.try_recv().unwrap() else {
            panic!("no preview")
        };
        let confirmation = Confirm::create(&request, &candidate, &a).await.unwrap();
        open.push((preview, confirmation));
    }
    let (first, confirm) = open.pop().unwrap();
    let (other, next) = open.pop().unwrap();
    assert!(first.visible().is_some() && other.visible().is_some());
    let finish = responder.process(Envelope::Confirm(confirm), &b, policy(), Some(&prompt));
    let deny = async {
        let Some(TcpControlEvent::IdentityBindingApprovalRequired { decision_tx, .. }) =
            tokio::time::timeout(Duration::from_secs(3), events.recv())
                .await
                .unwrap()
        else {
            panic!("expected confirmation")
        };
        assert!(first.visible().is_none() && other.visible().is_some());
        decision_tx.send(PairingApprovalDecision::Denied).unwrap();
    };
    let (outcome, ()) = tokio::join!(finish, deny);
    assert!(outcome.is_err() && other.visible().is_some());
    policies.publish_invalid();
    policies.publish_valid(policy());
    assert!(other.visible().is_none());
    assert!(
        responder
            .process(Envelope::Confirm(next), &b, policy(), Some(&prompt))
            .await
            .is_err()
    );
    assert!(events.try_recv().is_err() && !TrustStore::load().unwrap().is_trusted(a.device_id()));
}

// First-use classic MAIN asks both operators after Finished. Only the
// responder owns inbound resource admission, but both must settle consent.
#[tokio::test]
async fn classic_initiator_settles_approval_or_denial_before_granting_file_access() {
    use crate::{
        discovery::{DiscoveredDevice, Platform},
        p2p::{LocalCryptoSuitePolicy, TcpControlService},
        transfer::TransferKeyStore,
    };
    use std::sync::Arc;
    use tokio::{sync::mpsc, time::timeout};

    fn endpoint() -> (
        TcpControlService,
        Arc<TransferKeyStore>,
        mpsc::UnboundedReceiver<TcpControlEvent>,
    ) {
        // Distinct stable, non-UUID IDs keep these two endpoints independent
        // of the process-wide simultaneous-open arbiter.
        let id = format!("classic-{}", Uuid::new_v4().simple());
        let local = LocalIdentity::generate(id, CryptoSuiteId::all()).unwrap();
        let mut classic = policy();
        classic.local_crypto_suite_policy = LocalCryptoSuitePolicy::ClassicOnly;
        classic.handshake.allow_classic_fallback = false;
        let mut service = TcpControlService::new_with_policy_publisher(
            local,
            ConnectionSecurityPolicyPublisher::new(classic),
        );
        let keys = Arc::new(TransferKeyStore::new());
        let (tx, rx) = mpsc::unbounded_channel();
        service.set_transfer_key_store(keys.clone());
        service.on_event(move |event| tx.send(event).unwrap());
        (service, keys, rx)
    }

    async fn prompt(
        events: &mut mpsc::UnboundedReceiver<TcpControlEvent>,
        expected: &str,
    ) -> (
        ValidatedPairingIdentity,
        oneshot::Sender<PairingApprovalDecision>,
    ) {
        let mut owner = None;
        loop {
            match events.recv().await.unwrap() {
                TcpControlEvent::Listening { .. }
                | TcpControlEvent::IncomingAccepted { .. }
                | TcpControlEvent::OutgoingConnected { .. } => {}
                TcpControlEvent::HandshakeEstablished {
                    connection_id,
                    persistently_trusted: false,
                    suite: CryptoSuiteId::X25519Aes256GcmEd25519,
                    session_keys,
                    ..
                } => {
                    assert!(
                        owner
                            .replace((connection_id, session_keys.transcript_hash.clone()))
                            .is_none()
                    );
                }
                TcpControlEvent::PairingApprovalRequired {
                    connection_id,
                    pairing,
                    decision_tx,
                    ..
                } => {
                    assert_eq!(
                        owner,
                        Some((connection_id, pairing.transcript_hash().to_vec()))
                    );
                    assert_eq!(pairing.peer().device_id, expected);
                    assert_eq!(
                        pairing.peer().signing_algorithm,
                        SignatureAlgorithm::Ed25519
                    );
                    return (pairing, decision_tx);
                }
                other => panic!("expected a first classic comparison, got {other:?}"),
            }
        }
    }

    for accept in [true, false] {
        let (receiver, _, mut inbound) = endpoint();
        let (sender, keys, mut outbound) = endpoint();
        let listener = receiver
            .start_listening_ready("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let target = receiver.identity.device_id();
        let pin = receiver
            .identity
            .discovery_fingerprint(receiver.policy_for_new_connection().unwrap())
            .unwrap();
        let mut device = DiscoveredDevice::new(
            target.to_owned(),
            "Receiver".into(),
            pin.clone(),
            Platform::Linux,
        );
        device.protocol_version = "2".into();
        let address = listener.local_addr();
        device.addresses.push(address);
        let connection = sender
            .prepare_discovered_connection(&device, address, 0, Duration::from_secs(4))
            .await
            .unwrap()
            .activate()
            .unwrap();
        let ((a, decision), (b, reply)) = timeout(Duration::from_secs(5), async {
            tokio::join!(
                prompt(&mut outbound, target),
                prompt(&mut inbound, sender.identity.device_id())
            )
        })
        .await
        .unwrap();
        assert_eq!(a.verification_code(), b.verification_code());
        assert_eq!(a.transcript_hash(), b.transcript_hash());
        let code = b.verification_code().to_owned();
        let checked =
            PairingAdmissionCoordinator::confirm_persistent_trust(b, a.verification_code())
                .unwrap();
        reply
            .send(PairingApprovalDecision::Approved(Box::new(checked)))
            .unwrap();
        assert!(matches!(
            timeout(Duration::from_secs(4), inbound.recv())
                .await
                .unwrap(),
            Some(TcpControlEvent::PersistentTrustApproved {
                initiated_locally: false,
                persistently_trusted: true,
                ..
            })
        ));
        assert!(keys.recv_file_key(target).is_none());
        assert!(!TrustStore::load().unwrap().is_trusted(target));
        decision
            .send(if accept {
                let checked =
                    PairingAdmissionCoordinator::confirm_persistent_trust(a, &code).unwrap();
                PairingApprovalDecision::Approved(Box::new(checked))
            } else {
                PairingApprovalDecision::Denied
            })
            .unwrap();
        let result = timeout(Duration::from_secs(4), outbound.recv())
            .await
            .expect("the classic initiator did not process its local comparison")
            .unwrap();
        match result {
            TcpControlEvent::PersistentTrustApproved {
                connection_id,
                peer_identity: Some(peer),
                initiated_locally: true,
                persistently_trusted: true,
                ..
            } if accept => {
                assert_eq!(connection_id, connection.connection_id);
                assert_eq!(peer.device_id, target);
                assert_eq!(peer.public_key_fingerprint, pin);
                assert!(keys.recv_file_key(target).is_some());
            }
            TcpControlEvent::Failed { error, .. } if !accept => {
                assert!(error.contains("approval was denied"), "{error}");
                assert!(keys.recv_file_key(target).is_none());
            }
            other => panic!("unexpected classic comparison result: {other:?}"),
        }
        assert_eq!(TrustStore::load().unwrap().is_trusted(target), accept);
        connection.close().await.unwrap();
        listener.shutdown().await.unwrap();
        assert!(keys.recv_file_key(target).is_none());
        let mut store = TrustStore::load().unwrap();
        store.remove_peer(sender.identity.device_id()).unwrap();
        if accept {
            store.remove_peer(target).unwrap();
        }
    }
}

// Use two processes so that each side owns an independent trust store, SOA
// arbiter and transport. The private Unix socket models only the out-of-band
// human comparison. All four messages, SKR and MAIN travel over TCP.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn independent_desktops_pair_refresh_and_finish_before_installing_file_keys() {
    run_desktop_pairing(crate::discovery::Platform::Windows).await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_version_two_linux_advertisement_can_pair_and_reopen() {
    run_desktop_pairing(crate::discovery::Platform::Linux).await;
}

#[cfg(target_os = "linux")]
async fn run_desktop_pairing(platform: crate::discovery::Platform) {
    use crate::{discovery::DiscoveredDevice, p2p::TcpControlService, transfer::TransferKeyStore};
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{UnixListener, UnixStream},
        sync::mpsc,
        time::timeout,
    };

    async fn compare(
        ui: &mut mpsc::UnboundedReceiver<TcpControlEvent>,
        link: &mut UnixStream,
        expected: &str,
        initiating: bool,
    ) {
        let mut displayed = None;
        let (pairing, decision_tx) = loop {
            match ui.recv().await.unwrap() {
                TcpControlEvent::IdentityBindingCode { preview } => {
                    assert!(!initiating && displayed.is_none());
                    assert!(preview.wait_until_visible().await);
                    let (id, code) = preview.visible().unwrap();
                    assert_eq!(id, expected);
                    assert!(!TrustStore::load().unwrap().is_trusted(expected));
                    assert_eq!(code.len(), 6);
                    link.write_all(code.as_bytes()).await.unwrap();
                    displayed = Some((code.to_owned(), preview));
                }
                TcpControlEvent::IdentityBindingApprovalRequired {
                    pairing,
                    decision_tx,
                } => break (pairing, decision_tx),
                TcpControlEvent::Failed { error, .. } => panic!("binding stopped: {error}"),
                TcpControlEvent::HandshakeEstablished { .. } => {
                    panic!("handshake before six-digit approval")
                }
                _ => {}
            }
        };
        assert_eq!(pairing.peer().device_id, expected);
        assert!(!TrustStore::load().unwrap().is_trusted(expected));
        assert_eq!(pairing.verification_code().len(), 6);
        if initiating {
            link.write_all(pairing.verification_code().as_bytes())
                .await
                .unwrap();
        } else {
            let (code, preview) =
                displayed.expect("receiver must present a number before confirmation");
            assert!(preview.visible().is_none() && pairing.verification_code() == code);
        }
        let mut code = [0u8; 6];
        link.read_exact(&mut code).await.unwrap();
        let approval = PairingAdmissionCoordinator::confirm_persistent_trust(
            pairing,
            std::str::from_utf8(&code).unwrap(),
        )
        .unwrap();
        decision_tx
            .send(PairingApprovalDecision::Approved(Box::new(approval)))
            .unwrap();
    }
    async fn finish(
        ui: &mut mpsc::UnboundedReceiver<TcpControlEvent>,
        keys: &TransferKeyStore,
        link: &mut UnixStream,
        peer: &str,
        require_new_consent: bool,
    ) {
        let (transcript, id, outbound, code) = loop {
            match ui.recv().await.unwrap() {
                TcpControlEvent::Failed { error, .. } => {
                    panic!("control handshake stopped: {error}")
                }
                TcpControlEvent::HandshakeEstablished {
                    session_keys,
                    connection_id,
                    suite,
                    initiated_locally,
                    persistently_trusted,
                    peer_device_id,
                    ..
                } => {
                    assert!(suite.is_pqc());
                    // The inbound listener has no trusted discovery hint and
                    // can determine the ID only from encrypted identity exchange.
                    assert_eq!(initiated_locally, persistently_trusted);
                    assert_eq!(peer_device_id.as_deref(), initiated_locally.then_some(peer));
                    break (
                        session_keys.transcript_hash.clone(),
                        connection_id,
                        initiated_locally,
                        session_keys.pairing_verification_code(),
                    );
                }
                TcpControlEvent::IdentityBindingCode { .. }
                | TcpControlEvent::IdentityBindingApprovalRequired { .. }
                | TcpControlEvent::PairingApprovalRequired { .. }
                | TcpControlEvent::PersistentTrustApproved { .. } => {
                    panic!("unexpected approval before Finished")
                }
                _ => {}
            }
        };
        assert_eq!(transcript.len(), 32);
        if require_new_consent {
            if outbound {
                link.write_all(code.as_bytes()).await.unwrap();
            } else {
                let Some(TcpControlEvent::PairingApprovalRequired {
                    pairing,
                    decision_tx,
                    connection_id,
                    ..
                }) = ui.recv().await
                else {
                    panic!("the removed binding must require a new explicit approval");
                };
                assert_eq!(connection_id, id);
                assert_eq!(pairing.peer().device_id, peer);
                assert_eq!(pairing.transcript_hash(), transcript);
                assert!(!TrustStore::load().unwrap().is_trusted(peer));
                assert!(keys.recv_file_key(peer).is_none());
                let mut entered = [0u8; 6];
                link.read_exact(&mut entered).await.unwrap();
                let approved = PairingAdmissionCoordinator::confirm_persistent_trust(
                    pairing,
                    std::str::from_utf8(&entered).unwrap(),
                )
                .unwrap();
                decision_tx
                    .send(PairingApprovalDecision::Approved(Box::new(approved)))
                    .unwrap();
            }
        }
        if !outbound {
            let event = timeout(Duration::from_secs(4), ui.recv())
                .await
                .expect("inbound dashboard stayed pending after encrypted identity verification")
                .expect("missing inbound session owner");
            let TcpControlEvent::PersistentTrustApproved {
                peer_identity: Some(identity),
                peer_device_id: Some(device),
                session_keys,
                suite,
                connection_id,
                initiated_locally: false,
                persistently_trusted: true,
                ..
            } = event
            else {
                panic!("expected a verified inbound connection, got {event:?}");
            };
            let expected = TrustStore::load()
                .unwrap()
                .peer_pinned_fingerprint_for_algorithm(peer, SignatureAlgorithm::MlDsa65)
                .expect("the comparison must have committed the exact signer");
            assert_eq!(connection_id, id);
            assert_eq!(device, peer);
            assert_eq!(identity.device_id, peer);
            assert_eq!(identity.signing_algorithm, SignatureAlgorithm::MlDsa65);
            assert_eq!(identity.public_key_fingerprint, expected);
            assert_eq!(session_keys.transcript_hash, transcript);
            assert!(suite.is_pqc());
        }
        assert!(keys.recv_file_key(peer).is_some());
        link.write_all(&transcript).await.unwrap();
        let mut received = [0; 32];
        link.read_exact(&mut received).await.unwrap();
        assert_eq!(received.as_slice(), transcript);
    }
    fn verify_retired(
        ui: &mut mpsc::UnboundedReceiver<TcpControlEvent>,
        keys: &TransferKeyStore,
        peer: &str,
    ) {
        assert!(keys.recv_file_key(peer).is_none());
        // The owners have been joined. An idempotent pairing reply must not
        // re-issue a prompt or cause another authorization event.
        while let Ok(event) = ui.try_recv() {
            assert!(
                matches!(event, TcpControlEvent::Disconnected { .. }),
                "unexpected late event: {event:?}"
            );
        }
    }
    const LINK: &str = "SKYBRIDGE_TEST_PIB_COMPARISON_SOCKET";
    timeout(Duration::from_secs(35), async {
        let local = participant();
        let my_id = local.device_id().to_owned();
        let pin = local.discovery_fingerprint(policy()).unwrap();
        assert_eq!(
            pin,
            proof::fingerprint(
                local
                    .signing_public_key(SignatureAlgorithm::MlDsa65)
                    .unwrap()
            )
        );
        let (tx, mut ui) = mpsc::unbounded_channel();
        let mut service = TcpControlService::new(local, HandshakePolicy::default_policy());
        let keys = Arc::new(TransferKeyStore::new());
        service.set_transfer_key_store(keys.clone());
        service.on_event(move |event| {
            tx.send(event).unwrap();
        });
        if let Some(socket) = std::env::var_os(LINK) {
            let mut link = UnixStream::connect(socket).await.unwrap();
            let listener = service
                .start_listening_ready("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let mut peer = [0; 36];
            link.read_exact(&mut peer).await.unwrap();
            let peer = std::str::from_utf8(&peer).unwrap();
            link.write_u16(listener.local_addr().port()).await.unwrap();
            link.write_all(my_id.as_bytes()).await.unwrap();
            link.write_all(pin.as_bytes()).await.unwrap();
            compare(&mut ui, &mut link, peer, false).await;
            finish(&mut ui, &keys, &mut link, peer, false).await;
            assert_eq!(link.read_u8().await.unwrap(), 1);
            listener.shutdown().await.unwrap();
            verify_retired(&mut ui, &keys, peer);
            TrustStore::load().unwrap().remove_peer(peer).unwrap();
            // Reconnect without a discovery hint on this side. Check the
            // alternate path where the encrypted ID needs fresh local consent.
            let next = service
                .start_listening_ready("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            link.write_u16(next.local_addr().port()).await.unwrap();
            finish(&mut ui, &keys, &mut link, peer, true).await;
            assert_eq!(link.read_u8().await.unwrap(), 2);
            // A capabilities update under the old session must not revive
            // a pairing that the operator has just removed.
            TrustStore::load().unwrap().remove_peer(peer).unwrap();
            link.write_u8(3).await.unwrap();
            let event = timeout(Duration::from_secs(4), ui.recv())
                .await
                .unwrap()
                .unwrap();
            let TcpControlEvent::Failed { error, .. } = event else {
                panic!("expected session retirement after revocation, got {event:?}");
            };
            assert!(error.contains("pairing was removed"), "{error}");
            next.shutdown().await.unwrap();
            verify_retired(&mut ui, &keys, peer);
            assert!(!TrustStore::load().unwrap().is_trusted(peer));
        } else {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("approval.sock");
            let comparison = UnixListener::bind(&socket).unwrap();
            // Both clients use the same independent listener. Only the
            // initiating side interprets the advertised platform token.
            let mut server = tokio::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg(
                    concat!(
                        module_path!(),
                        "::independent_desktops_pair_refresh_and_finish_before_installing_file_keys"
                    )
                    .split_once("::")
                    .unwrap()
                    .1,
                )
                .arg("--nocapture")
                .env(LINK, &socket)
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let (mut link, _) = tokio::select! {
                result=comparison.accept()=>result.unwrap(),
                ended=server.wait()=>panic!("comparison service exited early: {ended:?}"),
            };
            link.write_all(my_id.as_bytes()).await.unwrap();
            let address =
                std::net::SocketAddr::from(([127, 0, 0, 1], link.read_u16().await.unwrap()));
            let mut remote = [0u8; 36];
            let mut pin = [0u8; 64];
            link.read_exact(&mut remote).await.unwrap();
            link.read_exact(&mut pin).await.unwrap();
            let mut device = DiscoveredDevice::new(
                String::from_utf8(remote.into()).unwrap(),
                "Comparison".into(),
                String::from_utf8(pin.into()).unwrap(),
                platform,
            );
            device.protocol_version = "2".into();
            device.addresses.push(address);
            let peer = &device.device_id;
            let (prepared, ()) = tokio::join!(
                service.prepare_discovered_connection(&device, address, 0, Duration::from_secs(4)),
                compare(&mut ui, &mut link, peer, true)
            );
            let prepared = prepared.unwrap();
            assert!(keys.recv_file_key(peer).is_none());
            let trust = TrustStore::load().unwrap();
            assert!(trust.signed_kem_refresh_generation(peer).is_some());
            assert!(trust.peer_kem_keys(peer).contains_key(&ML));
            let active = prepared.activate().unwrap();
            finish(&mut ui, &keys, &mut link, peer, false).await;
            link.write_u8(1).await.unwrap();
            let next = std::net::SocketAddr::from(([127, 0, 0, 1], link.read_u16().await.unwrap()));
            active.close().await.unwrap();
            verify_retired(&mut ui, &keys, peer);
            let fresh = service
                .prepare_connect_with_peer_authority_hint(
                    next,
                    Some(peer),
                    SignatureAlgorithm::MlDsa65,
                    &device.public_key_fingerprint,
                )
                .await
                .unwrap()
                .activate()
                .unwrap();
            finish(&mut ui, &keys, &mut link, peer, true).await;
            link.write_u8(2).await.unwrap();
            assert_eq!(link.read_u8().await.unwrap(), 3);
            let update = super::super::build_pairing_identity_exchange(
                &service.identity,
                service.identity.kem_public_keys().to_vec(),
                None,
            );
            fresh
                .send_app_payload(serde_json::to_vec(&update).unwrap())
                .unwrap();
            assert!(server.wait().await.unwrap().success());
            fresh.close().await.unwrap();
            verify_retired(&mut ui, &keys, peer);
            TrustStore::load().unwrap().remove_peer(peer).unwrap();
        }
    })
    .await
    .expect("two independent identity owners must finish before timeout");
}
