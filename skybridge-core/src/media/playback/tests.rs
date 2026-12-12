//! A private, one-request account roster for admission tests. No external
//! account operation and no production service credentials are involved.
use super::{
    Endpoint, Mode, PlaybackHost, Prompt, Target, flow,
    graph::Sink,
    membership::{self, Registry},
    wire::{self, Body, Stop},
};
use crate::{
    account_devices::{AccountDeviceList, AccountDeviceRecord, AccountDeviceTarget},
    webrtc::{ProtocolIdentityBinding, SignalingControlClient, SignalingVersionInfo},
};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    task::JoinHandle,
};
use uuid::Uuid;

struct TestAccount(SignalingControlClient);
#[async_trait::async_trait]
impl Registry for TestAccount {
    fn same_login(&self, _: &membership::Login) -> bool {
        false
    }
    async fn client(&self) -> Result<SignalingControlClient, Stop> {
        Ok(self.0.clone())
    }
}

fn row(identity: &AccountDeviceTarget, caller: bool) -> AccountDeviceRecord {
    AccountDeviceRecord {
        device_id: identity.device_id.clone(),
        device_name: None,
        status: "active".into(),
        protocol_signing_algorithm: identity.protocol_signing_algorithm.clone(),
        protocol_public_key_fingerprint: identity.protocol_public_key_fingerprint.clone(),
        platform: None,
        device_model: None,
        os_version: None,
        app_version: None,
        last_seen_at: None,
        online: false,
        is_caller: caller,
    }
}

fn snapshot(caller: &AccountDeviceTarget, peer: &AccountDeviceTarget) -> AccountDeviceList {
    AccountDeviceList {
        generated_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64,
        caller_device_id: caller.device_id.clone(),
        truncated: false,
        devices: vec![row(caller, true), row(peer, false)],
    }
}

pub(crate) async fn roster(
    caller: AccountDeviceTarget,
    peer: AccountDeviceTarget,
    selected: Option<Endpoint>,
) -> (PlaybackHost, mpsc::Receiver<Prompt>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = SignalingControlClient::new(
        format!("http://{}", listener.local_addr().unwrap()),
        None,
        SignalingVersionInfo::new("1.0.2", "1").unwrap(),
    )
    .unwrap()
    .with_user_auth(Some("local-audio-test".into()), Some("desktop-test".into()))
    .unwrap();
    let (host, prompts) = PlaybackHost::new();
    host.install(Arc::new(TestAccount(client))).unwrap();
    host.enable(selected.unwrap_or_else(test_endpoint)).unwrap();
    let response = tokio::spawn(async move {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(12), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") {
            assert!(data.len() < 8192);
            data.push(stream.read_u8().await.unwrap());
        }
        let head = String::from_utf8(data).unwrap();
        let first = head.lines().next().unwrap();
        assert!(first.starts_with("GET /api/devices/list?"));
        let uri = url::Url::parse(&format!(
            "http://localhost{}",
            first.split_whitespace().nth(1).unwrap()
        ))
        .unwrap();
        let query: std::collections::HashMap<_, _> = uri.query_pairs().into_owned().collect();
        assert_eq!(query.len(), 3);
        assert_eq!(query["deviceId"], caller.device_id);
        assert_eq!(
            query["protocolSigningAlgorithm"],
            caller.protocol_signing_algorithm
        );
        assert_eq!(
            query["protocolPublicKeyFingerprint"],
            caller.protocol_public_key_fingerprint
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("\r\nauthorization: bearer local-audio-test\r\n")
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("\r\nx-skybridge-tenant-id: desktop-test\r\n")
        );
        let body = serde_json::to_string(&snapshot(&caller, &peer)).unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    (host, prompts, response)
}

fn test_endpoint() -> Endpoint {
    Endpoint(Target::System(Sink {
        server: 0,
        node: 0,
        serial: 0,
        name: "unavailable".into(),
        label: "No native output in authorization tests".into(),
    }))
}

pub(crate) fn removed_hardware() -> Endpoint {
    Endpoint(Target::Direct(super::direct::Device::removed()))
}
pub(crate) fn original(stream: Uuid, transfer: Uuid, data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    wire::encode(
        stream,
        &Body::File(transfer, data.len() as u64, Sha256::digest(data).into()),
    )
    .unwrap()
}
pub(crate) fn file_accept(payload: &[u8], stream: Uuid) -> bool {
    matches!(wire::decode(payload),Ok((id,Body::Accept(0))) if id==stream)
}
pub(crate) fn file_stop(payload: &[u8], stream: Uuid, supported: bool, damaged: bool) -> bool {
    let expected = if !supported {
        Stop::UnsupportedSource
    } else if damaged {
        Stop::Mismatch
    } else {
        Stop::OutputLost
    };
    matches!(wire::decode(payload),Ok((id,Body::Stop(reason))) if id==stream && reason==expected)
}
pub(crate) fn removed_stop(payload: &[u8], stream: Uuid) -> bool {
    matches!(wire::decode(payload),Ok((id,Body::Stop(Stop::OutputLost))) if id==stream)
}
pub(crate) fn announcement(id: Uuid) -> Vec<u8> {
    wire::encode(id, &Body::Offer(Mode::System, flow::stereo())).unwrap()
}

pub(crate) fn rejected(payload: &[u8], stream: Uuid) -> bool {
    matches!(wire::decode(payload),Ok((id,Body::Stop(Stop::Declined))) if id==stream)
}

fn peer_pair() -> membership::Pair {
    use crate::{
        crypto::{signature::SignatureAlgorithm, suite::CryptoSuiteId},
        discovery::Platform,
        p2p::{
            HandshakeRole, PairingAdmissionCoordinator, PairingIdentityExchangePayload,
            PeerIdentity, SessionKeys, SwiftDateSeconds, TrustStore,
        },
    };
    let id = Uuid::new_v4().to_string();
    let algorithm = SignatureAlgorithm::Ed25519;
    let peer = ProtocolIdentityBinding::new(&id, algorithm, &[2; 32])
        .unwrap()
        .account_target();
    let signer = PeerIdentity {
        device_id: id.clone(),
        public_key_fingerprint: peer.protocol_public_key_fingerprint.clone(),
        signing_algorithm: algorithm,
        signing_public_key: vec![2; 32],
        kem_public_key: Vec::new(),
        platform: Platform::Unknown,
        protocol_version: "1".into(),
    };
    let keys = SessionKeys {
        send_control_key: vec![1; 32],
        recv_control_key: vec![2; 32],
        send_video_key: vec![3; 32],
        recv_video_key: vec![4; 32],
        send_file_key: vec![5; 32],
        recv_file_key: vec![6; 32],
        suite_id: CryptoSuiteId::X25519Aes256GcmEd25519,
        epoch: 1,
        role: HandshakeRole::Responder,
        transcript_hash: vec![7; 32],
    };
    let payload = PairingIdentityExchangePayload {
        device_id: id,
        device_name: None,
        model_name: None,
        chip: None,
        platform: None,
        os_version: None,
        remote_video_formats: None,
        file_transfer_port: None,
        capabilities: None,
        account_display_name: None,
        nebula_id: None,
        protocol_identity_public_keys: None,
        kem_public_keys: vec![],
        sent_at: SwiftDateSeconds::now(),
    };
    let candidate =
        PairingAdmissionCoordinator::bind_authenticated_payload(&signer, &keys, &payload).unwrap();
    let approved = PairingAdmissionCoordinator::confirm_persistent_trust(
        candidate,
        &keys.pairing_verification_code(),
    )
    .unwrap();
    TrustStore::load()
        .unwrap()
        .commit_approved_peer(approved)
        .unwrap();
    membership::Pair {
        local: ProtocolIdentityBinding::new("audio-desktop-001", algorithm, &[1; 32]).unwrap(),
        peer,
    }
}

#[tokio::test]
async fn only_a_fresh_active_exact_pair_can_reach_local_approval() {
    let pair = peer_pair();
    let (host, mut prompts, server) =
        roster(pair.local.account_target(), pair.peer.clone(), None).await;
    let account = host.account().unwrap();
    let owner = host
        .claim(
            &account,
            Uuid::new_v4(),
            pair.clone(),
            Mode::System,
            flow::stereo(),
        )
        .unwrap();
    assert!(!owner.cached());
    assert_eq!(owner.effect(), Err(Stop::Permission));
    let Ok(grant) = membership::read(account.as_ref(), &pair).await else {
        panic!("Missing roster evidence")
    };
    server.await.unwrap();
    host.publish(&owner, None, grant).unwrap();
    let answer = async {
        let prompt = prompts.recv().await.unwrap();
        assert_eq!(prompt.sender(), &pair.peer);
        assert_eq!(owner.effect(), Err(Stop::Permission));
        assert!(prompt.current() && prompt.decide(true));
    };
    let (approval, ()) = tokio::join!(host.approve(&owner), answer);
    approval.unwrap();
    owner.effect().unwrap();
    assert!(
        host.claim(
            &account,
            Uuid::new_v4(),
            pair.clone(),
            Mode::System,
            flow::stereo()
        )
        .is_err()
    );
    assert_eq!(host.publish(&owner, Some(grant), grant), Err(Stop::Account));
    let caller = pair.local.account_target();
    let observer = host.observe_request(caller.clone()).unwrap();
    let mut partial = snapshot(&caller, &pair.peer);
    partial.truncated = true;
    partial.devices.pop();
    observer.listed(&Ok(partial));
    owner.effect().unwrap();
    let mut inactive = snapshot(&caller, &pair.peer);
    inactive.devices[1].status = "frozen".into();
    observer.listed(&Ok(inactive));
    assert_eq!(owner.effect(), Err(Stop::Account));
    host.release(&owner, Err(Stop::Account), false);
    let next = host
        .claim(&account, Uuid::new_v4(), pair, Mode::System, flow::stereo())
        .unwrap();
    assert!(!next.cached());
    host.disable();
    assert_eq!(next.live(), Err(Stop::User));
}

#[tokio::test]
async fn signout_replacement_and_delayed_positive_responses_cannot_reauthorize() {
    let pair = peer_pair();
    let (host, mut prompts, query) =
        roster(pair.local.account_target(), pair.peer.clone(), None).await;
    let login = host.account().unwrap();
    let owner = host
        .claim(
            &login,
            Uuid::new_v4(),
            pair.clone(),
            Mode::System,
            flow::stereo(),
        )
        .unwrap();
    let Ok(evidence) = membership::read(login.as_ref(), &pair).await else {
        panic!("No positive observation")
    };
    query.await.unwrap();
    host.publish(&owner, None, evidence).unwrap();
    let ask = async {
        let prompt = prompts.recv().await.unwrap();
        host.sign_out();
        assert!(!prompt.current() && !prompt.decide(true));
    };
    let (decision, _) = tokio::join!(host.approve(&owner), ask);
    assert!(decision.is_err());
    assert_eq!(owner.live(), Err(Stop::Account));
    assert!(
        host.publish(&owner, Some(evidence), membership::Moment::now().unwrap())
            .is_err()
    );
    host.release(&owner, Err(Stop::Account), false);
    assert!(host.enable(test_endpoint()).is_err());
    assert!(
        host.claim(&login, Uuid::new_v4(), pair, Mode::System, flow::stereo())
            .is_err()
    );
}

#[tokio::test]
async fn removing_a_pairing_pin_invalidates_an_open_consent_prompt() {
    let pair = peer_pair();
    let (host, mut prompts, server) =
        roster(pair.local.account_target(), pair.peer.clone(), None).await;
    let account = host.account().unwrap();
    let owner = host
        .claim(
            &account,
            Uuid::new_v4(),
            pair.clone(),
            Mode::System,
            flow::stereo(),
        )
        .unwrap();
    let Ok(grant) = membership::read(account.as_ref(), &pair).await else {
        panic!("missing grant")
    };
    server.await.unwrap();
    host.publish(&owner, None, grant).unwrap();
    let revoke = async {
        let decision = prompts.recv().await.unwrap();
        assert!(decision.current());
        crate::p2p::TrustStore::load()
            .unwrap()
            .remove_peer(&pair.peer.device_id)
            .unwrap();
        assert!(!decision.current() && !decision.decide(true));
    };
    let (result, _) = tokio::join!(host.approve(&owner), revoke);
    assert!(result.is_err());
    assert_eq!(owner.live(), Err(Stop::Permission));
    host.release(&owner, Err(Stop::Permission), false);
    assert_eq!(host.snapshot().2, super::Status::AuthorizationEnded);
}

#[tokio::test]
async fn cached_account_evidence_is_finite_and_requires_new_stream_approval() {
    let pair = peer_pair();
    let (host, mut prompts, query) =
        roster(pair.local.account_target(), pair.peer.clone(), None).await;
    let login = host.account().unwrap();
    let owner = host
        .claim(
            &login,
            Uuid::new_v4(),
            pair.clone(),
            Mode::System,
            flow::stereo(),
        )
        .unwrap();
    let Ok(grant) = membership::read(login.as_ref(), &pair).await else {
        panic!("missing account evidence")
    };
    query.await.unwrap();
    host.publish(&owner, None, grant).unwrap();
    let (answer, confirmed) = tokio::join!(host.approve(&owner), async {
        prompts.recv().await.unwrap().decide(false)
    });
    assert!(confirmed);
    assert_eq!(answer, Err(Stop::Declined));
    host.release(&owner, answer, false);
    let next = host
        .claim(
            &login,
            Uuid::new_v4(),
            pair.clone(),
            Mode::System,
            flow::stereo(),
        )
        .unwrap();
    assert_eq!(next.membership().unwrap(), grant);
    assert_ne!(next.stream, owner.stream);
    assert_eq!(next.effect(), Err(Stop::Permission));
    host.observe_request(pair.local.account_target())
        .unwrap()
        .removed(&pair.peer);
    assert_eq!(next.membership(), Err(Stop::Account));
    host.release(&next, Err(Stop::Account), false);
}

#[test]
fn invalid_clock_and_negative_rosters_do_not_issue_evidence() {
    use super::membership::{Failure, Moment, classify};
    use crate::webrtc::SignalingControlError;
    let pair = peer_pair();
    let caller = pair.local.account_target();
    let baseline = snapshot(&caller, &pair.peer);
    pair.validate(&baseline).unwrap();
    for mode in [
        "truncated",
        "caller",
        "duplicate",
        "removed",
        "mismatch",
        "inactive",
        "stale",
    ] {
        let mut list = baseline.clone();
        match mode {
            "truncated" => list.truncated = true,
            "caller" => list.devices[1].is_caller = true,
            "duplicate" => list.devices.push(list.devices[1].clone()),
            "removed" => {
                list.devices.remove(1);
            }
            "mismatch" => list.devices[1].protocol_public_key_fingerprint = "b".repeat(64),
            "inactive" => list.devices[1].status = "frozen".into(),
            "stale" => list.generated_at -= 31_000,
            _ => unreachable!(),
        }
        let now = Moment::now().unwrap();
        assert!(pair.validate(&list).is_err() || !now.timely(now, &list));
    }
    for status in [429, 500, 502, 503, 504] {
        assert!(matches!(
            classify(SignalingControlError::ServerRejected {
                status,
                class: "unavailable"
            }),
            Failure::Temporary
        ));
        assert!(matches!(
            classify(SignalingControlError::ServerRejected {
                status,
                class: "device_frozen"
            }),
            Failure::Permanent(Stop::Account)
        ));
    }
    assert!(matches!(
        classify(SignalingControlError::TransportFailed { class: "connect" }),
        Failure::Permanent(Stop::Account)
    ));
}
