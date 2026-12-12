use super::*;
use crate::{
    crypto::{CryptoSuiteId, SignatureAlgorithm},
    p2p::HandshakeRole,
    transfer::{IncomingTransferDecision, TransferConfig, TransferKeyLease, TransferState},
};
use sha2::{Digest, Sha256};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::{net::TcpListener, sync::mpsc};

fn register(
    store: &Arc<TransferKeyStore>,
    sender: bool,
    endpoint: Option<SocketAddr>,
    marker: u8,
) -> (TransferKeyLease, Option<u64>) {
    let (local, peer, send, recv, role) = if sender {
        (
            "sender",
            "recipient",
            marker,
            marker + 1,
            HandshakeRole::Initiator,
        )
    } else {
        (
            "recipient",
            "sender",
            marker + 1,
            marker,
            HandshakeRole::Responder,
        )
    };
    let keys = SessionKeys {
        suite_id: CryptoSuiteId::X25519Aes256GcmEd25519,
        send_control_key: vec![send; 32],
        recv_control_key: vec![recv; 32],
        send_video_key: vec![send; 32],
        recv_video_key: vec![recv; 32],
        send_file_key: vec![send; 32],
        recv_file_key: vec![recv; 32],
        epoch: 1,
        role,
        transcript_hash: vec![marker; 32],
    };
    let mut lease = store.register_for_connection(peer, "main", keys);
    let route = Route {
        local_id: local.into(),
        local_signer: format!("{local}-signer"),
        peer: PeerIdentity {
            device_id: peer.into(),
            public_key_fingerprint: format!("{peer}-signer"),
            signing_algorithm: SignatureAlgorithm::Ed25519,
            signing_public_key: vec![1; 32],
            kem_public_key: vec![],
            platform: crate::Platform::Ubuntu,
            protocol_version: "1".into(),
        },
        transcript: vec![marker; 32],
        carrier: super::Carrier::Network(
            endpoint.unwrap_or_else(|| "127.0.0.1:9527".parse().unwrap()),
        ),
        port: endpoint.map(|address| address.port()),
        approval: true,
        resume: true,
    };
    let challenge = lease.bind_classic(route).unwrap();
    (lease, challenge)
}

fn bind(
    store: &Arc<TransferKeyStore>,
    sender: bool,
    endpoint: Option<SocketAddr>,
    marker: u8,
) -> TransferKeyLease {
    let (lease, challenge) = register(store, sender, endpoint, marker);
    assert_eq!(endpoint.is_some(), challenge.is_some());
    if let Some(id) = challenge {
        assert!(lease.confirm_classic_pong(id));
    }
    lease
}

#[test]
fn outbound_requires_its_own_post_identity_pong_and_rekey_does_not_inherit_it() {
    let store = Arc::new(TransferKeyStore::new());
    let endpoint = Some("127.0.0.1:32119".parse().unwrap());
    let (old, first) = register(&store, true, endpoint, 30);
    let first = first.unwrap();
    assert!(store.classic_targets().is_empty());
    assert!(!old.confirm_classic_pong(first ^ 1));
    assert!(store.classic_targets().is_empty());
    assert!(old.confirm_classic_pong(first));
    assert!(!old.confirm_classic_pong(first));
    let offered = store.classic_targets().remove(0);
    assert!(offered.approval);
    let (current, second) = register(&store, true, endpoint, 31);
    let second = second.unwrap();
    assert!(store.classic_targets().is_empty());
    assert!(!old.confirm_classic_pong(second));
    drop(old);
    assert!(
        store
            .classic_session(&offered.device_id, Some(offered.generation), None)
            .is_none()
    );
    assert!(store.classic_targets().is_empty());
    assert!(current.confirm_classic_pong(second));
    assert_ne!(store.classic_targets()[0].generation, offered.generation);
    drop(current);
    assert!(store.classic_targets().is_empty());
}

#[tokio::test]
async fn approved_tcp_transfer_reopens_the_prefix_under_a_fresh_session() {
    tokio::time::timeout(Duration::from_secs(15), round_trip())
        .await
        .expect("classic transfer stalled");
}

async fn round_trip() {
    let folder_handle = tempfile::tempdir().unwrap();
    let folder = folder_handle.path().canonicalize().unwrap();
    let source = folder.join("校验.bin");
    let target = folder.join("saved.bin");
    let data = (0..393217).map(|n| (n % 251) as u8).collect::<Vec<_>>();
    tokio::fs::write(&source, &data).await.unwrap();
    let engine = Arc::new(FileTransferEngine::with_config(TransferConfig {
        chunk_size: 65536,
        ..Default::default()
    }));
    let (tx, mut prompts) = mpsc::channel(2);
    let (complete, mut completed) = mpsc::channel(2);
    let incoming = Arc::new(TransferKeyStore::new());
    let outgoing = Arc::new(TransferKeyStore::new());
    incoming.configure_classic_receiver(
        true,
        engine.clone(),
        IncomingTransferPromptConfig {
            request_tx: tx,
            completed_tx: Some(complete),
            decision_timeout: Duration::from_secs(3),
        },
        folder.clone(),
        folder.join("checkpoints"),
    );
    let config = incoming.receiver.read().clone().unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = tcp.local_addr().unwrap();
    let first_sender = bind(&outgoing, true, Some(endpoint), 10);
    let first_receiver = bind(&incoming, false, None, 10);
    let old = outgoing.classic_targets().remove(0);
    let (_cancel, cancelled) = watch::channel(false);
    let request = |paused| ClassicSend {
        path: source.clone(),
        cancelled: cancelled.clone(),
        pause: Arc::new(AtomicBool::new(paused)),
        completion_attempted: Arc::default(),
    };
    let mut attempt = ClassicAttempt::default();
    let receive = || async {
        let (stream, _) = tcp.accept().await.unwrap();
        receive::serve(stream, &incoming, "main", &config).await
    };
    let approve = async {
        let prompt = prompts.recv().await.unwrap();
        assert_eq!(
            prompt.request.peer_evidence.authenticated_device_id(),
            Some("sender")
        );
        assert!(!target.exists());
        prompt
            .decision_tx
            .send(IncomingTransferDecision {
                accept: true,
                save_path: Some(target.clone()),
                overwrite: false,
            })
            .unwrap();
    };
    let (first, interruption, _) = tokio::join!(
        outgoing.send_classic(&old, request(true), &mut attempt, &engine),
        receive(),
        approve
    );
    assert!(first.is_err());
    assert!(
        matches!(interruption, Err(wire::Error::Paused(65536))),
        "{interruption:?}"
    );
    assert!(attempt.can_continue() && attempt.offered() == 65536 && !target.exists());
    assert_eq!(engine.transfers().await[0].state, TransferState::Paused);
    let _next_sender = bind(&outgoing, true, Some(endpoint), 20);
    let _next_receiver = bind(&incoming, false, None, 20);
    drop((first_sender, first_receiver));
    assert!(
        outgoing
            .send_classic(&old, request(false), &mut attempt, &engine)
            .await
            .is_err()
    );
    let current = outgoing.classic_targets().remove(0);
    let mut changed = data.clone();
    changed[0] ^= 1;
    tokio::fs::write(&source, &changed).await.unwrap();
    assert!(
        outgoing
            .send_classic(&current, request(false), &mut attempt, &engine)
            .await
            .is_err()
    );
    assert!(attempt.can_continue());
    tokio::fs::write(&source, &data).await.unwrap();
    let send = request(false);
    let attempted = send.completion_attempted.clone();
    let (result, received) = tokio::join!(
        outgoing.send_classic(&current, send, &mut attempt, &engine),
        receive()
    );
    received.unwrap();
    let receipt = result.unwrap();
    assert!(attempted.load(Ordering::Acquire));
    assert_eq!(receipt.accepted_offset, Some(65536));
    assert_eq!(receipt.bytes, 393217);
    assert_eq!(receipt.sha256, hex::encode(Sha256::digest(&data)));
    assert_eq!(tokio::fs::read(&target).await.unwrap(), data);
    assert_eq!(
        completed.recv().await.unwrap().transfer_id,
        receipt.transfer_id
    );
    assert_eq!(engine.transfers().await[0].state, TransferState::Completed);
    assert!(prompts.try_recv().is_err());
    assert!(
        std::fs::read_dir(&config.checkpoints).unwrap().all(|p| p
            .unwrap()
            .path()
            .extension()
            .unwrap()
            != "resume")
    );
}

#[tokio::test]
async fn closing_a_lease_revokes_metadata_and_file_endpoints() {
    let store = Arc::new(TransferKeyStore::new());
    let lease = bind(&store, true, Some("127.0.0.1:12345".parse().unwrap()), 21);
    let peer = store.classic_targets().remove(0);
    let session = store
        .classic_session(&peer.device_id, Some(peer.generation), None)
        .unwrap();
    assert!(session.key("transfer").is_ok());
    assert!(
        store
            .classic_session(&peer.device_id, None, Some("different"))
            .is_none()
    );
    drop(lease);
    assert!(store.classic_targets().is_empty());
    assert!(matches!(session.key("transfer"), Err(wire::Error::Revoked)));
}

#[tokio::test]
async fn main_eof_suspends_only_an_approved_prefix_and_revocation_discards_it() {
    for transport_lost in [false, true] {
        tokio::time::timeout(Duration::from_secs(10), interrupt_control(transport_lost))
            .await
            .expect("control loss must not wait for the file socket to close");
    }
}

async fn interrupt_control(transport_lost: bool) {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    let destination = dir.join("saved.bin");
    let checkpoints = dir.join("checkpoints");
    let incoming = Arc::new(TransferKeyStore::new());
    let (tx, mut prompts) = mpsc::channel(2);
    incoming.configure_classic_receiver(
        true,
        Arc::new(FileTransferEngine::with_config(TransferConfig {
            chunk_size: 65536,
            ..Default::default()
        })),
        IncomingTransferPromptConfig {
            request_tx: tx,
            completed_tx: None,
            decision_timeout: Duration::from_secs(3),
        },
        dir.clone(),
        checkpoints.clone(),
    );
    let lease = bind(&incoming, false, None, 10);
    let session = incoming
        .classic_session("sender", None, Some("main"))
        .unwrap();
    let local = "127.0.0.1:0".parse().unwrap();
    let mut listener = Listener::default();
    listener
        .refresh(&incoming, local, local, "main")
        .await
        .unwrap();
    let mut address = local;
    address.set_port(listener.port().unwrap());
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let payload = vec![17u8; 65549];
    let mut file = wire::Metadata {
        transfer_id: "main-before-transfer".into(),
        file_name: "local.bin".into(),
        file_size: payload.len() as u64,
        file_hash: hex::encode(Sha256::digest(&payload)),
        chunk_size: 65536,
        security_version: 2,
        metadata_auth_tag: String::new(),
        sender_device_id: "sender".into(),
        compression: None,
        sender_device_name: None,
        sender_platform: None,
        sender_os_version: None,
        sender_model_name: None,
        sender_chip: None,
        approval_protocol: Some(wire::APPROVAL_PROTOCOL.into()),
    };
    let key = session.key(&file.transfer_id).unwrap();
    file.sign(&key).unwrap();
    wire::write(&mut stream, wire::METADATA, &file)
        .await
        .unwrap();
    let request = prompts.recv().await.unwrap();
    request
        .decision_tx
        .send(IncomingTransferDecision {
            accept: true,
            save_path: Some(destination.clone()),
            overwrite: false,
        })
        .unwrap();
    let approved: wire::Approval = wire::expect(&mut stream, wire::APPROVAL, 2).await.unwrap();
    approved.verify(&file, &key).unwrap();
    let chunk = wire::Chunk::seal(0, &payload[..65536], &key).unwrap();
    wire::write(&mut stream, wire::CHUNK, &chunk).await.unwrap();
    // Observe an actual verified write. Keep the data socket open until MAIN has gone.
    loop {
        if std::fs::read_dir(&dir).unwrap().any(|entry| {
            let meta = entry.unwrap().metadata().unwrap();
            meta.is_file() && meta.len() == 65536
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if transport_lost {
        listener.transport_interrupted(Some(lease)).await;
    } else {
        drop(lease);
    }
    drop(listener);
    assert!(session.key(&file.transfer_id).is_err());
    assert!(matches!(
        wire::read(&mut stream, 2).await,
        Err(wire::Error::Interrupted(_))
    ));
    assert!(!destination.exists());
    let saved = std::fs::read_dir(&checkpoints)
        .unwrap()
        .filter(|f| {
            f.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "resume")
        })
        .count();
    assert_eq!(
        saved,
        usize::from(transport_lost),
        "MAIN loss dropped the prefix or a revocation retained it"
    );
    if !transport_lost {
        return;
    }
    let _new = bind(&incoming, false, None, 20);
    let current = incoming
        .classic_session("sender", None, Some("main"))
        .unwrap();
    let next = current.key(&file.transfer_id).unwrap();
    let mut renewed = Listener::default();
    renewed
        .refresh(&incoming, local, local, "main")
        .await
        .unwrap();
    address.set_port(renewed.port().unwrap());
    let mut resumed = tokio::net::TcpStream::connect(address).await.unwrap();
    wire::write(
        &mut resumed,
        wire::RESUME,
        &wire::Resume::new(&file, 65536, &next).unwrap(),
    )
    .await
    .unwrap();
    let accepted: wire::Ack = wire::expect(&mut resumed, wire::ACK, 2).await.unwrap();
    assert_eq!(accepted.verify(&file, 65536, &next).unwrap(), 65536);
    wire::write(
        &mut resumed,
        wire::CHUNK,
        &wire::Chunk::seal(1, &payload[65536..], &next).unwrap(),
    )
    .await
    .unwrap();
    wire::write(&mut resumed, wire::COMPLETE, &())
        .await
        .unwrap();
    let receipt: wire::Receipt = wire::expect(&mut resumed, wire::RECEIPT, 3).await.unwrap();
    receipt.verify(&file, &next).unwrap();
    assert!(prompts.try_recv().is_err());
    assert_eq!(tokio::fs::read(&destination).await.unwrap(), payload);
}

#[tokio::test]
async fn pause_does_not_hide_a_signed_rejection_or_accept_a_premature_receipt() {
    for reason in [Some("recipient stopped saving"), None] {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("pause.bin");
        tokio::fs::write(&source, vec![8u8; 65537]).await.unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outgoing = Arc::new(TransferKeyStore::new());
        let _lease = bind(&outgoing, true, Some(tcp.local_addr().unwrap()), 10);
        let peer = outgoing.classic_targets().remove(0);
        let engine = FileTransferEngine::with_config(TransferConfig {
            chunk_size: 65536,
            ..Default::default()
        });
        let (_stop, cancelled) = watch::channel(false);
        let request = ClassicSend {
            path: source,
            cancelled,
            pause: Arc::new(AtomicBool::new(true)),
            completion_attempted: Arc::default(),
        };
        let mut attempt = ClassicAttempt::default();
        let server = async {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let file: wire::Metadata = wire::expect(&mut stream, wire::METADATA, 2).await.unwrap();
            let session = outgoing
                .classic_session(&peer.device_id, Some(peer.generation), None)
                .unwrap();
            let key = session.key(&file.transfer_id).unwrap();
            file.verify(&key).unwrap();
            let approval = wire::Approval::new(&file, None, &key).unwrap();
            wire::write(&mut stream, wire::APPROVAL, &approval)
                .await
                .unwrap();
            let receipt = wire::Receipt::new(
                &file,
                if reason.is_some() { 0 } else { file.file_size },
                reason,
                &key,
            )
            .unwrap();
            // Send during the pause window, after proving a chunk was received.
            let sent: wire::Chunk = wire::expect(&mut stream, wire::CHUNK, 2).await.unwrap();
            assert_eq!(sent.open(&file, 0, &key).unwrap().len(), 65536);
            wire::write(&mut stream, wire::RECEIPT, &receipt)
                .await
                .unwrap();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(
                outgoing.send_classic(&peer, request, &mut attempt, &engine),
                server
            )
        })
        .await
        .unwrap();
        let error = result.err().expect("premature receipt was accepted");
        assert!(
            error.contains(reason.unwrap_or("before completion")),
            "{error}"
        );
        assert!(!attempt.can_continue());
    }
}

#[tokio::test]
async fn receiver_half_close_during_send_precedes_completion_and_preserves_only_complete_chunks() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for partial in [false, true] {
        let folder = tempfile::tempdir().unwrap();
        let source = folder.path().join("early.bin");
        tokio::fs::write(&source, vec![7u8; 65536 * 8 + 1])
            .await
            .unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outgoing = Arc::new(TransferKeyStore::new());
        let _lease = bind(&outgoing, true, Some(tcp.local_addr().unwrap()), 15);
        let peer = outgoing.classic_targets().remove(0);
        let engine = FileTransferEngine::with_config(TransferConfig {
            chunk_size: 65536,
            rate_limit_mib_per_sec: 1,
            classic_retries: 0,
            ..Default::default()
        });
        let (_owner, cancelled) = watch::channel(false);
        let completed = Arc::new(AtomicBool::new(false));
        let mut attempt = ClassicAttempt::default();
        let request = ClassicSend {
            path: source,
            cancelled,
            completion_attempted: completed.clone(),
            pause: Arc::default(),
        };
        let receiver = async {
            let (mut stream, _) = tcp.accept().await.unwrap();
            let file: wire::Metadata = wire::expect(&mut stream, wire::METADATA, 2).await.unwrap();
            let session = outgoing
                .classic_session(&peer.device_id, Some(peer.generation), None)
                .unwrap();
            let key = session.key(&file.transfer_id).unwrap();
            file.verify(&key).unwrap();
            wire::write(
                &mut stream,
                wire::APPROVAL,
                &wire::Approval::new(&file, None, &key).unwrap(),
            )
            .await
            .unwrap();
            let chunk: wire::Chunk = wire::expect(&mut stream, wire::CHUNK, 2).await.unwrap();
            assert_eq!(
                chunk.open(&file, 0, &key).unwrap().as_slice(),
                &[7u8; 65536]
            );
            // Keep our read side open. A TCP write can still succeed here,
            // but no authenticated terminal receipt can follow a half-close.
            if partial {
                stream.write_all(&[0]).await.unwrap();
            }
            stream.shutdown().await.unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.unwrap();
            rest.len()
        };
        let (result, trailing) = tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(
                outgoing.send_classic(&peer, request, &mut attempt, &engine),
                receiver
            )
        })
        .await
        .unwrap();
        let error = result
            .err()
            .expect("a half-closed file channel cannot confirm delivery");
        assert!(
            !completed.load(Ordering::Acquire),
            "sent completion after the peer stopped: {error}, trailing bytes {trailing}"
        );
        assert_eq!(trailing, 0);
        assert_eq!(attempt.offered(), 65536);
        assert_eq!(attempt.can_continue(), !partial);
        if partial {
            assert!(error.contains("incomplete receipt"), "{error}");
        } else {
            assert!(error.starts_with("file stream interrupted:"), "{error}");
        }
    }
}

#[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
#[tokio::test]
async fn private_audio_slot_never_crosses_a_rekey_policy_or_listener_generation() {
    use super::audio::Endpoint;
    let store = Arc::new(TransferKeyStore::new());
    let engine = Arc::new(FileTransferEngine::new());
    let config = (engine.clone(), crate::transfer::LocalFilePolicy::default());
    let local = "127.0.0.1:9527".parse().unwrap();
    let connection = bind(&store, false, None, 41);
    let endpoint = Endpoint::new(&store, "main", &Carrier::Network(local), &[]).unwrap();
    let id = uuid::Uuid::new_v4();
    assert!(!endpoint.enabled());
    assert!(
        endpoint
            .request("sender", &[41; 32], id, 65, [1; 32])
            .is_none()
    );
    store.configure_audio_files(Some(config.clone()));
    assert!(endpoint.enabled());
    assert!(
        endpoint
            .request("sender", &[42; 32], id, 65, [1; 32])
            .is_none()
    );
    assert!(
        endpoint
            .request("sender", &[41; 32], id, wire::MAX_FILE + 1, [1; 32])
            .is_none()
    );
    let approved = endpoint
        .request("sender", &[41; 32], id, 65, [1; 32])
        .unwrap();
    assert!(store.audio.pending(&id.to_string()).is_none());
    let ticket = approved.register().unwrap();
    assert!(approved.register().is_err());
    assert!(Arc::ptr_eq(
        &approved,
        &store.audio.pending(&id.to_string().to_uppercase()).unwrap()
    ));
    assert!(
        store
            .audio
            .pending(&uuid::Uuid::new_v4().to_string())
            .is_none()
    );
    assert!(ticket.receive(Some(9), || true).await.is_err());
    assert!(approved.register().is_err());
    store.configure_audio_files(Some(config.clone()));
    assert!(approved.current());
    store.configure_audio_files(None);
    assert!(!approved.current());
    store.configure_audio_files(Some(config.clone()));
    assert!(!approved.current());
    drop(approved);
    let request = endpoint
        .request("sender", &[41; 32], id, 65, [1; 32])
        .unwrap();
    let current = request.register().unwrap();
    let new = bind(&store, false, None, 42);
    drop(connection);
    assert!(!request.current());
    assert!(current.receive(None, || true).await.is_err());
    drop(request);
    assert!(store.audio.pending(&id.to_string()).is_none());
    let request = endpoint
        .request("sender", &[42; 32], id, 65, [1; 32])
        .unwrap();
    assert!(request.current());
    drop(new);
    assert!(!request.current());
    let mut listener = Listener {
        playback: true,
        ..Default::default()
    };
    assert!(
        listener
            .refresh(&store, local, local, "main")
            .await
            .unwrap()
    );
    assert!(listener.port().is_none());
    let private = listener.playback_port().unwrap();
    listener.playback = false;
    assert!(
        listener
            .refresh(&store, local, local, "main")
            .await
            .unwrap()
    );
    assert!(listener.port().is_none() && listener.playback_port().is_none());
    assert!(
        tokio::net::TcpStream::connect((local.ip(), private))
            .await
            .is_err()
    );
}
