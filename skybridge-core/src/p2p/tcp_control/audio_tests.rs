//! Real encrypted MAIN over loopback. The account roster is local to this
//! test and the manual refusal path never opens a native audio device.
use super::*;
use crate::{
    media::playback::{
        Endpoint, PlaybackHost, Prompt,
        tests::{announcement, rejected, roster},
    },
    p2p::{
        ApplicationTransport, HandshakePolicy, LocalCryptoSuitePolicy, PairingAdmissionCoordinator,
        soa,
    },
    webrtc::ProtocolIdentityBinding,
};
use std::time::Duration;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use uuid::Uuid;

const LIMIT: usize = DEFAULT_MAX_CONTROL_FRAME_SIZE;

// Every supported release must exercise an exact classic connection. On
// Ubuntu 22+ also keep the exact ML-KEM tests. Derive the expected matrix
// independently of the driver's current advertisement so omissions fail.
fn audio_suites() -> &'static [CryptoSuiteId] {
    if crate::platform::local_ubuntu_version().is_some_and(|v| v.major < 22) {
        &[CryptoSuiteId::X25519Aes256GcmEd25519]
    } else {
        &[
            CryptoSuiteId::X25519Aes256GcmEd25519,
            CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
        ]
    }
}

struct Pair {
    channel: CrossNetworkChannel,
    source: Option<(String, SessionKeys, u16)>,
    file_roles: (bool, bool),
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
    prompts: mpsc::Receiver<Prompt>,
    server: JoinHandle<()>,
    host: PlaybackHost,
    listener: TcpControlListenerHandle,
    events: mpsc::UnboundedReceiver<TcpControlEvent>,
}
impl Pair {
    async fn open(suite: CryptoSuiteId, output: Option<Endpoint>) -> Self {
        let signature = CryptoSuite::from_id(suite).signature;
        let local = LocalIdentity::generate(Uuid::new_v4().to_string(), &[suite]).unwrap();
        let remote = LocalIdentity::generate(Uuid::new_v4().to_string(), &[suite]).unwrap();
        let authority = |key: &LocalIdentity| {
            ProtocolIdentityBinding::new(
                key.device_id(),
                signature,
                key.signing_public_key(signature).unwrap(),
            )
            .unwrap()
            .account_target()
        };
        let file = output
            .as_ref()
            .is_some_and(|e| e.mode() == crate::media::playback::Mode::Direct);
        let (host, prompts, server) = roster(authority(&local), authority(&remote), output).await;
        let mut service = TcpControlService::new(local.clone(), HandshakePolicy::default_policy());
        service.set_playback_host(host.clone());
        if file {
            let store = Arc::new(TransferKeyStore::new());
            store.configure_audio_files(Some((
                Arc::new(crate::transfer::FileTransferEngine::new()),
                Default::default(),
            )));
            service.set_transfer_key_store(store);
        }
        let (tx, events) = mpsc::unbounded_channel();
        service.on_event(move |event| {
            let _closed = tx.send(event);
        });
        let listener = service
            .start_listening_ready("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (reader, writer) = TcpStream::connect(listener.local_addr())
            .await
            .unwrap()
            .into_split();
        let mut channel = CrossNetworkChannel::new_initiator_with_limit_and_crypto_policy(
            remote.clone(),
            HandshakePolicy::default_policy(),
            LocalCryptoSuitePolicy::from_handshake_policy(HandshakePolicy::default_policy()),
            LIMIT,
            ApplicationTransport::TcpControl,
        )
        .unwrap();
        channel.set_exact_session_suites(vec![suite]).unwrap();
        channel.set_peer_device_id(Some(local.device_id().to_owned()));
        channel.set_peer_kem_public_keys(local.kem_public_key_map());
        channel.set_expected_peer_authority(
            signature,
            authority(&local).protocol_public_key_fingerprint,
        );
        let extension = SoaExtension {
            version: soa::SOA_VERSION,
            initiator_peer_id: soa::canonical_peer_id_bytes(remote.device_id()),
            target_peer_id: soa::canonical_peer_id_bytes(local.device_id()),
            attempt_id: *Uuid::new_v4().as_bytes(),
        };
        channel.set_outbound_extensions_raw(extension.encode_tlv());
        let mut pair = Self {
            channel,
            source: None,
            file_roles: (false, false),
            reader,
            writer,
            host,
            listener,
            events,
            server,
            prompts,
        };
        let first = pair.channel.start_handshake().await.unwrap();
        send_raw_frame(&mut pair.writer, &first, LIMIT)
            .await
            .unwrap();
        let keys = 'exchange: loop {
            for event in pair.read().await {
                match event {
                    CrossNetworkInbound::OutboundFrame(frame) => {
                        send_raw_frame(&mut pair.writer, &frame, LIMIT)
                            .await
                            .unwrap()
                    }
                    CrossNetworkInbound::HandshakeEstablished(keys) => break 'exchange keys,
                    _ => panic!("Unexpected traffic before Finished"),
                }
            }
        };
        assert_eq!(keys.suite_id(), suite);
        if std::env::var_os("SKYBRIDGE_TEST_AUDIO_PROFILE").is_some() {
            println!("Audio MAIN negotiated {suite:?} with {signature:?}");
        }
        let identity = build_pairing_identity_exchange(
            &remote,
            pair.channel.advertised_pqc_kem_public_keys(),
            None,
        );
        pair.send(&serde_json::to_vec(&identity).unwrap()).await;
        loop {
            match pair.events.recv().await.unwrap() {
                TcpControlEvent::PairingApprovalRequired {
                    pairing,
                    decision_tx,
                    ..
                } => {
                    assert_eq!(pairing.transcript_hash(), keys.transcript_hash());
                    let approval = PairingAdmissionCoordinator::confirm_persistent_trust(
                        pairing,
                        &keys.pairing_verification_code(),
                    )
                    .unwrap();
                    decision_tx
                        .send(PairingApprovalDecision::Approved(Box::new(approval)))
                        .unwrap();
                }
                TcpControlEvent::PersistentTrustApproved {
                    peer_identity: Some(verified),
                    ..
                } => {
                    assert_eq!(verified.device_id, remote.device_id());
                    break;
                }
                TcpControlEvent::Failed { error, .. } => panic!("MAIN admission: {error}"),
                _ => {}
            }
        }
        while let Some(message) = pair.app().await {
            let identity = serde_json::from_slice::<AppMessage>(&message).unwrap();
            if let AppMessage::PairingIdentityExchange(payload) = identity {
                pair.channel.validate_pairing_identity(&payload).unwrap();
                if let Some(caps) = payload.capabilities {
                    if file && caps.iter().any(|v| v == "audio_capture_receive_v1") {
                        assert!(caps.iter().any(|v| v == "audio_file_receive_v1"));
                        pair.file_roles = (
                            caps.iter().any(|v| v == "audio_flac_file_receive_v1"),
                            caps.iter().any(|v| v == "audio_alac_file_receive_v1"),
                        );
                        assert_eq!(
                            caps.iter()
                                .filter(|v| *v == "audio_file_output_progress_report_v1")
                                .count(),
                            1
                        );
                        assert!(
                            !caps
                                .iter()
                                .any(|v| v == "audio_file_output_progress_receive_v1")
                        );
                        assert!(caps.iter().any(|v| v == "classic_approval_v1"));
                        assert!(!caps.iter().any(|v| matches!(
                            v.as_str(),
                            "audio_file_usb_return_receive_v1"
                                | "file_transfer"
                                | "classic_resume"
                                | "audio_system_pcm_receive_v1"
                        )));
                        pair.source = Some((
                            remote.device_id().to_owned(),
                            keys,
                            payload.file_transfer_port.expect("missing playback port"),
                        ));
                        return pair;
                    }
                    if caps.iter().any(|v| v == "audio_system_pcm_receive_v1") {
                        assert!(!file);
                        assert!(!caps.iter().any(|v| matches!(
                            v.as_str(),
                            "audio_capture_receive_v1"
                                | "audio_file_receive_v1"
                                | "audio_file_output_progress_report_v1"
                                | "audio_flac_file_receive_v1"
                                | "audio_alac_file_receive_v1"
                        )));
                        return pair;
                    }
                }
            }
        }
        panic!("No bound audio capability")
    }
    async fn read(&mut self) -> Vec<CrossNetworkInbound> {
        let payload = receive_bootstrap_control_frame(&mut self.reader, LIMIT)
            .await
            .unwrap();
        self.channel
            .push_inbound_chunk(&encode_frame_with_limit(&payload, LIMIT).unwrap())
            .await
            .unwrap()
    }
    async fn send(&mut self, bytes: &[u8]) {
        let frame = self.channel.encrypt_app_payload(bytes).unwrap();
        send_raw_frame(&mut self.writer, &frame, LIMIT)
            .await
            .unwrap();
    }
    async fn audio(&mut self, payload: Vec<u8>) {
        self.send(
            &BusinessEnvelope {
                kind: BusinessEnvelopeKind::AudioStream,
                timestamp_ns: 0,
                payload,
            }
            .encode(),
        )
        .await;
    }
    async fn app(&mut self) -> Option<Vec<u8>> {
        let events = self.read().await;
        assert_eq!(events.len(), 1);
        match events.into_iter().next().unwrap() {
            CrossNetworkInbound::TcpAppPayload(message) => Some(message.to_vec()),
            _ => panic!("Expected authenticated MAIN data"),
        }
    }
    async fn audio_reply(&mut self) -> Vec<u8> {
        loop {
            let bytes = self.app().await.unwrap();
            if let Some(env) = BusinessEnvelope::decode(&bytes) {
                assert_eq!(env.kind, BusinessEnvelopeKind::AudioStream);
                assert_eq!(env.timestamp_ns, 0);
                return env.payload;
            }
            assert!(matches!(
                serde_json::from_slice::<AppMessage>(&bytes).unwrap(),
                AppMessage::Heartbeat(_)
            ));
        }
    }
    async fn ping(&mut self) {
        let request = AppMessage::Ping(crate::p2p::PingPayload { id: 317 });
        self.send(&serde_json::to_vec(&request).unwrap()).await;
        loop {
            match serde_json::from_slice::<AppMessage>(&self.app().await.unwrap()).unwrap() {
                AppMessage::Pong(reply) => {
                    assert_eq!(reply.id, 317);
                    break;
                }
                AppMessage::Heartbeat(_) => {}
                _ => panic!("Unexpected reply after retired audio"),
            }
        }
    }
    async fn finish(self) {
        self.server.await.unwrap();
        self.host.close();
        drop(self.writer);
        drop(self.reader);
        self.listener.shutdown().await.unwrap();
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_mobile_capture_must_pass_roster_and_one_stream_consent() {
    for &suite in audio_suites() {
        check_mobile_consent(suite).await;
    }
}

async fn check_mobile_consent(suite: CryptoSuiteId) {
    tokio::time::timeout(Duration::from_secs(18), async {
        let mut pair = Pair::open(suite, None).await;
        for _ in 0..2 {
            let stream = Uuid::new_v4();
            pair.audio(announcement(stream)).await;
            let request = pair.prompts.recv().await.unwrap();
            assert!(request.current());
            assert!(request.decide(false));
            assert!(rejected(&pair.audio_reply().await, stream));
            // The same stream ID cannot produce a second dialog or affect MAIN.
            pair.audio(announcement(stream)).await;
            pair.ping().await;
            assert!(matches!(
                pair.prompts.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
        }
        pair.finish().await;
    })
    .await
    .expect("Encrypted MAIN offer or rejection lost its owner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn original_wave_has_a_private_receipt_and_never_claims_missing_hardware_playback() {
    for &suite in audio_suites() {
        check_wave_receipt(suite).await;
    }
}

async fn check_wave_receipt(suite: CryptoSuiteId) {
    use crate::media::playback::tests::{file_accept, original, removed_hardware, removed_stop};
    use crate::transfer::classic::audio::offer_test_original;
    tokio::time::timeout(Duration::from_secs(24), async {
        let mut pair = Pair::open(suite, Some(removed_hardware())).await;
        let stream = Uuid::new_v4();
        let transfer = Uuid::new_v4();
        let mut bytes = hex::decode(concat!(
            "524946460000000057415645666d742028000000feff020080bb00000065040006001800",
            "16001800030000000100000000001000800000aa00389b716461746100000000"
        ))
        .unwrap();
        let size = 48_000u32 * 6;
        bytes[4..8].copy_from_slice(&(60 + size).to_le_bytes());
        bytes[64..68].copy_from_slice(&size.to_le_bytes());
        bytes.extend((0..size).map(|n| (n % 251) as u8));
        pair.audio(original(stream, transfer, &bytes)).await;
        let prompt = pair.prompts.recv().await.unwrap();
        assert!(prompt.current());
        use sha2::{Digest, Sha256};
        assert_eq!(
            prompt.original_file(),
            Some((bytes.len() as u64, Sha256::digest(&bytes).into()))
        );
        let (sender, keys, port) = pair.source.as_ref().unwrap();
        offer_test_original(*port, sender, keys, transfer, &bytes, false).await;
        assert!(prompt.decide(true));
        assert!(file_accept(&pair.audio_reply().await, stream));
        let (sender, keys, port) = pair.source.as_ref().unwrap();
        offer_test_original(*port, sender, keys, transfer, &bytes, true).await;
        assert!(removed_stop(&pair.audio_reply().await, stream));
        pair.ping().await;
        assert!(pair.prompts.try_recv().is_err());
        pair.finish().await;
    })
    .await
    .expect("MAIN original audio deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compressed_files_use_real_approval_and_receipts_but_never_substitute_for_output() {
    for &suite in audio_suites() {
        check_compressed_receipts(suite).await;
    }
}

async fn check_compressed_receipts(suite: CryptoSuiteId) {
    use crate::media::playback::tests::{file_accept, file_stop, original, removed_hardware};
    use crate::transfer::classic::audio::offer_test_original;
    let fixtures = std::env::var_os("SKYBRIDGE_TEST_AUDIO_FIXTURES")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lossless")
        });
    tokio::time::timeout(Duration::from_secs(36), async {
        for (name, is_flac, damaged) in [
            ("alac-decoder-v1/48000-2-s24.m4a", false, false),
            ("flac-decoder-v1/reference-true32-stereo.flac", true, false),
            ("flac-decoder-v1/valid-crc-wrong-pcm-md5.flac", true, true),
        ] {
            let mut pair = Pair::open(suite, Some(removed_hardware())).await;
            if let Some(profile) = std::env::var_os("SKYBRIDGE_TEST_AUDIO_PROFILE") {
                assert_eq!(
                    pair.file_roles,
                    (
                        profile == "both" || profile == "flac",
                        profile == "both" || profile == "alac"
                    )
                );
            }
            let role = if is_flac {
                pair.file_roles.0
            } else {
                pair.file_roles.1
            };
            let bytes = std::fs::read(fixtures.join(name)).unwrap();
            let stream = Uuid::new_v4();
            let transfer = Uuid::new_v4();
            pair.audio(original(stream, transfer, &bytes)).await;
            let prompt = pair.prompts.recv().await.unwrap();
            assert!(prompt.current());
            // The peer's approval request commits length and digest only.
            // The file fixture deliberately has an untrusted .wav name.
            assert!(!prompt.description().contains("WAVE"));
            let (sender, keys, port) = pair.source.as_ref().unwrap();
            offer_test_original(*port, sender, keys, transfer, &bytes, false).await;
            assert!(prompt.decide(true));
            assert!(file_accept(&pair.audio_reply().await, stream));
            let (sender, keys, port) = pair.source.as_ref().unwrap();
            offer_test_original(*port, sender, keys, transfer, &bytes, true).await;
            assert!(
                file_stop(&pair.audio_reply().await, stream, role, damaged),
                "{name}"
            );
            pair.ping().await;
            assert!(pair.prompts.try_recv().is_err());
            pair.finish().await;
        }
    })
    .await
    .expect("Compressed MAIN file receipt deadline");
}
