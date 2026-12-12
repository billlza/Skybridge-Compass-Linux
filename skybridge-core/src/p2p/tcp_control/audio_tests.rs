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

struct Pair {
    channel: CrossNetworkChannel,
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
    prompts: mpsc::Receiver<Prompt>,
    server: JoinHandle<()>,
    host: PlaybackHost,
    listener: TcpControlListenerHandle,
    events: mpsc::UnboundedReceiver<TcpControlEvent>,
}
impl Pair {
    async fn open(output: Option<Endpoint>) -> Self {
        let suite = CryptoSuiteId::MlKem768Aes256GcmMlDsa65;
        let local = LocalIdentity::generate(Uuid::new_v4().to_string(), &[suite]).unwrap();
        let remote = LocalIdentity::generate(Uuid::new_v4().to_string(), &[suite]).unwrap();
        let authority = |key: &LocalIdentity| {
            ProtocolIdentityBinding::new(
                key.device_id(),
                SignatureAlgorithm::MlDsa65,
                key.signing_public_key(SignatureAlgorithm::MlDsa65).unwrap(),
            )
            .unwrap()
            .account_target()
        };
        let (host, prompts, server) = roster(authority(&local), authority(&remote), output).await;
        let mut service = TcpControlService::new(local.clone(), HandshakePolicy::default_policy());
        service.set_playback_host(host.clone());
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
            SignatureAlgorithm::MlDsa65,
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
                if let Some(caps) = payload.capabilities
                    && caps.iter().any(|v| v == "audio_system_pcm_receive_v1")
                {
                    assert!(!caps.iter().any(|v| v == "audio_capture_receive_v1"));
                    return pair;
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
    tokio::time::timeout(Duration::from_secs(18), async {
        let mut pair = Pair::open(None).await;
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
