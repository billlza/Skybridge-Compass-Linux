//! Consent is requested over a new paired connection to the advertised
//! desktop service. Neither a MAIN socket nor the local legacy viewer can
//! carry this session's control messages.
use super::*;
use crate::p2p::soa::{self, canonical_peer_id_bytes};
use crate::{
    discovery::{DeviceCapability, DiscoveredDevice},
    p2p::{
        ApplicationTransport, INBOUND_HANDSHAKE_DEADLINE, PeerIdentity,
        security_policy::PairingPolicyWatch,
    },
    webrtc::{
        APP_SECURE_HEADER_LEN, APP_SECURE_TAG_LEN, AppSecurePacketType, DesktopEnvelope,
        ScreenDataWire, decode_binary_screen_frame,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

const MAX_PACKET: usize = 8_000_000;
const HANDSHAKE_BOUND: usize = crate::p2p::admission::MAXIMUM_PRE_AUTHENTICATION_FRAME_BYTES;
const BODY_DEADLINE: Duration = Duration::from_secs(10);

/// Messages allowed from the LAN host after the authenticated handshake.
/// These are not valid WebRTC packet discriminators.
#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum DesktopNotification {
    /// The host was ready and accepted an exact transaction.
    StreamConfigurationAck,
    /// The host could not grant or prepare a requested transaction.
    StreamConfigurationRejected,
    /// The host changed which peer may control the display.
    ControlAccess,
    /// A newly copied item for the current approved owner.
    Clipboard,
    /// The host explicitly ended this session.
    SessionEnded,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Notice<'a> {
    #[serde(rename = "type")]
    kind: DesktopNotification,
    #[serde(borrow)]
    payload: std::borrow::Cow<'a, str>,
    input_control_lease: Option<uuid::Uuid>,
}

/// Only authenticated, replay-checked messages cross the application boundary.
pub enum DesktopPacket {
    /// Ordered host notification. The counter fences changes in the input grant.
    Control {
        /// Authenticated counter of this control message.
        counter: u64,
        /// Known host notification type.
        kind: DesktopNotification,
        /// Optional host assertion. When supplied it must match the local grant.
        lease: Option<uuid::Uuid>,
        /// JSON encoded by the host inside the authenticated message.
        bytes: Zeroizing<Vec<u8>>,
    },
    /// An authenticated binary SBRF frame.
    Screen(ScreenDataWire),
}

/// A single authenticated, transcript-bound LAN desktop. Dropping it closes
/// the socket and retires its keys. No discovery hint can replace its owner.
pub struct PairedDesktop {
    stream: TcpStream,
    keys: SessionKeys,
    envelope: DesktopEnvelope,
    revision: u64,
    peer: PeerIdentity,
    settings: PairingPolicyWatch,
    inbound: PendingPacket,
}

#[derive(Default)]
struct PendingPacket {
    prefix: [u8; 4],
    body: Vec<u8>,
    offset: usize,
    deadline: Option<Instant>,
}

impl PendingPacket {
    // A GTK command can win select! at any byte. Retain exactly the consumed
    // prefix and body. Never restart a partially received frame as a new one.
    async fn receive(
        &mut self,
        reader: &mut (impl AsyncRead + Unpin),
    ) -> Result<Vec<u8>, P2PError> {
        loop {
            let remaining = if self.offset < self.prefix.len() {
                &mut self.prefix[self.offset..]
            } else {
                &mut self.body[self.offset - self.prefix.len()..]
            };
            let n = if let Some(deadline) = self.deadline {
                tokio::time::timeout_at(deadline, reader.read(remaining))
                    .await
                    .map_err(|_| P2PError::Timeout {
                        stage: "desktop frame",
                    })??
            } else {
                reader.read(remaining).await?
            };
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "the paired desktop stream closed",
                )
                .into());
            }
            self.deadline
                .get_or_insert_with(|| Instant::now() + BODY_DEADLINE);
            self.offset += n;
            if self.offset == self.prefix.len() {
                let length = u32::from_be_bytes(self.prefix) as usize;
                if !(APP_SECURE_HEADER_LEN + APP_SECURE_TAG_LEN + 1..=MAX_PACKET).contains(&length)
                {
                    return Err(P2PError::InvalidMessage(
                        "invalid desktop packet length".into(),
                    ));
                }
                self.body.resize(length, 0);
            } else if self.offset == self.prefix.len() + self.body.len() {
                return Ok(std::mem::take(self).body);
            }
        }
    }
}

fn require_advertised(
    local_id: &str,
    device: &DiscoveredDevice,
    endpoint: SocketAddr,
) -> Result<(), P2PError> {
    let ip = endpoint.ip().to_canonical();
    if !device.is_online
        || !crate::device_id::is_valid_legacy_remote_device_id(&device.device_id)
        || canonical_peer_id_bytes(&device.device_id) == canonical_peer_id_bytes(local_id)
        || !device
            .capabilities
            .contains(&DeviceCapability::RemoteDesktopView)
        || !device.remote_addresses.contains(&endpoint)
        || endpoint.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_loopback()
        || matches!(ip, std::net::IpAddr::V4(v) if v.is_broadcast())
    {
        return Err(P2PError::TrustPolicyViolation(
            "select an advertised desktop service on another paired device".into(),
        ));
    }
    Ok(())
}

fn desktop_policy(
    policy: ConnectionSecurityPolicy,
    signer: SignatureAlgorithm,
) -> Result<ConnectionSecurityPolicy, P2PError> {
    // The signer has already been selected from the local runtime and the
    // stored pin. Advertise the same strict wire policy as the signed MAIN
    // bootstrap, even when the user's global preference permits classic.
    if signer == SignatureAlgorithm::MlDsa65 {
        identity_binding::strict_policy(policy)
    } else {
        let (mut bound, _) = policy.for_control_path_signing_algorithm(signer)?;
        bound.handshake.allow_classic_fallback = false;
        Ok(bound)
    }
}

impl TcpControlService {
    /// Authenticate the selected RD endpoint with the exact previously
    /// approved signer. Pairing and signed key refresh stay on MAIN.
    pub async fn open_paired_desktop(
        &self,
        device: &DiscoveredDevice,
        endpoint: SocketAddr,
    ) -> Result<PairedDesktop, P2PError> {
        require_advertised(self.identity.device_id(), device, endpoint)?;
        let settings = self.security_policy.pairing_watch();
        let policy = self.policy_for_new_connection()?;
        let revision = TrustStore::revision();
        let signer = self.identity.initial_signer(policy);
        let store = TrustStore::load()?;
        let peer = device.device_id.as_str();
        let fingerprint = store
            .peer_pinned_fingerprint_for_algorithm(peer, signer)
            .ok_or_else(|| {
                P2PError::TrustPolicyViolation(
                    "pair the desktop and verify its comparison code first".into(),
                )
            })?;
        if !device.public_key_fingerprint.is_empty()
            && !device
                .public_key_fingerprint
                .eq_ignore_ascii_case(&fingerprint)
        {
            return Err(P2PError::TrustPolicyViolation(
                "the advertised signer differs from the paired desktop".into(),
            ));
        }
        enforce_outbound_trust_policy(policy.trust, Some(peer), Some(&fingerprint))?;
        let narrowed = desktop_policy(policy, signer)?;
        let mut channel = CrossNetworkChannel::new_initiator_with_limit_and_crypto_policy(
            self.identity.clone(),
            narrowed.handshake,
            narrowed.local_crypto_suite_policy,
            HANDSHAKE_BOUND,
            ApplicationTransport::TcpControl,
        )?;
        channel.set_peer_device_id(Some(peer.to_owned()));
        channel.set_expected_peer_authority(signer, fingerprint.clone());
        channel.set_peer_kem_public_keys(store.peer_kem_keys(peer));
        channel.set_outbound_extensions_raw(
            SoaExtension {
                version: soa::SOA_VERSION,
                initiator_peer_id: canonical_peer_id_bytes(self.identity.device_id()),
                target_peer_id: canonical_peer_id_bytes(peer),
                attempt_id: *uuid::Uuid::new_v4().as_bytes(),
            }
            .encode_tlv(),
        );

        let stream = connect_tcp_endpoint(endpoint).await?;
        stream.set_nodelay(true)?;
        #[cfg(target_os = "linux")]
        configure_liveness(&stream)?;
        let (stream, keys) = tokio::time::timeout(
            INBOUND_HANDSHAKE_DEADLINE,
            finish_desktop_handshake(stream, &mut channel),
        )
        .await
        .map_err(|_| P2PError::Timeout {
            stage: "paired desktop handshake",
        })??;
        let proof = channel
            .peer_identity()
            .ok_or(P2PError::SessionNotEstablished)?;
        if proof.device_id != peer
            || proof.signing_algorithm != signer
            || !proof
                .public_key_fingerprint
                .eq_ignore_ascii_case(&fingerprint)
            || !narrowed
                .local_crypto_suite_policy
                .allows_control_path_suite(keys.suite_id())
        {
            return Err(P2PError::TrustPolicyViolation(
                "desktop identity or suite changed".into(),
            ));
        }
        enforce_inbound_trust_policy(policy.trust, proof)?;
        let mut desktop = PairedDesktop {
            stream,
            envelope: DesktopEnvelope::new(&keys),
            keys,
            revision,
            peer: proof.clone(),
            settings,
            inbound: PendingPacket::default(),
        };
        desktop.require_current()?;
        Ok(desktop)
    }
}

// A static screen can be silent indefinitely. Match the Windows peer's TCP
// keepalive schedule without sending application packets or expiring a quiet
// but healthy desktop. Options apply only to this connected socket.
#[cfg(target_os = "linux")]
fn configure_liveness(stream: &TcpStream) -> std::io::Result<()> {
    use nix::sys::socket::{setsockopt, sockopt};
    setsockopt(stream, sockopt::KeepAlive, &true)?;
    setsockopt(stream, sockopt::TcpKeepIdle, &10)?;
    setsockopt(stream, sockopt::TcpKeepInterval, &3)?;
    setsockopt(stream, sockopt::TcpKeepCount, &3)?;
    Ok(())
}

async fn finish_desktop_handshake(
    stream: TcpStream,
    channel: &mut CrossNetworkChannel,
) -> Result<(TcpStream, SessionKeys), P2PError> {
    let (mut reader, mut writer) = stream.into_split();
    let first = channel.start_handshake().await?;
    send_raw_frame(&mut writer, &first, HANDSHAKE_BOUND).await?;
    // MessageB and responder Finished have separate length prefixes. Leave
    // every post-handshake byte on the socket for the SBRC decoder.
    for _ in 0..2 {
        let raw = receive_bootstrap_control_frame(&mut reader, HANDSHAKE_BOUND).await?;
        let framed = encode_frame_with_limit(&raw, HANDSHAKE_BOUND)?;
        let mut confirmed = None;
        for event in channel.push_inbound_chunk(&framed).await? {
            match event {
                CrossNetworkInbound::OutboundFrame(bytes) => {
                    send_raw_frame(&mut writer, &bytes, HANDSHAKE_BOUND).await?;
                }
                CrossNetworkInbound::HandshakeEstablished(keys) if confirmed.is_none() => {
                    confirmed = Some(keys)
                }
                _ => {
                    return Err(P2PError::Protocol(
                        "unexpected desktop bootstrap traffic".into(),
                    ));
                }
            }
        }
        if let Some(keys) = confirmed {
            let stream = reader
                .reunite(writer)
                .map_err(|_| P2PError::Protocol("desktop transport owner changed".into()))?;
            return Ok((stream, keys));
        }
    }
    Err(P2PError::SessionNotEstablished)
}

impl PairedDesktop {
    /// Recheck the exact authenticated signer after a trust-store write.
    /// A background MAIN key refresh can advance the global revision while
    /// the desktop handshake is in flight. It is never sufficient to check
    /// the device name or accept a new signing algorithm for this session.
    pub fn require_current(&mut self) -> Result<(), P2PError> {
        for _ in 0..3 {
            self.settings.check().map_err(|_| {
                P2PError::TrustPolicyViolation(
                    "desktop policy changed, reconnect to continue".into(),
                )
            })?;
            let current = TrustStore::revision();
            if current == self.revision {
                return Ok(());
            }
            let approved = TrustStore::load()?
                .peer_pinned_fingerprint_for_algorithm(
                    &self.peer.device_id,
                    self.peer.signing_algorithm,
                )
                .is_some_and(|pin| pin.eq_ignore_ascii_case(&self.peer.public_key_fingerprint));
            if !approved {
                return Err(P2PError::TrustPolicyViolation(
                    "the desktop signer is no longer trusted".into(),
                ));
            }
            if current == TrustStore::revision() {
                self.settings.check().map_err(|_| {
                    P2PError::TrustPolicyViolation(
                        "desktop policy changed during authorization".into(),
                    )
                })?;
                self.revision = current;
                return Ok(());
            }
        }
        Err(P2PError::TrustPolicyViolation(
            "desktop authorization changed repeatedly".into(),
        ))
    }

    /// Latest trust-store revision checked against the authenticated peer.
    pub fn trust_revision(&self) -> u64 {
        self.revision
    }

    /// Negotiated suite for the security indicator.
    pub fn suite(&self) -> CryptoSuiteId {
        self.keys.suite_id()
    }

    /// Send one control message. The caller closes the connection if sending
    /// is cancelled or fails, including any partial write.
    pub async fn send_control(&mut self, bytes: &[u8]) -> Result<(), P2PError> {
        self.require_current()?;
        if bytes.is_empty() || bytes.len() > MAX_PACKET - APP_SECURE_HEADER_LEN - APP_SECURE_TAG_LEN
        {
            return Err(P2PError::InvalidMessage(
                "invalid desktop control size".into(),
            ));
        }
        let packet = self
            .envelope
            .seal_control(bytes, &self.keys)
            .map_err(|_| P2PError::Protocol("desktop control encryption failed".into()))?;
        self.require_current()?;
        send_raw_frame(&mut self.stream, &packet, MAX_PACKET).await
    }

    /// Read one authenticated packet. A caller can suspend this future to
    /// service input commands without discarding an incomplete frame.
    pub async fn receive(&mut self) -> Result<DesktopPacket, P2PError> {
        let raw = self.inbound.receive(&mut self.stream).await?;
        self.require_current()?;
        let packet = self.envelope.receive(&raw, &self.keys).map_err(|_| {
            P2PError::Protocol("desktop packet authentication or ordering failed".into())
        })?;
        match packet.packet_type {
            AppSecurePacketType::RemoteControl => {
                decode_notice(packet.counter, Zeroizing::new(packet.payload))
            }
            AppSecurePacketType::RemoteDesktop => decode_binary_screen_frame(&packet.payload)
                .map(DesktopPacket::Screen)
                .map_err(|e| P2PError::InvalidMessage(e.to_string())),
            _ => Err(P2PError::Protocol("unnegotiated desktop packet".into())),
        }
    }
}

fn decode_notice(counter: u64, data: Zeroizing<Vec<u8>>) -> Result<DesktopPacket, P2PError> {
    let invalid = || P2PError::InvalidMessage("invalid host control notification".into());
    let msg: Notice = serde_json::from_slice(&data).map_err(|_| invalid())?;
    if msg.kind != DesktopNotification::Clipboard
        && (msg.payload.len() > HANDSHAKE_BOUND || msg.input_control_lease.is_some())
    {
        return Err(invalid());
    }
    let bytes = Zeroizing::new(
        STANDARD
            .decode(msg.payload.as_bytes())
            .map_err(|_| invalid())?,
    );
    Ok(DesktopPacket::Control {
        kind: msg.kind,
        lease: msg.input_control_lease,
        counter,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::{HandshakeRole, SessionKeyDeriveInput};
    use tokio::io::AsyncWriteExt;

    #[test]
    fn desktop_policy_is_strict_per_pin_and_preserves_local_requirements() {
        use crate::p2p::{HandshakePolicy, LocalCryptoSuitePolicy};
        let mut policy =
            ConnectionSecurityPolicy::new(HandshakePolicy::default_policy(), Default::default());
        policy.handshake.require_secure_enclave_pop = true;
        let pqc = desktop_policy(policy, SignatureAlgorithm::MlDsa65).unwrap();
        assert!(pqc.handshake.require_pqc);
        assert!(!pqc.handshake.allow_classic_fallback);
        assert!(pqc.handshake.require_secure_enclave_pop);
        assert_eq!(pqc, identity_binding::strict_policy(policy).unwrap());
        let legacy = desktop_policy(policy, SignatureAlgorithm::Ed25519).unwrap();
        assert_eq!(
            legacy.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::ClassicOnly
        );
        assert!(!legacy.handshake.allow_classic_fallback);
        assert!(desktop_policy(pqc, SignatureAlgorithm::Ed25519).is_err());
        assert!(desktop_policy(legacy, SignatureAlgorithm::MlDsa65).is_err());
        assert!(desktop_policy(policy, SignatureAlgorithm::P256Ecdsa).is_err());
        assert_eq!(
            policy.handshake.allow_classic_fallback,
            HandshakePolicy::default_policy().allow_classic_fallback
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_quiet_desktop_detects_a_vanished_peer_without_a_video_timeout() {
        use nix::sys::socket::{getsockopt, sockopt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        configure_liveness(&client).unwrap();
        assert!(getsockopt(&client, sockopt::KeepAlive).unwrap());
        assert_eq!(getsockopt(&client, sockopt::TcpKeepIdle).unwrap(), 10);
        assert_eq!(getsockopt(&client, sockopt::TcpKeepInterval).unwrap(), 3);
        assert_eq!(getsockopt(&client, sockopt::TcpKeepCount).unwrap(), 3);
        assert!(!getsockopt(&peer, sockopt::KeepAlive).unwrap());
    }

    #[test]
    fn desktop_service_is_distinct_from_main_and_local_compatibility() {
        let mut device = DiscoveredDevice::new(
            "id:11111111-1111-4111-8111-111111111111".into(),
            "Desktop".into(),
            String::new(),
            crate::discovery::Platform::MacOS,
        );
        let peer = "192.0.2.37:5901".parse().unwrap();
        let local = "id:22222222-2222-4222-8222-222222222222";
        device
            .capabilities
            .push(DeviceCapability::RemoteDesktopView);
        device.addresses.push(peer);
        assert!(require_advertised(local, &device, peer).is_err());
        device.remote_addresses.push(peer);
        require_advertised(local, &device, peer).unwrap();
        assert!(require_advertised(&device.device_id, &device, peer).is_err());
        for endpoint in [
            "127.0.0.1:5901",
            "[::1]:5901",
            "[::ffff:127.0.0.1]:5901",
            "192.0.2.37:0",
        ] {
            let endpoint = endpoint.parse().unwrap();
            device.remote_addresses.push(endpoint);
            assert!(require_advertised(local, &device, endpoint).is_err());
        }
        device.is_online = false;
        assert!(require_advertised(local, &device, peer).is_err());
    }

    // The same captured Swift fixture used by the Windows protocol tests.
    // Derive the session from the public test inputs before opening SBRC.
    #[test]
    fn swift_end_messages_use_the_expected_control_kind_and_payload() {
        let sample: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/mac-session-ended-v1.json"
        ))
        .unwrap();
        let messages = sample["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 4);
        for (i, message) in messages.iter().enumerate() {
            let packet = decode_notice(
                (i + 1) as u64,
                Zeroizing::new(serde_json::to_vec(message).unwrap()),
            )
            .unwrap();
            let DesktopPacket::Control {
                bytes, kind, lease, ..
            } = packet
            else {
                panic!("expected CONTROL")
            };
            assert!(lease.is_none());
            let expected = if i == 0 {
                assert!(kind == DesktopNotification::StreamConfigurationAck);
                &sample["acknowledgement"]
            } else {
                assert!(kind == DesktopNotification::SessionEnded);
                &sample["endings"][i - 1]
            };
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
                *expected
            );
        }
    }

    #[test]
    fn desktop_authenticates_the_swift_control_vector_and_separates_webrtc() {
        let vector: serde_json::Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/remote-control-mac-sbrc-v1.json"
        ))
        .unwrap();
        let bytes = |name: &str| hex::decode(vector[name].as_str().unwrap()).unwrap();
        let keys = |role| {
            SessionKeys::derive_from(SessionKeyDeriveInput {
                shared_secret: &bytes("sharedSecret"),
                transcript_hash_a: &bytes("transcriptA"),
                transcript_hash_b: &bytes("transcriptB"),
                client_nonce: &bytes("clientNonce"),
                server_nonce: &bytes("serverNonce"),
                suite_id: CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
                role,
                epoch: 0,
            })
            .unwrap()
        };
        let viewer = keys(HandshakeRole::Initiator);
        let host = keys(HandshakeRole::Responder);
        assert_eq!(viewer.session_id(), vector["sessionId"]);
        let mac = bytes("sbrc");
        let mut wire = DesktopEnvelope::new(&viewer);
        let mut other = DesktopEnvelope::new(&host);
        assert!(other.receive(&mac, &host).is_err());
        let mut bad = mac.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(wire.receive(&bad, &viewer).is_err());
        let opened = wire.receive(&mac, &viewer).unwrap();
        assert_eq!(opened.counter, 17);
        assert_eq!(opened.packet_type, AppSecurePacketType::RemoteControl);
        assert_eq!(opened.payload, bytes("plaintext"));
        assert!(wire.receive(&mac, &viewer).is_err());
        let frame = wire.seal_control(b"test", &viewer).unwrap();
        assert_eq!(&frame[..4], b"SBRC");
        assert_eq!(other.receive(&frame, &host).unwrap().payload, b"test");
        let cloud = crate::webrtc::seal_app_secure_envelope(
            b"test",
            host.app_secure_send_key(),
            &host.app_secure_binding(),
            AppSecurePacketType::RemoteControl,
            18,
        )
        .unwrap();
        assert!(wire.receive(&cloud, &viewer).is_err());
        assert!(
            crate::webrtc::open_app_secure_envelope(
                &mac,
                viewer.app_secure_receive_key(),
                &viewer.app_secure_binding(),
                &AppSecurePacketType::all()
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn desktop_partial_headers_and_bodies_survive_command_selection() {
        let (mut writer, mut reader) = tokio::io::duplex(512);
        let mut state = PendingPacket::default();
        let body = vec![23_u8; 98];
        let framed = encode_frame_with_limit(&body, MAX_PACKET).unwrap();
        for (i, byte) in framed[..framed.len() - 1].iter().enumerate() {
            writer.write_all(&[*byte]).await.unwrap();
            tokio::select! {
                biased;
                _ = state.receive(&mut reader) => panic!("partial frame delivered early"),
                _ = std::future::ready(()) => assert_eq!(state.offset,i+1),
            }
        }
        writer.write_all(&framed[framed.len() - 1..]).await.unwrap();
        writer.write_all(&framed).await.unwrap();
        assert_eq!(state.receive(&mut reader).await.unwrap(), body);
        assert_eq!(state.receive(&mut reader).await.unwrap(), body);
        writer
            .write_all(&(MAX_PACKET as u32 + 1).to_be_bytes())
            .await
            .unwrap();
        assert!(state.receive(&mut reader).await.is_err());
        assert!(state.body.is_empty());
    }
}
