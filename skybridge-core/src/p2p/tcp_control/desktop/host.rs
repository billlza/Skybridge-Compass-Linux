//! A short-lived, explicitly selected sharing route. The user chooses one
//! previously verified viewer and one live MAIN interface. The invitation
//! authorizes a handshake only. Local screen and input decisions follow it.
use super::*;
use crate::{
    discovery::{MdnsAdvertiser, Platform},
    p2p::messages::HandshakeMessage,
    webrtc::{MAX_SCREEN_DIMENSION, MAX_SCREEN_PIXELS, RemoteMessageTypeWire},
};
use std::net::IpAddr;

const CONTROL_BOUND: usize = 65_536;
const INVITATION_LIFETIME: Duration = Duration::from_secs(90);

fn denied(reason: &str) -> P2PError {
    P2PError::TrustPolicyViolation(reason.into())
}

struct Route {
    listener: Arc<LanDirectPublication>,
    selection: LanDirectOption,
    name: String,
}
impl Route {
    fn check(&self) -> Result<(), P2PError> {
        self.listener
            .current_text(&self.selection, &self.name)
            .map(|_| ())
            .map_err(|_| denied("the selected desktop interface or MAIN owner changed"))
    }
}

/// A bound, one-use desktop service. Explicitly call close to join mDNS
/// withdrawal even if the user cancels the invitation before arrival.
pub struct DesktopInvitation {
    service: Arc<TcpControlService>,
    socket: Option<TcpListener>,
    announcement: Option<MdnsAdvertiser>,
    allowed: Vec<IpAddr>,
    route: Arc<Route>,
    pin: Option<DesktopPin>,
    deadline: Instant,
}

fn viewer_addresses(viewer: &DiscoveredDevice) -> impl Iterator<Item = IpAddr> + '_ {
    viewer
        .addresses
        .iter()
        .filter(|a| a.port() != 0)
        .map(|a| a.ip().to_canonical())
        .filter(|ip| matches!(ip, IpAddr::V4(v4) if super::super::lan_direct::routable(*v4)))
        .take(64)
}

impl TcpControlService {
    /// Filter the picker with a single snapshot. Discovery alone cannot add
    /// an entry. Revalidate the selection before opening an invitation.
    pub fn paired_desktop_viewers(
        &self,
        candidates: Vec<DiscoveredDevice>,
    ) -> Result<Vec<DiscoveredDevice>, P2PError> {
        let policy = self.policy_for_new_connection()?;
        let signer = self.identity.initial_signer(policy);
        desktop_policy(policy, signer)?;
        let store = TrustStore::load()?;
        let local = canonical_peer_id_bytes(self.identity.device_id());
        Ok(candidates
            .into_iter()
            .filter(|device| {
                device.is_online
                    && crate::device_id::is_valid_legacy_remote_device_id(&device.device_id)
                    && canonical_peer_id_bytes(&device.device_id) != local
                    && viewer_addresses(device).next().is_some()
                    && store
                        .peer_pinned_fingerprint_for_algorithm(&device.device_id, signer)
                        .is_some_and(|fp| fp.eq_ignore_ascii_case(&device.public_key_fingerprint))
            })
            .take(64)
            .collect())
    }

    /// Return the exact fingerprint of a visible and previously paired viewer.
    /// Calling this cannot create or refresh a trust record.
    pub fn verified_desktop_viewer(&self, viewer: &DiscoveredDevice) -> Result<String, P2PError> {
        let (pin, _) = self.desktop_pin(viewer)?;
        if viewer.public_key_fingerprint.is_empty() || viewer_addresses(viewer).next().is_none() {
            return Err(denied(
                "a current signed MAIN identity and route are required",
            ));
        }
        Ok(pin.fingerprint)
    }

    /// Advertise only the new desktop endpoint on the selected interface.
    /// No legacy JPEG or VNC service is reconfigured by this path.
    pub async fn invite_desktop(
        self: &Arc<Self>,
        listener: Arc<LanDirectPublication>,
        selection: LanDirectOption,
        name: String,
        viewer: &DiscoveredDevice,
    ) -> Result<DesktopInvitation, P2PError> {
        let (pin, _) = self.desktop_pin(viewer)?;
        if viewer.public_key_fingerprint.is_empty() {
            return Err(denied("missing viewer identity"));
        }
        let local = self.identity.device_id();
        let signer = self
            .identity
            .discovery_fingerprint(pin.policy)
            .ok_or(P2PError::NoCommonSuite)?;
        if !listener.represents(local, &signer) {
            return Err(denied("MAIN does not belong to the same desktop signer"));
        }
        let allowed: Vec<_> = viewer_addresses(viewer).collect();
        if allowed.is_empty() {
            return Err(denied("the selected viewer has no current IPv4 LAN route"));
        }
        let route = Arc::new(Route {
            listener,
            selection,
            name,
        });
        route.check()?;
        let address = SocketAddr::new(IpAddr::V4(route.selection.address()), 0);
        let socket = TcpListener::bind(address).await?;
        let endpoint = socket.local_addr()?;
        let record =
            DiscoveredDevice::new(local.into(), route.name.clone(), signer, Platform::Linux);
        let announcement = tokio::task::spawn_blocking(move || {
            MdnsAdvertiser::advertise_desktop(&record, endpoint)
        })
        .await
        .map_err(|e| P2PError::Protocol(format!("desktop advertiser task stopped: {e}")))?
        .map_err(|e| {
            P2PError::TransportUnavailable(format!("desktop advertisement failed: {e}"))
        })?;
        Ok(DesktopInvitation {
            service: self.clone(),
            socket: Some(socket),
            announcement: Some(announcement),
            allowed,
            route,
            pin: Some(pin),
            deadline: Instant::now() + INVITATION_LIFETIME,
        })
    }
}

impl DesktopInvitation {
    /// The ephemeral endpoint is available only while waiting for the selected viewer.
    pub fn address(&self) -> Result<SocketAddr, P2PError> {
        Ok(self
            .socket
            .as_ref()
            .ok_or(P2PError::ChannelClosed)?
            .local_addr()?)
    }

    /// Admit only the explicitly selected, pinned peer. A failed identity
    /// check consumes the attempt. The user must invite that device again.
    pub async fn accept(&mut self) -> Result<SharedDesktop, P2PError> {
        self.route.check()?;
        let socket = self.socket.as_ref().ok_or(P2PError::ChannelClosed)?;
        let mut pin = self.pin.take().ok_or(P2PError::ChannelClosed)?;
        let mut check = tokio::time::interval(Duration::from_secs(1));
        check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let (stream, remote) = loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(self.deadline) => {
                    return Err(P2PError::Timeout { stage: "desktop invitation" });
                }
                _ = check.tick() => {
                    self.route.check()?;
                    pin.require_current()?;
                }
                result = socket.accept() => break result?,
            }
        };
        self.socket.take();
        if !self.allowed.contains(&remote.ip().to_canonical()) {
            return Err(denied(
                "the connection was not from the selected viewer address",
            ));
        }
        let mut admission = self
            .service
            .inbound_admission
            .try_acquire(remote)
            .map_err(map_inbound_admission_error)?;
        admission.transition(InboundAdmissionStage::InitialHandshake);
        pin.require_current()?;
        self.route.check()?;
        stream.set_nodelay(true)?;
        configure_liveness(&stream)?;
        let mut channel = CrossNetworkChannel::new_responder_with_limit_and_crypto_policy(
            self.service.identity.clone(),
            pin.policy.handshake,
            pin.policy.local_crypto_suite_policy,
            HANDSHAKE_BOUND,
            ApplicationTransport::TcpControl,
        )?;
        pin.bind(&mut channel);
        let role = Bootstrap::Host {
            initiator: canonical_peer_id_bytes(&pin.peer),
            target: canonical_peer_id_bytes(self.service.identity.device_id()),
        };
        let (stream, keys) = tokio::time::timeout_at(
            self.deadline
                .min(Instant::now() + INBOUND_HANDSHAKE_DEADLINE),
            finish_desktop_handshake(stream, &mut channel, role),
        )
        .await
        .map_err(|_| P2PError::Timeout {
            stage: "verified desktop viewer",
        })??;
        let channel = pin.finish(&channel, stream, keys, None)?;
        self.route.check()?;
        admission.transition(InboundAdmissionStage::AuthenticatedSession);
        Ok(SharedDesktop {
            channel,
            _admission: admission,
            route: self.route.clone(),
            last_control: 0,
        })
    }

    /// Stop accepting connections and wait for the temporary record to disappear.
    pub async fn close(mut self) -> Result<(), P2PError> {
        self.socket.take();
        if let Some(announcement) = self.announcement.take() {
            tokio::task::spawn_blocking(move || {
                announcement.shutdown_until(std::time::Instant::now() + Duration::from_secs(2))
            })
            .await
            .map_err(|e| P2PError::Protocol(format!("desktop withdrawal task stopped: {e}")))?
            .map_err(|e| {
                P2PError::TransportUnavailable(format!("desktop withdrawal failed: {e}"))
            })?;
        }
        Ok(())
    }
}

pub(super) fn require_pair(
    raw: &[u8],
    initiator: [u8; 32],
    target: [u8; 32],
) -> Result<(), P2PError> {
    let HandshakeMessage::MessageA(offer) = HandshakeMessage::from_bytes(raw)? else {
        return Err(denied("the viewer did not begin a desktop handshake"));
    };
    check_pair(&offer.extensions_raw, initiator, target)
}

fn check_pair(
    mut extensions: &[u8],
    initiator: [u8; 32],
    target: [u8; 32],
) -> Result<(), P2PError> {
    let mut seen = false;
    while !extensions.is_empty() {
        let Some([lo, hi, l, h, ..]) = extensions.get(..4) else {
            return Err(denied("truncated viewer extensions"));
        };
        let length = usize::from(u16::from_le_bytes([*l, *h])) + 4;
        let record = extensions
            .get(..length)
            .ok_or_else(|| denied("malformed viewer extension"))?;
        if u16::from_le_bytes([*lo, *hi]) == soa::SOA_TLV_TYPE {
            let value = SoaExtension::decode_from_extensions(record)
                .ok_or_else(|| denied("invalid desktop SOA"))?;
            if seen
                || initiator == target
                || value.initiator_peer_id != initiator
                || value.target_peer_id != target
            {
                return Err(denied("desktop SOA does not match the selected pair"));
            }
            seen = true;
        }
        extensions = &extensions[length..];
    }
    if !seen {
        return Err(denied("missing desktop identity binding"));
    }
    Ok(())
}

/// An authenticated viewer request. Role and lease admission must still
/// succeed at the local approval boundary before any input can be applied.
pub struct DesktopViewerCommand {
    /// The requested operation.
    pub kind: RemoteMessageTypeWire,
    /// Lease supplied by the viewer. Absent on the initial configuration.
    pub lease: Option<uuid::Uuid>,
    /// The exact authenticated JSON body.
    pub bytes: Zeroizing<Vec<u8>>,
}

#[cfg(feature = "audio")]
fn audio_destination(
    mut peer: SocketAddr,
    session: &str,
    request: &crate::webrtc::StreamConfigurationWire,
) -> Result<(SocketAddr, crate::media::AudioMode), P2PError> {
    let endpoint = request
        .media_audio_endpoint
        .as_ref()
        .ok_or_else(|| denied("desktop audio requires a receive endpoint"))?;
    let mode = request
        .audio_mode
        .as_deref()
        .and_then(crate::media::AudioMode::from_wire_name)
        .ok_or_else(|| denied("missing or unsupported desktop audio mode"))?;
    let ip: IpAddr = endpoint
        .host
        .parse()
        .map_err(|_| denied("desktop audio requires a numeric IP"))?;
    if request.audio_redirection_enabled != Some(true)
        || request.audio_transport.as_deref() != Some(crate::media::AUDIO_TRANSPORT_PQC_V1)
        || request.media_session_id.as_deref() != Some(session)
        || request.audio_sample_rate != Some(48_000)
        || request.audio_channel_count != Some(2)
        || request.native_audio_track_enabled == Some(true)
        || request.compatibility_audio_fallback_enabled == Some(true)
        || request
            .media_fallback_policy
            .as_deref()
            .is_some_and(|p| p != "fail-fast")
        || endpoint.relay_token.is_some()
        || endpoint.expires_at.is_some()
        || endpoint.port == 0
        || ip.is_ipv4() != peer.is_ipv4()
        || (!ip.is_unspecified() && ip != peer.ip())
    {
        return Err(denied(
            "desktop audio does not match the authenticated session or direct audio profile",
        ));
    }
    // An unspecified Apple listener address always means this exact TCP
    // peer. It must never be used as a destination or resolved by name.
    peer.set_port(endpoint.port);
    Ok((peer, mode))
}

#[cfg(feature = "audio")]
impl SharedDesktop {
    /// Check a proposed audio route before asking for local approval.
    pub fn validate_audio_request(
        &mut self,
        request: &crate::webrtc::StreamConfigurationWire,
    ) -> Result<(), P2PError> {
        self.require_current()?;
        audio_destination(
            self.channel.stream.peer_addr()?,
            &self.channel.keys.session_id(),
            request,
        )?;
        Ok(())
    }

    /// Prepare the approved system output monitor. No datagram is sent
    /// before the caller commits the screen grant and activates the owner.
    pub async fn prepare_audio_sender(
        &mut self,
        request: &crate::webrtc::StreamConfigurationWire,
        permission: tokio::sync::watch::Receiver<()>,
    ) -> Result<crate::media::AudioSessionRuntime, P2PError> {
        self.require_current()?;
        let session = self.channel.keys.session_id();
        let (peer, mode) = audio_destination(self.channel.stream.peer_addr()?, &session, request)?;
        let keys = self
            .channel
            .claim_audio(crate::p2p::HandshakeRole::Responder)?;
        crate::media::AudioSessionRuntime::paired_host(
            session,
            mode,
            keys,
            self.channel.stream.local_addr()?,
            peer,
            permission,
        )
        .await
        .map_err(|e| P2PError::Protocol(format!("desktop system audio unavailable: {e}")))
    }
}

/// Host role of the dedicated, encrypted desktop channel.
pub struct SharedDesktop {
    channel: PairedDesktop,
    _admission: InboundAdmissionLease,
    route: Arc<Route>,
    last_control: u64,
}

impl SharedDesktop {
    /// Verified peer ID, independent of any display name in the configuration.
    pub fn peer_id(&self) -> &str {
        &self.channel.pin.peer
    }

    /// Revalidate trust, the signer policy and the selected MAIN route.
    pub fn require_current(&mut self) -> Result<u64, P2PError> {
        self.route.check()?;
        self.channel.require_current()?;
        Ok(self.channel.trust_revision())
    }

    /// Check an optional device label against the handshake. Display labels
    /// from the viewer cannot replace this identity.
    pub fn is_viewer(&self, id: &str) -> bool {
        crate::device_id::is_valid_legacy_remote_device_id(id)
            && canonical_peer_id_bytes(id) == canonical_peer_id_bytes(self.peer_id())
    }

    /// Encode the same Codable wrapper as the Apple host. Viewer input
    /// requests and host notifications use disjoint discriminators.
    pub async fn notify<T: serde::Serialize>(
        &mut self,
        kind: DesktopNotification,
        value: &T,
        lease: Option<uuid::Uuid>,
    ) -> Result<(), P2PError> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Outbound<'a> {
            #[serde(rename = "type")]
            kind: DesktopNotification,
            payload: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            input_control_lease: Option<uuid::Uuid>,
        }
        if (kind == DesktopNotification::Clipboard) != lease.is_some()
            || lease.is_some_and(|id| id.is_nil())
        {
            return Err(denied(
                "clipboard notifications require an active control grant",
            ));
        }
        let invalid = |_: serde_json::Error| {
            P2PError::InvalidMessage("desktop notification encoding failed".into())
        };
        let payload = Zeroizing::new(serde_json::to_vec(value).map_err(invalid)?);
        let encoded = Zeroizing::new(STANDARD.encode(&payload));
        let data = Zeroizing::new(
            serde_json::to_vec(&Outbound {
                kind,
                payload: &encoded,
                input_control_lease: lease,
            })
            .map_err(invalid)?,
        );
        self.channel.send_control(&data).await
    }

    /// Send exactly one encoded H.264 frame using the binary SBRF v2 contract.
    pub async fn present(&mut self, frame: &ScreenDataWire) -> Result<(), P2PError> {
        self.channel.require_current()?;
        let bytes = encode_picture(frame)?;
        let packet = self
            .channel
            .envelope
            .seal_desktop(
                &bytes,
                &self.channel.keys,
                AppSecurePacketType::RemoteDesktop,
            )
            .map_err(|_| P2PError::Protocol("desktop picture encryption failed".into()))?;
        self.channel.require_current()?;
        send_raw_frame(&mut self.channel.stream, &packet, MAX_PACKET).await
    }

    /// Only a currently authorized clipboard owner can send a large control payload.
    pub async fn receive(&mut self, clipboard: bool) -> Result<DesktopViewerCommand, P2PError> {
        let max = if clipboard { MAX_PACKET } else { CONTROL_BOUND };
        let raw = self
            .channel
            .inbound
            .receive_bounded(&mut self.channel.stream, max)
            .await?;
        self.channel.require_current()?;
        let opened = self
            .channel
            .envelope
            .receive(&raw, &self.channel.keys)
            .map_err(|_| P2PError::Protocol("invalid authenticated viewer frame".into()))?;
        let bytes = Zeroizing::new(opened.payload);
        if opened.packet_type != AppSecurePacketType::RemoteControl
            || opened.counter <= self.last_control
        {
            return Err(denied("out-of-order or non-control viewer message"));
        }
        self.last_control = opened.counter;
        parse_command(&bytes, raw.len() > CONTROL_BOUND)
    }
}

fn parse_command(bytes: &[u8], large: bool) -> Result<DesktopViewerCommand, P2PError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Request<'a> {
        #[serde(rename = "type")]
        kind: RemoteMessageTypeWire,
        #[serde(borrow)]
        payload: std::borrow::Cow<'a, str>,
        input_control_lease: Option<uuid::Uuid>,
    }
    let request: Request =
        serde_json::from_slice(bytes).map_err(|_| denied("invalid viewer command"))?;
    if large && request.kind != RemoteMessageTypeWire::Clipboard {
        return Err(denied("large non-clipboard desktop message"));
    }
    match request.kind {
        RemoteMessageTypeWire::StreamConfiguration if request.input_control_lease.is_none() => {}
        RemoteMessageTypeWire::MouseEvent
        | RemoteMessageTypeWire::KeyboardEvent
        | RemoteMessageTypeWire::Clipboard
            if request.input_control_lease.is_some_and(|id| !id.is_nil()) => {}
        _ => return Err(denied("viewer request lacks the required role or lease")),
    }
    let data = STANDARD
        .decode(request.payload.as_bytes())
        .map_err(|_| denied("malformed viewer body"))?;
    Ok(DesktopViewerCommand {
        kind: request.kind,
        lease: request.input_control_lease,
        bytes: Zeroizing::new(data),
    })
}

fn encode_picture(frame: &ScreenDataWire) -> Result<Zeroizing<Vec<u8>>, P2PError> {
    let invalid = || P2PError::InvalidMessage("invalid binary desktop picture".into());
    let seq = frame
        .sequence_number
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    let sync = frame.is_sync_frame.ok_or_else(invalid)?;
    let micros = Duration::try_from_secs_f64(frame.timestamp)
        .ok()
        .and_then(|t| u64::try_from(t.as_micros()).ok())
        .filter(|n| *n > 0)
        .ok_or_else(invalid)?;
    let length = frame.image_data.len();
    if frame.width < 2
        || frame.height < 2
        || frame.width as usize > MAX_SCREEN_DIMENSION
        || frame.height as usize > MAX_SCREEN_DIMENSION
        || frame.width as usize * frame.height as usize > MAX_SCREEN_PIXELS
        || frame.format.as_deref() != Some("h264")
        || length == 0
        || length > MAX_PACKET - 36 - APP_SECURE_HEADER_LEN - APP_SECURE_TAG_LEN
    {
        return Err(invalid());
    }
    let mut data = Zeroizing::new(Vec::with_capacity(36 + length));
    data.extend_from_slice(b"SBRF\x02\x02");
    data.extend_from_slice(&u16::from(sync).to_be_bytes());
    data.extend_from_slice(&frame.width.to_be_bytes());
    data.extend_from_slice(&frame.height.to_be_bytes());
    data.extend_from_slice(&micros.to_be_bytes());
    data.extend_from_slice(&seq.to_be_bytes());
    data.extend_from_slice(&(length as u32).to_be_bytes());
    data.extend_from_slice(&frame.image_data);
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "audio")]
    fn direct_audio_uses_only_the_authenticated_route_and_agreed_profile() {
        use crate::webrtc::{MediaAudioEndpointWire, StreamConfigurationWire};
        let mut config = StreamConfigurationWire::viewer(30, false, 1.);
        config.audio_redirection_enabled = Some(true);
        config.audio_transport = Some("pqc-media-v1".into());
        config.audio_mode = Some("low-latency".into());
        config.media_session_id = Some("viewer".into());
        config.media_fallback_policy = Some("fail-fast".into());
        config.media_audio_endpoint = Some(MediaAudioEndpointWire {
            host: "192.0.2.3".into(),
            port: 51521,
            relay_token: None,
            expires_at: None,
        });
        let peer = "192.0.2.3:55321".parse().unwrap();
        assert_eq!(
            audio_destination(peer, "viewer", &config).unwrap(),
            (
                "192.0.2.3:51521".parse().unwrap(),
                crate::media::AudioMode::LowLatency
            )
        );
        assert!(audio_destination(peer, "another", &config).is_err());
        for address in ["192.0.2.5", "localhost", "::", "::ffff:192.0.2.3"] {
            config.media_audio_endpoint.as_mut().unwrap().host = address.into();
            assert!(audio_destination(peer, "viewer", &config).is_err());
        }
        config.media_audio_endpoint.as_mut().unwrap().host = "0.0.0.0".into();
        assert_eq!(
            audio_destination(peer, "viewer", &config).unwrap().0.ip(),
            peer.ip()
        );
        let invalid: [fn(&mut StreamConfigurationWire); 11] = [
            |c| c.media_audio_endpoint.as_mut().unwrap().relay_token = Some("not-direct".into()),
            |c| c.media_audio_endpoint.as_mut().unwrap().expires_at = Some(11.),
            |c| c.media_audio_endpoint.as_mut().unwrap().port = 0,
            |c| c.audio_sample_rate = Some(44100),
            |c| c.audio_channel_count = Some(1),
            |c| c.audio_redirection_enabled = Some(false),
            |c| c.media_audio_endpoint = None,
            |c| c.audio_mode = Some("unknown".into()),
            |c| c.audio_transport = Some("legacy-chunk-v1".into()),
            |c| c.compatibility_audio_fallback_enabled = Some(true),
            |c| c.media_fallback_policy = Some("compat".into()),
        ];
        for change in invalid {
            let mut alternate = config.clone();
            change(&mut alternate);
            assert!(audio_destination(peer, "viewer", &alternate).is_err());
        }
    }

    #[test]
    fn picker_and_invitation_use_the_same_usable_main_addresses() {
        let mut device = DiscoveredDevice::new(
            uuid::Uuid::new_v4().to_string(),
            "Viewer".into(),
            "b".repeat(64),
            Platform::Linux,
        );
        for addr in [
            "127.0.0.1:80",
            "0.0.0.0:80",
            "255.255.255.255:80",
            "169.254.1.2:90",
            "224.0.0.251:80",
            "192.0.2.1:0",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
        ] {
            device.addresses.push(addr.parse().unwrap());
        }
        assert!(viewer_addresses(&device).next().is_none());
        device.addresses.push("192.0.2.53:7212".parse().unwrap());
        assert_eq!(
            viewer_addresses(&device).collect::<Vec<_>>(),
            vec!["192.0.2.53".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn invitation_requires_one_exact_desktop_identity_binding() {
        let viewer = [7; 32];
        let host = [23; 32];
        let record = SoaExtension {
            version: soa::SOA_VERSION,
            initiator_peer_id: viewer,
            target_peer_id: host,
            attempt_id: [5; 16],
        }
        .encode_tlv();
        let mut composite = vec![42, 0, 2, 0, 3, 4];
        composite.extend_from_slice(&record);
        check_pair(&composite, viewer, host).unwrap();
        assert!(check_pair(&record, host, viewer).is_err());
        assert!(check_pair(&record, viewer, [24; 32]).is_err());
        assert!(check_pair(&record, [8; 32], host).is_err());
        for length in 0..record.len() {
            assert!(check_pair(&record[..length], viewer, host).is_err());
        }
        composite.extend_from_slice(&record);
        assert!(check_pair(&composite, viewer, host).is_err());
        let mut malformed = record;
        malformed[4] = 0;
        assert!(check_pair(&malformed, viewer, host).is_err());
    }

    #[test]
    fn viewer_command_roles_require_their_own_lease_and_size() {
        let lease = uuid::Uuid::new_v4();
        let parse = |kind: &str, value: Option<uuid::Uuid>, big| {
            let body = serde_json::json!({"type":kind,"payload":"e30=","inputControlLease":value});
            parse_command(&serde_json::to_vec(&body).unwrap(), big)
        };
        let config = parse("streamConfiguration", None, false).unwrap();
        assert_eq!(config.bytes.as_slice(), b"{}");
        assert!(parse("streamConfiguration", Some(lease), false).is_err());
        assert!(parse("streamConfiguration", None, true).is_err());
        for kind in ["mouseEvent", "keyboardEvent", "clipboard"] {
            assert!(parse(kind, None, false).is_err());
            assert!(parse(kind, Some(uuid::Uuid::nil()), false).is_err());
            assert_eq!(parse(kind, Some(lease), false).unwrap().lease, Some(lease));
            assert_eq!(parse(kind, Some(lease), true).is_ok(), kind == "clipboard");
        }
        for kind in [
            "streamConfigurationAck",
            "screenData",
            "sessionEnded",
            "controlAccess",
        ] {
            assert!(parse(kind, None, false).is_err());
            assert!(parse(kind, Some(lease), false).is_err());
        }
        assert!(parse_command(br#"{"type":"streamConfiguration","payload":"!"}"#, false).is_err());
    }

    #[test]
    fn host_picture_roundtrips_to_the_viewer_without_losing_sequence_or_time() {
        let mut picture = ScreenDataWire {
            width: 1280,
            height: 720,
            timestamp: 27.125,
            sequence_number: Some(12345),
            format: Some("h264".into()),
            is_sync_frame: Some(true),
            image_data: vec![0, 0, 0, 1, 101, 12],
        };
        let data = encode_picture(&picture).unwrap();
        let read = decode_binary_screen_frame(&data).unwrap();
        assert_eq!((read.width, read.height), (1280, 720));
        assert_eq!(read.format.as_deref(), Some("h264"));
        assert_eq!(read.timestamp, picture.timestamp);
        assert_eq!(read.sequence_number, picture.sequence_number);
        assert_eq!(read.is_sync_frame, picture.is_sync_frame);
        assert_eq!(read.image_data, picture.image_data);
        for invalid in [0., -2., f64::NAN, f64::INFINITY] {
            picture.timestamp = invalid;
            assert!(encode_picture(&picture).is_err());
        }
        picture.timestamp = 1.;
        picture.sequence_number = Some(0);
        assert!(encode_picture(&picture).is_err());
        picture.sequence_number = Some(1);
        picture.width = -2;
        assert!(encode_picture(&picture).is_err());
        picture.width = 1280;
        picture.image_data.clear();
        assert!(encode_picture(&picture).is_err());
    }
}
