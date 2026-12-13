//! Foreground connections to current Apple, Android, Linux and Windows peers use
//! signed pairing on first use and fresh KEM material on each connection.
use super::super::{
    ControlStream, PreparedTcpControlHandle, TcpControlService, connect_tcp_endpoint,
    dial_with_retry, receive_bootstrap_until, send_raw_frame,
};
use super::{
    Confirm, Duration, Envelope, Pending, Request, Result, commit, invalid, preflight, proof,
    require_current,
};
use crate::{
    crypto::signature::SignatureAlgorithm,
    discovery::{DiscoveredDevice, Platform},
    p2p::{
        AppMessage, ConnectionSecurityPolicy, CryptoTier, INBOUND_APPROVAL_DEADLINE,
        KemRefreshRequestPayload, P2PError, driver::HandshakeDriver, enforce_outbound_trust_policy,
    },
};
use std::net::SocketAddr;
use tokio::time::timeout;

pub(crate) fn strict_policy(policy: ConnectionSecurityPolicy) -> Result<ConnectionSecurityPolicy> {
    let (mut narrowed, _) =
        policy.for_control_path_signing_algorithm(SignatureAlgorithm::MlDsa65)?;
    narrowed.handshake.require_pqc = true;
    narrowed.handshake.allow_classic_fallback = false;
    if narrowed.handshake.minimum_tier == CryptoTier::Classic {
        narrowed.handshake.minimum_tier = CryptoTier::NativePqc;
    }
    Ok(narrowed)
}

struct Endpoint {
    address: SocketAddr,
    retries: u8,
    dial_timeout: Duration,
    limit: usize,
}

impl Endpoint {
    async fn open(&self) -> Result<tokio::net::TcpStream> {
        timeout(
            self.dial_timeout,
            dial_with_retry(self.retries, || connect_tcp_endpoint(self.address)),
        )
        .await
        .map_err(|_| P2PError::Timeout {
            stage: "identity-bound TCP dial",
        })?
        .map_err(|e| {
            P2PError::ConnectionFailed(format!("selected identity-bound TCP endpoint: {e}"))
        })
    }
    async fn exchange(&self, message: &impl serde::Serialize, wait: Duration) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(message)
            .map_err(|e| P2PError::Protocol(format!("encode pairing message: {e}")))?;
        let (mut read, mut write) = self.open().await?.into_split();
        send_raw_frame(&mut write, &bytes, self.limit).await?;
        receive_bootstrap_until(&mut read, self.limit, wait).await
    }
    async fn bind(&self, message: Envelope, wait: Duration) -> Result<Envelope> {
        let reply = self.exchange(&message, wait).await?;
        serde_json::from_slice(&reply).map_err(|_| invalid("unexpected identity binding reply"))
    }
}

impl TcpControlService {
    /// Dial a still-discovered, opted-in peer using the ordinary handshake.
    /// Background connections have no pairing presenter, media, file listener,
    /// remote-control handler, or route fallback.
    pub async fn connect_automatic(
        &self,
        approval: &crate::p2p::device_text::FollowApproval,
        device: &DiscoveredDevice,
        preferred_ipv6: bool,
        dial_timeout: Duration,
    ) -> Result<super::super::TcpControlHandle> {
        let messages = self
            .messages
            .as_ref()
            .ok_or_else(|| invalid("no registered message owner"))?;
        if !approval.belongs(messages)
            || !approval.trusted()
            || !device.is_online
            || device.last_seen.elapsed() > Duration::from_secs(120)
            || device.device_id != approval.peer().device_id()
            || !device
                .public_key_fingerprint
                .eq_ignore_ascii_case(approval.peer().fingerprint())
            || messages.mailbox().connected(approval.peer())
        {
            return Err(invalid("no active device permission for this route"));
        }
        let address = device
            .control_endpoint(false, preferred_ipv6)
            .copied()
            .filter(|a| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_multicast())
            .ok_or_else(|| invalid("no resolved TCP control route"))?;
        let mut background =
            Self::new_with_policy_publisher(self.identity.clone(), self.security_policy.clone());
        background.automatic = Some(approval.clone());
        background.messages = self.messages.clone();
        background.max_frame_size = self.max_frame_size;
        background.inbound_admission = self.inbound_admission.clone();
        let prepared = tokio::select! {
            _ = approval.revoked() => return Err(invalid("device permission revoked")),
            result = background.prepare_discovered_connection(device,address,0,dial_timeout) => result?,
        };
        if !approval.belongs(messages)
            || !approval.trusted()
            || messages.mailbox().connected(approval.peer())
        {
            return Err(invalid("device authorization changed while connecting"));
        }
        prepared.activate()
    }

    /// Prepare the exact foreground discovery target. The normal connection
    /// timeout bounds dials, not the separately bounded human comparison.
    pub async fn prepare_discovered_connection(
        &self,
        device: &DiscoveredDevice,
        address: SocketAddr,
        retries: u8,
        dial_timeout: Duration,
    ) -> Result<PreparedTcpControlHandle> {
        if retries > 3 || dial_timeout.is_zero() || !device.addresses.contains(&address) {
            return Err(invalid("invalid discovery control endpoint or dial limits"));
        }
        let policy = self.policy_for_new_connection()?;
        let target = device.device_id.as_str();
        let pin = device.public_key_fingerprint.as_str();
        let signed = device.protocol_version == "2"
            && matches!(
                device.platform,
                Platform::MacOS
                    | Platform::IOS
                    | Platform::IPadOS
                    | Platform::Android
                    | Platform::Windows
                    | Platform::Linux
                    | Platform::Ubuntu
            )
            && policy.local_crypto_suite_policy.allows_pqc()
            && HandshakeDriver::runtime_advertised_crypto_suites()
                .iter()
                .any(|id| id.is_pqc() && self.identity.supports_suite(*id));
        if !signed {
            // Legacy advertisements and explicitly classic profiles retain the
            // established handshake. A failed signed exchange never enters it.
            return timeout(
                dial_timeout,
                self.prepare_connect_with_dial_retries(
                    address,
                    Some(target),
                    (!pin.is_empty()).then_some(pin),
                    retries,
                ),
            )
            .await
            .map_err(|_| P2PError::Timeout {
                stage: "TCP connection",
            })?;
        }
        if pin.len() != 64
            || !pin.bytes().all(|b| b.is_ascii_hexdigit())
            || proof::same_device(target, self.identity.device_id())
        {
            return Err(invalid("invalid current discovery identity"));
        }
        enforce_outbound_trust_policy(policy.trust, Some(target), Some(pin))?;
        let endpoint = Endpoint {
            address,
            retries,
            dial_timeout,
            limit: self.max_frame_size,
        };
        let strict = strict_policy(policy)?;
        if !preflight(target, pin, policy)? {
            if self.automatic.is_some() {
                return Err(invalid("automatic connection cannot pair a new signer"));
            }
            self.bind_selected_peer(&endpoint, target, pin, policy)
                .await?;
        }
        require_current(&self.security_policy, policy)?;
        if !preflight(target, pin, policy)? {
            return Err(invalid("the pairing ended before key refresh"));
        }
        let request =
            KemRefreshRequestPayload::negotiated_request(&self.identity, target, pin, strict, None)
                .map_err(|e| invalid(&e.to_string()))?;
        let response = endpoint
            .exchange(
                &AppMessage::KemRefreshRequest(request.clone()),
                Duration::from_secs(12),
            )
            .await?;
        require_current(&self.security_policy, policy)?;
        let keys = Self::verify_bootstrap(&request, &response, target, pin).await?;
        let stream = endpoint.open().await?;
        require_current(&self.security_policy, policy)?;
        if !preflight(target, pin, policy)? {
            return Err(invalid("the pairing ended before the control handshake"));
        }
        self.prepare_owned_connection(
            ControlStream::Network(stream, Some(keys)),
            strict,
            Some(target),
            Some(SignatureAlgorithm::MlDsa65),
            Some(pin),
        )
    }

    async fn bind_selected_peer(
        &self,
        endpoint: &Endpoint,
        target: &str,
        pin: &str,
        policy: ConnectionSecurityPolicy,
    ) -> Result<()> {
        let watch = self.security_policy.pairing_watch();
        require_current(&self.security_policy, policy)?;
        let request = Request::create(&self.identity, target).await?;
        let Envelope::Candidate(candidate) = endpoint
            .bind(Envelope::Request(request.clone()), Duration::from_secs(30))
            .await?
        else {
            return Err(invalid("missing signed identity candidate"));
        };
        candidate.verify_candidate(&request, pin).await?;
        require_current(&self.security_policy, policy)?;
        let prompt = Pending::ask(
            candidate.approval(&request, true)?,
            watch,
            self.callback.as_ref(),
        )?;
        let approved = prompt.approve(INBOUND_APPROVAL_DEADLINE).await?;
        require_current(&self.security_policy, policy)?;
        let confirm = Confirm::create(&request, &candidate, &self.identity).await?;
        let remaining = confirm.check(&request, &candidate)?;
        let Envelope::Ack(ack) = endpoint
            .bind(
                Envelope::Confirm(confirm.clone()),
                remaining.min(INBOUND_APPROVAL_DEADLINE),
            )
            .await?
        else {
            return Err(invalid("missing signed final identity acknowledgement"));
        };
        ack.verify_ack(&request, &candidate, &confirm).await?;
        let remaining = proof::live(ack.sent_at, ack.expires_at, Some(confirm.expires_at))?;
        commit(approved, &self.security_policy, policy, remaining)
    }
}
