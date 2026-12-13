//! UDP datagram transport for the realtime-media path, including relay binding.
//!
//! The socket carries two framings that never collide:
//!
//! - SBMA v2 media datagrams, which always begin with the magic `SBMA`;
//! - JSON relay-control frames, which always begin with `{`.
//!
//! Relay binding follows the Apple contract exactly. The client sends
//! `{"type":"bind","leaseToken":"..."}` and the relay answers
//! `{"type":"bind-result","ok":true}` or `{"type":"bind-result","ok":false,
//! "error":"..."}`. A rejected or malformed answer fails the session rather than
//! silently downgrading to an unbound socket that the relay would drop anyway.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::UdpSocket;

use super::packet::{MEDIA_PACKET_MAX_LEN, looks_like_media_packet};

/// Default deadline for a relay bind acknowledgement.
pub const RELAY_BIND_ACK_TIMEOUT: Duration = Duration::from_secs(2);

/// Interval at which an established relay binding is refreshed.
pub const RELAY_BINDING_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// Largest datagram the receive path will accept.
///
/// Anything larger cannot be a valid media packet or a plausible control frame,
/// so it is truncated at the socket instead of being buffered.
pub const MAX_DATAGRAM_LEN: usize = MEDIA_PACKET_MAX_LEN;

/// Remote media endpoint, optionally behind a relay lease.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaEndpoint {
    /// Host name or literal address of the peer or relay.
    pub host: String,
    /// UDP port.
    pub port: u16,
    /// Relay lease token, present only when the path goes through a relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_token: Option<String>,
    /// Unix time at which the relay lease expires, when the server supplied one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<f64>,
}
impl std::fmt::Debug for MediaEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaEndpoint")
            .field("relayed", &self.relay_token.is_some())
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl MediaEndpoint {
    /// Creates a direct endpoint with no relay lease.
    pub fn direct(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            relay_token: None,
            expires_at: None,
        }
    }

    /// Creates a relayed endpoint carrying a lease token.
    pub fn relayed(host: impl Into<String>, port: u16, relay_token: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port,
            relay_token: Some(relay_token.into()),
            expires_at: None,
        }
    }

    /// Returns the lease token with surrounding whitespace removed, if it is
    /// present and not blank.
    pub fn normalized_relay_token(&self) -> Option<&str> {
        self.relay_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
    }
}

/// How aggressively a relay bind is confirmed before media flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayBindPolicy {
    /// Wait for `bind-result` before reporting the transport ready.
    RequireAcknowledgement,
    /// Report ready once the bind datagram is sent, and watch for a late answer.
    OptimisticAfterSend,
}

/// Failures raised by the media transport.
#[derive(Debug, Error)]
pub enum MediaTransportError {
    /// The endpoint host and port did not resolve to a usable address.
    #[error("media endpoint {host}:{port} did not resolve")]
    EndpointUnresolved {
        /// Host that failed to resolve.
        host: String,
        /// Port that was requested.
        port: u16,
    },

    /// A socket operation failed.
    #[error("media socket {operation} failed: {source}")]
    Socket {
        /// Operation that failed.
        operation: &'static str,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The relay refused the lease token.
    #[error("media relay bind rejected: {0}")]
    RelayBindRejected(String),

    /// The relay answered with something that is not a `bind-result`.
    #[error("media relay bind response malformed")]
    RelayBindMalformed,

    /// The relay did not answer within [`RELAY_BIND_ACK_TIMEOUT`].
    #[error("media relay bind timed out")]
    RelayBindTimedOut,

    /// A relay bind was requested without a usable lease token.
    #[error("media relay bind requires a non-empty lease token")]
    RelayTokenMissing,
}

impl MediaTransportError {
    fn socket(operation: &'static str) -> impl FnOnce(std::io::Error) -> Self {
        move |source| Self::Socket { operation, source }
    }

    /// Stable machine-readable code, matching the Apple diagnostic vocabulary.
    pub fn stable_code(&self) -> &'static str {
        match self {
            Self::EndpointUnresolved { .. } => "udp_endpoint_unresolved",
            Self::Socket { .. } => "udp_socket_error",
            Self::RelayBindRejected(_) => "relay_bind_rejected",
            Self::RelayBindMalformed => "relay_bind_malformed",
            Self::RelayBindTimedOut => "relay_bind_timed_out",
            Self::RelayTokenMissing => "relay_bind_token_missing",
        }
    }
}

/// Builds the relay bind control frame for a lease token.
pub fn relay_bind_frame(lease_token: &str) -> Vec<u8> {
    // Serialized by hand in field order so the frame is byte-stable regardless
    // of map ordering in the JSON implementation.
    let escaped = escape_json_string(lease_token);
    format!(r#"{{"type":"bind","leaseToken":"{escaped}"}}"#).into_bytes()
}

/// Classifies a datagram that begins with `{` as a relay control frame.
///
/// Returns `Ok(())` for an accepted bind, an error for a rejection or a
/// malformed frame, and `None` when the datagram is not a `bind-result` at all.
pub fn parse_relay_bind_result(datagram: &[u8]) -> Option<Result<(), MediaTransportError>> {
    if datagram.first() != Some(&b'{') {
        return None;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(datagram) else {
        return Some(Err(MediaTransportError::RelayBindMalformed));
    };
    if value.get("type").and_then(serde_json::Value::as_str) != Some("bind-result") {
        return None;
    }
    if value.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        return Some(Ok(()));
    }
    let reason = value
        .get("error")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .unwrap_or("unknown")
        .to_string();
    Some(Err(MediaTransportError::RelayBindRejected(reason)))
}

fn escape_json_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            control if (control as u32) < 0x20 => {
                escaped.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => escaped.push(other),
        }
    }
    escaped
}

/// Connected UDP transport for one media direction pair.
#[derive(Debug)]
pub struct UdpMediaTransport {
    socket: Arc<UdpSocket>,
    endpoint: MediaEndpoint,
    remote: SocketAddr,
    relay_bound: bool,
}

impl UdpMediaTransport {
    /// Binds a local socket and connects it to `endpoint`.
    ///
    /// The socket is connected, so the kernel filters datagrams from any other
    /// source before they reach the authenticated decode path.
    pub async fn connect(endpoint: MediaEndpoint) -> Result<Self, MediaTransportError> {
        let remote = resolve(&endpoint).await?;
        let bind_address: SocketAddr = if remote.is_ipv4() {
            "0.0.0.0:0".parse().expect("literal address parses")
        } else {
            "[::]:0".parse().expect("literal address parses")
        };
        Self::connect_from(endpoint, bind_address, remote).await
    }

    /// A LAN sender must use the same local interface and numeric remote IP
    /// as its authenticated TCP connection. No discovery or DNS lookup here.
    #[cfg(target_os = "linux")]
    pub(crate) async fn paired_sender(
        mut local: SocketAddr,
        peer: SocketAddr,
    ) -> Result<Self, MediaTransportError> {
        local.set_port(0);
        let endpoint = MediaEndpoint::direct(peer.ip().to_string(), peer.port());
        Self::connect_from(endpoint, local, peer).await
    }

    async fn connect_from(
        endpoint: MediaEndpoint,
        bind_address: SocketAddr,
        remote: SocketAddr,
    ) -> Result<Self, MediaTransportError> {
        let socket = UdpSocket::bind(bind_address)
            .await
            .map_err(MediaTransportError::socket("bind"))?;
        socket
            .connect(remote)
            .await
            .map_err(MediaTransportError::socket("connect"))?;

        Ok(Self {
            socket: Arc::new(socket),
            endpoint,
            remote,
            relay_bound: false,
        })
    }

    /// Local address the socket is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr, MediaTransportError> {
        self.socket
            .local_addr()
            .map_err(MediaTransportError::socket("local_addr"))
    }

    /// Remote address datagrams are sent to.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Endpoint this transport was created for.
    pub fn endpoint(&self) -> &MediaEndpoint {
        &self.endpoint
    }

    /// Whether a relay bind has been acknowledged.
    pub fn is_relay_bound(&self) -> bool {
        self.relay_bound
    }

    /// Performs relay binding when the endpoint carries a lease token.
    ///
    /// A direct endpoint needs no binding and returns immediately.
    pub async fn start(&mut self, policy: RelayBindPolicy) -> Result<(), MediaTransportError> {
        let Some(token) = self.endpoint.normalized_relay_token() else {
            return Ok(());
        };
        let frame = relay_bind_frame(token);
        self.send_raw(&frame).await?;

        match policy {
            RelayBindPolicy::OptimisticAfterSend => Ok(()),
            RelayBindPolicy::RequireAcknowledgement => {
                match tokio::time::timeout(RELAY_BIND_ACK_TIMEOUT, self.await_bind_result()).await {
                    Ok(result) => {
                        result?;
                        self.relay_bound = true;
                        Ok(())
                    }
                    Err(_) => Err(MediaTransportError::RelayBindTimedOut),
                }
            }
        }
    }

    /// Resends the bind frame to keep an established lease alive.
    pub async fn refresh_relay_binding(&self) -> Result<(), MediaTransportError> {
        let Some(token) = self.endpoint.normalized_relay_token() else {
            return Err(MediaTransportError::RelayTokenMissing);
        };
        self.send_raw(&relay_bind_frame(token)).await
    }

    /// Replaces the lease token and rebinds.
    pub async fn rebind_relay_token(
        &mut self,
        lease_token: &str,
        policy: RelayBindPolicy,
    ) -> Result<(), MediaTransportError> {
        let token = lease_token.trim();
        if token.is_empty() {
            return Err(MediaTransportError::RelayTokenMissing);
        }
        self.endpoint.relay_token = Some(token.to_string());
        self.relay_bound = false;
        self.start(policy).await
    }

    /// Sends one datagram.
    pub async fn send(&self, datagram: &[u8]) -> Result<(), MediaTransportError> {
        self.send_raw(datagram).await
    }

    async fn send_raw(&self, datagram: &[u8]) -> Result<(), MediaTransportError> {
        self.socket
            .send(datagram)
            .await
            .map_err(MediaTransportError::socket("send"))?;
        Ok(())
    }

    /// Receives the next media datagram, handling relay control frames inline.
    ///
    /// Control frames are consumed and never surfaced to the media decoder, and
    /// a rejected bind is reported as an error rather than being ignored.
    pub async fn recv_media(&mut self) -> Result<Vec<u8>, MediaTransportError> {
        let mut buffer = vec![0u8; MAX_DATAGRAM_LEN];
        loop {
            let read = self
                .socket
                .recv(&mut buffer)
                .await
                .map_err(MediaTransportError::socket("recv"))?;
            let datagram = &buffer[..read];

            if let Some(result) = parse_relay_bind_result(datagram) {
                result?;
                self.relay_bound = true;
                continue;
            }
            if !looks_like_media_packet(datagram) {
                // Neither a media packet nor a control frame we understand.
                // Dropping it keeps a hostile sender from steering the pipeline.
                continue;
            }
            return Ok(datagram.to_vec());
        }
    }

    /// Waits for one relay `bind-result`, ignoring media that races ahead of it.
    async fn await_bind_result(&self) -> Result<(), MediaTransportError> {
        let mut buffer = vec![0u8; MAX_DATAGRAM_LEN];
        loop {
            let read = self
                .socket
                .recv(&mut buffer)
                .await
                .map_err(MediaTransportError::socket("recv"))?;
            if let Some(result) = parse_relay_bind_result(&buffer[..read]) {
                return result;
            }
        }
    }

    /// Clones the underlying socket for a concurrent sender task.
    pub fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }
}

async fn resolve(endpoint: &MediaEndpoint) -> Result<SocketAddr, MediaTransportError> {
    let host = endpoint.host.trim();
    if let Ok(address) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(address, endpoint.port));
    }
    tokio::net::lookup_host((host, endpoint.port))
        .await
        .map_err(MediaTransportError::socket("resolve"))?
        .next()
        .ok_or_else(|| MediaTransportError::EndpointUnresolved {
            host: endpoint.host.clone(),
            port: endpoint.port,
        })
}

#[cfg(test)]
mod tests {
    use super::{
        MediaEndpoint, MediaTransportError, RelayBindPolicy, UdpMediaTransport,
        parse_relay_bind_result, relay_bind_frame,
    };

    #[test]
    fn bind_frame_matches_the_apple_payload() {
        assert_eq!(
            String::from_utf8(relay_bind_frame("lease-123")).expect("utf-8"),
            r#"{"type":"bind","leaseToken":"lease-123"}"#
        );
    }

    #[test]
    fn bind_frame_escapes_hostile_tokens() {
        let frame = String::from_utf8(relay_bind_frame("a\"b\\c\nd")).expect("utf-8");
        assert_eq!(frame, r#"{"type":"bind","leaseToken":"a\"b\\c\nd"}"#);
        // The escaped frame must still parse as JSON with the original value.
        let parsed: serde_json::Value = serde_json::from_str(&frame).expect("parse");
        assert_eq!(parsed["leaseToken"], "a\"b\\c\nd");
    }

    #[test]
    fn accepted_bind_result_is_recognized() {
        let result = parse_relay_bind_result(br#"{"type":"bind-result","ok":true}"#);
        assert!(matches!(result, Some(Ok(()))));
    }

    #[test]
    fn rejected_bind_result_carries_the_reason() {
        let result =
            parse_relay_bind_result(br#"{"type":"bind-result","ok":false,"error":"expired"}"#);
        match result {
            Some(Err(MediaTransportError::RelayBindRejected(reason))) => {
                assert_eq!(reason, "expired");
            }
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn rejected_bind_result_without_a_reason_is_still_a_rejection() {
        match parse_relay_bind_result(br#"{"type":"bind-result","ok":false}"#) {
            Some(Err(MediaTransportError::RelayBindRejected(reason))) => {
                assert_eq!(reason, "unknown");
            }
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn non_control_datagrams_are_not_bind_results() {
        assert!(parse_relay_bind_result(b"SBMA-not-json").is_none());
        assert!(parse_relay_bind_result(br#"{"type":"other"}"#).is_none());
    }

    #[test]
    fn malformed_control_frames_are_reported() {
        assert!(matches!(
            parse_relay_bind_result(b"{not json"),
            Some(Err(MediaTransportError::RelayBindMalformed))
        ));
    }

    #[test]
    fn endpoint_token_normalization_ignores_blank_tokens() {
        assert_eq!(
            MediaEndpoint::relayed("127.0.0.1", 1, "  t  ").normalized_relay_token(),
            Some("t")
        );
        assert_eq!(
            MediaEndpoint::relayed("127.0.0.1", 1, "   ").normalized_relay_token(),
            None
        );
        assert_eq!(
            MediaEndpoint::direct("127.0.0.1", 1).normalized_relay_token(),
            None
        );
    }

    #[tokio::test]
    async fn direct_endpoints_need_no_relay_bind() {
        let mut transport = UdpMediaTransport::connect(MediaEndpoint::direct("127.0.0.1", 9))
            .await
            .expect("connect");
        transport
            .start(RelayBindPolicy::RequireAcknowledgement)
            .await
            .expect("a direct endpoint must start without binding");
        assert!(!transport.is_relay_bound());
    }

    #[tokio::test]
    async fn relay_bind_round_trips_against_a_local_relay() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("relay bind");
        let relay_addr = relay.local_addr().expect("relay addr");

        let relay_task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 2_048];
            let (read, peer) = relay.recv_from(&mut buffer).await.expect("relay recv");
            let frame: serde_json::Value =
                serde_json::from_slice(&buffer[..read]).expect("relay frame");
            assert_eq!(frame["type"], "bind");
            assert_eq!(frame["leaseToken"], "lease-abc");
            relay
                .send_to(br#"{"type":"bind-result","ok":true}"#, peer)
                .await
                .expect("relay send");
        });

        let mut transport = UdpMediaTransport::connect(MediaEndpoint::relayed(
            relay_addr.ip().to_string(),
            relay_addr.port(),
            "lease-abc",
        ))
        .await
        .expect("connect");
        transport
            .start(RelayBindPolicy::RequireAcknowledgement)
            .await
            .expect("bind must be acknowledged");
        assert!(transport.is_relay_bound());
        relay_task.await.expect("relay task");
    }

    #[tokio::test]
    async fn a_rejected_relay_bind_fails_the_transport() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("relay bind");
        let relay_addr = relay.local_addr().expect("relay addr");

        tokio::spawn(async move {
            let mut buffer = vec![0u8; 2_048];
            let (_, peer) = relay.recv_from(&mut buffer).await.expect("relay recv");
            relay
                .send_to(
                    br#"{"type":"bind-result","ok":false,"error":"lease_expired"}"#,
                    peer,
                )
                .await
                .expect("relay send");
        });

        let mut transport = UdpMediaTransport::connect(MediaEndpoint::relayed(
            relay_addr.ip().to_string(),
            relay_addr.port(),
            "lease-abc",
        ))
        .await
        .expect("connect");

        let error = transport
            .start(RelayBindPolicy::RequireAcknowledgement)
            .await
            .expect_err("a rejected bind must fail");
        assert_eq!(error.stable_code(), "relay_bind_rejected");
        assert!(!transport.is_relay_bound());
    }

    #[tokio::test]
    async fn optimistic_binding_does_not_wait_for_an_answer() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("relay bind");
        let relay_addr = relay.local_addr().expect("relay addr");

        let mut transport = UdpMediaTransport::connect(MediaEndpoint::relayed(
            relay_addr.ip().to_string(),
            relay_addr.port(),
            "lease-abc",
        ))
        .await
        .expect("connect");

        // The relay never answers; the optimistic policy must still return.
        transport
            .start(RelayBindPolicy::OptimisticAfterSend)
            .await
            .expect("optimistic bind must not block");
        assert!(!transport.is_relay_bound());
    }
}
