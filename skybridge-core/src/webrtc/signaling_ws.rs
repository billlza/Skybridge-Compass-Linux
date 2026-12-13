use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::{Sink, SinkExt, StreamExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::{
    Error as WebSocketError, Message,
    client::IntoClientRequest,
    error::CapacityError,
    http::{HeaderName, HeaderValue},
    protocol::WebSocketConfig,
};
use tracing::debug;
use url::{Host, Url};

use super::signaling::MAX_SIGNALING_VERSION_BYTES;
use super::signaling_rest::validate_current_path_websocket_path;
use super::{SignalingVersionInfo, WebRtcSignalingEnvelope};

const MAX_SIGNALING_FRAME_BYTES: usize = 64 * 1024;
const MAX_OUTBOUND_QUEUED_ITEMS: usize = 64;
const MAX_OUTBOUND_RETAINED_BYTES: usize = 1024 * 1024;
const MAX_INBOUND_QUEUED_ITEMS: usize = 64;
const MAX_INBOUND_RETAINED_BYTES: usize = 1024 * 1024;
const MAX_PRE_BOUND_QUEUED_ITEMS: usize = 32;
const MAX_PRE_BOUND_RETAINED_BYTES: usize = 512 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const BOUND_TIMEOUT: Duration = Duration::from_secs(15);
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_SEND_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SESSION_ID_BYTES: usize = 512;
const MAX_SESSION_TOKEN_BYTES: usize = 4 * 1024;

/// WebRTC signaling client configuration (WebSocket).
#[derive(Clone)]
pub struct WebRtcSignalingClientConfig {
    pub(crate) url: Url,
    session_id: String,
    session_token: String,
    version_info: SignalingVersionInfo,
}

impl WebRtcSignalingClientConfig {
    /// Validates and constructs a signaling WebSocket configuration.
    pub fn new(
        url: Url,
        session_id: impl Into<String>,
        session_token: impl Into<String>,
        version_info: SignalingVersionInfo,
    ) -> Result<Self, WebRtcSignalingTransportError> {
        let session_id = session_id.into();
        let session_token = session_token.into();
        validate_signaling_endpoint(&url)?;
        validate_websocket_credentials(
            &url,
            &session_id,
            &session_token,
            version_info.client_version(),
            version_info.protocol_version(),
        )?;
        Ok(Self {
            url,
            session_id,
            session_token,
            version_info,
        })
    }
}

/// Builds the credential-free WebSocket URL from the configured origin and lease URI path.
///
/// The server-selected path is required and retains validated percent escapes.
/// The caller's existing control-plane origin check remains authoritative.
/// Existing `shard`, `cv`, and `pv` values are replaced by the supplied
/// session and validated version snapshot. Credential-bearing or unknown query
/// parameters are rejected rather than copied to the resulting URL.
pub fn signaling_websocket_url(
    base_url: &str,
    ws_path: &str,
    session_id: &str,
    version_info: &SignalingVersionInfo,
) -> Result<Url, WebRtcSignalingTransportError> {
    let mut url =
        Url::parse(base_url).map_err(|_| WebRtcSignalingTransportError::InvalidEndpointUrl)?;
    validate_signaling_endpoint(&url)?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(WebRtcSignalingTransportError::InvalidCredentials);
    }
    if !valid_wire_header_value(session_id, MAX_SESSION_ID_BYTES) {
        return Err(WebRtcSignalingTransportError::InvalidExpectedSessionId);
    }
    let path = validate_current_path_websocket_path(ws_path)
        .map_err(|_| WebRtcSignalingTransportError::InvalidWebSocketPath)?;

    for (name, _) in url.query_pairs() {
        let name = name.to_ascii_lowercase();
        if is_credential_query_key(&name) {
            return Err(WebRtcSignalingTransportError::QueryCredentialForbidden);
        }
        if !matches!(name.as_str(), "shard" | "cv" | "pv") {
            return Err(WebRtcSignalingTransportError::UnsupportedQueryParameter);
        }
    }

    // ws matches the advertised URI path literally, so do not double-encode percent escapes.
    url.set_path(path);
    {
        let mut query = url.query_pairs_mut();
        query.clear();
        query.append_pair("shard", &session_id.to_ascii_uppercase());
        query.append_pair("cv", version_info.client_version());
        query.append_pair("pv", version_info.protocol_version());
    }
    Ok(url)
}

fn is_credential_query_key(name: &str) -> bool {
    matches!(
        name,
        "st" | "token"
            | "access_token"
            | "authorization"
            | "api_key"
            | "password"
            | "secret"
            | "session_token"
            | "client_secret"
            | "bearer"
    )
}

impl fmt::Debug for WebRtcSignalingClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WebRtcSignalingClientConfig")
            .field("url", &redacted_url(&self.url))
            .field("session_id", &"<redacted>")
            .field("session_token", &"<redacted>")
            .field("client_version", &self.version_info.client_version())
            .field("protocol_version", &self.version_info.protocol_version())
            .finish()
    }
}

/// Terminal signaling transport failures.
///
/// Every variant retires this WebSocket. Only a transport interruption can
/// leave an already authenticated, independently supervised data channel alive.
/// No frame or credential is replayed on another connection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebRtcSignalingTransportError {
    /// The endpoint URL could not be parsed.
    #[error("invalid signaling websocket endpoint URL")]
    InvalidEndpointUrl,
    /// The required server-selected URI path violates current-path route constraints.
    #[error("invalid current-path signaling websocket path")]
    InvalidWebSocketPath,
    /// A non-loopback endpoint attempted to use plaintext WebSocket transport.
    #[error("signaling websocket endpoint must use wss outside loopback")]
    InsecureEndpoint,
    /// The endpoint scheme is neither `ws` nor `wss`.
    #[error("signaling websocket endpoint must use ws or wss")]
    UnsupportedEndpointScheme,
    /// The session expected by the caller is empty or otherwise invalid.
    #[error("expected signaling session id is invalid")]
    InvalidExpectedSessionId,
    /// A session credential or version header violates its wire constraints.
    #[error("invalid signaling websocket credentials")]
    InvalidCredentials,
    /// The endpoint URL contains a credential-bearing query parameter.
    #[error("signaling websocket URL contains a forbidden query credential")]
    QueryCredentialForbidden,
    /// The endpoint URL contains a query parameter outside `shard`, `cv`, and `pv`.
    #[error("signaling websocket URL contains an unsupported query parameter")]
    UnsupportedQueryParameter,
    /// The configured session differs from the session requested at connect time.
    #[error("signaling websocket configuration session does not match the requested session")]
    ConfigSessionMismatch,
    /// Establishing the WebSocket exceeded the connect deadline.
    #[error("signaling websocket connection timed out")]
    ConnectTimedOut,
    /// WebSocket establishment failed in the reported error class.
    #[error("failed to connect signaling websocket ({class})")]
    ConnectFailed {
        /// Stable, redacted transport error class.
        class: &'static str,
    },
    /// The service did not confirm the exact session binding before the deadline.
    #[error("signaling server did not bind the websocket before the deadline")]
    BoundTimedOut,
    /// The service binding response omitted its session identifier.
    #[error("signaling bound frame omitted sessionId")]
    BoundSessionMissing,
    /// The service binding response named a different session.
    #[error("signaling bound frame sessionId does not match the expected session")]
    BoundSessionMismatch,
    /// An outbound envelope named a different session.
    #[error("outbound signaling envelope sessionId does not match the expected session")]
    OutboundSessionMismatch,
    /// An inbound envelope named a different session.
    #[error("inbound signaling envelope sessionId does not match the expected session")]
    InboundSessionMismatch,
    /// An envelope attempted to carry a credential that belongs in headers.
    #[error("per-message signaling credentials are forbidden")]
    PerMessageCredentialForbidden,
    /// Serializing an outbound signaling envelope failed.
    #[error("signaling envelope serialization failed: {0}")]
    Serialization(String),
    /// A serialized WebSocket frame exceeded the configured maximum.
    #[error("signaling frame is {actual} bytes; maximum is {maximum} bytes")]
    FrameTooLarge {
        /// Serialized frame size in bytes.
        actual: usize,
        /// Maximum accepted frame size in bytes.
        maximum: usize,
    },
    /// The global outbound retained-byte budget has no remaining capacity.
    #[error("outbound signaling retained-byte budget is exhausted")]
    OutboundRetainedByteBudgetExhausted,
    /// The global outbound retained-byte budget was closed.
    #[error("outbound signaling retained-byte budget is closed")]
    OutboundRetainedByteBudgetClosed,
    /// The bounded outbound item queue has no remaining capacity.
    #[error("outbound signaling queue is full")]
    OutboundQueueFull,
    /// The outbound worker no longer accepts items.
    #[error("outbound signaling queue is closed")]
    OutboundQueueClosed,
    /// Too many envelopes arrived before the service confirmed session binding.
    #[error("pre-bound signaling queue exceeds {maximum_items} items")]
    PreBoundItemBudgetExceeded {
        /// Maximum number of retained pre-binding envelopes.
        maximum_items: usize,
    },
    /// Pre-binding envelopes exceeded their aggregate retained-byte limit.
    #[error("pre-bound signaling queue exceeds {maximum_bytes} retained bytes")]
    PreBoundByteBudgetExceeded {
        /// Maximum retained pre-binding bytes.
        maximum_bytes: usize,
    },
    /// The global inbound retained-byte budget has no remaining capacity.
    #[error("inbound signaling retained-byte budget is exhausted")]
    InboundRetainedByteBudgetExhausted,
    /// The global inbound retained-byte budget was closed.
    #[error("inbound signaling retained-byte budget is closed")]
    InboundRetainedByteBudgetClosed,
    /// The bounded inbound item queue has no remaining capacity.
    #[error("inbound signaling queue is full")]
    InboundQueueFull,
    /// The downstream signaling consumer closed unexpectedly.
    #[error("inbound signaling consumer closed")]
    InboundConsumerClosed,
    /// A text frame was not a valid signaling envelope.
    #[error("malformed signaling text frame: {0}")]
    MalformedText(String),
    /// A binary frame was not a valid signaling envelope.
    #[error("malformed signaling binary frame: {0}")]
    MalformedBinary(String),
    /// The peer violated a signaling state or framing invariant.
    #[error("signaling protocol violation: {0}")]
    ProtocolViolation(&'static str),
    /// Sending a WebSocket frame failed in the reported error class.
    #[error("signaling websocket send failed ({class})")]
    Send {
        /// Stable, redacted transport error class.
        class: &'static str,
    },
    /// Sending a WebSocket frame exceeded its deadline.
    #[error("signaling websocket send timed out")]
    SendTimedOut,
    /// Receiving a WebSocket frame failed in the reported error class.
    #[error("signaling websocket receive failed ({class})")]
    Receive {
        /// Stable, redacted transport error class.
        class: &'static str,
    },
    /// Sending the WebSocket close frame exceeded its deadline.
    #[error("signaling websocket close frame timed out")]
    CloseTimedOut,
    /// An established socket lost its byte stream without a WebSocket close.
    /// Explicit closes, server decisions and malformed frames are distinct.
    #[error("signaling socket interrupted")]
    Interrupted,
    /// The signaling peer closed the WebSocket.
    #[error("remote signaling websocket closed")]
    RemoteClosed,
    /// The signaling worker was cancelled before an orderly close.
    #[error("signaling task was cancelled unexpectedly")]
    TaskCancelled,
    /// The signaling worker terminated by panic.
    #[error("signaling task panicked")]
    TaskPanicked,
}

struct BufferedOutboundFrame {
    text: String,
    _retained_byte_permit: OwnedSemaphorePermit,
}

impl BufferedOutboundFrame {
    fn byte_count(&self) -> usize {
        self.text.len()
    }
}

struct BufferedInboundEnvelope {
    envelope: WebRtcSignalingEnvelope,
    _retained_byte_permit: OwnedSemaphorePermit,
}

struct SignalingWorkerPolicy {
    inbound_byte_budget: Arc<Semaphore>,
    expected_session_id: Arc<str>,
    bound_timeout: Duration,
}

#[derive(Default)]
struct SignalingProtocolState {
    bound: bool,
    pending_outbound: VecDeque<BufferedOutboundFrame>,
    pending_outbound_bytes: usize,
}

fn publish_terminal(
    terminal: &watch::Sender<Option<WebRtcSignalingTransportError>>,
    error: WebRtcSignalingTransportError,
) {
    terminal.send_if_modified(|current| {
        if current.is_some() {
            false
        } else {
            *current = Some(error);
            true
        }
    });
}

/// Cloneable, bounded signaling sender suitable for synchronous WebRTC callbacks.
#[derive(Clone)]
pub(crate) struct WebRtcSignalingSender {
    sender: mpsc::Sender<BufferedOutboundFrame>,
    retained_byte_budget: Arc<Semaphore>,
    terminal: watch::Sender<Option<WebRtcSignalingTransportError>>,
    expected_session_id: Arc<str>,
}

impl WebRtcSignalingSender {
    pub(crate) fn send(
        &self,
        envelope: WebRtcSignalingEnvelope,
    ) -> Result<(), WebRtcSignalingTransportError> {
        if let Some(error) = self.terminal.borrow().clone() {
            return Err(error);
        }
        if envelope.auth_token.is_some() {
            let error = WebRtcSignalingTransportError::PerMessageCredentialForbidden;
            publish_terminal(&self.terminal, error.clone());
            return Err(error);
        }
        if envelope.session_id != self.expected_session_id.as_ref() {
            let error = WebRtcSignalingTransportError::OutboundSessionMismatch;
            publish_terminal(&self.terminal, error.clone());
            return Err(error);
        }
        if !envelope.sent_at.is_finite() {
            let error = WebRtcSignalingTransportError::Serialization(
                "sentAt must be a finite JSON number".to_string(),
            );
            publish_terminal(&self.terminal, error.clone());
            return Err(error);
        }

        let bytes = serde_json::to_vec(&envelope).map_err(|error| {
            let error = WebRtcSignalingTransportError::Serialization(error.to_string());
            publish_terminal(&self.terminal, error.clone());
            error
        })?;
        if bytes.len() > MAX_SIGNALING_FRAME_BYTES {
            let error = WebRtcSignalingTransportError::FrameTooLarge {
                actual: bytes.len(),
                maximum: MAX_SIGNALING_FRAME_BYTES,
            };
            publish_terminal(&self.terminal, error.clone());
            return Err(error);
        }
        let text = String::from_utf8(bytes).map_err(|error| {
            let error = WebRtcSignalingTransportError::Serialization(error.to_string());
            publish_terminal(&self.terminal, error.clone());
            error
        })?;
        let byte_count = u32::try_from(text.len()).map_err(|_| {
            let error = WebRtcSignalingTransportError::FrameTooLarge {
                actual: text.len(),
                maximum: MAX_SIGNALING_FRAME_BYTES,
            };
            publish_terminal(&self.terminal, error.clone());
            error
        })?;
        let retained_byte_permit = Arc::clone(&self.retained_byte_budget)
            .try_acquire_many_owned(byte_count)
            .map_err(|error| {
                let error = match error {
                    tokio::sync::TryAcquireError::NoPermits => {
                        WebRtcSignalingTransportError::OutboundRetainedByteBudgetExhausted
                    }
                    tokio::sync::TryAcquireError::Closed => {
                        WebRtcSignalingTransportError::OutboundRetainedByteBudgetClosed
                    }
                };
                publish_terminal(&self.terminal, error.clone());
                error
            })?;
        let frame = BufferedOutboundFrame {
            text,
            _retained_byte_permit: retained_byte_permit,
        };
        self.sender.try_send(frame).map_err(|error| {
            let error = match error {
                mpsc::error::TrySendError::Full(_) => {
                    WebRtcSignalingTransportError::OutboundQueueFull
                }
                mpsc::error::TrySendError::Closed(_) => {
                    WebRtcSignalingTransportError::OutboundQueueClosed
                }
            };
            publish_terminal(&self.terminal, error.clone());
            error
        })
    }
}

#[derive(Clone)]
enum SignalingShutdown {
    Close,
    Leave {
        local: String,
        peer: String,
        control_end: Option<watch::Receiver<bool>>,
        deadline: tokio::time::Instant,
    },
}

fn request_signaling_shutdown(
    sender: &watch::Sender<Option<SignalingShutdown>>,
    request: SignalingShutdown,
) {
    sender.send_if_modified(|current| {
        if current.is_some() {
            return false;
        }
        *current = Some(request);
        true
    });
}

/// Bounded signaling receiver. A terminal transport error is delivered exactly
/// once and invalidates every envelope that remained queued behind it.
pub(crate) struct WebRtcSignalingReceiver {
    receiver: mpsc::Receiver<BufferedInboundEnvelope>,
    terminal: watch::Receiver<Option<WebRtcSignalingTransportError>>,
    terminal_delivered: bool,
    shutdown: watch::Sender<Option<SignalingShutdown>>,
}

impl WebRtcSignalingReceiver {
    /// The session driver has accepted the peer's departure. Keep the inbox alive
    /// until the worker closes its socket, even if the handle owner joins later.
    /// Late queued envelopes cannot reopen a terminal session. The task owner
    /// still receives the original close, I/O, or protocol error from the worker.
    pub(crate) async fn finish_after_peer_leave(&mut self) {
        request_signaling_shutdown(&self.shutdown, SignalingShutdown::Close);
        while self.receiver.recv().await.is_some() {}
    }

    /// Once the worker has reported a read error it can no longer enqueue
    /// messages. An unprocessed envelope might contain a peer departure.
    pub(crate) fn has_pending_envelopes(&self) -> bool {
        !self.receiver.is_empty()
    }

    pub(crate) async fn recv(
        &mut self,
    ) -> Option<Result<WebRtcSignalingEnvelope, WebRtcSignalingTransportError>> {
        if self.terminal_delivered {
            return None;
        }
        if let Some(error) = self.terminal.borrow().clone() {
            self.terminal_delivered = true;
            return Some(Err(error));
        }

        tokio::select! {
            biased;
            changed = self.terminal.changed() => {
                match changed {
                    Ok(()) => {
                        if let Some(error) = self.terminal.borrow_and_update().clone() {
                            self.terminal_delivered = true;
                            Some(Err(error))
                        } else {
                            None
                        }
                    }
                    Err(_) => None,
                }
            }
            inbound = self.receiver.recv() => {
                inbound.map(|buffered| Ok(buffered.envelope))
            }
        }
    }
}

/// Owning signaling task handle with explicit graceful-close and abort-and-wait
/// paths. Dropping it is only a cancellation fallback.
pub(crate) struct WebRtcSignalingTask {
    shutdown: watch::Sender<Option<SignalingShutdown>>,
    task: Option<JoinHandle<Result<(), WebRtcSignalingTransportError>>>,
}

impl WebRtcSignalingTask {
    pub(crate) async fn close(mut self) -> Result<(), WebRtcSignalingTransportError> {
        request_signaling_shutdown(&self.shutdown, SignalingShutdown::Close);
        self.wait(false).await
    }

    pub(crate) async fn close_with_leave(
        mut self,
        local: String,
        peer: String,
        control_end: Option<watch::Receiver<bool>>,
        deadline: tokio::time::Instant,
    ) -> Result<(), WebRtcSignalingTransportError> {
        request_signaling_shutdown(
            &self.shutdown,
            SignalingShutdown::Leave {
                local,
                peer,
                control_end,
                deadline,
            },
        );
        self.wait(false).await
    }

    pub(crate) async fn abort_and_wait(mut self) -> Result<(), WebRtcSignalingTransportError> {
        let Some(task) = self.task.as_ref() else {
            return Ok(());
        };
        task.abort();
        self.wait(true).await
    }

    async fn wait(
        &mut self,
        cancellation_is_expected: bool,
    ) -> Result<(), WebRtcSignalingTransportError> {
        // Keep the JoinHandle in `self` while awaiting it. If the caller cancels
        // this future, dropping `self` still aborts the worker instead of
        // detaching an unowned task.
        let Some(task) = self.task.as_mut() else {
            return Ok(());
        };
        let result = match task.await {
            Ok(result) => result,
            Err(error) if error.is_cancelled() && cancellation_is_expected => Ok(()),
            Err(error) if error.is_cancelled() => Err(WebRtcSignalingTransportError::TaskCancelled),
            Err(_) => Err(WebRtcSignalingTransportError::TaskPanicked),
        };
        self.task.take();
        result
    }
}

impl Drop for WebRtcSignalingTask {
    fn drop(&mut self) {
        if let Some(task) = self.task.as_ref() {
            task.abort();
        }
    }
}

/// A bounded WebSocket client for exchanging `WebRtcSignalingEnvelope` values.
pub(crate) struct WebRtcSignalingClient {
    tx: WebRtcSignalingSender,
    rx: WebRtcSignalingReceiver,
    task: WebRtcSignalingTask,
}

impl WebRtcSignalingClient {
    pub(crate) async fn connect(
        config: WebRtcSignalingClientConfig,
        expected_session_id: impl AsRef<str>,
    ) -> Result<Self, WebRtcSignalingTransportError> {
        Self::connect_with_timeouts(
            config,
            expected_session_id.as_ref(),
            CONNECT_TIMEOUT,
            BOUND_TIMEOUT,
        )
        .await
    }

    async fn connect_with_timeouts(
        config: WebRtcSignalingClientConfig,
        expected_session_id: &str,
        connect_timeout: Duration,
        bound_timeout: Duration,
    ) -> Result<Self, WebRtcSignalingTransportError> {
        validate_signaling_endpoint(&config.url)?;
        validate_websocket_credentials(
            &config.url,
            &config.session_id,
            &config.session_token,
            config.version_info.client_version(),
            config.version_info.protocol_version(),
        )?;
        if expected_session_id.trim().is_empty() {
            return Err(WebRtcSignalingTransportError::InvalidExpectedSessionId);
        }
        if config.session_id != expected_session_id {
            return Err(WebRtcSignalingTransportError::ConfigSessionMismatch);
        }
        let expected_session_id: Arc<str> = Arc::from(expected_session_id);
        let redacted_url = redacted_url(&config.url);
        debug!(url = %redacted_url, "connecting WebRTC signaling websocket");
        let websocket_config = WebSocketConfig::default()
            .read_buffer_size(8 * 1024)
            .write_buffer_size(8 * 1024)
            .max_write_buffer_size(MAX_SIGNALING_FRAME_BYTES + 16 * 1024)
            .max_message_size(Some(MAX_SIGNALING_FRAME_BYTES))
            .max_frame_size(Some(MAX_SIGNALING_FRAME_BYTES));
        let request = websocket_request(&config)?;
        let connect =
            tokio_tungstenite::connect_async_with_config(request, Some(websocket_config), false);
        let (websocket, _) = tokio::time::timeout(connect_timeout, connect)
            .await
            .map_err(|_| WebRtcSignalingTransportError::ConnectTimedOut)?
            .map_err(|error| WebRtcSignalingTransportError::ConnectFailed {
                class: websocket_error_class(&error),
            })?;
        debug!(url = %redacted_url, "connected WebRTC signaling websocket");

        let (out_tx, out_rx) = mpsc::channel(MAX_OUTBOUND_QUEUED_ITEMS);
        let (in_tx, in_rx) = mpsc::channel(MAX_INBOUND_QUEUED_ITEMS);
        let outbound_byte_budget = Arc::new(Semaphore::new(MAX_OUTBOUND_RETAINED_BYTES));
        let inbound_byte_budget = Arc::new(Semaphore::new(MAX_INBOUND_RETAINED_BYTES));
        let (terminal_tx, terminal_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(None);
        let worker_terminal = terminal_tx.clone();
        let worker_expected_session_id = Arc::clone(&expected_session_id);
        let task = tokio::spawn(async move {
            let result = run_signaling_worker(
                websocket,
                out_rx,
                in_tx,
                worker_terminal.clone(),
                terminal_rx,
                shutdown_rx,
                SignalingWorkerPolicy {
                    inbound_byte_budget,
                    expected_session_id: worker_expected_session_id,
                    bound_timeout,
                },
            )
            .await;
            if let Err(error) = &result {
                publish_terminal(&worker_terminal, error.clone());
            }
            result
        });

        Ok(Self {
            tx: WebRtcSignalingSender {
                sender: out_tx,
                retained_byte_budget: outbound_byte_budget,
                terminal: terminal_tx.clone(),
                expected_session_id,
            },
            rx: WebRtcSignalingReceiver {
                receiver: in_rx,
                terminal: terminal_tx.subscribe(),
                terminal_delivered: false,
                shutdown: shutdown_tx.clone(),
            },
            task: WebRtcSignalingTask {
                shutdown: shutdown_tx,
                task: Some(task),
            },
        })
    }

    #[cfg(test)]
    pub(crate) async fn close(self) -> Result<(), WebRtcSignalingTransportError> {
        self.task.close().await
    }

    /// Split into bounded sender/receiver halves and an owning task handle.
    pub(crate) fn split(
        self,
    ) -> (
        WebRtcSignalingSender,
        WebRtcSignalingReceiver,
        WebRtcSignalingTask,
    ) {
        (self.tx, self.rx, self.task)
    }
}

async fn run_signaling_worker<S>(
    websocket: tokio_tungstenite::WebSocketStream<S>,
    mut outbound: mpsc::Receiver<BufferedOutboundFrame>,
    inbound: mpsc::Sender<BufferedInboundEnvelope>,
    terminal_sender: watch::Sender<Option<WebRtcSignalingTransportError>>,
    mut terminal_receiver: watch::Receiver<Option<WebRtcSignalingTransportError>>,
    mut shutdown: watch::Receiver<Option<SignalingShutdown>>,
    policy: SignalingWorkerPolicy,
) -> Result<(), WebRtcSignalingTransportError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut write, mut read) = websocket.split();
    let mut protocol = SignalingProtocolState::default();
    let bound_deadline = tokio::time::sleep(policy.bound_timeout);
    tokio::pin!(bound_deadline);

    loop {
        tokio::select! {
            biased;
            terminal = wait_for_terminal(&mut terminal_receiver) => {
                if let Some(error) = terminal {
                    return fail_worker(&mut write, &terminal_sender, error).await;
                }
            }
            // Only retirement publishes a change to this latched shutdown request.
            _ = shutdown.changed() => {
                let request = shutdown.borrow_and_update().clone();
                if let Some(SignalingShutdown::Leave { local, peer, control_end, deadline }) = request {
                    let departure = directed_departure(&policy.expected_session_id, local, peer, protocol.bound);
                    let text = match departure {
                        Ok(text) => text,
                        Err(error) => return fail_worker(&mut write, &terminal_sender, error).await,
                    };
                    if let Err(error) = send_websocket_message(&mut write, Message::Text(text.into()), CLOSE_SEND_TIMEOUT, WebRtcSignalingTransportError::SendTimedOut).await {
                        return fail_worker(&mut write, &terminal_sender, error).await;
                    }
                    debug!(target: "skybridge_departure", "Directed WebRTC departure flushed");
                    // The signaling broker may still be routing LEAVE after the socket write completes.
                    // Keep this exact bound socket and SCTP owner alive until the peer closes or our deadline expires.
                    if let Some(mut control_end) = control_end {
                        let observed = matches!(
                            tokio::time::timeout_at(deadline, control_end.wait_for(|done| *done)).await,
                            Ok(Ok(_))
                        );
                        debug!(target: "skybridge_departure", observed, "WebRTC departure peer control observation completed");
                    }
                }
                return match send_close_frame(&mut write).await {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        publish_terminal(&terminal_sender, error.clone());
                        Err(error)
                    }
                };
            }
            _ = &mut bound_deadline, if !protocol.bound => {
                return fail_worker(
                    &mut write,
                    &terminal_sender,
                    WebRtcSignalingTransportError::BoundTimedOut,
                ).await;
            }
            _ = inbound.closed() => {
                let error = WebRtcSignalingTransportError::InboundConsumerClosed;
                return fail_worker(&mut write, &terminal_sender, error).await;
            }
            outbound_frame = outbound.recv() => {
                let Some(frame) = outbound_frame else {
                    let error = WebRtcSignalingTransportError::OutboundQueueClosed;
                    return fail_worker(&mut write, &terminal_sender, error).await;
                };
                if !protocol.bound {
                    if protocol.pending_outbound.len() >= MAX_PRE_BOUND_QUEUED_ITEMS {
                        let error = WebRtcSignalingTransportError::PreBoundItemBudgetExceeded {
                            maximum_items: MAX_PRE_BOUND_QUEUED_ITEMS,
                        };
                        return fail_worker(&mut write, &terminal_sender, error).await;
                    }
                    if frame.byte_count()
                        > MAX_PRE_BOUND_RETAINED_BYTES - protocol.pending_outbound_bytes
                    {
                        let error = WebRtcSignalingTransportError::PreBoundByteBudgetExceeded {
                            maximum_bytes: MAX_PRE_BOUND_RETAINED_BYTES,
                        };
                        return fail_worker(&mut write, &terminal_sender, error).await;
                    }
                    protocol.pending_outbound_bytes += frame.byte_count();
                    protocol.pending_outbound.push_back(frame);
                    continue;
                }
                if let Err(error) = send_outbound_frame(&mut write, frame).await {
                    return fail_worker(&mut write, &terminal_sender, error).await;
                }
            }
            inbound_message = read.next() => {
                let message = match inbound_message {
                    Some(Ok(message)) => message,
                    Some(Err(error)) => {
                        let error = classify_receive_error(error);
                        return fail_worker(&mut write, &terminal_sender, error).await;
                    }
                    None => {
                        let error = WebRtcSignalingTransportError::RemoteClosed;
                        return fail_worker(&mut write, &terminal_sender, error).await;
                    }
                };

                match message {
                    Message::Text(text) => {
                        if let Err(error) = process_inbound_text(
                            text.as_str(),
                            false,
                            &mut protocol,
                            &mut write,
                            &inbound,
                            &policy.inbound_byte_budget,
                            policy.expected_session_id.as_ref(),
                        ).await {
                            return fail_worker(&mut write, &terminal_sender, error).await;
                        }
                    }
                    Message::Binary(bytes) => {
                        if bytes.len() > MAX_SIGNALING_FRAME_BYTES {
                            return fail_worker(
                                &mut write,
                                &terminal_sender,
                                WebRtcSignalingTransportError::FrameTooLarge {
                                    actual: bytes.len(),
                                    maximum: MAX_SIGNALING_FRAME_BYTES,
                                },
                            ).await;
                        }
                        let text = std::str::from_utf8(&bytes).map_err(|error| {
                            WebRtcSignalingTransportError::MalformedBinary(error.to_string())
                        });
                        let text = match text {
                            Ok(text) => text,
                            Err(error) => {
                                return fail_worker(&mut write, &terminal_sender, error).await;
                            }
                        };
                        if let Err(error) = process_inbound_text(
                            text,
                            true,
                            &mut protocol,
                            &mut write,
                            &inbound,
                            &policy.inbound_byte_budget,
                            policy.expected_session_id.as_ref(),
                        ).await {
                            return fail_worker(&mut write, &terminal_sender, error).await;
                        }
                    }
                    Message::Ping(payload) => {
                        if let Err(error) = send_websocket_message(
                            &mut write,
                            Message::Pong(payload),
                            SEND_TIMEOUT,
                            WebRtcSignalingTransportError::SendTimedOut,
                        ).await {
                            return fail_worker(&mut write, &terminal_sender, error).await;
                        }
                    }
                    Message::Pong(_) => {}
                    Message::Close(_) => {
                        let error = WebRtcSignalingTransportError::RemoteClosed;
                        return fail_worker(&mut write, &terminal_sender, error).await;
                    }
                    Message::Frame(_) => {
                        return fail_worker(
                            &mut write,
                            &terminal_sender,
                            WebRtcSignalingTransportError::ProtocolViolation(
                                "unexpected raw websocket frame",
                            ),
                        ).await;
                    }
                }
            }
        }
    }
}

async fn wait_for_terminal(
    terminal: &mut watch::Receiver<Option<WebRtcSignalingTransportError>>,
) -> Option<WebRtcSignalingTransportError> {
    if let Some(error) = terminal.borrow().clone() {
        return Some(error);
    }
    if terminal.changed().await.is_err() {
        return None;
    }
    terminal.borrow_and_update().clone()
}

async fn process_inbound_text<S>(
    text: &str,
    binary: bool,
    protocol: &mut SignalingProtocolState,
    write: &mut futures::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, Message>,
    inbound: &mpsc::Sender<BufferedInboundEnvelope>,
    inbound_byte_budget: &Arc<Semaphore>,
    expected_session_id: &str,
) -> Result<(), WebRtcSignalingTransportError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    if text.len() > MAX_SIGNALING_FRAME_BYTES {
        return Err(WebRtcSignalingTransportError::FrameTooLarge {
            actual: text.len(),
            maximum: MAX_SIGNALING_FRAME_BYTES,
        });
    }

    let value = serde_json::from_str::<serde_json::Value>(text).map_err(|error| {
        if binary {
            WebRtcSignalingTransportError::MalformedBinary(error.to_string())
        } else {
            WebRtcSignalingTransportError::MalformedText(error.to_string())
        }
    })?;
    if value.get("type").and_then(|raw| raw.as_str()) == Some("bound") {
        if protocol.bound {
            return Err(WebRtcSignalingTransportError::ProtocolViolation(
                "duplicate bound frame",
            ));
        }
        if value.get("error").is_some() {
            return Err(WebRtcSignalingTransportError::ProtocolViolation(
                "bound frame contains an error",
            ));
        }
        let Some(bound_session_id) = value.get("sessionId").and_then(|raw| raw.as_str()) else {
            return Err(WebRtcSignalingTransportError::BoundSessionMissing);
        };
        if bound_session_id != expected_session_id {
            return Err(WebRtcSignalingTransportError::BoundSessionMismatch);
        }
        protocol.bound = true;
        while let Some(frame) = protocol.pending_outbound.pop_front() {
            protocol.pending_outbound_bytes -= frame.byte_count();
            send_outbound_frame(write, frame).await?;
        }
        return Ok(());
    }

    if !protocol.bound {
        return Err(WebRtcSignalingTransportError::ProtocolViolation(
            "signaling envelope received before bound",
        ));
    }

    let envelope = serde_json::from_value::<WebRtcSignalingEnvelope>(value).map_err(|error| {
        if binary {
            WebRtcSignalingTransportError::MalformedBinary(error.to_string())
        } else {
            WebRtcSignalingTransportError::MalformedText(error.to_string())
        }
    })?;
    if envelope.auth_token.is_some() {
        return Err(WebRtcSignalingTransportError::PerMessageCredentialForbidden);
    }
    if envelope.session_id != expected_session_id {
        return Err(WebRtcSignalingTransportError::InboundSessionMismatch);
    }
    debug!(
        from = %envelope.from,
        msg_type = ?envelope.msg_type,
        "received WebRTC signaling envelope"
    );

    let byte_count =
        u32::try_from(text.len()).map_err(|_| WebRtcSignalingTransportError::FrameTooLarge {
            actual: text.len(),
            maximum: MAX_SIGNALING_FRAME_BYTES,
        })?;
    let retained_byte_permit = Arc::clone(inbound_byte_budget)
        .try_acquire_many_owned(byte_count)
        .map_err(|error| match error {
            tokio::sync::TryAcquireError::NoPermits => {
                WebRtcSignalingTransportError::InboundRetainedByteBudgetExhausted
            }
            tokio::sync::TryAcquireError::Closed => {
                WebRtcSignalingTransportError::InboundRetainedByteBudgetClosed
            }
        })?;
    inbound
        .try_send(BufferedInboundEnvelope {
            envelope,
            _retained_byte_permit: retained_byte_permit,
        })
        .map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => WebRtcSignalingTransportError::InboundQueueFull,
            mpsc::error::TrySendError::Closed(_) => {
                WebRtcSignalingTransportError::InboundConsumerClosed
            }
        })
}

/// A retirement message can only use the identifiers of the same bound worker.
fn directed_departure(
    room: &str,
    local: String,
    peer: String,
    bound: bool,
) -> Result<String, WebRtcSignalingTransportError> {
    use super::{WebRtcSignalingType, normalize_device_id};
    if !bound
        || local == peer
        || normalize_device_id(&local).as_deref() != Some(local.as_str())
        || normalize_device_id(&peer).as_deref() != Some(peer.as_str())
    {
        return Err(WebRtcSignalingTransportError::ProtocolViolation(
            "unbound or invalid departure owner",
        ));
    }
    let mut envelope =
        WebRtcSignalingEnvelope::new(room.to_owned(), local, WebRtcSignalingType::Leave);
    envelope.to = Some(peer);
    serde_json::to_string(&envelope)
        .map_err(|error| WebRtcSignalingTransportError::Serialization(error.to_string()))
}

async fn send_outbound_frame<S>(
    write: &mut futures::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, Message>,
    frame: BufferedOutboundFrame,
) -> Result<(), WebRtcSignalingTransportError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    debug!("sending WebRTC signaling envelope");
    send_websocket_message(
        write,
        Message::Text(frame.text.into()),
        SEND_TIMEOUT,
        WebRtcSignalingTransportError::SendTimedOut,
    )
    .await
}

async fn fail_worker<S>(
    write: &mut futures::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, Message>,
    terminal: &watch::Sender<Option<WebRtcSignalingTransportError>>,
    error: WebRtcSignalingTransportError,
) -> Result<(), WebRtcSignalingTransportError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    publish_terminal(terminal, error.clone());
    let _ = send_close_frame(write).await;
    Err(error)
}

async fn send_close_frame<S>(
    write: &mut futures::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, Message>,
) -> Result<(), WebRtcSignalingTransportError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    send_websocket_message(
        write,
        Message::Close(None),
        CLOSE_SEND_TIMEOUT,
        WebRtcSignalingTransportError::CloseTimedOut,
    )
    .await
}

async fn send_websocket_message<W>(
    write: &mut W,
    message: Message,
    deadline: Duration,
    timeout_error: WebRtcSignalingTransportError,
) -> Result<(), WebRtcSignalingTransportError>
where
    W: Sink<Message, Error = WebSocketError> + Unpin,
{
    tokio::time::timeout(deadline, write.send(message))
        .await
        .map_err(|_| timeout_error)?
        .map_err(|error| WebRtcSignalingTransportError::Send {
            class: websocket_error_class(&error),
        })
}

fn classify_receive_error(error: WebSocketError) -> WebRtcSignalingTransportError {
    use std::io::ErrorKind;
    use tokio_tungstenite::tungstenite::error::ProtocolError;

    match error {
        WebSocketError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => {
            WebRtcSignalingTransportError::Interrupted
        }
        WebSocketError::Io(ref io)
            if matches!(
                io.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::TimedOut
            ) =>
        {
            WebRtcSignalingTransportError::Interrupted
        }
        WebSocketError::Capacity(CapacityError::MessageTooLong { size, max_size }) => {
            WebRtcSignalingTransportError::FrameTooLarge {
                actual: size,
                maximum: max_size,
            }
        }
        other => WebRtcSignalingTransportError::Receive {
            class: websocket_error_class(&other),
        },
    }
}

fn websocket_error_class(error: &WebSocketError) -> &'static str {
    match error {
        WebSocketError::ConnectionClosed | WebSocketError::AlreadyClosed => "closed",
        WebSocketError::Io(_) => "io",
        WebSocketError::Tls(_) => "tls",
        WebSocketError::Capacity(_) => "capacity",
        WebSocketError::Protocol(_) => "protocol",
        WebSocketError::WriteBufferFull(_) => "write_buffer_full",
        WebSocketError::Utf8(_) => "utf8",
        WebSocketError::AttackAttempt => "attack_attempt",
        WebSocketError::Url(_) | WebSocketError::HttpFormat(_) => "invalid_request",
        WebSocketError::Http(response) if response.status().is_client_error() => {
            "handshake_rejected_client"
        }
        WebSocketError::Http(response) if response.status().is_server_error() => {
            "handshake_rejected_server"
        }
        WebSocketError::Http(_) => "handshake_rejected",
    }
}

fn validate_websocket_credentials(
    url: &Url,
    session_id: &str,
    session_token: &str,
    client_version: &str,
    protocol_version: &str,
) -> Result<(), WebRtcSignalingTransportError> {
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(WebRtcSignalingTransportError::InvalidCredentials);
    }
    for (value, maximum) in [
        (session_id, MAX_SESSION_ID_BYTES),
        (session_token, MAX_SESSION_TOKEN_BYTES),
        (client_version, MAX_SIGNALING_VERSION_BYTES),
        (protocol_version, MAX_SIGNALING_VERSION_BYTES),
    ] {
        if !valid_wire_header_value(value, maximum) {
            return Err(WebRtcSignalingTransportError::InvalidCredentials);
        }
    }

    let mut shard = None;
    let mut client_version_query = None;
    let mut protocol_version_query = None;
    for (name, value) in url.query_pairs() {
        let name = name.to_ascii_lowercase();
        if is_credential_query_key(&name) {
            return Err(WebRtcSignalingTransportError::QueryCredentialForbidden);
        }
        match name.as_str() {
            "shard" if shard.is_some() => {
                return Err(WebRtcSignalingTransportError::InvalidCredentials);
            }
            "shard" => shard = Some(value.into_owned()),
            "cv" if client_version_query.is_some() => {
                return Err(WebRtcSignalingTransportError::InvalidCredentials);
            }
            "cv" => client_version_query = Some(value.into_owned()),
            "pv" if protocol_version_query.is_some() => {
                return Err(WebRtcSignalingTransportError::InvalidCredentials);
            }
            "pv" => protocol_version_query = Some(value.into_owned()),
            _ => return Err(WebRtcSignalingTransportError::UnsupportedQueryParameter),
        }
    }
    let route_session_id = session_id.to_ascii_uppercase();
    if shard
        .as_deref()
        .is_some_and(|value| value != route_session_id)
        || client_version_query
            .as_deref()
            .is_some_and(|value| value != client_version)
        || protocol_version_query
            .as_deref()
            .is_some_and(|value| value != protocol_version)
    {
        return Err(WebRtcSignalingTransportError::InvalidCredentials);
    }
    Ok(())
}

fn valid_wire_header_value(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value.len() <= maximum
        && !value.contains(',')
        && value.bytes().all(|byte| matches!(byte, 0x21..=0x7e))
}

fn websocket_request(
    config: &WebRtcSignalingClientConfig,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>, WebRtcSignalingTransportError> {
    let mut request = config.url.as_str().into_client_request().map_err(|error| {
        WebRtcSignalingTransportError::ConnectFailed {
            class: websocket_error_class(&error),
        }
    })?;
    let route_session_id = config.session_id.to_ascii_uppercase();
    for (name, value) in [
        ("x-skybridge-session-id", route_session_id.as_str()),
        ("x-skybridge-session", config.session_token.as_str()),
        (
            "x-skybridge-client-version",
            config.version_info.client_version(),
        ),
        (
            "x-skybridge-protocol-version",
            config.version_info.protocol_version(),
        ),
    ] {
        let name = HeaderName::from_static(name);
        let value = HeaderValue::from_str(value)
            .map_err(|_| WebRtcSignalingTransportError::InvalidCredentials)?;
        request.headers_mut().insert(name, value);
    }
    Ok(request)
}

fn validate_signaling_endpoint(url: &Url) -> Result<(), WebRtcSignalingTransportError> {
    match url.scheme() {
        "wss" => Ok(()),
        "ws" if is_loopback_host(url) => Ok(()),
        "ws" => Err(WebRtcSignalingTransportError::InsecureEndpoint),
        _ => Err(WebRtcSignalingTransportError::UnsupportedEndpointScheme),
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn redacted_url(url: &Url) -> String {
    let mut redacted = url.clone();
    redacted.set_query(None);
    redacted.set_fragment(None);
    let _ = redacted.set_username("");
    let _ = redacted.set_password(None);
    redacted.to_string()
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio::time::{Duration, Instant, timeout};

    use crate::webrtc::WebRtcSignalingType;

    #[test]
    fn only_loss_of_the_byte_stream_is_an_interruption() {
        use std::io::ErrorKind;
        use tokio_tungstenite::tungstenite::error::ProtocolError;
        for loss in [
            WebSocketError::Io(ErrorKind::ConnectionReset.into()),
            WebSocketError::Protocol(ProtocolError::ResetWithoutClosingHandshake),
        ] {
            assert_eq!(
                classify_receive_error(loss),
                WebRtcSignalingTransportError::Interrupted
            );
        }
        for failure in [
            WebSocketError::Protocol(ProtocolError::UnmaskedFrameFromClient),
            WebSocketError::Io(ErrorKind::PermissionDenied.into()),
            WebSocketError::Io(ErrorKind::InvalidData.into()),
            WebSocketError::ConnectionClosed,
            WebSocketError::AttackAttempt,
        ] {
            assert_ne!(
                classify_receive_error(failure),
                WebRtcSignalingTransportError::Interrupted
            );
        }
    }

    fn envelope_with_sdp(sdp: String) -> WebRtcSignalingEnvelope {
        WebRtcSignalingEnvelope::new(
            "session-1".to_string(),
            "device-1".to_string(),
            WebRtcSignalingType::Offer,
        )
        .with_payload(crate::webrtc::WebRtcSignalingPayload::sdp(sdp))
    }

    async fn local_server() -> (Url, TcpListener) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!("ws://{}/signal", listener.local_addr().unwrap())).unwrap();
        (url, listener)
    }

    fn test_version_info() -> SignalingVersionInfo {
        SignalingVersionInfo::new("1.2.3", "1").expect("test versions must be valid")
    }

    fn client_config(url: Url) -> WebRtcSignalingClientConfig {
        WebRtcSignalingClientConfig::new(url, "session-1", "session-token", test_version_info())
            .unwrap()
    }

    #[test]
    fn signaling_url_redaction_removes_credentials_query_and_fragment() {
        let url = Url::parse("wss://user:password@example.test/ws?token=secret#fragment").unwrap();
        assert_eq!(redacted_url(&url), "wss://example.test/ws");
    }

    #[test]
    fn websocket_config_rejects_query_credentials_and_redacts_debug() {
        let legacy_url =
            Url::parse("wss://signal.example.test/ws?shard=session-1&st=query-token-secret")
                .unwrap();
        assert!(matches!(
            WebRtcSignalingClientConfig::new(
                legacy_url,
                "session-1",
                "header-token-secret",
                test_version_info(),
            ),
            Err(WebRtcSignalingTransportError::QueryCredentialForbidden)
        ));

        let config = WebRtcSignalingClientConfig::new(
            Url::parse("wss://signal.example.test/private-path").unwrap(),
            "session-1",
            "header-token-secret",
            test_version_info(),
        )
        .unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains("header-token-secret"));
        assert!(!debug.contains("session-1"));
    }

    #[test]
    fn websocket_url_uses_one_version_snapshot_and_rejects_query_credentials() {
        let versions = test_version_info();
        let url = signaling_websocket_url(
            "wss://signal.example.test/obsolete?shard=old&cv=old&pv=old",
            " /signal/%41/%20 ",
            "Session-aB9",
            &versions,
        )
        .expect("non-sensitive signaling URL must be rebuilt");
        assert_eq!(url.path(), "/signal/%41/%20");
        assert_eq!(url.host_str(), Some("signal.example.test"));
        assert!(
            super::super::signaling_rest::websocket_url_matches_origin(
                &url,
                "https://signal.example.test",
            )
            .unwrap()
        );
        assert!(
            !super::super::signaling_rest::websocket_url_matches_origin(
                &url,
                "https://other.example.test",
            )
            .unwrap()
        );
        let pairs = url.query_pairs().collect::<Vec<_>>();
        assert_eq!(
            pairs,
            vec![
                ("shard".into(), "SESSION-AB9".into()),
                ("cv".into(), "1.2.3".into()),
                ("pv".into(), "1".into()),
            ]
        );

        for credential in [
            "st",
            "TOKEN",
            "access%5Ftoken",
            "Authorization",
            "api_key",
            "password",
            "secret",
        ] {
            let base = format!("wss://signal.example.test/ws?{credential}=sensitive");
            assert!(matches!(
                signaling_websocket_url(&base, "/signal", "session-1", &versions),
                Err(WebRtcSignalingTransportError::QueryCredentialForbidden)
            ));
        }
    }

    #[test]
    fn websocket_uri_path_admission_preserves_every_allowed_printable_byte() {
        const PCHAR_AND_SLASH: &str =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:@/";
        let versions = test_version_info();
        for byte in 0x20_u8..=0x7e {
            let path = format!("/signal/a{}b", char::from(byte));
            let result = signaling_websocket_url(
                "wss://signal.example.test/obsolete",
                &path,
                "Session-aB9",
                &versions,
            );
            if PCHAR_AND_SLASH.as_bytes().contains(&byte) {
                assert_eq!(
                    result.unwrap().path(),
                    path,
                    "URI path changed byte {byte:#x}"
                );
            } else {
                assert_eq!(
                    result,
                    Err(WebRtcSignalingTransportError::InvalidWebSocketPath),
                    "unsafe printable byte admitted: {byte:#x}"
                );
            }
        }
        for escaped in [
            "%20", "%41", "%22", "%5B", "%5b", "%7B", "%5E", "%60", "%7C", "%25",
        ] {
            let path = format!("/signal/{escaped}");
            let url = signaling_websocket_url(
                "wss://signal.example.test/obsolete",
                &path,
                "Session-aB9",
                &versions,
            )
            .unwrap();
            assert_eq!(
                url.path(),
                path,
                "validated escape was rewritten: {escaped}"
            );
        }
    }

    #[test]
    fn websocket_route_fields_do_not_change_the_exact_session_owner() {
        let versions = test_version_info();
        let url = signaling_websocket_url(
            "wss://signal.example.test/obsolete",
            "/signal",
            "Session-aB9",
            &versions,
        )
        .unwrap();
        let config =
            WebRtcSignalingClientConfig::new(url, "Session-aB9", "session-token", versions.clone())
                .unwrap();
        assert_eq!(config.session_id, "Session-aB9");
        let request = websocket_request(&config).unwrap();
        assert_eq!(request.headers()["x-skybridge-session-id"], "SESSION-AB9");
        let mut wrong_route = config.url.clone();
        wrong_route.set_query(Some("shard=Session-aB9&cv=1.2.3&pv=1"));
        assert!(matches!(
            WebRtcSignalingClientConfig::new(
                wrong_route,
                "Session-aB9",
                "session-token",
                versions.clone(),
            ),
            Err(WebRtcSignalingTransportError::InvalidCredentials)
        ));
        for path in [
            "",
            " ",
            "/",
            "//other.example.test/signal",
            "/signal?token=secret",
            "/%2f",
        ] {
            assert_eq!(
                signaling_websocket_url(
                    "wss://signal.example.test/ws",
                    path,
                    "Session-aB9",
                    &versions,
                ),
                Err(WebRtcSignalingTransportError::InvalidWebSocketPath)
            );
        }
        for session in [
            "",
            " Session-aB9 ",
            "Session aB9",
            "Session\nInjected",
            "Session,other",
            "会话",
        ] {
            assert_eq!(
                signaling_websocket_url(
                    "wss://signal.example.test/ws",
                    "/signal",
                    session,
                    &versions,
                ),
                Err(WebRtcSignalingTransportError::InvalidExpectedSessionId)
            );
        }
    }

    #[tokio::test]
    async fn connect_revalidates_a_credential_free_url_after_internal_mutation() {
        let mut config = WebRtcSignalingClientConfig::new(
            Url::parse("wss://signal.example.test/ws?shard=SESSION-1&cv=1.2.3&pv=1").unwrap(),
            "session-1",
            "session-token",
            test_version_info(),
        )
        .unwrap();
        config.url.set_query(Some("ToKeN=secret"));

        assert!(matches!(
            WebRtcSignalingClient::connect_with_timeouts(
                config,
                "session-1",
                Duration::from_millis(1),
                Duration::from_millis(1),
            )
            .await,
            Err(WebRtcSignalingTransportError::QueryCredentialForbidden)
        ));
    }

    #[tokio::test]
    async fn websocket_handshake_preserves_advertised_path_and_exact_owner() {
        #[derive(Debug)]
        struct CapturedHandshake {
            uri: String,
            session_id: String,
            session_token: String,
            client_version: String,
            protocol_version: String,
        }

        struct CaptureHandshake(Arc<std::sync::Mutex<Option<CapturedHandshake>>>);

        impl tokio_tungstenite::tungstenite::handshake::server::Callback for CaptureHandshake {
            fn on_request(
                self,
                request: &tokio_tungstenite::tungstenite::handshake::server::Request,
                response: tokio_tungstenite::tungstenite::handshake::server::Response,
            ) -> Result<
                tokio_tungstenite::tungstenite::handshake::server::Response,
                tokio_tungstenite::tungstenite::handshake::server::ErrorResponse,
            > {
                let header = |name: &str| {
                    request
                        .headers()
                        .get(name)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string()
                };
                *self.0.lock().unwrap() = Some(CapturedHandshake {
                    uri: request.uri().to_string(),
                    session_id: header("x-skybridge-session-id"),
                    session_token: header("x-skybridge-session"),
                    client_version: header("x-skybridge-client-version"),
                    protocol_version: header("x-skybridge-protocol-version"),
                });
                Ok(response)
            }
        }

        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let captured = Arc::new(std::sync::Mutex::new(None));
            let captured_for_callback = Arc::clone(&captured);
            let mut websocket = tokio_tungstenite::accept_hdr_async(
                stream,
                CaptureHandshake(captured_for_callback),
            )
            .await
            .unwrap();
            websocket
                .send(Message::Text(
                    r#"{"type":"bound","sessionId":"session-1"}"#.into(),
                ))
                .await
                .unwrap();
            let outbound = timeout(Duration::from_secs(2), websocket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let envelope: WebRtcSignalingEnvelope =
                serde_json::from_str(outbound.to_text().unwrap()).unwrap();
            assert_eq!(envelope.session_id, "session-1");
            websocket.send(outbound).await.unwrap();
            let saw_close = matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            );
            let captured = captured.lock().unwrap().take().unwrap();
            (captured, saw_close)
        });

        let url = signaling_websocket_url(
            url.as_str(),
            "/signal/%41/%20",
            "session-1",
            &test_version_info(),
        )
        .unwrap();
        let config = client_config(url);
        let expected_client_version = config.version_info.client_version().to_string();
        let expected_protocol_version = config.version_info.protocol_version().to_string();
        let client = WebRtcSignalingClient::connect(config, "session-1")
            .await
            .unwrap();
        let (sender, mut receiver, task) = client.split();
        sender.send(envelope_with_sdp("v=0".to_string())).unwrap();
        let echoed = timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(echoed.session_id, "session-1");
        task.close().await.unwrap();

        let (captured, saw_close) = server.await.unwrap();
        assert_eq!(
            captured.uri,
            "/signal/%41/%20?shard=SESSION-1&cv=1.2.3&pv=1"
        );
        assert_eq!(captured.session_id, "SESSION-1");
        assert_eq!(captured.session_token, "session-token");
        assert_eq!(captured.client_version, expected_client_version);
        assert_eq!(captured.protocol_version, expected_protocol_version);
        assert!(saw_close);
    }

    #[test]
    fn plaintext_websocket_is_limited_to_exact_loopback_hosts() {
        for url in [
            "ws://localhost/ws",
            "ws://127.0.0.1/ws",
            "ws://[::1]/ws",
            "wss://signal.example.test/ws",
        ] {
            assert_eq!(
                validate_signaling_endpoint(&Url::parse(url).unwrap()),
                Ok(())
            );
        }

        let url = Url::parse("ws://signal.example.test/ws?token=secret").unwrap();
        let error = validate_signaling_endpoint(&url).unwrap_err();
        assert_eq!(error, WebRtcSignalingTransportError::InsecureEndpoint);
        assert!(!error.to_string().contains("secret"));
    }

    #[tokio::test]
    async fn stalled_handshake_hits_typed_connect_deadline() {
        let (url, _listener) = local_server().await;
        let error = match WebRtcSignalingClient::connect_with_timeouts(
            client_config(url),
            "session-1",
            Duration::from_millis(20),
            BOUND_TIMEOUT,
        )
        .await
        {
            Ok(_) => panic!("stalled websocket handshake unexpectedly succeeded"),
            Err(error) => error,
        };
        assert_eq!(error, WebRtcSignalingTransportError::ConnectTimedOut);
    }

    #[tokio::test]
    async fn stalled_websocket_send_hits_typed_deadline() {
        struct PendingMessageSink;

        impl Sink<Message> for PendingMessageSink {
            type Error = WebSocketError;

            fn poll_ready(
                self: Pin<&mut Self>,
                _context: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }

            fn start_send(self: Pin<&mut Self>, _item: Message) -> Result<(), Self::Error> {
                unreachable!("a pending sink must never accept a message")
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _context: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }

            fn poll_close(
                self: Pin<&mut Self>,
                _context: &mut Context<'_>,
            ) -> Poll<Result<(), Self::Error>> {
                Poll::Pending
            }
        }

        assert_eq!(
            send_websocket_message(
                &mut PendingMessageSink,
                Message::Ping(Vec::new().into()),
                Duration::from_millis(20),
                WebRtcSignalingTransportError::SendTimedOut,
            )
            .await,
            Err(WebRtcSignalingTransportError::SendTimedOut)
        );
    }

    #[tokio::test]
    async fn serialization_failure_is_terminal() {
        let (sender, mut receiver) = mpsc::channel(1);
        let retained_byte_budget = Arc::new(Semaphore::new(MAX_OUTBOUND_RETAINED_BYTES));
        let (terminal, mut terminal_receiver) = watch::channel(None);
        let signaling_sender = WebRtcSignalingSender {
            sender,
            retained_byte_budget,
            terminal,
            expected_session_id: Arc::from("session-1"),
        };
        let mut envelope = envelope_with_sdp("v=0".to_string());
        envelope.sent_at = f64::NAN;

        assert!(matches!(
            signaling_sender.send(envelope),
            Err(WebRtcSignalingTransportError::Serialization(_))
        ));
        terminal_receiver.changed().await.unwrap();
        assert!(matches!(
            terminal_receiver.borrow().as_ref(),
            Some(WebRtcSignalingTransportError::Serialization(_))
        ));
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn oversized_outbound_frame_is_terminal_before_queueing() {
        let (sender, mut receiver) = mpsc::channel(1);
        let retained_byte_budget = Arc::new(Semaphore::new(MAX_OUTBOUND_RETAINED_BYTES));
        let (terminal, _terminal_receiver) = watch::channel(None);
        let signaling_sender = WebRtcSignalingSender {
            sender,
            retained_byte_budget,
            terminal,
            expected_session_id: Arc::from("session-1"),
        };

        assert!(matches!(
            signaling_sender.send(envelope_with_sdp("x".repeat(MAX_SIGNALING_FRAME_BYTES))),
            Err(WebRtcSignalingTransportError::FrameTooLarge { .. })
        ));
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn outbound_session_mismatch_is_terminal_before_queueing() {
        let (sender, mut receiver) = mpsc::channel(1);
        let retained_byte_budget = Arc::new(Semaphore::new(MAX_OUTBOUND_RETAINED_BYTES));
        let (terminal, mut terminal_receiver) = watch::channel(None);
        let signaling_sender = WebRtcSignalingSender {
            sender,
            retained_byte_budget,
            terminal,
            expected_session_id: Arc::from("session-1"),
        };
        let mut envelope = envelope_with_sdp("v=0".to_string());
        envelope.session_id = "SESSION-1".to_string();

        assert_eq!(
            signaling_sender.send(envelope),
            Err(WebRtcSignalingTransportError::OutboundSessionMismatch)
        );
        terminal_receiver.changed().await.unwrap();
        assert_eq!(
            terminal_receiver.borrow().as_ref(),
            Some(&WebRtcSignalingTransportError::OutboundSessionMismatch)
        );
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn per_message_credential_is_terminal_before_queueing() {
        let (sender, mut receiver) = mpsc::channel(1);
        let retained_byte_budget = Arc::new(Semaphore::new(MAX_OUTBOUND_RETAINED_BYTES));
        let (terminal, mut terminal_receiver) = watch::channel(None);
        let signaling_sender = WebRtcSignalingSender {
            sender,
            retained_byte_budget,
            terminal,
            expected_session_id: Arc::from("session-1"),
        };
        let envelope = envelope_with_sdp("v=0".to_string()).with_auth_token("peer-visible-secret");

        assert_eq!(
            signaling_sender.send(envelope),
            Err(WebRtcSignalingTransportError::PerMessageCredentialForbidden)
        );
        terminal_receiver.changed().await.unwrap();
        assert_eq!(
            terminal_receiver.borrow().as_ref(),
            Some(&WebRtcSignalingTransportError::PerMessageCredentialForbidden)
        );
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn bound_deadline_fails_closed_and_propagates_terminal() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            )
        });

        let client = WebRtcSignalingClient::connect_with_timeouts(
            client_config(url),
            "session-1",
            Duration::from_secs(2),
            Duration::from_millis(50),
        )
        .await
        .unwrap();
        let (_sender, mut receiver, task) = client.split();
        assert_eq!(
            timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap(),
            Some(Err(WebRtcSignalingTransportError::BoundTimedOut))
        );
        assert_eq!(
            task.close().await,
            Err(WebRtcSignalingTransportError::BoundTimedOut)
        );
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn mismatched_bound_session_fails_closed() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            websocket
                .send(Message::Text(
                    r#"{"type":"bound","sessionId":"SESSION-1"}"#.into(),
                ))
                .await
                .unwrap();
            matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            )
        });

        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (_sender, mut receiver, task) = client.split();
        assert_eq!(
            timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap(),
            Some(Err(WebRtcSignalingTransportError::BoundSessionMismatch))
        );
        assert_eq!(
            task.close().await,
            Err(WebRtcSignalingTransportError::BoundSessionMismatch)
        );
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn matching_bound_flushes_pre_bound_frames_in_fifo_order() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let sent_before_bound = timeout(Duration::from_millis(100), websocket.next())
                .await
                .is_ok();
            websocket
                .send(Message::Text(
                    r#"{"type":"bound","sessionId":"session-1"}"#.into(),
                ))
                .await
                .unwrap();

            let mut received_sdps = Vec::new();
            for _ in 0..2 {
                let message = timeout(Duration::from_secs(2), websocket.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                let Message::Text(text) = message else {
                    panic!("expected text signaling envelope");
                };
                let envelope: WebRtcSignalingEnvelope =
                    serde_json::from_str(text.as_str()).unwrap();
                received_sdps.push(envelope.payload.and_then(|payload| payload.sdp).unwrap());
            }
            (sent_before_bound, received_sdps)
        });

        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (sender, _receiver, task) = client.split();
        sender.send(envelope_with_sdp("first".to_string())).unwrap();
        sender
            .send(envelope_with_sdp("second".to_string()))
            .unwrap();

        let (sent_before_bound, received_sdps) = server.await.unwrap();
        assert!(!sent_before_bound);
        assert_eq!(received_sdps, ["first", "second"]);
        let _ = task.abort_and_wait().await;
    }

    #[tokio::test]
    async fn mismatched_inbound_envelope_session_fails_closed() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            websocket
                .send(Message::Text(
                    r#"{"type":"bound","sessionId":"session-1"}"#.into(),
                ))
                .await
                .unwrap();
            let mut envelope = envelope_with_sdp("v=0".to_string());
            envelope.session_id = "session-2".to_string();
            websocket
                .send(Message::Text(
                    serde_json::to_string(&envelope).unwrap().into(),
                ))
                .await
                .unwrap();
            matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            )
        });

        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (_sender, mut receiver, task) = client.split();
        assert_eq!(
            timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap(),
            Some(Err(WebRtcSignalingTransportError::InboundSessionMismatch))
        );
        assert_eq!(
            task.close().await,
            Err(WebRtcSignalingTransportError::InboundSessionMismatch)
        );
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn malformed_text_fails_closed_and_propagates_terminal() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            websocket.send(Message::Text("{".into())).await.unwrap();
            matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            )
        });

        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (_sender, mut receiver, task) = client.split();
        assert!(matches!(
            timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap(),
            Some(Err(WebRtcSignalingTransportError::MalformedText(_)))
        ));
        assert!(matches!(
            task.close().await,
            Err(WebRtcSignalingTransportError::MalformedText(_))
        ));
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn malformed_binary_fails_closed_and_propagates_terminal() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            websocket
                .send(Message::Binary(vec![0xff, 0xfe].into()))
                .await
                .unwrap();
            matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            )
        });

        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (_sender, mut receiver, task) = client.split();
        assert!(matches!(
            timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap(),
            Some(Err(WebRtcSignalingTransportError::MalformedBinary(_)))
        ));
        assert!(matches!(
            task.close().await,
            Err(WebRtcSignalingTransportError::MalformedBinary(_))
        ));
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn pre_bound_fifo_has_a_retained_byte_budget() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            timeout(Duration::from_secs(2), websocket.next()).await
        });

        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (sender, mut receiver, task) = client.split();
        for _ in 0..10 {
            let _ = sender.send(envelope_with_sdp("x".repeat(60 * 1024)));
        }
        assert!(matches!(
            timeout(Duration::from_secs(2), receiver.recv())
                .await
                .unwrap(),
            Some(Err(
                WebRtcSignalingTransportError::PreBoundByteBudgetExceeded { .. }
                    | WebRtcSignalingTransportError::OutboundQueueFull
            ))
        ));
        let _ = task.close().await;
        let _ = server.await;
    }

    #[tokio::test]
    async fn dropping_inbound_consumer_closes_transport() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            )
        });

        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (sender, receiver, task) = client.split();
        let mut terminal = sender.terminal.subscribe();
        drop(receiver);
        terminal.changed().await.unwrap();
        assert_eq!(
            terminal.borrow().as_ref(),
            Some(&WebRtcSignalingTransportError::InboundConsumerClosed)
        );
        assert_eq!(
            task.close().await,
            Err(WebRtcSignalingTransportError::InboundConsumerClosed)
        );
        assert!(server.await.unwrap());
    }

    #[test]
    fn departure_requires_a_bound_distinct_canonical_recipient() {
        let local = "original-local-device";
        let peer = "original-remote-device";
        for (from, to, bound) in [
            (local, peer, false),
            (local, local, true),
            (local, "", true),
            ("invalid", peer, true),
            (local, " original-remote-device", true),
        ] {
            assert!(directed_departure("session-1", from.into(), to.into(), bound).is_err());
        }
    }

    #[tokio::test]
    async fn explicit_departure_writes_the_directed_leave_before_the_socket_close() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            websocket
                .send(Message::Text(
                    r#"{"type":"bound","sessionId":"session-1"}"#.into(),
                ))
                .await
                .unwrap();
            // An acknowledged incoming frame proves the worker has processed the binding.
            let event = envelope_with_sdp("ready".into());
            websocket
                .send(Message::Text(serde_json::to_string(&event).unwrap().into()))
                .await
                .unwrap();
            let Some(Ok(Message::Text(text))) = timeout(Duration::from_secs(2), websocket.next())
                .await
                .unwrap()
            else {
                panic!("expected directed leave first");
            };
            let leave: WebRtcSignalingEnvelope = serde_json::from_str(&text).unwrap();
            assert_eq!(leave.session_id, "session-1");
            assert_eq!(leave.from, "original-local-device");
            assert_eq!(leave.to.as_deref(), Some("original-remote-device"));
            assert_eq!(leave.msg_type, WebRtcSignalingType::Leave);
            assert!(leave.auth_token.is_none() && leave.payload.is_none());
            assert!(matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            ));
        });
        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (_sender, mut receiver, task) = client.split();
        receiver.recv().await.unwrap().unwrap();
        task.close_with_leave(
            "original-local-device".into(),
            "original-remote-device".into(),
            None,
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn authenticated_departure_keeps_its_socket_until_the_original_control_channel_ends() {
        let (ended, control_end) = watch::channel(false);
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            websocket
                .send(Message::Text(
                    r#"{"type":"bound","sessionId":"session-1"}"#.into(),
                ))
                .await
                .unwrap();
            // An acknowledged incoming frame proves the worker has processed the binding.
            let event = envelope_with_sdp("ready".into());
            websocket
                .send(Message::Text(serde_json::to_string(&event).unwrap().into()))
                .await
                .unwrap();
            let Some(Ok(Message::Text(text))) = timeout(Duration::from_secs(2), websocket.next())
                .await
                .unwrap()
            else {
                panic!("expected directed leave first");
            };
            let leave: WebRtcSignalingEnvelope = serde_json::from_str(&text).unwrap();
            assert_eq!(leave.session_id, "session-1");
            assert_eq!(leave.from, "original-local-device");
            assert_eq!(leave.to.as_deref(), Some("original-remote-device"));
            assert_eq!(leave.msg_type, WebRtcSignalingType::Leave);
            assert!(leave.auth_token.is_none() && leave.payload.is_none());
            assert!(
                timeout(Duration::from_millis(50), websocket.next())
                    .await
                    .is_err(),
                "the handle closed signaling before the authenticated peer retired its control channel"
            );
            ended.send_replace(true);
            assert!(matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            ));
        });
        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (_sender, mut receiver, task) = client.split();
        receiver.recv().await.unwrap().unwrap();
        task.close_with_leave(
            "original-local-device".into(),
            "original-remote-device".into(),
            Some(control_end),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn peer_leave_can_finish_before_the_handle_owner_joins_signaling() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            websocket
                .send(Message::Text(
                    r#"{"type":"bound","sessionId":"session-1"}"#.into(),
                ))
                .await
                .unwrap();
            let leave = WebRtcSignalingEnvelope::new(
                "session-1".into(),
                "device-1".into(),
                WebRtcSignalingType::Leave,
            );
            websocket
                .send(Message::Text(serde_json::to_string(&leave).unwrap().into()))
                .await
                .unwrap();
            matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            )
        });
        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        let (_sender, mut receiver, task) = client.split();
        let leave = receiver.recv().await.unwrap().unwrap();
        assert!(matches!(leave.msg_type, WebRtcSignalingType::Leave));
        timeout(Duration::from_secs(2), receiver.finish_after_peer_leave())
            .await
            .unwrap();
        drop(receiver);
        assert!(server.await.unwrap());
        task.close().await.unwrap();
    }

    #[tokio::test]
    async fn explicit_close_sends_close_and_awaits_worker() {
        let (url, listener) = local_server().await;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut websocket = tokio_tungstenite::accept_async(stream).await.unwrap();
            matches!(
                timeout(Duration::from_secs(2), websocket.next()).await,
                Ok(Some(Ok(Message::Close(_))))
            )
        });

        let client = WebRtcSignalingClient::connect(client_config(url), "session-1")
            .await
            .unwrap();
        client.close().await.unwrap();
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn cancelling_close_aborts_instead_of_detaching_worker() {
        struct WorkerDropSignal(Option<oneshot::Sender<()>>);

        impl Drop for WorkerDropSignal {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let (worker_dropped_tx, worker_dropped_rx) = oneshot::channel();
        let (shutdown_tx, _shutdown_rx) = watch::channel(None);
        let worker = tokio::spawn(async move {
            let _drop_signal = WorkerDropSignal(Some(worker_dropped_tx));
            std::future::pending::<()>().await;
            Ok::<(), WebRtcSignalingTransportError>(())
        });
        let task = WebRtcSignalingTask {
            shutdown: shutdown_tx,
            task: Some(worker),
        };

        let closing = tokio::spawn(task.close());
        tokio::task::yield_now().await;
        closing.abort();
        assert!(closing.await.unwrap_err().is_cancelled());
        timeout(Duration::from_secs(2), worker_dropped_rx)
            .await
            .expect("detached signaling worker was not aborted")
            .expect("worker drop signal closed unexpectedly");
    }
}
