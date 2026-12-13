//! WebRTC session wrapper (DataChannel-oriented).
//!
//! The public surface deliberately stays small so changes in the third-party
//! WebRTC runtime remain confined to this adapter.

use std::env::VarError;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bytes::BytesMut;
use rtc::peer_connection::transport::RTCDtlsRole;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use webrtc::data_channel::{DataChannel, DataChannelEvent};
use webrtc::peer_connection::{
    MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
    RTCConfigurationBuilder, RTCIceCandidateInit, RTCIceCandidateType, RTCIceServer,
    RTCIceTransportPolicy, RTCPeerConnectionIceErrorEvent, RTCPeerConnectionIceEvent,
    RTCPeerConnectionState, RTCSdpType, RTCSessionDescription, Registry, SettingEngineBuilder,
    register_default_interceptors,
};

use super::turn_stream::{self, RelayRuntime};
use super::turn_uri::{Endpoint, MAX_TURN_URLS, Transport};

const DATA_CHANNEL_LABEL: &str = "skybridge";
const SCREEN_DATA_CHANNEL_LABEL: &str = "skybridge-screen";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DataChannelLane {
    Control,
    Screen,
}
const MAX_DATA_CHANNEL_MESSAGE_BYTES: usize = 16 * 1024;
const DATA_CHANNEL_SEND_BUFFER_LIMIT_BYTES: usize = 16 * 1024 * 1024;

type SharedCallback<T> = Arc<Mutex<Option<T>>>;
type StringCallback = Box<dyn Fn(String) + Send + Sync>;
type IceCallback = Box<dyn Fn(IceCandidate) + Send + Sync>;
type DataCallback = Box<dyn Fn(Vec<u8>, DataChannelLane) + Send + Sync>;
type ReadyCallback = Box<dyn Fn() + Send + Sync>;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum WebRtcSessionError {
    #[error("webrtc error: {0}")]
    WebRtc(String),
    #[error("invalid ICE configuration: {0}")]
    InvalidIceConfiguration(&'static str),
    #[error("invalid SKYBRIDGE_WEBRTC_PUBLIC_IP: {0}")]
    InvalidPublicIp(String),
    #[error("data channel not ready")]
    DataChannelNotReady,
    #[error("WebRTC session has already been started")]
    AlreadyStarted,
    #[error("WebRTC session is closed")]
    SessionClosed,
    #[error("{operation} is invalid for WebRTC role {actual:?}; expected {expected:?}")]
    InvalidRole {
        operation: &'static str,
        actual: WebRtcRole,
        expected: WebRtcRole,
    },
    #[error("conflicting remote {kind} received after a remote description was committed")]
    ConflictingRemoteDescription { kind: &'static str },
    #[error("unexpected WebRTC data channel label: {0}")]
    UnexpectedDataChannel(String),
    #[error("a WebRTC data channel has already been claimed for this session")]
    DuplicateDataChannel,
    #[error("unsupported WebRTC data channel configuration: {0}")]
    UnsupportedDataChannelConfiguration(&'static str),
    #[error("local WebRTC {0} is missing after set_local_description")]
    MissingLocalDescription(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WebRtcRole {
    Offerer,
    Answerer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IceCandidate {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    pub sdp_mline_index: Option<u16>,
}

impl IceCandidate {
    fn from_gathered(candidate: RTCIceCandidateInit) -> Result<Self, WebRtcSessionError> {
        // rtc::RTCIceCandidate::to_json emits an empty string when it only
        // knows the m-line index. An empty string is not an SDP media ID.
        let index =
            candidate
                .sdp_mline_index
                .ok_or(WebRtcSessionError::InvalidIceConfiguration(
                    "gathered candidate has no media-line index",
                ))?;
        Ok(Self {
            candidate: candidate.candidate,
            sdp_mid: candidate.sdp_mid.filter(|mid| !mid.is_empty()),
            sdp_mline_index: Some(index),
        })
    }
}

#[derive(Clone)]
/// Validated ICE server configuration used to create a WebRTC peer connection.
pub struct IceConfig {
    /// Optional STUN server URI, or an empty string when STUN is disabled.
    pub stun_url: String,
    /// TURN routes from a single credential grant. Empty disables TURN.
    pub turn_urls: Vec<String>,
    /// TURN username paired with `turn_password`.
    pub turn_username: String,
    /// TURN credential paired with `turn_username`.
    pub turn_password: String,
    /// Whether candidate gathering must use relay candidates exclusively.
    pub relay_only: bool,
}

impl std::fmt::Debug for IceConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IceConfig")
            .field("stun_configured", &!self.stun_url.trim().is_empty())
            .field("turn_configured", &!self.turn_urls.is_empty())
            .field("relay_only", &self.relay_only)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteDescriptionAction {
    Apply,
    Idempotent,
}

const WEBRTC_SESSION_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct TeardownCoordinator {
    started: AtomicBool,
    result: watch::Sender<Option<Result<(), String>>>,
    timeout: Duration,
}

impl TeardownCoordinator {
    pub(super) fn new() -> Self {
        Self::with_timeout(WEBRTC_SESSION_TEARDOWN_TIMEOUT)
    }

    pub(super) fn with_timeout(timeout: Duration) -> Self {
        debug_assert!(!timeout.is_zero());
        let (result, _receiver) = watch::channel(None);
        Self {
            started: AtomicBool::new(false),
            result,
            timeout,
        }
    }

    pub(super) async fn run<M, F>(&self, make_teardown: M) -> Result<(), String>
    where
        M: FnOnce() -> F,
        F: Future<Output = Result<(), String>> + Send + 'static,
    {
        let mut result = self.result.subscribe();
        if self
            .started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            let result_sender = self.result.clone();
            let teardown = make_teardown();
            let timeout = self.timeout;
            tokio::spawn(async move {
                let mut teardown_task = tokio::spawn(teardown);
                let outcome = match tokio::time::timeout(timeout, &mut teardown_task).await {
                    Ok(Ok(result)) => result,
                    Ok(Err(error)) => Err(format!("WebRTC teardown task failed: {error}")),
                    Err(_) => {
                        teardown_task.abort();
                        let abort_detail = match teardown_task.await {
                            Err(error) if error.is_cancelled() => String::new(),
                            Ok(Ok(())) => "; teardown returned only after abort".to_string(),
                            Ok(Err(error)) => {
                                format!("; teardown failed after abort: {error}")
                            }
                            Err(error) => format!("; abort join failed: {error}"),
                        };
                        Err(format!(
                            "WebRTC teardown exceeded its {}ms deadline{abort_detail}",
                            timeout.as_millis()
                        ))
                    }
                };
                result_sender.send_replace(Some(outcome));
            });
        } else {
            drop(make_teardown);
        }

        loop {
            if let Some(outcome) = result.borrow_and_update().clone() {
                return outcome;
            }
            result
                .changed()
                .await
                .map_err(|_| "WebRTC teardown coordinator stopped before completion".to_string())?;
        }
    }
}

#[derive(Clone)]
struct SessionEventHandler {
    data_channel: Arc<Mutex<Option<Arc<dyn DataChannel>>>>,
    data_channel_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    data_channel_claimed: Arc<AtomicBool>,
    control_ended: watch::Sender<bool>,
    screen_data_channel: Arc<Mutex<Option<Arc<dyn DataChannel>>>>,
    screen_data_channel_task: Arc<Mutex<Option<JoinHandle<()>>>>,
    screen_data_channel_claimed: Arc<AtomicBool>,
    lifecycle_lock: Arc<Mutex<()>>,
    closed: Arc<AtomicBool>,
    on_local_ice_candidate: SharedCallback<IceCallback>,
    on_data: SharedCallback<DataCallback>,
    on_ready: SharedCallback<ReadyCallback>,
    on_error: SharedCallback<StringCallback>,
}

impl SessionEventHandler {
    async fn report_error(&self, message: impl Into<String>) {
        let message = message.into();
        if let Some(callback) = &*self.on_error.lock().await {
            callback(message);
        } else {
            error!(error = %message, "WebRTC session error");
        }
    }

    async fn reject_data_channel(
        &self,
        channel: &Arc<dyn DataChannel>,
        error: WebRtcSessionError,
    ) -> WebRtcSessionError {
        match channel.close().await {
            Ok(()) => error,
            Err(close_error) => WebRtcSessionError::WebRtc(format!(
                "{error}; rejected data channel close failed: {close_error}"
            )),
        }
    }

    async fn install_data_channel(
        &self,
        channel: Arc<dyn DataChannel>,
    ) -> Result<(), WebRtcSessionError> {
        let label = match channel.label().await {
            Ok(label) => label,
            Err(error) => {
                let error = self
                    .reject_data_channel(
                        &channel,
                        WebRtcSessionError::WebRtc(format!(
                            "data channel label query failed: {error}"
                        )),
                    )
                    .await;
                return Err(error);
            }
        };
        let lane = match label.as_str() {
            DATA_CHANNEL_LABEL => DataChannelLane::Control,
            SCREEN_DATA_CHANNEL_LABEL => DataChannelLane::Screen,
            _ => {
                return Err(self
                    .reject_data_channel(&channel, WebRtcSessionError::UnexpectedDataChannel(label))
                    .await);
            }
        };
        let channel_slot = match lane {
            DataChannelLane::Control => &self.data_channel,
            DataChannelLane::Screen => &self.screen_data_channel,
        };
        let task_owner = match lane {
            DataChannelLane::Control => &self.data_channel_task,
            DataChannelLane::Screen => &self.screen_data_channel_task,
        };
        let claimed = match lane {
            DataChannelLane::Control => &self.data_channel_claimed,
            DataChannelLane::Screen => &self.screen_data_channel_claimed,
        };

        let ordered = match channel.ordered().await {
            Ok(ordered) => ordered,
            Err(error) => {
                let error = self
                    .reject_data_channel(
                        &channel,
                        WebRtcSessionError::WebRtc(format!(
                            "data channel ordering query failed: {error}"
                        )),
                    )
                    .await;
                return Err(error);
            }
        };
        let max_packet_life_time = match channel.max_packet_life_time().await {
            Ok(value) => value,
            Err(error) => {
                let error = self
                    .reject_data_channel(
                        &channel,
                        WebRtcSessionError::WebRtc(format!(
                            "data channel packet lifetime query failed: {error}"
                        )),
                    )
                    .await;
                return Err(error);
            }
        };
        let max_retransmits = match channel.max_retransmits().await {
            Ok(value) => value,
            Err(error) => {
                let error = self
                    .reject_data_channel(
                        &channel,
                        WebRtcSessionError::WebRtc(format!(
                            "data channel retransmit query failed: {error}"
                        )),
                    )
                    .await;
                return Err(error);
            }
        };
        let protocol = match channel.protocol().await {
            Ok(value) => value,
            Err(error) => {
                let error = self
                    .reject_data_channel(
                        &channel,
                        WebRtcSessionError::WebRtc(format!(
                            "data channel protocol query failed: {error}"
                        )),
                    )
                    .await;
                return Err(error);
            }
        };
        let negotiated = match channel.negotiated().await {
            Ok(value) => value,
            Err(error) => {
                let error = self
                    .reject_data_channel(
                        &channel,
                        WebRtcSessionError::WebRtc(format!(
                            "data channel negotiation mode query failed: {error}"
                        )),
                    )
                    .await;
                return Err(error);
            }
        };
        if let Err(error) = validate_data_channel_configuration(
            lane,
            ordered,
            max_packet_life_time,
            max_retransmits,
            &protocol,
            negotiated,
        ) {
            let error = self.reject_data_channel(&channel, error).await;
            return Err(error);
        }

        // Serialize claim/store/task installation with close. Property queries
        // may race with close, so closed must be checked again under this lock.
        let lifecycle_guard = self.lifecycle_lock.lock().await;
        let rejection = if self.closed.load(Ordering::SeqCst) {
            Some(WebRtcSessionError::SessionClosed)
        } else if claimed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            Some(WebRtcSessionError::DuplicateDataChannel)
        } else {
            None
        };
        if let Some(error) = rejection {
            drop(lifecycle_guard);
            return Err(self.reject_data_channel(&channel, error).await);
        }

        {
            let mut current = channel_slot.lock().await;
            *current = Some(Arc::clone(&channel));
        }

        let handler = self.clone();
        let channel_for_task = Arc::clone(&channel);
        let task = tokio::spawn(async move {
            handler.poll_data_channel(channel_for_task, lane).await;
        });
        let mut task_slot = task_owner.lock().await;
        if task_slot.is_some() {
            drop(task_slot);
            task.abort();
            drop(lifecycle_guard);
            return Err(self
                .reject_data_channel(&channel, WebRtcSessionError::DuplicateDataChannel)
                .await);
        }
        *task_slot = Some(task);
        Ok(())
    }

    async fn poll_data_channel(&self, channel: Arc<dyn DataChannel>, lane: DataChannelLane) {
        while !self.closed.load(Ordering::SeqCst) {
            let Some(event) = channel.poll().await else {
                if !self.closed.load(Ordering::SeqCst) {
                    self.report_error("WebRTC data channel event stream ended unexpectedly")
                        .await;
                }
                break;
            };
            if self.closed.load(Ordering::SeqCst) {
                break;
            }
            match event {
                DataChannelEvent::OnOpen => {
                    if lane == DataChannelLane::Control
                        && let Some(callback) = &*self.on_ready.lock().await
                    {
                        callback();
                    }
                }
                DataChannelEvent::OnMessage(message) => {
                    if lane == DataChannelLane::Screen
                        && message.data.len() > super::screen_channel::MAX_SCREEN_MESSAGE_BYTES
                    {
                        self.report_error("screen DataChannel message exceeds its byte limit")
                            .await;
                        break;
                    }
                    if let Some(callback) = &*self.on_data.lock().await {
                        callback(message.data.to_vec(), lane);
                    }
                }
                DataChannelEvent::OnError => {
                    let message = match channel.close().await {
                        Ok(()) => "WebRTC data channel reported an error".to_string(),
                        Err(close_error) => format!(
                            "WebRTC data channel reported an error; close failed: {close_error}"
                        ),
                    };
                    self.report_error(message).await;
                    break;
                }
                DataChannelEvent::OnClose => {
                    self.report_error("WebRTC data channel closed before session teardown")
                        .await;
                    break;
                }
                DataChannelEvent::OnClosing
                | DataChannelEvent::OnBufferedAmountLow
                | DataChannelEvent::OnBufferedAmountHigh => {}
                unsupported => {
                    let message = match channel.close().await {
                        Ok(()) => format!("Unsupported WebRTC data channel event: {unsupported:?}"),
                        Err(error) => format!(
                            "Unsupported WebRTC data channel event {unsupported:?}; close failed: {error}"
                        ),
                    };
                    self.report_error(message).await;
                    break;
                }
            }
        }

        let slot = match lane {
            DataChannelLane::Control => &self.data_channel,
            DataChannelLane::Screen => &self.screen_data_channel,
        };
        let mut current = slot.lock().await;
        if current
            .as_ref()
            .is_some_and(|stored| Arc::ptr_eq(stored, &channel))
        {
            *current = None;
            if lane == DataChannelLane::Control {
                self.control_ended.send_replace(true);
            }
        }
    }
}

#[async_trait]
impl PeerConnectionEventHandler for SessionEventHandler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if self.closed.load(Ordering::SeqCst) {
            return;
        }
        let result = event
            .candidate
            .to_json()
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))
            .and_then(IceCandidate::from_gathered);
        match result {
            Ok(candidate) => {
                if let Some(callback) = &*self.on_local_ice_candidate.lock().await {
                    callback(candidate);
                }
            }
            Err(error) => {
                self.report_error(format!("local ICE candidate conversion failed: {error}"))
                    .await;
            }
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        info!(?state, "WebRTC peer connection state changed");
        if state == RTCPeerConnectionState::Failed {
            self.report_error("WebRTC peer connection entered the failed state")
                .await;
        }
    }

    async fn on_ice_candidate_error(&self, event: RTCPeerConnectionIceErrorEvent) {
        let server_kind = if event.url.starts_with("turn:") || event.url.starts_with("turns:") {
            "TURN"
        } else if event.url.starts_with("stun:") || event.url.starts_with("stuns:") {
            "STUN"
        } else {
            "ICE"
        };
        let message = format!(
            "{server_kind} candidate gathering failed with code {}: {}",
            event.error_code, event.error_text
        );
        // A candidate-server error can represent one address-family probe while
        // another candidate still succeeds. The authoritative terminal signal
        // is PeerConnection::Failed; keep this event observable without
        // prematurely tearing down a viable route.
        warn!(error = %message, "WebRTC candidate server error");
    }

    async fn on_data_channel(&self, data_channel: Arc<dyn DataChannel>) {
        // The 0.20 driver releases the peer core lock before invoking this
        // handler, so installation can be awaited directly. This preserves
        // channel arrival order and leaves no untracked install task at close.
        if let Err(error) = self.install_data_channel(data_channel).await {
            self.report_error(error.to_string()).await;
        }
    }
}

pub(crate) struct WebRtcSession {
    pub role: WebRtcRole,

    peer_connection: Arc<dyn PeerConnection>,
    events: Arc<SessionEventHandler>,
    started: AtomicBool,
    teardown: TeardownCoordinator,
    description_lock: Mutex<()>,
    send_lock: Mutex<()>,

    /// Local SDP answer (answerer).
    pub on_local_answer: SharedCallback<StringCallback>,
    /// Local ICE candidate (both roles).
    pub on_local_ice_candidate: SharedCallback<IceCallback>,
    /// Incoming DataChannel bytes (both roles).
    pub on_data: SharedCallback<DataCallback>,
    /// DataChannel ready (open).
    pub on_ready: SharedCallback<ReadyCallback>,
    /// Asynchronous WebRTC driver or DataChannel failure.
    pub on_error: SharedCallback<StringCallback>,
}

impl WebRtcSession {
    pub(crate) async fn new(role: WebRtcRole, ice: IceConfig) -> Result<Self, WebRtcSessionError> {
        let (ice_servers, streams) = validated_ice_servers(&ice)?;
        let mut configuration = RTCConfigurationBuilder::new().with_ice_servers(ice_servers);
        if ice.relay_only {
            configuration = configuration.with_ice_transport_policy(RTCIceTransportPolicy::Relay);
        }

        let mut media_engine = MediaEngine::default();
        media_engine
            .register_default_codecs()
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        let registry = register_default_interceptors(Registry::new(), &mut media_engine)
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;

        let data_channel = Arc::new(Mutex::new(None));
        let data_channel_task = Arc::new(Mutex::new(None));
        let lifecycle_lock = Arc::new(Mutex::new(()));
        let closed = Arc::new(AtomicBool::new(false));
        let on_local_answer = Arc::new(Mutex::new(None));
        let on_local_ice_candidate = Arc::new(Mutex::new(None));
        let on_data = Arc::new(Mutex::new(None));
        let on_ready = Arc::new(Mutex::new(None));
        let on_error = Arc::new(Mutex::new(None));
        let events = Arc::new(SessionEventHandler {
            data_channel,
            data_channel_task,
            data_channel_claimed: Arc::new(AtomicBool::new(false)),
            control_ended: watch::channel(false).0,
            screen_data_channel: Arc::new(Mutex::new(None)),
            screen_data_channel_task: Arc::new(Mutex::new(None)),
            screen_data_channel_claimed: Arc::new(AtomicBool::new(false)),
            lifecycle_lock: Arc::clone(&lifecycle_lock),
            closed,
            on_local_ice_candidate: Arc::clone(&on_local_ice_candidate),
            on_data: Arc::clone(&on_data),
            on_ready: Arc::clone(&on_ready),
            on_error: Arc::clone(&on_error),
        });

        let mut builder = PeerConnectionBuilder::new()
            .with_configuration(configuration.build())
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .with_handler(Arc::clone(&events) as Arc<dyn PeerConnectionEventHandler>)
            .with_udp_addrs(vec!["0.0.0.0:0".to_string()])
            .with_data_channel_send_buffer_limit(DATA_CHANNEL_SEND_BUFFER_LIMIT_BYTES);
        if !streams.is_empty() {
            builder = builder.with_runtime(Arc::new(RelayRuntime::new(streams)));
        }

        let mut settings = SettingEngineBuilder::new();
        if role == WebRtcRole::Answerer {
            // An actpass offer already owns the ordered channel. Let its
            // sender initiate SCTP. With two active openers the Windows
            // helper stays in COOKIE-WAIT and neither channel opens.
            settings = settings.with_answering_dtls_role(RTCDtlsRole::Server);
        }
        if let Some(public_ip) = explicit_public_nat_ip()? {
            info!("Configuring WebRTC 1:1 NAT public host candidate");
            settings = settings.with_nat_1to1_ips(vec![public_ip], RTCIceCandidateType::Host);
        }
        builder = builder.with_setting_engine(settings.build());

        let peer_connection: Arc<dyn PeerConnection> = Arc::new(
            builder
                .build()
                .await
                .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?,
        );

        Ok(Self {
            role,
            peer_connection,
            events,
            started: AtomicBool::new(false),
            teardown: TeardownCoordinator::new(),
            description_lock: Mutex::new(()),
            send_lock: Mutex::new(()),
            on_local_answer,
            on_local_ice_candidate,
            on_data,
            on_ready,
            on_error,
        })
    }

    pub(crate) async fn start(&self) -> Result<(), WebRtcSessionError> {
        if self.events.closed.load(Ordering::SeqCst) {
            return Err(WebRtcSessionError::SessionClosed);
        }
        self.started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| WebRtcSessionError::AlreadyStarted)?;

        if self.role == WebRtcRole::Answerer {
            return Ok(());
        }

        let data_channel = self
            .peer_connection
            .create_data_channel(DATA_CHANNEL_LABEL, None)
            .await
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        self.events.install_data_channel(data_channel).await?;

        let offer = self
            .peer_connection
            .create_offer(None)
            .await
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        self.peer_connection
            .set_local_description(offer)
            .await
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;

        Ok(())
    }

    /// Take the offer from the live ICE agent after the receiver has joined the room.
    pub(crate) async fn offer_for_joined_peer(&self) -> Result<String, WebRtcSessionError> {
        self.require_role(WebRtcRole::Offerer, "offer_for_joined_peer")?;
        let description = self
            .peer_connection
            .local_description()
            .await
            .filter(|d| d.sdp_type == RTCSdpType::Offer)
            .ok_or(WebRtcSessionError::MissingLocalDescription(
                "offer for joined peer",
            ))?;
        Ok(description.sdp)
    }

    pub(crate) async fn set_remote_offer(&self, sdp: String) -> Result<(), WebRtcSessionError> {
        self.require_role(WebRtcRole::Answerer, "set_remote_offer")?;
        let _description_guard = self.description_lock.lock().await;
        let existing = self.peer_connection.remote_description().await;
        match classify_remote_description(
            existing
                .as_ref()
                .map(|description| (description.sdp_type, description.sdp.as_str())),
            RTCSdpType::Offer,
            &sdp,
            "offer",
        )? {
            RemoteDescriptionAction::Idempotent => return Ok(()),
            RemoteDescriptionAction::Apply => {}
        }

        let description = RTCSessionDescription::offer(sdp)
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        self.peer_connection
            .set_remote_description(description)
            .await
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;

        let answer = self
            .peer_connection
            .create_answer(None)
            .await
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        self.peer_connection
            .set_local_description(answer)
            .await
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        let local = self
            .peer_connection
            .local_description()
            .await
            .ok_or(WebRtcSessionError::MissingLocalDescription("answer"))?;
        if let Some(callback) = &*self.on_local_answer.lock().await {
            callback(local.sdp);
        }
        Ok(())
    }

    pub(crate) async fn set_remote_answer(&self, sdp: String) -> Result<(), WebRtcSessionError> {
        self.require_role(WebRtcRole::Offerer, "set_remote_answer")?;
        let _description_guard = self.description_lock.lock().await;
        let existing = self.peer_connection.remote_description().await;
        match classify_remote_description(
            existing
                .as_ref()
                .map(|description| (description.sdp_type, description.sdp.as_str())),
            RTCSdpType::Answer,
            &sdp,
            "answer",
        )? {
            RemoteDescriptionAction::Idempotent => return Ok(()),
            RemoteDescriptionAction::Apply => {}
        }

        let description = RTCSessionDescription::answer(sdp)
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        self.peer_connection
            .set_remote_description(description)
            .await
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        Ok(())
    }

    pub(crate) async fn add_remote_ice_candidate(
        &self,
        candidate: IceCandidate,
    ) -> Result<(), WebRtcSessionError> {
        self.peer_connection
            .add_ice_candidate(RTCIceCandidateInit {
                candidate: candidate.candidate,
                sdp_mid: candidate.sdp_mid,
                sdp_mline_index: candidate.sdp_mline_index,
                username_fragment: None,
                url: None,
            })
            .await
            .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))?;
        Ok(())
    }

    pub(crate) async fn send(&self, data: Vec<u8>) -> Result<(), WebRtcSessionError> {
        if self.events.closed.load(Ordering::SeqCst) {
            return Err(WebRtcSessionError::SessionClosed);
        }
        let data_channel = self
            .events
            .data_channel
            .lock()
            .await
            .clone()
            .ok_or(WebRtcSessionError::DataChannelNotReady)?;

        send_frame_chunks(&self.send_lock, &data, move |chunk| {
            let data_channel = Arc::clone(&data_channel);
            async move {
                data_channel
                    .send(chunk)
                    .await
                    .map_err(|error| WebRtcSessionError::WebRtc(error.to_string()))
            }
        })
        .await
    }

    /// Capture closure of this session's control channel before the signaling worker sends LEAVE.
    pub(crate) async fn control_end_observer(&self) -> Option<watch::Receiver<bool>> {
        let ended = self.events.control_ended.subscribe();
        self.events
            .data_channel
            .lock()
            .await
            .as_ref()
            .map(|_| ended)
    }

    pub(crate) async fn close(&self) -> Result<(), WebRtcSessionError> {
        self.events.closed.store(true, Ordering::SeqCst);
        let peer_connection = Arc::clone(&self.peer_connection);
        let events = Arc::clone(&self.events);
        let on_local_answer = Arc::clone(&self.on_local_answer);
        self.teardown
            .run(move || async move {
                teardown_session_resources(peer_connection, events, on_local_answer).await
            })
            .await
            .map_err(WebRtcSessionError::WebRtc)
    }

    fn require_role(
        &self,
        expected: WebRtcRole,
        operation: &'static str,
    ) -> Result<(), WebRtcSessionError> {
        if self.role == expected {
            Ok(())
        } else {
            Err(WebRtcSessionError::InvalidRole {
                operation,
                actual: self.role,
                expected,
            })
        }
    }
}

async fn teardown_session_resources(
    peer_connection: Arc<dyn PeerConnection>,
    events: Arc<SessionEventHandler>,
    on_local_answer: SharedCallback<StringCallback>,
) -> Result<(), String> {
    // Take ownership of every installable resource atomically with respect to
    // DataChannel installation, then release the lifecycle lock before any
    // driver await. This prevents install-after-close without blocking the
    // driver that must finish PeerConnection::close.
    let resources = {
        let _lifecycle_guard = events.lifecycle_lock.lock().await;
        events.closed.store(true, Ordering::SeqCst);
        [
            (
                events.data_channel.lock().await.take(),
                events.data_channel_task.lock().await.take(),
            ),
            (
                events.screen_data_channel.lock().await.take(),
                events.screen_data_channel_task.lock().await.take(),
            ),
        ]
    };
    for (_, task) in &resources {
        if let Some(task) = task {
            task.abort();
        }
    }

    *on_local_answer.lock().await = None;
    *events.on_local_ice_candidate.lock().await = None;
    *events.on_data.lock().await = None;
    *events.on_ready.lock().await = None;
    *events.on_error.lock().await = None;

    let mut errors = Vec::new();
    for (channel, _) in &resources {
        if let Some(channel) = channel
            && let Err(error) = channel.close().await
        {
            errors.push(format!("data channel close failed: {error}"));
        }
    }
    if let Err(error) = peer_connection.close().await {
        errors.push(format!("peer connection close failed: {error}"));
    }
    for (_, task) in resources {
        if let Some(task) = task
            && let Err(error) = task.await
            && !error.is_cancelled()
        {
            errors.push(format!("data channel event task failed: {error}"));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

type IcePlan = (Vec<RTCIceServer>, Vec<Endpoint>);

fn validated_ice_servers(ice: &IceConfig) -> Result<IcePlan, WebRtcSessionError> {
    let stun_url = ice.stun_url.trim();
    let turn_urls = &ice.turn_urls;
    let turn_username = ice.turn_username.trim();
    let turn_password = ice.turn_password.trim();

    if turn_urls.is_empty() && (!turn_username.is_empty() || !turn_password.is_empty()) {
        return Err(WebRtcSessionError::InvalidIceConfiguration(
            "TURN credentials were provided without a TURN URL",
        ));
    }
    if !turn_urls.is_empty() && (turn_username.is_empty() || turn_password.is_empty()) {
        return Err(WebRtcSessionError::InvalidIceConfiguration(
            "TURN URL requires both username and password",
        ));
    }
    if turn_urls.len() > MAX_TURN_URLS {
        return Err(WebRtcSessionError::InvalidIceConfiguration(
            "too many TURN endpoints",
        ));
    }
    if ice.relay_only && turn_urls.is_empty() {
        return Err(WebRtcSessionError::InvalidIceConfiguration(
            "relay-only mode requires a TURN URL and credentials",
        ));
    }

    let mut servers = Vec::new();
    if !stun_url.is_empty() {
        servers.push(RTCIceServer {
            urls: vec![stun_url.to_string()],
            ..Default::default()
        });
    }
    let mut streams = Vec::new();
    if !turn_urls.is_empty() {
        let mut urls = Vec::with_capacity(turn_urls.len());
        for raw in turn_urls {
            let url = raw.trim();
            let endpoint =
                Endpoint::parse(url).ok_or(WebRtcSessionError::InvalidIceConfiguration(
                    "invalid TURN endpoint or unsupported transport",
                ))?;
            match endpoint.transport {
                Transport::Udp => urls.push(url.to_owned()),
                Transport::Tls | Transport::Tcp => {
                    urls.push(turn_stream::key_url(streams.len()));
                    streams.push(endpoint);
                }
            }
        }
        servers.push(RTCIceServer {
            urls,
            username: turn_username.to_string(),
            credential: turn_password.to_string(),
        });
    }
    Ok((servers, streams))
}

fn explicit_public_nat_ip() -> Result<Option<String>, WebRtcSessionError> {
    let value = match std::env::var("SKYBRIDGE_WEBRTC_PUBLIC_IP") {
        Ok(value) => value,
        Err(VarError::NotPresent) => return Ok(None),
        Err(VarError::NotUnicode(_)) => {
            return Err(WebRtcSessionError::InvalidPublicIp(
                "value is not valid UTF-8".to_string(),
            ));
        }
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => Ok(Some(trimmed.to_string())),
        Ok(std::net::IpAddr::V6(_)) => Err(WebRtcSessionError::InvalidPublicIp(
            "IPv6 is not supported by the IPv4-only WebRTC bind".to_string(),
        )),
        Err(error) => Err(WebRtcSessionError::InvalidPublicIp(error.to_string())),
    }
}

fn classify_remote_description(
    existing: Option<(RTCSdpType, &str)>,
    expected_type: RTCSdpType,
    incoming_sdp: &str,
    kind: &'static str,
) -> Result<RemoteDescriptionAction, WebRtcSessionError> {
    let Some((existing_type, existing_sdp)) = existing else {
        return Ok(RemoteDescriptionAction::Apply);
    };
    if existing_type == expected_type && existing_sdp == incoming_sdp {
        Ok(RemoteDescriptionAction::Idempotent)
    } else {
        Err(WebRtcSessionError::ConflictingRemoteDescription { kind })
    }
}

fn next_data_channel_chunk_end(offset: usize, total: usize) -> usize {
    offset
        .saturating_add(MAX_DATA_CHANNEL_MESSAGE_BYTES)
        .min(total)
}

fn validate_data_channel_configuration(
    lane: DataChannelLane,
    ordered: bool,
    max_packet_life_time: Option<u16>,
    max_retransmits: Option<u16>,
    protocol: &str,
    negotiated: bool,
) -> Result<(), WebRtcSessionError> {
    if !ordered {
        return Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
            "ordered delivery is required",
        ));
    }
    if max_packet_life_time.is_some() || max_retransmits.is_some() {
        return Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
            "partial reliability is not supported",
        ));
    }
    let expected = match lane {
        DataChannelLane::Control => "",
        DataChannelLane::Screen => "screen-frame-v1",
    };
    if protocol != expected {
        return Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
            "subprotocol does not match the channel label",
        ));
    }
    if negotiated {
        return Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
            "out-of-band negotiated channels are not supported",
        ));
    }
    Ok(())
}

async fn send_frame_chunks<F, Fut>(
    send_lock: &Mutex<()>,
    data: &[u8],
    mut send_chunk: F,
) -> Result<(), WebRtcSessionError>
where
    F: FnMut(BytesMut) -> Fut,
    Fut: Future<Output = Result<(), WebRtcSessionError>>,
{
    // A length-prefixed protocol frame may span several DataChannel messages.
    // Hold one lock for the complete logical frame so concurrent handshake,
    // control, rekey, and application sends cannot interleave their chunks.
    let _send_guard = send_lock.lock().await;
    if data.is_empty() {
        return send_chunk(BytesMut::new()).await;
    }

    let mut offset = 0;
    while offset < data.len() {
        let end = next_data_channel_chunk_end(offset, data.len());
        send_chunk(BytesMut::from(&data[offset..end])).await?;
        offset = end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn gathered_ice_without_a_mid_uses_its_real_media_line_index() {
        let candidate = |mid: Option<&str>, index| super::RTCIceCandidateInit {
            candidate: "candidate:1 1 udp 1 192.0.2.1 5000 typ host".into(),
            sdp_mid: mid.map(str::to_owned),
            sdp_mline_index: index,
            username_fragment: None,
            url: None,
        };
        let unnamed = super::IceCandidate::from_gathered(candidate(Some(""), Some(0))).unwrap();
        assert_eq!(unnamed.sdp_mid, None);
        assert_eq!(unnamed.sdp_mline_index, Some(0));
        let named =
            super::IceCandidate::from_gathered(candidate(Some("control"), Some(3))).unwrap();
        assert_eq!(named.sdp_mid.as_deref(), Some("control"));
        assert_eq!(named.sdp_mline_index, Some(3));
        assert!(super::IceCandidate::from_gathered(candidate(None, None)).is_err());
    }

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::sync::{Mutex, Semaphore};

    use super::{
        DataChannelLane, IceConfig, MAX_DATA_CHANNEL_MESSAGE_BYTES, RTCSdpType,
        RemoteDescriptionAction, TeardownCoordinator, WebRtcSessionError,
        classify_remote_description, next_data_channel_chunk_end, send_frame_chunks,
        validate_data_channel_configuration, validated_ice_servers,
    };

    fn ice_config() -> IceConfig {
        IceConfig {
            stun_url: "stun:stun.example.test:3478".to_string(),
            turn_urls: vec!["turn:turn.example.test:3478?transport=udp".to_string()],
            turn_username: "user".to_string(),
            turn_password: "password".to_string(),
            relay_only: false,
        }
    }

    #[test]
    fn ice_debug_output_redacts_credentials_and_network_endpoints() {
        let mut config = ice_config();
        config.stun_url = "stun:internal-stun-sentinel.invalid:3478".to_string();
        config.turn_urls =
            vec!["turn:internal-turn-sentinel.invalid:3478?transport=tcp".to_string()];
        config.turn_username = "temporary-turn-user-sentinel".to_string();
        config.turn_password = "turn-secret-987".to_string();
        let debug = format!("{config:?}");
        assert!(debug.contains("stun_configured: true"));
        assert!(debug.contains("turn_configured: true"));
        for secret in [
            "internal-stun-sentinel.invalid",
            "internal-turn-sentinel.invalid",
            "temporary-turn-user-sentinel",
            "turn-secret-987",
        ] {
            assert!(!debug.contains(secret), "debug output exposed {secret}");
        }
    }

    #[test]
    fn relay_only_requires_turn_configuration() {
        let mut config = ice_config();
        config.turn_urls.clear();
        config.turn_username.clear();
        config.turn_password.clear();
        config.relay_only = true;

        assert_eq!(
            validated_ice_servers(&config),
            Err(WebRtcSessionError::InvalidIceConfiguration(
                "relay-only mode requires a TURN URL and credentials"
            ))
        );
    }

    #[test]
    fn turn_url_requires_both_credentials() {
        let mut config = ice_config();
        config.turn_password.clear();

        assert_eq!(
            validated_ice_servers(&config),
            Err(WebRtcSessionError::InvalidIceConfiguration(
                "TURN URL requires both username and password"
            ))
        );
    }

    #[test]
    fn relay_grant_preserves_distinct_allocations_on_the_same_host_and_port() {
        let mut config = ice_config();
        config.relay_only = true;
        config.turn_urls.extend([
            "turns:turn.example.test:3478?transport=tcp".into(),
            "turn:turn.example.test:3478?transport=tcp".into(),
        ]);
        let (servers, routes) = validated_ice_servers(&config).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].transport, super::Transport::Tls);
        assert_eq!(routes[1].transport, super::Transport::Tcp);
        let endpoints = &servers[1].urls;
        assert_eq!(endpoints.len(), 3);
        assert_eq!(endpoints[0], config.turn_urls[0]);
        assert_ne!(endpoints[1], endpoints[2]);
        assert_eq!(servers[1].urls().unwrap().len(), 3);
    }

    #[test]
    fn unsupported_turn_transport_is_rejected() {
        let mut config = ice_config();
        config.turn_urls = vec!["turns:turn.example.test:5349?transport=udp".to_string()];

        assert_eq!(
            validated_ice_servers(&config),
            Err(WebRtcSessionError::InvalidIceConfiguration(
                "invalid TURN endpoint or unsupported transport"
            ))
        );
    }

    #[test]
    fn exact_remote_description_replay_is_idempotent() {
        assert_eq!(
            classify_remote_description(
                Some((RTCSdpType::Offer, "v=0\r\n")),
                RTCSdpType::Offer,
                "v=0\r\n",
                "offer",
            ),
            Ok(RemoteDescriptionAction::Idempotent)
        );
    }

    #[test]
    fn conflicting_remote_description_is_rejected() {
        assert_eq!(
            classify_remote_description(
                Some((RTCSdpType::Answer, "v=0\r\na=old\r\n")),
                RTCSdpType::Answer,
                "v=0\r\na=new\r\n",
                "answer",
            ),
            Err(WebRtcSessionError::ConflictingRemoteDescription { kind: "answer" })
        );
    }

    #[test]
    fn data_channel_chunks_never_exceed_runtime_limit() {
        let total = MAX_DATA_CHANNEL_MESSAGE_BYTES * 2 + 17;
        let first = next_data_channel_chunk_end(0, total);
        let second = next_data_channel_chunk_end(first, total);
        let third = next_data_channel_chunk_end(second, total);

        assert_eq!(first, MAX_DATA_CHANNEL_MESSAGE_BYTES);
        assert_eq!(second - first, MAX_DATA_CHANNEL_MESSAGE_BYTES);
        assert_eq!(third - second, 17);
        assert_eq!(third, total);
    }

    #[test]
    fn dedicated_video_channel_has_its_exact_protocol_and_reliability_contract() {
        assert_eq!(
            validate_data_channel_configuration(
                DataChannelLane::Screen,
                true,
                None,
                None,
                "screen-frame-v1",
                false
            ),
            Ok(())
        );
        assert!(
            validate_data_channel_configuration(
                DataChannelLane::Screen,
                true,
                None,
                None,
                "",
                false
            )
            .is_err()
        );
        assert!(
            validate_data_channel_configuration(
                DataChannelLane::Control,
                true,
                None,
                None,
                "screen-frame-v1",
                false
            )
            .is_err()
        );
        assert!(
            validate_data_channel_configuration(
                DataChannelLane::Screen,
                false,
                None,
                None,
                "screen-frame-v1",
                false
            )
            .is_err()
        );
        assert!(
            validate_data_channel_configuration(
                DataChannelLane::Screen,
                true,
                None,
                Some(0),
                "screen-frame-v1",
                false
            )
            .is_err()
        );
    }

    #[test]
    fn data_channel_requires_reliable_ordered_delivery() {
        assert_eq!(
            validate_data_channel_configuration(
                DataChannelLane::Control,
                true,
                None,
                None,
                "",
                false
            ),
            Ok(())
        );
        assert_eq!(
            validate_data_channel_configuration(
                DataChannelLane::Control,
                false,
                None,
                None,
                "",
                false
            ),
            Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
                "ordered delivery is required"
            ))
        );
        assert_eq!(
            validate_data_channel_configuration(
                DataChannelLane::Control,
                true,
                Some(500),
                None,
                "",
                false
            ),
            Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
                "partial reliability is not supported"
            ))
        );
        assert_eq!(
            validate_data_channel_configuration(
                DataChannelLane::Control,
                true,
                None,
                Some(3),
                "",
                false
            ),
            Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
                "partial reliability is not supported"
            ))
        );
        assert_eq!(
            validate_data_channel_configuration(
                DataChannelLane::Control,
                true,
                None,
                None,
                "skybridge-v1",
                false
            ),
            Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
                "subprotocol does not match the channel label"
            ))
        );
        assert_eq!(
            validate_data_channel_configuration(
                DataChannelLane::Control,
                true,
                None,
                None,
                "",
                true
            ),
            Err(WebRtcSessionError::UnsupportedDataChannelConfiguration(
                "out-of-band negotiated channels are not supported"
            ))
        );
    }

    #[tokio::test]
    async fn concurrent_multichunk_frames_never_interleave() {
        let send_lock = Arc::new(Mutex::new(()));
        let observed = Arc::new(Mutex::new(Vec::<u8>::new()));
        let first = vec![0xA1; MAX_DATA_CHANNEL_MESSAGE_BYTES * 2 + 1];
        let second = vec![0xB2; MAX_DATA_CHANNEL_MESSAGE_BYTES * 2 + 1];

        let send_first = {
            let send_lock = Arc::clone(&send_lock);
            let observed = Arc::clone(&observed);
            async move {
                send_frame_chunks(&send_lock, &first, move |chunk| {
                    let observed = Arc::clone(&observed);
                    async move {
                        observed.lock().await.push(chunk[0]);
                        tokio::task::yield_now().await;
                        Ok(())
                    }
                })
                .await
            }
        };
        let send_second = {
            let send_lock = Arc::clone(&send_lock);
            let observed = Arc::clone(&observed);
            async move {
                send_frame_chunks(&send_lock, &second, move |chunk| {
                    let observed = Arc::clone(&observed);
                    async move {
                        observed.lock().await.push(chunk[0]);
                        tokio::task::yield_now().await;
                        Ok(())
                    }
                })
                .await
            }
        };

        let (first_result, second_result) = tokio::join!(send_first, send_second);
        first_result.expect("first frame must send");
        second_result.expect("second frame must send");

        let observed = observed.lock().await.clone();
        assert!(
            observed == vec![0xA1, 0xA1, 0xA1, 0xB2, 0xB2, 0xB2]
                || observed == vec![0xB2, 0xB2, 0xB2, 0xA1, 0xA1, 0xA1],
            "logical frame chunks interleaved: {observed:02x?}"
        );
    }

    #[tokio::test]
    async fn teardown_continues_after_first_waiter_is_cancelled() {
        let coordinator = Arc::new(TeardownCoordinator::new());
        let entered = Arc::new(Semaphore::new(0));
        let release = Arc::new(Semaphore::new(0));
        let completed = Arc::new(AtomicBool::new(false));

        let first_waiter = {
            let coordinator = Arc::clone(&coordinator);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            let completed = Arc::clone(&completed);
            tokio::spawn(async move {
                coordinator
                    .run(move || async move {
                        entered.add_permits(1);
                        release
                            .acquire()
                            .await
                            .expect("release semaphore must remain open")
                            .forget();
                        completed.store(true, Ordering::SeqCst);
                        Ok(())
                    })
                    .await
            })
        };

        entered
            .acquire()
            .await
            .expect("entry semaphore must remain open")
            .forget();
        first_waiter.abort();
        assert!(
            first_waiter
                .await
                .expect_err("first waiter must be cancelled")
                .is_cancelled()
        );
        release.add_permits(1);

        coordinator
            .run(|| async { Err("a second teardown must never start".to_string()) })
            .await
            .expect("the shared teardown must complete for the second waiter");
        assert!(completed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn teardown_panic_is_published_to_every_waiter() {
        let coordinator = TeardownCoordinator::new();
        let error = coordinator
            .run(|| async move { panic!("teardown panic regression") })
            .await
            .expect_err("teardown panic must become a terminal result");
        assert!(error.contains("teardown task failed"));

        let replayed = coordinator
            .run(|| async { Ok(()) })
            .await
            .expect_err("later waiters must observe the same terminal result");
        assert_eq!(replayed, error);
    }
}

#[cfg(test)]
#[path = "session_runtime_tests.rs"]
mod runtime_tests;
