//! SkyBridge Compass for Ubuntu
//!
//! A cross-platform P2P file transfer and remote desktop application.

use gtk4::prelude::*;
use gtk4::{self as gtk, gdk, gio, glib};
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tracing::info;
use tracing_subscriber::{filter::LevelFilter, layer::SubscriberExt, reload};

mod account_avatar;
mod account_profile;
#[cfg(feature = "webrtc")]
mod cloud_devices;
mod decoder_worker;
mod device_clipboard;
mod device_follow;
mod device_messages;
mod native_clipboard;
#[cfg(feature = "webrtc")]
mod outbound_transfer;
#[cfg(all(test, feature = "webrtc"))]
mod private_gtk;
#[cfg(feature = "webrtc")]
mod remote_json_video;
#[cfg(feature = "webrtc")]
mod remote_session;
#[cfg(feature = "webrtc")]
mod webrtc_pairing;

#[cfg(feature = "webrtc")]
use skybridge_core::p2p::local_ubuntu_version_id;
use skybridge_core::remote::encoder::SenderCapabilityResolver;
use skybridge_core::{
    auth::{AuthError, AuthSession, AuthenticationService},
    crypto::suite::CryptoSuiteId,
    discovery::{DeviceCapability, DeviceDiscoveryManager, DiscoveredDevice, DiscoveryConfig},
    p2p::{
        ApprovedPeerTrustTransaction, ConnectionSecurityPolicy, ConnectionSecurityPolicyPublisher,
        INBOUND_APPROVAL_DEADLINE, InboundWorkAdmissionController, LocalCryptoSuitePolicy,
        LocalIdentity, LocalIdentityStore, P2PConnectionManager, P2PError,
        PairingAdmissionCoordinator, PairingApprovalDecision, TcpControlEvent, TcpControlService,
        TcpControlTaskHandle, TrustStore, ValidatedPairingIdentity,
        prepare_qperiapt_production_runtime, qperiapt_is_enabled_for_local_runtime,
        qperiapt_is_environment_requested, qperiapt_is_requested, set_qperiapt_settings_requested,
    },
    remote::{
        AutoDecoder, CaptureConfig, EncoderConfig, MacRemoteControlServer,
        MacRemoteControlServerConfig, RateControl, RemoteDesktopManager, ScreenCapturer,
        UltraStreamCodec, UltraStreamDecodedFrame, UltraStreamReceiver, UltraStreamSender,
        UnifiedEncoder, VideoCodec, VncServer, VncServerConfig,
    },
    transfer::{
        FileTransferEngine, FileTransferServer, FileTransferServerConfig,
        IncomingTransferCompleted, IncomingTransferDecision, IncomingTransferPeerEvidence,
        IncomingTransferPromptConfig, IncomingTransferPromptRequest, IncomingTransferRequest,
        TransferConfig, TransferKeyStore,
    },
};

#[cfg(feature = "webrtc")]
use skybridge_core::transfer::{
    AtomicInboundFile, ChunkWriteOutcome, InboundTransferGovernor, InboundTransferSpec,
    is_unsafe_visible_char,
};

#[cfg(feature = "webrtc")]
use skybridge_core::remote::supported_remote_video_formats;
#[cfg(target_os = "linux")]
use skybridge_core::remote::{
    bootstrap_portal_session, close_runtime_portal_session, ensure_runtime_portal_session,
};

use skybridge_core::crypto::SignatureAlgorithm;
#[cfg(feature = "webrtc")]
use skybridge_core::p2p::{
    AUTHENTICATED_HEARTBEAT_INTERVAL, AUTHENTICATED_LIVENESS_TIMEOUT, AppMessage, HeartbeatPayload,
    KemPublicKeyInfo, PairingIdentityExchangePayload, PeerIdentity, PingPayload, PongPayload,
    SwiftDateSeconds, TrustError, enforce_inbound_trust_policy,
};

#[cfg(feature = "webrtc")]
use skybridge_core::transfer::IncomingTransferSource;

#[cfg(feature = "webrtc")]
use skybridge_core::remote::UnifiedInputHandler;

#[cfg(feature = "webrtc")]
use remote_json_video::RemoteJsonVideoWorker;

use skybridge_ui::{
    AppSettings, ConnectionPhase, ConnectionUpdate, LogLevel, LoginPage, ShellVariant,
    StreamingStatus, build_modal_scrim, build_prompt_card,
};

#[cfg(feature = "webrtc")]
use skybridge_core::webrtc::{
    CrossNetworkEvent, CrossNetworkFileTransferMessage, CrossNetworkFileTransferOp,
    FileChunkMerkleTree, FileMerkleProof, IceConfig, KeyboardEventWire, MouseEventWire,
    ProtocolIdentityBinding, RemoteMessageTypeWire, SignalingControlClient, SignalingControlError,
    SignalingUserAuthContext, SignalingVersionInfo, TurnCredentialResponse,
    WebRtcCrossNetworkManager, WebRtcSignalingClientConfig, WebRtcStartParams,
    should_initiate_pqc_rekey, signaling_websocket_url, turn_urls_with_override,
};
#[cfg(feature = "webrtc")]
use std::time::Duration;
#[cfg(feature = "webrtc")]
use url::Url;

const APP_ID: &str = "com.skybridge.compass.ubuntu";
const INCOMING_TRANSFER_DECISION_TIMEOUT_SECS: u64 = 60;
const MAX_QUEUED_INCOMING_TRANSFER_PROMPTS: usize = 32;
const MAX_QUEUED_INCOMING_TRANSFER_COMPLETIONS: usize = 64;
const MAX_PENDING_DASHBOARD_EVENTS: usize = 128;
#[cfg(feature = "webrtc")]
const MAX_WEBRTC_TERMINAL_FILE_RECEIPTS: usize = 128;
#[cfg(feature = "webrtc")]
const WEBRTC_TERMINAL_FILE_RECEIPT_TTL: std::time::Duration =
    std::time::Duration::from_secs(10 * 60);
#[cfg(all(feature = "webrtc", test))]
const WEBRTC_SESSION_CLEANUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(feature = "webrtc")]
const WEBRTC_ROUTER_TEARDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(23);
const WEBRTC_SUPERVISOR_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(24);
#[cfg(feature = "webrtc")]
const MAX_WEBRTC_PENDING_FILE_TRANSFERS: usize = 32;
#[cfg(feature = "webrtc")]
const MAX_WEBRTC_ENCODED_FILE_MESSAGE_BYTES: usize = 1024 * 1024;
#[cfg(feature = "webrtc")]
const MAX_WEBRTC_ROUTER_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
#[cfg(feature = "webrtc")]
const MAX_WEBRTC_ROUTER_QUEUE_ITEMS: usize = 4;
#[cfg(feature = "webrtc")]
const WEBRTC_HANDSHAKE_GRACE: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(feature = "webrtc")]
const MAX_WEBRTC_SESSION_CHILD_TASKS: usize = 64;
const MAX_ACTIVE_WEBRTC_SESSIONS: usize = 4;
const MAX_QUEUED_WEBRTC_SESSION_STARTS: usize = 4;
const APP_SERVICE_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const SERVICE_SUPERVISOR_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(25);
const RUNTIME_SERVICE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(30);
const MANAGED_SERVER_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
type AppServiceResult = Result<(), String>;
type AppServiceTask = tokio::task::JoinHandle<AppServiceResult>;

/// Owns the Tokio runtime and the exact top-level service supervisor task.
///
/// GTK callbacks may clone the runtime while the application is active, but
/// shutdown is coordinated here so `app.run()` returning cannot cancel the
/// service cleanup sequence by dropping the runtime first.
struct AppRuntimeOwner {
    runtime: Arc<tokio::runtime::Runtime>,
    settings: RuntimeSettings,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    service_task: Mutex<Option<AppServiceTask>>,
    activation_claimed: AtomicBool,
    startup_failed: AtomicBool,
}

impl AppRuntimeOwner {
    fn new(runtime: tokio::runtime::Runtime, settings: RuntimeSettings) -> Self {
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        Self {
            runtime: Arc::new(runtime),
            settings,
            shutdown_tx,
            service_task: Mutex::new(None),
            activation_claimed: AtomicBool::new(false),
            startup_failed: AtomicBool::new(false),
        }
    }

    fn try_claim_activation(&self) -> bool {
        self.activation_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn mark_startup_failed(&self) {
        self.startup_failed.store(true, Ordering::Release);
    }

    fn startup_failed(&self) -> bool {
        self.startup_failed.load(Ordering::Acquire)
    }

    fn runtime(&self) -> Arc<tokio::runtime::Runtime> {
        Arc::clone(&self.runtime)
    }

    fn settings(&self) -> RuntimeSettings {
        self.settings.clone()
    }

    fn subscribe_shutdown(&self) -> tokio::sync::watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    fn request_shutdown(&self) {
        self.shutdown_tx.send_replace(true);
    }

    fn register_service_task(&self, task: AppServiceTask) -> Result<(), AppServiceTask> {
        let Ok(mut slot) = self.service_task.lock() else {
            return Err(task);
        };
        if slot.is_some() {
            return Err(task);
        }
        *slot = Some(task);
        Ok(())
    }

    fn wait_for_service_shutdown(&self) -> Result<(), String> {
        self.request_shutdown();
        let mut task = self
            .service_task
            .lock()
            .map_err(|_| "application service-task registry was poisoned".to_string())?
            .take();
        let Some(mut task) = task.take() else {
            return Ok(());
        };
        self.runtime.block_on(async move {
            match tokio::time::timeout(APP_SERVICE_SHUTDOWN_TIMEOUT, &mut task).await {
                Ok(Ok(Ok(()))) => Ok(()),
                Ok(Ok(Err(error))) => Err(error),
                Ok(Err(error)) => Err(format!("application service supervisor failed: {error}")),
                Err(_) => {
                    task.abort();
                    match tokio::time::timeout(std::time::Duration::from_secs(2), &mut task).await {
                        Ok(Ok(Ok(()))) => Err(format!(
                            "application service supervisor exceeded its {} second shutdown deadline",
                            APP_SERVICE_SHUTDOWN_TIMEOUT.as_secs()
                        )),
                        Ok(Ok(Err(error))) => Err(format!(
                            "application service supervisor exceeded its {} second shutdown deadline; cleanup also failed: {error}",
                            APP_SERVICE_SHUTDOWN_TIMEOUT.as_secs()
                        )),
                        Ok(Err(error)) if error.is_cancelled() => Err(format!(
                            "application service supervisor exceeded its {} second shutdown deadline and was cancelled",
                            APP_SERVICE_SHUTDOWN_TIMEOUT.as_secs()
                        )),
                        Ok(Err(error)) => Err(format!(
                            "application service supervisor failed while aborting after timeout: {error}"
                        )),
                        Err(_) => Err(
                            "application service supervisor did not terminate after cancellation"
                                .to_string(),
                        ),
                    }
                }
            }
        })
    }
}

fn final_application_exit_code(
    ui_exit_code: glib::ExitCode,
    startup_failed: bool,
    service_shutdown_result: &Result<(), String>,
) -> glib::ExitCode {
    if startup_failed || service_shutdown_result.is_err() {
        glib::ExitCode::FAILURE
    } else {
        ui_exit_code
    }
}

fn should_minimize_window_to_tray(settings: &AppSettings, tray_available: bool) -> bool {
    settings.device.show_tray_icon && settings.device.minimize_to_tray && tray_available
}

#[derive(Clone)]
struct RuntimeSettings {
    state: Arc<RwLock<RuntimeSettingsState>>,
    diagnostics: tracing::Dispatch,
    log_filter: reload::Handle<LevelFilter, tracing_subscriber::Registry>,
    validation: tokio::sync::watch::Sender<Option<String>>,
}

struct RuntimeSettingsState {
    device_messages: Option<skybridge_core::p2p::device_text::DeviceMessages>,
    // Every revocation invalidates pending approvals as well as active audio.
    #[cfg(feature = "webrtc")]
    desktop_audio_revoked: tokio::sync::watch::Sender<()>,
    #[cfg(feature = "webrtc")]
    webrtc_screen_revoked: tokio::sync::watch::Sender<()>,
    last_valid: AppSettings,
    validation_error: Option<String>,
}

impl RuntimeSettings {
    fn log_level(settings: &AppSettings) -> LevelFilter {
        match settings.developer.effective_log_level() {
            LogLevel::Error => LevelFilter::ERROR,
            LogLevel::Warn => LevelFilter::WARN,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Trace => LevelFilter::TRACE,
        }
    }

    fn new(initial: AppSettings) -> Self {
        let (validation, _) = tokio::sync::watch::channel(None);
        let (layer, log_filter) = reload::Layer::new(Self::log_level(&initial));
        let diagnostics = tracing::Dispatch::new(
            tracing_subscriber::registry()
                .with(layer)
                .with(tracing_subscriber::fmt::layer()),
        );
        Self {
            diagnostics,
            log_filter,
            state: Arc::new(RwLock::new(RuntimeSettingsState {
                device_messages: None,
                #[cfg(feature = "webrtc")]
                desktop_audio_revoked: tokio::sync::watch::channel(()).0,
                #[cfg(feature = "webrtc")]
                webrtc_screen_revoked: tokio::sync::watch::channel(()).0,
                last_valid: initial,
                validation_error: None,
            })),
            validation,
        }
    }

    fn bind_messages(
        &self,
        messages: &skybridge_core::p2p::device_text::DeviceMessages,
    ) -> Result<(), String> {
        let mut state = self
            .state
            .write()
            .map_err(|_| "runtime settings state was poisoned")?;
        state.device_messages = Some(messages.clone());
        if state.validation_error.is_some() {
            messages.set_follow_policy(false, false);
        } else {
            device_follow::configure(messages, &state.last_valid);
        }
        Ok(())
    }

    fn require_current(&self) -> Result<AppSettings, String> {
        self.inspect_current(Clone::clone)
    }

    fn inspect_current<T>(&self, inspect: impl FnOnce(&AppSettings) -> T) -> Result<T, String> {
        let state = self
            .state
            .read()
            .map_err(|_| "runtime settings state was poisoned".to_string())?;
        if let Some(error) = &state.validation_error {
            return Err(format!("application settings are invalid: {error}"));
        }
        Ok(inspect(&state.last_valid))
    }

    #[cfg(feature = "webrtc")]
    fn webrtc_screen_permission(&self) -> Result<tokio::sync::watch::Receiver<()>, String> {
        let state = self
            .state
            .read()
            .map_err(|_| "runtime settings state was poisoned")?;
        if state.validation_error.is_some()
            || !state.last_valid.remote_desktop.allows_webrtc_screen()
        {
            return Err("WebRTC screen sharing requires screen and UDP permission".into());
        }
        Ok(state.webrtc_screen_revoked.subscribe())
    }

    #[cfg(feature = "webrtc")]
    fn desktop_audio_permission(
        &self,
    ) -> Result<
        (
            skybridge_core::media::AudioMode,
            tokio::sync::watch::Receiver<()>,
        ),
        String,
    > {
        let state = self
            .state
            .read()
            .map_err(|_| "runtime settings state was poisoned".to_string())?;
        if state.validation_error.is_some()
            || !cfg!(feature = "audio")
            || !state.last_valid.remote_desktop.allows_desktop_audio()
        {
            return Err(
                "enable remote desktop audio and UDP in settings before sharing sound".into(),
            );
        }
        Ok((
            state.last_valid.remote_desktop.audio_mode,
            state.desktop_audio_revoked.subscribe(),
        ))
    }

    #[cfg(feature = "webrtc")]
    fn require_webrtc_files(&self) -> Result<AppSettings, String> {
        let settings = self.require_current()?;
        if !settings.allows_webrtc_files() {
            return Err("file transfer is disabled in local settings".to_string());
        }
        Ok(settings)
    }

    fn last_valid(&self) -> Result<AppSettings, String> {
        self.state
            .read()
            .map(|state| state.last_valid.clone())
            .map_err(|_| "runtime settings state was poisoned".to_string())
    }

    fn publish_valid(&self, settings: AppSettings) -> Result<(), String> {
        let mut state = self
            .state
            .write()
            .map_err(|_| "runtime settings state was poisoned".to_string())?;
        // A confirmed UI change and a validated settings reload share this path.
        // Keep the previous level if a new profile could not be parsed or saved.
        let level = Self::log_level(&settings);
        if Self::log_level(&state.last_valid) != level {
            self.log_filter
                .reload(level)
                .map_err(|err| format!("could not update the desktop log filter: {err}"))?;
        }
        #[cfg(feature = "webrtc")]
        if !settings.remote_desktop.allows_desktop_audio() {
            state.desktop_audio_revoked.send_replace(());
        }
        #[cfg(feature = "webrtc")]
        if !settings.remote_desktop.allows_webrtc_screen() {
            state.webrtc_screen_revoked.send_replace(());
        }
        if let Some(messages) = &state.device_messages {
            device_follow::configure(messages, &settings);
        }
        state.last_valid = settings;
        state.validation_error = None;
        drop(state);
        self.validation.send_replace(None);
        Ok(())
    }

    fn publish_invalid(&self, error: &std::io::Error) -> Result<bool, String> {
        let message = error.to_string();
        let mut state = self
            .state
            .write()
            .map_err(|_| "runtime settings state was poisoned".to_string())?;
        let changed = state.validation_error.as_deref() != Some(message.as_str());
        #[cfg(feature = "webrtc")]
        state.desktop_audio_revoked.send_replace(());
        #[cfg(feature = "webrtc")]
        state.webrtc_screen_revoked.send_replace(());
        if let Some(messages) = &state.device_messages {
            messages.set_follow_policy(false, false);
        }
        state.validation_error = Some(message.clone());
        drop(state);
        if changed {
            self.validation.send_replace(Some(message));
        }
        Ok(changed)
    }

    fn subscribe_validation(&self) -> tokio::sync::watch::Receiver<Option<String>> {
        self.validation.subscribe()
    }
}

struct WebRtcServiceTask {
    key: String,
    future: futures::future::BoxFuture<'static, AppServiceResult>,
}

#[derive(Default)]
struct WebRtcServiceRegistry {
    active_keys: std::collections::HashSet<String>,
    task_keys: HashMap<tokio::task::Id, String>,
}

impl WebRtcServiceRegistry {
    fn try_reserve(&mut self, key: &str) -> bool {
        if self.active_keys.contains(key) || self.active_keys.len() >= MAX_ACTIVE_WEBRTC_SESSIONS {
            return false;
        }
        self.active_keys.insert(key.to_string());
        true
    }

    fn bind_task(&mut self, task_id: tokio::task::Id, key: String) {
        let previous = self.task_keys.insert(task_id, key);
        debug_assert!(
            previous.is_none(),
            "Tokio task IDs must be unique while active"
        );
    }

    fn release_task(&mut self, task_id: tokio::task::Id) {
        if let Some(key) = self.task_keys.remove(&task_id) {
            self.active_keys.remove(&key);
        }
    }
}

#[cfg(target_os = "linux")]
fn register_host_app_identity() {
    let app = gio::Application::builder()
        .application_id(APP_ID)
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    let _ = app.register(gio::Cancellable::NONE);
}

#[cfg(target_os = "linux")]
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|arg| arg == flag)
}

#[cfg(target_os = "linux")]
fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|window| window[0] == flag)
        .map(|window| window[1].as_str())
}

#[cfg(target_os = "linux")]
fn parse_u64_arg(args: &[String], flag: &str, default: u64) -> Result<u64, String> {
    match arg_value(args, flag) {
        Some(value) => value
            .parse::<u64>()
            .map_err(|err| format!("invalid value for {}: {}", flag, err)),
        None => Ok(default),
    }
}

#[cfg(target_os = "linux")]
fn parse_i32_arg(args: &[String], flag: &str) -> Result<Option<i32>, String> {
    match arg_value(args, flag) {
        Some(value) => value
            .parse::<i32>()
            .map(Some)
            .map_err(|err| format!("invalid value for {}: {}", flag, err)),
        None => Ok(None),
    }
}

#[cfg(target_os = "linux")]
fn frame_has_visible_pixels(frame: &skybridge_core::remote::CapturedFrame) -> bool {
    match frame.format {
        skybridge_core::remote::PixelFormat::Bgra8888
        | skybridge_core::remote::PixelFormat::Rgba8888 => frame
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|chunk| chunk[0] != 0 || chunk[1] != 0 || chunk[2] != 0),
        skybridge_core::remote::PixelFormat::Rgb888
        | skybridge_core::remote::PixelFormat::Bgr888 => {
            frame.data.as_chunks::<3>().0.iter().any(|chunk| {
                chunk.first().copied().unwrap_or_default() != 0
                    || chunk.get(1).copied().unwrap_or_default() != 0
                    || chunk.get(2).copied().unwrap_or_default() != 0
            })
        }
    }
}

#[cfg(target_os = "linux")]
struct PortalRuntimeValidationSummary {
    duration_secs: u64,
    frames: u64,
    non_black_frames: u64,
    max_gap_ms: u64,
    input_smoke_ran: bool,
    width: u32,
    height: u32,
}

#[cfg(target_os = "linux")]
fn merge_portal_validation_cleanup<T>(
    primary: Result<T, String>,
    capture_cleanup: Result<(), String>,
    portal_cleanup: Result<(), String>,
) -> Result<T, String> {
    let cleanup_error = match (capture_cleanup, portal_cleanup) {
        (Ok(()), Ok(())) => None,
        (Err(capture), Ok(())) => Some(format!("capture cleanup failed: {capture}")),
        (Ok(()), Err(portal)) => Some(format!("portal cleanup failed: {portal}")),
        (Err(capture), Err(portal)) => Some(format!(
            "capture cleanup failed: {capture}; portal cleanup failed: {portal}"
        )),
    };

    match (primary, cleanup_error) {
        (Ok(value), None) => Ok(value),
        (Ok(_), Some(cleanup)) => Err(format!("runtime validation cleanup failed: {cleanup}")),
        (Err(primary), None) => Err(primary),
        (Err(primary), Some(cleanup)) => Err(format!("{primary}; cleanup failed: {cleanup}")),
    }
}

#[cfg(target_os = "linux")]
async fn validate_runtime_portal_session(
    args: &[String],
) -> Result<PortalRuntimeValidationSummary, String> {
    use skybridge_core::remote::{
        CaptureConfig, KeyEvent, MouseButton, MouseEvent, ScreenCapturer, UnifiedInputHandler,
        keysym,
    };

    let duration_secs = parse_u64_arg(args, "--portal-validate-secs", 300)?;
    if duration_secs == 0 {
        return Err("--portal-validate-secs must be greater than zero".to_string());
    }
    let input_smoke = has_flag(args, "--portal-validate-input");
    let capture_cursor = !has_flag(args, "--portal-validate-hide-cursor");

    let snapshot = ensure_runtime_portal_session(capture_cursor)
        .await
        .map_err(|err| err.to_string())?;
    let mut capturer = None;
    let primary = async {
        capturer = Some(ScreenCapturer::new().map_err(|err| err.to_string())?);
        let active_capturer = capturer
            .as_mut()
            .ok_or_else(|| "screen capturer owner was not installed".to_string())?;
        active_capturer
            .initialize()
            .await
            .map_err(|err| err.to_string())?;

        let mut receiver = active_capturer
            .start(&CaptureConfig {
                target_fps: 60,
                capture_cursor,
                pixel_format: skybridge_core::remote::PixelFormat::Bgra8888,
                screen_id: Some(snapshot.stream.pipewire_node_id),
                ..CaptureConfig::default()
            })
            .await
            .map_err(|err| err.to_string())?;

        let center_x = parse_i32_arg(args, "--portal-pointer-x")?
            .unwrap_or((snapshot.stream.width / 2).try_into().unwrap_or(i32::MAX));
        let center_y = parse_i32_arg(args, "--portal-pointer-y")?
            .unwrap_or((snapshot.stream.height / 2).try_into().unwrap_or(i32::MAX));

        if input_smoke && !snapshot.input_allowed {
            return Err(
                "runtime portal session restored screen sharing but not remote interaction; rerun --portal-bootstrap and enable Allow Remote Interaction".to_string()
            );
        }

        if input_smoke {
            let mut input = UnifiedInputHandler::new().map_err(|err| err.to_string())?;
            input.initialize().await.map_err(|err| err.to_string())?;
            input
                .send_mouse(&MouseEvent::move_to(center_x, center_y))
                .await
                .map_err(|err| format!("pointer validation failed: {err}"))?;
            input
                .send_mouse(&MouseEvent::click(MouseButton::Left, center_x, center_y))
                .await
                .map_err(|err| format!("click validation failed: {err}"))?;
            input
                .send_key(&KeyEvent::key_down(keysym::ESCAPE, Default::default()))
                .await
                .map_err(|err| format!("keyboard key-down validation failed: {err}"))?;
            input
                .send_key(&KeyEvent::key_up(keysym::ESCAPE, Default::default()))
                .await
                .map_err(|err| format!("keyboard key-up validation failed: {err}"))?;
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(duration_secs);
        let mut frame_count = 0u64;
        let mut non_black_frames = 0u64;
        let mut max_gap_ms = 0u64;
        let mut last_frame_at: Option<std::time::Instant> = None;

        while std::time::Instant::now() < deadline {
            let frame =
                tokio::time::timeout(std::time::Duration::from_millis(750), receiver.recv())
                    .await
                    .map_err(|_| {
                        "capture stalled for more than 750ms while validating persistent output"
                            .to_string()
                    })?
                    .ok_or_else(|| "capture stream closed unexpectedly".to_string())?;

            let now = std::time::Instant::now();
            if let Some(last_frame_at) = last_frame_at {
                let gap_ms = now.duration_since(last_frame_at).as_millis() as u64;
                max_gap_ms = max_gap_ms.max(gap_ms);
                if gap_ms > 500 {
                    return Err(format!(
                        "frozen frame gap {gap_ms}ms exceeded the 500ms runtime validation limit"
                    ));
                }
            }
            last_frame_at = Some(now);
            frame_count += 1;
            if frame_has_visible_pixels(&frame) {
                non_black_frames += 1;
            }
        }

        if non_black_frames == 0 {
            return Err(
                "runtime validation completed without observing a non-black frame".to_string(),
            );
        }

        Ok(PortalRuntimeValidationSummary {
            duration_secs,
            frames: frame_count,
            non_black_frames,
            max_gap_ms,
            input_smoke_ran: input_smoke,
            width: snapshot.stream.width,
            height: snapshot.stream.height,
        })
    }
    .await;

    let capture_cleanup = match capturer.as_mut() {
        Some(capturer) => capturer.stop().await.map_err(|err| err.to_string()),
        None => Ok(()),
    };
    let portal_cleanup = close_runtime_portal_session()
        .await
        .map_err(|err| err.to_string());
    merge_portal_validation_cleanup(primary, capture_cleanup, portal_cleanup)
}

#[cfg(target_os = "linux")]
fn maybe_run_portal_command() -> Option<glib::ExitCode> {
    let args: Vec<String> = std::env::args().collect();
    let bootstrap = has_flag(&args, "--portal-bootstrap");
    let validate_runtime = has_flag(&args, "--portal-validate-runtime");
    if !bootstrap && !validate_runtime {
        return None;
    }

    register_host_app_identity();

    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("portal bootstrap runtime init failed: {err}");
            return Some(glib::ExitCode::FAILURE);
        }
    };

    if bootstrap {
        match runtime.block_on(async { bootstrap_portal_session(true).await }) {
            Ok(snapshot) => {
                println!(
                    "portal-bootstrap ok state={:?} node={} size={}x{} restore_token_present={} pipewire_fd_valid={} input_allowed={}",
                    snapshot.state,
                    snapshot.stream.pipewire_node_id,
                    snapshot.stream.width,
                    snapshot.stream.height,
                    snapshot.restore_token_present,
                    snapshot.pipewire_fd_valid,
                    snapshot.input_allowed,
                );
                Some(glib::ExitCode::SUCCESS)
            }
            Err(err) => {
                eprintln!("portal-bootstrap failed: {err}");
                Some(glib::ExitCode::FAILURE)
            }
        }
    } else {
        match runtime.block_on(async { validate_runtime_portal_session(&args).await }) {
            Ok(summary) => {
                println!(
                    "portal-runtime-validation ok duration={}s frames={} non_black_frames={} max_gap_ms={} input_smoke_ran={} size={}x{}",
                    summary.duration_secs,
                    summary.frames,
                    summary.non_black_frames,
                    summary.max_gap_ms,
                    summary.input_smoke_ran,
                    summary.width,
                    summary.height,
                );
                Some(glib::ExitCode::SUCCESS)
            }
            Err(err) => {
                eprintln!("portal-runtime-validation failed: {err}");
                Some(glib::ExitCode::FAILURE)
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn maybe_run_portal_command() -> Option<glib::ExitCode> {
    None
}

fn init_app_icon_theme() {
    gtk::Window::set_default_icon_name(APP_ID);

    let Some(display) = gdk::Display::default() else {
        return;
    };

    let icon_theme = gtk::IconTheme::for_display(&display);
    let local_icon_search_paths = [
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../packaging/linux/hicolor/scalable/apps"),
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../packaging/linux/hicolor/48x48/apps"),
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../packaging/linux/hicolor/512x512/apps"),
    ];

    for local_icon_search_path in local_icon_search_paths {
        if local_icon_search_path.is_dir() {
            icon_theme.add_search_path(local_icon_search_path);
        }
    }
}

#[cfg(feature = "webrtc")]
fn signaling_server_base_url(settings: &AppSettings) -> Result<String, String> {
    let configured = settings
        .network
        .webrtc_signaling_server_url
        .trim()
        .to_string();
    if !configured.is_empty() {
        return Ok(configured);
    }

    let mut url = Url::parse(settings.network.webrtc_signaling_url.trim())
        .map_err(|err| format!("Invalid WebSocket URL: {}", err))?;
    let scheme = match url.scheme() {
        "wss" => "https",
        "ws" => "http",
        "https" => "https",
        "http" => "http",
        other => return Err(format!("Unsupported signaling scheme: {}", other)),
    };
    url.set_scheme(scheme)
        .map_err(|_| "Invalid signaling server scheme".to_string())?;
    url.set_path("");
    url.set_query(None);
    url.set_fragment(None);
    let base = if url.path().is_empty() {
        url.to_string()
    } else {
        url[..url::Position::AfterPath]
            .trim_end_matches('/')
            .to_string()
    };
    Ok(base.trim_end_matches('/').to_string())
}

#[cfg(feature = "webrtc")]
#[derive(Clone, Default)]
struct LocalPeerPresentation {
    account_display_name: Option<String>,
    nebula_id: Option<String>,
    device_name: Option<String>,
}

#[cfg(feature = "webrtc")]
impl LocalPeerPresentation {
    fn label(value: Option<&str>) -> Result<Option<String>, String> {
        let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        if value.len() > 256 || value.chars().any(char::is_control) {
            return Err("local account presentation contains an invalid label".into());
        }
        Ok(Some(value.to_owned()))
    }
}

#[cfg(feature = "webrtc")]
struct LocalSignalingAuthentication {
    bearer_token: Option<String>,
    tenant_id: Option<String>,
    presentation: LocalPeerPresentation,
}

#[cfg(feature = "webrtc")]
impl LocalSignalingAuthentication {
    fn from_session(session: Option<&AuthSession>) -> Result<Self, String> {
        Ok(match session {
            Some(session) => Self {
                bearer_token: Some(session.token.access_token().to_string()),
                tenant_id: Some(session.user.user_id.clone()),
                presentation: LocalPeerPresentation {
                    account_display_name: LocalPeerPresentation::label(
                        session.user.display_name.as_deref(),
                    )?,
                    nebula_id: LocalPeerPresentation::label(
                        session
                            .user
                            .nebula_id
                            .as_ref()
                            .map(|id| id.formatted.as_str()),
                    )?,
                    device_name: None,
                },
            },
            None => Self {
                bearer_token: None,
                tenant_id: None,
                presentation: LocalPeerPresentation::default(),
            },
        })
    }
}

#[cfg(feature = "webrtc")]
async fn signaling_control_client(
    auth: &tokio::sync::Mutex<AuthenticationService>,
    settings: &AppSettings,
    version_info: &SignalingVersionInfo,
) -> Result<(SignalingControlClient, LocalPeerPresentation), String> {
    let base_url = signaling_server_base_url(settings)?;
    let LocalSignalingAuthentication {
        bearer_token,
        tenant_id,
        mut presentation,
    } = signaling_user_auth_context(auth).await?;
    presentation.device_name = LocalPeerPresentation::label(Some(&settings.device.name))?;
    info!(
        account_present = presentation.account_display_name.is_some(),
        nebula_present = presentation.nebula_id.is_some(),
        device_present = presentation.device_name.is_some(),
        "Prepared authenticated peer notice metadata"
    );
    let client = SignalingControlClient::new(
        base_url,
        Some(settings.network.webrtc_client_api_key.clone()),
        version_info.clone(),
    )
    .map_err(|error| error.to_string())?
    .with_user_auth(bearer_token, tenant_id)
    .map_err(|error| error.to_string())?;
    Ok((client, presentation))
}

#[cfg(feature = "webrtc")]
async fn signaling_user_auth_context(
    auth: &tokio::sync::Mutex<AuthenticationService>,
) -> Result<LocalSignalingAuthentication, String> {
    if let Some(environment) = SignalingUserAuthContext::from_environment()
        .map_err(|error| format!("invalid signaling authentication environment: {error}"))?
    {
        let (bearer_token, tenant_id) = environment.into_parts();
        // An explicitly supplied credential has no corresponding verified local
        // profile here. Never attach a different persisted account's labels.
        return Ok(LocalSignalingAuthentication {
            bearer_token: Some(bearer_token),
            tenant_id: Some(tenant_id),
            presentation: LocalPeerPresentation::default(),
        });
    }

    // Host, join, login and logout share one authority. A concurrent invitation
    // must observe the rotated credential after the first refresh completes.
    let mut auth = auth.lock().await;
    let persisted = auth
        .restore_session()
        .await
        .map_err(|error| format!("stored authentication context could not be restored: {error}"))?;
    LocalSignalingAuthentication::from_session(persisted)
}

#[cfg(feature = "webrtc")]
fn local_protocol_identity_binding(
    identity: &LocalIdentity,
    algorithm: SignatureAlgorithm,
) -> Result<ProtocolIdentityBinding, String> {
    let public_key = identity
        .signing_public_key(algorithm)
        .ok_or_else(|| "Missing local protocol signing public key".to_string())?;
    ProtocolIdentityBinding::new(identity.device_id().to_string(), algorithm, public_key)
        .map_err(|error| error.to_string())
}

#[cfg(feature = "webrtc")]
fn finalize_turn_credentials(
    server: &[String],
    issued: (&str, &str),
    settings: &AppSettings,
    relay_only: bool,
) -> Result<(Vec<String>, String, String), String> {
    let address = settings.network.webrtc_turn_url.trim();
    let username = settings.network.webrtc_turn_username.trim();
    let password = settings.network.webrtc_turn_password.trim();
    let urls = turn_urls_with_override(server, address).map_err(|e| e.to_string())?;
    // A local account belongs to its configured endpoint. A temporary service
    // grant may only be used on the endpoints returned with that grant.
    if !username.is_empty() || !password.is_empty() {
        if address.is_empty() || username.is_empty() || password.is_empty() {
            return Err("A custom TURN account requires a server, username and password".into());
        }
        return Ok((urls, username.into(), password.into()));
    }
    if !address.is_empty() && !server.iter().any(|uri| uri.trim() == address) {
        return Err("A different TURN server needs its own account".into());
    }
    if urls.is_empty() {
        if relay_only {
            return Err("relay-only WebRTC requires a supported TURN endpoint".into());
        }
        return Ok((Vec::new(), String::new(), String::new()));
    }
    let (username, password) = (issued.0.trim(), issued.1.trim());
    if username.is_empty() || password.is_empty() {
        return Err("TURN endpoints require a complete credential grant".into());
    }
    Ok((urls, username.into(), password.into()))
}

#[cfg(feature = "webrtc")]
fn turn_credentials_may_fallback(error: &SignalingControlError) -> bool {
    matches!(
        error,
        SignalingControlError::ConnectTimedOut
            | SignalingControlError::RequestTimedOut
            | SignalingControlError::TransportFailed { .. }
            | SignalingControlError::ResponseReadFailed { .. }
            | SignalingControlError::ServerRejected {
                status: 502..=504,
                ..
            }
    )
}

#[cfg(feature = "webrtc")]
async fn dynamic_ice_config(
    settings: &AppSettings,
    control: &SignalingControlClient,
    device_id: &str,
    turn_admission_token: Option<&str>,
) -> Result<IceConfig, String> {
    let dynamic = control
        .fetch_turn_credentials(turn_admission_token, Some(device_id))
        .await;

    let relay_only = settings.deployment.relay_only_webrtc || settings.is_cloud_terminal();
    let (turn_urls, turn_username, turn_password) = match dynamic {
        Ok(TurnCredentialResponse {
            username,
            password,
            uris,
            ..
        }) => finalize_turn_credentials(&uris, (&username, &password), settings, relay_only)?,
        Err(err) => {
            if !turn_credentials_may_fallback(&err) {
                return Err(format!("TURN credential request failed: {err}"));
            }
            let credentials = finalize_turn_credentials(&[], ("", ""), settings, relay_only)?;
            tracing::warn!(
                "TURN credential service is temporarily unavailable; applying the explicit override/direct-candidate policy"
            );
            credentials
        }
    };
    tracing::info!(
        count = turn_urls.len(),
        relay_only,
        "Selected WebRTC relay endpoints"
    );
    Ok(IceConfig {
        stun_url: settings.network.webrtc_stun_url.clone(),
        turn_urls,
        turn_username,
        turn_password,
        relay_only,
    })
}

#[cfg(feature = "webrtc")]
mod account_devices;
mod advanced_remote;
#[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
mod audio_reception;
mod autostart_linux;
mod desktop_data;
mod desktop_palette;
mod desktop_pointer;
mod desktop_preferences;
mod desktop_weather;
mod monitor_actions;
mod network_log;
mod pairing_code;
mod performance_hud;
mod sharing_display;
mod sidebar_menu;
mod transfer_activity;
mod transfer_history;
mod tray;
mod ui_capture;
mod usb_connections;
mod usb_inventory;

/// Authentication events for UI updates
enum AuthUiEvent {
    LoggedIn(Box<AuthSession>),
    PendingVerification(String),
    Info(String),
    Error(String),
}

enum DashboardUiEvent {
    DiscoveryState {
        enabled: bool,
    },
    ConnectionStatus(ConnectionUpdate),
    #[cfg(feature = "webrtc")]
    QrInvitation {
        owner: String,
        link: Option<String>,
        expires: tokio::time::Instant,
    },
    #[cfg(feature = "webrtc")]
    CrossNetworkCode {
        owner: String,
        code: String,
        opened_at: tokio::time::Instant,
        active: bool,
    },
    #[cfg(feature = "webrtc")]
    CrossNetworkPeerHint {
        code: String,
        peer_id: Option<String>,
        peer_fingerprint: Option<String>,
    },
    #[cfg(feature = "webrtc")]
    CrossNetworkRoomStatus {
        code: String,
        status: String,
    },
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum DashboardEventKey {
    DiscoveryState,
    #[cfg(feature = "webrtc")]
    CrossNetworkCode(String),
    #[cfg(feature = "webrtc")]
    QrInvitation(String),
    #[cfg(feature = "webrtc")]
    CrossNetworkPeerHint(String),
    #[cfg(feature = "webrtc")]
    CrossNetworkRoomStatus(String),
    Connection(String),
}

impl DashboardEventKey {
    fn for_event(event: &DashboardUiEvent) -> Self {
        match event {
            DashboardUiEvent::DiscoveryState { .. } => Self::DiscoveryState,
            DashboardUiEvent::ConnectionStatus(update) => Self::Connection(
                update
                    .connection_id
                    .clone()
                    .unwrap_or_else(|| "application".to_string()),
            ),
            #[cfg(feature = "webrtc")]
            DashboardUiEvent::QrInvitation { owner, .. } => Self::QrInvitation(owner.clone()),
            #[cfg(feature = "webrtc")]
            DashboardUiEvent::CrossNetworkCode { owner, .. } => {
                Self::CrossNetworkCode(owner.clone())
            }
            #[cfg(feature = "webrtc")]
            DashboardUiEvent::CrossNetworkPeerHint { code, .. } => {
                Self::CrossNetworkPeerHint(code.clone())
            }
            #[cfg(feature = "webrtc")]
            DashboardUiEvent::CrossNetworkRoomStatus { code, .. } => {
                Self::CrossNetworkRoomStatus(code.clone())
            }
        }
    }
}

struct DashboardUiSender {
    pending: Arc<Mutex<BTreeMap<DashboardEventKey, DashboardUiEvent>>>,
    published_connections: Arc<Mutex<BTreeSet<DashboardEventKey>>>,
    changed: tokio::sync::watch::Sender<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DashboardUiSendError {
    ReceiverClosed,
    MailboxPoisoned,
    LifecycleUnavailable,
    LifecyclePoisoned,
    UniqueKeyLimit,
}

impl Clone for DashboardUiSender {
    fn clone(&self) -> Self {
        Self {
            pending: Arc::clone(&self.pending),
            published_connections: Arc::clone(&self.published_connections),
            changed: self.changed.clone(),
        }
    }
}

impl DashboardUiSender {
    fn try_send(&self, event: DashboardUiEvent) -> Result<(), DashboardUiSendError> {
        if self.changed.receiver_count() == 0 {
            tracing::error!("dashboard UI receiver is closed; rejecting UI event");
            return Err(DashboardUiSendError::ReceiverClosed);
        }
        let key = DashboardEventKey::for_event(&event);
        let mut pending = match self.pending.lock() {
            Ok(pending) => pending,
            Err(_) => {
                tracing::error!("dashboard mailbox lock was poisoned; rejecting UI event");
                return Err(DashboardUiSendError::MailboxPoisoned);
            }
        };
        let published_connections = self.published_connections.lock().map_err(|_| {
            tracing::error!("dashboard published-connection registry was poisoned");
            DashboardUiSendError::MailboxPoisoned
        })?;
        if matches!(key, DashboardEventKey::Connection(_))
            && !dashboard_event_is_terminal(&event)
            && !pending.contains_key(&key)
            && !published_connections.contains(&key)
        {
            let reserved = pending
                .keys()
                .filter(|pending_key| {
                    matches!(pending_key, DashboardEventKey::Connection(_))
                        && !published_connections.contains(*pending_key)
                })
                .count();
            if published_connections.len() + reserved >= MAX_PENDING_DASHBOARD_EVENTS {
                tracing::error!(
                    maximum = MAX_PENDING_DASHBOARD_EVENTS,
                    "dashboard reached its bounded published-connection limit"
                );
                return Err(DashboardUiSendError::UniqueKeyLimit);
            }
        }
        if !pending.contains_key(&key) && pending.len() >= MAX_PENDING_DASHBOARD_EVENTS {
            if dashboard_event_is_terminal(&event) {
                let evicted = pending
                    .iter()
                    .find_map(|(pending_key, pending_event)| {
                        dashboard_event_is_evictable_progress(pending_event)
                            .then(|| pending_key.clone())
                    })
                    .or_else(|| {
                        pending.iter().find_map(|(pending_key, pending_event)| {
                            (dashboard_event_is_terminal(pending_event)
                                && matches!(pending_key, DashboardEventKey::Connection(_))
                                && !published_connections.contains(pending_key))
                            .then(|| pending_key.clone())
                        })
                    });
                if let Some(evicted) = evicted {
                    pending.remove(&evicted);
                } else if matches!(key, DashboardEventKey::Connection(_))
                    && !published_connections.contains(&key)
                {
                    tracing::debug!(
                        "dropping an unseen terminal dashboard update after bounded coalescing"
                    );
                    return Ok(());
                } else {
                    tracing::error!(
                        maximum = MAX_PENDING_DASHBOARD_EVENTS,
                        "dashboard mailbox has no progress event available for terminal preemption"
                    );
                    return Err(DashboardUiSendError::UniqueKeyLimit);
                }
            } else {
                tracing::error!(
                    maximum = MAX_PENDING_DASHBOARD_EVENTS,
                    "dashboard mailbox reached its unique-key limit; rejecting progress event"
                );
                return Err(DashboardUiSendError::UniqueKeyLimit);
            }
        }
        pending.insert(key, event);
        drop(published_connections);
        drop(pending);
        self.changed.send_replace(());
        Ok(())
    }
}

fn dashboard_event_is_terminal(event: &DashboardUiEvent) -> bool {
    if matches!(
        event,
        DashboardUiEvent::ConnectionStatus(update) if update.phase.is_terminal()
    ) {
        return true;
    }
    #[cfg(feature = "webrtc")]
    if matches!(
        event,
        DashboardUiEvent::CrossNetworkCode { active: false, .. }
            | DashboardUiEvent::QrInvitation { link: None, .. }
    ) {
        return true;
    }
    false
}

fn dashboard_event_is_evictable_progress(event: &DashboardUiEvent) -> bool {
    match event {
        DashboardUiEvent::DiscoveryState { .. } => true,
        DashboardUiEvent::ConnectionStatus(update) => !update.phase.is_terminal(),
        #[cfg(feature = "webrtc")]
        DashboardUiEvent::CrossNetworkPeerHint { .. }
        | DashboardUiEvent::CrossNetworkRoomStatus { .. } => true,
        #[cfg(feature = "webrtc")]
        DashboardUiEvent::CrossNetworkCode { active, .. } => *active,
        #[cfg(feature = "webrtc")]
        DashboardUiEvent::QrInvitation { link, .. } => link.is_some(),
    }
}

#[cfg(feature = "webrtc")]
#[derive(Default)]
struct ConnectionCodeDisplay {
    newest: Option<tokio::time::Instant>,
    owner: Option<String>,
    code: Option<String>,
}

#[cfg(feature = "webrtc")]
impl ConnectionCodeDisplay {
    fn update(
        &mut self,
        owner: String,
        code: String,
        opened_at: tokio::time::Instant,
        active: bool,
    ) -> bool {
        if active {
            if self.newest.is_some_and(|newest| opened_at < newest) {
                return false;
            }
            self.newest = Some(opened_at);
            self.owner = Some(owner);
            self.code = Some(code);
            true
        } else if self.owner.as_deref() == Some(owner.as_str()) {
            self.owner = None;
            self.code = None;
            true
        } else {
            false
        }
    }
}

#[cfg(feature = "webrtc")]
struct QrDisplayOwner(String, DashboardUiSender);
#[cfg(feature = "webrtc")]
impl Drop for QrDisplayOwner {
    fn drop(&mut self) {
        if self
            .1
            .try_send(DashboardUiEvent::QrInvitation {
                owner: self.0.clone(),
                link: None,
                expires: tokio::time::Instant::now(),
            })
            .is_err()
        {
            tracing::debug!("QR display owner already stopped");
        }
    }
}
#[cfg(feature = "webrtc")]
struct ConnectionCodeDisplayOwner {
    owner: String,
    code: String,
    opened_at: tokio::time::Instant,
    dashboard: DashboardUiSender,
}

#[cfg(feature = "webrtc")]
impl ConnectionCodeDisplayOwner {
    fn publish(owner: String, code: String, dashboard: DashboardUiSender) -> Result<Self, String> {
        let opened_at = tokio::time::Instant::now();
        dashboard
            .try_send(DashboardUiEvent::CrossNetworkCode {
                owner: owner.clone(),
                code: code.clone(),
                opened_at,
                active: true,
            })
            .map_err(|error| format!("connection-code display rejected its owner: {error:?}"))?;
        Ok(Self {
            owner,
            code,
            opened_at,
            dashboard,
        })
    }
}

#[cfg(feature = "webrtc")]
impl Drop for ConnectionCodeDisplayOwner {
    fn drop(&mut self) {
        if let Err(error) = self.dashboard.try_send(DashboardUiEvent::CrossNetworkCode {
            owner: self.owner.clone(),
            code: self.code.clone(),
            opened_at: self.opened_at,
            active: false,
        }) {
            tracing::warn!(
                ?error,
                "connection-code owner ended but its display could not be cleared"
            );
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpConnectionUiPhase {
    Handshaking,
    Connected,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpRemoteViewApproval {
    Unknown,
    Pending,
    Approved,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpRemoteViewAction {
    StartDecoder,
    RequestApproval,
    Wait,
    Denied,
}

struct TcpMediaSessionState<KeyMaterial> {
    approval: TcpRemoteViewApproval,
    latest_session_keys: Option<KeyMaterial>,
    decoder_active: bool,
    revoked: bool,
    closed: bool,
}

enum TcpMediaRekeyAction<KeyMaterial> {
    Disabled,
    Stored,
    Install,
    Forward(KeyMaterial),
}

fn finish_tcp_remote_view_approval<KeyMaterial>(
    media: &mut TcpMediaSessionState<KeyMaterial>,
    approved: bool,
) {
    media.approval = if approved && !media.closed && !media.revoked {
        TcpRemoteViewApproval::Approved
    } else {
        TcpRemoteViewApproval::Denied
    };
}

fn revoke_tcp_remote_view<KeyMaterial>(media: &mut TcpMediaSessionState<KeyMaterial>) {
    media.approval = TcpRemoteViewApproval::Denied;
    media.latest_session_keys = None;
    media.decoder_active = false;
    media.revoked = true;
}

fn install_approved_tcp_decoder<KeyMaterial: Clone>(
    media: &mut TcpMediaSessionState<KeyMaterial>,
    install: impl FnOnce(KeyMaterial) -> Result<bool, String>,
) -> Result<bool, String> {
    if media.closed || media.revoked || media.approval != TcpRemoteViewApproval::Approved {
        return Ok(false);
    }
    if media.decoder_active {
        return Ok(false);
    }
    let session_keys = media
        .latest_session_keys
        .clone()
        .ok_or_else(|| "TCP media keys are unavailable after approval".to_string())?;
    let installed = install(session_keys)?;
    media.decoder_active = true;
    Ok(installed)
}

fn prepare_tcp_media_rekey<KeyMaterial: Clone>(
    media: &mut TcpMediaSessionState<KeyMaterial>,
    session_keys: KeyMaterial,
) -> Result<TcpMediaRekeyAction<KeyMaterial>, String> {
    if media.closed {
        return Err("TCP connection became terminal before media rekey".to_string());
    }
    if media.revoked {
        return Ok(TcpMediaRekeyAction::Disabled);
    }
    media.latest_session_keys = Some(session_keys.clone());
    Ok(if media.decoder_active {
        TcpMediaRekeyAction::Forward(session_keys)
    } else if media.approval == TcpRemoteViewApproval::Approved {
        TcpMediaRekeyAction::Install
    } else {
        TcpMediaRekeyAction::Stored
    })
}

struct TcpConnectionLifecycle {
    connection_id: String,
    phase: Mutex<TcpConnectionUiPhase>,
    media: Mutex<TcpMediaSessionState<skybridge_core::p2p::SessionKeys>>,
    terminal: tokio::sync::watch::Sender<bool>,
}

impl TcpConnectionLifecycle {
    fn new(connection_id: String) -> Self {
        let (terminal, _terminal_rx) = tokio::sync::watch::channel(false);
        Self {
            connection_id,
            phase: Mutex::new(TcpConnectionUiPhase::Handshaking),
            media: Mutex::new(TcpMediaSessionState {
                approval: TcpRemoteViewApproval::Unknown,
                latest_session_keys: None,
                decoder_active: false,
                revoked: false,
                closed: false,
            }),
            terminal,
        }
    }

    fn submit(
        &self,
        dashboard_tx: &DashboardUiSender,
        update: ConnectionUpdate,
    ) -> Result<bool, DashboardUiSendError> {
        if update.connection_id.as_deref() != Some(self.connection_id.as_str()) {
            tracing::error!(
                expected_connection_id = %self.connection_id,
                "TCP lifecycle rejected an update from a different connection owner"
            );
            return Ok(false);
        }

        if update.phase.is_terminal() {
            if !self.terminalize() {
                return Ok(false);
            }
            dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(update))?;
            return Ok(true);
        }

        let mut current = self.phase.lock().map_err(|_| {
            tracing::error!(
                connection_id = %self.connection_id,
                "TCP UI lifecycle state was poisoned"
            );
            DashboardUiSendError::LifecyclePoisoned
        })?;
        let next = match update.phase {
            ConnectionPhase::Failed | ConnectionPhase::Disconnected => return Ok(false),
            ConnectionPhase::Connected => TcpConnectionUiPhase::Connected,
            ConnectionPhase::Handshaking => TcpConnectionUiPhase::Handshaking,
            ConnectionPhase::Discovering | ConnectionPhase::Connecting => {
                tracing::error!(
                    connection_id = %self.connection_id,
                    phase = ?update.phase,
                    "TCP lifecycle rejected an invalid post-registration phase"
                );
                return Ok(false);
            }
        };
        let allowed = !matches!(
            (*current, next),
            (TcpConnectionUiPhase::Terminal, _)
                | (
                    TcpConnectionUiPhase::Connected,
                    TcpConnectionUiPhase::Handshaking
                )
        );
        if !allowed {
            return Ok(false);
        }

        let previous = *current;
        *current = next;
        match dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(update)) {
            Ok(()) => Ok(true),
            Err(error) => {
                *current = previous;
                Err(error)
            }
        }
    }

    fn terminalize(&self) -> bool {
        let mut phase = match self.phase.lock() {
            Ok(phase) => phase,
            Err(poisoned) => {
                tracing::error!(
                    connection_id = %self.connection_id,
                    "TCP lifecycle phase was poisoned; terminal teardown recovered its state"
                );
                poisoned.into_inner()
            }
        };
        let newly_terminal = *phase != TcpConnectionUiPhase::Terminal;
        *phase = TcpConnectionUiPhase::Terminal;
        drop(phase);

        let mut media = match self.media.lock() {
            Ok(media) => media,
            Err(poisoned) => {
                tracing::error!(
                    connection_id = %self.connection_id,
                    "TCP media lifecycle was poisoned; terminal teardown recovered its state"
                );
                poisoned.into_inner()
            }
        };
        revoke_tcp_remote_view(&mut media);
        media.closed = true;
        drop(media);
        self.terminal.send_replace(true);
        newly_terminal
    }

    fn is_terminal(&self) -> bool {
        self.phase
            .lock()
            .map_or(true, |phase| *phase == TcpConnectionUiPhase::Terminal)
    }

    fn subscribe_terminal(&self) -> tokio::sync::watch::Receiver<bool> {
        self.terminal.subscribe()
    }

    fn prepare_remote_view(
        &self,
        session_keys: skybridge_core::p2p::SessionKeys,
        require_confirmation: bool,
    ) -> Result<TcpRemoteViewAction, String> {
        let mut media = self
            .media
            .lock()
            .map_err(|_| "TCP media lifecycle state was poisoned".to_string())?;
        if media.closed || media.revoked {
            return Ok(TcpRemoteViewAction::Denied);
        }
        media.latest_session_keys = Some(session_keys);
        if !require_confirmation {
            media.approval = TcpRemoteViewApproval::Approved;
            return Ok(TcpRemoteViewAction::StartDecoder);
        }
        Ok(match media.approval {
            TcpRemoteViewApproval::Unknown => {
                media.approval = TcpRemoteViewApproval::Pending;
                TcpRemoteViewAction::RequestApproval
            }
            TcpRemoteViewApproval::Pending => TcpRemoteViewAction::Wait,
            TcpRemoteViewApproval::Approved => TcpRemoteViewAction::StartDecoder,
            TcpRemoteViewApproval::Denied => TcpRemoteViewAction::Denied,
        })
    }

    fn finish_remote_view_approval(&self, approved: bool) -> Result<(), String> {
        let mut media = self
            .media
            .lock()
            .map_err(|_| "TCP media lifecycle state was poisoned".to_string())?;
        finish_tcp_remote_view_approval(&mut media, approved);
        Ok(())
    }

    fn install_approved_decoder(
        &self,
        install: impl FnOnce(skybridge_core::p2p::SessionKeys) -> Result<bool, String>,
    ) -> Result<bool, String> {
        let mut media = self
            .media
            .lock()
            .map_err(|_| "TCP media lifecycle state was poisoned".to_string())?;
        install_approved_tcp_decoder(&mut media, install)
    }

    fn prepare_media_rekey(
        &self,
        session_keys: skybridge_core::p2p::SessionKeys,
    ) -> Result<TcpMediaRekeyAction<skybridge_core::p2p::SessionKeys>, String> {
        let mut media = self
            .media
            .lock()
            .map_err(|_| "TCP media lifecycle state was poisoned".to_string())?;
        prepare_tcp_media_rekey(&mut media, session_keys)
    }

    fn mark_decoder_inactive(&self) -> Result<(), String> {
        let mut media = self
            .media
            .lock()
            .map_err(|_| "TCP media lifecycle state was poisoned".to_string())?;
        media.decoder_active = false;
        Ok(())
    }

    fn revoke_remote_view_for_teardown(&self) -> bool {
        let (mut media, poisoned) = match self.media.lock() {
            Ok(media) => (media, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        };
        revoke_tcp_remote_view(&mut media);
        poisoned
    }
}

type TcpConnectionLifecycles = Arc<Mutex<HashMap<String, Arc<TcpConnectionLifecycle>>>>;

fn registered_tcp_connection_lifecycle(
    lifecycles: &TcpConnectionLifecycles,
    connection_id: &str,
) -> Result<Arc<TcpConnectionLifecycle>, DashboardUiSendError> {
    lifecycles
        .lock()
        .map_err(|_| DashboardUiSendError::LifecyclePoisoned)?
        .get(connection_id)
        .cloned()
        .ok_or(DashboardUiSendError::LifecycleUnavailable)
}

fn submit_tcp_terminal_update(
    lifecycles: &TcpConnectionLifecycles,
    dashboard_tx: &DashboardUiSender,
    update: ConnectionUpdate,
) -> Result<bool, DashboardUiSendError> {
    let Some(connection_id) = update.connection_id.clone() else {
        tracing::error!("TCP terminal update is missing its exact connection owner");
        return Err(DashboardUiSendError::LifecycleUnavailable);
    };
    let lifecycle = match lifecycles.lock() {
        Ok(registered) => registered.get(&connection_id).cloned(),
        Err(poisoned) => {
            tracing::error!(
                connection_id = %connection_id,
                "TCP lifecycle registry was poisoned during terminal teardown"
            );
            poisoned.into_inner().get(&connection_id).cloned()
        }
    }
    .ok_or(DashboardUiSendError::LifecycleUnavailable)?;

    let submitted = lifecycle.submit(dashboard_tx, update);
    let mut registered = match lifecycles.lock() {
        Ok(registered) => registered,
        Err(poisoned) => {
            tracing::error!(
                connection_id = %connection_id,
                "TCP lifecycle registry remained poisoned while removing its terminal owner"
            );
            poisoned.into_inner()
        }
    };
    if registered
        .get(&connection_id)
        .is_some_and(|current| Arc::ptr_eq(current, &lifecycle))
    {
        registered.remove(&connection_id);
    }
    submitted
}

fn invalidate_tcp_remote_view_sessions(
    lifecycles: &TcpConnectionLifecycles,
) -> Result<usize, String> {
    let (lifecycles, registry_poisoned) = match lifecycles.lock() {
        Ok(lifecycles) => (lifecycles.values().cloned().collect::<Vec<_>>(), false),
        Err(poisoned) => (
            poisoned.into_inner().values().cloned().collect::<Vec<_>>(),
            true,
        ),
    };
    let mut invalidated = 0;
    let mut poisoned_media = 0;
    for lifecycle in lifecycles {
        if lifecycle.revoke_remote_view_for_teardown() {
            poisoned_media += 1;
        }
        invalidated += 1;
    }
    if registry_poisoned || poisoned_media > 0 {
        Err(format!(
            "revoked {invalidated} TCP media session(s) while recovering a poisoned lifecycle registry: {registry_poisoned}; poisoned media owners recovered: {poisoned_media}"
        ))
    } else {
        Ok(invalidated)
    }
}

struct DashboardUiReceiver {
    pending: Arc<Mutex<BTreeMap<DashboardEventKey, DashboardUiEvent>>>,
    published_connections: Arc<Mutex<BTreeSet<DashboardEventKey>>>,
    changed: tokio::sync::watch::Receiver<()>,
}

impl DashboardUiReceiver {
    fn drain(&self) -> Option<Vec<DashboardUiEvent>> {
        let mut pending = match self.pending.lock() {
            Ok(pending) => pending,
            Err(_) => {
                tracing::error!("dashboard mailbox lock was poisoned; stopping UI updates");
                return None;
            }
        };
        let drained = std::mem::take(&mut *pending);
        let mut published = match self.published_connections.lock() {
            Ok(published) => published,
            Err(_) => {
                tracing::error!(
                    "dashboard published-connection registry was poisoned; stopping UI updates"
                );
                return None;
            }
        };
        for (key, event) in &drained {
            if !matches!(key, DashboardEventKey::Connection(_)) {
                continue;
            }
            if dashboard_event_is_terminal(event) {
                published.remove(key);
            } else {
                published.insert(key.clone());
            }
        }
        Some(drained.into_values().collect())
    }

    async fn recv(&mut self) -> Option<Vec<DashboardUiEvent>> {
        loop {
            let current = self.drain()?;
            if !current.is_empty() {
                return Some(current);
            }
            if self.changed.changed().await.is_err() {
                let final_events = self.drain()?;
                return (!final_events.is_empty()).then_some(final_events);
            }
            self.changed.borrow_and_update();
        }
    }
}

fn dashboard_ui_channel() -> (DashboardUiSender, DashboardUiReceiver) {
    let pending = Arc::new(Mutex::new(BTreeMap::new()));
    let published_connections = Arc::new(Mutex::new(BTreeSet::new()));
    let (changed, changed_rx) = tokio::sync::watch::channel(());
    (
        DashboardUiSender {
            pending: Arc::clone(&pending),
            published_connections: Arc::clone(&published_connections),
            changed,
        },
        DashboardUiReceiver {
            pending,
            published_connections,
            changed: changed_rx,
        },
    )
}

struct BoundedUiSender<T> {
    channel: &'static str,
    sender: tokio::sync::mpsc::Sender<T>,
}

impl<T> Clone for BoundedUiSender<T> {
    fn clone(&self) -> Self {
        Self {
            channel: self.channel,
            sender: self.sender.clone(),
        }
    }
}

impl<T> BoundedUiSender<T> {
    fn try_send(&self, event: T) -> Result<(), tokio::sync::mpsc::error::TrySendError<T>> {
        let result = self.sender.try_send(event);
        if let Err(error) = &result {
            match error {
                tokio::sync::mpsc::error::TrySendError::Full(_) => {
                    tracing::error!(channel = self.channel, "bounded UI event queue is full");
                }
                tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                    tracing::error!(channel = self.channel, "bounded UI event queue is closed");
                }
            }
        }
        result
    }
}

fn bounded_ui_channel<T>(
    channel: &'static str,
    capacity: usize,
) -> (BoundedUiSender<T>, tokio::sync::mpsc::Receiver<T>) {
    let (sender, receiver) = tokio::sync::mpsc::channel(capacity);
    (BoundedUiSender { channel, sender }, receiver)
}

enum UiEvent {
    AccountSyncFinished {
        session: Option<Box<AuthSession>>,
        message: String,
    },
    AccountSignOutFinished {
        local_cleared: bool,
        message: String,
    },
    IncomingTransferPrompt {
        prompt_id: String,
        request: IncomingTransferRequest,
        decision_tx: tokio::sync::oneshot::Sender<IncomingTransferDecision>,
    },
    #[cfg(feature = "webrtc")]
    IncomingTransferDismissed {
        prompt_id: String,
    },
    IncomingTransferCompleted(IncomingTransferCompleted),
    #[cfg(feature = "webrtc")]
    RemoteControlPrompt {
        prompt_id: String,
        sender_device_id: Option<String>,
        sender_device_name: Option<String>,
        clipboard: bool,
        decision_tx: tokio::sync::oneshot::Sender<bool>,
    },
    #[cfg(feature = "webrtc")]
    RemoteControlDismissed {
        prompt_id: String,
    },
    RemoteViewPrompt {
        prompt_id: String,
        sender_device_id: String,
        decision_tx: tokio::sync::oneshot::Sender<bool>,
    },
    RemoteViewDismissed {
        prompt_id: String,
    },
    PairingCode(pairing_code::Presentation),
    PeerTrustPrompt {
        prompt_id: String,
        transport: &'static str,
        device_id: String,
        fingerprint: String,
        verification_code: String,
        remember: Option<Arc<AtomicBool>>,
        decision_tx: tokio::sync::oneshot::Sender<bool>,
    },
    PeerTrustDismissed {
        prompt_id: String,
    },
    ScreenSharingPrompt {
        connection_id: String,
        display: Option<sharing_display::Review>,
        system_audio: bool,
        sender_device_id: String,
        decision_tx: tokio::sync::oneshot::Sender<bool>,
    },
    ScreenSharingDismissed {
        connection_id: String,
    },
}

struct PendingIncomingTransfer {
    received_at: std::time::Instant,
    request: IncomingTransferRequest,
    decision_tx: tokio::sync::oneshot::Sender<IncomingTransferDecision>,
    notification_id: String,
}

struct PendingRemoteControl {
    sender_device_id: Option<String>,
    sender_device_name: Option<String>,
    clipboard: bool,
    decision_tx: tokio::sync::oneshot::Sender<bool>,
    notification_id: String,
}

struct PendingRemoteView {
    sender_device_id: String,
    decision_tx: tokio::sync::oneshot::Sender<bool>,
    notification_id: String,
}

struct PendingPeerTrust {
    received_at: std::time::Instant,
    transport: &'static str,
    device_id: String,
    fingerprint: String,
    verification_code: String,
    remember: Option<Arc<AtomicBool>>,
    decision_tx: tokio::sync::oneshot::Sender<bool>,
    notification_id: String,
}

struct PendingScreenSharing {
    display: Option<sharing_display::Picker>,
    sender_device_id: String,
    system_audio: bool,
    decision_tx: tokio::sync::oneshot::Sender<bool>,
    notification_id: String,
}

struct UserSummary {
    display_name: String,
    user_id: String,
    nebula_id: Option<String>,
}

struct StreamRequest {
    connection_id: String,
}

fn new_local_prompt_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

const TCP_DECODER_PACKET_QUEUE_ITEMS: usize = 16;
const TCP_DECODER_COMMAND_QUEUE_ITEMS: usize = TCP_DECODER_PACKET_QUEUE_ITEMS + 1;

enum TcpDecoderCommand<RekeyMaterial = skybridge_core::p2p::SessionKeys> {
    Packet(Vec<u8>),
    Rekey {
        session_keys: RekeyMaterial,
        completion: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    Stop,
}

struct TcpDecoderWorker {
    sender: tokio::sync::mpsc::Sender<TcpDecoderCommand>,
    cancel: Arc<AtomicBool>,
    completion: decoder_worker::DecoderCompletion,
}

fn spawn_tcp_decoder_worker(
    connection_id: String,
    session_keys: skybridge_core::p2p::SessionKeys,
    ui_tx: tokio::sync::mpsc::Sender<RemoteDesktopBgraFrame>,
    dashboard_tx: DashboardUiSender,
    lifecycle: Arc<TcpConnectionLifecycle>,
) -> Result<TcpDecoderWorker, String> {
    let (sender, receiver) =
        tokio::sync::mpsc::channel::<TcpDecoderCommand>(TCP_DECODER_COMMAND_QUEUE_ITEMS);
    let cancel = Arc::new(AtomicBool::new(false));
    let decoder_cancel = Arc::clone(&cancel);
    let decoder_connection_id = connection_id.clone();
    let completion = decoder_worker::spawn_decoder_thread(
        "skybridge-rd-decode",
        format!("TCP media decoder {connection_id}"),
        move || {
            let result = run_tcp_control_remote_desktop_decoder(
                decoder_connection_id.clone(),
                session_keys,
                receiver,
                ui_tx,
                decoder_cancel,
                RemoteFrameOwner::Tcp(Arc::downgrade(&lifecycle)),
            );
            if let Err(error) = result {
                if let Err(state_error) = lifecycle.mark_decoder_inactive() {
                    tracing::error!(
                        connection_id = %decoder_connection_id,
                        error = %state_error,
                        "TCP media lifecycle could not record decoder termination"
                    );
                }
                tracing::error!(
                    connection_id = %decoder_connection_id,
                    error = %error,
                    "TCP remote desktop decoder terminated"
                );
                let _ = lifecycle.submit(
                    &dashboard_tx,
                    ConnectionUpdate {
                        message: format!("TCP media rejected: {error}"),
                        phase: ConnectionPhase::Connected,
                        connection_id: Some(decoder_connection_id),
                        peer_id: None,
                        peer_name: None,
                        streaming: Some(StreamingStatus {
                            active: false,
                            message: Some("Media decoder stopped".to_string()),
                        }),
                    },
                );
            }
        },
    )?;
    Ok(TcpDecoderWorker {
        sender,
        cancel,
        completion,
    })
}

fn ensure_tcp_decoder_worker(
    connection_id: &str,
    session_keys: skybridge_core::p2p::SessionKeys,
    ui_tx: tokio::sync::mpsc::Sender<RemoteDesktopBgraFrame>,
    dashboard_tx: DashboardUiSender,
    lifecycle: Arc<TcpConnectionLifecycle>,
    workers: &Arc<Mutex<HashMap<String, TcpDecoderWorker>>>,
    runtime: &tokio::runtime::Runtime,
) -> Result<bool, String> {
    if workers
        .lock()
        .map_err(|_| "TCP decoder registry is unavailable".to_string())?
        .contains_key(connection_id)
    {
        return Ok(false);
    }

    let worker = spawn_tcp_decoder_worker(
        connection_id.to_string(),
        session_keys,
        ui_tx,
        dashboard_tx,
        lifecycle,
    )?;
    let mut registered = match workers.lock() {
        Ok(registered) => registered,
        Err(_) => {
            schedule_tcp_decoder_join(runtime, connection_id.to_string(), worker);
            return Err("TCP decoder registry is unavailable".to_string());
        }
    };
    if registered.contains_key(connection_id) {
        drop(registered);
        schedule_tcp_decoder_join(runtime, connection_id.to_string(), worker);
        return Ok(false);
    }
    registered.insert(connection_id.to_string(), worker);
    Ok(true)
}

fn request_tcp_decoder_stop(worker: TcpDecoderWorker) -> decoder_worker::DecoderCompletion {
    worker.cancel.store(true, Ordering::Release);
    match worker.sender.try_send(TcpDecoderCommand::Stop) {
        Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {}
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            // Cancellation is checked before the next queued command. Dropping
            // the final sender also wakes a worker blocked on `blocking_recv`.
        }
    }
    drop(worker.sender);

    worker.completion
}

fn schedule_tcp_decoder_join(
    runtime: &tokio::runtime::Runtime,
    connection_id: String,
    worker: TcpDecoderWorker,
) {
    let completion = request_tcp_decoder_stop(worker);
    runtime.spawn(async move {
        match tokio::time::timeout(std::time::Duration::from_secs(3), completion).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => {
                tracing::error!(%connection_id, %error, "TCP media decoder cleanup failed");
            }
            Ok(Err(_)) => {
                tracing::error!(%connection_id, "TCP media decoder reaper exited without a result");
            }
            Err(_) => {
                tracing::error!(
                    %connection_id,
                    "TCP media decoder did not exit before its cleanup deadline; its native reaper remains active"
                );
            }
        }
    });
}

async fn shutdown_tcp_decoder_workers(
    workers: Arc<std::sync::Mutex<HashMap<String, TcpDecoderWorker>>>,
) -> Result<(), String> {
    shutdown_tcp_decoder_workers_with_timeout(workers, std::time::Duration::from_secs(3)).await
}

async fn shutdown_tcp_decoder_workers_with_timeout(
    workers: Arc<std::sync::Mutex<HashMap<String, TcpDecoderWorker>>>,
    timeout: std::time::Duration,
) -> Result<(), String> {
    let mut failures = Vec::new();
    let workers = match workers.lock() {
        Ok(mut workers) => workers.drain().collect::<Vec<_>>(),
        Err(poisoned) => {
            failures.push(
                "TCP decoder worker registry was poisoned; teardown recovered its exact owners"
                    .to_string(),
            );
            poisoned.into_inner().drain().collect::<Vec<_>>()
        }
    };
    let mut observers = tokio::task::JoinSet::new();
    for (connection_id, worker) in workers {
        let completion = request_tcp_decoder_stop(worker);
        observers.spawn(async move {
            completion.await.map_err(|_| {
                format!("TCP media decoder {connection_id} reaper exited without a result")
            })?
        });
    }

    let deadline = tokio::time::Instant::now() + timeout;
    while !observers.is_empty() {
        match tokio::time::timeout_at(deadline, observers.join_next()).await {
            Ok(Some(Ok(Ok(())))) => {}
            Ok(Some(Ok(Err(error)))) => failures.push(error),
            Ok(Some(Err(error))) => {
                failures.push(format!("TCP decoder reaper observer failed: {error}"));
            }
            Ok(None) => break,
            Err(_) => {
                let pending = observers.len();
                observers.abort_all();
                while observers.join_next().await.is_some() {}
                failures.push(format!(
                    "{pending} TCP decoder worker(s) exceeded the shutdown deadline; their native reapers remain active"
                ));
                break;
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn take_tcp_decoder_worker_for_teardown(
    workers: &Arc<Mutex<HashMap<String, TcpDecoderWorker>>>,
    connection_id: &str,
) -> (Option<TcpDecoderWorker>, bool) {
    match workers.lock() {
        Ok(mut workers) => (workers.remove(connection_id), false),
        Err(poisoned) => (poisoned.into_inner().remove(connection_id), true),
    }
}

fn take_active_tcp_connection_for_teardown(
    connections: &Arc<Mutex<HashMap<String, TcpControlTaskHandle>>>,
    connection_id: &str,
) -> (Option<TcpControlTaskHandle>, bool) {
    match connections.lock() {
        Ok(mut connections) => (connections.remove(connection_id), false),
        Err(poisoned) => (poisoned.into_inner().remove(connection_id), true),
    }
}

fn take_tcp_connection_lifecycle_for_teardown(
    lifecycles: &TcpConnectionLifecycles,
    connection_id: &str,
) -> (Option<Arc<TcpConnectionLifecycle>>, bool) {
    match lifecycles.lock() {
        Ok(mut lifecycles) => (lifecycles.remove(connection_id), false),
        Err(poisoned) => (poisoned.into_inner().remove(connection_id), true),
    }
}

fn teardown_tcp_connection_runtime_owners(
    connection_id: &str,
    workers: &Arc<Mutex<HashMap<String, TcpDecoderWorker>>>,
    connections: &Arc<Mutex<HashMap<String, TcpControlTaskHandle>>>,
    runtime: &tokio::runtime::Runtime,
) {
    let (worker, worker_registry_poisoned) =
        take_tcp_decoder_worker_for_teardown(workers, connection_id);
    if worker_registry_poisoned {
        tracing::error!(
            %connection_id,
            "TCP decoder registry was poisoned; teardown recovered the exact worker owner"
        );
    }
    if let Some(worker) = worker {
        schedule_tcp_decoder_join(runtime, connection_id.to_string(), worker);
    }

    let (connection, connection_registry_poisoned) =
        take_active_tcp_connection_for_teardown(connections, connection_id);
    if connection_registry_poisoned {
        tracing::error!(
            %connection_id,
            "active TCP registry was poisoned; teardown recovered the exact task owner"
        );
    }
    drop(connection);
}

/// A queued frame retains a weak reference to the media owner that admitted it.
/// Presentation state is never an authorization source, and a dead/revoked owner
/// cannot be revived by a late frame already in the bounded UI queue.
#[derive(Clone)]
enum RemoteFrameOwner {
    Tcp(std::sync::Weak<TcpConnectionLifecycle>),
    #[cfg(feature = "webrtc")]
    Paired(std::sync::Weak<remote_session::Entry>, u64),
    #[cfg(feature = "webrtc")]
    WebRtc {
        closed: std::sync::Weak<AtomicBool>,
        stream_closed: std::sync::Weak<AtomicBool>,
        approval: std::sync::Weak<tokio::sync::Mutex<SessionPermissionApproval>>,
        confirmation_required_at_admission: bool,
        terminal: tokio::sync::watch::Receiver<Option<WebRtcRouterTermination>>,
    },
}
impl RemoteFrameOwner {
    fn can_present(&self, settings: &AppSettings) -> Result<bool, String> {
        if !settings
            .device
            .capabilities
            .contains(&DeviceCapability::RemoteDesktopView)
        {
            return Ok(false);
        }
        match self {
            #[cfg(feature = "webrtc")]
            Self::Paired(owner, generation) => Ok(owner.upgrade().is_some_and(|entry| {
                let state = entry.snapshot.lock();
                !entry.closed.load(std::sync::atomic::Ordering::Acquire)
                    && state.viewing
                    && state.generation == *generation
                    && state.revision == skybridge_core::p2p::TrustStore::revision()
            })),
            Self::Tcp(owner) => {
                let Some(owner) = owner.upgrade() else {
                    return Ok(false);
                };
                let media = owner
                    .media
                    .lock()
                    .map_err(|_| "TCP media lifecycle state was poisoned".to_string())?;
                Ok(!media.closed
                    && !media.revoked
                    && media.decoder_active
                    && media.approval == TcpRemoteViewApproval::Approved)
            }
            #[cfg(feature = "webrtc")]
            Self::WebRtc {
                closed,
                stream_closed,
                approval,
                confirmation_required_at_admission,
                terminal,
            } => {
                if terminal.has_changed().is_err() || terminal.borrow().is_some() {
                    return Ok(false);
                }
                let Some(closed) = closed.upgrade() else {
                    return Ok(false);
                };
                if closed.load(Ordering::Acquire)
                    || stream_closed
                        .upgrade()
                        .is_none_or(|stream| stream.load(Ordering::Acquire))
                {
                    return Ok(false);
                }
                if settings.remote_desktop.require_confirmation
                    && !confirmation_required_at_admission
                {
                    return Ok(false);
                }
                if *confirmation_required_at_admission {
                    let Some(approval) = approval.upgrade() else {
                        return Ok(false);
                    };
                    // The UI never blocks on an async policy owner. A busy owner drops
                    // this stale frame; the next frame must pass the same check.
                    let Ok(approval) = approval.try_lock() else {
                        return Ok(false);
                    };
                    return Ok(*approval == SessionPermissionApproval::Approved);
                }
                Ok(true)
            }
        }
    }
}
struct RemotePreviewWindow {
    window: adw::ApplicationWindow,
    picture: gtk::Picture,
    label: gtk::Label,
    connection_id: String,
    owner: RemoteFrameOwner,
}

#[derive(Clone)]
struct RemoteDesktopBgraFrame {
    connection_id: String,
    width: u16,
    height: u16,
    bgra: Vec<u8>,
    owner: RemoteFrameOwner,
}

impl std::fmt::Debug for RemoteDesktopBgraFrame {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteDesktopBgraFrame")
            .field("connection_id", &self.connection_id)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bgra_bytes", &self.bgra.len())
            .finish()
    }
}

#[cfg(feature = "webrtc")]
struct WebRtcInboundFileTransfer {
    metadata: WebRtcFileMetadataBinding,
    transaction: Option<AtomicInboundFile>,
    merkle_tree: FileChunkMerkleTree,
    sender_device_id: Option<String>,
    sender_device_name: Option<String>,
}

#[cfg(feature = "webrtc")]
#[derive(Clone, PartialEq, Eq)]
struct WebRtcFileMetadataBinding {
    owner_transcript: Vec<u8>,
    transfer_id: String,
    file_name: String,
    file_size: u64,
    chunk_size: usize,
    total_chunks: u64,
    sender_device_id: String,
    sender_device_name: Option<String>,
}

#[cfg(feature = "webrtc")]
impl std::fmt::Debug for WebRtcFileMetadataBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebRtcFileMetadataBinding")
            .field("file_size", &self.file_size)
            .field("chunk_size", &self.chunk_size)
            .field("total_chunks", &self.total_chunks)
            .field("sender_name_present", &self.sender_device_name.is_some())
            .finish()
    }
}

#[cfg(feature = "webrtc")]
#[derive(Clone, PartialEq, Eq)]
struct WebRtcTerminalFileReceipt {
    transfer_id: String,
    owner_transcript: Vec<u8>,
    proof: Option<FileMerkleProof>,
    completion_received_bytes: u64,
    completion_sha256: [u8; 32],
    committed_received_bytes: u64,
    committed_sha256: [u8; 32],
}

#[cfg(feature = "webrtc")]
impl std::fmt::Debug for WebRtcTerminalFileReceipt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WebRtcTerminalFileReceipt")
            .field("completion_received_bytes", &self.completion_received_bytes)
            .field("committed_received_bytes", &self.committed_received_bytes)
            .field(
                "digests_match",
                &(self.completion_sha256 == self.committed_sha256),
            )
            .finish()
    }
}

#[cfg(feature = "webrtc")]
#[derive(Default)]
struct WebRtcTerminalFileReceipts {
    receipts: HashMap<String, TimedWebRtcTerminalFileReceipt>,
}

#[cfg(feature = "webrtc")]
struct TimedWebRtcTerminalFileReceipt {
    receipt: WebRtcTerminalFileReceipt,
    expires_at: tokio::time::Instant,
}

#[cfg(feature = "webrtc")]
impl WebRtcTerminalFileReceipts {
    fn prune_expired(&mut self, now: tokio::time::Instant) {
        self.receipts.retain(|_, stored| stored.expires_at > now);
    }

    fn get(&mut self, transfer_id: &str) -> Option<&WebRtcTerminalFileReceipt> {
        self.prune_expired(tokio::time::Instant::now());
        self.receipts.get(transfer_id).map(|stored| &stored.receipt)
    }

    fn has_capacity_for(&mut self, transfer_id: &str) -> bool {
        self.prune_expired(tokio::time::Instant::now());
        self.receipts.contains_key(transfer_id)
            || self.receipts.len() < MAX_WEBRTC_TERMINAL_FILE_RECEIPTS
    }

    fn insert(&mut self, receipt: WebRtcTerminalFileReceipt) -> Result<(), String> {
        let now = tokio::time::Instant::now();
        self.prune_expired(now);
        if let Some(existing) = self.receipts.get(&receipt.transfer_id) {
            return if existing.receipt == receipt {
                Ok(())
            } else {
                Err("Conflicting terminal receipt for transfer ID".to_string())
            };
        }
        if self.receipts.len() >= MAX_WEBRTC_TERMINAL_FILE_RECEIPTS {
            return Err("Terminal file-receipt capacity reached".to_string());
        }
        self.receipts.insert(
            receipt.transfer_id.clone(),
            TimedWebRtcTerminalFileReceipt {
                receipt,
                expires_at: now + WEBRTC_TERMINAL_FILE_RECEIPT_TTL,
            },
        );
        Ok(())
    }

    fn clear(&mut self) {
        self.receipts.clear();
    }
}

#[cfg(feature = "webrtc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionPermissionApproval {
    Unknown,
    Pending,
    Approved,
    Denied,
}

#[cfg(feature = "webrtc")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum PairingTrustStatus {
    Unknown,
    Pending(PendingPairingAuthorityBinding),
    Trusted(
        PendingPairingAuthorityBinding,
        bool,
        Option<skybridge_core::p2p::PairingStamp>,
    ),
    Denied,
}

#[cfg(feature = "webrtc")]
enum WebRtcPairingDecision {
    Approved {
        transaction: Box<ApprovedPeerTrustTransaction>,
        remember: bool,
        authority: PendingPairingAuthorityBinding,
        peer_kem_keys: HashMap<CryptoSuiteId, Vec<u8>>,
    },
    Denied(String),
}

#[cfg(feature = "webrtc")]
impl std::fmt::Debug for WebRtcPairingDecision {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Approved {
                authority,
                peer_kem_keys,
                ..
            } => formatter
                .debug_struct("WebRtcPairingDecision::Approved")
                .field("authority", authority)
                .field("peer_kem_key_count", &peer_kem_keys.len())
                .finish(),
            Self::Denied(_) => formatter.write_str("WebRtcPairingDecision::Denied([REDACTED])"),
        }
    }
}

#[cfg(feature = "webrtc")]
#[derive(Clone, PartialEq, Eq)]
struct PendingPairingAuthorityBinding {
    transcript: Vec<u8>,
    device_id: String,
    signing_algorithm: SignatureAlgorithm,
    fingerprint: String,
    kem_public_keys: Vec<(u16, Vec<u8>)>,
}

#[cfg(feature = "webrtc")]
impl std::fmt::Debug for PendingPairingAuthorityBinding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingPairingAuthorityBinding")
            .field("signing_algorithm", &self.signing_algorithm)
            .field("kem_key_count", &self.kem_public_keys.len())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "webrtc")]
impl PendingPairingAuthorityBinding {
    fn matches(&self, peer: &PeerIdentity, transcript: &[u8]) -> bool {
        self.transcript == transcript
            && self.device_id == peer.device_id
            && self.signing_algorithm == peer.signing_algorithm
            && self
                .fingerprint
                .eq_ignore_ascii_case(&peer.public_key_fingerprint)
    }
}

#[cfg(feature = "webrtc")]
impl From<&ValidatedPairingIdentity> for PendingPairingAuthorityBinding {
    fn from(pairing: &ValidatedPairingIdentity) -> Self {
        let mut kem_public_keys = pairing
            .kem_public_keys()
            .iter()
            .map(|(suite, key)| (suite.wire_id(), key.clone()))
            .collect::<Vec<_>>();
        kem_public_keys.sort_unstable_by_key(|(suite, _)| *suite);
        Self {
            transcript: pairing.transcript_hash().to_vec(),
            device_id: pairing.peer().device_id.clone(),
            signing_algorithm: pairing.peer().signing_algorithm,
            fingerprint: pairing.peer().public_key_fingerprint.clone(),
            kem_public_keys,
        }
    }
}

#[cfg(feature = "webrtc")]
#[derive(Clone)]
struct WebRtcSessionState {
    local_presentation: LocalPeerPresentation,
    dashboard_tx: DashboardUiSender,
    ui_tx: BoundedUiSender<UiEvent>,
    inbound_transfers: Arc<
        tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<WebRtcInboundFileTransfer>>>>,
    >,
    pending_transfers: Arc<tokio::sync::Mutex<HashMap<String, Arc<WebRtcFileMetadataBinding>>>>,
    inbound_governor: InboundTransferGovernor,
    terminal_file_receipts: Arc<tokio::sync::Mutex<WebRtcTerminalFileReceipts>>,
    remote_approval: Arc<tokio::sync::Mutex<SessionPermissionApproval>>,
    remote_view_approval: Arc<tokio::sync::Mutex<SessionPermissionApproval>>,
    trusted_peer: Arc<tokio::sync::Mutex<Option<(u64, PeerIdentity)>>>,
    pairing_trust: Arc<tokio::sync::Mutex<PairingTrustStatus>>,
    pairing_decision_tx: tokio::sync::mpsc::Sender<WebRtcPairingDecision>,
    child_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    closed: Arc<AtomicBool>,
    shutdown: tokio::sync::watch::Sender<bool>,
    runtime_settings: RuntimeSettings,
}

#[cfg(feature = "webrtc")]
impl WebRtcSessionState {
    fn new(
        dashboard_tx: DashboardUiSender,
        ui_tx: BoundedUiSender<UiEvent>,
        pairing_decision_tx: tokio::sync::mpsc::Sender<WebRtcPairingDecision>,
        runtime_settings: RuntimeSettings,
    ) -> Self {
        let (shutdown, _) = tokio::sync::watch::channel(false);
        Self {
            local_presentation: LocalPeerPresentation::default(),
            dashboard_tx,
            ui_tx,
            inbound_transfers: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            pending_transfers: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            inbound_governor: InboundTransferGovernor::default(),
            terminal_file_receipts: Arc::new(tokio::sync::Mutex::new(
                WebRtcTerminalFileReceipts::default(),
            )),
            remote_approval: Arc::new(tokio::sync::Mutex::new(SessionPermissionApproval::Unknown)),
            remote_view_approval: Arc::new(tokio::sync::Mutex::new(
                SessionPermissionApproval::Unknown,
            )),
            trusted_peer: Arc::new(tokio::sync::Mutex::new(None)),
            pairing_trust: Arc::new(tokio::sync::Mutex::new(PairingTrustStatus::Unknown)),
            pairing_decision_tx,
            child_tasks: Arc::new(Mutex::new(Vec::new())),
            closed: Arc::new(AtomicBool::new(false)),
            shutdown,
            runtime_settings,
        }
    }
}

#[cfg(feature = "webrtc")]
struct WebRtcRouterCancellationGuard {
    closed: Arc<AtomicBool>,
    shutdown: tokio::sync::watch::Sender<bool>,
    child_tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    armed: bool,
}

#[cfg(feature = "webrtc")]
impl WebRtcRouterCancellationGuard {
    fn new(state: &WebRtcSessionState) -> Self {
        Self {
            closed: Arc::clone(&state.closed),
            shutdown: state.shutdown.clone(),
            child_tasks: Arc::clone(&state.child_tasks),
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

#[cfg(feature = "webrtc")]
impl Drop for WebRtcRouterCancellationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.closed.store(true, Ordering::Release);
        self.shutdown.send_replace(true);
        let mut tasks = match self.child_tasks.lock() {
            Ok(tasks) => tasks,
            Err(poisoned) => {
                tracing::error!(
                    "WebRTC child-task registry was poisoned during router cancellation; exact owners were recovered"
                );
                poisoned.into_inner()
            }
        };
        let aborted = tasks.len();
        for task in tasks.drain(..) {
            task.abort();
        }
        if aborted > 0 {
            tracing::warn!(
                aborted,
                "aborted WebRTC child tasks during router cancellation"
            );
        }
    }
}

#[cfg(feature = "webrtc")]
async fn spawn_webrtc_session_task<F>(state: &WebRtcSessionState, future: F) -> Result<(), String>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let completed = {
        let mut tasks = state
            .child_tasks
            .lock()
            .map_err(|_| "WebRTC session child-task registry was poisoned".to_string())?;
        if state.closed.load(Ordering::Acquire) {
            return Err("WebRTC session is already closed".to_string());
        }
        let mut completed = Vec::new();
        let mut index = 0;
        while index < tasks.len() {
            if tasks[index].is_finished() {
                completed.push(tasks.swap_remove(index));
            } else {
                index += 1;
            }
        }
        if tasks.len() >= MAX_WEBRTC_SESSION_CHILD_TASKS {
            return Err("WebRTC session child-task capacity reached".to_string());
        }
        tasks.push(tokio::spawn(future));
        completed
    };
    let mut failures = FailureSummary::default();
    for task in completed {
        if let Err(error) = task.await
            && !error.is_cancelled()
        {
            failures.record(format!("WebRTC session child task failed: {error}"));
        }
    }
    failures.into_result("completed WebRTC session child task failed")
}

#[cfg(feature = "webrtc")]
enum WebRtcRouterEvent {
    AppPayload(skybridge_core::webrtc::AppSecurePacketType, Vec<u8>),
    TransportReady(tokio::time::Instant),
    HandshakeEstablished,
}

#[cfg(feature = "webrtc")]
struct WebRtcNegotiationBudget {
    deadline: tokio::time::Instant,
    transport_ready: bool,
}

#[cfg(feature = "webrtc")]
impl WebRtcNegotiationBudget {
    fn from_lease(
        requested_at: tokio::time::Instant,
        expires_in: i32,
        local_wait_limit: Duration,
    ) -> Result<Self, String> {
        let seconds = u64::try_from(expires_in)
            .ok()
            .filter(|seconds| *seconds > 0)
            .ok_or_else(|| "WebRTC connection lease has no remaining lifetime".to_string())?;
        let lifetime = Duration::from_secs(seconds).min(local_wait_limit);
        if lifetime.is_zero() {
            return Err("WebRTC transport wait budget must be positive".to_string());
        }
        Ok(Self {
            deadline: requested_at + lifetime,
            transport_ready: false,
        })
    }

    fn start_handshake(&mut self, ready_at: tokio::time::Instant) -> Result<(), String> {
        if self.transport_ready {
            return Err("duplicate WebRTC transport-ready event".to_string());
        }
        if ready_at >= self.deadline {
            return Err(
                "WebRTC transport became ready after the connection lease expired".to_string(),
            );
        }
        self.transport_ready = true;
        self.deadline = ready_at + WEBRTC_HANDSHAKE_GRACE;
        Ok(())
    }

    fn expired(&self, now: tokio::time::Instant) -> bool {
        now >= self.deadline
    }

    fn failure_message(&self) -> &'static str {
        if self.transport_ready {
            "WebRTC protocol handshake exceeded the 30 second grace period"
        } else {
            "WebRTC peer transport did not become ready within the connection lease"
        }
    }
}

#[cfg(feature = "webrtc")]
#[derive(Debug)]
struct WebRtcLivenessState {
    last_authenticated_rx: tokio::sync::watch::Sender<Option<tokio::time::Instant>>,
    outstanding_ping: Option<u64>,
    next_ping_id: u64,
}

#[cfg(feature = "webrtc")]
impl WebRtcLivenessState {
    fn new() -> Self {
        Self {
            last_authenticated_rx: tokio::sync::watch::Sender::new(None),
            outstanding_ping: None,
            next_ping_id: 1,
        }
    }

    fn record_authenticated_activity(&mut self, now: tokio::time::Instant) {
        self.last_authenticated_rx.send_replace(Some(now));
    }

    fn deadline(&self) -> Option<tokio::time::Instant> {
        self.last_authenticated_rx
            .borrow()
            .map(|last_rx| last_rx + AUTHENTICATED_LIVENESS_TIMEOUT)
    }

    fn is_timed_out(&self, now: tokio::time::Instant) -> bool {
        self.deadline().is_some_and(|deadline| now >= deadline)
    }

    fn issue_ping(&mut self) -> Option<u64> {
        if self.outstanding_ping.is_some() {
            return None;
        }
        let ping_id = self.next_ping_id;
        self.next_ping_id = self.next_ping_id.wrapping_add(1).max(1);
        self.outstanding_ping = Some(ping_id);
        Some(ping_id)
    }

    fn accept_pong(&mut self, id: u64, now: tokio::time::Instant) -> bool {
        if self.outstanding_ping != Some(id) {
            return false;
        }
        self.outstanding_ping = None;
        self.record_authenticated_activity(now);
        true
    }
}

#[cfg(feature = "webrtc")]
#[derive(Clone, Debug, PartialEq, Eq)]
enum WebRtcRouterTermination {
    PeerLeft,
    Failed(String),
}

#[cfg(feature = "webrtc")]
impl WebRtcRouterTermination {
    fn into_error(self) -> Option<String> {
        match self {
            Self::PeerLeft => None,
            Self::Failed(reason) => Some(reason),
        }
    }
}

#[cfg(feature = "webrtc")]
fn terminate_webrtc_router(
    terminal_tx: &tokio::sync::watch::Sender<Option<WebRtcRouterTermination>>,
    reason: WebRtcRouterTermination,
) -> bool {
    terminal_tx.send_if_modified(|terminal| {
        if terminal.is_some() {
            return false;
        }
        *terminal = Some(reason);
        true
    })
}

#[cfg(feature = "webrtc")]
fn pending_webrtc_terminal_reason(
    terminal_rx: &mut tokio::sync::watch::Receiver<Option<WebRtcRouterTermination>>,
) -> Option<WebRtcRouterTermination> {
    terminal_rx.borrow_and_update().clone()
}

#[cfg(feature = "webrtc")]
fn submit_webrtc_router_event(
    router_tx: &tokio::sync::mpsc::Sender<WebRtcRouterEvent>,
    terminal_tx: &tokio::sync::watch::Sender<Option<WebRtcRouterTermination>>,
    event: WebRtcRouterEvent,
) {
    if terminal_tx.borrow().is_some() {
        return;
    }
    if matches!(
        &event,
        WebRtcRouterEvent::AppPayload(_, payload) if payload.len() > MAX_WEBRTC_ROUTER_PAYLOAD_BYTES
    ) {
        terminate_webrtc_router(
            terminal_tx,
            WebRtcRouterTermination::Failed(format!(
                "WebRTC app payload exceeded the {} byte router limit",
                MAX_WEBRTC_ROUTER_PAYLOAD_BYTES
            )),
        );
        return;
    }
    if let Err(error) = router_tx.try_send(event) {
        terminate_webrtc_router(
            terminal_tx,
            WebRtcRouterTermination::Failed(format!(
                "WebRTC router ingress rejected an event: {error}"
            )),
        );
    }
}

#[cfg(feature = "webrtc")]
async fn reserve_webrtc_payload(
    tx: tokio::sync::mpsc::Sender<WebRtcRouterEvent>,
    mut terminal: tokio::sync::watch::Receiver<Option<WebRtcRouterTermination>>,
    size: usize,
) -> Result<tokio::sync::mpsc::OwnedPermit<WebRtcRouterEvent>, String> {
    if size > MAX_WEBRTC_ROUTER_PAYLOAD_BYTES {
        return Err(format!(
            "WebRTC payload exceeded the {MAX_WEBRTC_ROUTER_PAYLOAD_BYTES} byte router limit"
        ));
    }
    tokio::select! {
        biased;
        _ = terminal.wait_for(Option::is_some) => Err("WebRTC application router retired".into()),
        slot = tokio::time::timeout(AUTHENTICATED_LIVENESS_TIMEOUT, tx.reserve_owned()) => {
            slot.map_err(|_| "WebRTC application router stalled through its liveness deadline".to_string())?
                .map_err(|_| "WebRTC application router closed".into())
        }
    }
}

#[cfg(feature = "webrtc")]
struct WebRtcEventAdapter {
    session_id: String,
    display_code: String,
    room_constraint: Option<&'static str>,
    dashboard_tx: DashboardUiSender,
    router_tx: tokio::sync::mpsc::Sender<WebRtcRouterEvent>,
    router_terminal_tx: tokio::sync::watch::Sender<Option<WebRtcRouterTermination>>,
    terminal: Mutex<bool>,
}

#[cfg(feature = "webrtc")]
impl WebRtcEventAdapter {
    fn install(self, manager: &mut WebRtcCrossNetworkManager) {
        let tx = self.router_tx.clone();
        let terminal = self.router_terminal_tx.clone();
        let room = self.session_id.clone();
        manager.on_ordered_application_payload(move |source, size| {
            let own_room = source == room;
            let tx = tx.clone();
            let terminal = terminal.subscribe();
            async move {
                if !own_room {
                    return Err("WebRTC application router session mismatch".into());
                }
                let slot = reserve_webrtc_payload(tx, terminal, size).await?;
                Ok(move |kind, data| {
                    slot.send(WebRtcRouterEvent::AppPayload(kind, data));
                })
            }
        });
        manager.on_event(move |event| self.handle(event));
    }

    fn new(
        session_id: String,
        display_code: String,
        room_constraint: Option<&'static str>,
        dashboard_tx: DashboardUiSender,
        router_tx: tokio::sync::mpsc::Sender<WebRtcRouterEvent>,
        router_terminal_tx: tokio::sync::watch::Sender<Option<WebRtcRouterTermination>>,
    ) -> Self {
        Self {
            session_id,
            display_code,
            room_constraint,
            dashboard_tx,
            router_tx,
            router_terminal_tx,
            terminal: Mutex::new(false),
        }
    }

    fn submit_dashboard(&self, event: DashboardUiEvent, context: &'static str) {
        let event = match (self.room_constraint, event) {
            (Some(constraint), DashboardUiEvent::CrossNetworkRoomStatus { code, status }) => {
                DashboardUiEvent::CrossNetworkRoomStatus {
                    code,
                    status: format!("{constraint}; {status}"),
                }
            }
            (_, event) => event,
        };
        if let Err(error) = self.dashboard_tx.try_send(event) {
            tracing::error!(?error, context, "failed to submit WebRTC dashboard event");
        }
    }

    fn terminate(&self, message: String, cause: WebRtcRouterTermination) {
        // Revoke queued media before announcing terminal UI state. Transport
        // cleanup may take longer than the GTK event delivery.
        let phase = match &cause {
            WebRtcRouterTermination::PeerLeft => ConnectionPhase::Disconnected,
            WebRtcRouterTermination::Failed(_) => ConnectionPhase::Failed,
        };
        if !terminate_webrtc_router(&self.router_terminal_tx, cause) {
            return;
        }
        self.submit_dashboard(
            DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                message,
                phase,
                connection_id: Some(self.session_id.clone()),
                peer_id: None,
                peer_name: None,
                streaming: None,
            }),
            "terminal connection status",
        );
    }

    fn handle(&self, event: CrossNetworkEvent) {
        let mut terminal = match self.terminal.lock() {
            Ok(terminal) => terminal,
            Err(_) => {
                self.terminate(
                    "WebRTC session state became unavailable".to_string(),
                    WebRtcRouterTermination::Failed(
                        "WebRTC event lifecycle lock was poisoned".to_string(),
                    ),
                );
                return;
            }
        };
        if *terminal || self.router_terminal_tx.borrow().is_some() {
            *terminal = true;
            return;
        }

        if webrtc_event_session_id(&event) != self.session_id {
            *terminal = true;
            self.terminate(
                "WebRTC event owner did not match the active session".to_string(),
                WebRtcRouterTermination::Failed("WebRTC event owner mismatch".to_string()),
            );
            return;
        }

        match event {
            CrossNetworkEvent::TransportReady { .. } => {
                submit_webrtc_router_event(
                    &self.router_tx,
                    &self.router_terminal_tx,
                    WebRtcRouterEvent::TransportReady(tokio::time::Instant::now()),
                );
                if self.router_terminal_tx.borrow().is_some() {
                    *terminal = true;
                    return;
                }
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkRoomStatus {
                        code: self.display_code.clone(),
                        status: "transport ready".to_string(),
                    },
                    "transport-ready room status",
                );
                self.submit_dashboard(
                    DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                        message: "WebRTC transport ready".to_string(),
                        phase: ConnectionPhase::Connecting,
                        connection_id: Some(self.session_id.clone()),
                        peer_id: None,
                        peer_name: None,
                        streaming: None,
                    }),
                    "transport-ready connection status",
                );
            }
            CrossNetworkEvent::PeerHintResolved {
                peer_device_id,
                expected_peer_fingerprint,
                ..
            } => {
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkPeerHint {
                        code: self.display_code.clone(),
                        peer_id: Some(peer_device_id.clone()),
                        peer_fingerprint: expected_peer_fingerprint,
                    },
                    "peer-hint update",
                );
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkRoomStatus {
                        code: self.display_code.clone(),
                        status: format!("peer mapped: {peer_device_id}"),
                    },
                    "peer-hint room status",
                );
                self.submit_dashboard(
                    DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                        message: "WebRTC peer resolved".to_string(),
                        phase: ConnectionPhase::Connecting,
                        connection_id: Some(self.session_id.clone()),
                        peer_id: Some(peer_device_id),
                        peer_name: None,
                        streaming: None,
                    }),
                    "peer-hint connection status",
                );
            }
            CrossNetworkEvent::HandshakeEstablished { peer_device_id, .. } => {
                submit_webrtc_router_event(
                    &self.router_tx,
                    &self.router_terminal_tx,
                    WebRtcRouterEvent::HandshakeEstablished,
                );
                if self.router_terminal_tx.borrow().is_some() {
                    *terminal = true;
                    return;
                }
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkRoomStatus {
                        code: self.display_code.clone(),
                        status: "handshake established".to_string(),
                    },
                    "handshake room status",
                );
                self.submit_dashboard(
                    DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                        message: "WebRTC handshake established".to_string(),
                        phase: ConnectionPhase::Connected,
                        connection_id: Some(self.session_id.clone()),
                        peer_id: peer_device_id,
                        peer_name: None,
                        streaming: None,
                    }),
                    "handshake connection status",
                );
            }
            CrossNetworkEvent::RekeyCommitted {
                peer_device_id,
                suite,
                ..
            } => {
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkRoomStatus {
                        code: self.display_code.clone(),
                        status: format!("rekey committed: {suite:?}"),
                    },
                    "rekey room status",
                );
                self.submit_dashboard(
                    DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                        message: format!("WebRTC rekey committed [{suite:?}]"),
                        phase: ConnectionPhase::Connected,
                        connection_id: Some(self.session_id.clone()),
                        peer_id: peer_device_id,
                        peer_name: None,
                        streaming: None,
                    }),
                    "rekey connection status",
                );
            }
            CrossNetworkEvent::RekeyRejected { reason, .. } => {
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkRoomStatus {
                        code: self.display_code.clone(),
                        status: format!("rekey not started: {reason:?}"),
                    },
                    "rekey-rejected room status",
                );
                self.submit_dashboard(
                    DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                        message: format!(
                            "WebRTC rekey not started ({reason:?}); existing session preserved"
                        ),
                        phase: ConnectionPhase::Connected,
                        connection_id: Some(self.session_id.clone()),
                        peer_id: None,
                        peer_name: None,
                        streaming: None,
                    }),
                    "rekey-rejected connection status",
                );
            }
            CrossNetworkEvent::Status { message, .. } => {
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkRoomStatus {
                        code: self.display_code.clone(),
                        status: message,
                    },
                    "non-terminal room status",
                );
            }
            CrossNetworkEvent::PeerLeft { .. } => {
                *terminal = true;
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkRoomStatus {
                        code: self.display_code.clone(),
                        status: "peer left".to_string(),
                    },
                    "peer-left room status",
                );
                self.terminate(
                    "WebRTC peer left the session".to_string(),
                    WebRtcRouterTermination::PeerLeft,
                );
            }
            CrossNetworkEvent::Failed { error, .. } => {
                *terminal = true;
                self.submit_dashboard(
                    DashboardUiEvent::CrossNetworkRoomStatus {
                        code: self.display_code.clone(),
                        status: "failed".to_string(),
                    },
                    "failed room status",
                );
                self.terminate(
                    format!("WebRTC session failed: {error}"),
                    WebRtcRouterTermination::Failed(format!("WebRTC transport failed: {error}")),
                );
            }
            CrossNetworkEvent::AppPayload {
                data, packet_type, ..
            } => {
                submit_webrtc_router_event(
                    &self.router_tx,
                    &self.router_terminal_tx,
                    WebRtcRouterEvent::AppPayload(packet_type, data),
                );
                if self.router_terminal_tx.borrow().is_some() {
                    *terminal = true;
                }
            }
        }
    }
}

#[cfg(feature = "webrtc")]
fn webrtc_event_session_id(event: &CrossNetworkEvent) -> &str {
    match event {
        CrossNetworkEvent::TransportReady { session_id }
        | CrossNetworkEvent::PeerHintResolved { session_id, .. }
        | CrossNetworkEvent::HandshakeEstablished { session_id, .. }
        | CrossNetworkEvent::RekeyCommitted { session_id, .. }
        | CrossNetworkEvent::RekeyRejected { session_id, .. }
        | CrossNetworkEvent::AppPayload { session_id, .. }
        | CrossNetworkEvent::Status { session_id, .. }
        | CrossNetworkEvent::PeerLeft { session_id }
        | CrossNetworkEvent::Failed { session_id, .. } => session_id,
    }
}

#[cfg(feature = "webrtc")]
fn send_webrtc_json_checked<T: serde::Serialize>(
    handle: &skybridge_core::webrtc::WebRtcCrossNetworkHandle,
    msg: &T,
) -> Result<(), String> {
    let bytes =
        serde_json::to_vec(msg).map_err(|error| format!("WebRTC JSON encoding failed: {error}"))?;
    handle
        .send_app_payload(bytes)
        .map_err(|error| format!("WebRTC app-payload submission failed: {error}"))
}

#[cfg(feature = "webrtc")]
fn send_webrtc_file_response(
    handle: &skybridge_core::webrtc::WebRtcCrossNetworkHandle,
    msg: &CrossNetworkFileTransferMessage,
) -> Result<(), String> {
    let bytes =
        serde_json::to_vec(msg).map_err(|error| format!("WebRTC file encoding failed: {error}"))?;
    handle
        .send_app_payload_for(
            bytes,
            skybridge_core::webrtc::AppSecurePacketType::FileTransfer,
        )
        .map_err(|error| format!("WebRTC file submission failed: {error}"))
}

#[cfg(feature = "webrtc")]
fn build_pairing_identity_exchange(
    identity: &LocalIdentity,
    kem_public_keys: Vec<KemPublicKeyInfo>,
    presentation: &LocalPeerPresentation,
    pqc: bool,
) -> AppMessage {
    AppMessage::PairingIdentityExchange(PairingIdentityExchangePayload {
        file_transfer_port: None,
        capabilities: pqc.then(|| vec![skybridge_core::p2p::WEBRTC_SAS_CAPABILITY.to_string()]),
        protocol_identity_public_keys: Some(identity.advertised_protocol_identity_keys()),
        device_id: identity.device_id().to_string(),
        kem_public_keys,
        account_display_name: presentation.account_display_name.clone(),
        nebula_id: presentation.nebula_id.clone(),
        device_name: presentation.device_name.clone(),
        model_name: None,
        platform: Some("Ubuntu".to_string()),
        os_version: local_ubuntu_version_id(),
        chip: None,
        remote_video_formats: Some(supported_remote_video_formats()),
        sent_at: SwiftDateSeconds::now(),
    })
}

async fn request_persistent_peer_trust(
    ui_tx: BoundedUiSender<UiEvent>,
    prompt_id: String,
    transport: &'static str,
    pairing: ValidatedPairingIdentity,
    remember: Option<Arc<AtomicBool>>,
    mut shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    runtime_settings: RuntimeSettings,
) -> Result<Option<ApprovedPeerTrustTransaction>, String> {
    if shutdown.as_ref().is_some_and(service_shutdown_requested) {
        return Ok(None);
    }
    let device_id = pairing.peer().device_id.clone();
    let fingerprint = pairing.peer().public_key_fingerprint.clone();
    let verification_code = pairing.verification_code().to_string();
    let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
    ui_tx
        .try_send(UiEvent::PeerTrustPrompt {
            prompt_id: prompt_id.clone(),
            transport,
            device_id,
            fingerprint,
            verification_code: verification_code.clone(),
            remember,
            decision_tx,
        })
        .map_err(|_| "local peer-trust approval UI is unavailable".to_string())?;

    let approval = await_local_binary_approval(
        decision_rx,
        shutdown.as_mut(),
        &runtime_settings,
        tokio::time::Instant::now() + INBOUND_APPROVAL_DEADLINE,
    )
    .await;
    let _ = ui_tx.try_send(UiEvent::PeerTrustDismissed {
        prompt_id: prompt_id.clone(),
    });
    let approved = approval?;
    if !approved {
        return Ok(None);
    }
    if shutdown.as_ref().is_some_and(service_shutdown_requested) {
        let _ = ui_tx.try_send(UiEvent::PeerTrustDismissed { prompt_id });
        return Ok(None);
    }
    runtime_settings.require_current()?;

    let transaction =
        PairingAdmissionCoordinator::confirm_persistent_trust(pairing, &verification_code)
            .map_err(|error| format!("peer-trust confirmation failed: {error}"))?;
    Ok(Some(transaction))
}

async fn await_local_binary_approval(
    mut decision_rx: tokio::sync::oneshot::Receiver<bool>,
    mut shutdown: Option<&mut tokio::sync::watch::Receiver<bool>>,
    runtime_settings: &RuntimeSettings,
    deadline: tokio::time::Instant,
) -> Result<bool, String> {
    let mut validation = runtime_settings.subscribe_validation();
    loop {
        if tokio::time::Instant::now() >= deadline {
            return Ok(false);
        }
        if shutdown.as_deref().is_some_and(service_shutdown_requested) {
            return Err("approval owner closed before a decision was committed".to_string());
        }
        runtime_settings.require_current()?;

        let decision = tokio::select! {
            biased;
            changed = async {
                match shutdown.as_mut() {
                    Some(shutdown) => shutdown.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if changed.is_err() {
                    return Err("approval owner closed before a decision was committed".to_string());
                }
                continue;
            }
            changed = validation.changed() => {
                if changed.is_err() {
                    return Err("runtime settings validation owner closed".to_string());
                }
                validation.borrow_and_update();
                continue;
            }
            _ = tokio::time::sleep_until(deadline) => return Ok(false),
            decision = &mut decision_rx => decision,
        };

        if tokio::time::Instant::now() >= deadline {
            return Ok(false);
        }
        if shutdown.as_deref().is_some_and(service_shutdown_requested) {
            return Err("approval owner closed before a decision was committed".to_string());
        }
        runtime_settings.require_current()?;
        return Ok(matches!(decision, Ok(true)));
    }
}

#[cfg(feature = "webrtc")]
fn load_webrtc_trust_store<F>(load_store: F) -> Result<TrustStore, String>
where
    F: FnOnce() -> Result<TrustStore, TrustError>,
{
    load_store().map_err(|error| format!("Trust store unavailable: {error}"))
}

#[cfg(feature = "webrtc")]
fn validate_inbound_webrtc_peer(
    settings: &AppSettings,
    payload: &PairingIdentityExchangePayload,
    peer_identity: Option<&PeerIdentity>,
) -> Result<Option<String>, String> {
    let policy = connection_security_policy_from_settings(settings).trust;
    let peer_identity = peer_identity
        .ok_or_else(|| "Pairing identity arrived before peer authentication".to_string())?;
    let device_id = payload.device_id.trim();
    if device_id.is_empty() {
        return Err("Authenticated pairing payload is missing its device ID".to_string());
    }

    let authenticated_device_id = peer_identity.device_id.trim();
    let actual_fingerprint = peer_identity.public_key_fingerprint.trim();
    if authenticated_device_id.is_empty() || actual_fingerprint.is_empty() {
        return Err("Authenticated handshake peer identity is incomplete".to_string());
    }
    if authenticated_device_id != device_id {
        return Err(
            "Pairing device ID does not match the authenticated handshake peer".to_string(),
        );
    }
    enforce_inbound_trust_policy(policy, peer_identity).map_err(|err| err.to_string())?;
    Ok(Some(device_id.to_string()))
}

#[cfg(feature = "webrtc")]
fn authenticated_transfer_peer_evidence(
    claimed_device_id: Option<&str>,
    claimed_device_name: Option<String>,
    peer_identity: Option<&PeerIdentity>,
) -> Result<IncomingTransferPeerEvidence, String> {
    let peer_identity = peer_identity
        .ok_or_else(|| "File metadata arrived before peer authentication".to_string())?;
    let authenticated_device_id = peer_identity.device_id.trim();
    if authenticated_device_id.is_empty() || peer_identity.public_key_fingerprint.trim().is_empty()
    {
        return Err("Authenticated file peer identity is incomplete".to_string());
    }
    if let Some(claimed) = claimed_device_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        && claimed != authenticated_device_id
    {
        return Err("File sender ID does not match the authenticated handshake peer".to_string());
    }
    IncomingTransferPeerEvidence::authenticated(
        authenticated_device_id.to_string(),
        claimed_device_name,
        peer_identity.signing_algorithm,
        peer_identity.public_key_fingerprint.clone(),
    )
    .ok_or_else(|| "Authenticated file peer identity is incomplete".to_string())
}

#[cfg(feature = "webrtc")]
fn aggregate_webrtc_session_result(
    primary_error: Option<String>,
    close_result: Result<(), String>,
    cleanup_result: Result<(), String>,
    decoder_result: Result<(), String>,
) -> AppServiceResult {
    let failures = [
        primary_error.map(|error| format!("processing failed: {error}")),
        close_result
            .err()
            .map(|error| format!("transport close failed: {error}")),
        cleanup_result
            .err()
            .map(|error| format!("owned state cleanup failed: {error}")),
        decoder_result
            .err()
            .map(|error| format!("video decoder cleanup failed: {error}")),
    ];
    let mut message = String::from("WebRTC session failed");
    let mut count = 0_usize;
    for error in failures.into_iter().flatten() {
        message.push_str(if count == 0 { ": " } else { "; " });
        message.push_str(&error);
        count += 1;
    }
    if count == 0 { Ok(()) } else { Err(message) }
}

#[cfg(all(feature = "webrtc", test))]
async fn cleanup_webrtc_session_state(state: &WebRtcSessionState) -> Result<(), String> {
    cleanup_webrtc_session_state_until(
        state,
        tokio::time::Instant::now() + WEBRTC_SESSION_CLEANUP_TIMEOUT,
    )
    .await
}

#[cfg(feature = "webrtc")]
async fn cleanup_webrtc_session_state_until(
    state: &WebRtcSessionState,
    cleanup_deadline: tokio::time::Instant,
) -> Result<(), String> {
    state.closed.store(true, Ordering::Release);
    state.shutdown.send_replace(true);
    let mut failures = FailureSummary::default();
    let mut child_tasks = match state.child_tasks.lock() {
        Ok(mut tasks) => std::mem::take(&mut *tasks),
        Err(poisoned) => {
            failures.record(
                "WebRTC child-task registry was poisoned; exact owners were recovered".to_string(),
            );
            let mut tasks = poisoned.into_inner();
            std::mem::take(&mut *tasks)
        }
    };
    // Abort before the first await. If the router future itself is cancelled during
    // cleanup, dropping these handles cannot detach live child work.
    for task in &child_tasks {
        task.abort();
    }
    while let Some(mut task) = child_tasks.pop() {
        match tokio::time::timeout_at(cleanup_deadline, &mut task).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) if error.is_cancelled() => {}
            Ok(Err(error)) => failures.record(format!("WebRTC child task failed: {error}")),
            Err(_) => {
                task.abort();
                for pending in &child_tasks {
                    pending.abort();
                }
                failures.record(format!(
                    "{} WebRTC child task(s) exceeded the session cleanup deadline and were aborted",
                    child_tasks.len().saturating_add(1)
                ));
                break;
            }
        }
    }

    match tokio::time::timeout_at(cleanup_deadline, state.pending_transfers.lock()).await {
        Ok(mut pending) => pending.clear(),
        Err(_) => failures
            .record("WebRTC pending-transfer state exceeded the cleanup deadline".to_string()),
    }
    match tokio::time::timeout_at(cleanup_deadline, state.remote_approval.lock()).await {
        Ok(mut approval) => *approval = SessionPermissionApproval::Denied,
        Err(_) => failures
            .record("WebRTC remote-control approval exceeded the cleanup deadline".to_string()),
    }
    match tokio::time::timeout_at(cleanup_deadline, state.remote_view_approval.lock()).await {
        Ok(mut approval) => *approval = SessionPermissionApproval::Denied,
        Err(_) => {
            failures.record("WebRTC remote-view approval exceeded the cleanup deadline".to_string())
        }
    }
    match tokio::time::timeout_at(cleanup_deadline, state.pairing_trust.lock()).await {
        Ok(mut trust) => *trust = PairingTrustStatus::Denied,
        Err(_) => {
            failures.record("WebRTC pairing-trust state exceeded the cleanup deadline".to_string())
        }
    }
    let transfers =
        match tokio::time::timeout_at(cleanup_deadline, state.inbound_transfers.lock()).await {
            Ok(mut inbound) => inbound
                .drain()
                .map(|(_, transfer)| transfer)
                .collect::<Vec<_>>(),
            Err(_) => {
                failures.record(
                    "WebRTC inbound-transfer registry exceeded the cleanup deadline".to_string(),
                );
                Vec::new()
            }
        };
    for transfer in transfers {
        match tokio::time::timeout_at(cleanup_deadline, transfer.lock()).await {
            Ok(mut transfer) => {
                if let Some(transaction) = transfer.transaction.take() {
                    match tokio::time::timeout_at(cleanup_deadline, transaction.abort()).await {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => failures
                            .record(format!("inbound file transaction abort failed: {error}")),
                        Err(_) => failures.record(
                            "inbound file transaction abort exceeded the cleanup deadline"
                                .to_string(),
                        ),
                    }
                }
            }
            Err(_) => failures
                .record("inbound file transaction lock exceeded the cleanup deadline".to_string()),
        }
    }
    match tokio::time::timeout_at(cleanup_deadline, state.terminal_file_receipts.lock()).await {
        Ok(mut receipts) => receipts.clear(),
        Err(_) => failures
            .record("WebRTC terminal file receipts exceeded the cleanup deadline".to_string()),
    }
    failures.into_result("WebRTC session cleanup failed")
}

/// Pick a displayable, re-sendable sibling. Publication still uses the
/// atomic no-clobber transaction, since another receiver may race this lookup.
fn unique_destination(base: &std::path::Path, name: &str) -> std::io::Result<std::path::PathBuf> {
    use skybridge_core::transfer::{InboundTransferLimits, validate_transfer_file_name};
    use std::io::{Error, ErrorKind};

    let limit = InboundTransferLimits::default().max_file_name_bytes;
    validate_transfer_file_name(name, limit)?;
    let first = name
        .chars()
        .next()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "missing file name"))?;
    for index in 0..1000 {
        let candidate = if index == 0 {
            base.join(name)
        } else {
            let suffix = format!(" ({index})");
            let room = limit - suffix.len();
            // Treat a dotfile or an extension that leaves no room for a
            // stem as one name, so a partial extension never becomes a type.
            let (stem, extension) = name
                .rfind('.')
                .filter(|&pos| pos != 0 && name.len() - pos + first.len_utf8() <= room)
                .map_or((name, ""), |pos| name.split_at(pos));
            let end = stem.floor_char_boundary(room - extension.len());
            let copy = format!("{}{suffix}{extension}", &stem[..end]);
            validate_transfer_file_name(&copy, limit)?;
            base.join(copy)
        };
        // A dangling link also occupies a name. Do not follow it, and do
        // not assume a file is absent when the directory is unreadable.
        match candidate.symlink_metadata() {
            Ok(_) => continue,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(candidate),
            Err(error) => return Err(error),
        }
    }
    Err(Error::new(
        ErrorKind::AlreadyExists,
        "too many copies with this file name",
    ))
}

#[test]
fn collision_names_stay_within_the_receipt_and_forwarding_budget() {
    use skybridge_core::transfer::validate_transfer_file_name;
    let folder = tempfile::tempdir().unwrap();
    let root = folder.path();
    for original in [
        format!("{}.bin", "a".repeat(251)),
        format!("{}.png", "图".repeat(83)),
        format!("{}.zip", "🎵".repeat(62)),
        format!("s.{}", "f".repeat(253)),
        "notes .final.txt".into(),
        ".profile".into(),
    ] {
        validate_transfer_file_name(&original, 255).unwrap();
        let first = root.join(&original);
        std::fs::write(&first, b"keep").unwrap();
        for index in 1..=12 {
            let chosen = unique_destination(root, &original).unwrap();
            let name = chosen.file_name().and_then(|value| value.to_str()).unwrap();
            validate_transfer_file_name(name, 255).expect("the saved copy must remain sendable");
            assert!(name.contains(&format!(" ({index})")));
            assert_eq!(chosen.parent(), Some(root));
            if original.ends_with(".bin")
                || original.ends_with(".zip")
                || original.ends_with(".png")
            {
                assert_eq!(chosen.extension(), first.extension());
            }
            if original == "notes .final.txt" {
                assert_eq!(name, format!("notes .final ({index}).txt"));
            }
            std::fs::File::create_new(&chosen).unwrap();
        }
        assert_eq!(std::fs::read(&first).unwrap(), b"keep");
    }
}

#[test]
fn collision_lookup_rejects_unsafe_paths_and_exhaustion() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for invalid in ["", "../other", r"folder\file", ".", "nul\0file", " file "] {
        assert!(unique_destination(root, invalid).is_err());
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("absent"), root.join("link")).unwrap();
        assert_eq!(
            unique_destination(root, "link").unwrap(),
            root.join("link (1)")
        );
    }
    let file = root.join("full.txt");
    std::fs::write(&file, b"keep").unwrap();
    for copy in 1..1000 {
        std::fs::hard_link(&file, root.join(format!("full ({copy}).txt"))).unwrap();
    }
    assert_eq!(
        unique_destination(root, "full.txt").unwrap_err().kind(),
        std::io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit = 0usize;
    while size >= 1024.0 && unit + 1 < UNITS.len() {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else {
        format!("{:.1} {}", size, UNITS[unit])
    }
}

fn incoming_transfer_sender_label(request: &IncomingTransferRequest) -> String {
    let sender = request
        .peer_evidence
        .device_name()
        .or_else(|| request.peer_evidence.device_id())
        .unwrap_or("Unknown device");
    if request.peer_evidence.is_authenticated() {
        sender.to_string()
    } else {
        format!("{sender} (unverified sender)")
    }
}

fn finalize_incoming_transfer_decision(
    app: &adw::Application,
    pending: &Rc<RefCell<HashMap<String, PendingIncomingTransfer>>>,
    prompt_id: &str,
    decision: IncomingTransferDecision,
) {
    let entry = pending.borrow_mut().remove(prompt_id);
    if let Some(entry) = entry {
        app.withdraw_notification(&entry.notification_id);
        let _ = entry.decision_tx.send(decision);
    }
}

fn present_incoming_transfer_dialog(
    parent: adw::ApplicationWindow,
    pending: Rc<RefCell<HashMap<String, PendingIncomingTransfer>>>,
    prompt_id: String,
    prompt_overlay: Rc<PromptOverlay>,
    active_prompt: Rc<RefCell<ActivePrompt>>,
    confirm_overwrite: bool,
) {
    let request = pending
        .borrow()
        .get(&prompt_id)
        .map(|entry| entry.request.clone());
    let Some(request) = request else {
        return;
    };

    parent.present();

    let sender = incoming_transfer_sender_label(&request);
    let save_path = request.target_dir.join(&request.file_name);
    let details = format!(
        "{} wants to send {} ({}).",
        sender,
        request.file_name,
        format_bytes(request.file_size)
    );
    let body = if confirm_overwrite && save_path.exists() {
        format!(
            "{}\nExisting file will require an overwrite confirmation.",
            details
        )
    } else {
        details
    };
    *active_prompt.borrow_mut() = ActivePrompt::IncomingReview { prompt_id };
    prompt_overlay.configure("Incoming Transfer", &body, "Decline", "Allow", false);
    prompt_overlay.show();
}

fn finalize_remote_control_decision(
    app: &adw::Application,
    pending: &Rc<RefCell<HashMap<String, PendingRemoteControl>>>,
    prompt_id: &str,
    allow: bool,
) {
    let entry = pending.borrow_mut().remove(prompt_id);
    if let Some(entry) = entry {
        app.withdraw_notification(&entry.notification_id);
        let _ = entry.decision_tx.send(allow);
    }
}

fn finalize_remote_view_decision(
    app: &adw::Application,
    pending: &Rc<RefCell<HashMap<String, PendingRemoteView>>>,
    prompt_id: &str,
    allow: bool,
) {
    if let Some(entry) = pending.borrow_mut().remove(prompt_id) {
        app.withdraw_notification(&entry.notification_id);
        let _ = entry.decision_tx.send(allow);
    }
}

fn finalize_peer_trust_decision(
    app: &adw::Application,
    pending: &Rc<RefCell<HashMap<String, PendingPeerTrust>>>,
    prompt_id: &str,
    allow: bool,
) {
    if let Some(entry) = pending.borrow_mut().remove(prompt_id) {
        app.withdraw_notification(&entry.notification_id);
        let _ = entry.decision_tx.send(allow);
    }
}

fn finalize_screen_sharing_decision(
    app: &adw::Application,
    pending: &Rc<RefCell<HashMap<String, PendingScreenSharing>>>,
    connection_id: &str,
    allow: bool,
) {
    if let Some(entry) = pending.borrow_mut().remove(connection_id) {
        app.withdraw_notification(&entry.notification_id);
        let approved = allow && entry.display.is_none_or(sharing_display::Picker::confirm);
        let _ = entry.decision_tx.send(approved);
    }
}

fn present_remote_control_dialog(
    parent: adw::ApplicationWindow,
    pending: Rc<RefCell<HashMap<String, PendingRemoteControl>>>,
    prompt_id: String,
    prompt_overlay: Rc<PromptOverlay>,
    active_prompt: Rc<RefCell<ActivePrompt>>,
) {
    let entry = pending.borrow().get(&prompt_id).map(|entry| {
        (
            entry.sender_device_id.clone(),
            entry.sender_device_name.clone(),
            entry.clipboard,
        )
    });
    let Some((sender_device_id, sender_device_name, clipboard)) = entry else {
        return;
    };

    parent.present();

    use skybridge_ui::utils::localized_text as tr;
    let sender = sender_device_name
        .or(sender_device_id)
        .unwrap_or_else(|| tr("未知设备", "Unknown device", "不明な端末").into());
    let description = if clipboard {
        tr(
            "此设备请求键鼠控制，并双向同步新复制的文字和图片。",
            "This device is requesting keyboard and mouse control and two-way sharing of newly copied text and images.",
            "この端末がキーとマウスの操作、新しくコピーしたテキストと画像の双方向共有を要求しています。",
        )
    } else {
        tr(
            "此设备请求使用键盘和鼠标控制本机。",
            "This device is requesting keyboard and mouse control.",
            "この端末がキーとマウスの操作を要求しています。",
        )
    };
    let details = format!("{sender}\n{description}");
    *active_prompt.borrow_mut() = ActivePrompt::RemoteReview { prompt_id };
    prompt_overlay.configure(
        tr(
            "远程控制请求",
            "Remote control request",
            "リモート操作の要求",
        ),
        &details,
        tr("仅查看", "View only", "閲覧のみ"),
        tr("允许", "Allow", "許可"),
        false,
    );
    prompt_overlay.show();
}

fn present_remote_view_dialog(
    parent: adw::ApplicationWindow,
    pending: Rc<RefCell<HashMap<String, PendingRemoteView>>>,
    prompt_id: String,
    prompt_overlay: Rc<PromptOverlay>,
    active_prompt: Rc<RefCell<ActivePrompt>>,
) {
    let sender = pending
        .borrow()
        .get(&prompt_id)
        .map(|entry| entry.sender_device_id.clone());
    let Some(sender) = sender else {
        return;
    };
    parent.present();
    *active_prompt.borrow_mut() = ActivePrompt::RemoteViewReview { prompt_id };
    prompt_overlay.configure(
        "Remote Screen Request",
        &format!(
            "View the screen shared by {sender}? The authenticated fingerprint matches the pinned peer."
        ),
        "Decline",
        "View Screen",
        false,
    );
    prompt_overlay.show();
}

fn present_peer_trust_dialog(
    parent: adw::ApplicationWindow,
    pending: Rc<RefCell<HashMap<String, PendingPeerTrust>>>,
    prompt_id: String,
    prompt_overlay: Rc<PromptOverlay>,
    active_prompt: Rc<RefCell<ActivePrompt>>,
) {
    let details = pending.borrow().get(&prompt_id).map(|entry| {
        (
            entry.transport,
            entry.device_id.clone(),
            entry.fingerprint.clone(),
            entry.verification_code.clone(),
            entry.remember.is_some(),
        )
    });
    let Some((transport, device, fingerprint, verification_code, supports_remember)) = details
    else {
        return;
    };
    parent.present();
    *active_prompt.borrow_mut() = ActivePrompt::PeerTrustReview { prompt_id };
    use skybridge_ui::utils::localized_text as tr;
    let compare = tr(
        "请核对两台设备上的六位号码。",
        "Check that all six digits match on both devices.",
        "両方のデバイスの6桁のコードが一致することを確認してください。",
    );
    let (body, accept) = if transport == "WebRTC" {
        let detail = if supports_remember {
            tr(
                "双方确认后才能连接。",
                "Both devices must confirm.",
                "接続には双方の確認が必要です。",
            )
        } else {
            tr(
                "仅本次连接有效。",
                "Approval applies to this connection only.",
                "今回の接続にのみ有効です。",
            )
        };
        (
            format!("{compare} {detail}\n\n{verification_code}"),
            if supports_remember {
                tr("号码一致", "Codes match", "コードが一致")
            } else {
                tr(
                    "号码一致，仅允许本次",
                    "Codes match, allow once",
                    "一致、今回のみ許可",
                )
            },
        )
    } else {
        let id = tr("设备", "Device", "デバイス");
        let key = tr(
            "身份指纹",
            "Identity fingerprint",
            "識別鍵のフィンガープリント",
        );
        (
            format!("{compare}\n\n{verification_code}\n\n{id}  {device}\n{key}  {fingerprint}"),
            tr(
                "号码一致，配对",
                "Codes match, pair",
                "一致、ペアリングする",
            ),
        )
    };
    prompt_overlay.configure(
        tr("核对设备身份", "Verify device identity", "デバイスの確認"),
        &body,
        tr("号码不一致", "Codes differ", "コードが異なる"),
        accept,
        false,
    );
    prompt_overlay.remember.set_label(Some(tr(
        "记住这台设备",
        "Remember this device",
        "このデバイスを記憶する",
    )));
    prompt_overlay.remember.set_visible(supports_remember);
    prompt_overlay.show();
}

fn next_waiting_review<'a>(
    entries: impl Iterator<Item = (&'a String, std::time::Instant)>,
    active: &ActivePrompt,
) -> Option<String> {
    if !matches!(active, ActivePrompt::Hidden) {
        return None;
    }
    entries
        .min_by_key(|(id, at)| (*at, *id))
        .map(|(id, _)| id.clone())
}

fn next_peer_trust_prompt(
    pending: &HashMap<String, PendingPeerTrust>,
    active: &ActivePrompt,
) -> Option<String> {
    next_waiting_review(
        pending
            .iter()
            .filter(|(_, v)| !v.decision_tx.is_closed())
            .map(|(id, v)| (id, v.received_at)),
        active,
    )
}

fn present_next_incoming_review(
    app: &adw::Application,
    pending: &RefCell<HashMap<String, PendingIncomingTransfer>>,
    active: &RefCell<ActivePrompt>,
) {
    let next = next_waiting_review(
        pending
            .borrow()
            .iter()
            .filter(|(_, v)| !v.decision_tx.is_closed())
            .map(|(id, v)| (id, v.received_at)),
        &active.borrow(),
    );
    if let Some(id) = next {
        app.activate_action("incoming-review", Some(&id.to_variant()));
    }
}

fn present_next_peer_trust_dialog(
    parent: adw::ApplicationWindow,
    pending: Rc<RefCell<HashMap<String, PendingPeerTrust>>>,
    prompt_overlay: Rc<PromptOverlay>,
    active_prompt: Rc<RefCell<ActivePrompt>>,
) {
    let next = next_peer_trust_prompt(&pending.borrow(), &active_prompt.borrow());
    if let Some(prompt_id) = next {
        present_peer_trust_dialog(parent, pending, prompt_id, prompt_overlay, active_prompt);
    }
}

fn screen_sharing_text(sender: &str, system_audio: bool) -> (&'static str, String, &'static str) {
    use skybridge_ui::utils::localized_text as tr;
    if system_audio {
        (
            tr(
                "系统声音共享请求",
                "System audio request",
                "システム音声の共有要求",
            ),
            format!(
                "{}\n{sender}",
                tr(
                    "同时共享本机播放的声音吗？包含其他应用的声音，不会打开麦克风。拒绝将取消本次共享。",
                    "Also share system audio, including other apps? The microphone stays off. Declining cancels this share.",
                    "他のアプリを含むシステム音声も共有しますか？マイクは使いません。拒否すると今回の共有は中止されます。",
                )
            ),
            tr("共享系统声音", "Share system audio", "システム音声を共有"),
        )
    } else {
        (
            tr("屏幕共享请求", "Screen sharing request", "画面共有の要求"),
            format!(
                "{}\n{sender}",
                tr(
                    "向以下已验证设备共享本机屏幕吗？",
                    "Share this screen with the following verified device?",
                    "この認証済みデバイスに画面を共有しますか？",
                )
            ),
            tr("共享屏幕", "Share screen", "画面を共有"),
        )
    }
}

fn present_screen_sharing_dialog(
    parent: adw::ApplicationWindow,
    pending: Rc<RefCell<HashMap<String, PendingScreenSharing>>>,
    connection_id: String,
    prompt_overlay: Rc<PromptOverlay>,
    active_prompt: Rc<RefCell<ActivePrompt>>,
) {
    let sender = pending.borrow().get(&connection_id).map(|entry| {
        (
            entry.sender_device_id.clone(),
            entry.system_audio,
            entry.display.as_ref().map(|picker| picker.row.clone()),
        )
    });
    let Some((sender, system_audio, display)) = sender else {
        return;
    };
    use skybridge_ui::utils::localized_text as tr;
    let (title, body, grant) = screen_sharing_text(&sender, system_audio);
    parent.present();
    *active_prompt.borrow_mut() = ActivePrompt::ScreenShareReview { connection_id };
    prompt_overlay.configure(title, &body, tr("拒绝", "Decline", "拒否"), grant, false);
    if let Some(display) = display {
        prompt_overlay.display.append(&display);
        prompt_overlay.display.set_visible(true);
    }
    prompt_overlay.show();
}

#[cfg(feature = "webrtc")]
async fn ensure_input_handler(
    input: &mut Option<UnifiedInputHandler>,
) -> Result<&UnifiedInputHandler, String> {
    if input.is_none() {
        let mut h = UnifiedInputHandler::new()
            .map_err(|error| format!("local input handler creation failed: {error}"))?;
        h.initialize()
            .await
            .map_err(|error| format!("local input handler initialization failed: {error}"))?;
        *input = Some(h);
    }
    input
        .as_ref()
        .ok_or_else(|| "local input handler was not retained after initialization".to_string())
}

#[cfg(feature = "webrtc")]
async fn exact_trusted_webrtc_peer(
    handle: &Arc<skybridge_core::webrtc::WebRtcCrossNetworkHandle>,
    state: &WebRtcSessionState,
) -> Result<PeerIdentity, String> {
    let (peer, transcript) = handle
        .current_pairing_owner()
        .await
        .ok_or("peer authentication is unavailable")?;
    let (require_memory, stamp) = match &*state.pairing_trust.lock().await {
        PairingTrustStatus::Trusted(binding, remembered, stamp)
            if binding.matches(&peer, &transcript) =>
        {
            (*remembered, *stamp)
        }
        _ => return Err("peer has not been approved for this handshake".into()),
    };
    if handle.is_closed() || state.closed.load(Ordering::Acquire) {
        return Err("peer session ended".into());
    }
    for _ in 0..3 {
        let revision = TrustStore::revision();
        if let Some((cached_revision, cached)) = state.trusted_peer.lock().await.as_ref()
            && *cached_revision == revision
            && cached.device_id == peer.device_id
            && cached.signing_algorithm == peer.signing_algorithm
            && cached.public_key_fingerprint == peer.public_key_fingerprint
        {
            return Ok(peer);
        }
        let store = load_webrtc_trust_store(TrustStore::load)?;
        let remembered = store
            .remembers_webrtc_authority(&peer)
            .map_err(|e| e.to_string())?;
        if stamp.is_some() && stamp != store.pairing_stamp(&peer.device_id) {
            return Err("the approved pairing changed".into());
        }
        if require_memory && !remembered {
            return Err("the remembered device was revoked".into());
        }
        if TrustStore::revision() != revision {
            continue;
        }
        *state.trusted_peer.lock().await = Some((revision, peer.clone()));
        return Ok(peer);
    }
    Err("trust authority changed repeatedly during capability validation".to_string())
}

#[cfg(feature = "webrtc")]
async fn remote_view_is_approved(
    handle: &Arc<skybridge_core::webrtc::WebRtcCrossNetworkHandle>,
    state: &WebRtcSessionState,
) -> Result<bool, String> {
    if state.closed.load(Ordering::Acquire) {
        return Ok(false);
    }
    let mut approval = state.remote_view_approval.lock().await;
    match *approval {
        SessionPermissionApproval::Approved => Ok(true),
        SessionPermissionApproval::Denied | SessionPermissionApproval::Pending => Ok(false),
        SessionPermissionApproval::Unknown => {
            *approval = SessionPermissionApproval::Pending;
            drop(approval);
            let peer_identity = exact_trusted_webrtc_peer(handle, state).await?;
            let ui_tx = state.ui_tx.clone();
            let approval_state = Arc::clone(&state.remote_view_approval);
            let closed = Arc::clone(&state.closed);
            let mut shutdown = state.shutdown.subscribe();
            let runtime_settings = state.runtime_settings.clone();
            let prompt_id = new_local_prompt_id();
            let prompt_id_for_dismissal = prompt_id.clone();
            let spawn_result = spawn_webrtc_session_task(state, async move {
                if closed.load(Ordering::Acquire) {
                    *approval_state.lock().await = SessionPermissionApproval::Denied;
                    return;
                }
                let (decision_tx, decision_rx) = tokio::sync::oneshot::channel::<bool>();
                if ui_tx
                    .try_send(UiEvent::RemoteViewPrompt {
                        prompt_id,
                        sender_device_id: peer_identity.device_id,
                        decision_tx,
                    })
                    .is_err()
                {
                    *approval_state.lock().await = SessionPermissionApproval::Denied;
                    return;
                }
                let allow = await_local_binary_approval(
                    decision_rx,
                    Some(&mut shutdown),
                    &runtime_settings,
                    tokio::time::Instant::now() + INBOUND_APPROVAL_DEADLINE,
                )
                .await
                .unwrap_or_else(|error| {
                    tracing::error!(%error, "remote-view approval was invalidated");
                    false
                });
                let _ = ui_tx.try_send(UiEvent::RemoteViewDismissed {
                    prompt_id: prompt_id_for_dismissal,
                });
                let mut approval = approval_state.lock().await;
                *approval = if allow
                    && !closed.load(Ordering::Acquire)
                    && runtime_settings.require_current().is_ok()
                {
                    SessionPermissionApproval::Approved
                } else {
                    SessionPermissionApproval::Denied
                };
            })
            .await;
            if let Err(reason) = spawn_result {
                *state.remote_view_approval.lock().await = SessionPermissionApproval::Denied;
                return Err(format!(
                    "failed to start WebRTC remote-view approval task: {reason}"
                ));
            }
            Ok(false)
        }
    }
}

#[cfg(feature = "webrtc")]
fn report_remote_control_failure(
    session_id: &str,
    state: &WebRtcSessionState,
    message: impl Into<String>,
) {
    let _ = state
        .dashboard_tx
        .try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
            message: format!("Remote control rejected: {}", message.into()),
            phase: ConnectionPhase::Failed,
            connection_id: Some(session_id.to_string()),
            peer_id: None,
            peer_name: None,
            streaming: None,
        }));
}

#[cfg(feature = "webrtc")]
fn webrtc_file_error(
    transfer_id: &str,
    message: impl Into<String>,
) -> CrossNetworkFileTransferMessage {
    CrossNetworkFileTransferMessage {
        message: Some(message.into()),
        ..CrossNetworkFileTransferMessage::new(
            CrossNetworkFileTransferOp::Error,
            transfer_id.to_string(),
        )
    }
}

#[cfg(feature = "webrtc")]
fn validate_webrtc_transfer_id(transfer_id: &str) -> Result<(), String> {
    let parsed =
        uuid::Uuid::parse_str(transfer_id).map_err(|_| "transferId must be a UUID".to_string())?;
    if transfer_id.len() != 36
        || transfer_id.trim() != transfer_id
        || parsed.is_nil()
        || parsed.hyphenated().to_string() != transfer_id
    {
        return Err("transferId must be a non-nil canonical UUID".to_string());
    }
    Ok(())
}

#[cfg(feature = "webrtc")]
fn require_sha256(field: &str, value: Option<&[u8]>) -> Result<[u8; 32], String> {
    value
        .ok_or_else(|| format!("{field} is required"))?
        .try_into()
        .map_err(|_| format!("{field} must contain exactly 32 bytes"))
}

#[cfg(feature = "webrtc")]
fn validate_optional_visible_field(
    field: &str,
    value: Option<&str>,
    maximum_bytes: usize,
) -> Result<(), String> {
    if let Some(value) = value
        && (value.len() > maximum_bytes || value.chars().any(is_unsafe_visible_char))
    {
        return Err(format!("{field} is invalid"));
    }
    Ok(())
}

#[cfg(feature = "webrtc")]
enum ValidatedWebRtcFileOperation {
    Metadata {
        transfer_id: String,
        sender_device_id: String,
        sender_device_name: Option<String>,
        file_name: String,
        file_size: i64,
        chunk_size: i32,
        total_chunks: i32,
        mime_type: Option<String>,
    },
    Chunk {
        transfer_id: String,
        chunk_index: i32,
        chunk_data: Vec<u8>,
        chunk_sha256: [u8; 32],
        raw_size: Option<i32>,
    },
    Complete {
        transfer_id: String,
        received_bytes: i64,
        file_sha256: Vec<u8>,
        proof: Option<FileMerkleProof>,
    },
    Cancel {
        transfer_id: String,
    },
    Response {
        op: CrossNetworkFileTransferOp,
    },
}

#[cfg(feature = "webrtc")]
fn validate_webrtc_file_operation_shape(
    message: CrossNetworkFileTransferMessage,
) -> Result<ValidatedWebRtcFileOperation, String> {
    if message.version != 1 {
        return Err("Unsupported file-transfer version".to_string());
    }
    validate_webrtc_transfer_id(&message.transfer_id)?;

    let has_peer_or_metadata = message.sender_device_id.is_some()
        || message.sender_device_name.is_some()
        || message.file_name.is_some()
        || message.file_size.is_some()
        || message.chunk_size.is_some()
        || message.total_chunks.is_some()
        || message.mime_type.is_some();
    let has_chunk = message.chunk_index.is_some()
        || message.chunk_data.is_some()
        || message.chunk_sha256.is_some()
        || message.raw_size.is_some();
    let has_unsupported_extension = message.nonce.is_some()
        || message.encryption.is_some()
        || message.missing_chunks.is_some()
        || message.batch_id.is_some()
        || message.batch_index.is_some()
        || message.batch_total.is_some()
        || message.relative_path.is_some();

    let proof = FileMerkleProof::from_wire(
        message.merkle_root.as_deref(),
        message.merkle_root_signature.as_deref(),
        message.merkle_root_signature_alg.as_deref(),
    )?;
    if proof.is_some() && message.op != CrossNetworkFileTransferOp::Complete {
        return Err("File Merkle proof is only valid on completion".into());
    }

    if has_unsupported_extension {
        return Err("Unsupported file-transfer v1 extension".to_string());
    }

    match message.op {
        CrossNetworkFileTransferOp::Metadata => {
            if message.sender_device_id.is_none()
                || message.file_name.is_none()
                || message.file_size.is_none()
                || message.chunk_size.is_none()
                || message.total_chunks.is_none()
                || has_chunk
                || message.received_bytes.is_some()
                || message.file_sha256.is_some()
                || message.message.is_some()
            {
                return Err("Invalid metadata operation shape".to_string());
            }
            Ok(ValidatedWebRtcFileOperation::Metadata {
                transfer_id: message.transfer_id,
                sender_device_id: message
                    .sender_device_id
                    .ok_or_else(|| "senderDeviceId is required".to_string())?,
                sender_device_name: message.sender_device_name,
                file_name: message
                    .file_name
                    .ok_or_else(|| "fileName is required".to_string())?,
                file_size: message
                    .file_size
                    .ok_or_else(|| "fileSize is required".to_string())?,
                chunk_size: message
                    .chunk_size
                    .ok_or_else(|| "chunkSize is required".to_string())?,
                total_chunks: message
                    .total_chunks
                    .ok_or_else(|| "totalChunks is required".to_string())?,
                mime_type: message.mime_type,
            })
        }
        CrossNetworkFileTransferOp::Chunk => {
            if has_peer_or_metadata
                || message.chunk_index.is_none()
                || message.chunk_data.is_none()
                || message.chunk_sha256.is_none()
                || message.received_bytes.is_some()
                || message.file_sha256.is_some()
                || message.message.is_some()
            {
                return Err("Invalid chunk operation shape".to_string());
            }
            Ok(ValidatedWebRtcFileOperation::Chunk {
                transfer_id: message.transfer_id,
                chunk_index: message
                    .chunk_index
                    .ok_or_else(|| "chunkIndex is required".to_string())?,
                chunk_data: message
                    .chunk_data
                    .ok_or_else(|| "chunkData is required".to_string())?,
                chunk_sha256: require_sha256("chunkSha256", message.chunk_sha256.as_deref())?,
                raw_size: message.raw_size,
            })
        }
        CrossNetworkFileTransferOp::Complete => {
            if has_peer_or_metadata
                || has_chunk
                || message.received_bytes.is_none()
                || message.file_sha256.is_none()
                || message.message.is_some()
            {
                return Err("Invalid completion operation shape".to_string());
            }
            Ok(ValidatedWebRtcFileOperation::Complete {
                proof,
                transfer_id: message.transfer_id,
                received_bytes: message
                    .received_bytes
                    .ok_or_else(|| "receivedBytes is required".to_string())?,
                file_sha256: message
                    .file_sha256
                    .ok_or_else(|| "fileSha256 is required".to_string())?,
            })
        }
        CrossNetworkFileTransferOp::Cancel => {
            if has_peer_or_metadata
                || has_chunk
                || message.received_bytes.is_some()
                || message.file_sha256.is_some()
            {
                return Err("Invalid cancellation operation shape".to_string());
            }
            validate_optional_visible_field("message", message.message.as_deref(), 512)?;
            Ok(ValidatedWebRtcFileOperation::Cancel {
                transfer_id: message.transfer_id,
            })
        }
        CrossNetworkFileTransferOp::MetadataAck
        | CrossNetworkFileTransferOp::ChunkAck
        | CrossNetworkFileTransferOp::CompleteAck
        | CrossNetworkFileTransferOp::Error => {
            Ok(ValidatedWebRtcFileOperation::Response { op: message.op })
        }
    }
}

#[cfg(feature = "webrtc")]
async fn pending_webrtc_metadata_is_current(
    state: &WebRtcSessionState,
    binding: &Arc<WebRtcFileMetadataBinding>,
) -> bool {
    state
        .pending_transfers
        .lock()
        .await
        .get(&binding.transfer_id)
        .is_some_and(|current| Arc::ptr_eq(current, binding))
}

#[cfg(feature = "webrtc")]
async fn remove_pending_webrtc_metadata(
    state: &WebRtcSessionState,
    binding: &Arc<WebRtcFileMetadataBinding>,
) {
    let mut pending = state.pending_transfers.lock().await;
    if pending
        .get(&binding.transfer_id)
        .is_some_and(|current| Arc::ptr_eq(current, binding))
    {
        pending.remove(&binding.transfer_id);
    }
}

#[cfg(feature = "webrtc")]
async fn remove_webrtc_inbound_owner(
    state: &WebRtcSessionState,
    transfer_id: &str,
    expected: &Arc<tokio::sync::Mutex<WebRtcInboundFileTransfer>>,
) {
    let mut transfers = state.inbound_transfers.lock().await;
    if transfers
        .get(transfer_id)
        .is_some_and(|current| Arc::ptr_eq(current, expected))
    {
        transfers.remove(transfer_id);
    }
}

#[cfg(feature = "webrtc")]
async fn abort_webrtc_inbound_transfer(state: &WebRtcSessionState, transfer_id: &str) {
    let inbound = {
        let mut pending = state.pending_transfers.lock().await;
        pending.remove(transfer_id);
        state.inbound_transfers.lock().await.remove(transfer_id)
    };
    if let Some(inbound) = inbound {
        let transaction = inbound.lock().await.transaction.take();
        if let Some(transaction) = transaction
            && let Err(error) = transaction.abort().await
        {
            tracing::error!(%error, "failed to remove aborted inbound partial file");
        }
    }
}

#[cfg(feature = "webrtc")]
fn report_webrtc_file_completion(
    state: &WebRtcSessionState,
    metadata: WebRtcFileMetadataBinding,
    sender_device_id: Option<String>,
    sender_device_name: Option<String>,
    save_path: Option<PathBuf>,
    received_bytes: u64,
    error: Option<String>,
) {
    let success = error.is_none() && save_path.is_some();
    let _ = state.ui_tx.try_send(UiEvent::IncomingTransferCompleted(
        IncomingTransferCompleted {
            source: IncomingTransferSource::WebRtcDataChannel,
            transfer_id: metadata.transfer_id,
            file_name: metadata.file_name,
            save_path,
            success,
            received_bytes,
            error,
            sender_device_id,
            sender_device_name,
        },
    ));
}

#[cfg(feature = "webrtc")]
fn completion_ack_from_receipt(
    receipt: &WebRtcTerminalFileReceipt,
) -> CrossNetworkFileTransferMessage {
    let mut acknowledgement = CrossNetworkFileTransferMessage::new(
        CrossNetworkFileTransferOp::CompleteAck,
        receipt.transfer_id.clone(),
    );
    acknowledgement.received_bytes = Some(receipt.committed_received_bytes as i64);
    acknowledgement.file_sha256 = Some(receipt.committed_sha256.to_vec());
    acknowledgement
}

#[cfg(feature = "webrtc")]
async fn handle_webrtc_file_transfer_message(
    handle: &Arc<skybridge_core::webrtc::WebRtcCrossNetworkHandle>,
    settings: &AppSettings,
    state: &WebRtcSessionState,
    message: CrossNetworkFileTransferMessage,
    encoded_payload_bytes: usize,
) -> Result<(), String> {
    if state.closed.load(Ordering::Acquire) {
        return Ok(());
    }
    let error_transfer_id = message.transfer_id.clone();
    let is_completion = message.op == CrossNetworkFileTransferOp::Complete;
    let operation = match validate_webrtc_file_operation_shape(message) {
        Ok(operation) => operation,
        Err(reason) => {
            // A peer cannot retry a rejected extension as a weaker SHA-only
            // completion on the same authorized transaction.
            if is_completion {
                abort_webrtc_inbound_transfer(state, &error_transfer_id).await;
            }
            send_webrtc_file_response(
                handle.as_ref(),
                &webrtc_file_error(&error_transfer_id, reason),
            )?;
            return Ok(());
        }
    };
    if encoded_payload_bytes == 0 || encoded_payload_bytes > MAX_WEBRTC_ENCODED_FILE_MESSAGE_BYTES {
        send_webrtc_file_response(
            handle.as_ref(),
            &webrtc_file_error(&error_transfer_id, "Encoded file message is too large"),
        )?;
        return Ok(());
    }

    if matches!(
        &operation,
        ValidatedWebRtcFileOperation::Metadata { .. }
            | ValidatedWebRtcFileOperation::Chunk { .. }
            | ValidatedWebRtcFileOperation::Complete { .. }
    ) && let Err(reason) = state.runtime_settings.require_webrtc_files()
    {
        abort_webrtc_inbound_transfer(state, &error_transfer_id).await;
        send_webrtc_file_response(handle, &webrtc_file_error(&error_transfer_id, reason))?;
        return Ok(());
    }

    match operation {
        ValidatedWebRtcFileOperation::Metadata {
            transfer_id,
            sender_device_id,
            sender_device_name,
            file_name,
            file_size,
            chunk_size,
            total_chunks,
            mime_type,
        } => {
            if encoded_payload_bytes > state.inbound_governor.limits().max_metadata_bytes {
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, "Encoded metadata is too large"),
                )?;
                return Ok(());
            }
            let file_size = match u64::try_from(file_size).ok() {
                Some(value) => value,
                None => {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "Invalid fileSize"),
                    )?;
                    return Ok(());
                }
            };
            let chunk_size = match usize::try_from(chunk_size).ok() {
                Some(value) => value,
                None => {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "Invalid chunkSize"),
                    )?;
                    return Ok(());
                }
            };
            let total_chunks = match u64::try_from(total_chunks).ok() {
                Some(value) => value,
                None => {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "Invalid totalChunks"),
                    )?;
                    return Ok(());
                }
            };
            let sender_device_id = sender_device_id.as_str();
            if sender_device_id.is_empty()
                || sender_device_id.trim() != sender_device_id
                || sender_device_id.len() > 256
                || sender_device_id.chars().any(is_unsafe_visible_char)
            {
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, "Invalid senderDeviceId"),
                )?;
                return Ok(());
            }
            if let Err(reason) = validate_optional_visible_field(
                "senderDeviceName",
                sender_device_name.as_deref(),
                256,
            )
            .and_then(|()| validate_optional_visible_field("mimeType", mime_type.as_deref(), 256))
            {
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, reason),
                )?;
                return Ok(());
            }

            let spec = match InboundTransferSpec::new(
                transfer_id.clone(),
                &file_name,
                file_size,
                chunk_size,
                total_chunks,
                None,
                state.inbound_governor.limits(),
            ) {
                Ok(spec) => spec,
                Err(error) => {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, error.to_string()),
                    )?;
                    return Ok(());
                }
            };
            let Some((peer_identity, owner_transcript)) = handle.current_pairing_owner().await
            else {
                send_webrtc_file_response(
                    handle,
                    &webrtc_file_error(&transfer_id, "File session is no longer established"),
                )?;
                return Ok(());
            };
            let peer_evidence = match authenticated_transfer_peer_evidence(
                Some(sender_device_id),
                sender_device_name.clone(),
                Some(&peer_identity),
            ) {
                Ok(evidence) => evidence,
                Err(reason) => {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, reason),
                    )?;
                    return Ok(());
                }
            };
            let binding = WebRtcFileMetadataBinding {
                owner_transcript,
                transfer_id: transfer_id.clone(),
                file_name: file_name.clone(),
                file_size,
                chunk_size,
                total_chunks,
                sender_device_id: sender_device_id.to_string(),
                sender_device_name: sender_device_name.clone(),
            };

            {
                let mut receipts = state.terminal_file_receipts.lock().await;
                if receipts.get(&transfer_id).is_some() {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "transferId is already complete"),
                    )?;
                    return Ok(());
                }
                if !receipts.has_capacity_for(&transfer_id) {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "Terminal receipt capacity reached"),
                    )?;
                    return Ok(());
                }
            }

            let active = state
                .inbound_transfers
                .lock()
                .await
                .get(&transfer_id)
                .cloned();
            if let Some(active) = active {
                let active = active.lock().await;
                if active.metadata == binding {
                    let acknowledgement = CrossNetworkFileTransferMessage::new(
                        CrossNetworkFileTransferOp::MetadataAck,
                        transfer_id,
                    );
                    send_webrtc_file_response(handle.as_ref(), &acknowledgement)?;
                } else {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "transferId metadata conflict"),
                    )?;
                }
                return Ok(());
            }
            let binding = Arc::new(binding);
            {
                let mut pending = state.pending_transfers.lock().await;
                if let Some(existing) = pending.get(&transfer_id) {
                    if existing != &binding {
                        send_webrtc_file_response(
                            handle.as_ref(),
                            &webrtc_file_error(&transfer_id, "transferId metadata conflict"),
                        )?;
                    }
                    return Ok(());
                }
                if pending.len() >= MAX_WEBRTC_PENDING_FILE_TRANSFERS {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "Pending file-transfer capacity reached"),
                    )?;
                    return Ok(());
                }
                pending.insert(transfer_id.clone(), binding.clone());
            }

            let request = IncomingTransferRequest {
                source: IncomingTransferSource::WebRtcDataChannel,
                transfer_id: transfer_id.clone(),
                file_name,
                file_size,
                peer_evidence,
                target_dir: settings.transfer.save_location.clone(),
            };
            let task_handle = Arc::clone(handle);
            let task_state = state.clone();
            let task_binding = binding.clone();
            let task_transfer_id = transfer_id.clone();
            let current_settings = settings.clone();
            let spawn_result = spawn_webrtc_session_task(state, async move {
                let is_trusted = match authenticated_transfer_peer_is_trusted(
                    &request.peer_evidence,
                ) {
                    Ok(is_trusted) => is_trusted,
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "automatic transfer acceptance disabled because trust could not be evaluated"
                        );
                        false
                    }
                };
                let mutually_remembered = matches!(*task_state.pairing_trust.lock().await, PairingTrustStatus::Trusted(_, true, _));
                let decision = if current_settings.transfer.auto_accept_trusted && is_trusted && mutually_remembered {
                    let base_dir = current_settings.transfer.save_location;
                    let save_path = base_dir.join(&request.file_name);
                    let overwrite = !current_settings.transfer.confirm_overwrite;
                    IncomingTransferDecision {
                        accept: true,
                        save_path: Some(save_path),
                        overwrite,
                    }
                } else {
                    let (tx, rx) = tokio::sync::oneshot::channel::<IncomingTransferDecision>();
                    let prompt_id = new_local_prompt_id();
                    let mut shutdown = task_state.shutdown.subscribe();
                    if task_state
                        .ui_tx
                        .try_send(UiEvent::IncomingTransferPrompt {
                            prompt_id: prompt_id.clone(),
                            request: request.clone(),
                            decision_tx: tx,
                        })
                        .is_err()
                    {
                        IncomingTransferDecision::decline()
                    } else {
                        let deadline = tokio::time::Instant::now()
                            + std::time::Duration::from_secs(
                                INCOMING_TRANSFER_DECISION_TIMEOUT_SECS,
                            );
                        let decision = tokio::select! {
                            biased;
                            shutdown_result = shutdown.changed() => {
                                let _ = shutdown_result;
                                IncomingTransferDecision::decline()
                            }
                            _ = tokio::time::sleep_until(deadline) => IncomingTransferDecision::decline(),
                            decision = rx => {
                                if tokio::time::Instant::now() >= deadline {
                                    IncomingTransferDecision::decline()
                                } else {
                                    decision.unwrap_or_else(|_| IncomingTransferDecision::decline())
                                }
                            }
                        };
                        let _ = task_state.ui_tx.try_send(
                            UiEvent::IncomingTransferDismissed {
                                prompt_id,
                            },
                        );
                        decision
                    }
                };

                if task_state.closed.load(Ordering::Acquire)
                    || !pending_webrtc_metadata_is_current(&task_state, &task_binding).await
                    || !task_handle.current_pairing_owner().await.is_some_and(|(peer, transcript)|
                        peer.device_id == task_binding.sender_device_id && transcript == task_binding.owner_transcript)
                {
                    remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                    return;
                }
                if let Err(error) = task_state.runtime_settings.require_webrtc_files() {
                    if let Err(send_error) = send_webrtc_file_response(
                        task_handle.as_ref(),
                        &webrtc_file_error(&task_transfer_id, &error),
                    ) {
                        tracing::error!(
                            error = %send_error,
                            "failed to send WebRTC settings-invalid transfer response"
                        );
                    }
                    remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                    return;
                }
                if !decision.accept {
                    if let Err(error) = send_webrtc_file_response(
                        task_handle.as_ref(),
                        &webrtc_file_error(&task_transfer_id, "Declined"),
                    ) {
                        tracing::error!(%error, "failed to send WebRTC transfer-declined response");
                    }
                    remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                    return;
                }
                let Some(mut final_path) = decision.save_path else {
                    if let Err(error) = send_webrtc_file_response(
                        task_handle.as_ref(),
                        &webrtc_file_error(&task_transfer_id, "Missing save path"),
                    ) {
                        tracing::error!(
                            %error,
                            "failed to send WebRTC transfer destination-error response"
                        );
                    }
                    remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                    return;
                };
                if !decision.overwrite {
                    let destination = final_path.parent().zip(final_path.file_name().and_then(|s| s.to_str()))
                        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid destination"))
                        .and_then(|(base, name)| unique_destination(base, name));
                    final_path = match destination {
                        Ok(path) => path,
                        Err(error) => {
                            tracing::warn!(%error, "failed to select a free receive path");
                            if let Err(send_error) = send_webrtc_file_response(
                                task_handle.as_ref(), &webrtc_file_error(&task_transfer_id, "Receive destination unavailable")
                            ) {
                                tracing::error!(%send_error, "failed to send WebRTC destination refusal");
                            }
                            remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                            return;
                        }
                    };
                }
                let policy = match task_state.runtime_settings.require_webrtc_files() {
                    Ok(settings)=>settings.transfer.local_policy(),
                    Err(reason)=>{
                        if let Err(error)=send_webrtc_file_response(task_handle.as_ref(),&webrtc_file_error(&task_transfer_id,&reason)){
                            tracing::error!(%error,"could not report invalid receiver policy");
                        }
                        remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                        return;
                    }
                };
                let transaction = match AtomicInboundFile::create_with_policy(
                    final_path,
                    decision.overwrite,
                    spec,
                    &task_state.inbound_governor,
                    policy,
                )
                .await
                {
                    Ok(transaction) => transaction,
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "failed to prepare inbound file transaction"
                        );
                        if let Err(send_error) = send_webrtc_file_response(
                            task_handle.as_ref(),
                            &webrtc_file_error(&task_transfer_id, "Cannot prepare destination"),
                        ) {
                            tracing::error!(
                                error = %send_error,
                                "failed to send WebRTC destination-preparation response"
                            );
                        }
                        remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                        return;
                    }
                };
                if task_state.closed.load(Ordering::Acquire)
                    || !pending_webrtc_metadata_is_current(&task_state, &task_binding).await
                {
                    if let Err(error) = transaction.abort().await {
                        tracing::error!(
                            error = %error,
                            "failed to abort stale inbound file transaction"
                        );
                    }
                    remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                    return;
                }

                let inbound = Arc::new(tokio::sync::Mutex::new(WebRtcInboundFileTransfer {
                    metadata: task_binding.as_ref().clone(),
                    transaction: Some(transaction),
                    merkle_tree: FileChunkMerkleTree::default(),
                    sender_device_id: request.peer_evidence.device_id().map(ToString::to_string),
                    sender_device_name: request
                        .peer_evidence
                        .device_name()
                        .map(ToString::to_string),
                }));
                let inserted = {
                    // Consume exactly the queued review under the same lock used
                    // by cancellation. An identical, freshly announced request
                    // still belongs to a distinct user decision.
                    let mut pending = task_state.pending_transfers.lock().await;
                    let mut transfers = task_state.inbound_transfers.lock().await;
                    if task_state.closed.load(Ordering::Acquire)
                        || !pending.get(&task_transfer_id).is_some_and(|current| Arc::ptr_eq(current, &task_binding))
                        || transfers.contains_key(&task_transfer_id)
                    {
                        false
                    } else {
                        pending.remove(&task_transfer_id);
                        transfers.insert(task_transfer_id.clone(), Arc::clone(&inbound));
                        true
                    }
                };
                remove_pending_webrtc_metadata(&task_state, &task_binding).await;
                if !inserted {
                    let transaction = inbound.lock().await.transaction.take();
                    if let Some(transaction) = transaction
                        && let Err(error) = transaction.abort().await
                    {
                        tracing::error!(
                            error = %error,
                            "failed to abort superseded inbound file transaction"
                        );
                    }
                    return;
                }
                let acknowledgement = CrossNetworkFileTransferMessage::new(
                    CrossNetworkFileTransferOp::MetadataAck,
                    task_transfer_id,
                );
                if let Err(error) =
                    send_webrtc_file_response(task_handle.as_ref(), &acknowledgement)
                {
                    tracing::error!(%error, "failed to send WebRTC metadata acknowledgement");
                }
            })
            .await;
            if let Err(reason) = spawn_result {
                remove_pending_webrtc_metadata(state, &binding).await;
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, reason),
                )?;
            }
        }
        ValidatedWebRtcFileOperation::Chunk {
            transfer_id,
            chunk_index,
            chunk_data: data,
            chunk_sha256,
            raw_size,
        } => {
            let chunk_index = u64::try_from(chunk_index);
            let raw_size = raw_size.and_then(|value| usize::try_from(value).ok());
            let chunk_index = match chunk_index {
                Ok(index) if raw_size == Some(data.len()) => index,
                _ => {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "Invalid chunk index or rawSize"),
                    )?;
                    return Ok(());
                }
            };
            let inbound = state
                .inbound_transfers
                .lock()
                .await
                .get(&transfer_id)
                .cloned();
            let Some(inbound) = inbound else {
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, "Unknown transferId"),
                )?;
                return Ok(());
            };

            let mut transfer = inbound.lock().await;
            let total_chunks = transfer.metadata.total_chunks;
            let Some(transaction) = transfer.transaction.as_mut() else {
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, "Transfer is finalizing"),
                )?;
                return Ok(());
            };
            let write_result = transaction
                .write_chunk(
                    &transfer_id,
                    chunk_index,
                    total_chunks,
                    &data,
                    &chunk_sha256,
                )
                .await;
            match write_result {
                Ok(outcome) => {
                    let received_bytes = transaction.bytes_written();
                    if outcome == ChunkWriteOutcome::Accepted {
                        transfer.merkle_tree.append(chunk_sha256);
                    }
                    drop(transfer);
                    let mut acknowledgement = CrossNetworkFileTransferMessage::new(
                        CrossNetworkFileTransferOp::ChunkAck,
                        transfer_id,
                    );
                    acknowledgement.chunk_index = Some(chunk_index as i32);
                    acknowledgement.received_bytes = Some(received_bytes as i64);
                    send_webrtc_file_response(handle.as_ref(), &acknowledgement)?;
                }
                Err(error) => {
                    let metadata = transfer.metadata.clone();
                    let sender_device_id = transfer.sender_device_id.clone();
                    let sender_device_name = transfer.sender_device_name.clone();
                    let transaction = transfer.transaction.take();
                    drop(transfer);
                    remove_webrtc_inbound_owner(state, &transfer_id, &inbound).await;
                    let mut public_error = error.to_string();
                    if let Some(transaction) = transaction
                        && let Err(abort_error) = transaction.abort().await
                    {
                        tracing::error!(
                            error = %abort_error,
                            "failed to remove rejected inbound partial file"
                        );
                        public_error.push_str("; partial-file cleanup failed");
                    }
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, &public_error),
                    )?;
                    report_webrtc_file_completion(
                        state,
                        metadata,
                        sender_device_id,
                        sender_device_name,
                        None,
                        0,
                        Some(public_error),
                    );
                }
            }
        }
        ValidatedWebRtcFileOperation::Complete {
            transfer_id,
            received_bytes,
            file_sha256,
            proof,
        } => {
            let completion_received_bytes = match u64::try_from(received_bytes).ok() {
                Some(value) => value,
                None => {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "Invalid receivedBytes"),
                    )?;
                    return Ok(());
                }
            };
            let completion_sha256 = match require_sha256("fileSha256", Some(file_sha256.as_slice()))
            {
                Ok(digest) => digest,
                Err(reason) => {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, reason),
                    )?;
                    return Ok(());
                }
            };
            let prior_receipt = state
                .terminal_file_receipts
                .lock()
                .await
                .get(&transfer_id)
                .cloned();
            if let Some(receipt) = prior_receipt {
                if receipt.completion_received_bytes == completion_received_bytes
                    && receipt.completion_sha256 == completion_sha256
                    && receipt.proof == proof
                    && handle
                        .verify_file_completion(
                            &receipt.owner_transcript,
                            &transfer_id,
                            &completion_sha256,
                            None,
                            None,
                        )
                        .await
                        .is_ok()
                {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &completion_ack_from_receipt(&receipt),
                    )?;
                } else {
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, "transferId completion conflict"),
                    )?;
                }
                return Ok(());
            }
            let inbound = state.inbound_transfers.lock().await.remove(&transfer_id);
            let Some(inbound) = inbound else {
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, "Unknown transferId"),
                )?;
                return Ok(());
            };
            let mut transfer = inbound.lock().await;
            let metadata = transfer.metadata.clone();
            let sender_device_id = transfer.sender_device_id.clone();
            let sender_device_name = transfer.sender_device_name.clone();
            let received_root = proof.as_ref().and_then(|_| transfer.merkle_tree.root());
            let transaction = transfer.transaction.take();
            drop(transfer);
            let Some(transaction) = transaction else {
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, "Transfer is already finalizing"),
                )?;
                return Ok(());
            };
            let integrity = if completion_received_bytes != metadata.file_size {
                Err("Completion byte count does not match metadata")
            } else {
                handle
                    .verify_file_completion(
                        &metadata.owner_transcript,
                        &transfer_id,
                        &completion_sha256,
                        proof.as_ref(),
                        received_root,
                    )
                    .await
            };
            if let Err(reason) = integrity {
                let error = reason.to_string();
                if let Err(abort_error) = transaction.abort().await {
                    tracing::error!(
                        error = %abort_error,
                        "failed to remove invalid completion partial file"
                    );
                }
                send_webrtc_file_response(
                    handle.as_ref(),
                    &webrtc_file_error(&transfer_id, &error),
                )?;
                report_webrtc_file_completion(
                    state,
                    metadata,
                    sender_device_id,
                    sender_device_name,
                    None,
                    0,
                    Some(error),
                );
                return Ok(());
            }
            if state.closed.load(Ordering::Acquire) {
                if let Err(error) = transaction.abort().await {
                    tracing::error!(
                        error = %error,
                        "failed to abort file transaction after session closure"
                    );
                }
                return Ok(());
            }
            let publication = transaction
                .commit_with_authority(&transfer_id, &completion_sha256, || async {
                    state
                        .runtime_settings
                        .require_webrtc_files()
                        .map_err(std::io::Error::other)?;
                    let peer = exact_trusted_webrtc_peer(handle, state)
                        .await
                        .map_err(std::io::Error::other)?;
                    if peer.device_id != metadata.sender_device_id
                        || !handle.current_pairing_owner().await.is_some_and(
                            |(identity, transcript)| {
                                identity.device_id == metadata.sender_device_id
                                    && transcript == metadata.owner_transcript
                            },
                        )
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "transfer owner changed before publication",
                        ));
                    }
                    Ok(())
                })
                .await;
            match publication {
                Ok(committed) => {
                    let receipt = WebRtcTerminalFileReceipt {
                        proof,
                        owner_transcript: metadata.owner_transcript.clone(),
                        transfer_id: transfer_id.clone(),
                        completion_received_bytes,
                        completion_sha256,
                        committed_received_bytes: committed.file_size(),
                        committed_sha256: *committed.sha256(),
                    };
                    let receipt_result = state
                        .terminal_file_receipts
                        .lock()
                        .await
                        .insert(receipt.clone());
                    let save_path = committed.final_path().to_path_buf();
                    report_webrtc_file_completion(
                        state,
                        metadata,
                        sender_device_id,
                        sender_device_name,
                        Some(save_path),
                        committed.file_size(),
                        None,
                    );
                    if let Err(error) = receipt_result {
                        tracing::error!(
                            error = %error,
                            "file committed but terminal receipt could not be retained"
                        );
                        let _ = state
                            .dashboard_tx
                            .try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                message: format!(
                                    "WebRTC file committed without a retained receipt: {error}"
                                ),
                                phase: ConnectionPhase::Failed,
                                connection_id: Some(transfer_id),
                                peer_id: None,
                                peer_name: None,
                                streaming: None,
                            }));
                        return Ok(());
                    }
                    if !state.closed.load(Ordering::Acquire) {
                        send_webrtc_file_response(
                            handle.as_ref(),
                            &completion_ack_from_receipt(&receipt),
                        )?;
                    }
                }
                Err(error) => {
                    let public_error = format!("File commit failed: {error}");
                    send_webrtc_file_response(
                        handle.as_ref(),
                        &webrtc_file_error(&transfer_id, &public_error),
                    )?;
                    report_webrtc_file_completion(
                        state,
                        metadata,
                        sender_device_id,
                        sender_device_name,
                        None,
                        0,
                        Some(public_error),
                    );
                }
            }
        }
        ValidatedWebRtcFileOperation::Cancel { transfer_id, .. } => {
            abort_webrtc_inbound_transfer(state, &transfer_id).await;
        }
        ValidatedWebRtcFileOperation::Response { op } => {
            return Err(format!(
                "file response has no active outbound owner: {op:?}"
            ));
        }
    }
    Ok(())
}

#[cfg(feature = "webrtc")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WebRtcPayloadOutcome {
    Activity,
    Pong(u64),
    Stopped,
}

#[cfg(feature = "webrtc")]
fn require_remote_view_delivery_policy(
    admitted: &AppSettings,
    current: &AppSettings,
) -> Result<(), String> {
    if !current
        .device
        .capabilities
        .contains(&DeviceCapability::RemoteDesktopView)
    {
        return Err("remote screen viewing is disabled locally".to_string());
    }
    if current.remote_desktop.require_confirmation && !admitted.remote_desktop.require_confirmation
    {
        return Err("remote screen confirmation policy changed during decode".to_string());
    }
    Ok(())
}

#[cfg(feature = "webrtc")]
struct WebRtcPayloadContext<'a> {
    session_id: &'a str,
    handle: &'a Arc<skybridge_core::webrtc::WebRtcCrossNetworkHandle>,
    settings: &'a AppSettings,
    remote_frame_tx: &'a tokio::sync::mpsc::Sender<RemoteDesktopBgraFrame>,
    state: &'a WebRtcSessionState,
    terminal: &'a tokio::sync::watch::Receiver<Option<WebRtcRouterTermination>>,
    remote_video_state: &'a mut Option<RemoteJsonVideoWorker>,
    liveness_deadline: tokio::time::Instant,
    services_shutdown: &'a mut tokio::sync::watch::Receiver<bool>,
    outbound: &'a outbound_transfer::SessionFiles,
    consent: &'a mut Option<webrtc_pairing::Consent>,
    remote: &'a mut remote_session::SessionRemote,
    directory_name: &'a mut Option<String>,
    directory: Option<&'a cloud_devices::Peer>,
}

#[cfg(feature = "webrtc")]
async fn handle_webrtc_app_payload(
    payload: &[u8],
    packet_type: skybridge_core::webrtc::AppSecurePacketType,
    context: WebRtcPayloadContext<'_>,
) -> Result<WebRtcPayloadOutcome, String> {
    let WebRtcPayloadContext {
        session_id,
        handle,
        settings,
        remote_frame_tx,
        state,
        terminal,
        remote_video_state,
        liveness_deadline,
        services_shutdown,
        outbound,
        consent,
        remote,
        directory_name,
        directory,
    } = context;
    if state.closed.load(Ordering::Acquire) {
        return Err("WebRTC session is already closed".to_string());
    }
    if packet_type == skybridge_core::webrtc::AppSecurePacketType::AppControl
        && let Ok(vote) = serde_json::from_slice::<skybridge_core::p2p::WebRtcSasVote>(payload)
    {
        consent
            .as_mut()
            .ok_or("pairing decision arrived before authenticated identity")?
            .receive(vote, handle, state)
            .await?;
        return Ok(WebRtcPayloadOutcome::Activity);
    }
    if packet_type == skybridge_core::webrtc::AppSecurePacketType::AppControl
        && let Some(directory) = directory
        && directory.accept(payload).await?
    {
        return Ok(WebRtcPayloadOutcome::Activity);
    }
    let decoded = skybridge_core::webrtc::decode_application_payload(packet_type, payload)
        .map_err(|error| error.to_string())?;
    // 0) AppMessage control payloads (macOS/iOS compatible, encrypted)
    if let skybridge_core::webrtc::DecodedApplicationPayload::Control(msg) = decoded {
        match msg {
            AppMessage::PairingIdentityExchange(payload) => {
                let peer_identity = handle.peer_identity().await;
                let device_id =
                    validate_inbound_webrtc_peer(settings, &payload, peer_identity.as_ref())?;
                let pairing = handle
                    .validate_pairing_identity(&payload)
                    .await
                    .map_err(|error| format!("Pairing identity admission failed: {error}"))?;
                if device_id.as_deref() != Some(pairing.peer().device_id.as_str()) {
                    return Err("authenticated pairing identities disagree".into());
                }
                let mutual = handle
                    .negotiated_suite()
                    .await
                    .is_some_and(|suite| suite.is_pqc())
                    && payload.capabilities.as_ref().is_some_and(|caps| {
                        caps.iter()
                            .any(|cap| cap == skybridge_core::p2p::WEBRTC_SAS_CAPABILITY)
                    });
                if mutual && payload.protocol_identity_public_keys.is_none() {
                    return Err(
                        "missing authenticated signing public key for number comparison".into(),
                    );
                }
                let pending_authority = PendingPairingAuthorityBinding::from(&pairing);
                let sharing_name = if mutual
                    && payload
                        .platform
                        .as_deref()
                        .is_some_and(|os| os.eq_ignore_ascii_case("macos"))
                    && payload
                        .capabilities
                        .as_ref()
                        .is_some_and(|caps| caps.iter().any(|cap| cap == cloud_devices::CAPABILITY))
                {
                    Some(
                        payload
                            .device_name
                            .as_deref()
                            .filter(|s| {
                                !s.trim().is_empty()
                                    && s.len() <= 256
                                    && !s.chars().any(char::is_control)
                            })
                            .unwrap_or("Mac")
                            .to_owned(),
                    )
                } else {
                    None
                };
                if let Some(active) = consent {
                    if active.binding != pending_authority
                        || active.mutual != mutual
                        || *directory_name != sharing_name
                    {
                        return Err(
                            "pairing identity or capabilities changed in the current handshake"
                                .into(),
                        );
                    }
                    return Ok(WebRtcPayloadOutcome::Activity);
                }
                let reviewed_store = load_webrtc_trust_store(TrustStore::load)?;
                let remembered = reviewed_store
                    .remembers_webrtc_authority(pairing.peer())
                    .map_err(|e| e.to_string())?;
                if remembered && !mutual {
                    return Err("remembered device cannot downgrade mutual pairing".into());
                }
                *directory_name = sharing_name;
                let current = consent.insert(webrtc_pairing::Consent::new(
                    pending_authority.clone(),
                    mutual,
                    reviewed_store.pairing_stamp(&pairing.peer().device_id),
                )?);
                *state.pairing_trust.lock().await =
                    PairingTrustStatus::Pending(pending_authority.clone());
                if remembered {
                    current.choose(handle, state, false, None).await?;
                } else {
                    let state_for_approval = state.clone();
                    let prompt_id_for_approval = new_local_prompt_id();
                    let peer_kem_keys = pairing.kem_public_keys().clone();
                    let shutdown = state.shutdown.subscribe();
                    let remember = mutual.then(|| Arc::new(AtomicBool::new(false)));
                    let spawn_result = spawn_webrtc_session_task(state, async move {
                        let result = request_persistent_peer_trust(
                            state_for_approval.ui_tx.clone(),
                            prompt_id_for_approval,
                            "WebRTC",
                            pairing,
                            remember.clone(),
                            Some(shutdown),
                            state_for_approval.runtime_settings.clone(),
                        )
                        .await;
                        let decision = match result {
                            Ok(Some(transaction)) => WebRtcPairingDecision::Approved {
                                transaction: Box::new(transaction),
                                remember: remember.is_some_and(|v| v.load(Ordering::Acquire)),
                                authority: pending_authority,
                                peer_kem_keys,
                            },
                            Ok(None) => WebRtcPairingDecision::Denied(
                                "local SAS approval was declined or timed out".to_string(),
                            ),
                            Err(reason) => WebRtcPairingDecision::Denied(reason),
                        };
                        if !state_for_approval.closed.load(Ordering::Acquire) {
                            let _ = state_for_approval.pairing_decision_tx.send(decision).await;
                        }
                    })
                    .await;
                    if let Err(reason) = spawn_result {
                        *state.pairing_trust.lock().await = PairingTrustStatus::Denied;
                        return Err(format!(
                            "failed to start WebRTC pairing approval task: {reason}"
                        ));
                    }
                }
            }
            AppMessage::AuthenticatedRouteBinding(payload) => {
                let kind = handle
                    .validate_authenticated_route_binding(&payload)
                    .await
                    .map_err(|error| error.to_string())?;
                info!(?kind, "Authenticated peer endpoint advertisement verified");
            }
            AppMessage::Heartbeat(heartbeat) => {
                if let Some(claimed_device_id) = heartbeat.device_id.as_deref() {
                    let peer = handle.peer_identity().await.ok_or_else(|| {
                        "heartbeat arrived before peer authentication".to_string()
                    })?;
                    if claimed_device_id != peer.device_id {
                        return Err(
                            "heartbeat device ID does not match the authenticated peer".to_string()
                        );
                    }
                }
            }
            AppMessage::Ping(ping) => {
                send_webrtc_json_checked(
                    handle.as_ref(),
                    &AppMessage::Pong(PongPayload { id: ping.id }),
                )?;
            }
            AppMessage::Pong(pong) => return Ok(WebRtcPayloadOutcome::Pong(pong.id)),
            AppMessage::Clipboard(payload) => {
                exact_trusted_webrtc_peer(handle, state).await?;
                let data = skybridge_core::webrtc::decode_clipboard_base64(&payload.data_base64)?;
                remote
                    .receive_clipboard(
                        skybridge_core::webrtc::RemoteClipboardWire {
                            mime_type: payload.mime_type,
                            data,
                            sent_at: payload.sent_at.to_unix_seconds(),
                        },
                        state,
                    )
                    .await?;
            }
            AppMessage::KemRefreshRequest(_)
            | AppMessage::SignedKemRefresh(_)
            | AppMessage::KemRefreshFailure(_) => {
                return Err(
                    "SKR-1 KEM refresh messages are restricted to the pre-handshake TCP bootstrap endpoint"
                        .to_string(),
                );
            }
        }
        return Ok(WebRtcPayloadOutcome::Activity);
    }

    // Business messages require the current handshake's accepted device identity.
    exact_trusted_webrtc_peer(handle, state).await?;
    // 1) Cross-network file transfer (macOS/iOS JSON wire)
    if let skybridge_core::webrtc::DecodedApplicationPayload::FileTransfer(message) = decoded {
        if matches!(
            message.op,
            CrossNetworkFileTransferOp::MetadataAck
                | CrossNetworkFileTransferOp::ChunkAck
                | CrossNetworkFileTransferOp::CompleteAck
                | CrossNetworkFileTransferOp::Error
                | CrossNetworkFileTransferOp::Cancel
        ) && outbound.deliver(&message)?
        {
            return Ok(WebRtcPayloadOutcome::Activity);
        }
        handle_webrtc_file_transfer_message(handle, settings, state, message, payload.len())
            .await?;
        return Ok(WebRtcPayloadOutcome::Activity);
    }

    if let skybridge_core::webrtc::DecodedApplicationPayload::Screen(screen) = decoded {
        if !remote.can_present() {
            return Ok(WebRtcPayloadOutcome::Activity);
        }
        if !settings
            .device
            .capabilities
            .contains(&DeviceCapability::RemoteDesktopView)
        {
            return Err("remote screen viewing is disabled locally".to_string());
        }
        exact_trusted_webrtc_peer(handle, state).await?;
        if settings.remote_desktop.require_confirmation
            && !remote_view_is_approved(handle, state).await?
        {
            return Ok(WebRtcPayloadOutcome::Activity);
        }
        let mut session_shutdown = state.shutdown.subscribe();
        let decode = async {
            let decoder = match remote_video_state {
                Some(decoder) => decoder,
                None => remote_video_state.insert(RemoteJsonVideoWorker::new(session_id)?),
            };
            decoder.decode_screen_data(screen, liveness_deadline).await
        };
        let decoded =
            await_stream_send_or_shutdown(services_shutdown, &mut session_shutdown, decode).await;
        let Some(decoded) = decoded else {
            if let Some(decoder) = remote_video_state {
                decoder.request_stop();
            }
            return Ok(WebRtcPayloadOutcome::Stopped);
        };
        match decoded {
            Ok(Some(frame)) => {
                if service_shutdown_requested(services_shutdown)
                    || service_shutdown_requested(&session_shutdown)
                    || state.closed.load(Ordering::Acquire)
                {
                    if let Some(decoder) = remote_video_state {
                        decoder.request_stop();
                    }
                    return Ok(WebRtcPayloadOutcome::Stopped);
                }
                let current = state.runtime_settings.require_current()?;
                require_remote_view_delivery_policy(settings, &current)?;
                let frame = RemoteDesktopBgraFrame {
                    connection_id: session_id.to_string(),
                    width: frame.width,
                    height: frame.height,
                    bgra: frame.bgra,
                    owner: RemoteFrameOwner::WebRtc {
                        closed: Arc::downgrade(&state.closed),
                        stream_closed: remote.presentation_owner(),
                        approval: Arc::downgrade(&state.remote_view_approval),
                        confirmation_required_at_admission: settings
                            .remote_desktop
                            .require_confirmation,
                        terminal: terminal.clone(),
                    },
                };
                match remote_frame_tx.try_send(frame) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        tracing::debug!("dropping stale remote video frame");
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        return Err("remote video display queue is closed".to_string());
                    }
                }
            }
            Ok(None) => {}
            Err(error) => return Err(format!("remote screen decode rejected: {error}")),
        }
        return Ok(WebRtcPayloadOutcome::Activity);
    }

    // 2) Remote desktop/control messages (macOS/iOS JSON wire)
    if let skybridge_core::webrtc::DecodedApplicationPayload::Remote(msg) = decoded {
        match msg.msg_type {
            RemoteMessageTypeWire::ScreenData => {
                return Err(
                    "screen data was routed outside the authenticated video lane".to_string(),
                );
            }
            RemoteMessageTypeWire::MouseEvent => {
                exact_trusted_webrtc_peer(handle, state).await?;
                let event = serde_json::from_slice::<MouseEventWire>(&msg.payload)
                    .map_err(|_| "invalid pointer event")?;
                if let Err(reason) = remote.receive_mouse(event).await {
                    report_remote_control_failure(session_id, state, &reason);
                    return Err(reason);
                }
            }
            RemoteMessageTypeWire::KeyboardEvent => {
                exact_trusted_webrtc_peer(handle, state).await?;
                let event = serde_json::from_slice::<KeyboardEventWire>(&msg.payload)
                    .map_err(|_| "invalid keyboard event")?;
                if let Err(reason) = remote.receive_key(event).await {
                    report_remote_control_failure(session_id, state, &reason);
                    return Err(reason);
                }
            }
            RemoteMessageTypeWire::Clipboard => {
                exact_trusted_webrtc_peer(handle, state).await?;
                let payload = serde_json::from_slice(&msg.payload)
                    .map_err(|_| "invalid clipboard payload")?;
                remote.receive_clipboard(payload, state).await?;
            }
            RemoteMessageTypeWire::StreamConfigurationAck => {
                exact_trusted_webrtc_peer(handle, state).await?;
                let acknowledgement = serde_json::from_slice(&msg.payload)
                    .map_err(|_| "invalid stream acknowledgement")?;
                remote.accept_ack(acknowledgement)?;
            }
            RemoteMessageTypeWire::StreamConfiguration => {
                let config = serde_json::from_slice(&msg.payload)
                    .map_err(|_| "invalid stream configuration")?;
                remote.receive_configuration(config, handle, state).await?;
            }
            RemoteMessageTypeWire::DamageReport
            | RemoteMessageTypeWire::CursorUpdate
            | RemoteMessageTypeWire::OverlayUpdate => {
                return Err(format!(
                    "unsupported authenticated remote message type: {:?}",
                    msg.msg_type
                ));
            }
        }
        return Ok(WebRtcPayloadOutcome::Activity);
    }

    Err("unrecognized authenticated WebRTC application payload".to_string())
}

#[cfg(feature = "webrtc")]
struct WebRtcRouterContext<'a> {
    local_presentation: LocalPeerPresentation,
    session_id: &'a str,
    handle: &'a Arc<skybridge_core::webrtc::WebRtcCrossNetworkHandle>,
    identity: &'a LocalIdentity,
    dashboard_tx: DashboardUiSender,
    ui_tx: BoundedUiSender<UiEvent>,
    router_rx: tokio::sync::mpsc::Receiver<WebRtcRouterEvent>,
    terminal_rx: tokio::sync::watch::Receiver<Option<WebRtcRouterTermination>>,
    services_shutdown: tokio::sync::watch::Receiver<bool>,
    remote_frame_tx: &'a tokio::sync::mpsc::Sender<RemoteDesktopBgraFrame>,
    runtime_settings: RuntimeSettings,
    negotiation_budget: WebRtcNegotiationBudget,
    outbound_registry: Arc<outbound_transfer::Registry>,
    remote_registry: Arc<remote_session::Registry>,
    cloud_registry: Arc<cloud_devices::Registry>,
    #[cfg(feature = "audio")]
    media_access: remote_session::MediaAccess,
}

#[cfg(feature = "webrtc")]
async fn run_webrtc_session_router(context: WebRtcRouterContext<'_>) -> AppServiceResult {
    let WebRtcRouterContext {
        local_presentation,
        session_id,
        handle,
        identity,
        dashboard_tx,
        ui_tx,
        mut router_rx,
        mut terminal_rx,
        mut services_shutdown,
        remote_frame_tx,
        runtime_settings,
        mut negotiation_budget,
        outbound_registry,
        remote_registry,
        cloud_registry,
        #[cfg(feature = "audio")]
        media_access,
    } = context;
    let (pairing_decision_tx, mut pairing_decision_rx) =
        tokio::sync::mpsc::channel::<WebRtcPairingDecision>(1);
    let mut state =
        WebRtcSessionState::new(dashboard_tx, ui_tx, pairing_decision_tx, runtime_settings);
    // Freeze labels from the exact authentication snapshot used by this control
    // client before any session child task or authenticated message is created.
    state.local_presentation = local_presentation;
    let mut cancellation_guard = WebRtcRouterCancellationGuard::new(&state);
    let remote_video_formats = supported_remote_video_formats();
    let mut remote_video_state = None;
    let mut consent: Option<webrtc_pairing::Consent> = None;
    let mut directory_name = None;
    let mut directory = None;
    let outbound = Arc::new(outbound_transfer::SessionFiles::default());
    let (file_commands, mut file_requests) =
        tokio::sync::mpsc::channel::<outbound_transfer::QueuedRequest>(4);
    let mut outbound_registration = None;
    let (mut remote, mut remote_commands) = remote_session::SessionRemote::new(
        session_id,
        state.closed.clone(),
        remote_registry,
        #[cfg(feature = "audio")]
        media_access,
    );
    let mut remote_registration = None;
    let mut requested_departure = remote.entry.local_departure.subscribe();
    let mut remote_tick = tokio::time::interval(std::time::Duration::from_millis(100));
    remote_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let started_at = tokio::time::Instant::now();
    let mut handshake_deadline = Box::pin(tokio::time::sleep_until(negotiation_budget.deadline));
    let mut heartbeat = tokio::time::interval_at(
        started_at + AUTHENTICATED_HEARTBEAT_INTERVAL,
        AUTHENTICATED_HEARTBEAT_INTERVAL,
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut handshake_established = false;
    let mut liveness = WebRtcLivenessState::new();
    let mut settings_validation = state.runtime_settings.subscribe_validation();

    let mut local_departure = false;
    let mut retirements = TrustStore::retirement_events();
    let primary_error = 'router: loop {
        let terminal_reason = pending_webrtc_terminal_reason(&mut terminal_rx);
        if let Some(reason) = terminal_reason {
            break 'router reason.into_error();
        }
        if *services_shutdown.borrow() {
            local_departure = true;
            break 'router None;
        }
        let files_allowed = match state.runtime_settings.require_current() {
            Ok(settings) => settings.allows_webrtc_files(),
            Err(reason) => break 'router Some(reason),
        };
        if !files_allowed {
            // Revocation retires this generation. Re-enabling creates a fresh selection.
            drop(outbound_registration.take());
        }
        if handle.is_closed() || state.closed.load(Ordering::Acquire) {
            break 'router None;
        }
        if consent
            .as_ref()
            .is_some_and(webrtc_pairing::Consent::timed_out)
        {
            break 'router Some("device comparison timed out".into());
        }
        if (remote_registration.is_none() || (files_allowed && outbound_registration.is_none()))
            && handshake_established
            && matches!(
                *state.pairing_trust.lock().await,
                PairingTrustStatus::Trusted(..)
            )
        {
            match exact_trusted_webrtc_peer(handle, &state).await {
                Ok(peer) => {
                    if remote_registration.is_none()
                        && let Some(name) = directory_name.as_ref()
                        && matches!(
                            *state.pairing_trust.lock().await,
                            PairingTrustStatus::Trusted(_, true, _)
                        )
                    {
                        match cloud_devices::Peer::new(
                            handle.clone(),
                            state.clone(),
                            String::clone(name),
                        )
                        .await
                        {
                            Ok(owner) => {
                                cloud_registry.add(&owner);
                                directory = Some(owner);
                            }
                            Err(e) => break 'router Some(e),
                        }
                    }
                    if remote_registration.is_none() {
                        // Only the active, approved router can supervise a
                        // channel without signaling. Use the exact deadline
                        // already enforced below, including unmatched pongs.
                        let trust = state.pairing_trust.lock().await;
                        let PairingTrustStatus::Trusted(binding, _, _) = &*trust else {
                            break 'router Some(
                                "peer approval ended before registration".to_string(),
                            );
                        };
                        if let Err(reason) = handle.supervise_paired_liveness(
                            &binding.transcript,
                            liveness.last_authenticated_rx.subscribe(),
                        ) {
                            break 'router Some(reason.to_string());
                        }
                        drop(trust);
                        remote_registration = match remote.register() {
                            Ok(registration) => Some(registration),
                            Err(reason) => break 'router Some(reason),
                        };
                    }
                    if files_allowed {
                        outbound_registration = Some(outbound_registry.register(
                            session_id,
                            peer.device_id,
                            &peer.public_key_fingerprint,
                            file_commands.clone(),
                            &state.closed,
                        ));
                    }
                }
                Err(error) => break 'router Some(error),
            }
        }
        tokio::select! {
            biased;
            changed = retirements.changed() => {
                if changed.is_err() { break 'router Some("device enrollment monitor stopped".into()); }
                let trusted=matches!(*state.pairing_trust.lock().await, PairingTrustStatus::Trusted(..));
                if trusted && let Err(reason)=exact_trusted_webrtc_peer(handle,&state).await {
                    break 'router Some(reason);
                }
            }
            changed = requested_departure.changed(), if remote_registration.is_some() => {
                if changed.is_err() { break 'router Some("selected WebRTC session owner disappeared".into()); }
                if *requested_departure.borrow_and_update() {
                    if let Some(reason) = pending_webrtc_terminal_reason(&mut terminal_rx) { break 'router reason.into_error(); }
                    local_departure = true;
                    break 'router None;
                }
            }
            _ = remote_tick.tick() => {
                if let Err(reason) = remote.tick(handle, &state).await { break 'router Some(reason); }
            }
            Some(command) = remote_commands.recv(), if remote_registration.is_some() => {
                if let Err(reason) = remote.command(command, handle, &state).await {
                    remote.entry.snapshot.lock().status = reason.clone();
                    break 'router Some(reason);
                }
            }

            shutdown = services_shutdown.changed() => {
                if shutdown.is_err() {
                    break 'router Some("WebRTC shutdown owner disappeared".into());
                }
                if *services_shutdown.borrow() {
                    if let Some(reason) = pending_webrtc_terminal_reason(&mut terminal_rx) {
                        break 'router reason.into_error();
                    }
                    local_departure = true;
                    break 'router None;
                }
            }
            terminal = terminal_rx.changed() => {
                let reason = match terminal {
                    Ok(()) => pending_webrtc_terminal_reason(&mut terminal_rx)
                        .unwrap_or_else(|| WebRtcRouterTermination::Failed("WebRTC terminal signal has no outcome".into())),
                    Err(_) => WebRtcRouterTermination::Failed("WebRTC transport terminal channel closed".into()),
                };
                break 'router reason.into_error();
            }
            changed = settings_validation.changed() => {
                if changed.is_err() {
                    break 'router Some(
                        "runtime settings validation owner closed".to_string(),
                    );
                }
                settings_validation.borrow_and_update();
                if let Err(reason) = state.runtime_settings.require_current() {
                    break 'router Some(reason);
                }
            }
            _ = &mut handshake_deadline, if !handshake_established => {
                if negotiation_budget.expired(tokio::time::Instant::now()) {
                    break 'router Some(negotiation_budget.failure_message().to_string());
                }
            }
            _ = async {
                match liveness.deadline() {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            }, if handshake_established => {
                if liveness.is_timed_out(tokio::time::Instant::now()) {
                    break 'router Some(
                        "authenticated WebRTC peer liveness timed out".to_string(),
                    );
                }
            }
            _ = heartbeat.tick(), if handshake_established => {
                if handle.is_closed() || state.closed.load(Ordering::Acquire) {
                    break 'router None;
                }
                if let Some(ping_id) = liveness.issue_ping()
                    && let Err(reason) = send_webrtc_json_checked(
                        handle.as_ref(),
                        &AppMessage::Ping(PingPayload { id: ping_id }),
                )
                {
                    break 'router Some(reason);
                }
            }
            decision = pairing_decision_rx.recv() => {
                match decision {
                    Some(WebRtcPairingDecision::Approved {
                        transaction,
                        remember,
                        authority,
                        peer_kem_keys,
                    }) => {
                        let authority_matches = {
                            let status = state.pairing_trust.lock().await;
                            matches!(
                                &*status,
                                PairingTrustStatus::Pending(expected) if expected == &authority
                            )
                        };
                        if !authority_matches
                            || handle.is_closed()
                            || state.closed.load(Ordering::Acquire)
                            || *services_shutdown.borrow()
                            || terminal_rx.borrow().is_some()
                        {
                            break 'router Some(
                                "WebRTC pairing approval no longer belongs to the live session"
                                    .to_string(),
                            );
                        }
                        if let Err(reason) = state.runtime_settings.require_current() {
                            *state.pairing_trust.lock().await = PairingTrustStatus::Denied;
                            break 'router Some(reason);
                        }
                        let Some(current)=consent.as_mut() else {break 'router Some("pairing approval owner ended".into());};
                        if let Err(error)=current.choose(handle,&state,remember,Some(transaction)).await { break 'router Some(error); }
                        let local_pqc_available = !handle
                            .advertised_pqc_kem_public_keys()
                            .await
                            .is_empty();
                        if !current.mutual && local_pqc_available
                            && !peer_kem_keys.is_empty()
                            && should_initiate_pqc_rekey(
                                Some(identity.device_id()),
                                Some(&authority.device_id),
                            ) == Some(true)
                            && let Err(error) = handle
                                .start_outbound_pqc_rekey(
                                    Some(authority.device_id.clone()),
                                    peer_kem_keys,
                                )
                                .await
                        {
                            tracing::warn!(
                                error = %error,
                                "optional PQC rekey after session approval could not start"
                            );
                        }
                    }
                    Some(WebRtcPairingDecision::Denied(reason)) => {
                        if let Some(current)=consent.as_mut() && let Err(error)=current.send_vote(handle,false).await { break 'router Some(error); }
                        *state.pairing_trust.lock().await = PairingTrustStatus::Denied;
                        break 'router Some(reason);
                    }
                    None => {
                        break 'router Some(
                            "WebRTC pairing-decision owner closed unexpectedly".to_string(),
                        );
                    }
                }
            }
            request = file_requests.recv(), if outbound_registration.is_some() => {
                let Some(request) = request else { break 'router Some("file command owner closed".into()); };
                let outbound = outbound.clone();
                let handle = handle.clone();
                let owned_state = state.clone();
                let registry = outbound_registry.clone();
                let local_device = identity.device_id().to_string();
                if let Err(error) = spawn_webrtc_session_task(&state, async move {
                    outbound.execute(request, handle, owned_state, registry, local_device).await;
                }).await { break 'router Some(error); }
            }
            event = router_rx.recv() => {
                match event {
                    Some(WebRtcRouterEvent::TransportReady(ready_at)) => {
                        if let Err(reason) = negotiation_budget.start_handshake(ready_at) {
                            break 'router Some(reason);
                        }
                        handshake_deadline.as_mut().reset(negotiation_budget.deadline);
                    }
                    Some(WebRtcRouterEvent::HandshakeEstablished) => {
                        if handshake_established {
                            break 'router Some(
                                "duplicate WebRTC handshake-established event".to_string(),
                            );
                        }
                        handshake_established = true;
                        liveness.record_authenticated_activity(tokio::time::Instant::now());
                        let heartbeat_message = AppMessage::Heartbeat(HeartbeatPayload {
                            account_display_name: state.local_presentation.account_display_name.clone(),
                            nebula_id: state.local_presentation.nebula_id.clone(),
                            sent_at: SwiftDateSeconds::now(),
                            device_id: Some(identity.device_id().to_string()),
                            device_name: state.local_presentation.device_name.clone(),
                            model_name: None,
                            platform: Some("Ubuntu".to_string()),
                            os_version: local_ubuntu_version_id(),
                            chip: None,
                            remote_video_formats: Some(remote_video_formats.clone()),
                        });
                        if let Err(reason) =
                            send_webrtc_json_checked(handle.as_ref(), &heartbeat_message)
                        {
                            break 'router Some(reason);
                        }
                        let local_kem_public_keys =
                            handle.advertised_pqc_kem_public_keys().await;
                        if !local_kem_public_keys.is_empty()
                            && let Err(reason) = send_webrtc_json_checked(
                                handle.as_ref(),
                                &build_pairing_identity_exchange(identity, local_kem_public_keys, &state.local_presentation, handle.negotiated_suite().await.is_some_and(|suite|suite.is_pqc())),
                            )
                        {
                            break 'router Some(reason);
                        }
                    }
                    Some(WebRtcRouterEvent::AppPayload(packet_type, payload)) => {
                        if !handshake_established {
                            break 'router Some(
                                "WebRTC application payload arrived before handshake completion"
                                    .to_string(),
                            );
                        }
                        let current = match state.runtime_settings.require_current() {
                            Ok(settings) => settings,
                            Err(reason) => {
                                break 'router Some(reason);
                            }
                        };
                        let Some(liveness_deadline) = liveness.deadline() else {
                            break 'router Some(
                                "authenticated WebRTC session lacks its liveness deadline".to_string(),
                            );
                        };
                        let outcome = handle_webrtc_app_payload(
                            &payload,
                            packet_type,
                            WebRtcPayloadContext {
                                session_id,
                                handle,
                                settings: &current,
                                remote_frame_tx,
                                state: &state,
                                terminal: &terminal_rx,
                                remote_video_state: &mut remote_video_state,
                                liveness_deadline,
                                services_shutdown: &mut services_shutdown,
                                outbound: &outbound,
                                consent: &mut consent,
                                remote: &mut remote,
                                directory_name: &mut directory_name, directory:directory.as_deref(),
                            },
                        )
                        .await;
                        match outcome {
                            Ok(WebRtcPayloadOutcome::Activity) => {
                                liveness.record_authenticated_activity(tokio::time::Instant::now());
                            }
                            Ok(WebRtcPayloadOutcome::Pong(id)) => {
                                if !liveness.accept_pong(id, tokio::time::Instant::now()) {
                                    tracing::warn!(
                                        pong_id = id,
                                        "ignoring unmatched WebRTC pong without extending liveness"
                                    );
                                }
                            }
                            Ok(WebRtcPayloadOutcome::Stopped) => {
                                // A decoder can observe the same application quit while the router is
                                // awaiting a frame. Preserve whichever transport failure arrived first.
                                if let Some(reason) = pending_webrtc_terminal_reason(&mut terminal_rx) {
                                    break 'router reason.into_error();
                                }
                                local_departure = *services_shutdown.borrow() && !handle.is_closed() && !state.closed.load(Ordering::Acquire);
                                break 'router None;
                            }
                            Err(reason) => {
                                break 'router Some(reason);
                            }
                        }
                    }
                    None => {
                        if !handle.is_closed() && !state.closed.load(Ordering::Acquire) {
                            break 'router Some(
                                "WebRTC router ingress closed unexpectedly".to_string(),
                            );
                        }
                        break 'router None;
                    }
                }
            }
        }
    };

    tracing::debug!(
        target: "skybridge_departure",
        local_departure, established = handshake_established,
        service_shutdown = *services_shutdown.borrow(), failed = primary_error.is_some(),
        "WebRTC router retiring"
    );
    let teardown_deadline = tokio::time::Instant::now() + WEBRTC_ROUTER_TEARDOWN_TIMEOUT;
    // Revoke effects and wake owned operations before transport teardown can
    // suspend. A pending file receipt must not outlive the session's authority.
    state.closed.store(true, Ordering::Release);
    state.shutdown.send_replace(true);
    remote.revoke();
    drop(remote_registration);
    drop(outbound_registration);
    if let Some(decoder) = &mut remote_video_state {
        decoder.request_stop();
    }
    let close_transport = async {
        if local_departure {
            if let Some((peer, transcript)) = handle.current_pairing_owner().await
                && matches!(&*state.pairing_trust.lock().await, PairingTrustStatus::Trusted(binding, _, _) if binding.matches(&peer, &transcript))
            {
                return handle.leave_paired(transcript).await;
            }
            handle.leave().await
        } else {
            handle.close().await
        }
    };
    let close_result = match tokio::time::timeout_at(teardown_deadline, close_transport).await {
        Ok(result) => result.map_err(|error| error.to_string()),
        Err(_) => Err("WebRTC transport close exceeded the router teardown deadline".to_string()),
    };
    let cleanup_result = {
        let mut failures = FailureSummary::default();
        if let Err(error) = cleanup_webrtc_session_state_until(&state, teardown_deadline).await {
            failures.record(error);
        }
        match tokio::time::timeout_at(teardown_deadline, remote.close()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => failures.record(error),
            Err(_) => failures.record("remote media cleanup exceeded the router deadline"),
        }
        failures.into_result("WebRTC owned-resource cleanup failed")
    };
    let decoder_result = match remote_video_state {
        Some(decoder) => decoder.shutdown(teardown_deadline).await,
        None => Ok(()),
    };
    cancellation_guard.disarm();
    let result = aggregate_webrtc_session_result(
        primary_error,
        close_result,
        cleanup_result,
        decoder_result,
    );
    if result.is_ok() && local_departure && !*services_shutdown.borrow() {
        state
            .dashboard_tx
            .try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                message: "Session ended".to_owned(),
                phase: ConnectionPhase::Disconnected,
                connection_id: Some(session_id.to_owned()),
                peer_id: None,
                peer_name: None,
                streaming: None,
            }))
            .map_err(|error| format!("could not publish local WebRTC closure: {error:?}"))?;
    }
    if let Err(error) = &result {
        let _ = state
            .dashboard_tx
            .try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                message: error.clone(),
                phase: ConnectionPhase::Failed,
                connection_id: Some(session_id.to_string()),
                peer_id: None,
                peer_name: None,
                streaming: None,
            }));
    }
    result
}

#[cfg(feature = "webrtc")]
fn normalize_connection_code(raw: &str) -> Option<String> {
    let code: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(10)
        .collect::<String>()
        .to_uppercase();
    if (6..=10).contains(&code.len()) {
        Some(code)
    } else {
        None
    }
}

struct ManagedServerTask {
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    task: AppServiceTask,
}

#[derive(Default)]
struct ManagedServerOwners {
    remote_control: Option<ManagedServerTask>,
    vnc: Option<ManagedServerTask>,
    transfer: Option<ManagedServerTask>,
}

impl ManagedServerTask {
    fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

fn spawn_mac_remote_control_server(config: MacRemoteControlServerConfig) -> ManagedServerTask {
    let server = MacRemoteControlServer::new(config);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        server
            .serve_with_shutdown(shutdown_rx)
            .await
            .map_err(|error| {
                tracing::error!(%error, "remote control server stopped");
                format!("remote control server stopped: {error}")
            })
    });
    ManagedServerTask { shutdown_tx, task }
}

fn spawn_vnc_server(config: VncServerConfig) -> ManagedServerTask {
    let vnc_server = VncServer::new(config);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = wait_for_service_shutdown(&mut shutdown_rx) => Ok(()),
            result = vnc_server.serve() => result.map_err(|error| {
                tracing::error!(%error, "VNC server stopped");
                format!("VNC server stopped: {error}")
            }),
        }
    });
    ManagedServerTask { shutdown_tx, task }
}

fn spawn_transfer_server(
    config: FileTransferServerConfig,
    transfer_engine: Arc<FileTransferEngine>,
    transfer_keys: Arc<TransferKeyStore>,
) -> ManagedServerTask {
    let transfer_server = FileTransferServer::new(config, transfer_engine, transfer_keys);
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = wait_for_service_shutdown(&mut shutdown_rx) => Ok(()),
            result = transfer_server.serve() => result.map_err(|error| {
                tracing::error!(%error, "file transfer server stopped");
                format!("file transfer server stopped: {error}")
            }),
        }
    });
    ManagedServerTask { shutdown_tx, task }
}

fn tray_visibility_after_change(
    changed: Result<(), tokio::sync::watch::error::RecvError>,
    visibility: &mut tokio::sync::watch::Receiver<bool>,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> Result<Option<bool>, &'static str> {
    // Settings can observe shutdown and drop its sender after select polled the stop branch.
    if service_shutdown_requested(shutdown) {
        return Ok(None);
    }
    changed
        .map(|()| Some(*visibility.borrow_and_update()))
        .map_err(|_| "visibility owner closed unexpectedly")
}

async fn run_tray_service_owner(
    tray_template: tray::CompassTray,
    availability: tray::TrayAvailability,
    mut desired_visibility: tokio::sync::watch::Receiver<bool>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    ready_tx: tokio::sync::oneshot::Sender<Result<tray::TrayReadiness, String>>,
    dashboard_tx: DashboardUiSender,
) -> AppServiceResult {
    async fn apply_visibility(
        tray_template: &tray::CompassTray,
        availability: &tray::TrayAvailability,
        current: &mut Option<ksni::Handle<tray::CompassTray>>,
        visible: bool,
    ) -> Result<tray::TrayReadiness, String> {
        if !visible {
            availability.mark_stopped();
            let Some(handle) = current.as_ref() else {
                return Ok(tray::TrayReadiness::Disabled);
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), handle.shutdown())
                .await
                .map_err(|_| {
                    "system tray did not stop within two seconds; its exact owner was retained"
                        .to_string()
                })?;
            current.take();
            return Ok(tray::TrayReadiness::Disabled);
        }

        if current.is_none() {
            availability.mark_starting();
            let mut tray = tray_template.clone();
            tray.set_visible(true);
            let handle = tray::spawn_tray(tray)
                .await
                .map_err(|error| format!("system tray failed to start: {error}"))?;
            *current = Some(handle);
            availability.mark_spawned();
        }
        availability.readiness()
    }

    let mut current = None;
    let mut failures = FailureSummary::default();
    let mut retry = RetryGate::new();
    let mut desired = *desired_visibility.borrow_and_update();
    let initial_result =
        apply_visibility(&tray_template, &availability, &mut current, desired).await;
    if let Err(error) = &initial_result {
        report_runtime_service_failure(&mut failures, &dashboard_tx, "system tray", error.clone());
        retry.record_failure(desired);
    }
    let _ = ready_tx.send(initial_result);

    let mut health_check = tokio::time::interval(std::time::Duration::from_secs(1));
    health_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    health_check.tick().await;
    loop {
        tokio::select! {
            biased;
            _ = wait_for_service_shutdown(&mut shutdown) => break,
            changed = desired_visibility.changed() => {
                match tray_visibility_after_change(changed, &mut desired_visibility, &shutdown) {
                    Ok(Some(visible)) => desired = visible,
                    Ok(None) => break,
                    Err(error) => {
                        report_runtime_service_failure(&mut failures, &dashboard_tx, "system tray", error);
                        break;
                    }
                }
                retry.clear();
                match apply_visibility(
                    &tray_template,
                    &availability,
                    &mut current,
                    desired,
                )
                .await
                {
                    Ok(_) => retry.clear(),
                    Err(error) => {
                        report_runtime_service_failure(
                            &mut failures,
                            &dashboard_tx,
                            "system tray",
                            error,
                        );
                        retry.record_failure(desired);
                    }
                }
            }
            _ = health_check.tick() => {
                if current.as_ref().is_some_and(ksni::Handle::is_closed) {
                    availability.mark_stopped();
                    current.take();
                    report_runtime_service_failure(
                        &mut failures,
                        &dashboard_tx,
                        "system tray",
                        "service stopped unexpectedly",
                    );
                    retry.record_failure(desired);
                }
                let state_matches = if desired {
                    current.is_some() && !availability.has_failed()
                } else {
                    current.is_none()
                };
                if !state_matches && retry.can_attempt(&desired) {
                    match apply_visibility(
                        &tray_template,
                        &availability,
                        &mut current,
                        desired,
                    )
                    .await
                    {
                        Ok(_) => retry.clear(),
                        Err(error) => {
                            report_runtime_service_failure(
                                &mut failures,
                                &dashboard_tx,
                                "system tray",
                                error,
                            );
                            retry.record_failure(desired);
                        }
                    }
                }
            }
        }
    }

    if let Err(error) = apply_visibility(&tray_template, &availability, &mut current, false).await {
        report_runtime_service_failure(&mut failures, &dashboard_tx, "system tray", error);
    }
    failures.into_result("system tray supervisor failed")
}

async fn stop_server_task(
    task_slot: &mut Option<ManagedServerTask>,
    name: &'static str,
) -> Result<(), String> {
    stop_server_task_with_timeout(task_slot, name, MANAGED_SERVER_SHUTDOWN_TIMEOUT).await
}

async fn stop_server_task_with_timeout(
    task_slot: &mut Option<ManagedServerTask>,
    name: &'static str,
    timeout: std::time::Duration,
) -> Result<(), String> {
    let stop_result = {
        let Some(owner) = task_slot.as_mut() else {
            return Ok(());
        };
        owner.shutdown_tx.send_replace(true);
        tokio::time::timeout(timeout, &mut owner.task).await
    };

    match stop_result {
        Ok(join_result) => {
            drop(task_slot.take());
            match join_result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(format!("{name} stopped with an error: {error}")),
                Err(error) => Err(format!("{name} task failed during shutdown: {error}")),
            }
        }
        Err(_) => Err(format!(
            "{name} did not stop within {timeout:?}; its exact owner was retained"
        )),
    }
}

async fn join_managed_server_owner_until(
    mut owner: ManagedServerTask,
    name: &'static str,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    match tokio::time::timeout_at(deadline, &mut owner.task).await {
        Ok(Ok(Ok(()))) => Ok(()),
        Ok(Ok(Err(error))) => Err(format!("{name} stopped with an error: {error}")),
        Ok(Err(error)) => Err(format!("{name} task failed during shutdown: {error}")),
        Err(_) => {
            owner.task.abort();
            let detail = match owner.task.await {
                Err(error) if error.is_cancelled() => String::new(),
                Ok(Ok(())) => "; task returned only after abort".to_string(),
                Ok(Err(error)) => format!("; task returned an error after abort: {error}"),
                Err(error) => format!("; abort join failed: {error}"),
            };
            Err(format!(
                "{name} exceeded the shared shutdown deadline and was force-aborted{detail}"
            ))
        }
    }
}

async fn wait_for_service_shutdown(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

fn service_shutdown_requested(shutdown: &tokio::sync::watch::Receiver<bool>) -> bool {
    *shutdown.borrow() || shutdown.has_changed().is_err()
}

async fn await_stream_send_or_shutdown<Output>(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    policy_shutdown: &mut tokio::sync::watch::Receiver<bool>,
    send: impl std::future::Future<Output = Output>,
) -> Option<Output> {
    tokio::select! {
        biased;
        _ = wait_for_service_shutdown(shutdown) => None,
        _ = wait_for_service_shutdown(policy_shutdown) => None,
        result = send => Some(result),
    }
}

#[derive(Default)]
struct FailureSummary {
    count: usize,
    first: Option<String>,
    last: Option<String>,
}

impl FailureSummary {
    fn record(&mut self, error: impl Into<String>) {
        let error = error.into();
        self.count = self.count.saturating_add(1);
        if self.first.is_none() {
            self.first = Some(error.clone());
        }
        self.last = Some(error);
    }

    fn merge(&mut self, other: Self) {
        if other.count == 0 {
            return;
        }
        if self.first.is_none() {
            self.first = other.first;
        }
        self.last = other.last;
        self.count = self.count.saturating_add(other.count);
    }

    #[cfg(all(test, feature = "webrtc"))]
    fn count(&self) -> usize {
        self.count
    }

    fn into_result(self, context: &str) -> Result<(), String> {
        match (self.count, self.first, self.last) {
            (0, _, _) => Ok(()),
            (1, Some(first), _) => Err(format!("{context}: {first}")),
            (count, Some(first), Some(last)) => Err(format!(
                "{context}: {count} failures; first: {first}; last: {last}"
            )),
            (count, _, _) => Err(format!("{context}: {count} failures without details")),
        }
    }
}

fn record_webrtc_service_result(
    failures: &mut FailureSummary,
    result: AppServiceResult,
    context: &'static str,
) {
    if let Err(error) = result {
        let error = format!("{context}: {error}");
        tracing::error!(%error);
        failures.record(error);
    }
}

struct RetryGate<T> {
    failed_value: Option<T>,
    retry_at: tokio::time::Instant,
}

impl<T: PartialEq> RetryGate<T> {
    fn new() -> Self {
        Self {
            failed_value: None,
            retry_at: tokio::time::Instant::now(),
        }
    }

    fn can_attempt(&self, desired: &T) -> bool {
        self.failed_value.as_ref() != Some(desired) || tokio::time::Instant::now() >= self.retry_at
    }

    fn record_failure(&mut self, desired: T) {
        self.failed_value = Some(desired);
        self.retry_at = tokio::time::Instant::now() + RUNTIME_SERVICE_RETRY_DELAY;
    }

    fn clear(&mut self) {
        self.failed_value = None;
    }
}

fn report_runtime_service_failure(
    failures: &mut FailureSummary,
    dashboard_tx: &DashboardUiSender,
    service: &str,
    error: impl Into<String>,
) {
    let error = error.into();
    tracing::error!(service, %error, "runtime service failed");
    failures.record(format!("{service}: {error}"));
    let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
        message: format!("{service} failed: {error}"),
        phase: ConnectionPhase::Failed,
        connection_id: None,
        peer_id: None,
        peer_name: None,
        streaming: None,
    }));
}

async fn join_service_tasks_until(
    tasks: impl IntoIterator<Item = (AppServiceTask, &'static str)>,
    deadline: tokio::time::Instant,
) -> FailureSummary {
    let mut failures = FailureSummary::default();
    for (mut task, name) in tasks {
        match tokio::time::timeout_at(deadline, &mut task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => {
                let error = format!("{name}: {error}");
                tracing::error!(%error);
                failures.record(error);
            }
            Ok(Err(error)) => {
                let error = format!("{name} task failed: {error}");
                tracing::error!(%error);
                failures.record(error);
            }
            Err(_) => {
                task.abort();
                let detail = match task.await {
                    Err(error) if error.is_cancelled() => String::new(),
                    Ok(Ok(())) => "; task returned only after abort".to_string(),
                    Ok(Err(error)) => format!("; task returned an error after abort: {error}"),
                    Err(error) => format!("; abort join failed: {error}"),
                };
                let error =
                    format!("{name} task exceeded the shared service shutdown deadline{detail}");
                tracing::error!(%error);
                failures.record(error);
            }
        }
    }
    failures
}

async fn drain_owner_cleanup_tasks_until(
    tasks: &mut tokio::task::JoinSet<(String, Result<(), String>)>,
    deadline: tokio::time::Instant,
) -> FailureSummary {
    let mut failures = FailureSummary::default();
    while !tasks.is_empty() {
        match tokio::time::timeout_at(deadline, tasks.join_next()).await {
            Ok(Some(Ok((_name, Ok(()))))) => {}
            Ok(Some(Ok((name, Err(error))))) => {
                let error = format!("{name}: {error}");
                tracing::error!(%error);
                failures.record(error);
            }
            Ok(Some(Err(error))) if error.is_cancelled() => {}
            Ok(Some(Err(error))) => {
                let error = format!("cleanup task failed: {error}");
                tracing::error!(%error);
                failures.record(error);
            }
            Ok(None) => break,
            Err(_) => {
                let remaining = tasks.len();
                tasks.abort_all();
                while let Some(result) = tasks.join_next().await {
                    if let Err(error) = result
                        && !error.is_cancelled()
                    {
                        let error = format!("cleanup task abort failed: {error}");
                        tracing::error!(%error);
                        failures.record(error);
                    }
                }
                let error = format!(
                    "{remaining} owner cleanup task(s) exceeded the shared service shutdown deadline"
                );
                tracing::error!(%error);
                failures.record(error);
                break;
            }
        }
    }
    failures
}

#[derive(Clone)]
enum ActivePrompt {
    Hidden,
    IncomingReview {
        prompt_id: String,
    },
    IncomingOverwrite {
        prompt_id: String,
        save_path: PathBuf,
    },
    RemoteReview {
        prompt_id: String,
    },
    RemoteViewReview {
        prompt_id: String,
    },
    PeerTrustReview {
        prompt_id: String,
    },
    ScreenShareReview {
        connection_id: String,
    },
}

struct PromptOverlay {
    widget: gtk::Overlay,
    display: gtk::Box,
    title_label: gtk::Label,
    body_label: gtk::Label,
    remember: gtk::CheckButton,
    secondary_button: gtk::Button,
    primary_button: gtk::Button,
}

impl PromptOverlay {
    fn configure(
        &self,
        title: &str,
        body: &str,
        secondary_label: &str,
        primary_label: &str,
        primary_destructive: bool,
    ) {
        self.clear_display();
        self.remember.set_visible(false);
        self.remember.set_active(false);
        self.title_label.set_text(title);
        self.body_label.set_text(body);
        self.secondary_button.set_label(secondary_label);
        self.secondary_button
            .set_visible(!secondary_label.is_empty());
        self.primary_button.set_label(primary_label);
        self.primary_button.remove_css_class("destructive-action");
        self.primary_button.remove_css_class("suggested-action");
        if primary_destructive {
            self.primary_button.add_css_class("destructive-action");
        } else {
            self.primary_button.add_css_class("suggested-action");
        }
    }

    fn show(&self) {
        self.widget.set_visible(true);
        self.primary_button.grab_focus();
    }

    fn clear_display(&self) {
        self.display.set_visible(false);
        if let Some(row) = self.display.first_child() {
            self.display.remove(&row);
        }
    }

    fn hide(&self) {
        self.widget.set_visible(false);
        self.clear_display();
    }
}

// Notification preferences affect desktop banners. The in-app consent and its deadline
// remain owned by the pending request even when a user turns notifications off.
fn post_system_notification(
    app: &adw::Application,
    settings: &RuntimeSettings,
    id: &str,
    message: &gio::Notification,
) {
    match settings.require_current() {
        Ok(current) if current.appearance.system_notifications => {
            app.send_notification(Some(id), message)
        }
        Ok(_) => {}
        Err(_) => {
            tracing::warn!("System notification withheld because preferences could not be loaded")
        }
    }
}

fn main() -> glib::ExitCode {
    #[cfg(all(target_os = "linux", feature = "webrtc"))]
    if let Some(status) = outbound_transfer::run_command() {
        return status;
    }
    if let Some(exit_code) = maybe_run_portal_command() {
        return exit_code;
    }

    // Loading settings verifies every persisted identity key, including previously enabled suites.
    // Negotiation preferences are applied separately, after the provider is available for validation.
    let runtime_admission = prepare_qperiapt_production_runtime();
    let mut initial_settings = match AppSettings::try_load() {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("failed to load application settings: {error}");
            return glib::ExitCode::FAILURE;
        }
    };
    skybridge_ui::utils::initialize_language(initial_settings.appearance.language);
    set_qperiapt_settings_requested(initial_settings.security.prefer_qperiapt_beta);
    let qperiapt_requested = qperiapt_is_requested();
    apply_qperiapt_launch_mode(&mut initial_settings, qperiapt_requested);
    if let Err(error) = initial_settings.validate() {
        eprintln!("invalid effective application settings: {error}");
        return glib::ExitCode::FAILURE;
    }
    let runtime_settings = RuntimeSettings::new(initial_settings);
    if let Err(error) =
        tracing::dispatcher::set_global_default(runtime_settings.diagnostics.clone())
    {
        eprintln!("failed to initialize application logging: {error}");
        return glib::ExitCode::FAILURE;
    }

    match runtime_admission {
        Ok(session) => tracing::info!(
            policy_version = session.policy_version(),
            "Q-Periapt ABI2 production policy session activated"
        ),
        Err(error)
            if qperiapt_requested
                && !qperiapt_is_environment_requested()
                && error.permits_settings_recovery() =>
        {
            // Preserve the exact saved requirement. No Q session is installed,
            // so the driver refuses attempts. Keep Settings available to let
            // the owner explicitly select a compatible mode.
            tracing::warn!(
                "saved Q-Periapt mode unavailable on this system; new handshakes are blocked"
            );
        }
        Err(error) if qperiapt_requested => {
            eprintln!(
                "Q-Periapt beta was explicitly requested but runtime admission failed: {error}"
            );
            return glib::ExitCode::FAILURE;
        }
        Err(skybridge_core::p2p::QPeriaptProductError::UnsupportedPlatform) => {}
        Err(error) => tracing::warn!(
            %error,
            "Q-Periapt ABI2 runtime remains disabled"
        ),
    }

    info!("Starting SkyBridge Compass for Ubuntu");

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::error!(%error, "failed to create application runtime");
            return glib::ExitCode::FAILURE;
        }
    };
    let runtime_owner = Arc::new(AppRuntimeOwner::new(runtime, runtime_settings));

    // Initialize libadwaita
    let mut app_builder = adw::Application::builder().application_id(APP_ID);
    if std::env::var("SKYBRIDGE_UI_CAPTURE_ID").is_ok() {
        app_builder = app_builder.flags(gio::ApplicationFlags::NON_UNIQUE);
    }
    let app = app_builder.build();

    let quit = gio::SimpleAction::new("quit", None);
    let quit_app = app.downgrade();
    quit.connect_activate(move |_, _| {
        if let Some(app) = quit_app.upgrade() {
            app.quit();
        }
    });
    app.add_action(&quit);
    app.set_accels_for_action("app.quit", &["<Primary>q"]);

    let activation_owner = Arc::clone(&runtime_owner);
    app.connect_activate(move |app| {
        if activation_owner.try_claim_activation() {
            if let Err(error) = build_ui(app, Arc::clone(&activation_owner)) {
                tracing::error!(%error, "application startup failed");
                activation_owner.mark_startup_failed();
                activation_owner.request_shutdown();
                app.quit();
            }
        } else if let Some(window) = app.active_window() {
            window.present();
        }
    });
    let shutdown_owner = Arc::clone(&runtime_owner);
    app.connect_shutdown(move |_| shutdown_owner.request_shutdown());

    let ui_exit_code = app.run();
    let service_shutdown_result = runtime_owner.wait_for_service_shutdown();
    if let Err(error) = &service_shutdown_result {
        tracing::error!(%error, "application service shutdown did not complete cleanly");
    }
    final_application_exit_code(
        ui_exit_code,
        runtime_owner.startup_failed(),
        &service_shutdown_result,
    )
}

fn build_ui(app: &adw::Application, runtime_owner: Arc<AppRuntimeOwner>) -> Result<(), String> {
    let runtime_settings = runtime_owner.settings();
    let settings = runtime_settings.require_current()?;
    #[cfg(feature = "webrtc")]
    let signaling_version_info = SignalingVersionInfo::from_environment()
        .map_err(|error| format!("invalid signaling version configuration: {error}"))?;

    // Initialize CSS and persisted appearance.
    skybridge_ui::utils::init_css()
        .map_err(|error| format!("failed to initialize application styling: {error}"))?;
    skybridge_ui::utils::apply_appearance_mode(settings.appearance.mode);
    init_app_icon_theme();

    if ui_capture::maybe_run_ui_capture(app) {
        return Ok(());
    }

    let runtime = runtime_owner.runtime();
    let _tokio_runtime_guard = runtime.enter();
    let services_shutdown_rx = runtime_owner.subscribe_shutdown();
    let (webrtc_task_tx, webrtc_task_rx) =
        tokio::sync::mpsc::channel::<WebRtcServiceTask>(MAX_QUEUED_WEBRTC_SESSION_STARTS);
    #[cfg(not(feature = "webrtc"))]
    drop(webrtc_task_tx);

    let mut identity_suites = CryptoSuiteId::all().to_vec();
    if qperiapt_is_enabled_for_local_runtime() {
        identity_suites.push(CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65);
    }
    let identity = match LocalIdentityStore::load_or_generate(&identity_suites) {
        Ok(identity) => identity,
        Err(err) => {
            return Err(format!("failed to initialize local identity: {err}"));
        }
    };
    let identity_fingerprint = identity
        .discovery_fingerprint(connection_security_policy_from_settings(&settings))
        .ok_or_else(|| "local identity has no discovery signing key for this policy".to_string())?;
    let quic_port = settings.network.quic_port;
    if quic_port == 0 {
        return Err("configured control/QUIC port must be between 1 and 65535".to_string());
    }
    let inbound_admission = Arc::new(InboundWorkAdmissionController::new());
    let security_policy_updates =
        ConnectionSecurityPolicyPublisher::new(connection_security_policy_from_settings(&settings));
    let mut p2p_manager = match P2PConnectionManager::new(
        identity.clone(),
        std::net::SocketAddr::from(([0, 0, 0, 0], quic_port)),
        security_policy_updates.clone(),
    ) {
        Ok(manager) => manager,
        Err(err) => {
            return Err(format!("failed to initialize P2P manager: {err}"));
        }
    };
    let transfer_engine = Arc::new(FileTransferEngine::new());
    let transfer_keys = Arc::new(TransferKeyStore::new());
    #[cfg(feature = "webrtc")]
    let outbound_registry = outbound_transfer::Registry::with_classic(
        transfer_engine.clone(),
        transfer_keys.clone(),
        runtime.handle().clone(),
        runtime_settings.clone(),
    );
    #[cfg(feature = "webrtc")]
    let cloud_registry = Arc::new(cloud_devices::Registry::default());
    #[cfg(feature = "webrtc")]
    let remote_registry = {
        let (registry, clipboard_ui) = remote_session::Registry::new();
        glib::MainContext::default().spawn_local(clipboard_ui);
        registry
    };
    p2p_manager.set_transfer_key_store(Arc::clone(&transfer_keys));
    p2p_manager.set_inbound_admission_controller(Arc::clone(&inbound_admission));
    let mut p2p_manager = Arc::new(p2p_manager);

    let auth = match AuthenticationService::new() {
        Ok(auth) => Arc::new(tokio::sync::Mutex::new(auth)),
        Err(error) => {
            return Err(format!(
                "failed to initialize authentication service: {error}"
            ));
        }
    };

    let login_page = Rc::new(LoginPage::new());
    let (auth_tx, mut auth_rx) = bounded_ui_channel::<AuthUiEvent>("authentication", 32);
    let (ui_tx, mut ui_rx) = bounded_ui_channel::<UiEvent>("approval-and-transfer", 64);

    // Create main window.
    //
    // The default size matches the macOS shell's 1280x720 reference frame, which
    // is also the frame every UI metric is expressed against, so a freshly
    // opened window renders at a 1.0 scale factor. The minimum size is smaller
    // than the reference so the shell still fits a 1366x768 laptop panel; below
    // the reference the layout scales down rather than clipping.
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .icon_name(APP_ID)
        .title(skybridge_ui::utils::app_name())
        .default_width(skybridge_ui::theme::REFERENCE_WIDTH)
        .default_height(skybridge_ui::theme::REFERENCE_HEIGHT)
        .width_request(960)
        .height_request(600)
        .build();
    window.add_css_class("main-window");
    skybridge_ui::utils::bind_content_contrast(&window);

    // Keep every shell metric and every stylesheet length proportional to the
    // current window size.
    skybridge_ui::theme::track_window(&window, skybridge_ui::utils::STYLE_CSS);

    // System tray (SNI) and close-to-tray behavior.
    let (tray_ui_tx, mut tray_ui_rx) = tokio::sync::mpsc::channel::<tray::TrayUiEvent>(8);
    {
        let window = window.clone();
        let app = app.clone();
        glib::MainContext::default().spawn_local(async move {
            while let Some(event) = tray_ui_rx.recv().await {
                match event {
                    tray::TrayUiEvent::ShowWindow => {
                        window.present();
                    }
                    tray::TrayUiEvent::HideWindow => {
                        window.set_visible(false);
                    }
                    tray::TrayUiEvent::Quit => {
                        app.quit();
                    }
                }
            }
        });
    }
    let tray_available = tray::TrayAvailability::default();
    {
        let close_settings = runtime_settings.clone();
        let close_tray_available = tray_available.clone();
        window.connect_close_request(move |win| match close_settings.last_valid() {
            Ok(settings)
                if should_minimize_window_to_tray(
                    &settings,
                    close_tray_available.is_online(),
                ) =>
            {
                win.set_visible(false);
                glib::Propagation::Stop
            }
            Ok(settings) => {
                if settings.device.show_tray_icon
                    && settings.device.minimize_to_tray
                    && !close_tray_available.is_online()
                {
                    tracing::error!(
                        "close-to-tray was requested but no tray watcher is available; closing the window"
                    );
                }
                glib::Propagation::Proceed
            }
            Err(error) => {
                tracing::error!(%error, "close-to-tray policy is unavailable; closing the window");
                glib::Propagation::Proceed
            }
        });
    }

    let (tray_visibility_tx, tray_visibility_rx) =
        tokio::sync::watch::channel(settings.device.show_tray_icon);
    let tray = tray::CompassTray::new(
        tray_ui_tx.clone(),
        settings.device.show_tray_icon,
        tray_available.clone(),
    )
    .map_err(|error| format!("failed to decode bundled tray icon: {error}"))?;

    let skybridge_ui::desktop::DesktopWindow {
        main_paned,
        sidebar,
        view_stack,
        dashboard_page,
        devices_page,
        transfers_page,
        usb_page,
        remote_page,
        monitoring_page,
        settings_page,
    } = skybridge_ui::desktop::DesktopWindow::new(&window, &settings)?;

    #[cfg(feature = "webrtc")]
    devices_page.add_connection_codes(dashboard_page.connection_code_controls());
    #[cfg(feature = "webrtc")]
    {
        let dashboard = Rc::downgrade(&dashboard_page);
        devices_page.qr.generate.connect_clicked(move |_| {
            if let Some(page) = dashboard.upgrade() {
                page.host_invitation(true)
            }
        });
        let dashboard = Rc::downgrade(&dashboard_page);
        devices_page
            .qr
            .bind_scanner(window.upcast_ref(), move |link| {
                if let Some(page) = dashboard.upgrade() {
                    page.trigger_webrtc_join(link)
                }
            });
    }
    #[cfg(not(feature = "webrtc"))]
    {
        devices_page.qr.generate.set_sensitive(false);
        devices_page.qr.select.set_sensitive(false);
        devices_page
            .qr
            .set_status("WebRTC is unavailable in this build");
    }

    {
        let app = app.downgrade();
        let devices = Rc::downgrade(&devices_page);
        transfers_page.discovery_shortcut.connect_clicked(move |_| {
            if let (Some(app), Some(devices)) = (app.upgrade(), devices.upgrade()) {
                app.activate_action("navigate", Some(&"devices".to_variant()));
                devices.show_pairing_options();
            }
        });
    }

    {
        let settings = settings_page.clone();
        let dashboard = Rc::downgrade(&dashboard_page);
        dashboard_page.enable_weather.connect_clicked(move |_| {
            if !settings.enable_realtime_weather()
                && let Some(page) = dashboard.upgrade()
            {
                page.show_weather_enable_error();
            }
        });
    }
    let weather_scene = Rc::new(skybridge_ui::weather::scene::WeatherScene::new(&main_paned));
    let desktop_data = desktop_data::Controller::new(
        runtime.clone(),
        &dashboard_page,
        &monitoring_page,
        &usb_page,
        weather_scene.clone(),
        settings.appearance.realtime_weather,
        runtime_settings.clone(),
    )?;
    let data_for_shutdown = desktop_data.clone();
    app.connect_shutdown(move |_| data_for_shutdown.stop());
    let history = transfer_history::Archive::new(&transfers_page);
    history.enable(settings.transfer.keep_history);
    let close_history = history.clone();
    app.connect_shutdown(move |_| close_history.close());
    let transfer_activity = transfer_activity::Controller::new(
        history.clone(),
        runtime_settings.clone(),
        runtime.clone(),
        transfer_engine.clone(),
        transfers_page.clone(),
        &dashboard_page,
    );
    app.connect_shutdown(move |_| transfer_activity.stop());
    #[cfg(feature = "webrtc")]
    outbound_transfer::install_ui(outbound_registry.clone(), app, &window, &transfers_page);
    #[cfg(feature = "webrtc")]
    remote_session::install_ui(
        remote_registry.clone(),
        app,
        &remote_page,
        runtime_settings.clone(),
    );
    let advanced = advanced_remote::Controller::install(
        &window,
        &remote_page,
        &settings_page,
        Rc::new({
            let source = runtime_settings.clone();
            move || {
                source.inspect_current(|settings| {
                    desktop_pointer::PointerSettings::from(&settings.remote_desktop)
                })
            }
        }),
        runtime.clone(),
    );
    let close_advanced = advanced.clone();
    app.connect_shutdown(move |_| close_advanced.stop());
    #[cfg(feature = "webrtc")]
    cloud_devices::install(&devices_page.cloud, cloud_registry.clone(), runtime.clone());
    #[cfg(not(feature = "webrtc"))]
    devices_page
        .cloud
        .append(&gtk::Label::new(Some(skybridge_ui::utils::localized_text(
            "当前构建未启用 WebRTC 同步",
            "WebRTC sync is unavailable in this build",
            "このビルドではWebRTC同期を利用できません",
        ))));

    let palette = desktop_palette::Palette::install(
        &dashboard_page.theme_menu,
        window.upcast_ref(),
        &settings_page,
        runtime_settings.clone(),
        &settings.appearance,
    );
    let accent_provider = gtk::CssProvider::new();
    gtk::style_context_add_provider_for_display(
        &gtk::prelude::WidgetExt::display(&window),
        &accent_provider,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 3,
    );
    desktop_palette::apply_accent(&accent_provider, settings.appearance.accent);
    if settings.appearance.compact_mode {
        window.add_css_class("compact-layout");
    }
    if !settings.appearance.glass {
        window.add_css_class("opaque-panels");
    }
    if let Err(reason) = weather_scene.apply_appearance(&settings.appearance) {
        desktop_palette::show_error(window.upcast_ref(), &reason);
    }
    let appearance_action = gio::SimpleAction::new("cycle-appearance", None);
    let page = Rc::downgrade(&settings_page);
    let current = runtime_settings.clone();
    let parent = window.downgrade();
    appearance_action.connect_activate(move |_, _| {
        if let (Some(page), Some(window)) = (page.upgrade(), parent.upgrade())
            && let Err(reason) = current.require_current().and_then(|s| {
                page.apply_change(skybridge_ui::SettingsChange::Appearance(
                    s.appearance.mode.next(),
                ))
            })
        {
            desktop_palette::show_error(window.upcast_ref(), &reason);
        }
    });
    app.add_action(&appearance_action);
    {
        let current_settings = runtime_settings.clone();
        let history = history.clone();
        let detail_page = Rc::downgrade(&devices_page);
        let stats_page = Rc::downgrade(&dashboard_page);
        let monitor = Rc::downgrade(&monitoring_page);
        let scene = Rc::downgrade(&weather_scene);
        let parent = window.downgrade();
        let handshake_updates = security_policy_updates.clone();
        let initial_beta = settings.security.prefer_qperiapt_beta;
        settings_page.connect_settings_changed(move |change| {
            let mut updated = current_settings.require_current()?;
            let previous = updated.appearance.clone();
            change.apply(&mut updated)?;
            if matches!(
                change,
                skybridge_ui::SettingsChange::BackgroundImage(_)
                    | skybridge_ui::SettingsChange::Wallpaper(skybridge_ui::WallpaperTheme::Custom)
            ) && let Some(image) = updated.appearance.background_image.as_deref()
            {
                skybridge_ui::theme::wallpaper::load_image(image)?;
            }
            updated.validate().map_err(|error| error.to_string())?;
            updated.save().map_err(|error| error.to_string())?;
            // Do not leave the previous authority available for the settings
            // watcher's next poll. A Q transition needs a new key owner.
            if matches!(change, skybridge_ui::SettingsChange::HandshakeMode(_)) {
                if updated.security.prefer_qperiapt_beta != initial_beta {
                    handshake_updates.publish_invalid();
                } else {
                    handshake_updates
                        .publish_valid(connection_security_policy_from_settings(&updated));
                }
            }
            let device_name = updated.device.name.clone();
            let appearance = updated.appearance.clone();
            let monitoring = updated.monitoring.clone();
            let keep_history = updated.transfer.keep_history;
            current_settings.publish_valid(updated)?;
            if let Some(page) = monitor.upgrade() {
                page.apply_settings(&monitoring);
            }
            if let Some(page) = detail_page.upgrade() {
                page.set_local_device_name(&device_name);
                page.apply_device_presentation(&appearance);
                page.set_memory_optimization(monitoring.optimize_memory);
            }
            history.enable(keep_history);
            if let Some(page) = stats_page.upgrade() {
                page.apply_top_bar_settings(&appearance);
            }
            desktop_data.set_weather_enabled(appearance.realtime_weather);
            skybridge_ui::utils::apply_appearance_mode(appearance.mode);
            if appearance.accent != previous.accent {
                desktop_palette::apply_accent(&accent_provider, appearance.accent);
            }
            if appearance != previous {
                palette.sync(&appearance);
                if let Some(window) = parent.upgrade() {
                    if appearance.compact_mode {
                        window.add_css_class("compact-layout");
                    } else {
                        window.remove_css_class("compact-layout");
                    }
                    if appearance.glass {
                        window.remove_css_class("opaque-panels");
                    } else {
                        window.add_css_class("opaque-panels");
                    }
                    if let Some(scene) = scene.upgrade()
                        && let Err(reason) = scene.apply_appearance(&appearance)
                    {
                        desktop_palette::show_error(window.upcast_ref(), &reason);
                    }
                }
            }
            Ok(())
        });
    }

    desktop_preferences::install(&window, &settings_page, &runtime_settings);
    let request_location = gio::SimpleAction::new("request-city-access", None);
    let permission_window = window.downgrade();
    let permission_runtime = runtime.clone();
    request_location.connect_activate(move |action, _| {
        action.set_enabled(false);
        let action = action.clone();
        let parent = permission_window.clone();
        let request = permission_runtime.spawn(desktop_weather::request_city_access());
        glib::MainContext::default().spawn_local(async move {
            let message = match request.await {
                Ok(Ok(())) => skybridge_ui::utils::localized_text(
                    "系统已允许本次城市级定位",
                    "The desktop allowed this city-level location request",
                    "都市レベルの位置情報が許可されました",
                )
                .to_owned(),
                Ok(Err(reason)) => reason.to_owned(),
                Err(error) => error.to_string(),
            };
            action.set_enabled(true);
            if let Some(window) = parent.upgrade() {
                sidebar_menu::message(
                    window.upcast_ref(),
                    skybridge_ui::utils::localized_text(
                        "位置服务",
                        "Location services",
                        "位置情報サービス",
                    ),
                    &message,
                );
            }
        });
    });
    app.add_action(&request_location);
    let check_pqc = gio::SimpleAction::new("check-pqc-runtime", None);
    let runtime_window = window.downgrade();
    check_pqc.connect_activate(move |action, _| {
        action.set_enabled(false);
        let action = action.clone();
        let window = runtime_window.clone();
        glib::MainContext::default().spawn_local(async move {
            let result = gio::spawn_blocking(|| {
                prepare_qperiapt_production_runtime()
                    .map(|engine| engine.policy_version())
                    .map_err(|e| e.to_string())
            })
            .await;
            let message = match result {
                Ok(Ok(version)) => format!(
                    "{} · ABI2 · v{version}",
                    skybridge_ui::utils::localized_text(
                        "已核验本机签名策略",
                        "Verified local signed policy",
                        "ローカル署名ポリシーを検証済み"
                    )
                ),
                Ok(Err(reason)) => reason,
                Err(_) => skybridge_ui::utils::localized_text(
                    "运行时检查未完成",
                    "The runtime check did not complete",
                    "ランタイム確認が完了しませんでした",
                )
                .into(),
            };
            action.set_enabled(true);
            if let Some(window) = window.upgrade() {
                sidebar_menu::message(window.upcast_ref(), "Q-Periapt", &message);
            }
        });
    });
    app.add_action(&check_pqc);
    monitor_actions::install(&window, &monitoring_page, &settings_page, &runtime_settings);
    let avatar_controller = account_avatar::Controller::new(
        &settings_page,
        runtime.clone(),
        (&sidebar.avatar_picture, &sidebar.avatar_monogram),
    );
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    let playback = audio_reception::install(
        window.upcast_ref(),
        &devices_page.audio_action,
        runtime.clone(),
    );
    #[cfg(feature = "webrtc")]
    let device_controller = {
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        let audio_observer = playback.clone();
        let account_settings = runtime_settings.clone();
        let account_identity = identity.clone();
        let version = signaling_version_info.clone();
        account_devices::Controller::new(
            vec![
                settings_page.account_devices.clone(),
                dashboard_page.account_devices.clone(),
                devices_page.account_devices.clone(),
            ],
            runtime.clone(),
            Box::new(move |session| {
                let settings = account_settings.require_current()?;
                let tenant = skybridge_core::account_devices::account_request_tenant(session)
                    .map_err(str::to_string)?;
                let client = SignalingControlClient::new(
                    signaling_server_base_url(&settings)?,
                    Some(settings.network.webrtc_client_api_key.clone()),
                    version.clone(),
                )
                .map_err(|error| error.to_string())?
                .with_user_auth(Some(session.token.access_token().to_string()), Some(tenant))
                .map_err(|error| error.to_string())?;
                let algorithm = connection_security_policy_from_settings(&settings)
                    .local_crypto_suite_policy
                    .control_path_signing_algorithm();
                let binding = local_protocol_identity_binding(&account_identity, algorithm)?;
                let model = match std::fs::read_to_string("/sys/class/dmi/id/product_name") {
                    Ok(model) => Some(model.trim().to_string()),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                    Err(_) => return Err("device_model_unavailable".to_string()),
                };
                let metadata = serde_json::json!({ "deviceName":effective_device_name(&settings),
                    "platform":std::env::consts::OS,"deviceModel":model,
                    "osVersion":local_ubuntu_version_id().unwrap_or_else(||std::env::consts::OS.to_string()),
                    "lanAddresses":[],"capabilities":["file_transfer"] });
                Ok(account_devices::Request {
                    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                    playback: audio_observer.observe_request(binding.account_target()),
                    client,
                    binding,
                    subject: session.user.user_id.clone(),
                    metadata,
                })
            }),
        )
    };

    // The operator can compare allocated GTK geometry to a capture without inspecting account data.
    let inspect_layout =
        gio::SimpleAction::new_stateful("inspect-window-layout", None, &"{}".to_variant());
    let layout_window = window.downgrade();
    let layout_sidebar = sidebar.widget.downgrade();
    let layout_content = main_paned.downgrade();
    let layout_pages = view_stack.downgrade();
    inspect_layout.connect_activate(move |action,_| {
        let metrics=if let (Some(win),Some(nav),Some(content),Some(pages))=
            (layout_window.upgrade(),layout_sidebar.upgrade(),layout_content.upgrade(),layout_pages.upgrade()) && let Some(surface)=win.surface() {
            let visible_width=|widget:&gtk::Widget|widget.compute_bounds(&win).map(|bounds|bounds.width().round() as i32);
            serde_json::json!({"mapped":win.is_mapped(),"shellMapped":content.is_mapped(),"surface":[surface.width(),surface.height()],
                "window":[win.width(),win.height()],"sidebar":visible_width(nav.upcast_ref()),
                "shell":visible_width(content.upcast_ref()),"content":visible_width(pages.upcast_ref()),
                "scale":skybridge_ui::theme::rendered_scale(&win)})
        }else{serde_json::json!({"mapped":false})};
        action.set_state(&metrics.to_string().to_variant());
    });
    app.add_action(&inspect_layout);
    let inspect_controls =
        gio::SimpleAction::new_stateful("inspect-current-layout", None, &"{}".to_variant());
    let layout_window = window.downgrade();
    let layout_root = main_paned.downgrade();
    let layout_pages = view_stack.downgrade();
    inspect_controls.connect_activate(move |action, _| {
        let value = match (
            layout_window.upgrade(),
            layout_root.upgrade(),
            layout_pages.upgrade(),
        ) {
            (Some(w), Some(root), Some(pages)) => {
                skybridge_ui::desktop::window_geometry(&w, &root, &pages)
            }
            _ => Err("window closed"),
        };
        let state = value.unwrap_or_else(|error| serde_json::json!({"unavailable": error}));
        action.set_state(&state.to_string().to_variant());
    });
    app.add_action(&inspect_controls);
    // Native actions are shared by sidebar, dashboard, keyboard and desktop integration.
    let navigate = gio::SimpleAction::new("navigate", Some(glib::VariantTy::STRING));
    {
        let stack = view_stack.clone();
        let sidebar = sidebar.clone();
        navigate.connect_activate(move |_, value| {
            if let Some(page) = value.and_then(|value| value.str())
                && sidebar.nav_buttons.contains_key(page)
            {
                stack.set_visible_child_name(page);
                sidebar.set_selected(page);
            }
        });
    }
    app.add_action(&navigate);
    for (index, page) in [
        "dashboard",
        "devices",
        "usb",
        "transfers",
        "remote",
        "monitoring",
        "settings",
    ]
    .iter()
    .enumerate()
    {
        app.set_accels_for_action(
            &format!("app.navigate::{page}"),
            &[&format!("<Primary>{}", index + 1)],
        );
    }
    let show_account_devices = gio::SimpleAction::new("show-account-devices", None);
    {
        let stack = view_stack.clone();
        let sidebar = sidebar.clone();
        let devices = devices_page.clone();
        show_account_devices.connect_activate(move |_, _| {
            devices.show_account_devices();
            stack.set_visible_child_name("devices");
            sidebar.set_selected("devices");
        });
    }
    app.add_action(&show_account_devices);

    let connection_status =
        gio::SimpleAction::new_stateful("connection-status", None, &"Idle".to_variant());
    connection_status.set_enabled(false);
    app.add_action(&connection_status);
    #[cfg(feature = "webrtc")]
    let connection_code = {
        let action = gio::SimpleAction::new_stateful("connection-code", None, &"".to_variant());
        action.set_enabled(false);
        app.add_action(&action);
        action
    };
    #[cfg(feature = "webrtc")]
    {
        // Native actions and dashboard controls share the same bounded session
        // supervisor, authentication checks and pairing approval flow.
        let host = gio::SimpleAction::new("create-connection-code", None);
        let dashboard = Rc::downgrade(&dashboard_page);
        host.connect_activate(move |_, _| {
            if let Some(dashboard) = dashboard.upgrade() {
                dashboard.trigger_webrtc_host();
            }
        });
        app.add_action(&host);
        let join = gio::SimpleAction::new("join-connection-code", Some(glib::VariantTy::STRING));
        let dashboard = Rc::downgrade(&dashboard_page);
        join.connect_activate(move |_, parameter| {
            if let (Some(dashboard), Some(code)) =
                (dashboard.upgrade(), parameter.and_then(glib::Variant::str))
            {
                dashboard.trigger_webrtc_join(code);
            }
        });
        app.add_action(&join);
    }

    // Wire sidebar navigation
    for (id, button) in &sidebar.nav_buttons {
        let view_stack = view_stack.clone();
        let sidebar = sidebar.clone();
        let id = id.clone();
        button.connect_clicked(move |_| {
            view_stack.set_visible_child_name(&id);
            sidebar.set_selected(&id);
        });
    }
    let profile_action = account_profile::install(
        app,
        window.upcast_ref(),
        runtime.clone(),
        auth.clone(),
        &settings_page,
        &sidebar.user_name,
    );
    sidebar_menu::install(
        &sidebar.settings_button,
        window.upcast_ref(),
        runtime.clone(),
    );

    // Remote desktop preview window (lazy): receives decoded BGRA frames from background tasks.
    let (remote_frame_tx, mut remote_frame_rx) =
        tokio::sync::mpsc::channel::<RemoteDesktopBgraFrame>(2);
    let remote_window_state: Rc<RefCell<Option<RemotePreviewWindow>>> = Rc::new(RefCell::new(None));
    #[cfg(feature = "webrtc")]
    {
        let page = Rc::downgrade(&remote_page);
        remote_session::install_input(
            &remote_page.preview_picture,
            remote_registry.clone(),
            Rc::new(move || page.upgrade().and_then(|page| page.preview_connection_id())),
        );
    }
    {
        let windows = remote_window_state.clone();
        let page = remote_page.clone();
        let settings = runtime_settings.clone();
        let stopped = services_shutdown_rx.clone();
        glib::timeout_add_local(std::time::Duration::from_millis(100), move || {
            if service_shutdown_requested(&stopped) {
                return glib::ControlFlow::Break;
            }
            if let Some(preview) = windows.borrow().as_ref() {
                match settings
                    .require_current()
                    .and_then(|settings| preview.owner.can_present(&settings))
                {
                    Ok(true) => {}
                    result => {
                        if let Err(error) = result {
                            tracing::error!(%error, "remote preview authority failed");
                        }
                        preview.picture.set_paintable(None::<&gdk::Texture>);
                        preview.label.set_text("远程屏幕已停止");
                        page.clear_preview(&preview.connection_id);
                    }
                }
            }
            glib::ControlFlow::Continue
        });
    }
    {
        let state = remote_window_state.clone();
        remote_page.open_preview.connect_clicked(move |_| {
            if let Some(preview) = state.borrow().as_ref() {
                preview.window.present();
            }
        });
    }
    {
        let remote_window_state = remote_window_state.clone();
        #[cfg(feature = "webrtc")]
        let remote_input_registry = remote_registry.clone();
        let remote_preview = remote_page.clone();
        let remote_sessions = dashboard_page.clone();
        let remote_settings = runtime_settings.clone();
        let app = app.clone();
        let parent = window.clone();
        glib::MainContext::default().spawn_local(async move {
            while let Some(frame) = remote_frame_rx.recv().await {
                let allowed = remote_settings.require_current().and_then(|settings| {
                    frame
                        .owner
                        .can_present(&settings)
                        .map(|allowed| (allowed, settings.remote_desktop.fullscreen_preview))
                });
                let fullscreen = match allowed {
                    Ok((true, fullscreen)) => fullscreen,
                    Ok((false, _)) => continue,
                    Err(error) => {
                        tracing::error!(%error, "Remote frame presentation refused");
                        continue;
                    }
                };
                if !remote_sessions.is_stream_active(&frame.connection_id) {
                    remote_sessions.update_connection_status(ConnectionUpdate {
                        message: "Receiving remote screen".into(),
                        phase: ConnectionPhase::Connected,
                        connection_id: Some(frame.connection_id.clone()),
                        peer_id: None,
                        peer_name: None,
                        streaming: Some(StreamingStatus {
                            active: true,
                            message: Some(
                                skybridge_ui::utils::text("Receiving remote screen").into(),
                            ),
                        }),
                    });
                    remote_preview.update_sessions(&remote_sessions.remote_sessions());
                }
                let (picture, meta_label) = {
                    let mut guard = remote_window_state.borrow_mut();
                    let owned = guard.get_or_insert_with(|| {
                        let win = adw::ApplicationWindow::builder()
                            .application(&app)
                            .title("Remote Desktop")
                            .default_width(1280)
                            .default_height(720)
                            .build();
                        win.set_transient_for(Some(&parent));
                        win.set_hide_on_close(true);

                        let root = gtk::Box::builder()
                            .orientation(gtk::Orientation::Vertical)
                            .spacing(6)
                            .margin_top(6)
                            .margin_bottom(6)
                            .margin_start(6)
                            .margin_end(6)
                            .build();

                        let meta_label = gtk::Label::builder()
                            .label("Waiting for frames…")
                            .xalign(0.0)
                            .css_classes(vec!["dim-label".to_string()])
                            .build();
                        root.append(&meta_label);

                        let picture = gtk::Picture::new();
                        picture.set_hexpand(true);
                        picture.set_vexpand(true);
                        picture.set_content_fit(gtk::ContentFit::Contain);
                        root.append(&picture);
                        #[cfg(feature = "webrtc")]
                        {
                            let weak = Rc::downgrade(&remote_window_state);
                            remote_session::install_input(
                                &picture,
                                remote_input_registry.clone(),
                                Rc::new(move || {
                                    weak.upgrade().and_then(|state| {
                                        state
                                            .borrow()
                                            .as_ref()
                                            .map(|preview| preview.connection_id.clone())
                                    })
                                }),
                            );
                        }

                        win.set_content(Some(&root));
                        if fullscreen {
                            win.fullscreen();
                        }
                        win.present();

                        RemotePreviewWindow {
                            window: win,
                            picture,
                            label: meta_label,
                            connection_id: frame.connection_id.clone(),
                            owner: frame.owner.clone(),
                        }
                    });
                    owned.connection_id = frame.connection_id.clone();
                    owned.owner = frame.owner.clone();
                    (owned.picture.clone(), owned.label.clone())
                };

                meta_label.set_text(&format!(
                    "{} • {}×{}",
                    frame.connection_id, frame.width, frame.height
                ));

                let expected = frame.width as usize * frame.height as usize * 4;
                if frame.bgra.len() < expected {
                    continue;
                }

                let bytes = glib::Bytes::from_owned(frame.bgra);
                let stride = frame.width as usize * 4;
                let texture = gdk::MemoryTexture::new(
                    frame.width as i32,
                    frame.height as i32,
                    gdk::MemoryFormat::B8g8r8a8,
                    &bytes,
                    stride,
                );
                picture.set_paintable(Some(&texture));
                remote_preview.set_preview_frame(&frame.connection_id, &texture);
                // A background stream must not steal focus on every frame.
            }
        });
    }

    let (dashboard_tx, mut dashboard_rx) = dashboard_ui_channel();
    let (devices_snapshot_tx, mut devices_snapshot_rx) =
        tokio::sync::watch::channel(Vec::<DiscoveredDevice>::new());
    let (stream_tx, stream_rx) = tokio::sync::mpsc::channel::<StreamRequest>(32);
    let connection_names = Arc::new(RwLock::new(HashMap::<String, String>::new()));

    // TCP control channel (macOS/iOS compatible): listen on the same port we advertise via _skybridge._tcp.
    let mut tcp_control = TcpControlService::new_with_policy_publisher(
        identity.clone(),
        security_policy_updates.clone(),
    );
    tcp_control.set_inbound_admission_controller(inbound_admission);
    tcp_control.set_transfer_key_store(Arc::clone(&transfer_keys));
    let device_text = skybridge_core::p2p::device_text::DeviceMessages::new(identity.device_id());
    tcp_control.set_device_messages(device_text.clone());
    runtime_settings.bind_messages(&device_text)?;
    #[cfg(feature = "webrtc")]
    let free_port = {
        let registry = remote_registry.clone();
        move || registry.direct_clipboard_available()
    };
    #[cfg(not(feature = "webrtc"))]
    let free_port = || true;
    device_clipboard::install(app, device_text.clone(), free_port)?;
    device_messages::install(
        window.upcast_ref(),
        &devices_page.messages_action,
        runtime.clone(),
        device_text.clone(),
    );
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    tcp_control.set_playback_host(playback.clone());
    let tcp_decoder_workers: Arc<std::sync::Mutex<HashMap<String, TcpDecoderWorker>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let active_tcp_connections: Arc<std::sync::Mutex<HashMap<String, TcpControlTaskHandle>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let tcp_connection_lifecycles: TcpConnectionLifecycles = Arc::new(Mutex::new(HashMap::new()));
    let dashboard_tx_tcp = dashboard_tx.clone();
    let connection_names_tcp = Arc::clone(&connection_names);
    let tcp_decoder_workers_events = Arc::clone(&tcp_decoder_workers);
    let active_tcp_connections_events = Arc::clone(&active_tcp_connections);
    let tcp_connection_lifecycles_events = Arc::clone(&tcp_connection_lifecycles);
    let remote_frame_tx_tcp = remote_frame_tx.clone();
    let ui_tx_tcp = ui_tx.clone();
    let runtime_tcp = Arc::clone(&runtime);
    let runtime_settings_tcp = runtime_settings.clone();
    tcp_control.on_event(move |evt| match evt {
        TcpControlEvent::IncomingAccepted {
            connection_id, ..
        } => {
            let lifecycle = Arc::new(TcpConnectionLifecycle::new(connection_id.clone()));
            let registered = match tcp_connection_lifecycles_events.lock() {
                Ok(mut lifecycles) => match lifecycles.entry(connection_id.clone()) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(Arc::clone(&lifecycle));
                        true
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {
                        tracing::error!(
                            connection_id = %connection_id,
                            "duplicate inbound TCP lifecycle owner was rejected"
                        );
                        false
                    }
                },
                Err(_) => {
                    tracing::error!(
                        connection_id = %connection_id,
                        "TCP lifecycle registry was poisoned during inbound admission"
                    );
                    false
                }
            };
            if registered {
                let _ = lifecycle.submit(
                    &dashboard_tx_tcp,
                    ConnectionUpdate {
                        message: "Incoming TCP connection (handshaking...)".to_string(),
                        phase: ConnectionPhase::Handshaking,
                        connection_id: Some(connection_id),
                        peer_id: None,
                        peer_name: None,
                        streaming: None,
                    },
                );
            }
        }
        TcpControlEvent::OutgoingConnected {
            connection_id,peer_addr, ..
        } => {
            match registered_tcp_connection_lifecycle(
                &tcp_connection_lifecycles_events,
                &connection_id,
            ) {
                Ok(lifecycle) => {
                let _ = lifecycle.submit(
                    &dashboard_tx_tcp,
                    ConnectionUpdate {
                        message: if peer_addr.is_some() {"TCP connected (handshaking...)"} else {"USB connected (handshaking...)"} .to_string(),
                        phase: ConnectionPhase::Handshaking,
                        connection_id: Some(connection_id),
                        peer_id: None,
                        peer_name: None,
                        streaming: None,
                    },
                );
                }
                Err(error) => {
                    tracing::error!(
                        connection_id = %connection_id,
                        ?error,
                        "outbound TCP task emitted without an available lifecycle owner"
                    );
                }
            }
        }
        TcpControlEvent::HandshakeEstablished {
            connection_id,
            peer_device_id,
            peer_addr,
            peer_identity,
            suite,
            session_keys,
            initiated_locally,
            persistently_trusted,
            ..
        }
        | TcpControlEvent::PersistentTrustApproved {
            connection_id,
            peer_device_id,
            peer_addr,
            peer_identity,
            suite,
            session_keys,
            initiated_locally,
            persistently_trusted,
            ..
        } => {
            let lifecycle = match registered_tcp_connection_lifecycle(
                &tcp_connection_lifecycles_events,
                &connection_id,
            ) {
                Ok(lifecycle) => lifecycle,
                Err(error) => {
                    tracing::error!(
                        connection_id = %connection_id,
                        ?error,
                        "TCP handshake event has no available lifecycle owner"
                    );
                    return;
                }
            };
            let peer_name = connection_names_tcp
                .read()
                .ok()
                .and_then(|map| map.get(&connection_id).cloned());
            let transport=if peer_addr.is_some() {"TCP"} else {"USB"};
            let state_label = if persistently_trusted {
                "Connected"
            } else {
                "Authenticated; local trust approval required"
            };
            let message = if let Some(name) = peer_name.as_ref() {
                format!("{state_label} ({transport}) to {} [{:?}]", name, suite)
            } else if let Some(peer_id) = peer_device_id.as_ref() {
                format!("{state_label} ({transport}) to {} [{:?}]", peer_id, suite)
            } else {
                format!("{state_label} ({transport}) [{}]", suite.wire_id())
            };
            let _ = lifecycle.submit(
                &dashboard_tx_tcp,
                ConnectionUpdate {
                    message,
                    phase: if persistently_trusted {
                        ConnectionPhase::Connected
                    } else {
                        ConnectionPhase::Handshaking
                    },
                    connection_id: Some(connection_id.clone()),
                    peer_id: peer_device_id.clone(),
                    peer_name,
                    streaming: None,
                },
            );

            let media_authorized = if !persistently_trusted || !initiated_locally {
                false
            } else if let Some(peer) = peer_identity.as_ref() {
                let store = match TrustStore::load() {
                    Ok(store) => store,
                    Err(error) => {
                        tracing::error!(
                            connection_id = %connection_id,
                            error = %error,
                            "TCP media trust store could not be loaded; failing closed"
                        );
                        let _ = lifecycle.submit(
                            &dashboard_tx_tcp,
                            ConnectionUpdate {
                                message: format!("TCP media trust verification failed: {error}"),
                                phase: ConnectionPhase::Connected,
                                connection_id: Some(connection_id.clone()),
                                peer_id: None,
                                peer_name: None,
                                streaming: Some(StreamingStatus {
                                    active: false,
                                    message: Some("Media authorization unavailable".to_string()),
                                }),
                            },
                        );
                        return;
                    }
                };
                store
                    .peer_pinned_fingerprint_for_algorithm(
                        &peer.device_id,
                        peer.signing_algorithm,
                    )
                    .is_some_and(|fingerprint| {
                        fingerprint.eq_ignore_ascii_case(&peer.public_key_fingerprint)
                    })
            } else {
                false
            };
            if !media_authorized {
                tracing::warn!(
                    connection_id = %connection_id,
                    "TCP remote media decoder withheld until a locally initiated exact-trust session exists"
                );
                return;
            }

            let settings = match runtime_settings_tcp.require_current() {
                Ok(settings) => settings,
                Err(error) => {
                    let _ = lifecycle.submit(
                        &dashboard_tx_tcp,
                        ConnectionUpdate {
                            message: format!("TCP media policy is unavailable: {error}"),
                            phase: ConnectionPhase::Connected,
                            connection_id: Some(connection_id),
                            peer_id: None,
                            peer_name: None,
                            streaming: Some(StreamingStatus {
                                active: false,
                                message: Some("Media authorization unavailable".to_string()),
                            }),
                        },
                    );
                    return;
                }
            };
            if !settings
                .device
                .capabilities
                .contains(&DeviceCapability::RemoteDesktopView)
            {
                let _ = lifecycle.submit(
                    &dashboard_tx_tcp,
                    ConnectionUpdate {
                        message: "TCP remote screen viewing is disabled locally".to_string(),
                        phase: ConnectionPhase::Connected,
                        connection_id: Some(connection_id),
                        peer_id: None,
                        peer_name: None,
                        streaming: Some(StreamingStatus {
                            active: false,
                            message: Some("Remote viewing disabled".to_string()),
                        }),
                    },
                );
                return;
            }

            let action = match lifecycle.prepare_remote_view(
                *session_keys,
                settings.remote_desktop.require_confirmation,
            ) {
                Ok(action) => action,
                Err(error) => {
                    tracing::error!(
                        connection_id = %connection_id,
                        %error,
                        "TCP media approval state is unavailable"
                    );
                    return;
                }
            };
            match action {
                TcpRemoteViewAction::StartDecoder => {
                    let worker_lifecycle = Arc::clone(&lifecycle);
                    let install = lifecycle.install_approved_decoder(|keys| {
                        ensure_tcp_decoder_worker(
                            &connection_id,
                            keys,
                            remote_frame_tx_tcp.clone(),
                            dashboard_tx_tcp.clone(),
                            worker_lifecycle,
                            &tcp_decoder_workers_events,
                            runtime_tcp.as_ref(),
                        )
                    });
                    if let Err(error) = install {
                        let _ = lifecycle.submit(
                            &dashboard_tx_tcp,
                            ConnectionUpdate {
                                message: format!("TCP media decoder could not start: {error}"),
                                phase: ConnectionPhase::Connected,
                                connection_id: Some(connection_id),
                                peer_id: None,
                                peer_name: None,
                                streaming: Some(StreamingStatus {
                                    active: false,
                                    message: Some("Media decoder unavailable".to_string()),
                                }),
                            },
                        );
                    }
                }
                TcpRemoteViewAction::RequestApproval => {
                    let sender_device_id = peer_identity
                        .as_ref()
                        .map(|peer| peer.device_id.clone())
                        .or(peer_device_id)
                        .unwrap_or_else(|| "Authenticated TCP peer".to_string());
                    let ui_tx = ui_tx_tcp.clone();
                    let approval_settings = runtime_settings_tcp.clone();
                    let dashboard_tx = dashboard_tx_tcp.clone();
                    let workers = Arc::clone(&tcp_decoder_workers_events);
                    let remote_frame_tx = remote_frame_tx_tcp.clone();
                    let runtime = Arc::clone(&runtime_tcp);
                    runtime_tcp.spawn(async move {
                        let prompt_id = new_local_prompt_id();
                        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
                        if ui_tx
                            .try_send(UiEvent::RemoteViewPrompt {
                                prompt_id: prompt_id.clone(),
                                sender_device_id,
                                decision_tx,
                            })
                            .is_err()
                        {
                            let _ = lifecycle.finish_remote_view_approval(false);
                            let _ = lifecycle.submit(
                                &dashboard_tx,
                                ConnectionUpdate {
                                    message: "TCP remote-view approval UI is unavailable"
                                        .to_string(),
                                    phase: ConnectionPhase::Connected,
                                    connection_id: Some(connection_id),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: Some(StreamingStatus {
                                        active: false,
                                        message: Some("Remote viewing denied".to_string()),
                                    }),
                                },
                            );
                            return;
                        }
                        let mut terminal = lifecycle.subscribe_terminal();
                        let decision = await_local_binary_approval(
                            decision_rx,
                            Some(&mut terminal),
                            &approval_settings,
                            tokio::time::Instant::now() + INBOUND_APPROVAL_DEADLINE,
                        )
                        .await;
                        let _ = ui_tx.try_send(UiEvent::RemoteViewDismissed { prompt_id });
                        let approved = decision.is_ok_and(|approved| approved)
                            && approval_settings.require_current().is_ok_and(|settings| {
                                settings
                                    .device
                                    .capabilities
                                    .contains(&DeviceCapability::RemoteDesktopView)
                            })
                            && !lifecycle.is_terminal();
                        if let Err(error) = lifecycle.finish_remote_view_approval(approved) {
                            tracing::error!(
                                connection_id = %connection_id,
                                %error,
                                "TCP remote-view approval state could not be committed"
                            );
                            return;
                        }
                        if !approved {
                            let _ = lifecycle.submit(
                                &dashboard_tx,
                                ConnectionUpdate {
                                    message: "TCP remote-view approval was denied or invalidated"
                                        .to_string(),
                                    phase: ConnectionPhase::Connected,
                                    connection_id: Some(connection_id),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: Some(StreamingStatus {
                                        active: false,
                                        message: Some("Remote viewing denied".to_string()),
                                    }),
                                },
                            );
                            return;
                        }

                        let worker_lifecycle = Arc::clone(&lifecycle);
                        let install = lifecycle.install_approved_decoder(|keys| {
                            ensure_tcp_decoder_worker(
                                &connection_id,
                                keys,
                                remote_frame_tx,
                                dashboard_tx.clone(),
                                worker_lifecycle,
                                &workers,
                                runtime.as_ref(),
                            )
                        });
                        if let Err(error) = install {
                            let _ = lifecycle.submit(
                                &dashboard_tx,
                                ConnectionUpdate {
                                    message: format!(
                                        "TCP media decoder could not start after approval: {error}"
                                    ),
                                    phase: ConnectionPhase::Connected,
                                    connection_id: Some(connection_id),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: Some(StreamingStatus {
                                        active: false,
                                        message: Some("Media decoder unavailable".to_string()),
                                    }),
                                },
                            );
                        }
                    });
                }
                TcpRemoteViewAction::Wait | TcpRemoteViewAction::Denied => {}
            }
        }
        TcpControlEvent::RekeyCommitted {
            connection_id,
            suite,
            session_keys,
            consumer_ready_tx,
            ..
        } => {
            let lifecycle = match registered_tcp_connection_lifecycle(
                &tcp_connection_lifecycles_events,
                &connection_id,
            ) {
                Ok(lifecycle) => lifecycle,
                Err(error) => {
                    let _ = consumer_ready_tx.send(Err(format!(
                        "TCP lifecycle owner is unavailable during rekey: {error:?}"
                    )));
                    return;
                }
            };
            let media_rekey = match lifecycle.prepare_media_rekey(*session_keys) {
                Ok(action) => action,
                Err(error) => {
                    let _ = consumer_ready_tx.send(Err(error));
                    return;
                }
            };
            let rekey_keys = match media_rekey {
                TcpMediaRekeyAction::Disabled => {
                    let _ = consumer_ready_tx.send(Ok(()));
                    tracing::info!(
                        connection_id = %connection_id,
                        ?suite,
                        "TCP media rekey was ignored because remote viewing is revoked for this session"
                    );
                    return;
                }
                TcpMediaRekeyAction::Stored => {
                    let _ = consumer_ready_tx.send(Ok(()));
                    tracing::info!(
                        connection_id = %connection_id,
                        ?suite,
                        "TCP media keys advanced while the session-local decoder remained inactive"
                    );
                    return;
                }
                TcpMediaRekeyAction::Install => {
                    let worker_lifecycle = Arc::clone(&lifecycle);
                    let install = lifecycle.install_approved_decoder(|keys| {
                        ensure_tcp_decoder_worker(
                            &connection_id,
                            keys,
                            remote_frame_tx_tcp.clone(),
                            dashboard_tx_tcp.clone(),
                            worker_lifecycle,
                            &tcp_decoder_workers_events,
                            runtime_tcp.as_ref(),
                        )
                    });
                    let activation = install.map(|_| ());
                    let _ = consumer_ready_tx.send(activation);
                    return;
                }
                TcpMediaRekeyAction::Forward(keys) => keys,
            };
            let decoder_sender = match tcp_decoder_workers_events.lock() {
                Ok(workers) => workers
                    .get(&connection_id)
                    .map(|worker| worker.sender.clone()),
                Err(_) => {
                    let _ = consumer_ready_tx.send(Err(
                        "TCP decoder registry is unavailable during rekey".to_string(),
                    ));
                    return;
                }
            };
            let Some(decoder_sender) = decoder_sender else {
                let activation = lifecycle
                    .mark_decoder_inactive()
                    .and_then(|()| {
                        let worker_lifecycle = Arc::clone(&lifecycle);
                        lifecycle
                            .install_approved_decoder(|keys| {
                                ensure_tcp_decoder_worker(
                                    &connection_id,
                                    keys,
                                    remote_frame_tx_tcp.clone(),
                                    dashboard_tx_tcp.clone(),
                                    worker_lifecycle,
                                    &tcp_decoder_workers_events,
                                    runtime_tcp.as_ref(),
                                )
                            })
                            .map(|_| ())
                    });
                let _ = consumer_ready_tx.send(activation);
                return;
            };

            let (decoder_completion_tx, decoder_completion_rx) = tokio::sync::oneshot::channel();
            let command = TcpDecoderCommand::Rekey {
                session_keys: rekey_keys,
                completion: decoder_completion_tx,
            };
            if let Err(error) = decoder_sender.try_send(command) {
                let reason = match error {
                    tokio::sync::mpsc::error::TrySendError::Full(_) => {
                        "TCP decoder rekey command reserve was exhausted".to_string()
                    }
                    tokio::sync::mpsc::error::TrySendError::Closed(_) => {
                        "TCP decoder command queue is closed".to_string()
                    }
                };
                let _ = consumer_ready_tx.send(Err(reason));
                return;
            }

            let dashboard_tx = dashboard_tx_tcp.clone();
            runtime_tcp.spawn(async move {
                let activation = match decoder_completion_rx.await {
                    Ok(result) => result,
                    Err(_) => Err("TCP decoder rekey completion owner was released".to_string()),
                };
                if consumer_ready_tx.send(activation.clone()).is_err() {
                    return;
                }
                match activation {
                    Ok(()) => {
                        let _ = lifecycle.submit(
                            &dashboard_tx,
                            ConnectionUpdate {
                                message: format!("TCP media rekey committed [{suite:?}]"),
                                phase: ConnectionPhase::Connected,
                                connection_id: Some(connection_id),
                                peer_id: None,
                                peer_name: None,
                                streaming: Some(StreamingStatus {
                                    active: true,
                                    message: Some("Media decoder keys rotated".to_string()),
                                }),
                            },
                        );
                    }
                    Err(error) => {
                        let _ = lifecycle.submit(
                            &dashboard_tx,
                            ConnectionUpdate {
                                message: error,
                                phase: ConnectionPhase::Failed,
                                connection_id: Some(connection_id),
                                peer_id: None,
                                peer_name: None,
                                streaming: Some(StreamingStatus {
                                    active: false,
                                    message: Some("Media rekey failed".to_string()),
                                }),
                            },
                        );
                    }
                }
            });
        }
        TcpControlEvent::IdentityBindingCode {preview} => {
            runtime_tcp.spawn(pairing_code::present(preview,ui_tx_tcp.clone()));
        }
        TcpControlEvent::IdentityBindingApprovalRequired {pairing,mut decision_tx} => {
            let ui=ui_tx_tcp.clone();
            let settings=runtime_settings_tcp.clone();
            runtime_tcp.spawn(async move {
                let prompt=new_local_prompt_id();
                let decision=tokio::select!{
                    biased;
                    _=decision_tx.closed()=>{
                        if let Err(error)=ui.try_send(UiEvent::PeerTrustDismissed{prompt_id:prompt.clone()}){
                            tracing::warn!(%error,"Could not dismiss the expired identity comparison");
                        }
                        return;
                    }
                    result=request_persistent_peer_trust(ui.clone(),prompt.clone(),"LAN",pairing,None,None,settings)=>match result{
                        Ok(Some(transaction))=>PairingApprovalDecision::Approved(Box::new(transaction)),
                        Ok(None)=>PairingApprovalDecision::Denied,
                        Err(error)=>{
                            tracing::warn!(%error,"LAN identity comparison could not be completed");
                            PairingApprovalDecision::Denied
                        }
                    }
                };
                if decision_tx.send(decision).is_err(){
                    tracing::info!("LAN identity binding ended before the decision");
                }
            });
        }
        TcpControlEvent::PairingApprovalRequired {
            connection_id,
            pairing,
            mut decision_tx,
            ..
        } => {
            let lifecycle = match registered_tcp_connection_lifecycle(
                &tcp_connection_lifecycles_events,
                &connection_id,
            ) {
                Ok(lifecycle) => lifecycle,
                Err(error) => {
                    let _ = decision_tx.send(PairingApprovalDecision::Denied);
                    tracing::error!(
                        connection_id = %connection_id,
                        ?error,
                        "TCP pairing request has no available lifecycle owner"
                    );
                    return;
                }
            };
            let ui_tx = ui_tx_tcp.clone();
            let dashboard_tx = dashboard_tx_tcp.clone();
            let approval_settings = runtime_settings_tcp.clone();
            runtime_tcp.spawn(async move {
                let prompt_id = new_local_prompt_id();
                let prompt_id_for_close = prompt_id.clone();
                let approval = tokio::select! {
                    result = request_persistent_peer_trust(
                        ui_tx.clone(),
                        prompt_id.clone(),
                        "TCP",
                        pairing,
                        None,
                        None,
                        approval_settings,
                    ) => result,
                    _ = decision_tx.closed() => {
                        let _ = ui_tx.try_send(UiEvent::PeerTrustDismissed {
                            prompt_id: prompt_id_for_close,
                        });
                        return;
                    }
                };
                match approval {
                    Ok(Some(transaction)) => {
                        if decision_tx
                            .send(PairingApprovalDecision::Approved(Box::new(transaction)))
                            .is_err()
                        {
                            let _ = ui_tx.try_send(UiEvent::PeerTrustDismissed {
                                prompt_id,
                            });
                            return;
                        }
                        let _ = lifecycle.submit(
                            &dashboard_tx,
                            ConnectionUpdate {
                                message: "Peer SAS approved; activating persistent trust"
                                    .to_string(),
                                phase: ConnectionPhase::Handshaking,
                                connection_id: Some(connection_id),
                                peer_id: None,
                                peer_name: None,
                                streaming: None,
                            },
                        );
                    }
                    Ok(None) => {
                        let _ = decision_tx.send(PairingApprovalDecision::Denied);
                        let _ = lifecycle.submit(
                            &dashboard_tx,
                            ConnectionUpdate {
                                message: "Peer SAS approval was declined or timed out".to_string(),
                                phase: ConnectionPhase::Failed,
                                connection_id: Some(connection_id),
                                peer_id: None,
                                peer_name: None,
                                streaming: None,
                            },
                        );
                    }
                    Err(error) => {
                        let _ = decision_tx.send(PairingApprovalDecision::Denied);
                        let _ = lifecycle.submit(
                            &dashboard_tx,
                            ConnectionUpdate {
                                message: format!("Peer trust approval failed: {error}"),
                                phase: ConnectionPhase::Failed,
                                connection_id: Some(connection_id),
                                peer_id: None,
                                peer_name: None,
                                streaming: None,
                            },
                        );
                    }
                }
            });
        }
        TcpControlEvent::Failed {
            connection_id,
            error,
            ..
        } => {
            let peer_name = remove_connection_name(&connection_names_tcp, &connection_id);
            if let Err(send_error) = submit_tcp_terminal_update(
                &tcp_connection_lifecycles_events,
                &dashboard_tx_tcp,
                ConnectionUpdate {
                    message: format!("TCP control failed: {}", error),
                    phase: ConnectionPhase::Failed,
                    connection_id: Some(connection_id.clone()),
                    peer_id: None,
                    peer_name,
                    streaming: None,
                },
            ) {
                tracing::error!(
                    connection_id = %connection_id,
                    error = ?send_error,
                    "TCP terminal state could not be submitted to the dashboard"
                );
            }

            teardown_tcp_connection_runtime_owners(
                &connection_id,
                &tcp_decoder_workers_events,
                &active_tcp_connections_events,
                runtime_tcp.as_ref(),
            );
        }
        TcpControlEvent::RemoteDesktopFrame {
            connection_id,
            payload,
            ..
        } => {
            let mut workers = match tcp_decoder_workers_events.lock() {
                Ok(workers) => workers,
                Err(poisoned) => {
                    let mut workers = poisoned.into_inner();
                    let worker = workers.remove(&connection_id);
                    drop(workers);
                    if let Some(worker) = worker {
                        schedule_tcp_decoder_join(
                            runtime_tcp.as_ref(),
                            connection_id.clone(),
                            worker,
                        );
                    }
                    match registered_tcp_connection_lifecycle(
                        &tcp_connection_lifecycles_events,
                        &connection_id,
                    ) {
                        Ok(lifecycle) => {
                            if lifecycle.revoke_remote_view_for_teardown() {
                                tracing::error!(
                                    connection_id = %connection_id,
                                    "TCP media lifecycle was poisoned; teardown recovered and revoked it"
                                );
                            }
                            if let Err(error) = lifecycle.submit(
                                &dashboard_tx_tcp,
                                ConnectionUpdate {
                                    message: "TCP media stopped because its decoder owner became unavailable"
                                        .to_string(),
                                    phase: ConnectionPhase::Connected,
                                    connection_id: Some(connection_id.clone()),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: Some(StreamingStatus {
                                        active: false,
                                        message: Some("Media decoder unavailable".to_string()),
                                    }),
                                },
                            ) {
                                tracing::error!(
                                    connection_id = %connection_id,
                                    ?error,
                                    "TCP media failure could not be submitted to the dashboard"
                                );
                            }
                        }
                        Err(error) => tracing::error!(
                            connection_id = %connection_id,
                            ?error,
                            "TCP decoder registry was poisoned and its lifecycle owner was unavailable"
                        ),
                    }
                    return;
                }
            };
            let Some(sender) = workers
                .get(&connection_id)
                .map(|worker| worker.sender.clone())
            else {
                return;
            };
            if sender.capacity() <= 1 {
                // Preserve one command slot for an epoch-changing rekey
                // marker. The UI stream may drop a stale packet instead.
                return;
            }
            match sender.try_send(TcpDecoderCommand::Packet(payload)) {
                Ok(()) => {}
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    // The UI consumes a latest-frame stream.  Dropping a stale
                    // encoded frame is the explicit bounded-backpressure policy.
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    let worker = workers.remove(&connection_id);
                    drop(workers);
                    if let Some(worker) = worker {
                        schedule_tcp_decoder_join(runtime_tcp.as_ref(), connection_id, worker);
                    }
                }
            }
        }
        TcpControlEvent::Disconnected { connection_id, .. } => {
            let peer_name = remove_connection_name(&connection_names_tcp, &connection_id);
            if let Err(send_error) = submit_tcp_terminal_update(
                &tcp_connection_lifecycles_events,
                &dashboard_tx_tcp,
                ConnectionUpdate {
                    message: "TCP connection closed".to_string(),
                    phase: ConnectionPhase::Failed,
                    connection_id: Some(connection_id.clone()),
                    peer_id: None,
                    peer_name,
                    streaming: Some(StreamingStatus {
                        active: false,
                        message: Some("Session closed".to_string()),
                    }),
                },
            ) {
                tracing::error!(
                    connection_id = %connection_id,
                    error = ?send_error,
                    "TCP disconnect state could not be submitted to the dashboard"
                );
            }
            teardown_tcp_connection_runtime_owners(
                &connection_id,
                &tcp_decoder_workers_events,
                &active_tcp_connections_events,
                runtime_tcp.as_ref(),
            );
        }
        _ => {}
    });
    let tcp_control = Arc::new(tcp_control);
    let (stop_follow, follow_shutdown) = tokio::sync::oneshot::channel();
    let stop_follow = std::cell::RefCell::new(Some(stop_follow));
    app.connect_shutdown(move |_| {
        if let Some(stop) = stop_follow.take() {
            let _ = stop.send(());
        }
    });
    runtime.spawn(device_follow::run(
        tcp_control.clone(),
        device_text.clone(),
        runtime_settings.clone(),
        devices_snapshot_rx.clone(),
        follow_shutdown,
    ));
    let usb_controller = usb_connections::Controller::install(
        &usb_page,
        &window,
        &settings_page,
        usb_connections::Backend {
            runtime: runtime.clone(),
            service: tcp_control.clone(),
            keys: transfer_keys.clone(),
            registration: ControlRegistration {
                dashboard_tx: dashboard_tx.clone(),
                connection_names: connection_names.clone(),
                active_tcp_connections: active_tcp_connections.clone(),
                tcp_connection_lifecycles: tcp_connection_lifecycles.clone(),
            },
        },
    );
    #[cfg(feature = "webrtc")]
    let paired_desktop = remote_session::lan::install(
        &window,
        &settings_page,
        &remote_page,
        remote_session::lan::Backend {
            runtime: runtime.clone(),
            service: tcp_control.clone(),
            registry: remote_registry.clone(),
            settings: runtime_settings.clone(),
            dashboard: dashboard_tx.clone(),
            frames: remote_frame_tx.clone(),
            devices: devices_snapshot_rx.clone(),
            local_id: identity.device_id().to_owned(),
        },
    );
    #[cfg(feature = "webrtc")]
    {
        let close_desktop = paired_desktop.clone();
        app.connect_shutdown(move |_| close_desktop.stop());
    }
    #[cfg(all(feature = "webrtc", target_os = "linux"))]
    let local_sharing = paired_desktop.clone();
    let account_usb = usb_controller.clone();
    let account_remote = advanced.clone();
    let current_owner = RefCell::new(None);
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    let audio_session = {
        let playback = playback.clone();
        let auth = Arc::clone(&auth);
        let settings = runtime_settings.clone();
        let version = signaling_version_info.clone();
        move |session: Option<&AuthSession>| {
            let Some(session) = session else {
                playback.sign_out();
                return;
            };
            let origin = settings.require_current().and_then(|settings| {
                Ok((
                    signaling_server_base_url(&settings)?,
                    settings.network.webrtc_client_api_key,
                ))
            });
            match origin {
                Ok((origin, key)) => {
                    if let Err(error) =
                        playback.sign_in(auth.clone(), session, origin, key, version.clone())
                    {
                        tracing::info!(%error,"Audio requires a verified account context");
                    }
                }
                Err(_) => {
                    playback.sign_out();
                    tracing::warn!("Audio unavailable until account service settings are valid");
                }
            }
        }
    };
    let recent_owner = Rc::downgrade(&devices_page);
    let close_messages = device_text.clone();
    let follow_settings = runtime_settings.clone();
    app.connect_shutdown(move |_| close_messages.close());
    settings_page.connect_account_changed(move |session| {
        profile_action.set_enabled(session.is_some());
        let old_mailbox = device_text.mailbox();
        if device_text.set_account(session.as_ref()).is_err() {
            tracing::warn!("Device messages require a current account, authority and tenant");
        } else if let Err(error) = follow_settings.bind_messages(&device_text) {
            device_text.set_follow_policy(false, false);
            tracing::warn!(%error,"Background connections disabled");
        }
        if !old_mailbox.is_current()
            && let Some(page) = recent_owner.upgrade()
        {
            page.reset_recent();
        }
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        audio_session(session.as_ref());
        let subject = session.as_ref().map(|s| s.user.user_id.clone());
        let changed = *current_owner.borrow() != subject;
        #[cfg(feature = "webrtc")]
        paired_desktop.account(session.as_ref(), changed);
        if changed {
            account_usb.stop();
            account_remote.stop();
            current_owner.replace(subject);
        }
        avatar_controller.update(session.as_ref());
        #[cfg(feature = "webrtc")]
        device_controller.set_session(session);
    });
    let close_usb = usb_controller.clone();
    app.connect_shutdown(move |_| close_usb.stop());
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    {
        let playback = playback.clone();
        app.connect_shutdown(move |_| playback.close());
    }
    let tcp_control_listen = Arc::clone(&tcp_control);
    let bind = std::net::SocketAddr::from(([0, 0, 0, 0], quic_port));
    let (listener_ready_tx, listener_ready_rx) = std::sync::mpsc::sync_channel(1);
    runtime.spawn(async move {
        let result = tcp_control_listen.start_listening_ready(bind).await;
        if let Err(send_error) = listener_ready_tx.send(result)
            && let Ok(listener) = send_error.0
        {
            listener.abort();
        }
    });
    let (tcp_control_port, tcp_control_listener) = match listener_ready_rx
        .recv_timeout(std::time::Duration::from_secs(5))
    {
        Ok(Ok(listener)) => {
            let port = listener.local_addr().port();
            (Some(port), Some(listener))
        }
        Ok(Err(error)) => {
            tracing::error!(error = %error, "TCP control listener failed to bind");
            let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                message: format!("TCP control listener failed: {error}"),
                phase: ConnectionPhase::Failed,
                connection_id: None,
                peer_id: None,
                peer_name: None,
                streaming: None,
            }));
            (None, None)
        }
        Err(error) => {
            tracing::error!(error = %error, "TCP control listener readiness timed out");
            let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                message: format!("TCP control listener readiness failed: {error}"),
                phase: ConnectionPhase::Failed,
                connection_id: None,
                peer_id: None,
                peer_name: None,
                streaming: None,
            }));
            (None, None)
        }
    };
    #[cfg(all(feature = "webrtc", target_os = "linux"))]
    local_sharing.bind_sharing(
        tcp_control_listener
            .as_ref()
            .and_then(|owner| owner.lan_publication()),
    );
    let direct_settings = runtime_settings.clone();
    devices_page.bind_lan_share(
        window.upcast_ref(),
        tcp_control_listener
            .as_ref()
            .and_then(|owner| owner.lan_publication()),
        move || match direct_settings.require_current() {
            Ok(current) => Some(effective_device_name(&current)),
            Err(error) => {
                tracing::warn!(%error,"cannot publish a LAN code without current settings");
                None
            }
        },
    );
    let dashboard_tx_established = dashboard_tx.clone();
    let dashboard_tx_closed = dashboard_tx.clone();
    let stream_tx_established = stream_tx.clone();
    if let Some(manager) = Arc::get_mut(&mut p2p_manager) {
        manager.on_connection_established(move |connection_id, peer_id| {
            let peer_id_for_ui = peer_id.clone();
            let message = if let Some(peer_id) = peer_id_for_ui.as_ref() {
                format!("Connected to {}", peer_id)
            } else {
                format!("Connected ({})", connection_id)
            };
            let _ = dashboard_tx_established.try_send(DashboardUiEvent::ConnectionStatus(
                ConnectionUpdate {
                    message,
                    phase: ConnectionPhase::Connected,
                    connection_id: Some(connection_id.clone()),
                    peer_id: peer_id_for_ui,
                    peer_name: None,
                    streaming: Some(StreamingStatus {
                        active: false,
                        message: Some("Starting stream".to_string()),
                    }),
                },
            ));
            if let Err(error) = stream_tx_established.try_send(StreamRequest {
                connection_id: connection_id.clone(),
            }) {
                tracing::error!(
                    connection_id = %connection_id,
                    error = %error,
                    "screen-stream request queue rejected an established connection"
                );
                let _ = dashboard_tx_established.try_send(DashboardUiEvent::ConnectionStatus(
                    ConnectionUpdate {
                        message: format!("Screen-stream request rejected: {error}"),
                        phase: ConnectionPhase::Failed,
                        connection_id: Some(connection_id),
                        peer_id: None,
                        peer_name: None,
                        streaming: Some(StreamingStatus {
                            active: false,
                            message: Some("Stream queue unavailable".to_string()),
                        }),
                    },
                ));
            }
        });
        manager.on_connection_closed(move |connection_id| {
            let _ = dashboard_tx_closed.try_send(DashboardUiEvent::ConnectionStatus(
                ConnectionUpdate {
                    message: "QUIC connection closed".to_string(),
                    phase: ConnectionPhase::Failed,
                    connection_id: Some(connection_id),
                    peer_id: None,
                    peer_name: None,
                    streaming: Some(StreamingStatus {
                        active: false,
                        message: Some("Session closed".to_string()),
                    }),
                },
            ));
        });
    }
    let diagnostic_prefs = runtime_settings.clone();
    let mut network_log = network_log::NetworkLog::new();
    let dashboard_ui = dashboard_page.clone();
    let recent_local = identity.device_id().to_owned();
    let discovery_state_ui = devices_page.clone();
    let remote_sessions_ui = remote_page.clone();
    let remote_window_lifecycle = remote_window_state.clone();
    glib::MainContext::default().spawn_local(async move {
        #[cfg(feature = "webrtc")]
        let device_qr = discovery_state_ui.qr.clone();
        #[cfg(feature = "webrtc")]
        let mut code_display = ConnectionCodeDisplay::default();
        while let Some(events) = dashboard_rx.recv().await {
            for event in events {
                match event {
                    DashboardUiEvent::DiscoveryState { enabled } => {
                        dashboard_ui.set_discovery_enabled(enabled);
                        discovery_state_ui.set_discovery_enabled(enabled);
                    }
                    DashboardUiEvent::ConnectionStatus(update) => {
                        let refresh_recent = update.phase.is_terminal()
                            || (update.phase == ConnectionPhase::Connected
                                && update.peer_id.is_some());
                        if diagnostic_prefs
                            .require_current()
                            .is_ok_and(|settings| settings.developer.save_network_stages)
                            && let Err(error) =
                                network_log.record(update.phase, update.connection_id.as_deref())
                        {
                            tracing::error!(kind=?error.kind(),"network stage could not be queued");
                        }
                        #[cfg(feature = "webrtc")]
                        device_qr.update_scan(
                            update.connection_id.as_deref(),
                            &update.message,
                            matches!(
                                update.phase,
                                ConnectionPhase::Connected
                                    | ConnectionPhase::Failed
                                    | ConnectionPhase::Disconnected
                            ),
                        );
                        if update.connection_id.is_some() || update.phase.is_terminal() {
                            connection_status.set_state(&update.message.to_variant());
                        }
                        let terminal = update.phase.is_terminal()
                            || update.streaming.as_ref().is_some_and(|s| !s.active);
                        let id = update.connection_id.clone();
                        dashboard_ui.update_connection_status(update);
                        if refresh_recent {
                            discovery_state_ui.update_recent(&dashboard_ui, &recent_local);
                        }
                        remote_sessions_ui.update_sessions(&dashboard_ui.remote_sessions());
                        if terminal
                            && let Some(id) = id
                            && let Some(preview) = remote_window_lifecycle.borrow().as_ref()
                            && preview.connection_id == id
                        {
                            preview.picture.set_paintable(None::<&gdk::Texture>);
                            preview
                                .label
                                .set_text(skybridge_ui::utils::text("Session ended"));
                        }
                    }
                    #[cfg(feature = "webrtc")]
                    DashboardUiEvent::QrInvitation {
                        owner,
                        link,
                        expires,
                    } => {
                        device_qr.display(
                            &owner,
                            link.as_deref(),
                            expires.saturating_duration_since(tokio::time::Instant::now()),
                        );
                    }
                    #[cfg(feature = "webrtc")]
                    DashboardUiEvent::CrossNetworkCode {
                        owner,
                        code,
                        opened_at,
                        active,
                    } => {
                        if code_display.update(owner, code, opened_at, active) {
                            let code = code_display.code.as_deref().unwrap_or("");
                            connection_code.set_state(&code.to_variant());
                            dashboard_ui.set_cross_network_code(code);
                        }
                    }
                    #[cfg(feature = "webrtc")]
                    DashboardUiEvent::CrossNetworkPeerHint {
                        code,
                        peer_id,
                        peer_fingerprint,
                    } => {
                        dashboard_ui.set_cross_network_peer_hint(
                            &code,
                            peer_id.as_deref(),
                            peer_fingerprint.as_deref(),
                        );
                    }
                    #[cfg(feature = "webrtc")]
                    DashboardUiEvent::CrossNetworkRoomStatus { code, status } => {
                        dashboard_ui.set_cross_network_room_status(&code, &status);
                    }
                }
            }
        }
    });
    let dashboard_devices_ui = dashboard_page.clone();
    let devices_ui = devices_page.clone();
    let discovery_settings = runtime_settings.clone();
    let mut presentation_changes = discovery_settings.subscribe_validation();
    glib::MainContext::default().spawn_local(async move {
        let mut signals=skybridge_ui::PeerSignals::default();
        let mut rendered=None;
        loop {
            let preferences_only=tokio::select! {
                changed=devices_snapshot_rx.changed()=>{ if changed.is_err(){ break; } false },
                changed=presentation_changes.changed()=>{ if changed.is_err(){ break; } true },
            };
            let prefs=match discovery_settings.require_current(){
                Ok(settings)=>settings.appearance.peer_signal,
                Err(reason)=>{tracing::error!(%reason,"Discovery presentation suspended until settings are valid");rendered=None;continue;}
            };
            if preferences_only && rendered==Some(prefs){ continue; }
            rendered=Some(prefs);
            let observed = devices_snapshot_rx.borrow_and_update();
            let devices = signals.display(&observed, prefs);
            dashboard_devices_ui.update_devices(&devices);
            devices_ui.update_snapshot(&devices, &observed);
        }
    });

    let runtime_connect = runtime.clone();
    let p2p_connect = Arc::clone(&p2p_manager);
    let tcp_connect = Arc::clone(&tcp_control);
    let dashboard_tx_connect = dashboard_tx.clone();
    let connection_names_connect = Arc::clone(&connection_names);
    let active_tcp_connections_connect = Arc::clone(&active_tcp_connections);
    let tcp_connection_lifecycles_connect = Arc::clone(&tcp_connection_lifecycles);
    let runtime_settings_connect = runtime_settings.clone();
    devices_page.set_on_device_activated(move |device| {
        runtime_connect.spawn(connect_discovered_device(ConnectDiscoveredDeviceRequest {
            device,
            manager: Arc::clone(&p2p_connect),
            tcp: Arc::clone(&tcp_connect),
            dashboard_tx: dashboard_tx_connect.clone(),
            connection_names: Arc::clone(&connection_names_connect),
            active_tcp_connections: Arc::clone(&active_tcp_connections_connect),
            tcp_connection_lifecycles: Arc::clone(&tcp_connection_lifecycles_connect),
            runtime_settings: runtime_settings_connect.clone(),
        }));
    });

    let runtime_connect = runtime.clone();
    let p2p_connect = Arc::clone(&p2p_manager);
    let tcp_connect = Arc::clone(&tcp_control);
    let dashboard_tx_connect = dashboard_tx.clone();
    let connection_names_connect = Arc::clone(&connection_names);
    let active_tcp_connections_connect = Arc::clone(&active_tcp_connections);
    let tcp_connection_lifecycles_connect = Arc::clone(&tcp_connection_lifecycles);
    let runtime_settings_connect = runtime_settings.clone();
    dashboard_page.set_on_device_connect(move |device| {
        runtime_connect.spawn(connect_discovered_device(ConnectDiscoveredDeviceRequest {
            device,
            manager: Arc::clone(&p2p_connect),
            tcp: Arc::clone(&tcp_connect),
            dashboard_tx: dashboard_tx_connect.clone(),
            connection_names: Arc::clone(&connection_names_connect),
            active_tcp_connections: Arc::clone(&active_tcp_connections_connect),
            tcp_connection_lifecycles: Arc::clone(&tcp_connection_lifecycles_connect),
            runtime_settings: runtime_settings_connect.clone(),
        }));
    });

    // Cross-network (WebRTC) host/join wiring (feature-gated)
    {
        let dashboard_tx_webrtc = dashboard_tx.clone();
        #[cfg(feature = "webrtc")]
        let identity_webrtc = identity.clone();
        #[cfg(feature = "webrtc")]
        let remote_frame_tx_webrtc_host = remote_frame_tx.clone();
        #[cfg(feature = "webrtc")]
        let ui_tx_webrtc = ui_tx.clone();
        #[cfg(feature = "webrtc")]
        let webrtc_task_tx_host = webrtc_task_tx.clone();
        #[cfg(feature = "webrtc")]
        let services_shutdown_webrtc_host = services_shutdown_rx.clone();
        #[cfg(feature = "webrtc")]
        let auth_webrtc_host = Arc::clone(&auth);
        #[cfg(feature = "webrtc")]
        let runtime_settings_webrtc_host = runtime_settings.clone();
        #[cfg(feature = "webrtc")]
        let signaling_version_webrtc_host = signaling_version_info.clone();
        #[cfg(feature = "webrtc")]
        let outbound_registry_host = outbound_registry.clone();
        #[cfg(feature = "webrtc")]
        let remote_registry_host = remote_registry.clone();
        #[cfg(feature = "webrtc")]
        let cloud_registry_host = cloud_registry.clone();

        dashboard_page.set_on_webrtc_host(move |qr| {
            #[cfg(not(feature = "webrtc"))] let _ = qr;
            let dashboard_tx = dashboard_tx_webrtc.clone();

            #[cfg(feature = "webrtc")]
            {
                let identity = identity_webrtc.clone();
                let remote_frame_tx = remote_frame_tx_webrtc_host.clone();
                let ui_tx = ui_tx_webrtc.clone();
                let task_tx = webrtc_task_tx_host.clone();
                let services_shutdown = services_shutdown_webrtc_host.clone();
                let auth = Arc::clone(&auth_webrtc_host);
                let runtime_settings = runtime_settings_webrtc_host.clone();
                let signaling_version_info = signaling_version_webrtc_host.clone();
                let outbound_registry = outbound_registry_host.clone();
                let remote_registry = remote_registry_host.clone();
                let cloud_registry = cloud_registry_host.clone();
                let dashboard_tx_failure = dashboard_tx.clone();
                let task = WebRtcServiceTask {
                    key: "host".to_string(),
                    future: Box::pin(async move {
                    let settings = match runtime_settings.require_current() {
                        Ok(settings) => settings,
                        Err(error) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: error,
                                    phase: ConnectionPhase::Failed,
                                    connection_id: None,
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };
                    if !settings.network.enable_webrtc {
                        let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(
                            ConnectionUpdate {
                                message: "WebRTC is disabled in Settings".to_string(),
                                phase: ConnectionPhase::Failed,
                                connection_id: None,
                                peer_id: None,
                                peer_name: None,
                                streaming: None,
                            },
                        ));
                        return Ok(());
                    }

                    let (control, local_presentation) = match signaling_control_client(&auth, &settings, &signaling_version_info).await {
                        Ok(client) => client,
                        Err(err) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: err,
                                    phase: ConnectionPhase::Failed,
                                    connection_id: None,
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };

                    let control_path_signing_algorithm =
                        connection_security_policy_from_settings(&settings).local_crypto_suite_policy
                            .control_path_signing_algorithm();
                    let binding = match local_protocol_identity_binding(
                        &identity,
                        control_path_signing_algorithm,
                    ) {
                        Ok(binding) => binding,
                        Err(err) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: err,
                                    phase: ConnectionPhase::Failed,
                                    connection_id: None,
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };

                    let registration_started_at = tokio::time::Instant::now();
                    let registered = if qr {
                        control.register_qr(&binding,&identity,&settings.device.name).await
                    } else {
                        control.register_connection_code(&binding,&identity,&settings.device.name,600).await.map(skybridge_core::webrtc::HostedSession::from)
                    };
                    let lease=match registered {
                        Ok(lease) => lease,
                        Err(err) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: format!("Register code failed: {}", err),
                                    phase: ConnectionPhase::Failed,
                                    connection_id: None,
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };

                    let display_label = match &lease.invitation {
                        skybridge_core::webrtc::HostedInvitation::Code(code) => code.clone(),
                        skybridge_core::webrtc::HostedInvitation::Qr(_) => "QR".to_owned(),
                    };
                    let negotiation_budget = WebRtcNegotiationBudget::from_lease(
                        registration_started_at,
                        lease.expires_in,
                        Duration::from_secs(600),
                    )?;

                    let url = match signaling_websocket_url(
                        &settings.network.webrtc_signaling_url,
                        &lease.ws_path,
                        &lease.session_id,
                        &signaling_version_info,
                    ) {
                        Ok(u) => u,
                        Err(err) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: format!("Invalid signaling URL: {}", err),
                                    phase: ConnectionPhase::Failed,
                                    connection_id: None,
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };

                    let signaling_cfg = match WebRtcSignalingClientConfig::new(
                        url,
                        lease.session_id.clone(),
                        lease.initiator_token.clone(),
                        signaling_version_info.clone(),
                    ) {
                        Ok(config) => config,
                        Err(err) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: format!("Invalid signaling credentials: {err}"),
                                    phase: ConnectionPhase::Failed,
                                    connection_id: None,
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };
                    let ice = match dynamic_ice_config(
                        &settings,
                        &control,
                        identity.device_id(),
                        Some(&lease.turn_admission_token),
                    )
                    .await
                    {
                        Ok(ice) => ice,
                        Err(err) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: format!("TURN setup failed: {}", err),
                                    phase: ConnectionPhase::Failed,
                                    connection_id: None,
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };
                    let session_security_policy = match runtime_settings.require_current() {
                        Ok(current)
                            if webrtc_session_launch_inputs_unchanged(&settings, &current) =>
                        {
                            connection_security_policy_from_settings(&current)
                        }
                        Ok(_) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: "WebRTC settings changed during session setup; retry the connection"
                                        .to_string(),
                                    phase: ConnectionPhase::Failed,
                                    connection_id: Some(lease.session_id.clone()),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                        Err(error) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: error,
                                    phase: ConnectionPhase::Failed,
                                    connection_id: Some(lease.session_id.clone()),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };
                    let room_constraint =
                        webrtc_single_authority_constraint_status(session_security_policy);
                    if let Some(status) = room_constraint {
                        let _ = dashboard_tx.try_send(DashboardUiEvent::CrossNetworkRoomStatus {
                            code: display_label.clone(),
                            status: status.to_string(),
                        });
                    }

                    let (router_tx, router_rx) = tokio::sync::mpsc::channel::<WebRtcRouterEvent>(
                        MAX_WEBRTC_ROUTER_QUEUE_ITEMS,
                    );
                    let (router_terminal_tx, router_terminal_rx) =
                        tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
                    let mut mgr = WebRtcCrossNetworkManager::new();
                    let sid = lease.session_id.clone();
                    let event_adapter = WebRtcEventAdapter::new(
                        sid.clone(),
                        display_label.clone(),
                        room_constraint,
                        dashboard_tx.clone(),
                        router_tx,
                        router_terminal_tx,
                    );
                    event_adapter.install(&mut mgr);

                    let handle = match mgr
                        .start_offerer(WebRtcStartParams {
                            session_id: sid.clone(),
                            local_device_id: identity.device_id().to_string(),
                            signaling_cfg,
                            signaling_server_origin: Some(lease.signaling_server_origin.clone()),
                            ice,
                            identity: identity.clone(),
                            security_policy: session_security_policy,
                            control_path_signing_algorithm,
                            exact_offered_suites: settings.security.exact_webrtc_suites(),
                            peer_device_id_hint: None,
                            expected_peer_fingerprint: None,
                            current_path_remote_authority: None,
                        })
                        .await
                    {
                        Ok(h) => h,
                        Err(err) => {
                            let _ = dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: format!("WebRTC start failed: {}", err),
                                    phase: ConnectionPhase::Failed,
                                    connection_id: Some(sid.clone()),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: None,
                                }),
                            );
                            return Ok(());
                        }
                    };

                    let handle = Arc::new(handle);

                    let _display_owner = match lease.invitation {
                        skybridge_core::webrtc::HostedInvitation::Code(_) => Some(ConnectionCodeDisplayOwner::publish(
                        sid.clone(), display_label.clone(), dashboard_tx.clone(),
                    )?),
                        skybridge_core::webrtc::HostedInvitation::Qr(link) => {
                            dashboard_tx.try_send(DashboardUiEvent::QrInvitation{owner:sid.clone(),link:Some(link),expires:negotiation_budget.deadline})
                                .map_err(|_|"QR display is unavailable")?;
                            None
                        }
                    };
                    let _qr_owner = qr.then(|| QrDisplayOwner(sid.clone(),dashboard_tx.clone()));
                    run_webrtc_session_router(WebRtcRouterContext {
                        local_presentation,
                        session_id: &sid,
                        handle: &handle,
                        identity: &identity,
                        dashboard_tx: dashboard_tx.clone(),
                        ui_tx,
                        router_rx,
                        terminal_rx: router_terminal_rx,
                        services_shutdown,
                        remote_frame_tx: &remote_frame_tx,
                        runtime_settings,
                        negotiation_budget,
                        outbound_registry,
                        remote_registry,
                        cloud_registry,
                        #[cfg(feature = "audio")]
                        media_access: remote_session::MediaAccess::new(Arc::new(control), sid.clone(), lease.initiator_token, skybridge_core::webrtc::MediaRelayRole::Initiator),
                    })
                    .await
                    }),
                };
                if task_tx.try_send(task).is_err() {
                    let _ = dashboard_tx_failure.try_send(
                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                            message: "WebRTC session supervisor is unavailable".to_string(),
                            phase: ConnectionPhase::Failed,
                            connection_id: None,
                            peer_id: None,
                            peer_name: None,
                            streaming: None,
                        }),
                    );
                }
            }

            #[cfg(not(feature = "webrtc"))]
            {
                let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(
                    ConnectionUpdate {
                        message: "WebRTC feature not enabled (build with --features webrtc)"
                            .to_string(),
                        phase: ConnectionPhase::Failed,
                        connection_id: None,
                        peer_id: None,
                        peer_name: None,
                        streaming: None,
                    },
                ));
            }
        });
    }

    {
        let dashboard_tx_webrtc = dashboard_tx.clone();
        #[cfg(feature = "webrtc")]
        let identity_webrtc = identity.clone();
        #[cfg(feature = "webrtc")]
        let remote_frame_tx_webrtc = remote_frame_tx.clone();
        #[cfg(feature = "webrtc")]
        let ui_tx_webrtc = ui_tx.clone();
        #[cfg(feature = "webrtc")]
        let webrtc_task_tx_join = webrtc_task_tx.clone();
        #[cfg(feature = "webrtc")]
        let services_shutdown_webrtc_join = services_shutdown_rx.clone();
        #[cfg(feature = "webrtc")]
        let auth_webrtc_join = Arc::clone(&auth);
        #[cfg(feature = "webrtc")]
        let runtime_settings_webrtc_join = runtime_settings.clone();
        #[cfg(feature = "webrtc")]
        let signaling_version_webrtc_join = signaling_version_info.clone();
        #[cfg(feature = "webrtc")]
        let outbound_registry_join = outbound_registry.clone();
        #[cfg(feature = "webrtc")]
        let remote_registry_join = remote_registry.clone();
        #[cfg(feature = "webrtc")]
        let cloud_registry_join = cloud_registry.clone();
        #[cfg(feature = "webrtc")]
        let scan_feedback = Rc::downgrade(&devices_page.qr);
        #[cfg(feature = "webrtc")]
        dashboard_page.set_on_webrtc_join(move |raw_code| {
            let dashboard_tx = dashboard_tx_webrtc.clone();

            let invalid = |reason: &str| {
                if raw_code.starts_with("skybridge:") && let Some(page)=scan_feedback.upgrade(){page.reject_scan(reason);}
                let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                    message: reason.to_owned(), phase: ConnectionPhase::Failed,
                    connection_id: None, peer_id: None, peer_name: None, streaming: None,
                }));
            };
            let (code, qr_invite) = if raw_code.starts_with("skybridge:") {
                match skybridge_core::webrtc::QrInvitation::parse(&raw_code, time::Timestamp::now().as_milliseconds()) {
                    Ok(invitation) => {
                        let room=invitation.session_id().to_owned();
                        if let Some(page)=scan_feedback.upgrade(){page.start_scan(&room);}
                        (room,Some(invitation))
                    },
                    Err(_) => {
                        invalid(skybridge_ui::utils::localized_text("二维码已过期或格式不受支持，请对方重新生成跨网络二维码。",
                            "The QR invitation has expired or is unsupported. Ask for a new cross-network QR code.",
                            "QRコードは期限切れ、または未対応です。新しいクロスネットワークQRコードを依頼してください。"));
                        return;
                    }
                }
            } else if let Some(code) = normalize_connection_code(&raw_code) {
                (code, None)
            } else {
                invalid(skybridge_ui::utils::localized_text("请输入 6–10 位连接码。", "Enter a 6–10 character connection code.", "6～10文字の接続コードを入力してください。"));
                return;
            };
            #[cfg(feature = "webrtc")]
            {
                let identity = identity_webrtc.clone();
                let remote_frame_tx = remote_frame_tx_webrtc.clone();
                let ui_tx = ui_tx_webrtc.clone();
                let task_tx = webrtc_task_tx_join.clone();
                let services_shutdown = services_shutdown_webrtc_join.clone();
                let auth = Arc::clone(&auth_webrtc_join);
                let runtime_settings = runtime_settings_webrtc_join.clone();
                let signaling_version_info = signaling_version_webrtc_join.clone();
                let outbound_registry = outbound_registry_join.clone();
                let remote_registry = remote_registry_join.clone();
                let cloud_registry = cloud_registry_join.clone();
                let dashboard_tx_failure = dashboard_tx.clone();
                let failure_code = code.clone();
                let task =
                    WebRtcServiceTask {
                        key: format!("join:{}", qr_invite.as_ref().map(|v|v.session_id()).unwrap_or(&code)),
                        future: Box::pin(async move {
                            let settings = match runtime_settings.require_current() {
                                Ok(settings) => settings,
                                Err(error) => {
                                    let _ = dashboard_tx.try_send(
                                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                            message: error,
                                            phase: ConnectionPhase::Failed,
                                            connection_id: Some(code.clone()),
                                            peer_id: None,
                                            peer_name: None,
                                            streaming: None,
                                        }),
                                    );
                                    return Ok(());
                                }
                            };
                            if !settings.network.enable_webrtc {
                                let _ = dashboard_tx.try_send(
                                    DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                        message: "WebRTC is disabled in Settings".to_string(),
                                        phase: ConnectionPhase::Failed,
                                        connection_id: None,
                                        peer_id: None,
                                        peer_name: None,
                                        streaming: None,
                                    }),
                                );
                                return Ok(());
                            }

                            let (control, local_presentation) = match signaling_control_client(
                                &auth,
                                &settings,
                                &signaling_version_info,
                            ).await {
                                Ok(client) => client,
                                Err(err) => {
                                    let _ = dashboard_tx.try_send(
                                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                            message: err,
                                            phase: ConnectionPhase::Failed,
                                            connection_id: None,
                                            peer_id: None,
                                            peer_name: None,
                                            streaming: None,
                                        }),
                                    );
                                    return Ok(());
                                }
                            };

                            let control_path_signing_algorithm =
                                connection_security_policy_from_settings(&settings).local_crypto_suite_policy
                                    .control_path_signing_algorithm();
                            let binding = match local_protocol_identity_binding(
                                &identity,
                                control_path_signing_algorithm,
                            ) {
                                Ok(binding) => binding,
                                Err(err) => {
                                    let _ = dashboard_tx.try_send(
                                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                            message: err,
                                            phase: ConnectionPhase::Failed,
                                            connection_id: None,
                                            peer_id: None,
                                            peer_name: None,
                                            streaming: None,
                                        }),
                                    );
                                    return Ok(());
                                }
                            };

                            let lookup_started_at = tokio::time::Instant::now();
                            let redeemed=match qr_invite.as_ref() {
                                Some(invite)=>control.redeem_qr(invite,&binding,&identity).await,
                                None=>control.lookup_connection_code(&code,&binding,&identity).await
                            };
                            let lookup = match redeemed {
                                Ok(lookup) => lookup,
                                Err(err) => {
                                    let _ = dashboard_tx.try_send(
                                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                            message: format!("Lookup failed: {}", err),
                                            phase: ConnectionPhase::Failed,
                                            connection_id: None,
                                            peer_id: None,
                                            peer_name: None,
                                            streaming: None,
                                        }),
                                    );
                                    return Ok(());
                                }
                            };
                            let session_id = lookup.session_id.clone();
                            let current_path_remote_authority = lookup.remote_authority();
                            let negotiation_budget = WebRtcNegotiationBudget::from_lease(
                                lookup_started_at,
                                lookup.expires_in,
                                WEBRTC_HANDSHAKE_GRACE,
                            )?;

                            let url = match signaling_websocket_url(
                                &settings.network.webrtc_signaling_url,
                                &lookup.ws_path,
                                &session_id,
                                &signaling_version_info,
                            ) {
                                Ok(u) => u,
                                Err(err) => {
                                    let _ = dashboard_tx.try_send(
                                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                            message: format!("Invalid signaling URL: {}", err),
                                            phase: ConnectionPhase::Failed,
                                            connection_id: None,
                                            peer_id: None,
                                            peer_name: None,
                                            streaming: None,
                                        }),
                                    );
                                    return Ok(());
                                }
                            };

                            let signaling_cfg = match WebRtcSignalingClientConfig::new(
                                url,
                                session_id.clone(),
                                lookup.responder_token.clone(),
                                signaling_version_info.clone(),
                            ) {
                                Ok(config) => config,
                                Err(err) => {
                                    let _ = dashboard_tx.try_send(
                                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                            message: format!(
                                                "Invalid signaling credentials: {err}"
                                            ),
                                            phase: ConnectionPhase::Failed,
                                            connection_id: None,
                                            peer_id: None,
                                            peer_name: None,
                                            streaming: None,
                                        }),
                                    );
                                    return Ok(());
                                }
                            };
                            let ice = match dynamic_ice_config(
                                &settings,
                                &control,
                                identity.device_id(),
                                Some(&lookup.turn_admission_token),
                            )
                            .await
                            {
                                Ok(ice) => ice,
                                Err(err) => {
                                    let _ = dashboard_tx.try_send(
                                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                            message: format!("TURN setup failed: {}", err),
                                            phase: ConnectionPhase::Failed,
                                            connection_id: None,
                                            peer_id: None,
                                            peer_name: None,
                                            streaming: None,
                                        }),
                                    );
                                    return Ok(());
                                }
                            };
                            let session_security_policy =
                                match runtime_settings.require_current() {
                                    Ok(current)
                                        if webrtc_session_launch_inputs_unchanged(
                                            &settings, &current,
                                        ) =>
                                    {
                                        connection_security_policy_from_settings(&current)
                                    }
                                    Ok(_) => {
                                        let _ = dashboard_tx.try_send(
                                            DashboardUiEvent::ConnectionStatus(
                                                ConnectionUpdate {
                                                    message: "WebRTC settings changed during session setup; retry the connection"
                                                        .to_string(),
                                                    phase: ConnectionPhase::Failed,
                                                    connection_id: Some(session_id.clone()),
                                                    peer_id: None,
                                                    peer_name: None,
                                                    streaming: None,
                                                },
                                            ),
                                        );
                                        return Ok(());
                                    }
                                    Err(error) => {
                                        let _ = dashboard_tx.try_send(
                                            DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                                message: error,
                                                phase: ConnectionPhase::Failed,
                                                connection_id: Some(session_id.clone()),
                                                peer_id: None,
                                                peer_name: None,
                                                streaming: None,
                                            }),
                                        );
                                        return Ok(());
                                    }
                                };
                            let room_constraint =
                                webrtc_single_authority_constraint_status(session_security_policy);
                            if let Some(status) = room_constraint {
                                let _ = dashboard_tx.try_send(
                                    DashboardUiEvent::CrossNetworkRoomStatus {
                                        code: code.clone(),
                                        status: status.to_string(),
                                    },
                                );
                            }

                            let (router_tx, router_rx) =
                                tokio::sync::mpsc::channel::<WebRtcRouterEvent>(
                                    MAX_WEBRTC_ROUTER_QUEUE_ITEMS,
                                );
                            let (router_terminal_tx, router_terminal_rx) =
                                tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
                            let mut mgr = WebRtcCrossNetworkManager::new();
                            let event_adapter = WebRtcEventAdapter::new(
                                session_id.clone(),
                                code.clone(),
                                room_constraint,
                                dashboard_tx.clone(),
                                router_tx,
                                router_terminal_tx,
                            );
                            event_adapter.install(&mut mgr);

                            let handle = match mgr
                                .start_answerer(WebRtcStartParams {
                                    session_id: session_id.clone(),
                                    local_device_id: identity.device_id().to_string(),
                                    signaling_cfg,
                                    signaling_server_origin: Some(
                                        lookup.signaling_server_origin.clone(),
                                    ),
                                    ice,
                                    identity: identity.clone(),
                                    security_policy: session_security_policy,
                                    control_path_signing_algorithm,
                                    exact_offered_suites: settings.security.exact_webrtc_suites(),
                                    peer_device_id_hint: Some(lookup.initiator_device_id.clone()),
                                    expected_peer_fingerprint: Some(
                                        lookup.initiator_protocol_public_key_fingerprint.clone(),
                                    ),
                                    current_path_remote_authority,
                                })
                                .await
                            {
                                Ok(h) => h,
                                Err(err) => {
                                    let _ = dashboard_tx.try_send(
                                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                            message: format!("WebRTC start failed: {}", err),
                                            phase: ConnectionPhase::Failed,
                                            connection_id: Some(session_id.clone()),
                                            peer_id: None,
                                            peer_name: None,
                                            streaming: None,
                                        }),
                                    );
                                    return Ok(());
                                }
                            };

                            let handle = Arc::new(handle);

                            let _display_owner = if qr_invite.is_none() {Some(ConnectionCodeDisplayOwner::publish(
                                session_id.clone(), code.clone(), dashboard_tx.clone(),
                            )?)} else {None};
                            run_webrtc_session_router(WebRtcRouterContext {
                                local_presentation,
                                session_id: &session_id,
                                handle: &handle,
                                identity: &identity,
                                dashboard_tx: dashboard_tx.clone(),
                                ui_tx,
                                router_rx,
                                terminal_rx: router_terminal_rx,
                                services_shutdown,
                                remote_frame_tx: &remote_frame_tx,
                                runtime_settings,
                                negotiation_budget,
                        outbound_registry,
                        remote_registry,
                        cloud_registry,
                        #[cfg(feature = "audio")]
                        media_access: remote_session::MediaAccess::new(Arc::new(control), session_id.clone(), lookup.responder_token, skybridge_core::webrtc::MediaRelayRole::Responder),
                            })
                            .await
                        }),
                    };
                if task_tx.try_send(task).is_err() {
                    let _ = dashboard_tx_failure.try_send(
                        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                            message: "WebRTC session supervisor is unavailable".to_string(),
                            phase: ConnectionPhase::Failed,
                            connection_id: Some(failure_code),
                            peer_id: None,
                            peer_name: None,
                            streaming: None,
                        }),
                    );
                }
            }

        });
        #[cfg(not(feature = "webrtc"))]
        dashboard_page.set_on_webrtc_join(move |_| {
            let _ = dashboard_tx_webrtc.try_send(DashboardUiEvent::ConnectionStatus(
                ConnectionUpdate {
                    message: "WebRTC support is unavailable in this build".to_string(),
                    phase: ConnectionPhase::Failed,
                    connection_id: None,
                    peer_id: None,
                    peer_name: None,
                    streaming: None,
                },
            ));
        });
    }

    // Set dashboard as default
    view_stack.set_visible_child_name("dashboard");

    let root_stack = gtk::Stack::builder().build();
    root_stack.add_named(&login_page.widget, Some("login"));
    root_stack.add_named(&weather_scene.widget, Some("main"));
    root_stack.set_visible_child_name("login");

    let pending_incoming: Rc<RefCell<HashMap<String, PendingIncomingTransfer>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let pending_remote: Rc<RefCell<HashMap<String, PendingRemoteControl>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let pending_remote_view: Rc<RefCell<HashMap<String, PendingRemoteView>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let pending_peer_trust: Rc<RefCell<HashMap<String, PendingPeerTrust>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let pending_screen_sharing: Rc<RefCell<HashMap<String, PendingScreenSharing>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let active_prompt = Rc::new(RefCell::new(ActivePrompt::Hidden));

    // The notification button opens the same user-reviewed requests as desktop notifications.
    {
        let incoming = pending_incoming.clone();
        let controls = pending_remote.clone();
        let views = pending_remote_view.clone();
        let peers = pending_peer_trust.clone();
        let screens = pending_screen_sharing.clone();
        let page = Rc::downgrade(&dashboard_page);
        let source = glib::timeout_add_seconds_local(2, move || {
            let Some(page) = page.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if page.widget.is_mapped() {
                use skybridge_ui::utils::localized_text as tr;
                let mut rows = Vec::new();
                for (id, pending) in incoming.borrow().iter() {
                    rows.push((
                        format!(
                            "{} · {}",
                            tr("接收文件", "Incoming file", "受信ファイル"),
                            pending.request.file_name
                        ),
                        "app.incoming-review".into(),
                        id.clone(),
                    ));
                }
                for (label, action, keys) in [
                    (
                        tr("远程控制", "Remote control", "リモート操作"),
                        "app.remote-review",
                        controls.borrow().keys().cloned().collect::<Vec<_>>(),
                    ),
                    (
                        tr("查看屏幕", "View screen", "画面の表示"),
                        "app.remote-view-review",
                        views.borrow().keys().cloned().collect(),
                    ),
                    (
                        tr("设备配对", "Device pairing", "デバイスのペアリング"),
                        "app.peer-trust-review",
                        peers.borrow().keys().cloned().collect(),
                    ),
                ] {
                    rows.extend(
                        keys.into_iter()
                            .map(|id| (label.to_string(), action.to_string(), id)),
                    );
                }
                for (id, request) in screens.borrow().iter() {
                    let label = if request.system_audio {
                        tr("共享系统声音", "Share system audio", "システム音声を共有")
                    } else {
                        tr("屏幕共享", "Screen sharing", "画面共有")
                    };
                    rows.push((
                        label.to_owned(),
                        "app.screen-sharing-review".into(),
                        id.clone(),
                    ));
                }
                page.update_notifications(rows);
            }
            glib::ControlFlow::Continue
        });
        let source = RefCell::new(Some(source));
        app.connect_shutdown(move |_| {
            if let Some(timer) = source.borrow_mut().take() {
                timer.remove();
            }
        });
    }

    let app_overlay = gtk::Overlay::new();
    app_overlay.set_child(Some(&root_stack));

    let prompt_card = build_prompt_card(ShellVariant::Runtime, "", "");
    let display = gtk::Box::new(gtk::Orientation::Vertical, 0);
    display.set_visible(false);
    prompt_card
        .widget
        .insert_child_after(&display, Some(&prompt_card.body_label));
    let secondary_button = gtk::Button::builder()
        .label("Decline")
        .css_classes(vec![
            "flat".to_string(),
            "prompt-secondary-action".to_string(),
        ])
        .build();
    let primary_button = gtk::Button::builder()
        .label("Allow")
        .css_classes(vec![
            "suggested-action".to_string(),
            "prompt-primary-action".to_string(),
        ])
        .build();
    let remember = gtk::CheckButton::with_label("记住这台设备");
    remember.set_visible(false);
    prompt_card.actions_box.append(&remember);
    prompt_card.actions_box.append(&secondary_button);
    prompt_card.actions_box.append(&primary_button);

    let prompt_layer = gtk::Overlay::new();
    prompt_layer.set_hexpand(true);
    prompt_layer.set_vexpand(true);
    prompt_layer.set_visible(false);
    let scrim = build_modal_scrim(ShellVariant::Runtime);
    scrim.set_can_target(false);
    prompt_layer.set_child(Some(&scrim));
    prompt_layer.add_overlay(&prompt_card.widget);
    performance_hud::install(&app_overlay, &runtime_settings);
    let pairing_banner = pairing_code::Banner::install(&app_overlay);
    app_overlay.add_overlay(&prompt_layer);

    let prompt_overlay = Rc::new(PromptOverlay {
        widget: prompt_layer,
        display,
        title_label: prompt_card.title_label,
        body_label: prompt_card.body_label,
        remember,
        secondary_button,
        primary_button,
    });

    // A notification daemon is optional on a desktop or forwarded X11 session.
    // Review trust in the application itself, without replacing another active
    // prompt. Once that prompt closes, present the oldest still-live request.
    {
        let app = app.clone();
        let incoming = pending_incoming.clone();
        let parent = window.downgrade();
        let pending = pending_peer_trust.clone();
        let active = active_prompt.clone();
        let overlay = Rc::downgrade(&prompt_overlay);
        prompt_overlay.widget.connect_visible_notify(move |widget| {
            if widget.is_visible() {
                return;
            }
            let app = app.clone();
            let incoming = incoming.clone();
            let parent = parent.clone();
            let pending = pending.clone();
            let active = active.clone();
            let overlay = overlay.clone();
            glib::idle_add_local_once(move || {
                if let (Some(parent), Some(overlay)) = (parent.upgrade(), overlay.upgrade()) {
                    present_next_peer_trust_dialog(parent, pending, overlay, active.clone());
                    present_next_incoming_review(&app, &incoming, &active);
                }
            });
        });
    }

    {
        let active_prompt = active_prompt.clone();
        let prompt_overlay = prompt_overlay.clone();
        let pending_incoming = pending_incoming.clone();
        let pending_remote = pending_remote.clone();
        let pending_remote_view = pending_remote_view.clone();
        let pending_peer_trust = pending_peer_trust.clone();
        let pending_screen_sharing = pending_screen_sharing.clone();
        let app = app.clone();
        let runtime_settings_for_prompt = runtime_settings.clone();
        let primary_button = prompt_overlay.primary_button.clone();
        primary_button.connect_clicked(move |_| {
            let prompt = active_prompt.borrow().clone();
            match prompt {
                ActivePrompt::IncomingReview { prompt_id } => {
                    let request = pending_incoming
                        .borrow()
                        .get(&prompt_id)
                        .map(|entry| entry.request.clone());
                    let Some(request) = request else {
                        *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                        prompt_overlay.hide();
                        return;
                    };
                    let settings = match runtime_settings_for_prompt.require_current() {
                        Ok(settings) => settings,
                        Err(error) => {
                            tracing::error!(%error, "incoming transfer approval failed closed");
                            finalize_incoming_transfer_decision(
                                &app,
                                &pending_incoming,
                                &prompt_id,
                                IncomingTransferDecision::decline(),
                            );
                            *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                            prompt_overlay.hide();
                            return;
                        }
                    };
                    let save_path = request.target_dir.join(&request.file_name);
                    let confirm_overwrite = settings.transfer.confirm_overwrite;
                    if confirm_overwrite && save_path.exists() {
                        *active_prompt.borrow_mut() = ActivePrompt::IncomingOverwrite {
                            prompt_id,
                            save_path: save_path.clone(),
                        };
                        prompt_overlay.configure(
                            "Overwrite existing file?",
                            &format!("“{}” already exists.\nOverwrite it?", save_path.display()),
                            "Cancel",
                            "Overwrite",
                            true,
                        );
                        return;
                    }
                    finalize_incoming_transfer_decision(
                        &app,
                        &pending_incoming,
                        &prompt_id,
                        IncomingTransferDecision {
                            accept: true,
                            save_path: Some(save_path),
                            overwrite: !confirm_overwrite,
                        },
                    );
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::IncomingOverwrite {
                    prompt_id,
                    save_path,
                } => {
                    if let Err(error) = runtime_settings_for_prompt.require_current() {
                        tracing::error!(%error, "incoming overwrite approval failed closed");
                        finalize_incoming_transfer_decision(
                            &app,
                            &pending_incoming,
                            &prompt_id,
                            IncomingTransferDecision::decline(),
                        );
                        *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                        prompt_overlay.hide();
                        return;
                    }
                    finalize_incoming_transfer_decision(
                        &app,
                        &pending_incoming,
                        &prompt_id,
                        IncomingTransferDecision {
                            accept: true,
                            save_path: Some(save_path),
                            overwrite: true,
                        },
                    );
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::RemoteReview { prompt_id } => {
                    finalize_remote_control_decision(&app, &pending_remote, &prompt_id, true);
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::RemoteViewReview { prompt_id } => {
                    finalize_remote_view_decision(&app, &pending_remote_view, &prompt_id, true);
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::PeerTrustReview { prompt_id } => {
                    if let Some(option) = pending_peer_trust
                        .borrow()
                        .get(&prompt_id)
                        .and_then(|entry| entry.remember.as_ref())
                    {
                        option.store(prompt_overlay.remember.is_active(), Ordering::Release);
                    }
                    finalize_peer_trust_decision(&app, &pending_peer_trust, &prompt_id, true);
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::ScreenShareReview { connection_id } => {
                    finalize_screen_sharing_decision(
                        &app,
                        &pending_screen_sharing,
                        &connection_id,
                        true,
                    );
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::Hidden => {}
            }
        });
    }

    {
        let active_prompt = active_prompt.clone();
        let prompt_overlay = prompt_overlay.clone();
        let pending_incoming = pending_incoming.clone();
        let pending_remote = pending_remote.clone();
        let pending_remote_view = pending_remote_view.clone();
        let pending_peer_trust = pending_peer_trust.clone();
        let pending_screen_sharing = pending_screen_sharing.clone();
        let app = app.clone();
        let secondary_button = prompt_overlay.secondary_button.clone();
        secondary_button.connect_clicked(move |_| {
            let prompt = active_prompt.borrow().clone();
            match prompt {
                ActivePrompt::IncomingReview { prompt_id } => {
                    finalize_incoming_transfer_decision(
                        &app,
                        &pending_incoming,
                        &prompt_id,
                        IncomingTransferDecision::decline(),
                    );
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::IncomingOverwrite { .. } => {
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::RemoteReview { prompt_id } => {
                    finalize_remote_control_decision(&app, &pending_remote, &prompt_id, false);
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::RemoteViewReview { prompt_id } => {
                    finalize_remote_view_decision(&app, &pending_remote_view, &prompt_id, false);
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::PeerTrustReview { prompt_id } => {
                    finalize_peer_trust_decision(&app, &pending_peer_trust, &prompt_id, false);
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::ScreenShareReview { connection_id } => {
                    finalize_screen_sharing_decision(
                        &app,
                        &pending_screen_sharing,
                        &connection_id,
                        false,
                    );
                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                    prompt_overlay.hide();
                }
                ActivePrompt::Hidden => {}
            }
        });
    }

    {
        let active_prompt = active_prompt.clone();
        let prompt_overlay = prompt_overlay.clone();
        let pending_incoming = pending_incoming.clone();
        let pending_remote = pending_remote.clone();
        let pending_remote_view = pending_remote_view.clone();
        let pending_peer_trust = pending_peer_trust.clone();
        let pending_screen_sharing = pending_screen_sharing.clone();
        let app = app.clone();
        let key = gtk::EventControllerKey::new();
        let prompt_overlay_for_key = prompt_overlay.clone();
        key.connect_key_pressed(move |_, key, _, _| {
            if key != gdk::Key::Escape {
                return glib::Propagation::Proceed;
            }
            let prompt = active_prompt.borrow().clone();
            match prompt {
                ActivePrompt::IncomingReview { prompt_id } => {
                    finalize_incoming_transfer_decision(
                        &app,
                        &pending_incoming,
                        &prompt_id,
                        IncomingTransferDecision::decline(),
                    );
                }
                ActivePrompt::IncomingOverwrite { .. } => {}
                ActivePrompt::RemoteReview { prompt_id } => {
                    finalize_remote_control_decision(&app, &pending_remote, &prompt_id, false);
                }
                ActivePrompt::RemoteViewReview { prompt_id } => {
                    finalize_remote_view_decision(&app, &pending_remote_view, &prompt_id, false);
                }
                ActivePrompt::PeerTrustReview { prompt_id } => {
                    finalize_peer_trust_decision(&app, &pending_peer_trust, &prompt_id, false);
                }
                ActivePrompt::ScreenShareReview { connection_id } => {
                    finalize_screen_sharing_decision(
                        &app,
                        &pending_screen_sharing,
                        &connection_id,
                        false,
                    );
                }
                ActivePrompt::Hidden => return glib::Propagation::Proceed,
            }
            *active_prompt.borrow_mut() = ActivePrompt::Hidden;
            prompt_overlay_for_key.hide();
            glib::Propagation::Stop
        });
        prompt_overlay.widget.add_controller(key);
    }

    // Set window content
    window.set_content(Some(&app_overlay));

    {
        let settings_page = settings_page.clone();
        let sidebar = sidebar.clone();
        let app = app.clone();
        let pending_incoming = pending_incoming.clone();
        #[cfg(feature = "webrtc")]
        let pending_remote = pending_remote.clone();
        let pending_remote_view = pending_remote_view.clone();
        let pending_peer_trust = pending_peer_trust.clone();
        let pending_screen_sharing = pending_screen_sharing.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let history = history.clone();
        let runtime_settings_for_events = runtime_settings.clone();
        let transfer_events_ui = transfers_page.clone();
        let window_for_prompts = window.downgrade();
        glib::MainContext::default().spawn_local(async move {
            while let Some(event) = ui_rx.recv().await {
                match event {
                    UiEvent::AccountSyncFinished { session, message } => {
                        settings_page.set_sync_busy(false);
                        if let Some(session) = session {
                            settings_page.set_account_session(Some(*session));
                        }
                        settings_page.set_sync_status(&message);
                    }
                    UiEvent::AccountSignOutFinished {
                        local_cleared,
                        message,
                    } => {
                        settings_page.set_sync_busy(false);
                        if local_cleared {
                            settings_page.set_account_session(None);
                            sidebar.user_name.set_label("Not signed in");
                            sidebar.user_id.set_label("ID: -");
                        }
                        settings_page.set_sync_status(&message);
                    }
                    UiEvent::IncomingTransferPrompt {
                        prompt_id,
                        request,
                        decision_tx,
                    } => {
                        let notification_id = format!("incoming-transfer-{prompt_id}");
                        if let Some(existing) = pending_incoming.borrow_mut().remove(&prompt_id) {
                            app.withdraw_notification(&existing.notification_id);
                            let _ = existing
                                .decision_tx
                                .send(IncomingTransferDecision::decline());
                        }

                        let sender = incoming_transfer_sender_label(&request);
                        let body = format!(
                            "{} wants to send “{}” ({})",
                            sender,
                            request.file_name,
                            format_bytes(request.file_size)
                        );

                        pending_incoming.borrow_mut().insert(
                            prompt_id.clone(),
                            PendingIncomingTransfer {
                                received_at: std::time::Instant::now(),
                                request,
                                decision_tx,
                                notification_id: notification_id.clone(),
                            },
                        );

                        let target = prompt_id.to_variant();
                        let notif = gio::Notification::new("Incoming file transfer");
                        notif.set_body(Some(&body));
                        notif.add_button_with_target_value(
                            "Review",
                            "app.incoming-review",
                            Some(&target),
                        );
                        notif.add_button_with_target_value(
                            "Decline",
                            "app.incoming-decline",
                            Some(&target),
                        );
                        notif.set_default_action_and_target_value(
                            "app.incoming-review",
                            Some(&target),
                        );
                        post_system_notification(&app, &runtime_settings_for_events, &notification_id, &notif);
                        present_next_incoming_review(&app, &pending_incoming, &active_prompt);

                        let app = app.clone();
                        let pending_incoming = pending_incoming.clone();
                        let prompt_overlay = prompt_overlay.clone();
                        let active_prompt = active_prompt.clone();
                        glib::MainContext::default().spawn_local(async move {
                            glib::timeout_future(std::time::Duration::from_secs(
                                INCOMING_TRANSFER_DECISION_TIMEOUT_SECS,
                            ))
                            .await;
                            if let Some(entry) = pending_incoming.borrow_mut().remove(&prompt_id)
                            {
                                app.withdraw_notification(&entry.notification_id);
                                let _ = entry.decision_tx.send(IncomingTransferDecision::decline());
                                if matches!(
                                    active_prompt.borrow().clone(),
                                    ActivePrompt::IncomingReview { prompt_id: ref id }
                                        | ActivePrompt::IncomingOverwrite { prompt_id: ref id, .. }
                                        if id == &prompt_id
                                ) {
                                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                                    prompt_overlay.hide();
                                }
                            }
                        });
                    }
                    #[cfg(feature = "webrtc")]
                    UiEvent::IncomingTransferDismissed { prompt_id } => {
                        finalize_incoming_transfer_decision(
                            &app,
                            &pending_incoming,
                            &prompt_id,
                            IncomingTransferDecision::decline(),
                        );
                        if matches!(
                            active_prompt.borrow().clone(),
                            ActivePrompt::IncomingReview { prompt_id: ref id }
                                | ActivePrompt::IncomingOverwrite { prompt_id: ref id, .. }
                                if id == &prompt_id
                        ) {
                            *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                            prompt_overlay.hide();
                        }
                    }
                    UiEvent::IncomingTransferCompleted(done) => {
                        let settings = match runtime_settings_for_events.require_current() {
                            Ok(settings) => settings,
                            Err(error) => {
                                tracing::error!(%error, "transfer completion notification skipped because settings are invalid");
                                continue;
                            }
                        };
                        history.enable(settings.transfer.keep_history);
                        if settings.transfer.keep_history {
                            transfer_events_ui.record_completion(&done);
                            history.add([transfer_history::Entry::incoming(&done)]);
                        }
                        if !settings.transfer.notify_on_complete {
                            continue;
                        }
                        if !done.success && done.error.as_deref() == Some("declined") {
                            continue;
                        }

                        let sender = done
                            .sender_device_name
                            .clone()
                            .or(done.sender_device_id.clone())
                            .unwrap_or_else(|| "Unknown device".to_string());
                        let title = if done.success {
                            "Transfer complete"
                        } else {
                            "Transfer failed"
                        };
                        let mut body = format!("{} • {}", sender, done.file_name);
                        if let Some(path) = done.save_path.as_ref() {
                            body = format!("{}\nSaved to: {}", body, path.display());
                        }
                        if let Some(err) = done.error.as_deref() {
                            body = format!("{}\n{}", body, err);
                        }

                        let notif = gio::Notification::new(title);
                        notif.set_body(Some(&body));
                        let id = format!("incoming-transfer-complete-{}", done.transfer_id);
                        post_system_notification(&app, &runtime_settings_for_events, &id, &notif);
                    }
                    #[cfg(feature = "webrtc")]
                    UiEvent::RemoteControlPrompt {
                        prompt_id,
                        sender_device_id,
                        sender_device_name,
                        clipboard,
                        decision_tx,
                    } => {
                        let notification_id = format!("remote-control-{prompt_id}");
                        if let Some(existing) = pending_remote.borrow_mut().remove(&prompt_id) {
                            app.withdraw_notification(&existing.notification_id);
                            let _ = existing.decision_tx.send(false);
                        }

                        let sender = sender_device_name
                            .clone()
                            .or(sender_device_id.clone())
                            .unwrap_or_else(|| "Unknown device".to_string());
                        use skybridge_ui::utils::localized_text as tr;
                        let title = if clipboard {
                            tr("控制与剪贴板请求", "Control and clipboard request", "操作とクリップボードの要求")
                        } else {
                            tr("远程控制请求", "Remote control request", "リモート操作の要求")
                        };

                        pending_remote.borrow_mut().insert(
                            prompt_id.clone(),
                            PendingRemoteControl {
                                sender_device_id,
                                sender_device_name,
                                clipboard,
                                decision_tx,
                                notification_id: notification_id.clone(),
                            },
                        );

                        let target = prompt_id.to_variant();
                        let notif = gio::Notification::new(title);
                        notif.set_body(Some(&sender));
                        notif.add_button_with_target_value(
                            tr("查看请求", "Review", "確認"),
                            "app.remote-review",
                            Some(&target),
                        );
                        notif.add_button_with_target_value(
                            tr("仅查看", "View only", "閲覧のみ"),
                            "app.remote-decline",
                            Some(&target),
                        );
                        notif.set_default_action_and_target_value(
                            "app.remote-review",
                            Some(&target),
                        );
                        post_system_notification(&app, &runtime_settings_for_events, &notification_id, &notif);

                        let app = app.clone();
                        let pending_remote = pending_remote.clone();
                        let prompt_overlay = prompt_overlay.clone();
                        let active_prompt = active_prompt.clone();
                        glib::MainContext::default().spawn_local(async move {
                            glib::timeout_future(INBOUND_APPROVAL_DEADLINE).await;
                            if let Some(entry) = pending_remote.borrow_mut().remove(&prompt_id) {
                                app.withdraw_notification(&entry.notification_id);
                                let _ = entry.decision_tx.send(false);
                                if matches!(
                                    active_prompt.borrow().clone(),
                                    ActivePrompt::RemoteReview { prompt_id: ref id }
                                        if id == &prompt_id
                                ) {
                                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                                    prompt_overlay.hide();
                                }
                            }
                        });
                    }
                    #[cfg(feature = "webrtc")]
                    UiEvent::RemoteControlDismissed { prompt_id } => {
                        finalize_remote_control_decision(
                            &app,
                            &pending_remote,
                            &prompt_id,
                            false,
                        );
                        if matches!(
                            active_prompt.borrow().clone(),
                            ActivePrompt::RemoteReview { prompt_id: ref id }
                                if id == &prompt_id
                        ) {
                            *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                            prompt_overlay.hide();
                        }
                    }
                    UiEvent::RemoteViewPrompt {
                        prompt_id,
                        sender_device_id,
                        decision_tx,
                    } => {
                        let notification_id = format!("remote-view-{prompt_id}");
                        if let Some(existing) =
                            pending_remote_view.borrow_mut().remove(&prompt_id)
                        {
                            app.withdraw_notification(&existing.notification_id);
                            let _ = existing.decision_tx.send(false);
                        }
                        let body = format!("View the remote screen shared by {sender_device_id}?");
                        pending_remote_view.borrow_mut().insert(
                            prompt_id.clone(),
                            PendingRemoteView {
                                sender_device_id,
                                decision_tx,
                                notification_id: notification_id.clone(),
                            },
                        );

                        let target = prompt_id.to_variant();
                        let notif = gio::Notification::new("Remote screen request");
                        notif.set_body(Some(&body));
                        notif.add_button_with_target_value(
                            "Review",
                            "app.remote-view-review",
                            Some(&target),
                        );
                        notif.add_button_with_target_value(
                            "Decline",
                            "app.remote-view-decline",
                            Some(&target),
                        );
                        notif.set_default_action_and_target_value(
                            "app.remote-view-review",
                            Some(&target),
                        );
                        post_system_notification(&app, &runtime_settings_for_events, &notification_id, &notif);

                        let app = app.clone();
                        let pending_remote_view = pending_remote_view.clone();
                        let prompt_overlay = prompt_overlay.clone();
                        let active_prompt = active_prompt.clone();
                        glib::MainContext::default().spawn_local(async move {
                            glib::timeout_future(INBOUND_APPROVAL_DEADLINE).await;
                            if let Some(entry) =
                                pending_remote_view.borrow_mut().remove(&prompt_id)
                            {
                                app.withdraw_notification(&entry.notification_id);
                                let _ = entry.decision_tx.send(false);
                                if matches!(
                                    active_prompt.borrow().clone(),
                                    ActivePrompt::RemoteViewReview { prompt_id: ref id }
                                        if id == &prompt_id
                                ) {
                                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                                    prompt_overlay.hide();
                                }
                            }
                        });
                    }
                    UiEvent::RemoteViewDismissed { prompt_id } => {
                        finalize_remote_view_decision(
                            &app,
                            &pending_remote_view,
                            &prompt_id,
                            false,
                        );
                        if matches!(
                            active_prompt.borrow().clone(),
                            ActivePrompt::RemoteViewReview { prompt_id: ref id }
                                if id == &prompt_id
                        ) {
                            *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                            prompt_overlay.hide();
                        }
                    }
                    UiEvent::PairingCode(presentation) => {
                        if let Some(parent) = window_for_prompts.upgrade()
                            && pairing_banner.show(presentation)
                        {
                            parent.present();
                        }
                    }
                    UiEvent::PeerTrustPrompt {
                        prompt_id,
                        transport,
                        device_id,
                        fingerprint,
                        verification_code,
                        remember,
                        decision_tx,
                    } => {
                        pairing_banner.clear_retired();
                        let notification_id = format!("peer-trust-{prompt_id}");
                        if let Some(existing) =
                            pending_peer_trust.borrow_mut().remove(&prompt_id)
                        {
                            app.withdraw_notification(&existing.notification_id);
                            let _ = existing.decision_tx.send(false);
                        }

                        let body = "打开 SkyBridge，在两台设备上核对六位号码。";
                        pending_peer_trust.borrow_mut().insert(
                            prompt_id.clone(),
                            PendingPeerTrust {
                                received_at: std::time::Instant::now(),
                                transport,
                                device_id,
                                fingerprint,
                                verification_code,
                                remember,
                                decision_tx,
                                notification_id: notification_id.clone(),
                            },
                        );

                        let target = prompt_id.to_variant();
                        let notif = gio::Notification::new("Verify peer identity");
                        notif.set_body(Some(body));
                        notif.add_button_with_target_value(
                            "Review Code",
                            "app.peer-trust-review",
                            Some(&target),
                        );
                        notif.add_button_with_target_value(
                            "Decline",
                            "app.peer-trust-decline",
                            Some(&target),
                        );
                        notif.set_default_action_and_target_value(
                            "app.peer-trust-review",
                            Some(&target),
                        );
                        post_system_notification(&app, &runtime_settings_for_events, &notification_id, &notif);

                        if let Some(parent) = window_for_prompts.upgrade() {
                            present_next_peer_trust_dialog(
                                parent,
                                pending_peer_trust.clone(),
                                prompt_overlay.clone(),
                                active_prompt.clone(),
                            );
                        } else {
                            tracing::error!("peer trust review window is unavailable");
                            finalize_peer_trust_decision(&app, &pending_peer_trust, &prompt_id, false);
                        }

                        let app = app.clone();
                        let pending_peer_trust = pending_peer_trust.clone();
                        let prompt_overlay = prompt_overlay.clone();
                        let active_prompt = active_prompt.clone();
                        glib::MainContext::default().spawn_local(async move {
                            glib::timeout_future(INBOUND_APPROVAL_DEADLINE).await;
                            if let Some(entry) =
                                pending_peer_trust.borrow_mut().remove(&prompt_id)
                            {
                                app.withdraw_notification(&entry.notification_id);
                                let _ = entry.decision_tx.send(false);
                                if matches!(
                                    active_prompt.borrow().clone(),
                                    ActivePrompt::PeerTrustReview { prompt_id: ref id }
                                        if id == &prompt_id
                                ) {
                                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                                    prompt_overlay.hide();
                                }
                            }
                        });
                    }
                    UiEvent::PeerTrustDismissed { prompt_id } => {
                        if let Some(entry) =
                            pending_peer_trust.borrow_mut().remove(&prompt_id)
                        {
                            app.withdraw_notification(&entry.notification_id);
                            let _ = entry.decision_tx.send(false);
                        }
                        if matches!(
                            active_prompt.borrow().clone(),
                            ActivePrompt::PeerTrustReview { prompt_id: ref id }
                                if id == &prompt_id
                        ) {
                            *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                            prompt_overlay.hide();
                        }
                    }
                    UiEvent::ScreenSharingPrompt {
                        connection_id,
                        display,
                        system_audio,
                        sender_device_id,
                        decision_tx,
                    } => {
                        let notification_id = format!("screen-sharing-{connection_id}");
                        if let Some(existing) =
                            pending_screen_sharing.borrow_mut().remove(&connection_id)
                        {
                            app.withdraw_notification(&existing.notification_id);
                            let _ = existing.decision_tx.send(false);
                        }

                        use skybridge_ui::utils::localized_text as tr;
                        let (title, body, _) = screen_sharing_text(&sender_device_id, system_audio);
                        pending_screen_sharing.borrow_mut().insert(
                            connection_id.clone(),
                            PendingScreenSharing {
                                display:display.map(sharing_display::Picker::new),
                                sender_device_id,
                                system_audio,
                                decision_tx,
                                notification_id: notification_id.clone(),
                            },
                        );

                        let target = connection_id.to_variant();
                        let notif = gio::Notification::new(title);
                        notif.set_body(Some(&body));
                        notif.add_button_with_target_value(
                            tr("查看请求", "Review", "確認"),
                            "app.screen-sharing-review",
                            Some(&target),
                        );
                        notif.add_button_with_target_value(
                            tr("拒绝", "Decline", "拒否"),
                            "app.screen-sharing-decline",
                            Some(&target),
                        );
                        notif.set_default_action_and_target_value(
                            "app.screen-sharing-review",
                            Some(&target),
                        );
                        post_system_notification(&app, &runtime_settings_for_events, &notification_id, &notif);

                        let app = app.clone();
                        let pending_screen_sharing = pending_screen_sharing.clone();
                        let prompt_overlay = prompt_overlay.clone();
                        let active_prompt = active_prompt.clone();
                        glib::MainContext::default().spawn_local(async move {
                            glib::timeout_future(INBOUND_APPROVAL_DEADLINE).await;
                            if let Some(entry) = pending_screen_sharing
                                .borrow_mut()
                                .remove(&connection_id)
                            {
                                app.withdraw_notification(&entry.notification_id);
                                let _ = entry.decision_tx.send(false);
                                if matches!(
                                    active_prompt.borrow().clone(),
                                    ActivePrompt::ScreenShareReview { connection_id: ref id }
                                        if id == &connection_id
                                ) {
                                    *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                                    prompt_overlay.hide();
                                }
                            }
                        });
                    }
                    UiEvent::ScreenSharingDismissed { connection_id } => {
                        finalize_screen_sharing_decision(
                            &app,
                            &pending_screen_sharing,
                            &connection_id,
                            false,
                        );
                        if matches!(
                            active_prompt.borrow().clone(),
                            ActivePrompt::ScreenShareReview { connection_id: ref id }
                                if id == &connection_id
                        ) {
                            *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                            prompt_overlay.hide();
                        }
                    }
                }
            }
        });
    }

    // App actions used by Settings and notifications.
    {
        let root_stack = root_stack.clone();
        let window = window.clone();
        let show_login = gio::SimpleAction::new("show-login", None);
        show_login.connect_activate(move |_, _| {
            root_stack.set_visible_child_name("login");
            window.present();
        });
        app.add_action(&show_login);
    }
    {
        let settings_page = settings_page.clone();
        let runtime = runtime.clone();
        let auth = auth.clone();
        let ui_tx = ui_tx.clone();
        let sync = gio::SimpleAction::new("sync-account", None);
        sync.connect_activate(move |_, _| {
            if !settings_page.is_signed_in() {
                settings_page.set_sync_status("Not signed in");
                return;
            }
            settings_page.set_sync_busy(true);
            let auth = auth.clone();
            let ui_tx = ui_tx.clone();
            runtime.spawn(async move {
                let mut auth = auth.lock().await;
                let result = auth.refresh_token().await;
                let (session, message) = match result {
                    Ok(session) => {
                        let when =
                            glib::DateTime::now_local().and_then(|t| t.format("%Y-%m-%d %H:%M:%S"));
                        (
                            Some(Box::new(session.clone())),
                            match when {
                                Ok(time) => format!("Last synced: {time}"),
                                Err(e) => format!("Account synced; local time unavailable ({e})"),
                            },
                        )
                    }
                    Err(err) => (None, format!("Sync failed: {}", auth_error_message(err))),
                };
                let _ = ui_tx.try_send(UiEvent::AccountSyncFinished { session, message });
            });
        });
        app.add_action(&sync);
    }
    {
        let settings_page = settings_page.clone();
        let runtime = runtime.clone();
        let auth = auth.clone();
        let ui_tx = ui_tx.clone();
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        let stop_playback = playback.clone();
        let sign_out = gio::SimpleAction::new("sign-out", None);
        sign_out.connect_activate(move |_, _| {
            if !settings_page.has_account_session() {
                settings_page.set_sync_status("Not signed in");
                return;
            }
            settings_page.set_sync_busy(true);
            advanced.stop();
            usb_controller.stop();
            #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
            stop_playback.sign_out();
            settings_page.set_sync_status("Signing out…");
            let auth = auth.clone();
            let ui_tx = ui_tx.clone();
            runtime.spawn(async move {
                let mut auth = auth.lock().await;
                let (local_cleared, message) = match auth.logout().await {
                    Ok(()) => (true, "Signed out on this device.".to_string()),
                    Err(AuthError::RemoteLogoutNetwork { message }) => (
                        true,
                        format!(
                            "Signed out locally. Remote logout network request failed: {message}"
                        ),
                    ),
                    Err(AuthError::RemoteLogoutServer { status, message }) => (
                        true,
                        format!(
                            "Signed out locally. Remote logout returned HTTP {status}: {message}"
                        ),
                    ),
                    Err(error) => (false, format!("Sign out failed: {error}")),
                };
                let _ = ui_tx.try_send(UiEvent::AccountSignOutFinished {
                    local_cleared,
                    message,
                });
            });
        });
        app.add_action(&sign_out);
    }
    {
        let app_for_review = app.clone();
        let window = window.clone();
        let pending_incoming = pending_incoming.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let runtime_settings_for_review = runtime_settings.clone();
        let review = gio::SimpleAction::new("incoming-review", Some(glib::VariantTy::STRING));
        review.connect_activate(move |_, param| {
            let Some(prompt_id) = param.and_then(|v| v.str()).map(str::to_string) else {
                return;
            };
            if !matches!(*active_prompt.borrow(), ActivePrompt::Hidden) {
                return;
            }
            let settings = match runtime_settings_for_review.require_current() {
                Ok(settings) => settings,
                Err(error) => {
                    tracing::error!(%error, "incoming transfer review failed closed");
                    finalize_incoming_transfer_decision(
                        &app_for_review,
                        &pending_incoming,
                        &prompt_id,
                        IncomingTransferDecision::decline(),
                    );
                    return;
                }
            };
            present_incoming_transfer_dialog(
                window.clone(),
                pending_incoming.clone(),
                prompt_id,
                prompt_overlay.clone(),
                active_prompt.clone(),
                settings.transfer.confirm_overwrite,
            );
        });
        app.add_action(&review);
    }
    {
        let app = app.clone();
        let app_for_decision = app.clone();
        let pending_incoming = pending_incoming.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let decline = gio::SimpleAction::new("incoming-decline", Some(glib::VariantTy::STRING));
        decline.connect_activate(move |_, param| {
            let Some(prompt_id) = param.and_then(|v| v.str()).map(str::to_string) else {
                return;
            };
            finalize_incoming_transfer_decision(
                &app_for_decision,
                &pending_incoming,
                &prompt_id,
                IncomingTransferDecision::decline(),
            );
            if matches!(
                active_prompt.borrow().clone(),
                ActivePrompt::IncomingReview { prompt_id: ref id }
                    | ActivePrompt::IncomingOverwrite { prompt_id: ref id, .. }
                    if id == &prompt_id
            ) {
                *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                prompt_overlay.hide();
            }
        });
        app.add_action(&decline);
    }
    {
        let window = window.clone();
        let pending_screen_sharing = pending_screen_sharing.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let review = gio::SimpleAction::new("screen-sharing-review", Some(glib::VariantTy::STRING));
        review.connect_activate(move |_, param| {
            let Some(connection_id) = param.and_then(|v| v.str()).map(str::to_string) else {
                return;
            };
            present_screen_sharing_dialog(
                window.clone(),
                pending_screen_sharing.clone(),
                connection_id,
                prompt_overlay.clone(),
                active_prompt.clone(),
            );
        });
        app.add_action(&review);
    }
    {
        let app_for_decision = app.clone();
        let pending_screen_sharing = pending_screen_sharing.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let decline =
            gio::SimpleAction::new("screen-sharing-decline", Some(glib::VariantTy::STRING));
        decline.connect_activate(move |_, param| {
            let Some(connection_id) = param.and_then(|v| v.str()).map(str::to_string) else {
                return;
            };
            finalize_screen_sharing_decision(
                &app_for_decision,
                &pending_screen_sharing,
                &connection_id,
                false,
            );
            if matches!(
                active_prompt.borrow().clone(),
                ActivePrompt::ScreenShareReview { connection_id: ref id }
                    if id == &connection_id
            ) {
                *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                prompt_overlay.hide();
            }
        });
        app.add_action(&decline);
    }
    {
        let window = window.clone();
        let pending_remote = pending_remote.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let review = gio::SimpleAction::new("remote-review", Some(glib::VariantTy::STRING));
        review.connect_activate(move |_, param| {
            let Some(prompt_id) = param.and_then(|v| v.str()).map(str::to_string) else {
                return;
            };
            present_remote_control_dialog(
                window.clone(),
                pending_remote.clone(),
                prompt_id,
                prompt_overlay.clone(),
                active_prompt.clone(),
            );
        });
        app.add_action(&review);
    }
    {
        let app = app.clone();
        let app_for_decision = app.clone();
        let pending_remote = pending_remote.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let decline = gio::SimpleAction::new("remote-decline", Some(glib::VariantTy::STRING));
        decline.connect_activate(move |_, param| {
            let Some(prompt_id) = param.and_then(|v| v.str()).map(str::to_string) else {
                return;
            };
            finalize_remote_control_decision(&app_for_decision, &pending_remote, &prompt_id, false);
            if matches!(
                active_prompt.borrow().clone(),
                ActivePrompt::RemoteReview { prompt_id: ref id } if id == &prompt_id
            ) {
                *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                prompt_overlay.hide();
            }
        });
        app.add_action(&decline);
    }
    {
        let window = window.clone();
        let pending_remote_view = pending_remote_view.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let review = gio::SimpleAction::new("remote-view-review", Some(glib::VariantTy::STRING));
        review.connect_activate(move |_, param| {
            let Some(prompt_id) = param.and_then(|v| v.str()).map(str::to_string) else {
                return;
            };
            present_remote_view_dialog(
                window.clone(),
                pending_remote_view.clone(),
                prompt_id,
                prompt_overlay.clone(),
                active_prompt.clone(),
            );
        });
        app.add_action(&review);
    }
    {
        let app_for_decision = app.clone();
        let pending_remote_view = pending_remote_view.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let decline = gio::SimpleAction::new("remote-view-decline", Some(glib::VariantTy::STRING));
        decline.connect_activate(move |_, param| {
            let Some(prompt_id) = param.and_then(|v| v.str()).map(str::to_string) else {
                return;
            };
            finalize_remote_view_decision(
                &app_for_decision,
                &pending_remote_view,
                &prompt_id,
                false,
            );
            if matches!(
                active_prompt.borrow().clone(),
                ActivePrompt::RemoteViewReview { prompt_id: ref id } if id == &prompt_id
            ) {
                *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                prompt_overlay.hide();
            }
        });
        app.add_action(&decline);
    }
    {
        let window = window.clone();
        let pending_peer_trust = pending_peer_trust.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let review = gio::SimpleAction::new("peer-trust-review", Some(glib::VariantTy::STRING));
        review.connect_activate(move |_, param| {
            let Some(prompt_id) = param.and_then(|value| value.str()).map(str::to_string) else {
                return;
            };
            present_peer_trust_dialog(
                window.clone(),
                pending_peer_trust.clone(),
                prompt_id,
                prompt_overlay.clone(),
                active_prompt.clone(),
            );
        });
        app.add_action(&review);
    }
    {
        let app_for_decision = app.clone();
        let pending_peer_trust = pending_peer_trust.clone();
        let prompt_overlay = prompt_overlay.clone();
        let active_prompt = active_prompt.clone();
        let decline = gio::SimpleAction::new("peer-trust-decline", Some(glib::VariantTy::STRING));
        decline.connect_activate(move |_, param| {
            let Some(prompt_id) = param.and_then(|value| value.str()).map(str::to_string) else {
                return;
            };
            finalize_peer_trust_decision(&app_for_decision, &pending_peer_trust, &prompt_id, false);
            if matches!(
                active_prompt.borrow().clone(),
                ActivePrompt::PeerTrustReview { prompt_id: ref id } if id == &prompt_id
            ) {
                *active_prompt.borrow_mut() = ActivePrompt::Hidden;
                prompt_overlay.hide();
            }
        });
        app.add_action(&decline);
    }

    let login_page_rx = login_page.clone();
    let sidebar_rx = sidebar.clone();
    let root_stack_rx = root_stack.clone();
    let settings_page_rx = settings_page.clone();
    let dashboard_page_rx = dashboard_page.clone();
    let auto_join_consumed = Rc::new(RefCell::new(false));
    let auto_join_consumed_rx = auto_join_consumed.clone();
    glib::MainContext::default().spawn_local(async move {
        while let Some(event) = auth_rx.recv().await {
            login_page_rx.set_loading(false);
            match event {
                AuthUiEvent::LoggedIn(session) => {
                    tracing::info!("Auth UI received LoggedIn event");
                    let summary = summarize_session(&session, session.user.email.as_deref());
                    let UserSummary {
                        display_name,
                        user_id,
                        nebula_id,
                    } = summary;
                    let display_name = if display_name.is_empty() {
                        "User".to_string()
                    } else {
                        display_name
                    };
                    let user_id = nebula_id.unwrap_or(user_id);
                    sidebar_rx.user_name.set_label(&display_name);
                    sidebar_rx.user_id.set_label(&format!("ID: {}", user_id));
                    root_stack_rx.set_visible_child_name("main");
                    login_page_rx.clear_status();
                    settings_page_rx.set_account_session(Some(*session));
                    let auto_join_code = std::env::var("SKYBRIDGE_TEST_CONNECTION_CODE")
                        .ok()
                        .map(|code| code.trim().to_string())
                        .filter(|code| !code.is_empty());
                    if let Some(code) = auto_join_code
                        && !*auto_join_consumed_rx.borrow()
                    {
                        *auto_join_consumed_rx.borrow_mut() = true;
                        let dashboard_page_join = dashboard_page_rx.clone();
                        tracing::info!("Scheduling automation WebRTC join");
                        glib::timeout_add_seconds_local_once(1, move || {
                            dashboard_page_join.trigger_webrtc_join(code);
                        });
                    }
                }
                AuthUiEvent::PendingVerification(email) => {
                    login_page_rx.show_error(&format!(
                        "Registration successful. Verify {} and then sign in.",
                        email
                    ));
                }
                AuthUiEvent::Info(message) => {
                    login_page_rx.show_error(&message);
                }
                AuthUiEvent::Error(message) => {
                    login_page_rx.show_error(&message);
                }
            }
        }
    });

    let login_page_cb = login_page.clone();
    let auth_tx_login = auth_tx.clone();
    let auth_login = auth.clone();
    let runtime_login = runtime.clone();
    login_page.connect_login(move |email, password| {
        login_page_cb.clear_status();
        login_page_cb.set_loading(true);

        let auth_tx_login = auth_tx_login.clone();
        let auth_login = auth_login.clone();
        let email_clone = email.clone();
        runtime_login.spawn(async move {
            let mut auth = auth_login.lock().await;
            let result = auth.login_email(&email, &password).await;
            match result {
                Ok(session) => {
                    let _ =
                        auth_tx_login.try_send(AuthUiEvent::LoggedIn(Box::new(session.clone())));
                }
                Err(AuthError::EmailVerificationRequired) => {
                    let _ = auth_tx_login.try_send(AuthUiEvent::PendingVerification(email_clone));
                }
                Err(err) => {
                    let _ = auth_tx_login.try_send(AuthUiEvent::Error(auth_error_message(err)));
                }
            }
        });
    });

    let login_page_register = login_page.clone();
    let auth_tx_register = auth_tx.clone();
    let auth_register = auth.clone();
    let runtime_register = runtime.clone();
    login_page.connect_register(move |email, password| {
        login_page_register.clear_status();
        login_page_register.set_loading(true);

        let auth_tx_register = auth_tx_register.clone();
        let auth_register = auth_register.clone();
        let email_clone = email.clone();
        runtime_register.spawn(async move {
            let mut auth = auth_register.lock().await;
            let result = auth.register(Some(&email), None, &password, None).await;
            match result {
                Ok(session) => {
                    let _ =
                        auth_tx_register.try_send(AuthUiEvent::LoggedIn(Box::new(session.clone())));
                }
                Err(AuthError::EmailVerificationRequired) => {
                    let _ =
                        auth_tx_register.try_send(AuthUiEvent::PendingVerification(email_clone));
                }
                Err(err) => {
                    let _ = auth_tx_register.try_send(AuthUiEvent::Error(auth_error_message(err)));
                }
            }
        });
    });

    let login_page_phone = login_page.clone();
    let auth_tx_phone = auth_tx.clone();
    let auth_phone = auth.clone();
    let runtime_phone = runtime.clone();
    login_page.connect_send_phone_code(move |phone| {
        login_page_phone.clear_status();
        login_page_phone.set_loading(true);

        let auth_tx_phone = auth_tx_phone.clone();
        let auth_phone = auth_phone.clone();
        runtime_phone.spawn(async move {
            let mut auth = auth_phone.lock().await;
            let result = auth.send_phone_code(&phone).await;
            match result {
                Ok(()) => {
                    let _ = auth_tx_phone.try_send(AuthUiEvent::Info("SMS code sent.".to_string()));
                }
                Err(err) => {
                    let _ = auth_tx_phone.try_send(AuthUiEvent::Error(auth_error_message(err)));
                }
            }
        });
    });

    let login_page_phone_login = login_page.clone();
    let auth_tx_phone_login = auth_tx.clone();
    let auth_phone_login = auth.clone();
    let runtime_phone_login = runtime.clone();
    login_page.connect_phone_login(move |phone, code| {
        login_page_phone_login.clear_status();
        login_page_phone_login.set_loading(true);

        let auth_tx_phone_login = auth_tx_phone_login.clone();
        let auth_phone_login = auth_phone_login.clone();
        runtime_phone_login.spawn(async move {
            let mut auth = auth_phone_login.lock().await;
            let result = auth.login_phone(&phone, &code).await;
            match result {
                Ok(session) => {
                    let _ = auth_tx_phone_login
                        .try_send(AuthUiEvent::LoggedIn(Box::new(session.clone())));
                }
                Err(err) => {
                    let _ =
                        auth_tx_phone_login.try_send(AuthUiEvent::Error(auth_error_message(err)));
                }
            }
        });
    });

    let login_page_apple = login_page.clone();
    let auth_tx_apple = auth_tx.clone();
    let auth_apple = auth.clone();
    let runtime_apple = runtime.clone();
    login_page.connect_apple_login(move || {
        login_page_apple.clear_status();
        login_page_apple.set_loading(true);

        let auth_tx_apple = auth_tx_apple.clone();
        let auth_apple = auth_apple.clone();
        runtime_apple.spawn(async move {
            let mut auth = auth_apple.lock().await;
            let result = auth.login_apple().await;
            match result {
                Ok(session) => {
                    let _ =
                        auth_tx_apple.try_send(AuthUiEvent::LoggedIn(Box::new(session.clone())));
                }
                Err(err) => {
                    let _ = auth_tx_apple.try_send(AuthUiEvent::Error(auth_error_message(err)));
                }
            }
        });
    });

    let (window_visible, scan_visibility) = tokio::sync::watch::channel(window.is_mapped());
    {
        let visible = window_visible.clone();
        window.connect_map(move |_| {
            visible.send_replace(true);
        });
    }
    window.connect_unmap(move |_| {
        window_visible.send_replace(false);
    });
    let (manual_scan, scan_requests) = tokio::sync::watch::channel(None);
    let scan = gio::SimpleAction::new("scan-nearby", None);
    scan.connect_activate(move |_, _| {
        manual_scan.send_replace(Some(std::time::Instant::now()));
    });
    app.add_action(&scan);

    // Initialize services in background
    let dashboard_tx_clone = dashboard_tx.clone();
    let identity_clone = identity.clone();
    let settings_clone = settings.clone();
    let runtime_settings_clone = runtime_settings.clone();
    let transfer_engine_clone = Arc::clone(&transfer_engine);
    let transfer_keys_clone = Arc::clone(&transfer_keys);
    let p2p_manager_clone = Arc::clone(&p2p_manager);
    let stream_rx = stream_rx;
    let ui_tx_clone = ui_tx.clone();
    let service_task = runtime.spawn(async move {
        init_services(ServiceBootstrap {
            scan_visibility,
            scan_requests,
            dashboard_tx: dashboard_tx_clone,
            ui_tx: ui_tx_clone,
            devices_snapshot_tx,
            identity: identity_clone,
            identity_fingerprint,
            settings: settings_clone,
            runtime_settings: runtime_settings_clone,
            tcp_control_port,
            security_policy_updates,
            services_shutdown: services_shutdown_rx,
            tcp_control_listener,
            active_tcp_connections,
            tcp_decoder_workers,
            tcp_connection_lifecycles,
            transfer_engine: transfer_engine_clone,
            transfer_keys: transfer_keys_clone,
            p2p_manager: p2p_manager_clone,
            tray,
            tray_available,
            tray_visibility_tx,
            tray_visibility_rx,
            stream_rx,
            webrtc_task_rx,
        })
        .await
    });
    if let Err(task) = runtime_owner.register_service_task(service_task) {
        task.abort();
        runtime.spawn(async move {
            if let Err(error) = task.await
                && !error.is_cancelled()
            {
                tracing::error!(%error, "duplicate application service supervisor failed while aborting");
            }
        });
        return Err(
            "application service supervisor was already registered or unavailable".to_string(),
        );
    }

    let auth_tx_restore = auth_tx.clone();
    let auth_restore = auth.clone();
    runtime.spawn(async move {
        let mut auth = auth_restore.lock().await;
        match auth.restore_session().await {
            Ok(Some(session)) => {
                tracing::info!("Restored persisted session");
                let _ = auth_tx_restore.try_send(AuthUiEvent::LoggedIn(Box::new(session.clone())));
                return;
            }
            Ok(None) => {}
            Err(AuthError::PersistedSessionRejected { reason }) => {
                let _ = auth_tx_restore.try_send(AuthUiEvent::Info(format!(
                    "Stored session was rejected and cleared: {reason}"
                )));
            }
            Err(error) => {
                let _ = auth_tx_restore.try_send(AuthUiEvent::Error(format!(
                    "Session restore failed; stored credentials were retained: {}",
                    auth_error_message(error)
                )));
                return;
            }
        }

        let test_email = std::env::var("SKYBRIDGE_TEST_EMAIL").ok();
        let test_password = std::env::var("SKYBRIDGE_TEST_PASSWORD").ok();
        if let (Some(email), Some(password)) = (test_email, test_password) {
            let email = email.trim().to_string();
            if email.is_empty() || password.is_empty() {
                return;
            }

            match auth.login_email(&email, &password).await {
                Ok(session) => {
                    tracing::info!("Automation login succeeded");
                    let _ =
                        auth_tx_restore.try_send(AuthUiEvent::LoggedIn(Box::new(session.clone())));
                }
                Err(err) => {
                    let _ = auth_tx_restore.try_send(AuthUiEvent::Error(format!(
                        "Automation login failed: {}",
                        auth_error_message(err)
                    )));
                }
            }
        }
    });

    window.present();
    Ok(())
}

fn summarize_session(session: &AuthSession, fallback_email: Option<&str>) -> UserSummary {
    let display_name = session
        .user
        .display_name
        .clone()
        .or_else(|| session.user.email.clone())
        .or_else(|| fallback_email.map(str::to_string))
        .unwrap_or_else(|| "User".to_string());
    let nebula_id = session
        .user
        .nebula_id
        .as_ref()
        .map(|id| id.formatted.clone());
    UserSummary {
        display_name,
        user_id: session.user.user_id.clone(),
        nebula_id,
    }
}

fn auth_error_message(error: AuthError) -> String {
    match error {
        AuthError::SupabaseConfigMissing => {
            "Supabase not configured. Open Settings to set SUPABASE_URL and SUPABASE_ANON_KEY."
                .to_string()
        }
        AuthError::SupabaseConfigInvalid(message) => {
            format!("Supabase config invalid: {}", message)
        }
        AuthError::EmailVerificationRequired => {
            "Registration successful. Please verify your email, then sign in.".to_string()
        }
        AuthError::OAuth(message) => format!("Apple login failed: {}", message),
        AuthError::InvalidCredentials => "Invalid credentials".to_string(),
        other => other.to_string(),
    }
}

fn apply_qperiapt_launch_mode(settings: &mut AppSettings, requested: bool) {
    if requested {
        settings.security.enable_pqc = true;
        settings.security.prefer_qperiapt_beta = true;
        settings.security.allow_classic_only = false;
    }
}

fn connection_security_policy_from_settings(settings: &AppSettings) -> ConnectionSecurityPolicy {
    settings.security.connection_security_policy()
}

#[cfg(feature = "webrtc")]
fn webrtc_session_launch_inputs_unchanged(initial: &AppSettings, current: &AppSettings) -> bool {
    initial.device.name == current.device.name
        && initial.security.webrtc_suite == current.security.webrtc_suite
        && initial.security.required_pqc_suite == current.security.required_pqc_suite
        && initial.security.enable_pqc == current.security.enable_pqc
        && initial.security.prefer_hybrid == current.security.prefer_hybrid
        && initial.security.prefer_qperiapt_beta == current.security.prefer_qperiapt_beta
        && initial.security.allow_classic_only == current.security.allow_classic_only
        && initial.security.require_verification == current.security.require_verification
        && initial.security.block_unknown == current.security.block_unknown
        && initial.network.enable_webrtc == current.network.enable_webrtc
        && initial.network.webrtc_signaling_url == current.network.webrtc_signaling_url
        && initial.network.webrtc_signaling_server_url
            == current.network.webrtc_signaling_server_url
        && initial.network.webrtc_client_api_key == current.network.webrtc_client_api_key
        && initial.network.webrtc_stun_url == current.network.webrtc_stun_url
        && initial.network.webrtc_turn_url == current.network.webrtc_turn_url
        && initial.network.webrtc_turn_username == current.network.webrtc_turn_username
        && initial.network.webrtc_turn_password == current.network.webrtc_turn_password
        && initial.deployment.profile == current.deployment.profile
        && initial.deployment.relay_only_webrtc == current.deployment.relay_only_webrtc
}

#[cfg(feature = "webrtc")]
fn webrtc_single_authority_constraint_status(
    policy: ConnectionSecurityPolicy,
) -> Option<&'static str> {
    matches!(
        policy.local_crypto_suite_policy,
        LocalCryptoSuitePolicy::PqcPreferred { .. }
    )
    .then_some("This WebRTC lease is bound to one ML-DSA authority; classic fallback is unavailable for this session")
}

fn supported_advertised_capabilities(configured: &[DeviceCapability]) -> Vec<DeviceCapability> {
    configured
        .iter()
        .copied()
        .filter(|capability| {
            !matches!(
                capability,
                DeviceCapability::Clipboard | DeviceCapability::RemoteDesktopControl
            )
        })
        .collect()
}

fn tcp_error_allows_quic_fallback(error: &P2PError) -> bool {
    matches!(error, P2PError::TransportUnavailable(_))
}

fn remove_connection_name(
    connection_names: &RwLock<HashMap<String, String>>,
    connection_id: &str,
) -> Option<String> {
    connection_names.write().ok()?.remove(connection_id)
}

#[derive(Clone)]
struct ControlRegistration {
    dashboard_tx: DashboardUiSender,
    connection_names: Arc<RwLock<HashMap<String, String>>>,
    active_tcp_connections: Arc<std::sync::Mutex<HashMap<String, TcpControlTaskHandle>>>,
    tcp_connection_lifecycles: TcpConnectionLifecycles,
}
impl ControlRegistration {
    fn activate(
        self,
        prepared: skybridge_core::p2p::PreparedTcpControlHandle,
        peer_id: String,
        peer_name: String,
    ) -> Result<skybridge_core::p2p::TcpControlHandle, String> {
        let Self {
            connection_names,
            active_tcp_connections,
            tcp_connection_lifecycles,
            dashboard_tx,
        } = self;
        let connection_id = prepared.connection_id().to_string();
        let lifecycle = Arc::new(TcpConnectionLifecycle::new(connection_id.clone()));
        let task_handle = prepared.task_handle();
        let transport = if prepared.peer_addr().is_some() {
            "TCP"
        } else {
            "USB"
        };

        let name_registered = connection_names.write().is_ok_and(|mut names| {
            names.insert(connection_id.clone(), peer_name.clone());
            true
        });
        if !name_registered {
            tracing::error!(
                connection_id = %connection_id,
                "TCP connection name registry is poisoned"
            );
            return Err("connection name unavailable".into());
        }

        let lifecycle_registered = tcp_connection_lifecycles
            .lock()
            .is_ok_and(|mut lifecycles| {
                if lifecycles.contains_key(&connection_id) {
                    false
                } else {
                    lifecycles.insert(connection_id.clone(), Arc::clone(&lifecycle));
                    true
                }
            });
        if !lifecycle_registered {
            remove_connection_name(&connection_names, &connection_id);
            tracing::error!(
                connection_id = %connection_id,
                "TCP lifecycle owner could not be registered"
            );
            return Err("lifecycle registration failed".into());
        }

        let task_registered = active_tcp_connections.lock().is_ok_and(|mut tasks| {
            tasks.retain(|_, existing| !existing.is_finished());
            if tasks.contains_key(&connection_id) {
                false
            } else {
                tasks.insert(connection_id.clone(), task_handle);
                true
            }
        });
        if !task_registered {
            let (lifecycle_owner, registry_poisoned) = take_tcp_connection_lifecycle_for_teardown(
                &tcp_connection_lifecycles,
                &connection_id,
            );
            if registry_poisoned {
                tracing::error!(
                    connection_id = %connection_id,
                    "TCP lifecycle registry was poisoned while rolling back task registration"
                );
            }
            drop(lifecycle_owner);
            remove_connection_name(&connection_names, &connection_id);
            tracing::error!(
                connection_id = %connection_id,
                "active TCP task owner could not be registered"
            );
            return Err("task registration failed".into());
        }

        let initial_update = ConnectionUpdate {
            message: format!("{transport} connected (handshaking...)"),
            phase: ConnectionPhase::Handshaking,
            connection_id: Some(connection_id.clone()),
            peer_id: Some(peer_id.clone()),
            peer_name: Some(peer_name.clone()),
            streaming: None,
        };
        if let Err(error) = lifecycle.submit(&dashboard_tx, initial_update) {
            let (task_owner, task_registry_poisoned) =
                take_active_tcp_connection_for_teardown(&active_tcp_connections, &connection_id);
            if task_registry_poisoned {
                tracing::error!(
                    connection_id = %connection_id,
                    "active TCP registry was poisoned while rolling back the initial UI state"
                );
            }
            drop(task_owner);
            let (lifecycle_owner, lifecycle_registry_poisoned) =
                take_tcp_connection_lifecycle_for_teardown(
                    &tcp_connection_lifecycles,
                    &connection_id,
                );
            if lifecycle_registry_poisoned {
                tracing::error!(
                    connection_id = %connection_id,
                    "TCP lifecycle registry was poisoned while rolling back the initial UI state"
                );
            }
            drop(lifecycle_owner);
            remove_connection_name(&connection_names, &connection_id);
            tracing::error!(
                connection_id = %connection_id,
                error = ?error,
                "TCP connection was not activated because its initial UI state was rejected"
            );
            return Err("dashboard rejected connection".into());
        }

        match prepared.activate() {
            Ok(handle) => Ok(handle),
            Err(error) => {
                let (task_owner, task_registry_poisoned) = take_active_tcp_connection_for_teardown(
                    &active_tcp_connections,
                    &connection_id,
                );
                if task_registry_poisoned {
                    tracing::error!(
                        connection_id = %connection_id,
                        "active TCP registry was poisoned while rolling back activation"
                    );
                }
                drop(task_owner);
                if let Err(send_error) = lifecycle.submit(
                    &dashboard_tx,
                    ConnectionUpdate {
                        message: format!("{transport} connection activation failed: {error}"),
                        phase: ConnectionPhase::Failed,
                        connection_id: Some(connection_id.clone()),
                        peer_id: Some(peer_id),
                        peer_name: Some(peer_name),
                        streaming: None,
                    },
                ) {
                    tracing::error!(
                        connection_id = %connection_id,
                        error = ?send_error,
                        "TCP activation failure could not be submitted to the dashboard"
                    );
                }
                let (lifecycle_owner, lifecycle_registry_poisoned) =
                    take_tcp_connection_lifecycle_for_teardown(
                        &tcp_connection_lifecycles,
                        &connection_id,
                    );
                if lifecycle_registry_poisoned {
                    tracing::error!(
                        connection_id = %connection_id,
                        "TCP lifecycle registry was poisoned while rolling back activation"
                    );
                }
                drop(lifecycle_owner);
                remove_connection_name(&connection_names, &connection_id);
                Err(error.to_string())
            }
        }
    }
}

struct ConnectDiscoveredDeviceRequest {
    device: DiscoveredDevice,
    manager: Arc<P2PConnectionManager>,
    tcp: Arc<TcpControlService>,
    dashboard_tx: DashboardUiSender,
    connection_names: Arc<RwLock<HashMap<String, String>>>,
    active_tcp_connections: Arc<std::sync::Mutex<HashMap<String, TcpControlTaskHandle>>>,
    tcp_connection_lifecycles: TcpConnectionLifecycles,
    runtime_settings: RuntimeSettings,
}

async fn connect_discovered_device(request: ConnectDiscoveredDeviceRequest) {
    let ConnectDiscoveredDeviceRequest {
        device,
        manager,
        tcp,
        dashboard_tx,
        connection_names,
        active_tcp_connections,
        tcp_connection_lifecycles,
        runtime_settings,
    } = request;
    let peer_name = device.name.clone();
    let peer_id = device.device_id.clone();

    let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
        message: format!("Connecting to {peer_name}"),
        phase: ConnectionPhase::Connecting,
        connection_id: None,
        peer_id: Some(peer_id.clone()),
        peer_name: Some(peer_name.clone()),
        streaming: None,
    }));

    let current_settings = match runtime_settings.require_current() {
        Ok(settings) => settings,
        Err(error) => {
            let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                message: error,
                phase: ConnectionPhase::Failed,
                connection_id: None,
                peer_id: Some(peer_id),
                peer_name: Some(peer_name),
                streaming: None,
            }));
            return;
        }
    };
    if let Err(error) = validate_outbound_device_trust(&device, &current_settings) {
        let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
            message: error,
            phase: ConnectionPhase::Failed,
            connection_id: None,
            peer_id: Some(peer_id),
            peer_name: Some(peer_name),
            streaming: None,
        }));
        return;
    }

    let Some(addr) = device
        .control_endpoint(false, current_settings.network.prefer_ipv6)
        .copied()
    else {
        if let Some(quic_addr) = device
            .control_endpoint(true, current_settings.network.prefer_ipv6)
            .copied()
        {
            connect_discovered_device_over_quic(
                &device,
                quic_addr,
                &manager,
                &dashboard_tx,
                current_settings.network.connection_timeout_secs,
                None,
            )
            .await;
        } else {
            let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                message: "No advertised control endpoint for device".to_string(),
                phase: ConnectionPhase::Failed,
                connection_id: None,
                peer_id: Some(peer_id),
                peer_name: Some(peer_name),
                streaming: None,
            }));
        }
        return;
    };
    let deadline =
        std::time::Duration::from_secs(u64::from(current_settings.network.connection_timeout_secs));
    let prepared = tcp
        .prepare_discovered_connection(
            &device,
            addr,
            current_settings.network.dial_retries,
            deadline,
        )
        .await;
    match prepared {
        Ok(prepared) => {
            let owner = ControlRegistration {
                dashboard_tx,
                connection_names,
                active_tcp_connections,
                tcp_connection_lifecycles,
            };
            if let Err(error) = owner.activate(prepared, peer_id, peer_name) {
                tracing::error!(%error,"Control connection was not activated");
            }
        }
        Err(tcp_error) => {
            if tcp_error_allows_quic_fallback(&tcp_error)
                && let Some(quic_addr) = device
                    .control_endpoint(true, current_settings.network.prefer_ipv6)
                    .copied()
            {
                connect_discovered_device_over_quic(
                    &device,
                    quic_addr,
                    &manager,
                    &dashboard_tx,
                    current_settings.network.connection_timeout_secs,
                    Some(&tcp_error),
                )
                .await;
            } else {
                let _ =
                    dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                        message: format!("TCP connect rejected: {tcp_error}"),
                        phase: ConnectionPhase::Failed,
                        connection_id: None,
                        peer_id: Some(peer_id),
                        peer_name: Some(peer_name),
                        streaming: None,
                    }));
            }
        }
    }
}

async fn connect_discovered_device_over_quic(
    device: &DiscoveredDevice,
    addr: std::net::SocketAddr,
    manager: &P2PConnectionManager,
    dashboard_tx: &DashboardUiSender,
    timeout_seconds: u32,
    prior_tcp_error: Option<&P2PError>,
) {
    let fingerprint_hint = (!device.public_key_fingerprint.is_empty())
        .then_some(device.public_key_fingerprint.as_str());
    let connection = tokio::time::timeout(
        std::time::Duration::from_secs(u64::from(timeout_seconds)),
        manager.connect(addr),
    )
    .await;
    let (phase, connection_id, message) = match connection {
        Ok(Ok(connection_id)) => {
            match manager
                .handshake_with_peer_hint(&connection_id, Some(&device.device_id), fingerprint_hint)
                .await
            {
                Ok(()) => (
                    ConnectionPhase::Handshaking,
                    Some(connection_id),
                    "Handshake started (QUIC)".to_string(),
                ),
                Err(error) => (
                    ConnectionPhase::Failed,
                    Some(connection_id),
                    format!("Handshake failed: {error}"),
                ),
            }
        }
        Err(_) => (
            ConnectionPhase::Failed,
            None,
            "QUIC connection to the selected device timed out".into(),
        ),
        Ok(Err(error)) => {
            let message = match prior_tcp_error {
                Some(tcp_error) => format!(
                    "TCP unavailable ({tcp_error}); advertised QUIC connect failed: {error}"
                ),
                None => format!("Advertised QUIC connect failed: {error}"),
            };
            (ConnectionPhase::Failed, None, message)
        }
    };
    let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
        message,
        phase,
        connection_id,
        peer_id: Some(device.device_id.clone()),
        peer_name: Some(device.name.clone()),
        streaming: None,
    }));
}

fn authenticated_transfer_peer_is_trusted(
    evidence: &IncomingTransferPeerEvidence,
) -> Result<bool, String> {
    let IncomingTransferPeerEvidence::Authenticated {
        device_id,
        signing_algorithm,
        public_key_fingerprint,
        ..
    } = evidence
    else {
        return Ok(false);
    };
    let store = TrustStore::load().map_err(|error| format!("Trust store unavailable: {error}"))?;
    Ok(store
        .peer_pinned_fingerprint_for_algorithm(device_id, *signing_algorithm)
        .is_some_and(|pinned| pinned.eq_ignore_ascii_case(public_key_fingerprint)))
}

async fn trusted_screen_share_peer_id(
    manager: &P2PConnectionManager,
    connection_id: &str,
) -> Result<Option<String>, String> {
    let connection = manager
        .get_connection(connection_id)
        .await
        .ok_or_else(|| "P2P connection no longer exists".to_string())?;
    let peer = connection
        .read()
        .await
        .peer_identity()
        .cloned()
        .ok_or_else(|| "P2P connection has no authenticated peer identity".to_string())?;
    if peer.device_id.trim().is_empty() || peer.public_key_fingerprint.trim().is_empty() {
        return Ok(None);
    }
    let store = TrustStore::load().map_err(|error| format!("Trust store unavailable: {error}"))?;
    Ok(store
        .peer_pinned_fingerprint_for_algorithm(&peer.device_id, peer.signing_algorithm)
        .is_some_and(|fingerprint| fingerprint.eq_ignore_ascii_case(&peer.public_key_fingerprint))
        .then_some(peer.device_id))
}

fn validate_outbound_device_trust(
    device: &DiscoveredDevice,
    settings: &AppSettings,
) -> Result<(), String> {
    let security_policy = connection_security_policy_from_settings(settings);
    let policy = security_policy.trust;
    let store = TrustStore::load().map_err(|err| format!("Trust store unavailable: {}", err))?;
    let has_classic_authority = store
        .peer_pinned_fingerprint_for_algorithm(&device.device_id, SignatureAlgorithm::Ed25519)
        .is_some();
    let has_pqc_authority = store
        .peer_pinned_fingerprint_for_algorithm(&device.device_id, SignatureAlgorithm::MlDsa65)
        .is_some();
    let has_approved_authority = match security_policy.local_crypto_suite_policy {
        LocalCryptoSuitePolicy::ClassicOnly => has_classic_authority,
        LocalCryptoSuitePolicy::PqcPreferred { .. } => has_classic_authority || has_pqc_authority,
        LocalCryptoSuitePolicy::QPeriaptBetaOnly
        | LocalCryptoSuitePolicy::MlKemOnly
        | LocalCryptoSuitePolicy::XWingOnly
        | LocalCryptoSuitePolicy::PqcRequired { .. } => has_pqc_authority,
    };

    if policy.block_unknown && !store.is_trusted(&device.device_id) {
        return Err(format!("Blocked unknown device: {}", device.name));
    }

    if policy.require_verification && !has_approved_authority {
        return Err(format!(
            "Cannot verify {}: no locally approved authority is pinned",
            device.name
        ));
    }

    Ok(())
}

fn transfer_config_from_settings(settings: &AppSettings) -> TransferConfig {
    TransferConfig {
        chunk_size: settings.transfer.chunk_size_bytes(),
        max_concurrent: settings.transfer.max_concurrent,
        rate_limit_mib_per_sec: settings.transfer.rate_limit_mib_per_sec,
        max_parallel_chunks: settings.transfer.max_parallel_chunks,
        compression: settings.transfer.compression,
        zstd_level: settings.transfer.zstd_level,
        encryption_enabled: true,
        resume_enabled: settings.transfer.enable_resume,
        classic_retries: settings.transfer.classic_retries,
        local_policy: settings.transfer.local_policy(),
        manifest_dir: None,
        verify_chunks: settings.transfer.verify_chunks,
        latency_threshold_ms: settings.network.lan_latency_threshold_ms,
    }
}

fn browse_window_is_open(
    network: &skybridge_ui::NetworkSettings,
    start: std::time::Instant,
    manual: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    let window = u64::from(network.discovery_timeout_secs);
    if manual.is_some_and(|t| now.saturating_duration_since(t).as_secs() < window) {
        return true;
    }
    let interval = u64::from(network.scan_interval_secs);
    network.scan_at_start
        && (interval == 0 || now.saturating_duration_since(start).as_secs() % interval < window)
}

fn discovery_config_from_settings(settings: &AppSettings) -> DiscoveryConfig {
    DiscoveryConfig {
        enable_mdns: settings.network.enable_mdns,
        enable_bluetooth: settings.network.enable_bluetooth,
        enable_wifi_direct: settings.network.enable_wifi_direct,
        discovery_timeout_secs: settings.network.discovery_timeout_secs,
        prefer_ipv6: settings.network.prefer_ipv6,
        // Legacy remote/file listeners are loopback-only until they are routed
        // through the authenticated control session, so they must not be
        // advertised as directly reachable LAN services.
        remote_port: None,
        transfer_port: None,
    }
}

fn effective_device_name(settings: &AppSettings) -> String {
    if settings.device.name.is_empty() {
        hostname::get()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|_| "Linux device".to_string())
    } else {
        settings.device.name.clone()
    }
}

fn reconcile_discovery_settings(
    discovery: &mut DeviceDiscoveryManager,
    name: &str,
    fingerprint: &str,
    capabilities: &[DeviceCapability],
    config: &DiscoveryConfig,
    expected_control_port: Option<u16>,
) -> Result<(), String> {
    if discovery.local_device().public_key_fingerprint != fingerprint {
        discovery
            .set_public_key_fingerprint(fingerprint.to_owned())
            .map_err(|error| {
                format!("failed to apply the discovery signing fingerprint: {error}")
            })?;
    }
    if discovery.local_device().name != name {
        discovery
            .set_device_name(name.to_string())
            .map_err(|error| format!("failed to apply the discovery device name: {error}"))?;
    }
    if discovery.local_device().capabilities != capabilities {
        discovery
            .set_capabilities(capabilities.to_vec())
            .map_err(|error| format!("failed to apply discovery capabilities: {error}"))?;
    }
    if discovery.config() != config {
        discovery
            .set_config(config.clone())
            .map_err(|error| format!("failed to apply discovery configuration: {error}"))?;
    }
    match (expected_control_port, discovery.is_running()) {
        (Some(port), false) => discovery
            .start(port)
            .map_err(|error| format!("failed to start discovery on control port {port}: {error}")),
        (None, true) => discovery
            .stop()
            .map_err(|error| format!("failed to stop discovery: {error}")),
        _ => Ok(()),
    }
}

fn mac_remote_server_config_from_settings(settings: &AppSettings) -> MacRemoteControlServerConfig {
    let name = if settings.device.name.is_empty() {
        "SkyBridge Remote".to_string()
    } else {
        format!("SkyBridge Remote - {}", settings.device.name)
    };
    MacRemoteControlServerConfig {
        bind_addr: std::net::SocketAddr::from((
            [127, 0, 0, 1],
            settings.network.remote_control_port,
        )),
        name,
        target_fps: settings.remote_desktop.framerate,
        jpeg_quality: 55,
        capture_cursor: settings.remote_desktop.show_cursor,
        // This compatibility protocol has no authenticated session owner.
        // Loopback reduces exposure but does not make input injection safe.
        allow_input: false,
    }
}

fn vnc_server_config_from_settings(settings: &AppSettings) -> VncServerConfig {
    let name = if settings.device.name.is_empty() {
        "SkyBridge VNC".to_string()
    } else {
        format!("SkyBridge VNC - {}", settings.device.name)
    };
    VncServerConfig {
        bind_addr: std::net::SocketAddr::from(([127, 0, 0, 1], settings.network.vnc_port)),
        name,
        target_fps: settings.remote_desktop.framerate,
        capture_cursor: settings.remote_desktop.show_cursor,
        // This compatibility protocol has no authenticated session owner.
        // Loopback reduces exposure but does not make input injection safe.
        allow_input: false,
    }
}

fn transfer_server_config_from_settings(
    settings: &AppSettings,
    incoming_prompt: Option<IncomingTransferPromptConfig>,
) -> FileTransferServerConfig {
    FileTransferServerConfig {
        bind_addr: std::net::SocketAddr::from(([127, 0, 0, 1], settings.network.transfer_port)),
        target_dir: settings.transfer.save_location.clone(),
        incoming_prompt,
    }
}

fn encoder_config_from_settings(settings: &AppSettings) -> EncoderConfig {
    let bitrate = settings.remote_desktop.bitrate_mbps * 1_000_000;
    let max_bitrate = bitrate + (bitrate / 2);
    let framerate = settings.remote_desktop.framerate;
    let rate_control = if settings.remote_desktop.low_latency {
        RateControl::Cbr
    } else {
        RateControl::ConstantQuality
    };
    let capabilities = SenderCapabilityResolver::probe(settings.local_media_encoder());
    let resolved_codec = capabilities.resolve_requested_codec(
        settings.remote_desktop.codec,
        settings.remote_desktop.low_latency,
    );
    EncoderConfig {
        codec: resolved_codec,
        hardware: capabilities.encoder,
        bitrate,
        max_bitrate,
        framerate,
        keyframe_interval: framerate * 2,
        rate_control,
        quality: settings.remote_desktop.quality,
        preset: settings.remote_desktop.preset,
        b_frames: !settings.remote_desktop.low_latency,
        low_latency: settings.remote_desktop.low_latency,
        tune_screen: settings.remote_desktop.tune_screen,
    }
}

fn capture_config_from_settings(settings: &AppSettings) -> CaptureConfig {
    CaptureConfig {
        target_fps: settings.remote_desktop.framerate,
        capture_cursor: settings.remote_desktop.show_cursor,
        hardware_accel: settings.developer.media_hardware_acceleration,
        ..CaptureConfig::default()
    }
}

fn ultrastream_codec_from_encoder(codec: VideoCodec) -> Result<UltraStreamCodec, String> {
    match codec {
        VideoCodec::H264 => Ok(UltraStreamCodec::H264),
        VideoCodec::H265 => Ok(UltraStreamCodec::Hevc),
        VideoCodec::Auto | VideoCodec::Av1 => Err(format!(
            "encoder returned unresolved or unsupported UltraStream codec {codec:?}"
        )),
    }
}

fn timestamp_ms_from_frame(ts_ns: u64) -> u32 {
    let ms = ts_ns / 1_000_000;
    ms.min(u64::from(u32::MAX)) as u32
}

fn looks_like_ultrastream_packet(packet: &[u8]) -> bool {
    packet.len() >= 4 && &packet[..4] == b"USTR"
}

fn run_tcp_control_remote_desktop_decoder(
    connection_id: String,
    session_keys: skybridge_core::p2p::SessionKeys,
    mut command_rx: tokio::sync::mpsc::Receiver<TcpDecoderCommand>,
    ui_tx: tokio::sync::mpsc::Sender<RemoteDesktopBgraFrame>,
    cancel: Arc<AtomicBool>,
    owner: RemoteFrameOwner,
) -> Result<(), String> {
    let mut receiver = UltraStreamReceiver::new_with_session_keys(&session_keys)
        .map_err(|error| format!("remote desktop receiver initialization failed: {error}"))?;
    let mut decoder = AutoDecoder::new()
        .map_err(|error| format!("remote desktop decoder initialization failed: {error}"))?;

    while let Some(command) = command_rx.blocking_recv() {
        if cancel.load(Ordering::Acquire) {
            break;
        }
        let packet = match command {
            TcpDecoderCommand::Packet(packet) => packet,
            TcpDecoderCommand::Rekey {
                session_keys,
                completion,
            } => {
                let replacement = UltraStreamReceiver::new_with_session_keys(&session_keys)
                    .map_err(|error| format!("remote desktop receiver rekey failed: {error}"))
                    .and_then(|receiver| {
                        AutoDecoder::new()
                            .map(|decoder| (receiver, decoder))
                            .map_err(|error| {
                                format!("remote desktop decoder rekey failed: {error}")
                            })
                    });
                match replacement {
                    Ok((new_receiver, new_decoder)) => {
                        receiver = new_receiver;
                        decoder = new_decoder;
                        let _ = completion.send(Ok(()));
                        continue;
                    }
                    Err(error) => {
                        let _ = completion.send(Err(error.clone()));
                        return Err(error);
                    }
                }
            }
            TcpDecoderCommand::Stop => break,
        };
        if !looks_like_ultrastream_packet(&packet) {
            return Err("remote desktop payload is not an UltraStream packet".to_string());
        }

        match receiver.handle_packet_with_decoder(&packet, &mut decoder) {
            Ok(Some(UltraStreamDecodedFrame::Bgra {
                width,
                height,
                data,
            })) => {
                match ui_tx.try_send(RemoteDesktopBgraFrame {
                    connection_id: connection_id.clone(),
                    width,
                    height,
                    bgra: data,
                    owner: owner.clone(),
                }) {
                    Ok(()) => {}
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        // Latest-frame UI queue: drop this completed stale frame.
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                        return Err("remote desktop UI frame consumer closed".to_string());
                    }
                }
            }
            Ok(Some(_)) => {
                return Err("remote desktop decoder returned an unsupported frame".to_string());
            }
            Ok(None) => {}
            Err(err) => {
                return Err(format!("remote desktop decode failed: {err}"));
            }
        }
    }
    Ok(())
}

async fn stream_ultrastream_for_connection(
    connection_id: String,
    p2p_manager: Arc<P2PConnectionManager>,
    remote_manager: Arc<RemoteDesktopManager>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    mut policy_shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    let connection = p2p_manager
        .get_connection(&connection_id)
        .await
        .ok_or_else(|| "Connection not found".to_string())?;
    let session_keys = {
        let conn = connection.read().await;
        conn.session_keys()
            .cloned()
            .ok_or_else(|| "Session keys not established".to_string())?
    };

    let mut sender = UltraStreamSender::new_with_session_keys(&session_keys)
        .map_err(|err| format!("UltraStream sender init failed: {}", err))?;

    let (mut encoder_config, mut capture_config) = remote_manager.streaming_config().await;

    let mut capturer =
        ScreenCapturer::new().map_err(|err| format!("Capture init failed: {}", err))?;
    capturer
        .initialize()
        .await
        .map_err(|err| format!("Capture initialize failed: {}", err))?;
    let mut frame_rx = match capturer.start(&capture_config).await {
        Ok(frame_rx) => frame_rx,
        Err(error) => {
            let cleanup = capturer.stop().await;
            return match cleanup {
                Ok(()) => Err(format!("Capture start failed: {error}")),
                Err(cleanup) => Err(format!(
                    "Capture start failed: {error}; capture cleanup failed: {cleanup}"
                )),
            };
        }
    };

    let mut encoder = match UnifiedEncoder::new(encoder_config.clone()) {
        Ok(encoder) => encoder,
        Err(error) => {
            let cleanup = capturer.stop().await;
            return match cleanup {
                Ok(()) => Err(error.to_string()),
                Err(cleanup) => Err(format!(
                    "Encoder initialization failed: {error}; capture cleanup failed: {cleanup}"
                )),
            };
        }
    };
    encoder_config = encoder.config().clone();
    let mut encoder_ready = false;
    let mut last_size = (0u32, 0u32);
    let mut config_tick = tokio::time::interval(std::time::Duration::from_secs(1));

    let run_result: Result<(), String> = async {
    loop {
        tokio::select! {
            biased;
            _ = wait_for_service_shutdown(&mut shutdown) => break,
            _ = wait_for_service_shutdown(&mut policy_shutdown) => break,
            _ = config_tick.tick() => {
                let (new_encoder, new_capture) = remote_manager.streaming_config().await;
                if new_capture != capture_config {
                    capturer
                        .stop()
                        .await
                        .map_err(|error| format!("Capture stop before restart failed: {error}"))?;
                    capture_config = new_capture;
                    frame_rx = capturer
                        .start(&capture_config)
                        .await
                        .map_err(|err| format!("Capture restart failed: {}", err))?;
                    encoder_ready = false;
                }

                if new_encoder != encoder_config {
                    let implementation_changed = new_encoder.codec != encoder_config.codec
                        || new_encoder.hardware != encoder_config.hardware;
                    if implementation_changed {
                        if encoder_ready {
                            encoder
                                .shutdown()
                                .await
                                .map_err(|error| format!("Encoder shutdown before reconfiguration failed: {error}"))?;
                        }
                        encoder =
                            UnifiedEncoder::new(new_encoder.clone()).map_err(|err| err.to_string())?;
                        encoder_ready = false;
                    } else {
                        encoder
                            .update_config(&new_encoder)
                            .map_err(|error| format!("Encoder live configuration failed: {error}"))?;
                    }
                    encoder_config = encoder.config().clone();
                }
            }
            frame = frame_rx.recv() => {
                let Some(frame) = frame else { break; };
                if frame.width == 0 || frame.height == 0 {
                    continue;
                }

                let size_changed = last_size != (frame.width, frame.height);
                if !encoder_ready || size_changed {
                    if encoder_ready {
                        encoder
                            .shutdown()
                            .await
                            .map_err(|error| format!("Encoder resize shutdown failed: {error}"))?;
                    }
                    encoder =
                        UnifiedEncoder::new(encoder_config.clone()).map_err(|err| err.to_string())?;
                    encoder
                        .initialize(frame.width, frame.height)
                        .await
                        .map_err(|err| err.to_string())?;
                    encoder_ready = true;
                    last_size = (frame.width, frame.height);
                }

                let Some(encoded) = encoder.encode_for_stream(&frame).await.map_err(|err| err.to_string())? else {
                    continue;
                };
                if service_shutdown_requested(&shutdown)
                    || service_shutdown_requested(&policy_shutdown)
                {
                    break;
                }
                let codec = ultrastream_codec_from_encoder(encoded.codec)?;
                let timestamp_ms = timestamp_ms_from_frame(frame.timestamp);
                let width = encoded.width.min(u16::MAX as u32) as u16;
                let height = encoded.height.min(u16::MAX as u32) as u16;

                let prepared = {
                    let mut conn = connection.write().await;
                    if service_shutdown_requested(&shutdown)
                        || service_shutdown_requested(&policy_shutdown)
                    {
                        break;
                    }
                    conn.prepare_ultrastream_frame(
                        &mut sender,
                        codec,
                        width,
                        height,
                        timestamp_ms,
                        &encoded.data,
                    )
                    .map_err(|error| format!("UltraStream packet preparation failed: {error}"))?
                };
                let Some(send_result) = await_stream_send_or_shutdown(
                    &mut shutdown,
                    &mut policy_shutdown,
                    prepared.enqueue(),
                )
                .await
                else {
                    break;
                };
                send_result.map_err(|error| format!("UltraStream send failed: {error}"))?;
            }
        }
    }
    Ok(())
    }.await;

    let capture_cleanup = capturer
        .stop()
        .await
        .map_err(|error| format!("capture shutdown failed: {error}"));
    let encoder_cleanup = encoder
        .shutdown()
        .await
        .map_err(|error| format!("encoder shutdown failed: {error}"));
    match (run_result, capture_cleanup, encoder_cleanup) {
        (Ok(()), Ok(()), Ok(())) => Ok(()),
        (Err(run), Ok(()), Ok(())) => Err(run),
        (run, capture, encoder) => {
            let mut failures = Vec::new();
            if let Err(error) = run {
                failures.push(error);
            }
            if let Err(error) = capture {
                failures.push(error);
            }
            if let Err(error) = encoder {
                failures.push(error);
            }
            Err(failures.join("; "))
        }
    }
}

fn request_active_screen_stream_stop(active_cancel: &mut Option<tokio::sync::watch::Sender<bool>>) {
    if let Some(cancel) = active_cancel.take() {
        let _ = cancel.send(true);
    }
}

struct ServiceBootstrap {
    scan_requests: tokio::sync::watch::Receiver<Option<std::time::Instant>>,
    scan_visibility: tokio::sync::watch::Receiver<bool>,
    dashboard_tx: DashboardUiSender,
    ui_tx: BoundedUiSender<UiEvent>,
    devices_snapshot_tx: tokio::sync::watch::Sender<Vec<DiscoveredDevice>>,
    identity: LocalIdentity,
    identity_fingerprint: String,
    settings: AppSettings,
    runtime_settings: RuntimeSettings,
    tcp_control_port: Option<u16>,
    security_policy_updates: ConnectionSecurityPolicyPublisher,
    services_shutdown: tokio::sync::watch::Receiver<bool>,
    tcp_control_listener: Option<skybridge_core::p2p::TcpControlListenerHandle>,
    active_tcp_connections: Arc<std::sync::Mutex<HashMap<String, TcpControlTaskHandle>>>,
    tcp_decoder_workers: Arc<std::sync::Mutex<HashMap<String, TcpDecoderWorker>>>,
    tcp_connection_lifecycles: TcpConnectionLifecycles,
    transfer_engine: Arc<FileTransferEngine>,
    transfer_keys: Arc<TransferKeyStore>,
    p2p_manager: Arc<P2PConnectionManager>,
    tray: tray::CompassTray,
    tray_available: tray::TrayAvailability,
    tray_visibility_tx: tokio::sync::watch::Sender<bool>,
    tray_visibility_rx: tokio::sync::watch::Receiver<bool>,
    stream_rx: tokio::sync::mpsc::Receiver<StreamRequest>,
    webrtc_task_rx: tokio::sync::mpsc::Receiver<WebRtcServiceTask>,
}

async fn init_services(bootstrap: ServiceBootstrap) -> AppServiceResult {
    let ServiceBootstrap {
        scan_visibility,
        scan_requests,
        dashboard_tx,
        ui_tx,
        devices_snapshot_tx,
        identity,
        identity_fingerprint,
        settings,
        runtime_settings,
        tcp_control_port,
        security_policy_updates,
        mut services_shutdown,
        tcp_control_listener,
        active_tcp_connections,
        tcp_decoder_workers,
        tcp_connection_lifecycles,
        transfer_engine,
        transfer_keys,
        p2p_manager,
        tray,
        tray_available,
        tray_visibility_tx,
        tray_visibility_rx,
        mut stream_rx,
        mut webrtc_task_rx,
    } = bootstrap;
    info!("Initializing services...");
    let mut initial_service_failures = FailureSummary::default();
    let (tray_ready_tx, tray_ready_rx) = tokio::sync::oneshot::channel();
    let tray_owner_task = tokio::spawn(run_tray_service_owner(
        tray,
        tray_available,
        tray_visibility_rx,
        services_shutdown.clone(),
        tray_ready_tx,
        dashboard_tx.clone(),
    ));
    match tokio::time::timeout(std::time::Duration::from_secs(2), tray_ready_rx).await {
        Ok(Ok(Ok(tray::TrayReadiness::Visible))) => info!("System tray is visible"),
        Ok(Ok(Ok(tray::TrayReadiness::AwaitingDesktopHost))) => {
            info!("System tray is awaiting a desktop host")
        }
        Ok(Ok(Ok(tray::TrayReadiness::Disabled))) => info!("System tray is disabled in settings"),
        // The tray owner reports and retains its own startup failure.  The
        // readiness receipt only prevents the bootstrap path from claiming
        // success before that owner has made the result observable.
        Ok(Ok(Err(_))) => {}
        Ok(Err(error)) => report_runtime_service_failure(
            &mut initial_service_failures,
            &dashboard_tx,
            "system tray",
            format!("readiness owner closed unexpectedly: {error}"),
        ),
        Err(_) => report_runtime_service_failure(
            &mut initial_service_failures,
            &dashboard_tx,
            "system tray",
            "startup readiness was not established within two seconds",
        ),
    }
    let initial_autostart_applied =
        match autostart_linux::set_autostart_enabled(settings.device.start_on_login) {
            Ok(()) => Some(settings.device.start_on_login),
            Err(error) => {
                report_runtime_service_failure(
                    &mut initial_service_failures,
                    &dashboard_tx,
                    "autostart",
                    format!("failed to apply the initial setting: {error}"),
                );
                None
            }
        };

    let (incoming_prompt_tx, mut incoming_prompt_rx) = tokio::sync::mpsc::channel::<
        IncomingTransferPromptRequest,
    >(MAX_QUEUED_INCOMING_TRANSFER_PROMPTS);
    let (incoming_completed_tx, mut incoming_completed_rx) =
        tokio::sync::mpsc::channel::<IncomingTransferCompleted>(
            MAX_QUEUED_INCOMING_TRANSFER_COMPLETIONS,
        );
    let incoming_prompt_config = IncomingTransferPromptConfig {
        request_tx: incoming_prompt_tx,
        completed_tx: Some(incoming_completed_tx),
        decision_timeout: std::time::Duration::from_secs(INCOMING_TRANSFER_DECISION_TIMEOUT_SECS),
    };

    let webrtc_supervisor_task = {
        let current_limits = runtime_settings.clone();
        let mut shutdown = services_shutdown.clone();
        let dashboard_tx = dashboard_tx.clone();
        tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            let mut registry = WebRtcServiceRegistry::default();
            let mut failures = FailureSummary::default();
            loop {
                tokio::select! {
                    _ = wait_for_service_shutdown(&mut shutdown) => break,
                    request = webrtc_task_rx.recv() => match request {
                        Some(request) => {
                            let rejection=match current_limits.require_current(){
                                Err(reason)=>Some(format!("WebRTC settings unavailable: {reason}")),
                                Ok(s) if registry.active_keys.len()>=usize::from(s.network.webrtc_session_limit)=>Some("Maximum concurrent WebRTC sessions reached".to_owned()),
                                Ok(_) if !registry.try_reserve(&request.key)=>Some("Duplicate WebRTC session or local session capacity reached".to_owned()),
                                Ok(_)=>None,
                            };
                            if let Some(message)=rejection {
                                let _=dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate{
                                    message,phase:ConnectionPhase::Failed,connection_id:None,peer_id:None,peer_name:None,streaming:None
                                }));
                                continue;
                            }
                            let key = request.key;
                            let task = tasks.spawn(request.future);
                            registry.bind_task(task.id(), key);
                        }
                        None => break,
                    },
                    completed = tasks.join_next_with_id(), if !tasks.is_empty() => {
                        match completed {
                            Some(Ok((task_id, result))) => {
                                registry.release_task(task_id);
                                record_webrtc_service_result(
                                    &mut failures,
                                    result,
                                    "WebRTC service task failed",
                                );
                            }
                            Some(Err(error)) => {
                                registry.release_task(error.id());
                                tracing::error!(%error, "WebRTC service task failed");
                                failures.record(format!("WebRTC service task failed: {error}"));
                            }
                            None => {}
                        }
                    }
                }
            }

            webrtc_task_rx.close();
            let graceful = tokio::time::timeout(WEBRTC_SUPERVISOR_SHUTDOWN_TIMEOUT, async {
                while let Some(result) = tasks.join_next_with_id().await {
                    match result {
                        Ok((task_id, result)) => {
                            registry.release_task(task_id);
                            record_webrtc_service_result(
                                &mut failures,
                                result,
                                "WebRTC service task failed during shutdown",
                            );
                        }
                        Err(error) => {
                            registry.release_task(error.id());
                            tracing::error!(%error, "WebRTC service task failed during shutdown");
                            failures.record(format!(
                                "WebRTC service task failed during shutdown: {error}"
                            ));
                        }
                    }
                }
            })
            .await;
            if graceful.is_err() {
                tracing::error!("WebRTC service tasks exceeded the shutdown deadline");
                failures.record("WebRTC service tasks exceeded the shutdown deadline".to_string());
                tasks.abort_all();
                while let Some(result) = tasks.join_next_with_id().await {
                    match result {
                        Ok((task_id, result)) => {
                            registry.release_task(task_id);
                            record_webrtc_service_result(
                                &mut failures,
                                result,
                                "WebRTC service task failed after shutdown deadline",
                            );
                        }
                        Err(error) => {
                            registry.release_task(error.id());
                            if !error.is_cancelled() {
                                tracing::error!(%error, "WebRTC service task abort failed");
                                failures
                                    .record(format!("WebRTC service task abort failed: {error}"));
                            }
                        }
                    }
                }
            }
            failures.into_result("WebRTC session supervisor failed")
        })
    };

    let incoming_prompt_task = {
        let ui_tx = ui_tx.clone();
        let runtime_settings = runtime_settings.clone();
        let mut shutdown = services_shutdown.clone();
        tokio::spawn(async move {
            loop {
                let req = tokio::select! {
                    _ = wait_for_service_shutdown(&mut shutdown) => break,
                    req = incoming_prompt_rx.recv() => match req {
                        Some(req) => req,
                        None => break,
                    },
                };
                let IncomingTransferPromptRequest {
                    request,
                    decision_tx,
                } = req;
                let settings = match runtime_settings.require_current() {
                    Ok(settings) => settings,
                    Err(error) => {
                        tracing::error!(
                            %error,
                            "incoming transfer request failed closed because settings are invalid"
                        );
                        let _ = decision_tx.send(IncomingTransferDecision::decline());
                        continue;
                    }
                };
                let is_trusted = match authenticated_transfer_peer_is_trusted(
                    &request.peer_evidence,
                ) {
                    Ok(is_trusted) => is_trusted,
                    Err(error) => {
                        tracing::warn!(
                            error = %error,
                            "automatic transfer acceptance disabled because trust could not be evaluated"
                        );
                        false
                    }
                };
                if settings.transfer.auto_accept_trusted && is_trusted {
                    let base_dir = settings.transfer.save_location;
                    let overwrite = !settings.transfer.confirm_overwrite;
                    let save_path = if overwrite {
                        base_dir.join(&request.file_name)
                    } else {
                        match unique_destination(&base_dir, &request.file_name) {
                            Ok(path) => path,
                            Err(error) => {
                                tracing::warn!(%error, "failed to select a free receive path");
                                if decision_tx
                                    .send(IncomingTransferDecision::decline())
                                    .is_err()
                                {
                                    tracing::debug!(
                                        "receive request expired before destination refusal"
                                    );
                                }
                                continue;
                            }
                        }
                    };
                    let _ = decision_tx.send(IncomingTransferDecision {
                        accept: true,
                        save_path: Some(save_path),
                        overwrite,
                    });
                    continue;
                }
                let prompt_id = new_local_prompt_id();
                let _ = ui_tx.try_send(UiEvent::IncomingTransferPrompt {
                    prompt_id,
                    request,
                    decision_tx,
                });
            }
            Ok(())
        })
    };
    let incoming_completed_task = {
        let ui_tx = ui_tx.clone();
        let mut shutdown = services_shutdown.clone();
        tokio::spawn(async move {
            loop {
                let done = tokio::select! {
                    _ = wait_for_service_shutdown(&mut shutdown) => break,
                    done = incoming_completed_rx.recv() => match done {
                        Some(done) => done,
                        None => break,
                    },
                };
                let _ = ui_tx.try_send(UiEvent::IncomingTransferCompleted(done));
            }
            Ok(())
        })
    };

    transfer_engine.set_config(transfer_config_from_settings(&settings));
    let checkpoint_dir = AppSettings::data_dir()
        .map_err(|error| format!("file checkpoint directory: {error}"))?
        .join("classic-files");
    let classic_policy = |settings: &AppSettings| {
        (
            settings.allows_file_transfers() && settings.transfer.receive_classic,
            settings.transfer.save_location.clone(),
        )
    };
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    transfer_keys.configure_audio_files(
        settings
            .allows_file_transfers()
            .then(|| (transfer_engine.clone(), settings.transfer.local_policy())),
    );
    let mut applied_classic = classic_policy(&settings);
    transfer_keys.configure_classic_receiver(
        applied_classic.0,
        transfer_engine.clone(),
        incoming_prompt_config.clone(),
        applied_classic.1.clone(),
        checkpoint_dir.clone(),
    );
    let remote_manager = Arc::new(RemoteDesktopManager::new());
    remote_manager
        .update_streaming_config(
            encoder_config_from_settings(&settings),
            capture_config_from_settings(&settings),
        )
        .await;

    let stream_manager = Arc::clone(&p2p_manager);
    let stream_remote = Arc::clone(&remote_manager);
    let stream_dashboard_tx = dashboard_tx.clone();
    let stream_ui_tx = ui_tx.clone();
    let stream_runtime_settings = runtime_settings.clone();
    let mut stream_shutdown = services_shutdown.clone();
    let stream_task = tokio::spawn(async move {
        let mut active_streams = tokio::task::JoinSet::new();
        let mut active_connection_id: Option<String> = None;
        let mut active_stream_cancel = None;
        let mut settings_validation = stream_runtime_settings.subscribe_validation();
        let mut failures = FailureSummary::default();
        loop {
            let request = tokio::select! {
                _ = wait_for_service_shutdown(&mut stream_shutdown) => break,
                validation = settings_validation.changed() => {
                    let validation_closed = validation.is_err();
                    let invalid_reason = match validation {
                        Ok(()) => settings_validation.borrow_and_update().clone(),
                        Err(_) => Some(
                            "runtime settings validation owner closed unexpectedly".to_string(),
                        ),
                    };
                    if let Some(reason) = invalid_reason {
                        let stopped_connection_id = active_connection_id.clone();
                        request_active_screen_stream_stop(&mut active_stream_cancel);
                        if let Some(connection_id) = stopped_connection_id {
                            tracing::error!(
                                %connection_id,
                                %reason,
                                "stopping screen sharing because security settings are invalid"
                            );
                            let _ = stream_dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: format!(
                                        "Screen sharing stopped because settings are invalid: {reason}"
                                    ),
                                    phase: ConnectionPhase::Failed,
                                    connection_id: Some(connection_id),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: Some(StreamingStatus {
                                        active: false,
                                        message: Some("Screen sharing stopped".to_string()),
                                    }),
                                }),
                            );
                        }
                    }
                    if validation_closed {
                        break;
                    }
                    continue;
                }
                completed = active_streams.join_next(), if !active_streams.is_empty() => {
                    active_connection_id = None;
                    active_stream_cancel = None;
                    match completed {
                        Some(Ok((connection_id, Ok(())))) => {
                            tracing::info!(%connection_id, "UltraStream sender stopped");
                        }
                        Some(Ok((connection_id, Err(error)))) => {
                            tracing::error!(%connection_id, %error, "UltraStream sender failed");
                            let _ = stream_dashboard_tx.try_send(
                                DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                                    message: format!("Streaming stopped: {error}"),
                                    phase: ConnectionPhase::Failed,
                                    connection_id: Some(connection_id),
                                    peer_id: None,
                                    peer_name: None,
                                    streaming: Some(StreamingStatus {
                                        active: false,
                                        message: Some("Streaming stopped".to_string()),
                                    }),
                                }),
                            );
                        }
                        Some(Err(error)) => {
                            tracing::error!(%error, "UltraStream sender task failed");
                            failures.record(format!("UltraStream sender task failed: {error}"));
                        }
                        None => {}
                    }
                    continue;
                }
                request = stream_rx.recv() => match request {
                    Some(request) => request,
                    None => break,
                },
            };
            let settings = match stream_runtime_settings.require_current() {
                Ok(settings) => settings,
                Err(error) => {
                    tracing::error!(
                        connection_id = %request.connection_id,
                        %error,
                        "screen sharing request failed closed because settings are invalid"
                    );
                    let _ = stream_dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(
                        ConnectionUpdate {
                            message: error,
                            phase: ConnectionPhase::Failed,
                            connection_id: Some(request.connection_id),
                            peer_id: None,
                            peer_name: None,
                            streaming: Some(StreamingStatus {
                                active: false,
                                message: Some("Screen sharing refused".to_string()),
                            }),
                        },
                    ));
                    continue;
                }
            };
            if !settings.remote_desktop.allow_screen_sharing {
                tracing::info!(
                    connection_id = %request.connection_id,
                    "local screen sharing is disabled; refusing stream"
                );
                continue;
            }
            let sender_device_id = match trusted_screen_share_peer_id(
                stream_manager.as_ref(),
                &request.connection_id,
            )
            .await
            {
                Ok(Some(sender_device_id)) => sender_device_id,
                Ok(None) => {
                    tracing::warn!(
                        connection_id = %request.connection_id,
                        "local screen sharing refused because the authenticated peer is not exactly pinned"
                    );
                    continue;
                }
                Err(error) => {
                    tracing::error!(
                        connection_id = %request.connection_id,
                        error = %error,
                        "local screen sharing trust evaluation failed closed"
                    );
                    continue;
                }
            };
            if !settings
                .device
                .capabilities
                .contains(&DeviceCapability::ScreenShare)
            {
                tracing::info!("screen sharing capability disabled; skipping stream");
                continue;
            }

            if settings.remote_desktop.require_confirmation {
                let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
                if stream_ui_tx
                    .try_send(UiEvent::ScreenSharingPrompt {
                        connection_id: request.connection_id.clone(),
                        display: None,
                        system_audio: false,
                        sender_device_id: sender_device_id.clone(),
                        decision_tx,
                    })
                    .is_err()
                {
                    tracing::error!(
                        connection_id = %request.connection_id,
                        "screen sharing approval could not be presented; refusing stream"
                    );
                    continue;
                }
                let decision = await_local_binary_approval(
                    decision_rx,
                    Some(&mut stream_shutdown),
                    &stream_runtime_settings,
                    tokio::time::Instant::now() + INBOUND_APPROVAL_DEADLINE,
                )
                .await;
                let _ = stream_ui_tx.try_send(UiEvent::ScreenSharingDismissed {
                    connection_id: request.connection_id.clone(),
                });
                match decision {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::info!(
                            connection_id = %request.connection_id,
                            "screen sharing request was declined"
                        );
                        continue;
                    }
                    Err(error) if *stream_shutdown.borrow() => {
                        tracing::info!(
                            connection_id = %request.connection_id,
                            %error,
                            "screen sharing approval was cancelled by service shutdown"
                        );
                        break;
                    }
                    Err(error) => {
                        tracing::error!(
                            connection_id = %request.connection_id,
                            %error,
                            "screen sharing approval was invalidated; refusing stream"
                        );
                        continue;
                    }
                }
            }

            let authority_still_matches =
                match trusted_screen_share_peer_id(stream_manager.as_ref(), &request.connection_id)
                    .await
                {
                    Ok(Some(current_device_id)) => current_device_id == sender_device_id,
                    Ok(None) => false,
                    Err(error) => {
                        tracing::error!(
                            connection_id = %request.connection_id,
                            error = %error,
                            "screen sharing authority revalidation failed closed"
                        );
                        false
                    }
                };
            if !authority_still_matches {
                tracing::warn!(
                    connection_id = %request.connection_id,
                    "screen sharing authority changed while approval was pending"
                );
                continue;
            }
            if let Err(error) = stream_runtime_settings.require_current() {
                tracing::error!(
                    connection_id = %request.connection_id,
                    %error,
                    "screen sharing settings became invalid before stream activation"
                );
                continue;
            }
            if let Some(active_connection_id) = active_connection_id.as_ref() {
                tracing::warn!(
                    requested_connection_id = %request.connection_id,
                    %active_connection_id,
                    "refusing a concurrent local screen sender"
                );
                continue;
            }

            let connection_id = request.connection_id.clone();
            let p2p = Arc::clone(&stream_manager);
            let remote = Arc::clone(&stream_remote);
            let dashboard_tx = stream_dashboard_tx.clone();
            let sender_shutdown = stream_shutdown.clone();
            let (policy_shutdown_tx, policy_shutdown) = tokio::sync::watch::channel(false);
            active_connection_id = Some(connection_id.clone());
            active_stream_cancel = Some(policy_shutdown_tx);
            active_streams.spawn(async move {
                let _ =
                    dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                        message: "Streaming active".to_string(),
                        phase: ConnectionPhase::Connected,
                        connection_id: Some(connection_id.clone()),
                        peer_id: None,
                        peer_name: None,
                        streaming: Some(StreamingStatus {
                            active: true,
                            message: Some("Streaming".to_string()),
                        }),
                    }));
                let result = stream_ultrastream_for_connection(
                    connection_id.clone(),
                    p2p,
                    remote,
                    sender_shutdown,
                    policy_shutdown,
                )
                .await;
                (connection_id, result)
            });
        }
        request_active_screen_stream_stop(&mut active_stream_cancel);
        let graceful_shutdown = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(result) = active_streams.join_next().await {
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    tracing::error!(%error, "UltraStream sender shutdown failed");
                    failures.record(format!("UltraStream sender shutdown failed: {error}"));
                }
            }
        })
        .await;
        if graceful_shutdown.is_err() {
            tracing::error!("UltraStream sender ignored graceful shutdown for five seconds");
            failures.record(
                "UltraStream sender ignored graceful shutdown for five seconds".to_string(),
            );
            active_streams.abort_all();
            while let Some(result) = active_streams.join_next().await {
                if let Err(error) = result
                    && !error.is_cancelled()
                {
                    tracing::error!(%error, "UltraStream sender abort failed");
                    failures.record(format!("UltraStream sender abort failed: {error}"));
                }
            }
        }
        failures.into_result("screen-stream supervisor failed")
    });

    let p2p_runtime_ready = match p2p_manager.start() {
        Ok(()) => true,
        Err(error) => {
            tracing::error!(error = %error, "Failed to start P2P manager");
            false
        }
    };

    let device_id = identity.device_id().to_string();
    let device_name = effective_device_name(&settings);
    let device_capabilities = supported_advertised_capabilities(&settings.device.capabilities);
    let fingerprint = identity_fingerprint;

    // Initialize discovery
    let discovery_config = discovery_config_from_settings(&settings);
    let mut discovery = DeviceDiscoveryManager::with_config(
        device_id.clone(),
        device_name,
        fingerprint.clone(),
        discovery_config,
    );
    if let Err(error) = discovery.set_capabilities(device_capabilities) {
        let error = format!("failed to initialize discovery capabilities: {error}");
        tracing::error!(%error);
        initial_service_failures.record(error);
    }

    let devices_cache = Arc::new(RwLock::new(HashMap::<String, DiscoveredDevice>::new()));

    // Set up discovery callbacks
    let devices_snapshot_tx_discovered = devices_snapshot_tx.clone();
    let devices_cache_discovered = Arc::clone(&devices_cache);
    discovery.on_device_discovered(move |device| {
        info!("Device discovered: {}", device.name);
        let mut cache = match devices_cache_discovered.write() {
            Ok(cache) => cache,
            Err(_) => {
                tracing::error!("discovery device cache lock was poisoned; dropping update");
                return;
            }
        };
        cache.insert(device.device_id.clone(), device.clone());
        let devices = cache.values().cloned().collect();
        devices_snapshot_tx_discovered.send_replace(devices);
    });

    let devices_snapshot_tx_removed = devices_snapshot_tx;
    let devices_cache_removed = Arc::clone(&devices_cache);
    discovery.on_device_removed(move |device_id| {
        info!("Device removed: {}", device_id);
        let mut cache = match devices_cache_removed.write() {
            Ok(cache) => cache,
            Err(_) => {
                tracing::error!("discovery device cache lock was poisoned; dropping removal");
                return;
            }
        };
        cache.remove(device_id);
        let devices = cache.values().cloned().collect();
        devices_snapshot_tx_removed.send_replace(devices);
    });

    // Start discovery only after the advertised TCP control endpoint is known to be bound.
    let scan_epoch = std::time::Instant::now();
    discovery
        .set_browsing(
            settings.network.scan_at_start
                && (settings.network.scan_when_hidden || *scan_visibility.borrow()),
        )
        .map_err(|e| e.to_string())?;
    let expected_discovery_control_port = tcp_control_port.filter(|_| p2p_runtime_ready);
    if let Some(control_port) = expected_discovery_control_port {
        if let Err(error) = discovery.start(control_port) {
            let error = format!("failed to start discovery: {error}");
            tracing::error!(%error);
            initial_service_failures.record(error);
        } else {
            info!("Discovery started on bound control port {}", control_port);
            let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                message: "Scanning via mDNS...".to_string(),
                phase: ConnectionPhase::Discovering,
                connection_id: None,
                peer_id: None,
                peer_name: None,
                streaming: None,
            }));
        }
    } else {
        tracing::error!("Discovery advertisement disabled because a control listener is not ready");
    }

    let mut applied_discovery_enabled = discovery.is_browsing();
    let _ = dashboard_tx.try_send(DashboardUiEvent::DiscoveryState {
        enabled: applied_discovery_enabled,
    });
    let discovery = Arc::new(tokio::sync::Mutex::new(discovery));
    let remote_updates = Arc::clone(&remote_manager);
    let discovery_updates = Arc::clone(&discovery);
    let transfer_engine_updates = Arc::clone(&transfer_engine);
    let transfer_keys_updates = Arc::clone(&transfer_keys);

    let managed_server_owners = Arc::new(tokio::sync::Mutex::new(ManagedServerOwners {
        remote_control: if settings.network.enable_remote_control_server {
            Some(spawn_mac_remote_control_server(
                mac_remote_server_config_from_settings(&settings),
            ))
        } else {
            tracing::info!("Remote control server disabled in settings");
            None
        },
        vnc: if settings.network.enable_vnc_server {
            Some(spawn_vnc_server(vnc_server_config_from_settings(&settings)))
        } else {
            tracing::info!("VNC server disabled in settings");
            None
        },
        transfer: if settings.network.enable_transfer_server {
            Some(spawn_transfer_server(
                transfer_server_config_from_settings(
                    &settings,
                    Some(incoming_prompt_config.clone()),
                ),
                Arc::clone(&transfer_engine),
                Arc::clone(&transfer_keys),
            ))
        } else {
            tracing::info!("File transfer server disabled in settings");
            None
        },
    }));

    let mut settings_shutdown = services_shutdown.clone();
    let settings_runtime_state = runtime_settings.clone();
    let managed_server_owners_for_settings = Arc::clone(&managed_server_owners);
    let tcp_decoders_for_settings = Arc::clone(&tcp_decoder_workers);
    let tcp_lifecycles_for_settings = Arc::clone(&tcp_connection_lifecycles);
    let initial_qperiapt_beta = settings.security.prefer_qperiapt_beta;
    let qperiapt_environment_requested = qperiapt_is_environment_requested();
    let settings_task = tokio::spawn(async move {
        let mut managed_servers = managed_server_owners_for_settings.lock_owned().await;
        let ManagedServerOwners {
            remote_control: remote_control_handle,
            vnc: vnc_handle,
            transfer: transfer_handle,
        } = &mut *managed_servers;
        let mut failures = initial_service_failures;
        let mut discovery_retry = RetryGate::new();
        let mut applied_autostart = initial_autostart_applied;
        let mut autostart_retry = RetryGate::new();
        let mut applied_remote_server_config = remote_control_handle
            .as_ref()
            .map(|_| mac_remote_server_config_from_settings(&settings));
        let mut applied_vnc_server_config = vnc_handle
            .as_ref()
            .map(|_| vnc_server_config_from_settings(&settings));
        let mut applied_transfer_server_config = transfer_handle.as_ref().map(|_| {
            (
                settings.network.transfer_port,
                settings.transfer.save_location.clone(),
            )
        });
        let mut remote_server_retry = RetryGate::new();
        let mut vnc_server_retry = RetryGate::new();
        let mut transfer_server_retry = RetryGate::new();
        let mut last_quic_port = settings.network.quic_port;
        let mut last_encoder_config = encoder_config_from_settings(&settings);
        let mut last_capture_config = capture_config_from_settings(&settings);
        let mut last_transfer_config = transfer_config_from_settings(&settings);
        let mut poll = tokio::time::interval(std::time::Duration::from_secs(3));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        poll.tick().await;

        loop {
            tokio::select! {
                _ = wait_for_service_shutdown(&mut settings_shutdown) => break,
                _ = poll.tick() => {}
            }
            let settings = match AppSettings::try_load() {
                Ok(mut settings) => {
                    apply_qperiapt_launch_mode(&mut settings, qperiapt_environment_requested);
                    if settings.security.prefer_qperiapt_beta != initial_qperiapt_beta {
                        let reason = std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "changing Q-Periapt beta preference requires an application restart so runtime admission and identity key material remain one atomic snapshot",
                        );
                        security_policy_updates.publish_invalid();
                        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                        transfer_keys_updates.configure_audio_files(None);
                        applied_classic.0 = false;
                        transfer_keys_updates.configure_classic_receiver(
                            false,
                            transfer_engine_updates.clone(),
                            incoming_prompt_config.clone(),
                            applied_classic.1.clone(),
                            checkpoint_dir.clone(),
                        );
                        match settings_runtime_state.publish_invalid(&reason) {
                            Ok(true) => tracing::error!(
                                %reason,
                                "settings reload rejected until application restart"
                            ),
                            Ok(false) => {}
                            Err(state_error) => {
                                tracing::error!(%state_error, "settings watcher state failed");
                                failures.record(format!(
                                    "settings watcher state failed: {state_error}"
                                ));
                                break;
                            }
                        }
                        continue;
                    }
                    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                    transfer_keys_updates.configure_audio_files(
                        settings.allows_file_transfers().then(|| {
                            (
                                transfer_engine_updates.clone(),
                                settings.transfer.local_policy(),
                            )
                        }),
                    );
                    security_policy_updates
                        .publish_valid(connection_security_policy_from_settings(&settings));
                    if let Err(error) = settings_runtime_state.publish_valid(settings.clone()) {
                        security_policy_updates.publish_invalid();
                        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                        transfer_keys_updates.configure_audio_files(None);
                        applied_classic.0 = false;
                        transfer_keys_updates.configure_classic_receiver(
                            false,
                            transfer_engine_updates.clone(),
                            incoming_prompt_config.clone(),
                            applied_classic.1.clone(),
                            checkpoint_dir.clone(),
                        );
                        tracing::error!(%error, "settings watcher could not publish a valid snapshot");
                        failures.record(format!(
                            "settings watcher could not publish a valid snapshot: {error}"
                        ));
                        break;
                    }
                    settings
                }
                Err(error) => {
                    security_policy_updates.publish_invalid();
                    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
                    transfer_keys_updates.configure_audio_files(None);
                    applied_classic.0 = false;
                    transfer_keys_updates.configure_classic_receiver(
                        false,
                        transfer_engine_updates.clone(),
                        incoming_prompt_config.clone(),
                        applied_classic.1.clone(),
                        checkpoint_dir.clone(),
                    );
                    match settings_runtime_state.publish_invalid(&error) {
                        Ok(true) => tracing::error!(
                            %error,
                            "settings reload failed; security-sensitive operations are disabled until a valid snapshot is loaded"
                        ),
                        Ok(false) => {}
                        Err(state_error) => {
                            tracing::error!(%state_error, "settings watcher state failed");
                            failures
                                .record(format!("settings watcher state failed: {state_error}"));
                            break;
                        }
                    }
                    match invalidate_tcp_remote_view_sessions(&tcp_lifecycles_for_settings) {
                        Ok(invalidated) if invalidated > 0 => tracing::warn!(
                            invalidated,
                            "disabled active TCP media sessions after settings became invalid"
                        ),
                        Ok(_) => {}
                        Err(state_error) => {
                            tracing::error!(
                                %state_error,
                                "TCP media policy invalidation failed closed"
                            );
                            failures.record(format!(
                                "TCP media policy invalidation failed: {state_error}"
                            ));
                        }
                    }
                    if let Err(shutdown_error) =
                        shutdown_tcp_decoder_workers(Arc::clone(&tcp_decoders_for_settings)).await
                    {
                        tracing::error!(
                            %shutdown_error,
                            "TCP decoder workers failed to stop after settings became invalid"
                        );
                        failures.record(format!(
                            "TCP decoder shutdown after invalid settings failed: {shutdown_error}"
                        ));
                    }
                    if remote_control_handle.is_some()
                        && let Err(shutdown_error) = stop_server_task(
                            remote_control_handle,
                            "remote-control listener after invalid settings",
                        )
                        .await
                    {
                        tracing::error!(
                            %shutdown_error,
                            "remote-control listener failed to stop after settings became invalid"
                        );
                        failures.record(format!(
                            "remote-control listener failed to stop after settings became invalid: {shutdown_error}"
                        ));
                    }
                    if vnc_handle.is_some()
                        && let Err(shutdown_error) =
                            stop_server_task(vnc_handle, "VNC server after invalid settings").await
                    {
                        tracing::error!(%shutdown_error);
                        failures.record(shutdown_error);
                    }
                    if transfer_handle.is_some()
                        && let Err(shutdown_error) = stop_server_task(
                            transfer_handle,
                            "file transfer server after invalid settings",
                        )
                        .await
                    {
                        tracing::error!(%shutdown_error);
                        failures.record(shutdown_error);
                    }
                    // The first subsequent valid snapshot must recreate every enabled
                    // listener; only a live owner may populate an applied configuration.
                    if remote_control_handle.is_none() {
                        applied_remote_server_config = None;
                    }
                    if vnc_handle.is_none() {
                        applied_vnc_server_config = None;
                    }
                    if transfer_handle.is_none() {
                        applied_transfer_server_config = None;
                    }
                    continue;
                }
            };
            let name = effective_device_name(&settings);
            let caps = supported_advertised_capabilities(&settings.device.capabilities);
            let desired_remote_server_config = mac_remote_server_config_from_settings(&settings);
            let desired_vnc_server_config = vnc_server_config_from_settings(&settings);
            let desired_transfer_server_config = (
                settings.network.transfer_port,
                settings.transfer.save_location.clone(),
            );

            if remote_control_handle
                .as_ref()
                .is_some_and(ManagedServerTask::is_finished)
            {
                let error = match stop_server_task(remote_control_handle, "remote-control listener")
                    .await
                {
                    Ok(()) => "listener stopped unexpectedly".to_string(),
                    Err(error) => error,
                };
                report_runtime_service_failure(
                    &mut failures,
                    &dashboard_tx,
                    "remote-control listener",
                    error,
                );
                remote_server_retry.record_failure(desired_remote_server_config.clone());
                if remote_control_handle.is_none() {
                    applied_remote_server_config = None;
                }
            }
            if vnc_handle
                .as_ref()
                .is_some_and(ManagedServerTask::is_finished)
            {
                let error = match stop_server_task(vnc_handle, "VNC server").await {
                    Ok(()) => "server stopped unexpectedly".to_string(),
                    Err(error) => error,
                };
                report_runtime_service_failure(&mut failures, &dashboard_tx, "VNC server", error);
                vnc_server_retry.record_failure(desired_vnc_server_config.clone());
                if vnc_handle.is_none() {
                    applied_vnc_server_config = None;
                }
            }
            if transfer_handle
                .as_ref()
                .is_some_and(ManagedServerTask::is_finished)
            {
                let error = match stop_server_task(transfer_handle, "file transfer server").await {
                    Ok(()) => "server stopped unexpectedly".to_string(),
                    Err(error) => error,
                };
                report_runtime_service_failure(
                    &mut failures,
                    &dashboard_tx,
                    "file transfer server",
                    error,
                );
                transfer_server_retry.record_failure(desired_transfer_server_config.clone());
                if transfer_handle.is_none() {
                    applied_transfer_server_config = None;
                }
            }

            let discovery_config = discovery_config_from_settings(&settings);
            let browse = (settings.network.scan_when_hidden || *scan_visibility.borrow())
                && browse_window_is_open(
                    &settings.network,
                    scan_epoch,
                    *scan_requests.borrow(),
                    std::time::Instant::now(),
                );
            // Use the live listener's identity, not an editable display field.
            // An authority change also invalidates the previous retry target.
            let fingerprint =
                identity.discovery_fingerprint(connection_security_policy_from_settings(&settings));
            let desired_discovery_state = (
                name.clone(),
                caps.clone(),
                discovery_config.clone(),
                browse,
                fingerprint.clone(),
            );
            if discovery_retry.can_attempt(&desired_discovery_state) {
                let (result, enabled) = {
                    let mut discovery = discovery_updates.lock().await;
                    let result = fingerprint
                        .as_deref()
                        .ok_or_else(|| {
                            "local identity has no discovery signing key for this policy"
                                .to_string()
                        })
                        .and_then(|fp| {
                            reconcile_discovery_settings(
                                &mut discovery,
                                &name,
                                fp,
                                &caps,
                                &discovery_config,
                                expected_discovery_control_port,
                            )
                        });
                    let result = result.and_then(|()| {
                        discovery
                            .set_browsing(browse)
                            .map_err(|error| error.to_string())
                    });
                    (result, discovery.is_browsing())
                };
                match result {
                    Ok(()) => {
                        discovery_retry.clear();
                        if enabled != applied_discovery_enabled {
                            applied_discovery_enabled = enabled;
                            let _ =
                                dashboard_tx.try_send(DashboardUiEvent::DiscoveryState { enabled });
                        }
                    }
                    Err(error) => {
                        tracing::error!(%error, "discovery settings were not applied");
                        failures.record(error.clone());
                        discovery_retry.record_failure(desired_discovery_state);
                        let _ = dashboard_tx.try_send(DashboardUiEvent::ConnectionStatus(
                            ConnectionUpdate {
                                message: format!("Discovery configuration failed: {error}"),
                                phase: ConnectionPhase::Failed,
                                connection_id: None,
                                peer_id: None,
                                peer_name: None,
                                streaming: None,
                            },
                        ));
                    }
                }
            }

            let desired_autostart = settings.device.start_on_login;
            if applied_autostart != Some(desired_autostart)
                && autostart_retry.can_attempt(&desired_autostart)
            {
                match autostart_linux::set_autostart_enabled(desired_autostart) {
                    Ok(()) => {
                        applied_autostart = Some(desired_autostart);
                        autostart_retry.clear();
                    }
                    Err(error) => {
                        let error = format!("failed to update autostart setting: {error}");
                        report_runtime_service_failure(
                            &mut failures,
                            &dashboard_tx,
                            "autostart",
                            error,
                        );
                        autostart_retry.record_failure(desired_autostart);
                    }
                }
            }

            let desired_tray_visible = settings.device.show_tray_icon;
            if *tray_visibility_tx.borrow() != desired_tray_visible {
                tray_visibility_tx.send_replace(desired_tray_visible);
            }

            if settings.network.enable_remote_control_server {
                let needs_restart = remote_control_handle.is_none()
                    || applied_remote_server_config.as_ref() != Some(&desired_remote_server_config);
                if needs_restart && remote_server_retry.can_attempt(&desired_remote_server_config) {
                    let stop_result = if remote_control_handle.is_some() {
                        stop_server_task(remote_control_handle, "remote-control listener").await
                    } else {
                        Ok(())
                    };
                    let can_start = match stop_result {
                        Ok(()) => true,
                        Err(error) => {
                            report_runtime_service_failure(
                                &mut failures,
                                &dashboard_tx,
                                "remote-control listener",
                                format!("failed while applying settings: {error}"),
                            );
                            remote_control_handle.is_none()
                        }
                    };
                    if can_start {
                        *remote_control_handle = Some(spawn_mac_remote_control_server(
                            desired_remote_server_config.clone(),
                        ));
                        applied_remote_server_config = Some(desired_remote_server_config);
                        remote_server_retry.clear();
                    } else {
                        remote_server_retry.record_failure(desired_remote_server_config.clone());
                    }
                }
            } else {
                remote_server_retry.clear();
                if remote_control_handle.is_some()
                    && let Err(error) =
                        stop_server_task(remote_control_handle, "remote-control listener").await
                {
                    report_runtime_service_failure(
                        &mut failures,
                        &dashboard_tx,
                        "remote-control listener",
                        format!("failed while disabling the service: {error}"),
                    );
                }
                if remote_control_handle.is_none() {
                    applied_remote_server_config = None;
                }
            }

            if settings.network.enable_vnc_server {
                let needs_restart = vnc_handle.is_none()
                    || applied_vnc_server_config.as_ref() != Some(&desired_vnc_server_config);
                if needs_restart && vnc_server_retry.can_attempt(&desired_vnc_server_config) {
                    let stop_result = if vnc_handle.is_some() {
                        stop_server_task(vnc_handle, "VNC server").await
                    } else {
                        Ok(())
                    };
                    let can_start = match stop_result {
                        Ok(()) => true,
                        Err(error) => {
                            report_runtime_service_failure(
                                &mut failures,
                                &dashboard_tx,
                                "VNC server",
                                format!("failed while applying settings: {error}"),
                            );
                            vnc_handle.is_none()
                        }
                    };
                    if can_start {
                        *vnc_handle = Some(spawn_vnc_server(desired_vnc_server_config.clone()));
                        applied_vnc_server_config = Some(desired_vnc_server_config);
                        vnc_server_retry.clear();
                    } else {
                        vnc_server_retry.record_failure(desired_vnc_server_config.clone());
                    }
                }
            } else {
                vnc_server_retry.clear();
                if vnc_handle.is_some()
                    && let Err(error) = stop_server_task(vnc_handle, "VNC server").await
                {
                    report_runtime_service_failure(
                        &mut failures,
                        &dashboard_tx,
                        "VNC server",
                        format!("failed while disabling the service: {error}"),
                    );
                }
                if vnc_handle.is_none() {
                    applied_vnc_server_config = None;
                }
            }

            if settings.network.enable_transfer_server {
                let needs_restart = transfer_handle.is_none()
                    || applied_transfer_server_config.as_ref()
                        != Some(&desired_transfer_server_config);
                if needs_restart
                    && transfer_server_retry.can_attempt(&desired_transfer_server_config)
                {
                    let stop_result = if transfer_handle.is_some() {
                        stop_server_task(transfer_handle, "file transfer server").await
                    } else {
                        Ok(())
                    };
                    let can_start = match stop_result {
                        Ok(()) => true,
                        Err(error) => {
                            report_runtime_service_failure(
                                &mut failures,
                                &dashboard_tx,
                                "file transfer server",
                                format!("failed while applying settings: {error}"),
                            );
                            transfer_handle.is_none()
                        }
                    };
                    if can_start {
                        *transfer_handle = Some(spawn_transfer_server(
                            transfer_server_config_from_settings(
                                &settings,
                                Some(incoming_prompt_config.clone()),
                            ),
                            Arc::clone(&transfer_engine_updates),
                            Arc::clone(&transfer_keys_updates),
                        ));
                        applied_transfer_server_config = Some(desired_transfer_server_config);
                        transfer_server_retry.clear();
                    } else {
                        transfer_server_retry
                            .record_failure(desired_transfer_server_config.clone());
                    }
                }
            } else {
                transfer_server_retry.clear();
                if transfer_handle.is_some()
                    && let Err(error) =
                        stop_server_task(transfer_handle, "file transfer server").await
                {
                    report_runtime_service_failure(
                        &mut failures,
                        &dashboard_tx,
                        "file transfer server",
                        format!("failed while disabling the service: {error}"),
                    );
                }
                if transfer_handle.is_none() {
                    applied_transfer_server_config = None;
                }
            }

            let desired_classic = classic_policy(&settings);
            if desired_classic != applied_classic {
                transfer_keys_updates.configure_classic_receiver(
                    desired_classic.0,
                    transfer_engine_updates.clone(),
                    incoming_prompt_config.clone(),
                    desired_classic.1.clone(),
                    checkpoint_dir.clone(),
                );
                applied_classic = desired_classic;
            }
            let transfer_config = transfer_config_from_settings(&settings);
            if transfer_config != last_transfer_config {
                transfer_engine_updates.set_config(transfer_config.clone());
                last_transfer_config = transfer_config;
            }

            let encoder_config = encoder_config_from_settings(&settings);
            let capture_config = capture_config_from_settings(&settings);
            if encoder_config != last_encoder_config || capture_config != last_capture_config {
                remote_updates
                    .update_streaming_config(encoder_config.clone(), capture_config.clone())
                    .await;
                last_encoder_config = encoder_config;
                last_capture_config = capture_config;
            }

            if settings.network.quic_port != last_quic_port {
                tracing::info!("QUIC port change will apply after restart");
                last_quic_port = settings.network.quic_port;
            }
        }
        if remote_control_handle.is_some()
            && let Err(error) = stop_server_task(
                remote_control_handle,
                "remote-control listener during final shutdown",
            )
            .await
        {
            tracing::error!(%error);
            failures.record(format!(
                "remote-control listener failed during final shutdown: {error}"
            ));
        }
        if vnc_handle.is_some()
            && let Err(error) = stop_server_task(vnc_handle, "VNC server").await
        {
            tracing::error!(%error);
            failures.record(error);
        }
        if transfer_handle.is_some()
            && let Err(error) = stop_server_task(transfer_handle, "file transfer server").await
        {
            tracing::error!(%error);
            failures.record(error);
        }
        failures.into_result("settings supervisor failed")
    });

    if tcp_control_port.is_some() && p2p_runtime_ready {
        info!("LAN networking initialized");
    } else {
        tracing::error!("Services initialized without LAN discovery readiness");
    }

    wait_for_service_shutdown(&mut services_shutdown).await;
    info!("Stopping application services...");

    let shutdown_deadline = tokio::time::Instant::now() + SERVICE_SUPERVISOR_SHUTDOWN_TIMEOUT;
    let mut shutdown_failures = FailureSummary::default();
    let mut owner_cleanup_tasks = tokio::task::JoinSet::new();
    if let Some(listener) = tcp_control_listener {
        owner_cleanup_tasks.spawn(async move {
            (
                "TCP listener".to_string(),
                listener.shutdown().await.map_err(|error| error.to_string()),
            )
        });
    }

    let tcp_handles = match active_tcp_connections.lock() {
        Ok(mut handles) => handles
            .drain()
            .map(|(_, handle)| handle)
            .collect::<Vec<_>>(),
        Err(poisoned) => {
            let error = "active TCP connection registry was poisoned during shutdown; exact owners were recovered".to_string();
            tracing::error!(%error);
            shutdown_failures.record(error);
            poisoned
                .into_inner()
                .drain()
                .map(|(_, handle)| handle)
                .collect::<Vec<_>>()
        }
    };
    for handle in tcp_handles {
        owner_cleanup_tasks.spawn(async move {
            let name = format!("TCP connection {}", handle.connection_id);
            let result = handle.close().await.map_err(|error| error.to_string());
            (name, result)
        });
    }
    owner_cleanup_tasks.spawn(async move {
        (
            "TCP decoder workers".to_string(),
            shutdown_tcp_decoder_workers(tcp_decoder_workers).await,
        )
    });
    if p2p_runtime_ready {
        let p2p_manager = Arc::clone(&p2p_manager);
        owner_cleanup_tasks.spawn(async move {
            (
                "QUIC manager".to_string(),
                p2p_manager
                    .shutdown()
                    .await
                    .map_err(|error| error.to_string()),
            )
        });
    }

    let service_tasks = [
        (stream_task, "screen-stream supervisor"),
        (webrtc_supervisor_task, "WebRTC session supervisor"),
        (settings_task, "settings supervisor"),
        (tray_owner_task, "system tray supervisor"),
        (incoming_prompt_task, "incoming-transfer prompt bridge"),
        (
            incoming_completed_task,
            "incoming-transfer completion bridge",
        ),
    ];
    shutdown_failures.merge(join_service_tasks_until(service_tasks, shutdown_deadline).await);

    let residual_managed_servers = {
        let mut owners = managed_server_owners.lock().await;
        [
            ("remote-control listener", owners.remote_control.take()),
            ("VNC server", owners.vnc.take()),
            ("file transfer server", owners.transfer.take()),
        ]
    };
    for (_, owner) in &residual_managed_servers {
        if let Some(owner) = owner {
            owner.shutdown_tx.send_replace(true);
        }
    }
    for (name, owner) in residual_managed_servers {
        if let Some(owner) = owner
            && let Err(error) =
                join_managed_server_owner_until(owner, name, shutdown_deadline).await
        {
            tracing::error!(%error);
            shutdown_failures.record(error);
        }
    }

    match Arc::try_unwrap(discovery) {
        Ok(discovery) => {
            let mut discovery = discovery.into_inner();
            let discovery_deadline = shutdown_deadline.into_std();
            owner_cleanup_tasks.spawn_blocking(move || {
                (
                    "device discovery".to_string(),
                    discovery
                        .stop_until(discovery_deadline)
                        .map_err(|error| error.to_string()),
                )
            });
        }
        Err(discovery) => {
            let owners = Arc::strong_count(&discovery);
            drop(discovery);
            owner_cleanup_tasks.spawn(async move {
                (
                    "device discovery".to_string(),
                    Err(format!(
                        "discovery shutdown owner leaked across {owners} references"
                    )),
                )
            });
        }
    }

    shutdown_failures
        .merge(drain_owner_cleanup_tasks_until(&mut owner_cleanup_tasks, shutdown_deadline).await);
    drop(remote_manager);
    drop(transfer_engine);
    drop(transfer_keys);
    let result = shutdown_failures.into_result("application service cleanup failed");
    if result.is_ok() {
        info!("Application services stopped");
    }
    result
}

#[cfg(all(test, feature = "webrtc"))]
mod webrtc_security_tests {
    use super::*;
    use skybridge_core::p2p::{CryptoTier, PqcSuitePreference};

    #[test]
    fn pending_file_review_waits_for_existing_prompt_and_selects_the_oldest_live_item() {
        let first = "first".to_string();
        let second = "second".to_string();
        let now = std::time::Instant::now();
        let choices = [
            (&second, now + std::time::Duration::from_secs(1)),
            (&first, now),
        ];
        assert!(
            next_waiting_review(
                choices.into_iter(),
                &ActivePrompt::PeerTrustReview {
                    prompt_id: "other".into()
                }
            )
            .is_none()
        );
        assert_eq!(
            next_waiting_review(choices.into_iter(), &ActivePrompt::Hidden),
            Some(first.clone())
        );
        assert_eq!(
            next_waiting_review(
                choices.into_iter().filter(|(id, _)| *id != &first),
                &ActivePrompt::Hidden
            ),
            Some(second)
        );
    }

    #[test]
    fn pending_peer_trust_reviews_preserve_active_prompt_and_fifo_without_approving() {
        let now = std::time::Instant::now();
        let mut pending = HashMap::new();
        let mut replies = Vec::new();
        for (id, delay) in [("later", 1), ("first", 0)] {
            let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
            replies.push(decision_rx);
            pending.insert(
                id.to_string(),
                PendingPeerTrust {
                    received_at: now + std::time::Duration::from_secs(delay),
                    transport: "WebRTC",
                    device_id: id.into(),
                    fingerprint: "test fingerprint".into(),
                    verification_code: "123456".into(),
                    remember: None,
                    decision_tx,
                    notification_id: id.into(),
                },
            );
        }
        assert_eq!(
            next_peer_trust_prompt(&pending, &ActivePrompt::Hidden).as_deref(),
            Some("first")
        );
        assert!(
            next_peer_trust_prompt(
                &pending,
                &ActivePrompt::IncomingReview {
                    prompt_id: "file-review".into(),
                }
            )
            .is_none()
        );
        assert!(
            next_peer_trust_prompt(
                &pending,
                &ActivePrompt::PeerTrustReview {
                    prompt_id: "first".into(),
                }
            )
            .is_none()
        );
        for reply in &mut replies {
            assert!(matches!(
                reply.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ));
        }
        // Expired or disconnected requests are removed by their exact owner.
        // They cannot reappear when the visible prompt closes.
        pending.remove("first");
        assert_eq!(
            next_peer_trust_prompt(&pending, &ActivePrompt::Hidden).as_deref(),
            Some("later")
        );
        pending.clear();
        assert!(next_peer_trust_prompt(&pending, &ActivePrompt::Hidden).is_none());
    }

    #[test]
    fn public_notice_metadata_and_signaling_credentials_share_one_account_snapshot() {
        use skybridge_core::auth::{NebulaId, SessionToken, UserProfile};
        let nebula = NebulaId::new(42, 2026);
        let mut profile = UserProfile {
            user_id: "profile-owner".into(),
            nebula_id: Some(nebula.clone()),
            display_name: Some("Visible name".into()),
            email: Some("private@example.test".into()),
            phone: Some("private-phone".into()),
            avatar_url: None,
            created_at: time::UtcDateTime::now(),
            last_login: None,
        };
        let token = SessionToken::new(
            "test-only-access-token".into(),
            None,
            "Bearer".into(),
            time::UtcDateTime::now() + time::SignedDuration::hours(1),
        );
        let session = AuthSession::new(NebulaId::new(43, 2026), profile.clone(), token.clone());
        let snapshot = LocalSignalingAuthentication::from_session(Some(&session)).unwrap();
        assert_eq!(
            snapshot.bearer_token.as_deref(),
            Some("test-only-access-token")
        );
        assert_eq!(snapshot.tenant_id.as_deref(), Some("profile-owner"));
        assert_eq!(
            snapshot.presentation.account_display_name.as_deref(),
            Some("Visible name")
        );
        assert_eq!(
            snapshot.presentation.nebula_id.as_deref(),
            Some(nebula.formatted.as_str())
        );
        profile.display_name = None;
        let missing = LocalSignalingAuthentication::from_session(Some(&AuthSession::new(
            NebulaId::new(44, 2026),
            profile.clone(),
            token.clone(),
        )))
        .unwrap();
        assert!(
            missing.presentation.account_display_name.is_none(),
            "An email is not a consent display-name fallback"
        );
        profile.display_name = Some("invalid\nlabel".into());
        assert!(
            LocalSignalingAuthentication::from_session(Some(&AuthSession::new(
                NebulaId::new(45, 2026),
                profile,
                token
            )))
            .is_err()
        );
        let anonymous = LocalSignalingAuthentication::from_session(None).unwrap();
        assert!(anonymous.bearer_token.is_none());
        assert!(anonymous.tenant_id.is_none());
        assert!(anonymous.presentation.account_display_name.is_none());
        assert!(anonymous.presentation.nebula_id.is_none());
    }

    #[test]
    fn restarting_a_viewer_cannot_present_frames_queued_by_its_previous_stream() {
        let mut settings = AppSettings::default();
        if !settings
            .device
            .capabilities
            .contains(&DeviceCapability::RemoteDesktopView)
        {
            settings
                .device
                .capabilities
                .push(DeviceCapability::RemoteDesktopView);
        }
        let session_closed = Arc::new(AtomicBool::new(false));
        let old_stream_closed = Arc::new(AtomicBool::new(false));
        let new_stream_closed = Arc::new(AtomicBool::new(false));
        let approval = Arc::new(tokio::sync::Mutex::new(SessionPermissionApproval::Approved));
        let (_terminal_tx, terminal) = tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        let owner = |stream: &Arc<AtomicBool>| RemoteFrameOwner::WebRtc {
            closed: Arc::downgrade(&session_closed),
            stream_closed: Arc::downgrade(stream),
            approval: Arc::downgrade(&approval),
            confirmation_required_at_admission: true,
            terminal: terminal.clone(),
        };
        let queued_old_frame = owner(&old_stream_closed);
        assert!(queued_old_frame.can_present(&settings).unwrap());
        old_stream_closed.store(true, Ordering::Release);
        let current_frame = owner(&new_stream_closed);
        assert!(!session_closed.load(Ordering::Acquire));
        assert!(current_frame.can_present(&settings).unwrap());
        assert!(!queued_old_frame.can_present(&settings).unwrap());
        drop(old_stream_closed);
        assert!(!queued_old_frame.can_present(&settings).unwrap());
        drop(new_stream_closed);
        assert!(!current_frame.can_present(&settings).unwrap());
    }

    #[test]
    fn queued_frames_cannot_outlive_media_authority_or_policy() {
        let mut settings = AppSettings::default();
        if !settings
            .device
            .capabilities
            .contains(&DeviceCapability::RemoteDesktopView)
        {
            settings
                .device
                .capabilities
                .push(DeviceCapability::RemoteDesktopView);
        }
        let tcp = Arc::new(TcpConnectionLifecycle::new("test".into()));
        let owner = RemoteFrameOwner::Tcp(Arc::downgrade(&tcp));
        assert!(!owner.can_present(&settings).unwrap());
        {
            let mut media = tcp.media.lock().unwrap();
            media.approval = TcpRemoteViewApproval::Approved;
            media.decoder_active = true;
        }
        assert!(owner.can_present(&settings).unwrap());
        assert!(!tcp.revoke_remote_view_for_teardown());
        assert!(!owner.can_present(&settings).unwrap());
        drop(tcp);
        assert!(!owner.can_present(&settings).unwrap());

        let closed = Arc::new(AtomicBool::new(false));
        let (terminal_tx, terminal) = tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        let approval = Arc::new(tokio::sync::Mutex::new(SessionPermissionApproval::Approved));
        let rtc = RemoteFrameOwner::WebRtc {
            closed: Arc::downgrade(&closed),
            stream_closed: Arc::downgrade(&closed),
            approval: Arc::downgrade(&approval),
            confirmation_required_at_admission: true,
            terminal: terminal.clone(),
        };
        assert!(rtc.can_present(&settings).unwrap());
        {
            let _busy = approval.try_lock().unwrap();
            assert!(!rtc.can_present(&settings).unwrap());
        }
        *approval.try_lock().unwrap() = SessionPermissionApproval::Denied;
        assert!(!rtc.can_present(&settings).unwrap());
        *approval.try_lock().unwrap() = SessionPermissionApproval::Approved;
        closed.store(true, Ordering::Release);
        assert!(!rtc.can_present(&settings).unwrap());
        closed.store(false, Ordering::Release);
        settings.remote_desktop.require_confirmation = true;
        let admitted_without_confirmation = RemoteFrameOwner::WebRtc {
            closed: Arc::downgrade(&closed),
            stream_closed: Arc::downgrade(&closed),
            approval: Arc::downgrade(&approval),
            confirmation_required_at_admission: false,
            terminal: terminal.clone(),
        };
        assert!(
            !admitted_without_confirmation
                .can_present(&settings)
                .unwrap()
        );
        terminate_webrtc_router(&terminal_tx, WebRtcRouterTermination::PeerLeft);
        assert!(!closed.load(Ordering::Acquire));
        assert!(
            !rtc.can_present(&settings).unwrap(),
            "queued frames are revoked before cleanup sets closed"
        );
        settings
            .device
            .capabilities
            .retain(|c| *c != DeviceCapability::RemoteDesktopView);
        assert!(!rtc.can_present(&settings).unwrap());
    }

    #[test]
    fn app_media_and_file_debug_output_redacts_content_and_identifiers() {
        let pixels = b"app-private-remote-pixels".to_vec();
        let frame = RemoteDesktopBgraFrame {
            connection_id: "safe-local-connection-id".to_string(),
            width: 1,
            height: 1,
            bgra: pixels.clone(),
            owner: RemoteFrameOwner::Tcp(std::sync::Weak::new()),
        };
        let frame_debug = format!("{frame:?}");
        assert!(!frame_debug.contains(std::str::from_utf8(&pixels).unwrap()));
        assert!(frame_debug.contains(&format!("bgra_bytes: {}", pixels.len())));

        let binding = WebRtcFileMetadataBinding {
            owner_transcript: vec![8; 32],
            transfer_id: "private-transfer-id".to_string(),
            file_name: "private-file-name.txt".to_string(),
            file_size: 7,
            chunk_size: 7,
            total_chunks: 1,
            sender_device_id: "private-sender-id".to_string(),
            sender_device_name: Some("private-sender-name".to_string()),
        };
        let binding_debug = format!("{binding:?}");
        for sentinel in [
            "private-transfer-id",
            "private-file-name.txt",
            "private-sender-id",
            "private-sender-name",
        ] {
            assert!(!binding_debug.contains(sentinel));
        }

        let receipt = WebRtcTerminalFileReceipt {
            proof: None,
            owner_transcript: vec![8; 32],
            transfer_id: "private-receipt-id".to_string(),
            completion_received_bytes: 7,
            completion_sha256: [0x41; 32],
            committed_received_bytes: 7,
            committed_sha256: [0x41; 32],
        };
        let receipt_debug = format!("{receipt:?}");
        assert!(!receipt_debug.contains("private-receipt-id"));
        assert!(!receipt_debug.contains("65, 65"));
        assert!(receipt_debug.contains("digests_match: true"));
    }

    #[test]
    fn webrtc_terminal_event_is_sticky_against_late_progress() {
        let (dashboard_tx, dashboard_rx) = dashboard_ui_channel();
        let (router_tx, _router_rx) = tokio::sync::mpsc::channel(4);
        let (terminal_tx, terminal_rx) =
            tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        let adapter = WebRtcEventAdapter::new(
            "canonical-session-id".to_string(),
            "display-code".to_string(),
            None,
            dashboard_tx,
            router_tx,
            terminal_tx,
        );

        adapter.handle(CrossNetworkEvent::HandshakeEstablished {
            session_id: "canonical-session-id".to_string(),
            peer_device_id: Some("authenticated-peer-id".to_string()),
        });
        adapter.handle(CrossNetworkEvent::PeerLeft {
            session_id: "canonical-session-id".to_string(),
        });
        adapter.handle(CrossNetworkEvent::Status {
            session_id: "canonical-session-id".to_string(),
            message: "late progress".to_string(),
        });
        adapter.handle(CrossNetworkEvent::HandshakeEstablished {
            session_id: "canonical-session-id".to_string(),
            peer_device_id: Some("late-peer-id".to_string()),
        });

        let events = dashboard_rx.drain().expect("dashboard mailbox");
        let connection_updates: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                DashboardUiEvent::ConnectionStatus(update) => Some(update),
                _ => None,
            })
            .collect();
        assert_eq!(connection_updates.len(), 1);
        assert_eq!(connection_updates[0].phase, ConnectionPhase::Disconnected);
        let cause = terminal_rx.borrow().clone().expect("router must stop");
        assert_eq!(cause, WebRtcRouterTermination::PeerLeft);
        assert!(
            aggregate_webrtc_session_result(cause.clone().into_error(), Ok(()), Ok(()), Ok(()))
                .is_ok()
        );
        let error = aggregate_webrtc_session_result(
            cause.into_error(),
            Ok(()),
            Err("retained file handle".into()),
            Ok(()),
        )
        .expect_err("cleanup failure must remain visible");
        assert!(error.contains("retained file handle"));
        assert_eq!(
            connection_updates[0].connection_id.as_deref(),
            Some("canonical-session-id")
        );
        assert!(events.iter().any(|event| matches!(
            event,
            DashboardUiEvent::CrossNetworkRoomStatus { code, .. } if code == "display-code"
        )));
        assert!(!events.iter().any(|event| matches!(
            event,
            DashboardUiEvent::CrossNetworkRoomStatus { code, .. }
                if code == "canonical-session-id"
        )));
        assert!(terminal_rx.borrow().is_some());
    }

    #[test]
    fn webrtc_event_owner_mismatch_fails_only_the_canonical_session_key() {
        let (dashboard_tx, dashboard_rx) = dashboard_ui_channel();
        let (router_tx, _router_rx) = tokio::sync::mpsc::channel(4);
        let (terminal_tx, terminal_rx) =
            tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        let adapter = WebRtcEventAdapter::new(
            "canonical-session-id".to_string(),
            "display-code".to_string(),
            None,
            dashboard_tx,
            router_tx,
            terminal_tx,
        );

        adapter.handle(CrossNetworkEvent::TransportReady {
            session_id: "display-code-must-not-own-runtime-events".to_string(),
        });

        let events = dashboard_rx.drain().expect("dashboard mailbox");
        let update = events
            .iter()
            .find_map(|event| match event {
                DashboardUiEvent::ConnectionStatus(update) => Some(update),
                _ => None,
            })
            .expect("terminal connection update");
        assert_eq!(update.phase, ConnectionPhase::Failed);
        assert_eq!(
            update.connection_id.as_deref(),
            Some("canonical-session-id")
        );
        assert!(terminal_rx.borrow().is_some());
    }

    #[test]
    fn webrtc_room_status_keeps_the_single_authority_constraint_when_coalesced() {
        let (dashboard_tx, dashboard_rx) = dashboard_ui_channel();
        dashboard_tx
            .try_send(DashboardUiEvent::CrossNetworkRoomStatus {
                code: "display-code".to_string(),
                status: "single-authority constraint".to_string(),
            })
            .expect("initial constraint");
        let (router_tx, _router_rx) = tokio::sync::mpsc::channel(4);
        let (terminal_tx, _terminal_rx) =
            tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        let adapter = WebRtcEventAdapter::new(
            "canonical-session-id".to_string(),
            "display-code".to_string(),
            Some("single-authority constraint"),
            dashboard_tx,
            router_tx,
            terminal_tx,
        );

        adapter.handle(CrossNetworkEvent::Status {
            session_id: "canonical-session-id".to_string(),
            message: "WebRTC starting".to_string(),
        });

        let events = dashboard_rx.drain().expect("coalesced room status");
        assert!(matches!(
            events.as_slice(),
            [DashboardUiEvent::CrossNetworkRoomStatus { code, status }]
                if code == "display-code"
                    && status.contains("single-authority constraint")
                    && status.contains("WebRTC starting")
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn portal_validation_preserves_primary_and_cleanup_failures() {
        let error = merge_portal_validation_cleanup::<()>(
            Err("primary validation failed".to_string()),
            Err("capture stop failed".to_string()),
            Err("portal close failed".to_string()),
        )
        .expect_err("combined failure");
        assert!(error.contains("primary validation failed"));
        assert!(error.contains("capture cleanup failed: capture stop failed"));
        assert!(error.contains("portal cleanup failed: portal close failed"));

        assert_eq!(
            merge_portal_validation_cleanup(Ok(7_u8), Ok(()), Ok(())).unwrap(),
            7
        );
    }

    #[test]
    fn bounded_ui_sender_rejects_full_and_closed_queues() {
        let (sender, mut receiver) = bounded_ui_channel("test-bounded-ui", 1);
        assert!(sender.try_send(1_u8).is_ok());
        assert!(matches!(
            sender.try_send(2_u8),
            Err(tokio::sync::mpsc::error::TrySendError::Full(2))
        ));
        assert_eq!(receiver.try_recv(), Ok(1));
        drop(receiver);
        assert!(matches!(
            sender.try_send(3_u8),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(3))
        ));
    }

    fn dashboard_connection_update(
        connection_id: impl Into<String>,
        phase: ConnectionPhase,
    ) -> DashboardUiEvent {
        DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
            message: format!("{phase:?}"),
            phase,
            connection_id: Some(connection_id.into()),
            peer_id: None,
            peer_name: None,
            streaming: None,
        })
    }

    #[tokio::test]
    async fn dashboard_mailbox_coalesces_each_connection_to_its_latest_state() {
        let (sender, mut receiver) = dashboard_ui_channel();
        assert!(
            sender
                .try_send(dashboard_connection_update(
                    "connection-1",
                    ConnectionPhase::Connecting,
                ))
                .is_ok()
        );
        assert!(
            sender
                .try_send(dashboard_connection_update(
                    "connection-1",
                    ConnectionPhase::Failed,
                ))
                .is_ok()
        );

        let events = receiver.recv().await.expect("dashboard event batch");
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events.as_slice(),
            [DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                phase: ConnectionPhase::Failed,
                ..
            })]
        ));
    }

    #[test]
    fn dashboard_mailbox_enforces_its_unique_key_limit() {
        let (sender, _receiver) = dashboard_ui_channel();
        for index in 0..MAX_PENDING_DASHBOARD_EVENTS {
            assert!(
                sender
                    .try_send(dashboard_connection_update(
                        format!("connection-{index}"),
                        ConnectionPhase::Connecting,
                    ))
                    .is_ok()
            );
        }
        assert!(
            sender
                .try_send(dashboard_connection_update(
                    "one-too-many",
                    ConnectionPhase::Connecting,
                ))
                .is_err()
        );
    }

    #[test]
    fn dashboard_terminal_preempts_progress_for_an_already_visible_connection() {
        let (sender, receiver) = dashboard_ui_channel();
        assert!(
            sender
                .try_send(dashboard_connection_update(
                    "visible-connection",
                    ConnectionPhase::Connected,
                ))
                .is_ok()
        );
        let visible = receiver.drain().expect("visible connection update");
        assert_eq!(visible.len(), 1);

        for index in 0..(MAX_PENDING_DASHBOARD_EVENTS - 1) {
            assert!(
                sender
                    .try_send(dashboard_connection_update(
                        format!("progress-{index}"),
                        ConnectionPhase::Connecting,
                    ))
                    .is_ok()
            );
        }
        assert!(
            sender
                .try_send(DashboardUiEvent::CrossNetworkCode {
                    owner: "bounded-code-owner".to_string(),
                    code: "bounded-non-connection-filler".to_string(),
                    opened_at: tokio::time::Instant::now(),
                    active: true,
                })
                .is_ok(),
            "a non-connection progress event should fill the bounded mailbox"
        );
        assert!(
            sender
                .try_send(dashboard_connection_update(
                    "progress-without-terminal-reserve",
                    ConnectionPhase::Connecting,
                ))
                .is_err(),
            "an already visible connection must reserve bounded capacity for its terminal update"
        );
        assert!(
            sender
                .try_send(dashboard_connection_update(
                    "visible-connection",
                    ConnectionPhase::Failed,
                ))
                .is_ok(),
            "a terminal update must preempt queued progress"
        );

        let terminal_batch = receiver.drain().expect("terminal update batch");
        assert_eq!(terminal_batch.len(), MAX_PENDING_DASHBOARD_EVENTS);
        assert!(terminal_batch.iter().any(|event| matches!(
            event,
            DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                phase: ConnectionPhase::Failed,
                connection_id: Some(connection_id),
                ..
            }) if connection_id == "visible-connection"
        )));
    }

    #[test]
    fn dashboard_visible_terminal_preempts_a_full_unseen_terminal_batch() {
        let (sender, receiver) = dashboard_ui_channel();
        assert!(
            sender
                .try_send(dashboard_connection_update(
                    "visible-terminal-owner",
                    ConnectionPhase::Connected,
                ))
                .is_ok()
        );
        assert_eq!(receiver.drain().expect("published connection").len(), 1);

        for index in 0..MAX_PENDING_DASHBOARD_EVENTS {
            assert!(
                sender
                    .try_send(dashboard_connection_update(
                        format!("unseen-terminal-{index}"),
                        ConnectionPhase::Failed,
                    ))
                    .is_ok()
            );
        }
        let lifecycles: TcpConnectionLifecycles = Arc::new(Mutex::new(HashMap::new()));
        lifecycles.lock().expect("lifecycle registry").insert(
            "visible-terminal-owner".to_string(),
            Arc::new(TcpConnectionLifecycle::new(
                "visible-terminal-owner".to_string(),
            )),
        );
        assert!(
            submit_tcp_terminal_update(
                &lifecycles,
                &sender,
                match dashboard_connection_update(
                    "visible-terminal-owner",
                    ConnectionPhase::Failed,
                ) {
                    DashboardUiEvent::ConnectionStatus(update) => update,
                    _ => unreachable!("connection update helper"),
                },
            )
            .expect("visible terminal preemption")
        );
        assert!(lifecycles.lock().expect("lifecycle registry").is_empty());
        let terminal_batch = receiver.drain().expect("terminal batch");
        assert!(terminal_batch.iter().any(|event| matches!(
            event,
            DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                phase: ConnectionPhase::Failed,
                connection_id: Some(connection_id),
                ..
            }) if connection_id == "visible-terminal-owner"
        )));
    }

    #[test]
    fn tcp_ui_lifecycle_rejects_phase_regression_and_late_progress() {
        let (sender, receiver) = dashboard_ui_channel();
        let lifecycle = TcpConnectionLifecycle::new("tcp-owner".to_string());
        assert!(
            lifecycle
                .submit(
                    &sender,
                    match dashboard_connection_update("tcp-owner", ConnectionPhase::Connected,) {
                        DashboardUiEvent::ConnectionStatus(update) => update,
                        _ => unreachable!("connection update helper"),
                    },
                )
                .expect("connected update")
        );
        assert!(
            !lifecycle
                .submit(
                    &sender,
                    match dashboard_connection_update("tcp-owner", ConnectionPhase::Handshaking,) {
                        DashboardUiEvent::ConnectionStatus(update) => update,
                        _ => unreachable!("connection update helper"),
                    },
                )
                .expect("late handshaking update")
        );
        assert!(
            lifecycle
                .submit(
                    &sender,
                    match dashboard_connection_update("tcp-owner", ConnectionPhase::Failed) {
                        DashboardUiEvent::ConnectionStatus(update) => update,
                        _ => unreachable!("connection update helper"),
                    },
                )
                .expect("terminal update")
        );
        assert!(
            !lifecycle
                .submit(
                    &sender,
                    match dashboard_connection_update("tcp-owner", ConnectionPhase::Connected,) {
                        DashboardUiEvent::ConnectionStatus(update) => update,
                        _ => unreachable!("connection update helper"),
                    },
                )
                .expect("late connected update")
        );

        let events = receiver.drain().expect("TCP lifecycle updates");
        assert!(matches!(
            events.as_slice(),
            [DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                phase: ConnectionPhase::Failed,
                ..
            })]
        ));
    }

    #[test]
    fn tcp_media_approval_installs_the_latest_rekeyed_epoch() {
        let mut media = TcpMediaSessionState {
            approval: TcpRemoteViewApproval::Pending,
            latest_session_keys: Some(1_u64),
            decoder_active: false,
            revoked: false,
            closed: false,
        };
        assert!(matches!(
            prepare_tcp_media_rekey(&mut media, 2_u64).expect("pending media rekey"),
            TcpMediaRekeyAction::Stored
        ));
        media.approval = TcpRemoteViewApproval::Approved;
        let mut installed_epoch = None;
        assert!(
            install_approved_tcp_decoder(&mut media, |epoch| {
                installed_epoch = Some(epoch);
                Ok(true)
            })
            .expect("approved decoder install")
        );
        assert_eq!(installed_epoch, Some(2));
        assert!(media.decoder_active);

        assert!(matches!(
            prepare_tcp_media_rekey(&mut media, 3_u64).expect("active media rekey"),
            TcpMediaRekeyAction::Forward(3)
        ));
    }

    #[tokio::test]
    async fn invalid_settings_win_the_race_with_a_late_tcp_media_approval() {
        let media = Arc::new(Mutex::new(TcpMediaSessionState {
            approval: TcpRemoteViewApproval::Pending,
            latest_session_keys: Some(7_u64),
            decoder_active: false,
            revoked: false,
            closed: false,
        }));
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        let approval_media = Arc::clone(&media);
        let installed = Arc::new(AtomicBool::new(false));
        let approval_installed = Arc::clone(&installed);
        let approval_task = tokio::spawn(async move {
            ready_tx
                .send(())
                .expect("approval reached its final settings check");
            resume_rx.await.expect("resume late approval commit");
            let mut media = approval_media.lock().expect("TCP media state");
            finish_tcp_remote_view_approval(&mut media, true);
            install_approved_tcp_decoder(&mut media, |_| {
                approval_installed.store(true, Ordering::Release);
                Ok(true)
            })
            .expect("late approval install boundary")
        });

        ready_rx.await.expect("approval task precommit barrier");
        {
            let mut media = media.lock().expect("TCP media state");
            revoke_tcp_remote_view(&mut media);
        }
        resume_tx.send(()).expect("release late approval commit");

        assert!(!approval_task.await.expect("approval task"));
        assert!(!installed.load(Ordering::Acquire));
        let mut media = media.lock().expect("TCP media state");
        assert_eq!(media.approval, TcpRemoteViewApproval::Denied);
        assert!(media.revoked);
        assert!(media.latest_session_keys.is_none());
        assert!(matches!(
            prepare_tcp_media_rekey(&mut media, 8_u64).expect("revoked media rekey"),
            TcpMediaRekeyAction::Disabled
        ));
    }

    #[tokio::test]
    async fn invalid_settings_stop_active_tcp_media_and_revoke_approval() {
        let connection_id = "invalidated-tcp-media".to_string();
        let lifecycle = Arc::new(TcpConnectionLifecycle::new(connection_id.clone()));
        {
            let mut media = lifecycle.media.lock().expect("TCP media lifecycle");
            media.approval = TcpRemoteViewApproval::Approved;
            media.decoder_active = true;
        }
        let lifecycles: TcpConnectionLifecycles = Arc::new(Mutex::new(HashMap::from([(
            connection_id.clone(),
            Arc::clone(&lifecycle),
        )])));

        let workers = Arc::new(Mutex::new(HashMap::new()));
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<TcpDecoderCommand>(1);
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let completion = decoder_worker::spawn_decoder_thread(
            "invalidated-tcp-media-test",
            "invalidated TCP media decoder".to_string(),
            move || {
                while let Some(command) = receiver.blocking_recv() {
                    if worker_cancel.load(Ordering::Acquire)
                        || matches!(command, TcpDecoderCommand::Stop)
                    {
                        break;
                    }
                }
            },
        )
        .expect("test decoder and reaper must start");
        workers.lock().expect("TCP decoder registry").insert(
            connection_id,
            TcpDecoderWorker {
                sender,
                cancel,
                completion,
            },
        );

        assert_eq!(
            invalidate_tcp_remote_view_sessions(&lifecycles).expect("invalidate active TCP media"),
            1
        );
        shutdown_tcp_decoder_workers_with_timeout(
            Arc::clone(&workers),
            std::time::Duration::from_secs(1),
        )
        .await
        .expect("stop invalidated TCP decoder");

        assert!(workers.lock().expect("TCP decoder registry").is_empty());
        let media = lifecycle.media.lock().expect("TCP media lifecycle");
        assert_eq!(media.approval, TcpRemoteViewApproval::Denied);
        assert!(!media.decoder_active);
        assert!(media.revoked);
        assert!(media.latest_session_keys.is_none());
    }

    #[tokio::test]
    async fn poisoned_tcp_decoder_registry_still_drains_its_exact_workers() {
        let workers = Arc::new(Mutex::new(HashMap::new()));
        let (sender, mut receiver) = tokio::sync::mpsc::channel::<TcpDecoderCommand>(1);
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let completion = decoder_worker::spawn_decoder_thread(
            "poisoned-tcp-media-test",
            "poisoned TCP media decoder".to_string(),
            move || {
                while let Some(command) = receiver.blocking_recv() {
                    if worker_cancel.load(Ordering::Acquire)
                        || matches!(command, TcpDecoderCommand::Stop)
                    {
                        break;
                    }
                }
            },
        )
        .expect("test decoder and reaper must start");
        workers.lock().expect("TCP decoder registry").insert(
            "poisoned-decoder-owner".to_string(),
            TcpDecoderWorker {
                sender,
                cancel,
                completion,
            },
        );
        let poison_owner = Arc::clone(&workers);
        std::thread::spawn(move || {
            let _guard = poison_owner.lock().expect("poison target");
            panic!("intentional decoder-registry poison");
        })
        .join()
        .expect_err("poisoning thread must panic");

        let error = shutdown_tcp_decoder_workers_with_timeout(
            Arc::clone(&workers),
            std::time::Duration::from_secs(1),
        )
        .await
        .expect_err("poisoning remains observable after exact-owner cleanup");
        assert!(error.contains("teardown recovered its exact owners"));
        assert!(workers.lock().is_err(), "registry remains marked poisoned");
        let workers = match workers.lock() {
            Ok(_) => unreachable!("registry poison state must remain observable"),
            Err(poisoned) => poisoned.into_inner(),
        };
        assert!(workers.is_empty());
    }

    #[test]
    fn poisoned_tcp_lifecycle_registry_rejects_progress_but_allows_terminal_teardown() {
        let connection_id = "poisoned-lifecycle-owner".to_string();
        let lifecycle = Arc::new(TcpConnectionLifecycle::new(connection_id.clone()));
        let lifecycles: TcpConnectionLifecycles = Arc::new(Mutex::new(HashMap::from([(
            connection_id.clone(),
            lifecycle,
        )])));
        let poison_owner = Arc::clone(&lifecycles);
        std::thread::spawn(move || {
            let _guard = poison_owner.lock().expect("poison target");
            panic!("intentional lifecycle-registry poison");
        })
        .join()
        .expect_err("poisoning thread must panic");

        assert!(matches!(
            registered_tcp_connection_lifecycle(&lifecycles, &connection_id),
            Err(DashboardUiSendError::LifecyclePoisoned)
        ));
        let (sender, receiver) = dashboard_ui_channel();
        assert!(
            submit_tcp_terminal_update(
                &lifecycles,
                &sender,
                match dashboard_connection_update(&connection_id, ConnectionPhase::Failed) {
                    DashboardUiEvent::ConnectionStatus(update) => update,
                    _ => unreachable!("connection update helper"),
                },
            )
            .expect("terminal teardown recovers the exact lifecycle owner")
        );
        assert!(
            lifecycles.lock().is_err(),
            "registry remains marked poisoned"
        );
        let lifecycles = match lifecycles.lock() {
            Ok(_) => unreachable!("registry poison state must remain observable"),
            Err(poisoned) => poisoned.into_inner(),
        };
        assert!(lifecycles.is_empty());
        assert!(matches!(
            receiver.drain().expect("terminal event").as_slice(),
            [DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                phase: ConnectionPhase::Failed,
                ..
            })]
        ));
    }

    #[test]
    fn tcp_terminal_teardown_is_local_even_when_the_dashboard_rejects_it() {
        let connection_id = "dashboard-rejected-terminal".to_string();
        let lifecycle = Arc::new(TcpConnectionLifecycle::new(connection_id.clone()));
        let mut terminal = lifecycle.subscribe_terminal();
        let lifecycles: TcpConnectionLifecycles = Arc::new(Mutex::new(HashMap::from([(
            connection_id.clone(),
            Arc::clone(&lifecycle),
        )])));
        let (sender, receiver) = dashboard_ui_channel();
        drop(receiver);

        assert!(matches!(
            submit_tcp_terminal_update(
                &lifecycles,
                &sender,
                match dashboard_connection_update(&connection_id, ConnectionPhase::Failed) {
                    DashboardUiEvent::ConnectionStatus(update) => update,
                    _ => unreachable!("connection update helper"),
                },
            ),
            Err(DashboardUiSendError::ReceiverClosed)
        ));
        assert!(*terminal.borrow_and_update());
        assert!(lifecycles.lock().expect("lifecycle registry").is_empty());
        lifecycle
            .finish_remote_view_approval(true)
            .expect("late approval must remain fail closed");
        let media = lifecycle.media.lock().expect("TCP media lifecycle");
        assert_eq!(media.approval, TcpRemoteViewApproval::Denied);
        assert!(media.closed);
        assert!(media.revoked);
        assert!(!media.decoder_active);
    }

    #[test]
    fn tcp_terminal_teardown_recovers_poisoned_phase_and_media_owners() {
        let connection_id = "poisoned-terminal-state".to_string();
        let lifecycle = Arc::new(TcpConnectionLifecycle::new(connection_id.clone()));
        let phase_owner = Arc::clone(&lifecycle);
        std::thread::spawn(move || {
            let _guard = phase_owner.phase.lock().expect("phase poison target");
            panic!("intentional TCP phase poison");
        })
        .join()
        .expect_err("phase poisoning thread must panic");
        let media_owner = Arc::clone(&lifecycle);
        std::thread::spawn(move || {
            let _guard = media_owner.media.lock().expect("media poison target");
            panic!("intentional TCP media poison");
        })
        .join()
        .expect_err("media poisoning thread must panic");
        let lifecycles: TcpConnectionLifecycles = Arc::new(Mutex::new(HashMap::from([(
            connection_id.clone(),
            Arc::clone(&lifecycle),
        )])));
        let (sender, receiver) = dashboard_ui_channel();

        assert!(
            submit_tcp_terminal_update(
                &lifecycles,
                &sender,
                match dashboard_connection_update(&connection_id, ConnectionPhase::Failed) {
                    DashboardUiEvent::ConnectionStatus(update) => update,
                    _ => unreachable!("connection update helper"),
                },
            )
            .expect("terminal teardown must recover poisoned local state")
        );
        assert!(lifecycles.lock().expect("lifecycle registry").is_empty());
        let phase = match lifecycle.phase.lock() {
            Ok(_) => unreachable!("phase poison state must remain observable"),
            Err(poisoned) => poisoned.into_inner(),
        };
        assert_eq!(*phase, TcpConnectionUiPhase::Terminal);
        drop(phase);
        let media = match lifecycle.media.lock() {
            Ok(_) => unreachable!("media poison state must remain observable"),
            Err(poisoned) => poisoned.into_inner(),
        };
        assert_eq!(media.approval, TcpRemoteViewApproval::Denied);
        assert!(media.closed);
        assert!(media.revoked);
        assert!(!media.decoder_active);
        assert!(matches!(
            receiver.drain().expect("terminal event").as_slice(),
            [DashboardUiEvent::ConnectionStatus(ConnectionUpdate {
                phase: ConnectionPhase::Failed,
                ..
            })]
        ));
    }

    #[test]
    fn tcp_media_invalidation_revokes_every_owner_after_poison() {
        let poisoned_lifecycle = Arc::new(TcpConnectionLifecycle::new(
            "poisoned-media-owner".to_string(),
        ));
        let healthy_lifecycle = Arc::new(TcpConnectionLifecycle::new(
            "healthy-media-owner".to_string(),
        ));
        let poison_owner = Arc::clone(&poisoned_lifecycle);
        std::thread::spawn(move || {
            let _guard = poison_owner.media.lock().expect("media poison target");
            panic!("intentional media poison");
        })
        .join()
        .expect_err("media poisoning thread must panic");
        let lifecycles: TcpConnectionLifecycles = Arc::new(Mutex::new(HashMap::from([
            (
                "poisoned-media-owner".to_string(),
                Arc::clone(&poisoned_lifecycle),
            ),
            (
                "healthy-media-owner".to_string(),
                Arc::clone(&healthy_lifecycle),
            ),
        ])));

        let error = invalidate_tcp_remote_view_sessions(&lifecycles)
            .expect_err("poison recovery must remain observable");
        assert!(error.contains("revoked 2 TCP media session(s)"));
        let poisoned_media = match poisoned_lifecycle.media.lock() {
            Ok(_) => unreachable!("media poison state must remain observable"),
            Err(poisoned) => poisoned.into_inner(),
        };
        assert_eq!(poisoned_media.approval, TcpRemoteViewApproval::Denied);
        assert!(poisoned_media.revoked);
        drop(poisoned_media);
        healthy_lifecycle
            .finish_remote_view_approval(true)
            .expect("healthy lifecycle remains accessible");
        let healthy_media = healthy_lifecycle.media.lock().expect("healthy media owner");
        assert_eq!(healthy_media.approval, TcpRemoteViewApproval::Denied);
        assert!(healthy_media.revoked);
    }

    #[test]
    fn tcp_terminal_submission_reclaims_each_lifecycle_owner() {
        let (sender, receiver) = dashboard_ui_channel();
        let lifecycles: TcpConnectionLifecycles = Arc::new(Mutex::new(HashMap::new()));
        for index in 0..256 {
            let connection_id = format!("terminal-owner-{index}");
            lifecycles.lock().expect("lifecycle registry").insert(
                connection_id.clone(),
                Arc::new(TcpConnectionLifecycle::new(connection_id.clone())),
            );
            assert!(
                submit_tcp_terminal_update(
                    &lifecycles,
                    &sender,
                    match dashboard_connection_update(&connection_id, ConnectionPhase::Failed) {
                        DashboardUiEvent::ConnectionStatus(update) => update,
                        _ => unreachable!("connection update helper"),
                    },
                )
                .expect("terminal lifecycle update")
            );
            assert!(lifecycles.lock().expect("lifecycle registry").is_empty());
            assert_eq!(receiver.drain().expect("terminal drain").len(), 1);
        }
    }

    #[test]
    fn dashboard_mailbox_rejects_events_after_the_ui_receiver_closes() {
        let (sender, receiver) = dashboard_ui_channel();
        drop(receiver);
        assert!(
            sender
                .try_send(dashboard_connection_update(
                    "closed-ui",
                    ConnectionPhase::Failed,
                ))
                .is_err()
        );
    }

    #[test]
    fn application_runtime_owner_waits_for_the_service_supervisor() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let owner = Arc::new(AppRuntimeOwner::new(
            runtime,
            RuntimeSettings::new(AppSettings::default()),
        ));
        assert!(owner.try_claim_activation());
        assert!(!owner.try_claim_activation());
        let mut shutdown = owner.subscribe_shutdown();
        let stopped = Arc::new(AtomicBool::new(false));
        let stopped_by_task = Arc::clone(&stopped);
        let task = owner.runtime().spawn(async move {
            wait_for_service_shutdown(&mut shutdown).await;
            stopped_by_task.store(true, Ordering::Release);
            Ok(())
        });
        owner
            .register_service_task(task)
            .expect("register service task once");

        owner
            .wait_for_service_shutdown()
            .expect("service supervisor shutdown");
        assert!(stopped.load(Ordering::Acquire));
    }

    #[test]
    fn application_runtime_owner_rejects_a_duplicate_service_supervisor() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let owner = Arc::new(AppRuntimeOwner::new(
            runtime,
            RuntimeSettings::new(AppSettings::default()),
        ));
        let mut shutdown = owner.subscribe_shutdown();
        let first = owner.runtime().spawn(async move {
            wait_for_service_shutdown(&mut shutdown).await;
            Ok(())
        });
        owner
            .register_service_task(first)
            .expect("first service supervisor");

        let duplicate = owner
            .runtime()
            .spawn(std::future::pending::<AppServiceResult>());
        let duplicate = owner
            .register_service_task(duplicate)
            .expect_err("duplicate supervisor must be returned to the caller");
        duplicate.abort();

        owner
            .wait_for_service_shutdown()
            .expect("registered supervisor shutdown");
    }

    #[test]
    fn runtime_owner_propagates_a_service_cleanup_failure_to_the_exit_decision() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("test runtime");
        let owner = Arc::new(AppRuntimeOwner::new(
            runtime,
            RuntimeSettings::new(AppSettings::default()),
        ));
        let task = owner
            .runtime()
            .spawn(async { Err("injected cleanup failure".to_string()) });
        owner
            .register_service_task(task)
            .expect("register failing service supervisor");

        let shutdown_result = owner
            .wait_for_service_shutdown()
            .expect_err("service cleanup failure must reach the runtime owner");
        assert!(shutdown_result.contains("injected cleanup failure"));
        assert_eq!(
            final_application_exit_code(glib::ExitCode::SUCCESS, false, &Err(shutdown_result),),
            glib::ExitCode::FAILURE
        );
    }

    #[test]
    fn service_shutdown_failure_overrides_a_successful_ui_exit() {
        let shutdown_failure = Err("service supervisor panicked".to_string());
        assert_eq!(
            final_application_exit_code(glib::ExitCode::SUCCESS, false, &shutdown_failure),
            glib::ExitCode::FAILURE
        );

        let shutdown_timeout = Err("service supervisor exceeded its deadline".to_string());
        assert_eq!(
            final_application_exit_code(glib::ExitCode::SUCCESS, false, &shutdown_timeout),
            glib::ExitCode::FAILURE
        );
    }

    #[test]
    fn startup_failure_overrides_a_successful_ui_exit() {
        assert_eq!(
            final_application_exit_code(glib::ExitCode::SUCCESS, true, &Ok(())),
            glib::ExitCode::FAILURE
        );
    }

    #[test]
    fn clean_service_shutdown_preserves_the_ui_exit_code() {
        assert_eq!(
            final_application_exit_code(glib::ExitCode::FAILURE, false, &Ok(())),
            glib::ExitCode::FAILURE
        );
        assert_eq!(
            final_application_exit_code(glib::ExitCode::SUCCESS, false, &Ok(())),
            glib::ExitCode::SUCCESS
        );
    }

    #[test]
    fn failure_summary_retains_bounded_diagnostics() {
        let mut failures = FailureSummary::default();
        for index in 0..10_000 {
            failures.record(format!("failure-{index}"));
        }

        let error = failures
            .into_result("bounded supervisor")
            .expect_err("recorded failures must be reported");
        assert!(error.contains("10000 failures"));
        assert!(error.contains("failure-0"));
        assert!(error.contains("failure-9999"));
        assert!(!error.contains("failure-5000"));
        assert!(error.len() < 256);
    }

    #[test]
    fn webrtc_owned_cleanup_errors_reach_the_supervisor_and_final_exit() {
        let session_result = aggregate_webrtc_session_result(
            Some("injected processing failure".to_string()),
            Err("injected transport close failure".to_string()),
            Err("injected owned cleanup failure".to_string()),
            Err("injected decoder cleanup failure".to_string()),
        );
        let session_error = session_result
            .as_ref()
            .expect_err("every owned session failure must be retained");
        assert!(session_error.contains("injected processing failure"));
        assert!(session_error.contains("injected transport close failure"));
        assert!(session_error.contains("injected owned cleanup failure"));
        assert!(session_error.contains("injected decoder cleanup failure"));

        let mut supervisor_failures = FailureSummary::default();
        record_webrtc_service_result(
            &mut supervisor_failures,
            session_result,
            "WebRTC service task failed during shutdown",
        );
        let supervisor_result = supervisor_failures.into_result("WebRTC supervisor failed");
        let supervisor_error = supervisor_result
            .as_ref()
            .expect_err("the supervisor must retain the session inner error");
        assert!(supervisor_error.contains("injected processing failure"));
        assert!(supervisor_error.contains("injected transport close failure"));
        assert!(supervisor_error.contains("injected owned cleanup failure"));
        assert!(supervisor_error.contains("injected decoder cleanup failure"));
        assert_eq!(
            final_application_exit_code(glib::ExitCode::SUCCESS, false, &supervisor_result),
            glib::ExitCode::FAILURE
        );
    }

    #[test]
    fn clean_webrtc_owned_shutdown_remains_successful() {
        assert_eq!(
            aggregate_webrtc_session_result(None, Ok(()), Ok(()), Ok(())),
            Ok(())
        );
    }

    #[test]
    fn decoded_remote_frame_cannot_outlive_its_viewing_permission() {
        let mut admitted = AppSettings::default();
        if !admitted
            .device
            .capabilities
            .contains(&DeviceCapability::RemoteDesktopView)
        {
            admitted
                .device
                .capabilities
                .push(DeviceCapability::RemoteDesktopView);
        }
        admitted.remote_desktop.require_confirmation = false;
        let mut current = admitted.clone();
        assert!(require_remote_view_delivery_policy(&admitted, &current).is_ok());

        current
            .device
            .capabilities
            .retain(|capability| capability != &DeviceCapability::RemoteDesktopView);
        assert_eq!(
            require_remote_view_delivery_policy(&admitted, &current),
            Err("remote screen viewing is disabled locally".to_string()),
        );

        current = admitted.clone();
        current.remote_desktop.require_confirmation = true;
        assert_eq!(
            require_remote_view_delivery_policy(&admitted, &current),
            Err("remote screen confirmation policy changed during decode".to_string()),
        );
        admitted.remote_desktop.require_confirmation = true;
        assert!(require_remote_view_delivery_policy(&admitted, &current).is_ok());
        current.remote_desktop.require_confirmation = false;
        assert!(require_remote_view_delivery_policy(&admitted, &current).is_ok());
    }

    #[test]
    fn retry_gate_limits_the_same_failure_but_allows_changed_or_recovered_state() {
        let mut retry = RetryGate::new();
        assert!(retry.can_attempt(&"first"));

        retry.record_failure("first");
        assert!(!retry.can_attempt(&"first"));
        assert!(retry.can_attempt(&"changed"));

        retry.clear();
        assert!(retry.can_attempt(&"first"));
    }

    #[tokio::test]
    async fn tray_owner_close_after_pending_shutdown_poll_is_a_normal_exit() {
        let (stop, mut shutdown) = tokio::sync::watch::channel(false);
        let (owner, mut visibility) = tokio::sync::watch::channel(true);
        {
            let wait = wait_for_service_shutdown(&mut shutdown);
            tokio::pin!(wait);
            assert!(futures::poll!(wait.as_mut()).is_pending());
        }
        stop.send_replace(true);
        drop(owner);
        let change = visibility.changed().await;
        assert!(change.is_err());
        assert_eq!(
            tray_visibility_after_change(change, &mut visibility, &shutdown),
            Ok(None)
        );
    }

    #[tokio::test]
    async fn tray_owner_loss_without_shutdown_remains_a_service_failure() {
        let (_stop, shutdown) = tokio::sync::watch::channel(false);
        let (owner, mut visibility) = tokio::sync::watch::channel(false);
        owner.send_replace(true);
        let change = visibility.changed().await;
        assert_eq!(
            tray_visibility_after_change(change, &mut visibility, &shutdown),
            Ok(Some(true))
        );
        drop(owner);
        let change = visibility.changed().await;
        assert_eq!(
            tray_visibility_after_change(change, &mut visibility, &shutdown),
            Err("visibility owner closed unexpectedly")
        );
    }

    #[test]
    fn close_to_tray_requires_a_confirmed_online_owner() {
        let mut settings = AppSettings::default();
        settings.device.show_tray_icon = true;
        settings.device.minimize_to_tray = true;

        assert!(!should_minimize_window_to_tray(&settings, false));
        assert!(should_minimize_window_to_tray(&settings, true));

        settings.device.show_tray_icon = false;
        assert!(!should_minimize_window_to_tray(&settings, true));
    }

    #[tokio::test]
    async fn managed_server_timeout_retains_the_exact_owner_and_blocks_replacement() {
        let (shutdown_tx, _shutdown_rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(std::future::pending::<AppServiceResult>());
        let mut owner = Some(ManagedServerTask { shutdown_tx, task });

        let error = stop_server_task_with_timeout(
            &mut owner,
            "injected server",
            std::time::Duration::from_millis(10),
        )
        .await
        .expect_err("a non-cooperative server must exceed the bounded deadline");
        assert!(error.contains("exact owner was retained"));
        assert!(
            owner.is_some(),
            "replacement must remain blocked by the owner"
        );

        let retained = owner.take().expect("retained server owner");
        retained.task.abort();
        let join_error = retained
            .task
            .await
            .expect_err("test cleanup aborts the retained task");
        assert!(join_error.is_cancelled());
    }

    #[tokio::test]
    async fn managed_server_registry_survives_settings_supervisor_cancellation() {
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let server_task = tokio::spawn(std::future::pending::<AppServiceResult>());
        let owners = Arc::new(tokio::sync::Mutex::new(ManagedServerOwners {
            remote_control: Some(ManagedServerTask {
                shutdown_tx,
                task: server_task,
            }),
            ..ManagedServerOwners::default()
        }));
        let settings_owner = Arc::clone(&owners);
        let settings_task = tokio::spawn(async move {
            let mut owned_registry = settings_owner.lock_owned().await;
            stop_server_task_with_timeout(
                &mut owned_registry.remote_control,
                "injected server",
                std::time::Duration::from_secs(60),
            )
            .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), shutdown_rx.changed())
            .await
            .expect("settings stop entered its bounded await")
            .expect("server shutdown owner remains open");
        assert!(*shutdown_rx.borrow());

        settings_task.abort();
        let cancellation = settings_task
            .await
            .expect_err("injected settings supervisor cancellation");
        assert!(cancellation.is_cancelled());

        let residual = owners
            .lock()
            .await
            .remote_control
            .take()
            .expect("server owner must outlive the cancelled settings future");
        assert!(*residual.shutdown_tx.borrow());
        let error = join_managed_server_owner_until(
            residual,
            "injected server",
            tokio::time::Instant::now() + std::time::Duration::from_millis(10),
        )
        .await
        .expect_err("the top-level owner must force-abort a non-cooperative residual server");
        assert!(error.contains("force-aborted"));
        assert!(owners.lock().await.remote_control.is_none());
    }

    #[tokio::test]
    async fn service_task_inner_failure_reaches_the_shutdown_summary() {
        let task = tokio::spawn(async { Err("injected child cleanup failure".to_string()) });
        let failures = join_service_tasks_until(
            [(task, "injected child")],
            tokio::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .await;

        let error = failures
            .into_result("service cleanup")
            .expect_err("child task failures must not be logged as success");
        assert!(error.contains("injected child cleanup failure"));
    }

    #[tokio::test]
    async fn service_supervisors_share_one_absolute_shutdown_deadline() {
        struct DropMarker(Arc<AtomicBool>);
        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let first_dropped = Arc::new(AtomicBool::new(false));
        let second_dropped = Arc::new(AtomicBool::new(false));
        let first_marker = Arc::clone(&first_dropped);
        let second_marker = Arc::clone(&second_dropped);
        let first = tokio::spawn(async move {
            let _marker = DropMarker(first_marker);
            std::future::pending::<()>().await;
            Ok(())
        });
        let second = tokio::spawn(async move {
            let _marker = DropMarker(second_marker);
            std::future::pending::<()>().await;
            Ok(())
        });
        tokio::task::yield_now().await;

        let started = tokio::time::Instant::now();
        let failures = join_service_tasks_until(
            [(first, "first"), (second, "second")],
            started + std::time::Duration::from_millis(20),
        )
        .await;

        assert_eq!(failures.count(), 2);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(first_dropped.load(Ordering::Acquire));
        assert!(second_dropped.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn webrtc_service_registry_releases_panicked_and_aborted_tasks() {
        let mut registry = WebRtcServiceRegistry::default();
        let mut tasks = tokio::task::JoinSet::new();

        assert!(registry.try_reserve("panic-session"));
        let panicking = tasks.spawn(async { panic!("intentional task failure") });
        registry.bind_task(panicking.id(), "panic-session".to_string());
        let panic_error = tasks
            .join_next_with_id()
            .await
            .expect("panicking task result")
            .expect_err("task must panic");
        registry.release_task(panic_error.id());
        assert!(registry.try_reserve("panic-session"));

        assert!(registry.try_reserve("aborted-session"));
        let aborted = tasks.spawn(std::future::pending::<()>());
        registry.bind_task(aborted.id(), "aborted-session".to_string());
        aborted.abort();
        let abort_error = tasks
            .join_next_with_id()
            .await
            .expect("aborted task result")
            .expect_err("task must be cancelled");
        assert!(abort_error.is_cancelled());
        registry.release_task(abort_error.id());
        assert!(registry.try_reserve("aborted-session"));
    }

    #[tokio::test]
    async fn webrtc_cleanup_joins_completed_and_pending_child_tasks_once() {
        struct DropMarker(Arc<AtomicBool>);
        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let (dashboard_tx, _dashboard_rx) = dashboard_ui_channel();
        let (ui_tx, _ui_rx) = bounded_ui_channel("test-ui", 8);
        let (pairing_tx, _pairing_rx) = tokio::sync::mpsc::channel(1);
        let state = WebRtcSessionState::new(
            dashboard_tx,
            ui_tx,
            pairing_tx,
            RuntimeSettings::new(AppSettings::default()),
        );
        let pending_dropped = Arc::new(AtomicBool::new(false));
        let pending_marker = Arc::clone(&pending_dropped);
        let pending = tokio::spawn(async move {
            let _marker = DropMarker(pending_marker);
            std::future::pending::<()>().await;
        });
        let completed = tokio::spawn(async {});
        tokio::task::yield_now().await;
        {
            let mut tasks = state.child_tasks.lock().expect("child-task registry");
            tasks.push(pending);
            tasks.push(completed);
        }

        cleanup_webrtc_session_state(&state)
            .await
            .expect("cleanup should abort and join every child exactly once");
        assert!(pending_dropped.load(Ordering::Acquire));
        assert!(
            state
                .child_tasks
                .lock()
                .expect("child-task registry")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn completed_webrtc_child_failure_becomes_a_session_error() {
        let (dashboard_tx, _dashboard_rx) = dashboard_ui_channel();
        let (ui_tx, _ui_rx) = bounded_ui_channel("test-ui", 8);
        let (pairing_tx, _pairing_rx) = tokio::sync::mpsc::channel(1);
        let state = WebRtcSessionState::new(
            dashboard_tx,
            ui_tx,
            pairing_tx,
            RuntimeSettings::new(AppSettings::default()),
        );
        let failed = tokio::spawn(async { panic!("injected WebRTC child failure") });
        while !failed.is_finished() {
            tokio::task::yield_now().await;
        }
        state
            .child_tasks
            .lock()
            .expect("child-task registry")
            .push(failed);

        let error = spawn_webrtc_session_task(&state, async {})
            .await
            .expect_err("a completed child panic must terminate the owning session");
        assert!(error.contains("injected WebRTC child failure"));
        cleanup_webrtc_session_state(&state)
            .await
            .expect("the replacement child remains exactly owned for cleanup");
    }

    #[tokio::test]
    async fn webrtc_cleanup_deadline_bounds_a_held_session_lock() {
        let (dashboard_tx, _dashboard_rx) = dashboard_ui_channel();
        let (ui_tx, _ui_rx) = bounded_ui_channel("test-ui", 8);
        let (pairing_tx, _pairing_rx) = tokio::sync::mpsc::channel(1);
        let state = WebRtcSessionState::new(
            dashboard_tx,
            ui_tx,
            pairing_tx,
            RuntimeSettings::new(AppSettings::default()),
        );
        let held_inbound_registry = state.inbound_transfers.lock().await;
        let started = tokio::time::Instant::now();

        let error = cleanup_webrtc_session_state_until(
            &state,
            started + std::time::Duration::from_millis(25),
        )
        .await
        .expect_err("a held session lock must become a visible cleanup failure");

        assert!(error.contains("inbound-transfer registry exceeded the cleanup deadline"));
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(state.closed.load(Ordering::Acquire));
        assert!(*state.shutdown.borrow());
        drop(held_inbound_registry);
    }

    #[tokio::test]
    async fn router_cancellation_before_cleanup_aborts_exact_child_owners() {
        struct DropMarker(Arc<AtomicBool>);
        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let (dashboard_tx, _dashboard_rx) = dashboard_ui_channel();
        let (ui_tx, _ui_rx) = bounded_ui_channel("test-ui", 8);
        let (pairing_tx, _pairing_rx) = tokio::sync::mpsc::channel(1);
        let state = WebRtcSessionState::new(
            dashboard_tx,
            ui_tx,
            pairing_tx,
            RuntimeSettings::new(AppSettings::default()),
        );
        let child_dropped = Arc::new(AtomicBool::new(false));
        let child_marker = Arc::clone(&child_dropped);
        let (child_started_tx, child_started_rx) = tokio::sync::oneshot::channel();
        let child = tokio::spawn(async move {
            let _marker = DropMarker(child_marker);
            let _ = child_started_tx.send(());
            std::future::pending::<()>().await;
        });
        child_started_rx.await.expect("child task started");
        state
            .child_tasks
            .lock()
            .expect("child-task registry")
            .push(child);
        let registry = Arc::clone(&state.child_tasks);
        let mut shutdown = state.shutdown.subscribe();
        let (guard_ready_tx, guard_ready_rx) = tokio::sync::oneshot::channel();
        let owner = tokio::spawn(async move {
            let _cancellation_guard = WebRtcRouterCancellationGuard::new(&state);
            let _ = guard_ready_tx.send(());
            std::future::pending::<()>().await;
        });
        guard_ready_rx.await.expect("router guard armed");

        owner.abort();
        let owner_error = owner.await.expect_err("router owner must be cancelled");
        assert!(owner_error.is_cancelled());
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !child_dropped.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("aborted child future must release its owned state");
        assert!(registry.lock().expect("child-task registry").is_empty());
        shutdown
            .changed()
            .await
            .expect("router cancellation guard retains its shutdown owner");
        assert!(*shutdown.borrow());
    }

    #[tokio::test]
    async fn router_cancellation_during_cleanup_cannot_detach_taken_children() {
        struct DropMarker(Arc<AtomicBool>);
        impl Drop for DropMarker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let (dashboard_tx, _dashboard_rx) = dashboard_ui_channel();
        let (ui_tx, _ui_rx) = bounded_ui_channel("test-ui", 8);
        let (pairing_tx, _pairing_rx) = tokio::sync::mpsc::channel(1);
        let state = WebRtcSessionState::new(
            dashboard_tx,
            ui_tx,
            pairing_tx,
            RuntimeSettings::new(AppSettings::default()),
        );
        let child_dropped = Arc::new(AtomicBool::new(false));
        let child_marker = Arc::clone(&child_dropped);
        let (child_started_tx, child_started_rx) = tokio::sync::oneshot::channel();
        let child = tokio::spawn(async move {
            let _marker = DropMarker(child_marker);
            let _ = child_started_tx.send(());
            std::future::pending::<()>().await;
        });
        child_started_rx.await.expect("child task started");
        state
            .child_tasks
            .lock()
            .expect("child-task registry")
            .push(child);
        let registry = Arc::clone(&state.child_tasks);
        let held_inbound_registry = Arc::clone(&state.inbound_transfers).lock_owned().await;
        let owner = tokio::spawn(async move {
            let mut cancellation_guard = WebRtcRouterCancellationGuard::new(&state);
            let result = cleanup_webrtc_session_state_until(
                &state,
                tokio::time::Instant::now() + std::time::Duration::from_secs(60),
            )
            .await;
            cancellation_guard.disarm();
            result
        });

        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                let registry_empty = registry.lock().expect("child-task registry").is_empty();
                if registry_empty && child_dropped.load(Ordering::Acquire) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("cleanup must abort and release children before awaiting session locks");
        assert!(
            !owner.is_finished(),
            "held inbound state must keep cleanup inside its bounded await"
        );
        owner.abort();
        let owner_error = owner.await.expect_err("cleanup owner must be cancelled");
        assert!(owner_error.is_cancelled());
        assert!(registry.lock().expect("child-task registry").is_empty());
        assert!(child_dropped.load(Ordering::Acquire));
        drop(held_inbound_registry);
    }

    #[test]
    fn local_prompt_ids_isolate_reused_wire_identifiers() {
        let old_prompt = new_local_prompt_id();
        let new_prompt = new_local_prompt_id();
        assert_ne!(old_prompt, new_prompt);
        let mut pending = HashMap::from([
            (old_prompt.clone(), "old-session"),
            (new_prompt.clone(), "new-session"),
        ]);
        assert_eq!(pending.remove(&old_prompt), Some("old-session"));
        assert_eq!(pending.get(&new_prompt), Some(&"new-session"));
    }

    #[test]
    fn invalid_settings_cancel_the_exact_active_screen_stream() {
        let (cancel, mut cancelled) = tokio::sync::watch::channel(false);
        let mut active_cancel = Some(cancel);

        request_active_screen_stream_stop(&mut active_cancel);

        assert!(active_cancel.is_none());
        assert!(*cancelled.borrow_and_update());
    }

    #[tokio::test]
    async fn ready_policy_shutdown_preempts_an_inflight_stream_enqueue() {
        let (_shutdown_tx, mut shutdown) = tokio::sync::watch::channel(false);
        let (policy_tx, mut policy_shutdown) = tokio::sync::watch::channel(false);
        policy_tx
            .send(true)
            .expect("policy shutdown receiver must be active");
        assert!(service_shutdown_requested(&policy_shutdown));

        let send_polled = Arc::new(AtomicBool::new(false));
        let send_polled_by_future = Arc::clone(&send_polled);
        let send = std::future::poll_fn(move |_| {
            send_polled_by_future.store(true, Ordering::Release);
            std::task::Poll::Ready(())
        });

        assert!(
            await_stream_send_or_shutdown(&mut shutdown, &mut policy_shutdown, send)
                .await
                .is_none()
        );
        assert!(
            !send_polled.load(Ordering::Acquire),
            "a ready invalid-settings signal must prevent polling the send future"
        );
    }

    #[tokio::test]
    async fn decoder_worker_shutdown_joins_normal_and_panicked_threads() {
        let normal_workers = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (normal_tx, mut normal_rx) = tokio::sync::mpsc::channel(1);
        let normal_completion = decoder_worker::spawn_decoder_thread(
            "normal-decoder-test",
            "TCP media decoder normal".to_string(),
            move || while normal_rx.blocking_recv().is_some() {},
        )
        .expect("normal decoder and reaper must start");
        normal_workers.lock().unwrap().insert(
            "normal".to_string(),
            TcpDecoderWorker {
                sender: normal_tx,
                cancel: Arc::new(AtomicBool::new(false)),
                completion: normal_completion,
            },
        );
        shutdown_tcp_decoder_workers(normal_workers)
            .await
            .expect("normal decoder must be joined");

        let panicked_workers = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (panic_tx, _panic_rx) = tokio::sync::mpsc::channel(1);
        let panic_completion = decoder_worker::spawn_decoder_thread(
            "panicked-decoder-test",
            "TCP media decoder panicked".to_string(),
            || panic!("intentional decoder panic"),
        )
        .expect("panicking decoder and reaper must start");
        panicked_workers.lock().unwrap().insert(
            "panicked".to_string(),
            TcpDecoderWorker {
                sender: panic_tx,
                cancel: Arc::new(AtomicBool::new(false)),
                completion: panic_completion,
            },
        );
        let error = shutdown_tcp_decoder_workers(panicked_workers)
            .await
            .expect_err("decoder panic must be observable");
        assert!(error.contains("panicked"));
    }

    #[tokio::test]
    async fn decoder_worker_shutdown_deadline_does_not_block_the_runtime() {
        let workers = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let (sender, _receiver) = tokio::sync::mpsc::channel(1);
        let release = Arc::new(AtomicBool::new(false));
        let exited = Arc::new(AtomicBool::new(false));
        let worker_release = Arc::clone(&release);
        let worker_exited = Arc::clone(&exited);
        let completion = decoder_worker::spawn_decoder_thread(
            "hung-native-decoder-test",
            "TCP media decoder hung-native-worker".to_string(),
            move || {
                while !worker_release.load(Ordering::Acquire) {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                worker_exited.store(true, Ordering::Release);
            },
        )
        .expect("hung decoder and reaper must start");
        workers.lock().unwrap().insert(
            "hung-native-worker".to_string(),
            TcpDecoderWorker {
                sender,
                cancel: Arc::new(AtomicBool::new(false)),
                completion,
            },
        );

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            shutdown_tcp_decoder_workers_with_timeout(
                workers,
                std::time::Duration::from_millis(20),
            ),
        )
        .await
        .expect("shutdown observation must remain bounded")
        .expect_err("the hung native worker must be reported");
        assert!(result.contains("exceeded the shutdown deadline"));
        assert!(result.contains("their native reapers remain active"));

        release.store(true, Ordering::Release);
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while !exited.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("active native reaper must finish after the native worker is released");
    }

    #[tokio::test]
    async fn approval_rejects_a_ready_allow_after_the_absolute_deadline() {
        let settings = RuntimeSettings::new(AppSettings::default());
        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
        decision_tx.send(true).expect("decision owner");

        let approved =
            await_local_binary_approval(decision_rx, None, &settings, tokio::time::Instant::now())
                .await
                .expect("deadline is a normal decline");
        assert!(!approved, "an expired approval must never be committed");
    }

    #[tokio::test]
    async fn approval_rejects_a_ready_allow_when_settings_are_invalid() {
        let settings = RuntimeSettings::new(AppSettings::default());
        settings
            .publish_invalid(&std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "corrupt security settings",
            ))
            .expect("publish invalid settings state");
        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
        decision_tx.send(true).expect("decision owner");

        let error = await_local_binary_approval(
            decision_rx,
            None,
            &settings,
            tokio::time::Instant::now() + std::time::Duration::from_secs(1),
        )
        .await
        .expect_err("invalid settings must cancel approval");
        assert!(error.contains("settings are invalid"));
    }

    #[tokio::test]
    async fn approval_fails_quickly_when_its_owner_channel_closes() {
        let settings = RuntimeSettings::new(AppSettings::default());
        let (decision_tx, decision_rx) = tokio::sync::oneshot::channel();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        drop(shutdown_tx);

        let error = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            await_local_binary_approval(
                decision_rx,
                Some(&mut shutdown_rx),
                &settings,
                tokio::time::Instant::now() + std::time::Duration::from_secs(30),
            ),
        )
        .await
        .expect("closed owner channel must not spin until the approval deadline")
        .expect_err("closed owner channel must reject approval");
        assert!(error.contains("approval owner closed"));

        drop(decision_tx);
    }

    #[test]
    fn webrtc_terminal_preflight_wins_over_an_already_queued_payload() {
        let (router_tx, mut router_rx) = tokio::sync::mpsc::channel(1);
        router_tx
            .try_send(WebRtcRouterEvent::AppPayload(
                skybridge_core::webrtc::AppSecurePacketType::AppControl,
                vec![1, 2, 3],
            ))
            .expect("queue payload");
        let (terminal_tx, mut terminal_rx) =
            tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        terminal_tx.send_replace(Some(WebRtcRouterTermination::Failed(
            "transport failed".into(),
        )));

        assert_eq!(
            pending_webrtc_terminal_reason(&mut terminal_rx)
                .and_then(WebRtcRouterTermination::into_error)
                .as_deref(),
            Some("transport failed")
        );
        assert!(matches!(
            router_rx.try_recv(),
            Ok(WebRtcRouterEvent::AppPayload(_, _))
        ));
    }

    #[tokio::test]
    async fn tcp_decoder_command_queue_reserves_rekey_marker_and_preserves_epoch_order() {
        let (sender, mut receiver) =
            tokio::sync::mpsc::channel::<TcpDecoderCommand<u64>>(TCP_DECODER_COMMAND_QUEUE_ITEMS);
        for marker in 0..TCP_DECODER_PACKET_QUEUE_ITEMS {
            sender
                .try_send(TcpDecoderCommand::Packet(vec![marker as u8]))
                .expect("bounded old-epoch packet queue");
        }
        assert_eq!(sender.capacity(), 1, "one slot is reserved for rekey");

        let (completion_tx, completion_rx) = tokio::sync::oneshot::channel();
        sender
            .try_send(TcpDecoderCommand::Rekey {
                session_keys: 9,
                completion: completion_tx,
            })
            .expect("rekey marker must fit in its reserved slot");
        assert!(matches!(
            sender.try_send(TcpDecoderCommand::Packet(vec![0xff])),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_))
        ));

        for marker in 0..TCP_DECODER_PACKET_QUEUE_ITEMS {
            assert!(matches!(
                receiver.recv().await,
                Some(TcpDecoderCommand::Packet(packet)) if packet == vec![marker as u8]
            ));
        }
        match receiver.recv().await.expect("queued rekey marker") {
            TcpDecoderCommand::Rekey {
                session_keys,
                completion,
            } => {
                assert_eq!(session_keys, 9);
                completion.send(Ok(())).expect("completion owner");
            }
            _ => panic!("expected rekey marker after all old-epoch packets"),
        }
        completion_rx
            .await
            .expect("completion result owner")
            .expect("rekey activation");

        sender
            .try_send(TcpDecoderCommand::Packet(vec![0xaa]))
            .expect("new-epoch packet after rekey marker");
        assert!(matches!(
            receiver.recv().await,
            Some(TcpDecoderCommand::Packet(packet)) if packet == vec![0xaa]
        ));
    }

    #[tokio::test]
    async fn tcp_decoder_rekey_completion_owner_release_is_observable() {
        let (sender, receiver) = tokio::sync::mpsc::channel::<TcpDecoderCommand<u64>>(1);
        let (completion_tx, completion_rx) = tokio::sync::oneshot::channel();
        sender
            .send(TcpDecoderCommand::Rekey {
                session_keys: 10,
                completion: completion_tx,
            })
            .await
            .expect("queue rekey marker");
        drop(receiver);
        assert!(
            completion_rx.await.is_err(),
            "dropping the command owner must not look like successful activation"
        );
    }

    fn pairing_payload(device_id: &str) -> PairingIdentityExchangePayload {
        PairingIdentityExchangePayload {
            file_transfer_port: None,
            capabilities: None,
            account_display_name: None,
            nebula_id: None,
            protocol_identity_public_keys: None,
            device_id: device_id.to_string(),
            kem_public_keys: Vec::new(),
            device_name: None,
            model_name: None,
            platform: None,
            os_version: None,
            chip: None,
            remote_video_formats: None,
            sent_at: SwiftDateSeconds::now(),
        }
    }

    fn authenticated_peer(device_id: &str) -> PeerIdentity {
        let signing_public_key = vec![1; 32];
        PeerIdentity {
            device_id: device_id.to_string(),
            public_key_fingerprint:
                skybridge_core::crypto::signature::compute_authoritative_public_key_fingerprint(
                    skybridge_core::crypto::signature::SignatureAlgorithm::Ed25519,
                    &signing_public_key,
                ),
            signing_algorithm: skybridge_core::crypto::signature::SignatureAlgorithm::Ed25519,
            signing_public_key,
            kem_public_key: vec![2; 32],
            platform: skybridge_core::discovery::Platform::Linux,
            protocol_version: "1".to_string(),
        }
    }

    #[test]
    fn pairing_requires_an_authenticated_matching_peer() {
        let settings = AppSettings::default();
        let payload = pairing_payload("peer-1");
        assert!(validate_inbound_webrtc_peer(&settings, &payload, None).is_err());

        let mismatch = authenticated_peer("peer-2");
        assert!(validate_inbound_webrtc_peer(&settings, &payload, Some(&mismatch)).is_err());

        let peer = authenticated_peer("peer-1");
        assert_eq!(
            validate_inbound_webrtc_peer(&settings, &payload, Some(&peer)).unwrap(),
            Some("peer-1".to_string())
        );
    }

    #[test]
    fn webrtc_trust_store_loader_propagates_failure() {
        let error = load_webrtc_trust_store(|| {
            Err(TrustError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "trust store blocked",
            )))
        })
        .expect_err("trust-store failure must abort pairing refresh");

        assert!(error.contains("trust store blocked"));
    }

    #[test]
    fn unauthenticated_legacy_servers_remain_view_only() {
        let mut settings = AppSettings::default();
        settings.remote_desktop.allow_control = true;
        assert!(!mac_remote_server_config_from_settings(&settings).allow_input);
        assert!(!vnc_server_config_from_settings(&settings).allow_input);
    }

    #[test]
    fn unsupported_optional_turn_clears_orphaned_credentials() {
        assert_eq!(
            finalize_turn_credentials(
                &[],
                ("dynamic-user", "dynamic-password"),
                &AppSettings::default(),
                false,
            ),
            Ok((Vec::new(), String::new(), String::new()))
        );
    }

    #[test]
    fn unsupported_relay_only_turn_is_rejected() {
        assert!(
            finalize_turn_credentials(
                &[],
                ("dynamic-user", "dynamic-password"),
                &AppSettings::default(),
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn desktop_turn_grants_keep_their_own_servers_and_credentials() {
        let mut settings = AppSettings::default();
        let server = vec![
            "turn:relay.example.test".into(),
            "turns:relay.example.test".into(),
        ];
        let grant = ("issued", "temporary");
        let check = |s: &AppSettings| finalize_turn_credentials(&server, grant, s, true);
        assert_eq!(
            check(&settings).unwrap().0,
            [server[1].clone(), server[0].clone()]
        );
        settings.network.webrtc_turn_url = server[1].clone();
        assert_eq!(check(&settings).unwrap().0, [server[1].clone()]);
        settings.network.webrtc_turn_url = "turns:custom.example.test".into();
        assert!(check(&settings).is_err());
        settings.network.webrtc_turn_username = "local".into();
        assert!(check(&settings).is_err());
        settings.network.webrtc_turn_password = "configured".into();
        assert_eq!(
            check(&settings).unwrap(),
            (
                vec!["turns:custom.example.test".into()],
                "local".into(),
                "configured".into()
            )
        );
        settings.network.webrtc_turn_url.clear();
        assert!(check(&settings).is_err());
        settings = AppSettings::default();
        assert!(finalize_turn_credentials(&server, ("issued", ""), &settings, false).is_err());
        assert!(
            finalize_turn_credentials(
                &["turns:relay.example.test?transport=udp".into()],
                grant,
                &settings,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn turn_fallback_is_limited_to_temporary_availability_failures() {
        assert!(turn_credentials_may_fallback(
            &SignalingControlError::ConnectTimedOut
        ));
        assert!(turn_credentials_may_fallback(
            &SignalingControlError::ServerRejected {
                status: 503,
                class: "server",
            }
        ));
        assert!(!turn_credentials_may_fallback(
            &SignalingControlError::ServerRejected {
                status: 401,
                class: "authentication",
            }
        ));
        assert!(!turn_credentials_may_fallback(
            &SignalingControlError::MalformedResponse { class: "json" }
        ));
        assert!(!turn_credentials_may_fallback(
            &SignalingControlError::InvalidOrigin
        ));
    }

    #[test]
    fn quic_fallback_never_masks_trust_or_protocol_failures() {
        assert!(tcp_error_allows_quic_fallback(
            &P2PError::TransportUnavailable("refused".to_string())
        ));
        assert!(!tcp_error_allows_quic_fallback(
            &P2PError::TrustPolicyViolation("blocked".to_string())
        ));
        assert!(!tcp_error_allows_quic_fallback(&P2PError::Protocol(
            "invalid".to_string()
        )));
    }

    #[test]
    fn connection_name_cleanup_is_exact_idempotent_and_bounded() {
        let connection_names = RwLock::new(HashMap::new());
        for index in 0..256 {
            let connection_id = format!("connection-{index}");
            let peer_name = format!("peer-{index}");
            connection_names
                .write()
                .expect("connection-name registry")
                .insert(connection_id.clone(), peer_name.clone());
            assert_eq!(
                remove_connection_name(&connection_names, &connection_id),
                Some(peer_name)
            );
            assert_eq!(
                remove_connection_name(&connection_names, &connection_id),
                None
            );
        }
        assert!(
            connection_names
                .read()
                .expect("connection-name registry")
                .is_empty()
        );
    }

    #[test]
    fn discovery_reloads_the_signer_even_if_the_name_and_routes_are_unchanged() {
        // The core tests derive both fingerprints from a generated identity.
        // This boundary exercises only publication of a changed public field.
        let initial = "a".repeat(64);
        let classic = "b".repeat(64);
        let config = discovery_config_from_settings(&AppSettings::default());
        let mut discovery = DeviceDiscoveryManager::with_config(
            "desktop-discovery".into(),
            "Desktop".into(),
            initial.clone(),
            config.clone(),
        );
        let caps = discovery.local_device().capabilities.clone();
        assert_ne!(classic, initial);
        for expected in [&classic, &initial] {
            reconcile_discovery_settings(&mut discovery, "Desktop", expected, &caps, &config, None)
                .unwrap();
            assert_eq!(discovery.local_device().public_key_fingerprint, *expected);
            assert!(!discovery.is_running());
        }
    }

    #[test]
    fn tcp_live_policy_snapshot_maps_all_security_gates_together() {
        let mut settings = AppSettings::default();
        settings.security.enable_pqc = true;
        settings.security.allow_classic_only = false;
        settings.security.prefer_hybrid = true;
        settings.security.block_unknown = true;
        settings.security.require_verification = true;

        let policy = connection_security_policy_from_settings(&settings);
        assert!(policy.handshake.require_pqc);
        assert!(!policy.handshake.allow_classic_fallback);
        assert_eq!(policy.handshake.minimum_tier, CryptoTier::NativePqc);
        assert!(policy.trust.block_unknown);
        assert!(policy.trust.require_verification);
    }

    #[test]
    fn settings_crypto_modes_map_to_distinct_local_and_wire_policies() {
        let mut settings = AppSettings::default();

        settings.security.enable_pqc = false;
        settings.security.allow_classic_only = true;
        let classic = connection_security_policy_from_settings(&settings);
        assert!(matches!(
            classic.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::ClassicOnly
        ));
        assert!(!classic.handshake.require_pqc);
        assert!(!classic.handshake.allow_classic_fallback);
        assert_eq!(classic.handshake.minimum_tier, CryptoTier::Classic);
        assert!(webrtc_single_authority_constraint_status(classic).is_none());

        settings.security.enable_pqc = true;
        settings.security.allow_classic_only = true;
        settings.security.prefer_hybrid = false;
        let preferred = connection_security_policy_from_settings(&settings);
        assert!(matches!(
            preferred.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::PqcPreferred {
                preference: PqcSuitePreference::MlKemFirst
            }
        ));
        assert!(!preferred.handshake.require_pqc);
        assert!(preferred.handshake.allow_classic_fallback);
        assert_eq!(preferred.handshake.minimum_tier, CryptoTier::Classic);
        assert!(
            webrtc_single_authority_constraint_status(preferred)
                .is_some_and(|status| status.contains("classic fallback is unavailable"))
        );

        settings.security.allow_classic_only = false;
        settings.security.prefer_hybrid = true;
        let required = connection_security_policy_from_settings(&settings);
        assert!(matches!(
            required.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::PqcRequired {
                preference: PqcSuitePreference::HybridFirst
            }
        ));
        assert!(required.handshake.require_pqc);
        assert!(!required.handshake.allow_classic_fallback);
        assert_eq!(required.handshake.minimum_tier, CryptoTier::NativePqc);
        assert!(webrtc_single_authority_constraint_status(required).is_none());

        settings.security.prefer_qperiapt_beta = true;
        let qperiapt = connection_security_policy_from_settings(&settings);
        assert_eq!(
            qperiapt.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::QPeriaptBetaOnly
        );
        assert!(qperiapt.handshake.require_pqc);
        assert!(!qperiapt.handshake.allow_classic_fallback);
        assert_eq!(qperiapt.handshake.minimum_tier, CryptoTier::QPeriaptPqc);
    }

    #[test]
    fn qperiapt_launch_request_freezes_one_strict_effective_mode() {
        let mut settings = AppSettings::default();
        settings.security.enable_pqc = false;
        settings.security.prefer_qperiapt_beta = false;
        settings.security.allow_classic_only = true;

        apply_qperiapt_launch_mode(&mut settings, true);

        assert!(settings.security.enable_pqc);
        assert!(settings.security.prefer_qperiapt_beta);
        assert!(!settings.security.allow_classic_only);
        settings.validate().expect("coherent effective Q settings");
        let policy = connection_security_policy_from_settings(&settings);
        assert_eq!(
            policy.local_crypto_suite_policy,
            LocalCryptoSuitePolicy::QPeriaptBetaOnly
        );
    }

    #[test]
    fn webrtc_launch_rejects_mixed_generation_settings_inputs() {
        type WebRtcLaunchMutation = (&'static str, fn(&mut AppSettings));

        let initial = AppSettings::default();
        assert!(webrtc_session_launch_inputs_unchanged(&initial, &initial));
        let mut narrower = initial.clone();
        narrower.security.webrtc_suite = Some(skybridge_ui::WebRtcPqcSuite::MlKem768);
        assert!(!webrtc_session_launch_inputs_unchanged(&initial, &narrower));

        let mutations: &[WebRtcLaunchMutation] = &[
            ("device name", |settings| {
                settings.device.name.push_str("-changed")
            }),
            ("PQC enablement", |settings| {
                settings.security.enable_pqc = !settings.security.enable_pqc
            }),
            ("PQC preference", |settings| {
                settings.security.prefer_hybrid = !settings.security.prefer_hybrid
            }),
            ("Q-Periapt beta", |settings| {
                settings.security.prefer_qperiapt_beta = !settings.security.prefer_qperiapt_beta
            }),
            ("classic fallback", |settings| {
                settings.security.allow_classic_only = !settings.security.allow_classic_only
            }),
            ("verification requirement", |settings| {
                settings.security.require_verification = !settings.security.require_verification
            }),
            ("unknown-peer policy", |settings| {
                settings.security.block_unknown = !settings.security.block_unknown
            }),
            ("WebRTC enablement", |settings| {
                settings.network.enable_webrtc = !settings.network.enable_webrtc
            }),
            ("signaling WebSocket", |settings| {
                settings.network.webrtc_signaling_url.push_str("-changed")
            }),
            ("signaling control plane", |settings| {
                settings
                    .network
                    .webrtc_signaling_server_url
                    .push_str("-changed")
            }),
            ("signaling client credential", |settings| {
                settings.network.webrtc_client_api_key.push_str("-changed")
            }),
            ("STUN endpoint", |settings| {
                settings.network.webrtc_stun_url.push_str("-changed")
            }),
            ("TURN endpoint", |settings| {
                settings.network.webrtc_turn_url.push_str("-changed")
            }),
            ("TURN username", |settings| {
                settings.network.webrtc_turn_username.push_str("-changed")
            }),
            ("TURN password", |settings| {
                settings.network.webrtc_turn_password.push_str("-changed")
            }),
            ("relay-only policy", |settings| {
                settings.deployment.relay_only_webrtc = !settings.deployment.relay_only_webrtc
            }),
        ];
        for (name, mutate) in mutations {
            let mut changed = initial.clone();
            mutate(&mut changed);
            assert!(
                !webrtc_session_launch_inputs_unchanged(&initial, &changed),
                "{name} must not cross a WebRTC launch generation"
            );
        }

        let mut unrelated = initial.clone();
        unrelated.network.quic_port = unrelated.network.quic_port.saturating_add(1);
        assert!(webrtc_session_launch_inputs_unchanged(&initial, &unrelated));
    }

    fn transfer_id() -> String {
        "00000000-0000-0000-0000-000000000001".to_string()
    }

    #[test]
    fn webrtc_file_wire_shapes_are_operation_specific() {
        let mut metadata = CrossNetworkFileTransferMessage::new(
            CrossNetworkFileTransferOp::Metadata,
            transfer_id(),
        );
        metadata.sender_device_id = Some("peer-1".to_string());
        metadata.file_name = Some("empty.bin".to_string());
        metadata.file_size = Some(0);
        metadata.chunk_size = Some(64 * 1024);
        metadata.total_chunks = Some(0);
        assert!(validate_webrtc_file_operation_shape(metadata.clone()).is_ok());

        metadata.chunk_index = Some(0);
        assert!(validate_webrtc_file_operation_shape(metadata).is_err());

        let mut chunk =
            CrossNetworkFileTransferMessage::new(CrossNetworkFileTransferOp::Chunk, transfer_id());
        chunk.chunk_index = Some(0);
        chunk.chunk_data = Some(vec![7; 16]);
        chunk.chunk_sha256 = Some(vec![0; 32]);
        chunk.raw_size = Some(16);
        assert!(validate_webrtc_file_operation_shape(chunk.clone()).is_ok());
        chunk.file_sha256 = Some(vec![0; 32]);
        assert!(validate_webrtc_file_operation_shape(chunk).is_err());

        assert!(
            validate_optional_visible_field("senderDeviceName", Some("safe peer"), 256).is_ok()
        );
        assert!(
            validate_optional_visible_field("senderDeviceName", Some("peer\u{202e}name"), 256)
                .is_err()
        );

        let uppercase_alias = "ABCDEFAB-CDEF-ABCD-EFAB-CDEFABCDEFAB";
        for operation in [
            CrossNetworkFileTransferOp::Metadata,
            CrossNetworkFileTransferOp::Chunk,
            CrossNetworkFileTransferOp::Complete,
        ] {
            let message =
                CrossNetworkFileTransferMessage::new(operation, uppercase_alias.to_string());
            assert!(
                validate_webrtc_file_operation_shape(message).is_err(),
                "uppercase UUID alias must be rejected for {operation:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn signaling_restores_expired_session_once_and_preserves_authority_errors() {
        const NAME: &str = "webrtc_security_tests::signaling_restores_expired_session_once_and_preserves_authority_errors";
        if std::env::var_os("SKYBRIDGE_TEST_SIGNALING_REFRESH").is_none() {
            let status = std::process::Command::new("python3")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/signaling_refresh.py"
                ))
                .arg(std::env::current_exe().unwrap())
                .arg(NAME)
                .status()
                .unwrap();
            assert!(
                status.success(),
                "isolated signaling refresh fixture failed"
            );
            return;
        }
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
        assert!(
            home.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("skybridge-test-refresh-")
        );
        assert_eq!(
            std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap(),
            home.join("DATA_HOME")
        );
        assert_eq!(
            std::env::var("SUPABASE_URL").unwrap(),
            "https://signaling-refresh-fixture.supabase.co"
        );
        let mut service = AuthenticationService::new().unwrap();
        assert!(service.load_persisted_session().unwrap().is_none());
        service
            .login_email("expired@example.invalid", "synthetic")
            .await
            .unwrap();
        assert!(matches!(
            service.load_persisted_session(),
            Err(AuthError::TokenExpired)
        ));
        let auth = tokio::sync::Mutex::new(service);
        let (host, join) = tokio::join!(
            signaling_user_auth_context(&auth),
            signaling_user_auth_context(&auth)
        );
        for context in [host.unwrap(), join.unwrap()] {
            assert_eq!(
                context.bearer_token.as_deref(),
                Some("fresh-fixture-access")
            );
            assert_eq!(context.tenant_id.as_deref(), Some("fixture-user"));
        }
        for case in ["transient", "revoked"] {
            let mut service = auth.lock().await;
            service
                .login_email(&format!("{case}@example.invalid"), "synthetic")
                .await
                .unwrap();
            drop(service);
            assert!(signaling_user_auth_context(&auth).await.is_err());
            let mut service = auth.lock().await;
            match case {
                "transient" => assert!(matches!(
                    service.load_persisted_session(),
                    Err(AuthError::TokenExpired)
                )),
                _ => assert!(service.load_persisted_session().unwrap().is_none()),
            }
        }
    }

    #[tokio::test]
    async fn aborted_review_cannot_authorize_or_remove_identically_reannounced_file() {
        let (dashboard_tx, _) = dashboard_ui_channel();
        let (ui_tx, _) = bounded_ui_channel("test-ui", 8);
        let (pairing_tx, _) = tokio::sync::mpsc::channel(1);
        let state = WebRtcSessionState::new(
            dashboard_tx,
            ui_tx,
            pairing_tx,
            RuntimeSettings::new(AppSettings::default()),
        );
        let id = transfer_id();
        let original = Arc::new(WebRtcFileMetadataBinding {
            owner_transcript: vec![8; 32],
            transfer_id: id.clone(),
            file_name: "fixture.bin".into(),
            file_size: 1,
            chunk_size: 1,
            total_chunks: 1,
            sender_device_id: "test-peer".into(),
            sender_device_name: None,
        });
        state
            .pending_transfers
            .lock()
            .await
            .insert(id.clone(), Arc::clone(&original));
        abort_webrtc_inbound_transfer(&state, &id).await;
        assert!(!pending_webrtc_metadata_is_current(&state, &original).await);
        let next = Arc::new(original.as_ref().clone());
        state
            .pending_transfers
            .lock()
            .await
            .insert(id, Arc::clone(&next));
        assert!(!pending_webrtc_metadata_is_current(&state, &original).await);
        remove_pending_webrtc_metadata(&state, &original).await;
        assert!(pending_webrtc_metadata_is_current(&state, &next).await);
    }

    #[test]
    fn android_merkle_fields_are_only_accepted_as_a_complete_proof_on_completion() {
        let mut message = CrossNetworkFileTransferMessage::new(
            CrossNetworkFileTransferOp::Complete,
            transfer_id(),
        );
        message.received_bytes = Some(7);
        message.file_sha256 = Some(vec![1; 32]);
        assert!(matches!(
            validate_webrtc_file_operation_shape(message.clone()),
            Ok(ValidatedWebRtcFileOperation::Complete { proof: None, .. })
        ));
        message.merkle_root = Some(vec![2; 32]);
        assert!(validate_webrtc_file_operation_shape(message.clone()).is_err());
        message.merkle_root_signature = Some(vec![3; 32]);
        message.merkle_root_signature_alg = Some("hmac-sha256-session-v1".into());
        assert!(matches!(
            validate_webrtc_file_operation_shape(message.clone()),
            Ok(ValidatedWebRtcFileOperation::Complete { proof: Some(_), .. })
        ));
        message.op = CrossNetworkFileTransferOp::MetadataAck;
        assert!(validate_webrtc_file_operation_shape(message).is_err());
    }

    #[test]
    fn terminal_file_receipts_replay_only_an_exact_completion() {
        let receipt = WebRtcTerminalFileReceipt {
            proof: None,
            owner_transcript: vec![8; 32],
            transfer_id: transfer_id(),
            completion_received_bytes: 4,
            completion_sha256: [1; 32],
            committed_received_bytes: 4,
            committed_sha256: [1; 32],
        };
        let mut receipts = WebRtcTerminalFileReceipts::default();
        receipts.insert(receipt.clone()).unwrap();
        receipts.insert(receipt.clone()).unwrap();
        let acknowledgement = completion_ack_from_receipt(&receipt);
        assert_eq!(acknowledgement.received_bytes, Some(4));
        assert_eq!(acknowledgement.file_sha256, Some(vec![1; 32]));

        let different_proof = WebRtcTerminalFileReceipt {
            proof: FileMerkleProof::from_wire(
                Some(&[1; 32]),
                Some(&[2; 32]),
                Some("hmac-sha256-session-v1"),
            )
            .unwrap(),
            ..receipt.clone()
        };
        assert!(receipts.insert(different_proof).is_err());
        let conflicting = WebRtcTerminalFileReceipt {
            completion_sha256: [2; 32],
            ..receipt
        };
        assert!(receipts.insert(conflicting).is_err());
    }

    #[test]
    fn terminal_file_receipts_expire_without_unbounded_session_growth() {
        let transfer_id = transfer_id();
        let receipt = WebRtcTerminalFileReceipt {
            proof: None,
            owner_transcript: vec![8; 32],
            transfer_id: transfer_id.clone(),
            completion_received_bytes: 4,
            completion_sha256: [1; 32],
            committed_received_bytes: 4,
            committed_sha256: [1; 32],
        };
        let mut receipts = WebRtcTerminalFileReceipts::default();
        receipts.insert(receipt).unwrap();
        receipts
            .receipts
            .get_mut(&transfer_id)
            .expect("stored receipt")
            .expires_at = tokio::time::Instant::now();
        assert!(receipts.get(&transfer_id).is_none());
        assert!(receipts.has_capacity_for(&transfer_id));
    }

    #[test]
    fn oversized_router_payload_is_terminal_without_queueing() {
        let (router_tx, mut router_rx) = tokio::sync::mpsc::channel(1);
        let (terminal_tx, terminal_rx) =
            tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        submit_webrtc_router_event(
            &router_tx,
            &terminal_tx,
            WebRtcRouterEvent::AppPayload(
                skybridge_core::webrtc::AppSecurePacketType::AppControl,
                vec![0; MAX_WEBRTC_ROUTER_PAYLOAD_BYTES + 1],
            ),
        );
        assert!(router_rx.try_recv().is_err());
        assert!(
            terminal_rx
                .borrow()
                .clone()
                .and_then(WebRtcRouterTermination::into_error)
                .as_deref()
                .is_some_and(|reason| {
                    reason.contains("exceeded") && reason.contains("router limit")
                })
        );
    }

    #[test]
    fn full_router_queue_transitions_to_terminal() {
        let (router_tx, _router_rx) = tokio::sync::mpsc::channel(1);
        let (terminal_tx, terminal_rx) =
            tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        submit_webrtc_router_event(
            &router_tx,
            &terminal_tx,
            WebRtcRouterEvent::HandshakeEstablished,
        );
        submit_webrtc_router_event(
            &router_tx,
            &terminal_tx,
            WebRtcRouterEvent::HandshakeEstablished,
        );
        assert!(
            terminal_rx
                .borrow()
                .clone()
                .and_then(WebRtcRouterTermination::into_error)
                .as_deref()
                .is_some_and(|reason| { reason.contains("router ingress rejected") })
        );
    }

    #[tokio::test]
    async fn legitimate_application_burst_waits_in_order_with_the_original_queue_budget() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(MAX_WEBRTC_ROUTER_QUEUE_ITEMS);
        let (terminal, _) = tokio::sync::watch::channel(None);
        let kind = skybridge_core::webrtc::AppSecurePacketType::AppControl;
        for number in 0..MAX_WEBRTC_ROUTER_QUEUE_ITEMS {
            tx.try_send(WebRtcRouterEvent::AppPayload(kind, vec![number as u8]))
                .unwrap();
        }
        let next = reserve_webrtc_payload(tx.clone(), terminal.subscribe(), 1);
        tokio::pin!(next);
        assert!(futures::poll!(&mut next).is_pending());
        assert!(
            matches!(rx.recv().await, Some(WebRtcRouterEvent::AppPayload(_, data)) if data == [0])
        );
        next.await.unwrap().send(WebRtcRouterEvent::AppPayload(
            kind,
            vec![MAX_WEBRTC_ROUTER_QUEUE_ITEMS as u8],
        ));
        for expected in 1..=MAX_WEBRTC_ROUTER_QUEUE_ITEMS {
            assert!(
                matches!(rx.recv().await, Some(WebRtcRouterEvent::AppPayload(_, data)) if data == [expected as u8])
            );
        }
        assert!(
            reserve_webrtc_payload(
                tx.clone(),
                terminal.subscribe(),
                MAX_WEBRTC_ROUTER_PAYLOAD_BYTES + 1
            )
            .await
            .is_err()
        );
        terminal.send_replace(Some(WebRtcRouterTermination::PeerLeft));
        assert!(
            reserve_webrtc_payload(tx, terminal.subscribe(), 1)
                .await
                .is_err()
        );
    }

    #[test]
    fn router_accepts_exact_payload_limit_and_rejects_closed_receiver() {
        let (router_tx, mut router_rx) = tokio::sync::mpsc::channel(1);
        let (terminal_tx, terminal_rx) =
            tokio::sync::watch::channel(None::<WebRtcRouterTermination>);
        submit_webrtc_router_event(
            &router_tx,
            &terminal_tx,
            WebRtcRouterEvent::AppPayload(
                skybridge_core::webrtc::AppSecurePacketType::AppControl,
                vec![0; MAX_WEBRTC_ROUTER_PAYLOAD_BYTES],
            ),
        );
        assert!(matches!(
            router_rx.try_recv(),
            Ok(WebRtcRouterEvent::AppPayload(_, payload))
                if payload.len() == MAX_WEBRTC_ROUTER_PAYLOAD_BYTES
        ));
        assert!(terminal_rx.borrow().is_none());

        drop(router_rx);
        submit_webrtc_router_event(
            &router_tx,
            &terminal_tx,
            WebRtcRouterEvent::HandshakeEstablished,
        );
        assert!(
            terminal_rx
                .borrow()
                .clone()
                .and_then(WebRtcRouterTermination::into_error)
                .as_deref()
                .is_some_and(|reason| reason.contains("closed"))
        );
    }

    #[test]
    fn a_later_leave_cannot_turn_a_failed_transport_into_a_clean_exit() {
        let (tx, mut rx) = tokio::sync::watch::channel(None);
        assert!(terminate_webrtc_router(
            &tx,
            WebRtcRouterTermination::Failed("transport closed".into())
        ));
        assert!(!terminate_webrtc_router(
            &tx,
            WebRtcRouterTermination::PeerLeft
        ));
        let cause = pending_webrtc_terminal_reason(&mut rx).expect("terminal cause");
        let error = aggregate_webrtc_session_result(cause.into_error(), Ok(()), Ok(()), Ok(()))
            .expect_err("a dropped transport is a failure");
        assert!(error.contains("transport closed"));
    }

    #[test]
    fn router_terminal_reason_is_first_writer_wins() {
        let (router_tx, _router_rx) = tokio::sync::mpsc::channel(1);
        let (terminal_tx, terminal_rx) = tokio::sync::watch::channel(Some(
            WebRtcRouterTermination::Failed("first terminal".into()),
        ));
        submit_webrtc_router_event(
            &router_tx,
            &terminal_tx,
            WebRtcRouterEvent::AppPayload(
                skybridge_core::webrtc::AppSecurePacketType::AppControl,
                vec![0; MAX_WEBRTC_ROUTER_PAYLOAD_BYTES + 1],
            ),
        );
        assert_eq!(
            terminal_rx
                .borrow()
                .clone()
                .and_then(WebRtcRouterTermination::into_error)
                .as_deref(),
            Some("first terminal")
        );
    }

    #[test]
    fn ultrastream_wire_codec_requires_the_resolved_encoder_codec() {
        assert_eq!(
            ultrastream_codec_from_encoder(VideoCodec::H264).unwrap(),
            UltraStreamCodec::H264
        );
        assert_eq!(
            ultrastream_codec_from_encoder(VideoCodec::H265).unwrap(),
            UltraStreamCodec::Hevc
        );
        assert!(ultrastream_codec_from_encoder(VideoCodec::Auto).is_err());
        assert!(ultrastream_codec_from_encoder(VideoCodec::Av1).is_err());
    }

    #[test]
    fn an_old_code_owner_cannot_clear_or_restore_a_replacement() {
        let now = tokio::time::Instant::now();
        let mut view = ConnectionCodeDisplay::default();
        assert!(view.update("old".into(), "OLD123".into(), now, true));
        let later = now + Duration::from_secs(1);
        assert!(view.update("new".into(), "NEW123".into(), later, true));
        assert!(!view.update("old".into(), "OLD123".into(), now, false));
        assert_eq!(view.code.as_deref(), Some("NEW123"));
        assert!(view.update("new".into(), "NEW123".into(), later, false));
        assert!(view.code.is_none());
        assert!(!view.update("old".into(), "OLD123".into(), now, true));
        assert!(view.code.is_none());
    }

    #[test]
    fn dropping_a_code_owner_revokes_even_an_unrendered_code() {
        let (sender, receiver) = dashboard_ui_channel();
        let owner =
            ConnectionCodeDisplayOwner::publish("session".into(), "ABC123".into(), sender).unwrap();
        drop(owner);
        let events = receiver.drain().unwrap();
        assert_eq!(events.len(), 1);
        assert!(
            matches!(&events[0], DashboardUiEvent::CrossNetworkCode { owner, active: false, .. } if owner == "session")
        );
        assert!(dashboard_event_is_terminal(&events[0]));
        assert!(!dashboard_event_is_evictable_progress(&events[0]));
    }

    #[test]
    fn hosting_a_code_does_not_start_the_protocol_handshake_clock() {
        let started = tokio::time::Instant::now();
        let mut budget =
            WebRtcNegotiationBudget::from_lease(started, 600, Duration::from_secs(600)).unwrap();
        assert!(!budget.expired(started + Duration::from_secs(90)));
        assert!(budget.failure_message().contains("peer transport"));
        let ready = started + Duration::from_secs(90);
        budget.start_handshake(ready).unwrap();
        assert!(!budget.expired(ready + Duration::from_secs(29)));
        assert!(budget.expired(ready + Duration::from_secs(30)));
        assert!(budget.failure_message().contains("protocol handshake"));
    }

    #[test]
    fn transport_readiness_never_extends_an_expired_or_started_budget() {
        let started = tokio::time::Instant::now();
        for seconds in [0, -1] {
            assert!(
                WebRtcNegotiationBudget::from_lease(started, seconds, Duration::from_secs(600))
                    .is_err()
            );
        }
        let mut expired =
            WebRtcNegotiationBudget::from_lease(started, 10, Duration::from_secs(600)).unwrap();
        assert!(
            expired
                .start_handshake(started + Duration::from_secs(10))
                .is_err()
        );
        let mut budget =
            WebRtcNegotiationBudget::from_lease(started, 86_400, Duration::from_secs(600)).unwrap();
        assert!(budget.expired(started + Duration::from_secs(600)));
        let ready = started + Duration::from_secs(10);
        budget.start_handshake(ready).unwrap();
        assert!(
            budget
                .start_handshake(ready + Duration::from_secs(20))
                .is_err()
        );
        assert!(budget.expired(ready + Duration::from_secs(30)));
        let join =
            WebRtcNegotiationBudget::from_lease(started, 600, WEBRTC_HANDSHAKE_GRACE).unwrap();
        assert!(join.expired(started + Duration::from_secs(30)));
    }

    #[test]
    fn webrtc_liveness_boundaries_and_pong_ownership_are_exact() {
        assert_eq!(AUTHENTICATED_HEARTBEAT_INTERVAL.as_secs(), 2);
        assert_eq!(AUTHENTICATED_LIVENESS_TIMEOUT.as_secs(), 12);

        let started = tokio::time::Instant::now();
        let mut liveness = WebRtcLivenessState::new();
        liveness.record_authenticated_activity(started);
        assert!(!liveness.is_timed_out(
            started + AUTHENTICATED_LIVENESS_TIMEOUT - std::time::Duration::from_millis(1)
        ));
        assert!(liveness.is_timed_out(started + AUTHENTICATED_LIVENESS_TIMEOUT));

        let ping = liveness.issue_ping().unwrap();
        assert!(liveness.issue_ping().is_none());
        let activity = liveness.last_authenticated_rx.subscribe();
        let before_unmatched = liveness.deadline();
        assert!(!liveness.accept_pong(ping.wrapping_add(1), started));
        assert_eq!(liveness.deadline(), before_unmatched);
        assert!(!activity.has_changed().unwrap());

        let refreshed = started + std::time::Duration::from_secs(5);
        assert!(liveness.accept_pong(ping, refreshed));
        assert_eq!(*activity.borrow(), Some(refreshed));
        assert_eq!(
            liveness.deadline(),
            Some(refreshed + AUTHENTICATED_LIVENESS_TIMEOUT)
        );
        assert!(!liveness.accept_pong(ping, refreshed));
        assert!(liveness.issue_ping().is_some());
    }
}

#[cfg(test)]
mod desktop_logging_tests {
    use super::*;

    #[test]
    fn live_log_threshold_follows_only_published_settings() {
        let mut next = AppSettings::default();
        next.developer.log_level = LogLevel::Warn;
        let settings = RuntimeSettings::new(next.clone());
        // Keep the same dispatcher active during both reloads and emits.
        // Tracing rebuilds the callsite cache inside reload(), before the next event.
        let _dispatcher = tracing::dispatcher::set_default(&settings.diagnostics);
        let active = || {
            [
                tracing::enabled!(tracing::Level::ERROR),
                tracing::enabled!(tracing::Level::WARN),
                tracing::enabled!(tracing::Level::INFO),
                tracing::enabled!(tracing::Level::DEBUG),
                tracing::enabled!(tracing::Level::TRACE),
            ]
        };
        assert_eq!(active(), [true, true, false, false, false]);
        next.developer.verbose_logging = true;
        assert_eq!(active(), [true, true, false, false, false]);
        settings.publish_valid(next.clone()).unwrap();
        assert_eq!(active(), [true, true, true, true, false]);
        next.developer.log_level = LogLevel::Error;
        settings.publish_valid(next.clone()).unwrap();
        assert_eq!(active(), [true, true, true, true, false]);
        next.developer.verbose_logging = false;
        settings.publish_valid(next.clone()).unwrap();
        assert_eq!(active(), [true, false, false, false, false]);
        settings
            .publish_invalid(&std::io::Error::other("Unreadable profile"))
            .unwrap();
        assert_eq!(active(), [true, false, false, false, false]);
        next.developer.log_level = LogLevel::Trace;
        settings.publish_valid(next).unwrap();
        assert_eq!(active(), [true; 5]);
    }
}

#[cfg(test)]
mod discovery_schedule_tests {
    use super::*;

    fn find(w: &gtk::Widget, check: &impl Fn(&gtk::Widget) -> bool) -> Option<gtk::Widget> {
        if check(w) {
            return Some(w.clone());
        }
        let mut child = w.first_child();
        while let Some(widget) = child {
            if let Some(hit) = find(&widget, check) {
                return Some(hit);
            }
            child = widget.next_sibling();
        }
        None
    }

    #[test]
    fn recent_history_tracks_live_sessions_and_only_clears_offline_rows() {
        const MARKER: &str = "GTK history kept a rediscovered and a still-connected device";
        let Some(_root) = crate::private_gtk::session("SKYBRIDGE_RECENT_CHILD", MARKER) else {
            return;
        };
        let page = skybridge_ui::DevicesPage::new();
        let dashboard = skybridge_ui::DashboardPage::new();
        let panel = find(page.widget.upcast_ref(), &|w| {
            w.has_css_class("discovery-recent-card")
        })
        .unwrap();
        let clear = find(&panel, &|w| w.is::<gtk::Button>())
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap();
        let update = |id: &str, phase| {
            dashboard.update_connection_status(ConnectionUpdate {
                message: "test".into(),
                phase,
                connection_id: Some(format!("owner-{id}")),
                peer_id: (phase == ConnectionPhase::Connected).then(|| id.into()),
                peer_name: (phase == ConnectionPhase::Connected).then(|| format!("study-{id}")),
                streaming: None,
            });
            page.update_recent(&dashboard, "local");
        };
        let shown = |id: &str| {
            find(&panel, &|w| {
                w.downcast_ref::<gtk::Label>()
                    .is_some_and(|label| label.text().as_str() == format!("study-{id}"))
            })
            .is_some()
        };
        let observed = DiscoveredDevice::new(
            "id:nearby".into(),
            "Study".into(),
            "a".repeat(64),
            skybridge_core::discovery::Platform::Linux,
        );
        page.update_snapshot(&[], &[observed]);
        for id in ["local", "active", "nearby", "offline"] {
            update(id, ConnectionPhase::Connected);
        }
        assert!(!panel.is_visible());
        for id in ["local", "nearby", "offline"] {
            update(id, ConnectionPhase::Disconnected);
        }
        assert!(
            panel.is_visible()
                && shown("offline")
                && !shown("nearby")
                && !shown("local")
                && !shown("active")
        );
        page.apply_device_presentation(&skybridge_ui::AppearanceSettings {
            hide_offline_devices: true,
            ..Default::default()
        });
        assert!(!panel.is_visible());
        page.apply_device_presentation(&skybridge_ui::AppearanceSettings {
            hide_offline_devices: false,
            ..Default::default()
        });
        assert!(panel.is_visible() && shown("offline"));
        clear.emit_clicked();
        glib::MainContext::default().block_on(async {
            for _ in 0..200 {
                if clear.is_sensitive() {
                    break;
                }
                glib::timeout_future(std::time::Duration::from_millis(10)).await;
            }
        });
        assert!(clear.is_sensitive() && !panel.is_visible() && !shown("offline"));
        page.update_devices(&[]);
        update("active", ConnectionPhase::Failed);
        assert!(shown("active") && shown("nearby") && !shown("offline") && !shown("local"));
        page.reset_recent();
        assert!(!panel.is_visible());
        println!("{MARKER}");
    }

    #[test]
    fn nearby_search_uses_the_displayed_device_and_its_own_addresses() {
        use skybridge_core::discovery::{DiscoveredDevice, Platform};
        const MARKER: &str = "Nearby search selected the displayed TCP and IPv6 identity";
        let Some(_root) = crate::private_gtk::session("SKYBRIDGE_SEARCH_CHILD", MARKER) else {
            return;
        };
        let page = skybridge_ui::DevicesPage::new();
        let panel = find(page.widget.upcast_ref(), &|w| {
            w.has_css_class("devices-surface-panel")
        })
        .unwrap();
        let search = find(&panel, &|w| w.is::<gtk::SearchEntry>())
            .unwrap()
            .downcast::<gtk::SearchEntry>()
            .unwrap();
        let list = find(&panel, &|w| w.has_css_class("device-list"))
            .unwrap()
            .downcast::<gtk::ListBox>()
            .unwrap();
        let selection = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let captured = selection.clone();
        page.set_on_device_activated(move |peer| captured.borrow_mut().push(peer.device_id));
        let unready = DiscoveredDevice::new(
            "no-route".into(),
            "Tablet".into(),
            "a".repeat(64),
            Platform::IOS,
        );
        let mut target = DiscoveredDevice::new(
            "exact".into(),
            "Study Mac".into(),
            "b".repeat(64),
            Platform::MacOS,
        );
        target.addresses.push("192.0.2.36:4200".parse().unwrap());
        target
            .quic_addresses
            .push("[2001:db8::a]:4201".parse().unwrap());
        page.apply_device_presentation(&skybridge_ui::AppearanceSettings {
            connectable_devices_only: true,
            ..Default::default()
        });
        page.update_devices(&[unready, target]);
        let query = |text: &str| {
            search.set_text(text);
            search.emit_by_name::<()>("search-changed", &[]);
            list.row_at_index(0).filter(|r| r.is_child_visible())
        };
        let original = list.row_at_index(0).unwrap();
        assert!(
            query("Tablet").is_none(),
            "the hidden advertisement matched another device's row"
        );
        for needle in [" StuDY ", "192.0.2.36", "2001:DB8::A"] {
            let row = query(needle).expect("connected-capable row missing");
            row.child()
                .unwrap()
                .downcast::<gtk::Button>()
                .unwrap()
                .emit_clicked();
        }
        assert!(query("192.0.2.37").is_none());
        assert_eq!(query(""), Some(original));
        assert_eq!(*selection.borrow(), ["exact", "exact", "exact"]);
        let many = (0..125)
            .map(|i| {
                let mut peer = DiscoveredDevice::new(
                    format!("peer-{i}"),
                    format!("Machine {i}"),
                    "c".repeat(64),
                    Platform::Linux,
                );
                peer.addresses.push("192.0.2.100:4200".parse().unwrap());
                peer
            })
            .collect::<Vec<_>>();
        page.set_memory_optimization(true);
        page.update_devices(&many);
        assert!(list.row_at_index(119).is_some() && list.row_at_index(120).is_none());
        query("Machine 124")
            .unwrap()
            .child()
            .unwrap()
            .downcast::<gtk::Button>()
            .unwrap()
            .emit_clicked();
        assert_eq!(selection.borrow().last().unwrap(), "peer-124");
        assert!(list.row_at_index(1).is_none());
        assert!(query("").is_some());
        assert!(list.row_at_index(119).is_some() && list.row_at_index(120).is_none());
        println!("{MARKER}");
    }

    #[test]
    fn manual_scan_has_a_deadline_and_keeps_launch_policy_off() {
        let mut settings = skybridge_ui::NetworkSettings {
            scan_at_start: false,
            discovery_timeout_secs: 10,
            scan_interval_secs: 30,
            ..Default::default()
        };
        let t = std::time::Instant::now();
        let at = |s| t + std::time::Duration::from_secs(s);
        assert!(!browse_window_is_open(&settings, t, None, t));
        assert!(browse_window_is_open(&settings, t, Some(at(20)), at(29)));
        assert!(!browse_window_is_open(&settings, t, Some(at(20)), at(30)));
        settings.scan_at_start = true;
        assert!(browse_window_is_open(&settings, t, None, at(9)));
        assert!(!browse_window_is_open(&settings, t, None, at(10)));
        assert!(browse_window_is_open(&settings, t, None, at(30)));
        settings.scan_interval_secs = 0;
        assert!(browse_window_is_open(&settings, t, None, at(500)));
    }
}
