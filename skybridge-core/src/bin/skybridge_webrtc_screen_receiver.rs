#![cfg(feature = "webrtc")]

#[path = "support/webrtc_receiver.rs"]
mod webrtc_receiver_support;

use std::collections::HashMap;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rustls::crypto::CryptoProvider;
use serde::Serialize;
use sha2::{Digest, Sha256};
use skybridge_core::auth::{AuthSession, AuthenticationService};
use skybridge_core::crypto::suite::CryptoSuiteId;
use skybridge_core::p2p::{
    AppMessage, ConnectionSecurityPolicy, ConnectionTrustPolicy, HeartbeatPayload, LocalIdentity,
    LocalIdentityStore, PairingIdentityExchangePayload, SwiftDateSeconds,
};
use skybridge_core::remote::{
    AutoDecoder, UltraStreamCodec, UltraStreamDecodedFrame, UltraStreamDecoder, UltraStreamFrame,
    supported_remote_video_formats,
};
use skybridge_core::webrtc::{
    CrossNetworkEvent, IceConfig, ProtocolIdentityBinding, ScreenDataWire, SignalingControlClient,
    SignalingUserAuthContext, SignalingVersionInfo, WebRtcCrossNetworkHandle,
    WebRtcCrossNetworkManager, WebRtcSignalingClientConfig, WebRtcStartParams,
    should_initiate_pqc_rekey, signaling_websocket_url, turn_urls_with_override,
};
use tokio::time::{Instant, interval};
use tracing::info;

use webrtc_receiver_support::{
    CLIENT_API_KEY_ENVIRONMENT, CONNECTION_CODE_ENVIRONMENT, CrossNetworkEventMailbox,
    ReceiverCryptoMode, ensure_event_mailbox_healthy, environment_or_default,
    finish_receiver_session, optional_nonempty_environment, parse_positive_u64_argument,
    receiver_crypto_mode, receiver_deadline_after, reject_secret_argument,
    require_pairing_matches_authenticated_peer, required_secret_environment,
    validate_crypto_mode_flags,
};

const USAGE: &str = concat!(
    "Usage: skybridge-webrtc-screen-receiver ",
    "[--signaling-ws-url <wss://...>] ",
    "[--signaling-http-url <https://...>] [--device-id <id>] ",
    "[--device-name <name>] [--status-file <path>] [--timeout <seconds>] ",
    "[--min-decoded-frames <count>] [--require-pqc|--classic-only]\n",
    "Required environment: SKYBRIDGE_CONNECTION_CODE, SKYBRIDGE_CLIENT_API_KEY\n",
    "The configured WebSocket URL constrains the origin; the server lease selects its URI path."
);

struct Config {
    code: String,
    signaling_ws_url: String,
    signaling_http_url: String,
    client_api_key: String,
    device_id: String,
    device_name: String,
    timeout_seconds: u64,
    require_pqc: bool,
    classic_only: bool,
    status_file: Option<PathBuf>,
    min_decoded_frames: u64,
    bearer_token: Option<String>,
    tenant_id: Option<String>,
}

struct CliOptions {
    signaling_ws_url: Option<String>,
    signaling_http_url: Option<String>,
    device_id: Option<String>,
    device_name: Option<String>,
    timeout_seconds: u64,
    require_pqc: bool,
    classic_only: bool,
    status_file: Option<PathBuf>,
    min_decoded_frames: u64,
}

struct ScreenSuccess {
    frames_total: u64,
    frames_decoded: u64,
    format: String,
}

struct StatusReporter {
    status_file: Option<PathBuf>,
}

impl StatusReporter {
    fn new(status_file: Option<PathBuf>) -> Self {
        Self { status_file }
    }

    fn reset(&self) -> Result<()> {
        if let Some(path) = &self.status_file {
            let parent = path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            std::fs::create_dir_all(&parent)
                .with_context(|| format!("create status directory {}", parent.display()))?;
            std::fs::write(path, "")
                .with_context(|| format!("reset status file {}", path.display()))?;
        }
        Ok(())
    }

    fn append(&self, line: impl AsRef<str>) -> Result<()> {
        let rendered = format!(
            "[{}] {}\n",
            time::UtcDateTime::now()
                .replace_nanosecond(0)?
                .format(&time::format_description::well_known::Rfc3339)?,
            line.as_ref()
        );
        info!("{}", line.as_ref());
        if let Some(path) = &self.status_file {
            let parent = path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            std::fs::create_dir_all(&parent)
                .with_context(|| format!("create status directory {}", parent.display()))?;
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("open status file {}", path.display()))?;
            file.write_all(rendered.as_bytes())
                .with_context(|| format!("append status file {}", path.display()))?;
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider());
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .compact()
        .init();

    let config = parse_args()?;
    let signaling_version_info =
        SignalingVersionInfo::from_environment().context("load signaling version configuration")?;
    let reporter = StatusReporter::new(config.status_file.clone());
    reporter.reset()?;
    reporter.append("boot role=linux-screen-receiver")?;

    let ReceiverCryptoMode {
        identity_suites,
        policy,
        local_crypto_suite_policy,
        exact_offered_suites,
    } = receiver_crypto_mode(config.require_pqc, config.classic_only)?;
    let identity = LocalIdentityStore::load_or_generate(identity_suites)
        .context("load_or_generate local identity")?;
    if !config.device_id.trim().is_empty() && config.device_id.trim() != identity.device_id() {
        bail!("configured device ID does not match the persistent local identity");
    }
    let device_id = identity.device_id().to_string();

    let control_path_signing_algorithm = local_crypto_suite_policy.control_path_signing_algorithm();
    let protocol_public_key = identity
        .signing_public_key(control_path_signing_algorithm)
        .ok_or_else(|| anyhow!("missing signaling authority public key"))?;
    let binding = ProtocolIdentityBinding::new(
        device_id.clone(),
        control_path_signing_algorithm,
        protocol_public_key,
    )?;
    let control = SignalingControlClient::new(
        config.signaling_http_url.clone(),
        Some(config.client_api_key.clone()),
        signaling_version_info.clone(),
    )?
    .with_user_auth(config.bearer_token.clone(), config.tenant_id.clone())?;
    let lookup = control
        .lookup_connection_code(&config.code, &binding, &identity)
        .await
        .context("lookup_connection_code")?;
    let signaling_cfg = WebRtcSignalingClientConfig::new(
        signaling_websocket_url(
            &config.signaling_ws_url,
            &lookup.ws_path,
            &lookup.session_id,
            &signaling_version_info,
        )?,
        lookup.session_id.clone(),
        lookup.responder_token.clone(),
        signaling_version_info,
    )?;
    let ice = fetch_ice_config(&control, Some(&lookup.turn_admission_token), &device_id)
        .await
        .context("fetch validated TURN credentials")?;

    let mut manager = WebRtcCrossNetworkManager::new();
    let (event_mailbox, mut evt_rx, mut evt_terminal_rx) = CrossNetworkEventMailbox::bounded();
    manager.on_event(move |evt| event_mailbox.try_send(evt));

    let handle = Arc::new(
        manager
            .start_answerer(WebRtcStartParams {
                session_id: lookup.session_id.clone(),
                local_device_id: device_id.clone(),
                signaling_cfg,
                signaling_server_origin: Some(lookup.signaling_server_origin.clone()),
                ice,
                identity: identity.clone(),
                security_policy: ConnectionSecurityPolicy::with_local_crypto_suite_policy(
                    policy,
                    local_crypto_suite_policy,
                    ConnectionTrustPolicy::default(),
                ),
                control_path_signing_algorithm,
                exact_offered_suites: exact_offered_suites.clone(),
                peer_device_id_hint: Some(lookup.initiator_device_id.clone()),
                expected_peer_fingerprint: Some(
                    lookup.initiator_protocol_public_key_fingerprint.clone(),
                ),
                current_path_remote_authority: lookup.remote_authority(),
            })
            .await
            .context("start_answerer")?,
    );

    let primary_result: Result<ScreenSuccess> = async {
        let local_formats = supported_remote_video_formats();
        reporter.append(format!("local-formats {}", local_formats.join(",")))?;

    let deadline = Instant::from_std(receiver_deadline_after(
        std::time::Instant::now(),
        config.timeout_seconds,
    )?);
    let mut heartbeat = interval(Duration::from_secs(2));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut sent_pairing = false;
    let mut frames_total: u64 = 0;
    let mut frames_decoded: u64 = 0;
    let mut app_payloads_seen: u64 = 0;
    let mut remote_messages_seen: u64 = 0;
    let mut last_format = String::new();
    let mut window_frames: u64 = 0;
    let mut window_start = Instant::now();
    let mut decoder = Some(AutoDecoder::new().context("initialize screen smoke decoder")?);

    loop {
        ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
        tokio::select! {
            biased;
            changed = evt_terminal_rx.changed() => {
                changed.map_err(|_| anyhow!("event terminal owner closed"))?;
                ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
            }
            _ = tokio::time::sleep_until(deadline) => {
                bail!("timeout waiting for WebRTC screen frames");
            }
            _ = heartbeat.tick() => {
                let hb = AppMessage::Heartbeat(HeartbeatPayload {
                    account_display_name: None,
                    nebula_id: None,
                    sent_at: SwiftDateSeconds::now(),
                    device_id: Some(identity.device_id().to_string()),
                    device_name: Some(config.device_name.clone()),
                    model_name: Some("Ubuntu Smoke".to_string()),
                    platform: Some("Ubuntu".to_string()),
                    os_version: None,
                    chip: None,
                    remote_video_formats: Some(local_formats.clone()),
                });
                send_json(handle.as_ref(), &hb).await?;
                reporter.append(format!(
                    "heartbeat-sent formats={}",
                    local_formats.join(",")
                ))?;
            }
            maybe_evt = evt_rx.recv() => {
                let Some(evt) = maybe_evt else {
                    bail!("event channel closed");
                };

                match evt {
                    CrossNetworkEvent::TransportReady { .. } => {
                        reporter.append("transport-ready")?;
                    }
                    CrossNetworkEvent::PeerHintResolved {
                        peer_device_id,
                        expected_peer_fingerprint,
                        ..
                    } => {
                        reporter.append(format!(
                            "peer-hint peer={} fingerprint={}",
                            peer_device_id,
                            expected_peer_fingerprint.unwrap_or_else(|| "-".to_string())
                        ))?;
                    }
                    CrossNetworkEvent::HandshakeEstablished {
                        peer_device_id,
                        ..
                    } => {
                        let negotiated_suite = handle.negotiated_suite().await;
                        let suite = negotiated_suite
                            .map(|suite| format!("{:?}", suite))
                            .unwrap_or_else(|| "unknown".to_string());
                        reporter.append(format!(
                            "handshake peer={} suite={}",
                            peer_device_id.unwrap_or_else(|| "-".to_string()),
                            suite
                        ))?;
                        if !sent_pairing {
                            let pairing_identity = build_pairing_identity_exchange(
                                handle.as_ref(),
                                &identity,
                                &config.device_name,
                                &local_formats,
                            )
                            .await;
                            send_json(
                                handle.as_ref(),
                                &pairing_identity,
                            )
                            .await?;
                            sent_pairing = true;
                        }

                        if frames_decoded >= config.min_decoded_frames
                            && (!config.require_pqc
                                || negotiated_suite.is_some_and(|suite| suite.is_pqc()))
                        {
                            ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
                            return Ok(ScreenSuccess {
                                frames_total,
                                frames_decoded,
                                format: last_format.clone(),
                            });
                        }
                    }
                    CrossNetworkEvent::RekeyCommitted {
                        peer_device_id,
                        suite,
                        ..
                    } => {
                        reporter.append(format!(
                            "rekey-committed peer={} suite={:?}",
                            peer_device_id.unwrap_or_else(|| "-".to_string()),
                            suite
                        ))?;
                        if frames_decoded >= config.min_decoded_frames
                            && (!config.require_pqc || suite.is_pqc())
                        {
                            ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
                            return Ok(ScreenSuccess {
                                frames_total,
                                frames_decoded,
                                format: last_format.clone(),
                            });
                        }
                    }
                    CrossNetworkEvent::RekeyRejected { reason, .. } => {
                        reporter.append(format!(
                            "rekey-not-started reason={:?} existing-session=preserved",
                            reason
                        ))?;
                    }
                    CrossNetworkEvent::Status { message, .. } => {
                        reporter.append(format!("status {message}"))?;
                    }
                    CrossNetworkEvent::PeerLeft { .. } => {
                        bail!("authenticated peer left before screen validation completed");
                    }
                    CrossNetworkEvent::Failed { error, .. } => {
                        bail!("webrtc failed: {error}");
                    }
                    CrossNetworkEvent::AppPayload { data, packet_type, .. } => {
                        let decoded = skybridge_core::webrtc::decode_application_payload(packet_type, &data)?;
                        app_payloads_seen += 1;
                        if app_payloads_seen <= 5 {
                            reporter.append(format!("app-payload bytes={}", data.len()))?;
                        }
                        if let skybridge_core::webrtc::DecodedApplicationPayload::Control(app_msg) = decoded {
                            match app_msg {
                                AppMessage::AuthenticatedRouteBinding(payload) => {
                                    handle.validate_authenticated_route_binding(&payload).await?;
                                }
                                AppMessage::PairingIdentityExchange(payload) => {
                                    require_pairing_matches_authenticated_peer(
                                        handle.as_ref(),
                                        &payload,
                                    )
                                    .await?;
                                    if let Some(remote_formats) = payload.remote_video_formats.as_ref() {
                                        reporter.append(format!(
                                            "peer-formats formats={}",
                                            remote_formats.join(",")
                                        ))?;
                                    }
                                    if !sent_pairing {
                                        let pairing_identity = build_pairing_identity_exchange(
                                            handle.as_ref(),
                                            &identity,
                                            &config.device_name,
                                            &local_formats,
                                        )
                                        .await;
                                        send_json(
                                            handle.as_ref(),
                                            &pairing_identity,
                                        )
                                        .await?;
                                        sent_pairing = true;
                                    }
                                    maybe_start_outbound_pqc_rekey(
                                        handle.as_ref(),
                                        &identity,
                                        &payload,
                                        &reporter,
                                    )
                                    .await?;
                                }
                                AppMessage::Heartbeat(payload) => {
                                    if let Some(remote_formats) = payload.remote_video_formats.as_ref() {
                                        reporter.append(format!(
                                            "peer-heartbeat formats={}",
                                            remote_formats.join(",")
                                        ))?;
                                    }
                                }
                                _ => {}
                            }
                            continue;
                        }

                        let screen = match decoded {
                            skybridge_core::webrtc::DecodedApplicationPayload::Screen(screen) => screen,
                            skybridge_core::webrtc::DecodedApplicationPayload::Remote(_) => continue,
                            _ => bail!("screen receiver received a different authenticated subsystem"),
                        };
                        remote_messages_seen += 1;
                        if remote_messages_seen <= 10 {
                            reporter.append(format!("screen-message bytes={}", data.len()))?;
                        }

                        let format = normalized_format(&screen);
                        if format != last_format {
                            reporter.append(format!(
                                "screen-format format={} width={} height={} payload_bytes={}",
                                format,
                                screen.width,
                                screen.height,
                                screen.image_data.len()
                            ))?;
                            last_format = format.clone();
                        }

                        frames_total += 1;
                        window_frames += 1;

                        match try_decode_screen_data(&screen, decoder.as_mut()) {
                            Ok(true) => {
                                frames_decoded += 1;
                                if frames_decoded == 1 {
                                    reporter.append(format!(
                                        "decode-ok format={} width={} height={}",
                                        format,
                                        screen.width,
                                        screen.height
                                    ))?;
                                }
                            }
                            Ok(false) => {}
                            Err(err) => bail!(
                                "screen decode failed format={} error={}",
                                format,
                                err
                            ),
                        }

                        let elapsed = window_start.elapsed().as_secs_f64();
                        if elapsed >= 3.0 {
                            reporter.append(format!(
                                "stream-stats frames={} decoded={} fps={:.1} last_format={}",
                                frames_total,
                                frames_decoded,
                                window_frames as f64 / elapsed,
                                last_format
                            ))?;
                            window_start = Instant::now();
                            window_frames = 0;
                        }

                        if frames_decoded >= config.min_decoded_frames {
                            if config.require_pqc
                                && !handle
                                    .negotiated_suite()
                                    .await
                                    .is_some_and(|suite| suite.is_pqc())
                            {
                                reporter.append(format!(
                                    "waiting-pqc frames={} decoded={} suite=classic",
                                    frames_total,
                                    frames_decoded
                                ))?;
                                continue;
                            }
                            ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
                            return Ok(ScreenSuccess {
                                frames_total,
                                frames_decoded,
                                format: last_format.clone(),
                            });
                        }
                    }
                }
            }
        }
        }
    }
    .await;
    finish_receiver_session(primary_result, handle.as_ref(), |success| {
        reporter.append(format!(
            "success frames={} decoded={} format={}",
            success.frames_total, success.frames_decoded, success.format
        ))
    })
    .await
}

fn parse_args() -> Result<Config> {
    let cli = parse_cli_args(std::env::args().skip(1))?;
    let code = required_secret_environment(CONNECTION_CODE_ENVIRONMENT)?;
    let client_api_key = required_secret_environment(CLIENT_API_KEY_ENVIRONMENT)?;
    let signaling_ws_url = match cli.signaling_ws_url {
        Some(value) => value,
        None => environment_or_default(
            "SKYBRIDGE_SIGNALING_WEBSOCKET_URL",
            "wss://api.nebula-technologies.net/ws",
        )?,
    };
    let signaling_http_url = match cli.signaling_http_url {
        Some(value) => value,
        None => environment_or_default(
            "SKYBRIDGE_SIGNALING_SERVER_URL",
            "https://api.nebula-technologies.net",
        )?,
    };
    let device_id = match cli.device_id {
        Some(value) => value,
        None => optional_nonempty_environment("SKYBRIDGE_DEVICE_ID")?.unwrap_or_default(),
    };
    let device_name = match cli.device_name {
        Some(value) => value,
        None => environment_or_default("SKYBRIDGE_DEVICE_NAME", "Ubuntu Screen Smoke")?,
    };
    let status_file = match cli.status_file {
        Some(path) => Some(path),
        None => optional_nonempty_environment("SKYBRIDGE_SMOKE_STATUS_FILE")?.map(PathBuf::from),
    };
    let environment_auth = SignalingUserAuthContext::from_environment()
        .context("load signaling authentication environment")?;
    let (bearer_token, tenant_id) = match environment_auth {
        Some(context) => {
            let (token, tenant) = context.into_parts();
            (Some(token), Some(tenant))
        }
        None => match persisted_auth_context()? {
            Some(session) => (
                Some(session.token.access_token().to_string()),
                Some(session.user.user_id.clone()),
            ),
            None => (None, None),
        },
    };

    Ok(Config {
        code,
        signaling_ws_url,
        signaling_http_url,
        client_api_key,
        device_id,
        device_name,
        timeout_seconds: cli.timeout_seconds,
        require_pqc: cli.require_pqc,
        classic_only: cli.classic_only,
        status_file,
        min_decoded_frames: cli.min_decoded_frames,
        bearer_token,
        tenant_id,
    })
}

fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<CliOptions> {
    let mut signaling_ws_url = None::<String>;
    let mut signaling_http_url = None::<String>;
    let mut device_id = None::<String>;
    let mut device_name = None::<String>;
    let mut timeout_seconds = 120u64;
    let mut require_pqc = false;
    let mut classic_only = false;
    let mut status_file = None::<PathBuf>;
    let mut min_decoded_frames = 20u64;

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        reject_secret_argument(&arg)?;
        match arg.as_str() {
            "--signaling-ws-url" => {
                signaling_ws_url = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("missing value for --signaling-ws-url"))?,
                )
            }
            "--signaling-http-url" => {
                signaling_http_url = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("missing value for --signaling-http-url"))?,
                )
            }
            "--device-id" => {
                device_id = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("missing value for --device-id"))?,
                )
            }
            "--device-name" => {
                device_name = Some(
                    args.next()
                        .ok_or_else(|| anyhow!("missing value for --device-name"))?,
                )
            }
            "--timeout" => timeout_seconds = parse_positive_u64_argument("--timeout", args.next())?,
            "--status-file" => {
                status_file = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| anyhow!("missing value for --status-file"))?,
                ))
            }
            "--min-decoded-frames" => {
                min_decoded_frames =
                    parse_positive_u64_argument("--min-decoded-frames", args.next())?
            }
            "--require-pqc" => require_pqc = true,
            "--classic-only" => classic_only = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => bail!("unknown arg: {}", other),
        }
    }

    validate_crypto_mode_flags(require_pqc, classic_only)?;

    Ok(CliOptions {
        signaling_ws_url,
        signaling_http_url,
        device_id,
        device_name,
        timeout_seconds,
        require_pqc,
        classic_only,
        status_file,
        min_decoded_frames,
    })
}

fn persisted_auth_context() -> Result<Option<AuthSession>> {
    let mut auth = AuthenticationService::new().context("initialize authentication service")?;
    Ok(auth
        .load_persisted_session()
        .context("load persisted authentication session")?
        .cloned())
}

async fn send_json<T: Serialize>(handle: &WebRtcCrossNetworkHandle, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    handle.send_app_payload(bytes)?;
    Ok(())
}

async fn maybe_start_outbound_pqc_rekey(
    handle: &WebRtcCrossNetworkHandle,
    identity: &LocalIdentity,
    payload: &PairingIdentityExchangePayload,
    reporter: &StatusReporter,
) -> Result<()> {
    let locally_allowed_suites = handle.locally_allowed_suites().await;
    if !locally_allowed_suites.iter().any(CryptoSuiteId::is_pqc) {
        return Ok(());
    }
    let peer_kem_keys = payload
        .kem_public_keys
        .iter()
        .filter_map(|key| {
            CryptoSuiteId::from_wire_id(key.suite_wire_id)
                .filter(|suite| locally_allowed_suites.contains(suite))
                .map(|suite| (suite, key.public_key.clone()))
        })
        .collect::<HashMap<_, _>>();
    if peer_kem_keys.is_empty() {
        return Ok(());
    }

    let force_rekey =
        match optional_nonempty_environment("SKYBRIDGE_SMOKE_FORCE_PQC_REKEY")?.as_deref() {
            None | Some("0") => false,
            Some("1") => true,
            Some(_) => bail!("SKYBRIDGE_SMOKE_FORCE_PQC_REKEY must be exactly 0 or 1"),
        };

    let should_initiate = if force_rekey {
        reporter.append(format!("pqc-rekey-force peer={}", payload.device_id))?;
        true
    } else {
        let Some(should_initiate) =
            should_initiate_pqc_rekey(Some(identity.device_id()), Some(payload.device_id.as_str()))
        else {
            reporter.append(format!(
                "pqc-rekey-wait-election peer={}",
                payload.device_id
            ))?;
            return Ok(());
        };
        should_initiate
    };

    if !should_initiate {
        reporter.append(format!(
            "pqc-rekey-await-inbound peer={}",
            payload.device_id
        ))?;
        return Ok(());
    }

    if optional_nonempty_environment("SKYBRIDGE_SMOKE_ROLE")?.is_some() {
        let mut digests = peer_kem_keys
            .iter()
            .map(|(suite, public_key)| {
                let digest = hex::encode(Sha256::digest(public_key));
                format!("0x{:04x}:{}", suite.wire_id(), &digest[..16])
            })
            .collect::<Vec<_>>();
        digests.sort();
        println!("🧪 linux peer KEM digests={}", digests.join(","));
    }

    match handle
        .start_outbound_pqc_rekey(Some(payload.device_id.clone()), peer_kem_keys)
        .await
    {
        Ok(true) => reporter.append(format!("pqc-rekey-start peer={}", payload.device_id))?,
        Ok(false) => {}
        Err(err) => {
            reporter.append(format!(
                "pqc-rekey-start-failed peer={} error={}",
                payload.device_id, err
            ))?;
            return Err(anyhow!(err)).with_context(|| {
                format!("start outbound PQC rekey for peer {}", payload.device_id)
            });
        }
    }
    Ok(())
}

async fn build_pairing_identity_exchange(
    handle: &WebRtcCrossNetworkHandle,
    identity: &LocalIdentity,
    device_name: &str,
    remote_video_formats: &[String],
) -> AppMessage {
    AppMessage::PairingIdentityExchange(PairingIdentityExchangePayload {
        file_transfer_port: None,
        capabilities: None,
        account_display_name: None,
        nebula_id: None,
        protocol_identity_public_keys: Some(identity.advertised_protocol_identity_keys()),
        device_id: identity.device_id().to_string(),
        kem_public_keys: handle.advertised_pqc_kem_public_keys().await,
        device_name: Some(device_name.to_string()),
        model_name: Some("Ubuntu Screen Smoke".to_string()),
        platform: Some("Ubuntu".to_string()),
        os_version: None,
        chip: None,
        remote_video_formats: Some(remote_video_formats.to_vec()),
        sent_at: SwiftDateSeconds::now(),
    })
}

fn normalized_format(screen: &ScreenDataWire) -> String {
    let raw = screen.format.as_deref().unwrap_or("").trim().to_lowercase();
    if raw.is_empty() && looks_like_jpeg(&screen.image_data) {
        "jpeg".to_string()
    } else {
        raw
    }
}

fn looks_like_jpeg(bytes: &[u8]) -> bool {
    bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF
}

fn try_decode_screen_data(
    screen: &ScreenDataWire,
    decoder: Option<&mut AutoDecoder>,
) -> Result<bool> {
    if screen.image_data.is_empty() {
        bail!("screen payload must not be empty");
    }

    let width = screen.width.max(1).min(i32::from(u16::MAX)) as u16;
    let height = screen.height.max(1).min(i32::from(u16::MAX)) as u16;
    let format = normalized_format(screen);

    match format.as_str() {
        "bgra" => {
            let expected = width as usize * height as usize * 4;
            if screen.image_data.len() != expected {
                bail!(
                    "BGRA payload length mismatch: expected {} got {}",
                    expected,
                    screen.image_data.len()
                );
            }
            Ok(true)
        }
        "h264" | "hevc" => {
            let codec = if format == "h264" {
                UltraStreamCodec::H264
            } else {
                UltraStreamCodec::Hevc
            };
            let Some(decoder) = decoder else {
                bail!("decoder unavailable for {}", format);
            };
            let frame = UltraStreamFrame {
                codec,
                frame_id: 0,
                timestamp_ms: 0,
                width,
                height,
                data: screen.image_data.clone(),
            };
            match decoder
                .decode(&frame)
                .map_err(|err| anyhow!(err.to_string()))?
            {
                UltraStreamDecodedFrame::Bgra { .. } => Ok(true),
                UltraStreamDecodedFrame::Encoded(_) => Ok(false),
            }
        }
        "jpeg" | "image/jpeg" => {
            let mut jpeg = jpeg_decoder::Decoder::new(Cursor::new(&screen.image_data));
            let pixels = jpeg.decode().context("jpeg decode")?;
            let info = jpeg
                .info()
                .ok_or_else(|| anyhow!("jpeg info unavailable after decode"))?;
            if pixels.is_empty() {
                bail!("jpeg decode produced no pixels");
            }
            if info.width != width || info.height != height {
                bail!(
                    "jpeg dimensions mismatch: expected {}x{} got {}x{}",
                    width,
                    height,
                    info.width,
                    info.height
                );
            }
            Ok(true)
        }
        _ => bail!("unsupported screen payload format {format:?}"),
    }
}

async fn fetch_ice_config(
    control: &SignalingControlClient,
    turn_admission_token: Option<&str>,
    device_id: &str,
) -> Result<IceConfig> {
    let credentials = control
        .fetch_turn_credentials(turn_admission_token, Some(device_id))
        .await?;
    let turn_urls = turn_urls_with_override(&credentials.uris, "")?;
    if turn_urls.is_empty() {
        return Err(anyhow!("TURN service returned no supported endpoint"));
    }
    Ok(IceConfig {
        stun_url: "stun:54.92.79.99:3478".to_string(),
        turn_urls,
        turn_username: credentials.username,
        turn_password: credentials.password,
        relay_only: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_cli_error(args: &[&str]) -> String {
        match parse_cli_args(args.iter().map(|value| (*value).to_string())) {
            Ok(_) => panic!("invalid CLI arguments must be rejected"),
            Err(error) => error.to_string(),
        }
    }

    #[test]
    fn secret_arguments_are_rejected_without_echoing_values() {
        let secret = "never-echo-this-secret";
        for args in [
            vec!["--code", secret],
            vec!["--client-api-key", secret],
            vec!["--code=never-echo-this-secret"],
            vec!["--client-api-key=never-echo-this-secret"],
        ] {
            let error = parse_cli_error(&args);
            assert!(error.contains("is not accepted"));
            assert!(!error.contains(secret));
        }
    }

    #[test]
    fn usage_exposes_only_environment_based_secret_input() {
        assert!(!USAGE.contains("--code"));
        assert!(!USAGE.contains("--client-api-key"));
        assert!(USAGE.contains(CONNECTION_CODE_ENVIRONMENT));
        assert!(USAGE.contains(CLIENT_API_KEY_ENVIRONMENT));
    }

    #[test]
    fn timeout_and_frame_count_are_positive_and_accept_u64_maximum() {
        for (flag, value) in [("--timeout", "0"), ("--min-decoded-frames", "0")] {
            assert!(
                parse_cli_args([flag, value].into_iter().map(str::to_string)).is_err(),
                "{flag}=0 must fail closed"
            );
        }

        let maximum_text = u64::MAX.to_string();
        let maximum = parse_cli_args(
            [
                "--timeout",
                maximum_text.as_str(),
                "--min-decoded-frames",
                maximum_text.as_str(),
            ]
            .into_iter()
            .map(str::to_string),
        )
        .unwrap();
        assert_eq!(maximum.timeout_seconds, u64::MAX);
        assert_eq!(maximum.min_decoded_frames, u64::MAX);
    }

    #[test]
    fn crypto_mode_flags_are_mutually_exclusive_in_the_screen_parser() {
        let error = parse_cli_error(&["--require-pqc", "--classic-only"]);
        assert!(error.contains("mutually exclusive"));
    }

    #[test]
    fn require_pqc_selects_strict_policy_before_screen_start() {
        let policy = receiver_crypto_mode(true, false).unwrap().policy;
        assert!(policy.require_pqc);
        assert!(!policy.allow_classic_fallback);
        assert!(policy.allows_suite(CryptoSuiteId::XWingAes256GcmMlDsa65));
        assert!(!policy.allows_suite(CryptoSuiteId::X25519Aes256GcmEd25519));
    }

    #[test]
    fn classic_only_uses_an_exact_classic_session_allowlist() {
        let mode = receiver_crypto_mode(false, true).unwrap();
        assert_eq!(mode.identity_suites, CryptoSuiteId::classic());
        assert_eq!(
            mode.exact_offered_suites.as_deref(),
            Some(CryptoSuiteId::classic())
        );
    }
}
