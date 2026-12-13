#![cfg(feature = "webrtc")]

#[path = "support/webrtc_receiver.rs"]
mod webrtc_receiver_support;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use rustls::crypto::CryptoProvider;
use serde::Serialize;
use skybridge_core::auth::{AuthSession, AuthenticationService};
use skybridge_core::crypto::suite::CryptoSuiteId;
use skybridge_core::p2p::{
    AppMessage, ConnectionSecurityPolicy, ConnectionTrustPolicy, LocalIdentity, LocalIdentityStore,
    PairingIdentityExchangePayload, SwiftDateSeconds,
};
use skybridge_core::remote::supported_remote_video_formats;
use skybridge_core::transfer::{
    AtomicInboundFile, InboundTransferGovernor, InboundTransferLimits, InboundTransferSpec,
};
use skybridge_core::webrtc::{
    CrossNetworkEvent, CrossNetworkFileTransferMessage, CrossNetworkFileTransferOp, IceConfig,
    ProtocolIdentityBinding, SignalingControlClient, SignalingUserAuthContext,
    SignalingVersionInfo, WebRtcCrossNetworkHandle, WebRtcCrossNetworkManager,
    WebRtcSignalingClientConfig, WebRtcStartParams, should_initiate_pqc_rekey,
    signaling_websocket_url, turn_urls_with_override,
};
use tracing::{info, warn};

use webrtc_receiver_support::{
    CLIENT_API_KEY_ENVIRONMENT, CONNECTION_CODE_ENVIRONMENT, CrossNetworkEventMailbox,
    ReceiverCryptoMode, ensure_event_mailbox_healthy, environment_or_default,
    finish_receiver_session, optional_nonempty_environment, parse_positive_u64_argument,
    receiver_crypto_mode, receiver_deadline_after, reject_secret_argument,
    require_pairing_matches_authenticated_peer, required_secret_environment,
    validate_crypto_mode_flags,
};

const USAGE: &str = concat!(
    "Usage: skybridge-webrtc-file-receiver --output-dir <dir> ",
    "[--signaling-ws-url <wss://...>] ",
    "[--signaling-http-url <https://...>] [--device-id <id>] ",
    "[--device-name <name>] [--timeout <seconds>] ",
    "[--require-pqc|--classic-only]\n",
    "Required environment: SKYBRIDGE_CONNECTION_CODE, SKYBRIDGE_CLIENT_API_KEY\n",
    "The configured WebSocket URL constrains the origin; the server lease selects its URI path."
);

struct Config {
    code: String,
    output_dir: PathBuf,
    signaling_ws_url: String,
    signaling_http_url: String,
    client_api_key: String,
    device_id: String,
    device_name: String,
    timeout_seconds: u64,
    require_pqc: bool,
    classic_only: bool,
    bearer_token: Option<String>,
    tenant_id: Option<String>,
}

struct CliOptions {
    output_dir: PathBuf,
    signaling_ws_url: Option<String>,
    signaling_http_url: Option<String>,
    device_id: Option<String>,
    device_name: Option<String>,
    timeout_seconds: u64,
    require_pqc: bool,
    classic_only: bool,
}

struct ReceiveState {
    transfer_id: String,
    file_name: String,
    file_size: i64,
    total_chunks: u64,
    transaction: AtomicInboundFile,
}

struct ReceiveSuccess {
    file_name: String,
    final_path: PathBuf,
    file_size: u64,
    total_chunks: u64,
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
    tokio::fs::create_dir_all(&config.output_dir)
        .await
        .with_context(|| format!("create output dir {}", config.output_dir.display()))?;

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

    let primary_result: Result<ReceiveSuccess> = async {
        let deadline = receiver_deadline_after(Instant::now(), config.timeout_seconds)?;
        let mut inbound: HashMap<String, ReceiveState> = HashMap::new();
        let inbound_governor = InboundTransferGovernor::new(InboundTransferLimits::default())?;
        let mut sent_pairing = false;

        while Instant::now() < deadline {
            ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
            let timeout = deadline.saturating_duration_since(Instant::now());
            let evt = tokio::time::timeout(timeout, async {
                loop {
                    tokio::select! {
                        biased;
                        changed = evt_terminal_rx.changed() => {
                            changed.map_err(|_| anyhow!("event terminal owner closed"))?;
                            ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
                        }
                        maybe_evt = evt_rx.recv() => {
                            return maybe_evt.ok_or_else(|| anyhow!("event channel closed"));
                        }
                    }
                }
            })
            .await
            .context("timeout waiting for a cross-network event")??;

            match evt {
                CrossNetworkEvent::TransportReady { .. } => {
                    info!("transport ready");
                }
                CrossNetworkEvent::PeerHintResolved {
                    peer_device_id,
                    expected_peer_fingerprint,
                    ..
                } => {
                    info!(
                        "peer hint resolved peer={} fingerprint={}",
                        peer_device_id,
                        expected_peer_fingerprint.unwrap_or_else(|| "-".to_string())
                    );
                }
                CrossNetworkEvent::HandshakeEstablished { peer_device_id, .. } => {
                    enforce_required_pqc(config.require_pqc, handle.negotiated_suite().await)?;
                    info!(
                        "handshake established peer={}",
                        peer_device_id.unwrap_or_else(|| "-".to_string())
                    );
                    if !sent_pairing {
                        let pairing_identity = build_pairing_identity_exchange(
                            handle.as_ref(),
                            &identity,
                            &config.device_name,
                        )
                        .await;
                        send_json(handle.as_ref(), &pairing_identity).await?;
                        sent_pairing = true;
                    }
                }
                CrossNetworkEvent::RekeyCommitted {
                    peer_device_id,
                    suite,
                    ..
                } => {
                    enforce_required_pqc(config.require_pqc, Some(suite))?;
                    info!(
                        "rekey committed peer={} suite={:?}",
                        peer_device_id.unwrap_or_else(|| "-".to_string()),
                        suite
                    );
                }
                CrossNetworkEvent::RekeyRejected { reason, .. } => {
                    warn!(
                        "rekey not started reason={:?}; existing session preserved",
                        reason
                    );
                }
                CrossNetworkEvent::Status { message, .. } => {
                    info!("status {}", message);
                }
                CrossNetworkEvent::PeerLeft { .. } => {
                    bail!("authenticated peer left before file transfer completed");
                }
                CrossNetworkEvent::Failed { error, .. } => {
                    bail!("webrtc failed: {error}");
                }
                CrossNetworkEvent::AppPayload {
                    data, packet_type, ..
                } => {
                    let decoded =
                        skybridge_core::webrtc::decode_application_payload(packet_type, &data)?;
                    if let skybridge_core::webrtc::DecodedApplicationPayload::Control(app_msg) =
                        decoded
                    {
                        if let AppMessage::AuthenticatedRouteBinding(payload) = &app_msg {
                            handle.validate_authenticated_route_binding(payload).await?;
                        }
                        if let AppMessage::PairingIdentityExchange(payload) = app_msg {
                            require_pairing_matches_authenticated_peer(handle.as_ref(), &payload)
                                .await?;
                            if !sent_pairing {
                                let pairing_identity = build_pairing_identity_exchange(
                                    handle.as_ref(),
                                    &identity,
                                    &config.device_name,
                                )
                                .await;
                                send_json(handle.as_ref(), &pairing_identity).await?;
                                sent_pairing = true;
                            }
                            maybe_start_outbound_pqc_rekey(handle.as_ref(), &identity, &payload)
                                .await?;
                        }
                        continue;
                    }

                    let skybridge_core::webrtc::DecodedApplicationPayload::FileTransfer(msg) =
                        decoded
                    else {
                        bail!("file receiver received a different authenticated subsystem");
                    };
                    if msg.version != 1 {
                        bail!("unsupported file wire version {}", msg.version);
                    }

                    match msg.op {
                        CrossNetworkFileTransferOp::Metadata => {
                            if msg.chunk_index.is_some()
                                || msg.chunk_data.is_some()
                                || msg.chunk_sha256.is_some()
                                || msg.raw_size.is_some()
                                || msg.received_bytes.is_some()
                                || msg.file_sha256.is_some()
                                || msg.message.is_some()
                            {
                                bail!("metadata contains fields from another operation");
                            }
                            let peer_identity = handle.peer_identity().await.ok_or_else(|| {
                                anyhow!("file metadata arrived without authenticated peer")
                            })?;
                            let sender_device_id = msg
                                .sender_device_id
                                .as_deref()
                                .ok_or_else(|| anyhow!("missing sender_device_id"))?;
                            if sender_device_id != peer_identity.device_id {
                                bail!("file sender does not match authenticated peer");
                            }
                            let file_name = msg
                                .file_name
                                .as_deref()
                                .ok_or_else(|| anyhow!("missing file_name"))?;
                            let file_size = u64::try_from(
                                msg.file_size.ok_or_else(|| anyhow!("missing file_size"))?,
                            )
                            .map_err(|_| anyhow!("file_size must be non-negative"))?;
                            let chunk_size = usize::try_from(
                                msg.chunk_size
                                    .ok_or_else(|| anyhow!("missing chunk_size"))?,
                            )
                            .map_err(|_| anyhow!("chunk_size must be positive"))?;
                            let total_chunks = u64::try_from(
                                msg.total_chunks
                                    .ok_or_else(|| anyhow!("missing total_chunks"))?,
                            )
                            .map_err(|_| anyhow!("total_chunks must be non-negative"))?;
                            let transfer_id = msg.transfer_id.clone();
                            if inbound.contains_key(&transfer_id) {
                                bail!("duplicate metadata for active transfer");
                            }
                            let spec = InboundTransferSpec::new(
                                transfer_id.clone(),
                                file_name,
                                file_size,
                                chunk_size,
                                total_chunks,
                                None,
                                inbound_governor.limits(),
                            )?;
                            let final_path = config.output_dir.join(file_name);
                            let transaction = AtomicInboundFile::create(
                                final_path,
                                false,
                                spec,
                                &inbound_governor,
                            )
                            .await?;
                            inbound.insert(
                                transfer_id.clone(),
                                ReceiveState {
                                    transfer_id: transfer_id.clone(),
                                    file_name: file_name.to_string(),
                                    file_size: i64::try_from(file_size)
                                        .map_err(|_| anyhow!("file size is not representable"))?,
                                    total_chunks,
                                    transaction,
                                },
                            );

                            let ack = CrossNetworkFileTransferMessage::new(
                                CrossNetworkFileTransferOp::MetadataAck,
                                transfer_id,
                            );
                            send_file_json(handle.as_ref(), &ack).await?;
                            info!("metadata accepted file={} size={}", file_name, file_size);
                        }
                        CrossNetworkFileTransferOp::Chunk => {
                            if msg.sender_device_id.is_some()
                                || msg.sender_device_name.is_some()
                                || msg.file_name.is_some()
                                || msg.file_size.is_some()
                                || msg.chunk_size.is_some()
                                || msg.total_chunks.is_some()
                                || msg.mime_type.is_some()
                                || msg.received_bytes.is_some()
                                || msg.file_sha256.is_some()
                                || msg.message.is_some()
                            {
                                bail!("chunk contains fields from another operation");
                            }
                            let idx = u64::try_from(
                                msg.chunk_index
                                    .ok_or_else(|| anyhow!("missing chunk_index"))?,
                            )
                            .map_err(|_| anyhow!("chunk_index must be non-negative"))?;
                            let data = msg
                                .chunk_data
                                .ok_or_else(|| anyhow!("missing chunk_data"))?;
                            if data.is_empty() {
                                bail!("chunk_data must not be empty");
                            }
                            if let Some(raw_size) = msg.raw_size {
                                let raw_size = usize::try_from(raw_size)
                                    .map_err(|_| anyhow!("raw_size must be non-negative"))?;
                                if raw_size != data.len() {
                                    bail!("raw_size does not match chunk_data");
                                }
                            }
                            let chunk_sha256 = msg
                                .chunk_sha256
                                .as_deref()
                                .ok_or_else(|| anyhow!("missing chunk_sha256"))?;
                            let Some(state) = inbound.get_mut(&msg.transfer_id) else {
                                bail!("chunk for unknown transfer {}", msg.transfer_id);
                            };
                            state
                                .transaction
                                .write_chunk(
                                    &msg.transfer_id,
                                    idx,
                                    state.total_chunks,
                                    &data,
                                    chunk_sha256,
                                )
                                .await?;
                            let mut ack = CrossNetworkFileTransferMessage::new(
                                CrossNetworkFileTransferOp::ChunkAck,
                                state.transfer_id.clone(),
                            );
                            ack.chunk_index = Some(
                                i32::try_from(idx)
                                    .map_err(|_| anyhow!("chunk index is not representable"))?,
                            );
                            ack.received_bytes =
                                Some(i64::try_from(state.transaction.bytes_written()).map_err(
                                    |_| anyhow!("received byte count is not representable"),
                                )?);
                            send_file_json(handle.as_ref(), &ack).await?;
                        }
                        CrossNetworkFileTransferOp::Complete => {
                            if msg.sender_device_id.is_some()
                                || msg.sender_device_name.is_some()
                                || msg.file_name.is_some()
                                || msg.file_size.is_some()
                                || msg.chunk_size.is_some()
                                || msg.total_chunks.is_some()
                                || msg.mime_type.is_some()
                                || msg.chunk_index.is_some()
                                || msg.chunk_data.is_some()
                                || msg.chunk_sha256.is_some()
                                || msg.raw_size.is_some()
                                || msg.message.is_some()
                            {
                                bail!("complete contains fields from another operation");
                            }
                            ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
                            let Some(state) = inbound.remove(&msg.transfer_id) else {
                                bail!("complete for unknown transfer {}", msg.transfer_id);
                            };
                            if msg.received_bytes != Some(state.file_size) {
                                bail!("completion byte count does not match metadata");
                            }
                            let file_sha256 = msg
                                .file_sha256
                                .as_deref()
                                .ok_or_else(|| anyhow!("missing file_sha256"))?;
                            let committed = state
                                .transaction
                                .commit(&state.transfer_id, file_sha256)
                                .await?;
                            ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
                            let mut ack = CrossNetworkFileTransferMessage::new(
                                CrossNetworkFileTransferOp::CompleteAck,
                                state.transfer_id.clone(),
                            );
                            ack.received_bytes = Some(
                                i64::try_from(committed.file_size())
                                    .map_err(|_| anyhow!("committed size is not representable"))?,
                            );
                            ack.file_sha256 = Some(committed.sha256().to_vec());
                            send_file_json(handle.as_ref(), &ack).await?;
                            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                            ensure_event_mailbox_healthy(&mut evt_terminal_rx)?;
                            return Ok(ReceiveSuccess {
                                file_name: state.file_name,
                                final_path: committed.final_path().to_path_buf(),
                                file_size: committed.file_size(),
                                total_chunks: state.total_chunks,
                            });
                        }
                        CrossNetworkFileTransferOp::Cancel => {
                            let state = inbound
                                .remove(&msg.transfer_id)
                                .ok_or_else(|| anyhow!("cancel for unknown transfer"))?;
                            state.transaction.abort().await?;
                            warn!("transfer cancelled id={}", msg.transfer_id);
                        }
                        CrossNetworkFileTransferOp::Error => {
                            bail!(
                                "sender reported error transfer={} message={}",
                                msg.transfer_id,
                                msg.message.unwrap_or_else(|| "-".to_string())
                            );
                        }
                        CrossNetworkFileTransferOp::MetadataAck
                        | CrossNetworkFileTransferOp::ChunkAck
                        | CrossNetworkFileTransferOp::CompleteAck => {
                            bail!("unexpected response operation on receiver request path")
                        }
                    }
                }
            }
        }

        bail!("timeout waiting for transfer");
    }
    .await;
    finish_receiver_session(primary_result, handle.as_ref(), |success| {
        info!(
            "receive complete file={} path={} bytes={} chunks={}",
            success.file_name,
            success.final_path.display(),
            success.file_size,
            success.total_chunks
        );
        println!("RECEIVED_FILE={}", success.final_path.display());
        Ok(())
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
        None => environment_or_default("SKYBRIDGE_DEVICE_NAME", "Ubuntu Smoke")?,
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
        output_dir: cli.output_dir,
        signaling_ws_url,
        signaling_http_url,
        client_api_key,
        device_id,
        device_name,
        timeout_seconds: cli.timeout_seconds,
        require_pqc: cli.require_pqc,
        classic_only: cli.classic_only,
        bearer_token,
        tenant_id,
    })
}

fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<CliOptions> {
    let mut output_dir = None::<PathBuf>;
    let mut signaling_ws_url = None::<String>;
    let mut signaling_http_url = None::<String>;
    let mut device_id = None::<String>;
    let mut device_name = None::<String>;
    let mut timeout_seconds = 180u64;
    let mut require_pqc = false;
    let mut classic_only = false;

    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        reject_secret_argument(&arg)?;
        match arg.as_str() {
            "--output-dir" => output_dir = args.next().map(PathBuf::from),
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
        output_dir: output_dir.ok_or_else(|| anyhow!("--output-dir is required"))?,
        signaling_ws_url,
        signaling_http_url,
        device_id,
        device_name,
        timeout_seconds,
        require_pqc,
        classic_only,
    })
}

fn enforce_required_pqc(require_pqc: bool, negotiated: Option<CryptoSuiteId>) -> Result<()> {
    if !require_pqc {
        return Ok(());
    }
    let suite =
        negotiated.ok_or_else(|| anyhow!("PQC-required handshake has no negotiated suite"))?;
    if !suite.is_pqc() || !suite.is_negotiable() {
        bail!(
            "PQC-required handshake negotiated unacceptable suite {:#06x}",
            suite.wire_id()
        );
    }
    Ok(())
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

async fn send_file_json(
    handle: &WebRtcCrossNetworkHandle,
    value: &CrossNetworkFileTransferMessage,
) -> Result<()> {
    handle.send_app_payload_for(
        serde_json::to_vec(value)?,
        skybridge_core::webrtc::AppSecurePacketType::FileTransfer,
    )?;
    Ok(())
}

async fn maybe_start_outbound_pqc_rekey(
    handle: &WebRtcCrossNetworkHandle,
    identity: &LocalIdentity,
    payload: &PairingIdentityExchangePayload,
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

    let Some(should_initiate) =
        should_initiate_pqc_rekey(Some(identity.device_id()), Some(payload.device_id.as_str()))
    else {
        info!(
            "pqc rekey waiting for stable initiator election peer={}",
            payload.device_id
        );
        return Ok(());
    };

    if !should_initiate {
        info!(
            "pqc rekey elected peer as initiator; waiting inbound peer={}",
            payload.device_id
        );
        return Ok(());
    }

    let started = handle
        .start_outbound_pqc_rekey(Some(payload.device_id.clone()), peer_kem_keys)
        .await
        .with_context(|| format!("start outbound PQC rekey for peer {}", payload.device_id))?;
    if started {
        info!("outbound PQC rekey started peer={}", payload.device_id);
    }
    Ok(())
}

async fn build_pairing_identity_exchange(
    handle: &WebRtcCrossNetworkHandle,
    identity: &LocalIdentity,
    device_name: &str,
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
        model_name: Some("Ubuntu Smoke".to_string()),
        platform: Some("Ubuntu".to_string()),
        os_version: None,
        chip: None,
        remote_video_formats: Some(supported_remote_video_formats()),
        sent_at: SwiftDateSeconds::now(),
    })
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
    fn timeout_argument_is_positive_and_accepts_the_u64_maximum() {
        assert!(
            parse_cli_args(
                ["--output-dir", "/tmp", "--timeout", "0"]
                    .into_iter()
                    .map(str::to_string),
            )
            .is_err()
        );
        let maximum_text = u64::MAX.to_string();
        let maximum = parse_cli_args(
            ["--output-dir", "/tmp", "--timeout", maximum_text.as_str()]
                .into_iter()
                .map(str::to_string),
        )
        .unwrap();
        assert_eq!(maximum.timeout_seconds, u64::MAX);
    }

    #[test]
    fn require_pqc_selects_strict_policy() {
        let policy = receiver_crypto_mode(true, false).unwrap().policy;
        assert!(policy.require_pqc);
        assert!(!policy.allow_classic_fallback);
        assert!(policy.allows_suite(CryptoSuiteId::XWingAes256GcmMlDsa65));
        assert!(!policy.allows_suite(CryptoSuiteId::X25519Aes256GcmEd25519));
    }

    #[test]
    fn crypto_mode_flags_are_mutually_exclusive() {
        assert!(receiver_crypto_mode(true, true).is_err());
        let error = parse_cli_error(&["--output-dir", "/tmp", "--require-pqc", "--classic-only"]);
        assert!(error.contains("mutually exclusive"));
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

    #[test]
    fn required_pqc_rejects_missing_classic_and_parse_only_suites() {
        assert!(enforce_required_pqc(true, None).is_err());
        assert!(enforce_required_pqc(true, Some(CryptoSuiteId::X25519Aes256GcmEd25519)).is_err());
        assert!(
            enforce_required_pqc(
                true,
                Some(CryptoSuiteId::QPeriaptContextBoundAes256GcmMlDsa65),
            )
            .is_err()
        );
        assert!(enforce_required_pqc(true, Some(CryptoSuiteId::XWingAes256GcmMlDsa65)).is_ok());
    }
}
