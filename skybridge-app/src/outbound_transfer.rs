//! One user-selected draft shared by authenticated classic and WebRTC file sessions.

use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use skybridge_core::{
    transfer::{
        FileTransferEngine, PreparedOutgoingFile, TransferKeyStore,
        classic::{ClassicAttempt, ClassicSend, ClassicTarget},
    },
    webrtc::{
        AppSecurePacketType, CrossNetworkFileTransferMessage as Message,
        CrossNetworkFileTransferOp as Op, FileReceiptStatus, FileResponseExpectation,
        WebRtcCrossNetworkHandle,
    },
};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::PathBuf,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Duration, Instant};

mod operator;
mod preview;
#[cfg(target_os = "linux")]
pub(super) use operator::run_command;
const MAX_RETIRED: usize = 128;

#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct VerifiedDelivery {
    transfer_id: String,
    bytes: u64,
    sha256: String,
}

type BatchResult = Result<Vec<VerifiedDelivery>, (usize, String, bool)>;

pub(super) struct QueuedRequest {
    target: Target,
    request: Request,
}

struct Request {
    path: PathBuf,
    cancelled: watch::Receiver<bool>,
    completion_attempted: Arc<AtomicBool>,
    completion: oneshot::Sender<Result<VerifiedDelivery, String>>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Target {
    session: String,
    token: uuid::Uuid,
    classic: Option<ClassicTarget>,
    reference: Option<String>,
}
impl Target {
    // A new registration is never selected automatically. The user may explicitly
    // choose the same signed device again to continue a classic transfer.
    fn same_recipient(&self, other: &Self) -> bool {
        match (&self.classic, &other.classic) {
            (Some(a), Some(b)) => a.signer == b.signer && a.device_id == b.device_id,
            _ => self == other,
        }
    }
}

struct ClassicWorkspace {
    keys: Arc<TransferKeyStore>,
    runtime: tokio::runtime::Handle,
    settings: super::RuntimeSettings,
    paused: Mutex<Option<(PathBuf, ClassicAttempt)>>,
    pause: Arc<AtomicBool>,
}

struct Entry {
    token: uuid::Uuid,
    label: String,
    reference: Option<String>,
    sender: mpsc::Sender<QueuedRequest>,
    closed: Weak<std::sync::atomic::AtomicBool>,
}

pub(super) struct Registry {
    classic: Option<ClassicWorkspace>,
    entries: Mutex<BTreeMap<String, Entry>>,
    engine: Arc<FileTransferEngine>,
    receipts: Mutex<VecDeque<serde_json::Value>>,
}

impl Registry {
    #[cfg(test)]
    pub fn new(engine: Arc<FileTransferEngine>) -> Arc<Self> {
        Self::create(engine, None)
    }

    pub fn with_classic(
        engine: Arc<FileTransferEngine>,
        keys: Arc<TransferKeyStore>,
        runtime: tokio::runtime::Handle,
        settings: super::RuntimeSettings,
    ) -> Arc<Self> {
        Self::create(
            engine,
            Some(ClassicWorkspace {
                keys,
                runtime,
                settings,
                paused: Mutex::default(),
                pause: Arc::default(),
            }),
        )
    }

    fn create(engine: Arc<FileTransferEngine>, classic: Option<ClassicWorkspace>) -> Arc<Self> {
        Arc::new(Self {
            classic,
            entries: Mutex::new(BTreeMap::new()),
            engine,
            receipts: Mutex::default(),
        })
    }

    fn targets(&self) -> Vec<(Target, String)> {
        let mut targets: Vec<_> = self
            .entries
            .lock()
            .iter()
            .filter(|(_, entry)| {
                entry
                    .closed
                    .upgrade()
                    .is_some_and(|closed| !closed.load(std::sync::atomic::Ordering::Acquire))
            })
            .map(|(id, entry)| {
                (
                    Target {
                        session: id.clone(),
                        classic: None,
                        token: entry.token,
                        reference: entry.reference.clone(),
                    },
                    entry.label.clone(),
                )
            })
            .collect();
        if let Some(classic) = &self.classic
            && classic
                .settings
                .require_current()
                .is_ok_and(|s| s.allows_file_transfers())
        {
            targets.extend(classic.keys.classic_targets().into_iter().map(|peer| {
                let label = format!(
                    "{} · {}",
                    peer.device_id,
                    if peer.usb { "USB" } else { "P2P" }
                );
                (
                    Target {
                        session: format!("local:{}", peer.generation),
                        token: peer.generation,
                        // The CLI supports receiver-side approval only. Retain the
                        // interactive picker for earlier peers without that extension.
                        reference: if peer.approval {
                            operator::session_reference(
                                peer.generation,
                                &peer.device_id,
                                &peer.signer,
                            )
                        } else {
                            None
                        },
                        classic: Some(peer),
                    },
                    label,
                )
            }));
        }
        targets
    }

    fn discard_prefix(&self, path: Option<&PathBuf>) {
        let Some(classic) = &self.classic else { return };
        let mut pending = classic.paused.lock();
        if pending
            .as_ref()
            .is_some_and(|(file, _)| path.is_none_or(|p| p == file))
            && let Some((_, attempt)) = pending.take()
            && let Some(id) = attempt.id().map(str::to_owned)
        {
            let engine = self.engine.clone();
            classic.runtime.spawn(async move {
                if let Err(reason) = engine.cancel_transfer(&id).await {
                    tracing::error!(%reason,"failed to retire paused file");
                }
            });
        }
    }

    fn submit(self: &Arc<Self>, target: &Target, request: Request) -> Result<(), String> {
        if let Some(peer) = target.classic.clone() {
            let classic = self
                .classic
                .as_ref()
                .ok_or("local file transfers unavailable")?;
            if !classic.settings.require_current()?.allows_file_transfers() {
                return Err("file transfer disabled".into());
            }
            let mut pending = classic.paused.lock();
            if pending
                .as_ref()
                .is_some_and(|(path, _)| *path != request.path)
            {
                return Err("resume or remove the original file first".into());
            }
            let mut attempt = pending
                .take()
                .map(|(_, attempt)| attempt)
                .unwrap_or_default();
            drop(pending);
            let owner = self.clone();
            let keys = classic.keys.clone();
            let pause = classic.pause.clone();
            let settings = classic.settings.clone();
            classic.runtime.spawn(async move{
                let path=request.path.clone();
                let mut cancelled=request.cancelled.clone();
                let mut updates=settings.subscribe_validation();
                let (stop,stop_rx)=watch::channel(*cancelled.borrow());
                let send=ClassicSend{path:request.path,cancelled:stop_rx,pause,completion_attempted:request.completion_attempted};
                let delivery=keys.send_classic(&peer,send,&mut attempt,&owner.engine);
                let result={
                    tokio::pin!(delivery);
                    loop{
                        tokio::select!{
                            biased;
                            _=cancelled.changed()=>{stop.send_replace(true);break delivery.await;}
                            changed=updates.changed()=>{
                                if changed.is_err() || !settings.require_current().is_ok_and(|s|s.allows_file_transfers()){
                                    stop.send_replace(true);break delivery.await;
                                }
                            }
                            result=&mut delivery=>break result,
                        }
                    }
                };
                if attempt.can_continue() && let Some(classic)=&owner.classic{
                    *classic.paused.lock()=Some((path,attempt));
                }
                let result=result.map(|receipt|{
                    let mut receipts=owner.receipts.lock();
                    if receipts.len()==MAX_RETIRED {receipts.pop_front();}
                    receipts.push_back(serde_json::json!({
                        "transfer_id":receipt.transfer_id, "file_name":receipt.name, "bytes":receipt.bytes,
                        "sha256":receipt.sha256, "recipient":peer.device_id, "receipt_verified":true,
                        "transport":"classic","accepted_offset":receipt.accepted_offset
                    }));
                    VerifiedDelivery {transfer_id:receipt.transfer_id,bytes:receipt.bytes,sha256:receipt.sha256}
                });
                if request.completion.send(result).is_err(){tracing::debug!("classic send completed after the UI owner ended");}
            });
            return Ok(());
        }
        let entries = self.entries.lock();
        let entry = entries
            .get(&target.session)
            .filter(|entry| entry.token == target.token)
            .ok_or("selected session is no longer available")?;
        if entry
            .closed
            .upgrade()
            .is_none_or(|closed| closed.load(std::sync::atomic::Ordering::Acquire))
        {
            return Err("selected session has ended".into());
        }
        entry
            .sender
            .try_send(QueuedRequest {
                target: target.clone(),
                request,
            })
            .map_err(|_| "session send queue is unavailable or full".into())
    }

    pub fn register(
        self: &Arc<Self>,
        session: &str,
        label: String,
        signer: &str,
        sender: mpsc::Sender<QueuedRequest>,
        closed: &Arc<std::sync::atomic::AtomicBool>,
    ) -> Registration {
        let token = uuid::Uuid::new_v4();
        self.entries.lock().insert(
            session.into(),
            Entry {
                token,
                reference: operator::session_reference(token, &label, signer),
                label,
                sender,
                closed: Arc::downgrade(closed),
            },
        );
        Registration {
            registry: self.clone(),
            session: session.into(),
            token,
        }
    }
}

pub(super) struct Registration {
    registry: Arc<Registry>,
    session: String,
    token: uuid::Uuid,
}
impl Drop for Registration {
    fn drop(&mut self) {
        let mut entries = self.registry.entries.lock();
        if entries
            .get(&self.session)
            .is_some_and(|entry| entry.token == self.token)
        {
            entries.remove(&self.session);
        }
    }
}

#[derive(Default)]
struct Routes {
    active: HashMap<String, mpsc::Sender<Message>>,
    retired: VecDeque<String>,
}

#[derive(Default)]
pub(super) struct SessionFiles {
    routes: Mutex<Routes>,
}

impl SessionFiles {
    /// True means this exact outbound owner consumed the response. Unknown IDs
    /// remain available to the inbound cancellation path, never a different send.
    pub fn deliver(&self, message: &Message) -> Result<bool, String> {
        let routes = self.routes.lock();
        if let Some(sender) = routes.active.get(&message.transfer_id) {
            sender
                .try_send(message.clone())
                .map_err(|_| "outbound file response queue overflowed or closed")?;
            return Ok(true);
        }
        Ok(routes.retired.contains(&message.transfer_id))
    }

    fn retire(&self, id: &str) {
        let mut routes = self.routes.lock();
        routes.active.remove(id);
        if routes.retired.len() == MAX_RETIRED {
            routes.retired.pop_front();
        }
        routes.retired.push_back(id.into());
    }

    pub async fn execute(
        self: Arc<Self>,
        queued: QueuedRequest,
        handle: Arc<WebRtcCrossNetworkHandle>,
        state: super::WebRtcSessionState,
        registry: Arc<Registry>,
        local_device: String,
    ) {
        let QueuedRequest { target, request } = queued;
        let route = ApprovedRoute {
            registry: &registry,
            target: &target,
            state: &state,
            handle: &handle,
        };
        let Request {
            path,
            mut cancelled,
            completion_attempted,
            completion,
        } = request;
        let id = uuid::Uuid::new_v4().to_string();
        let (sender, inbox) = mpsc::channel(CHUNK_ATTEMPTS);
        let mut responses = FileReceipts::new(inbox);
        let admitted = {
            let mut routes = self.routes.lock();
            if routes.active.len() >= 4 {
                false
            } else {
                routes.active.insert(id.clone(), sender);
                true
            }
        };
        if !admitted {
            let _ = completion.send(Err("outbound transfer capacity reached".into()));
            return;
        }
        let mut shutdown = state.shutdown.subscribe();
        let engine = &registry.engine;
        let mut registered = false;
        let mut metadata_attempted = false;
        let transfer = async {
            let peer = route.require_current().await?;
            // Capture the size once; subsequent settings changes belong to later files.
            let options = engine.config();
            let _sleep =
                skybridge_core::transfer::SleepLease::acquire(options.local_policy.keep_awake)
                    .await
                    .map_err(|e| e.to_string())?;
            let chunk_bytes = options.chunk_size;
            if !(64 * 1024..=skybridge_core::transfer::CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES)
                .contains(&chunk_bytes)
            {
                return Err("unsupported outbound file chunk size".into());
            }
            let mut source = PreparedOutgoingFile::open(&path)
                .await
                .map_err(|error| format!("cannot prepare selected file: {error}"))?;
            route.require_current().await?;
            let metadata = source.metadata().clone();
            engine
                .register_prepared_send(id.clone(), path, metadata.clone(), peer.clone())
                .await?;
            registered = true;
            let size = i64::try_from(metadata.size).map_err(|_| "file size exceeds wire range")?;
            let total_chunks = i32::try_from(metadata.size.div_ceil(chunk_bytes as u64))
                .map_err(|_| "chunk count exceeds wire range")?;
            let mut message = Message::new(Op::Metadata, id.clone());
            message.sender_device_id = Some(local_device);
            message.file_name = Some(metadata.name.clone());
            message.file_size = Some(size);
            message.chunk_size = Some(chunk_bytes as i32);
            message.total_chunks = Some(total_chunks);
            message.mime_type = metadata.mime_type;
            metadata_attempted = true;
            exchange(
                &route,
                &mut responses,
                message,
                FileResponseExpectation::Metadata,
                None,
            )
            .await?;
            let data_started = Instant::now();
            let mut received = 0_i64;
            for index in 0..total_chunks {
                route.require_current().await?;
                let bytes = source
                    .read_chunk(chunk_bytes)
                    .await
                    .map_err(|error| format!("selected file read failed: {error}"))?;
                received +=
                    i64::try_from(bytes.len()).map_err(|_| "chunk length exceeds wire range")?;
                let mut chunk = Message::new(Op::Chunk, id.clone());
                chunk.chunk_index = Some(index);
                chunk.chunk_sha256 = Some(Sha256::digest(&bytes).to_vec());
                chunk.raw_size =
                    Some(i32::try_from(bytes.len()).map_err(|_| "chunk size exceeds wire range")?);
                chunk.chunk_data = Some(bytes);
                exchange(
                    &route,
                    &mut responses,
                    chunk,
                    FileResponseExpectation::Chunk {
                        index,
                        received_bytes: received,
                    },
                    None,
                )
                .await?;
                engine
                    .record_outbound_receipt(&id, received as u64, false)
                    .await?;
            }
            let digest = source
                .finish()
                .await
                .map_err(|error| format!("selected file verification failed: {error}"))?;
            let mut complete = Message::new(Op::Complete, id.clone());
            complete.received_bytes = Some(size);
            complete.file_sha256 = Some(digest.to_vec());
            exchange(
                &route,
                &mut responses,
                complete,
                FileResponseExpectation::Complete {
                    size,
                    sha256: digest,
                },
                Some(&completion_attempted),
            )
            .await?;
            route.require_current().await?;
            engine
                .record_outbound_receipt(&id, metadata.size, true)
                .await?;
            let mut receipts = registry.receipts.lock();
            if receipts.len() == MAX_RETIRED {
                receipts.pop_front();
            }
            receipts.push_back(serde_json::json!({
                "transfer_id": id, "file_name": metadata.name, "bytes": metadata.size,
                "sha256": hex::encode(digest), "recipient":peer, "receipt_verified": true,
                "chunk_bytes": chunk_bytes, "chunks_acknowledged": total_chunks,
                "data_phase_ms": data_started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
            }));
            Ok::<_, String>(VerifiedDelivery {
                transfer_id: id.clone(),
                bytes: metadata.size,
                sha256: hex::encode(digest),
            })
        };
        let result = {
            tokio::pin!(transfer);
            if *cancelled.borrow() || *shutdown.borrow() {
                Err("file transfer was cancelled".into())
            } else {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => Err("session ended during file transfer".into()),
                    _ = cancelled.changed() => Err("file transfer was cancelled".into()),
                    result = tokio::time::timeout_at(Instant::now() + Duration::from_secs(3600), &mut transfer) => {
                        result.unwrap_or_else(|_| Err("file transfer exceeded its total deadline".into()))
                    }
                }
            }
        };
        let mut result = result;
        if let Err(reason) = &mut result {
            if registered && let Err(error) = engine.fail_transfer(&id, reason.clone()).await {
                reason.push_str(&format!("; transfer status update failed: {error}"));
            }
            if metadata_attempted
                && !completion_attempted.load(Ordering::Acquire)
                && !handle.is_closed()
            {
                let stop = async {
                    route.require_current().await?;
                    let mut cancel = Message::new(Op::Cancel, id.clone());
                    cancel.message = Some("sender stopped the transfer".into());
                    let bytes = serde_json::to_vec(&cancel).map_err(|e| e.to_string())?;
                    handle
                        .send_app_payload_and_wait(bytes, AppSecurePacketType::FileTransfer)
                        .await
                        .map_err(|e| e.to_string())
                };
                match tokio::time::timeout(Duration::from_secs(5), stop).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        reason.push_str(&format!("; cancellation could not be delivered: {error}"))
                    }
                    Err(_) => reason.push_str("; cancellation delivery timed out"),
                }
            }
        }
        self.retire(&id);
        if completion.send(result).is_err() {
            tracing::debug!("outbound file UI owner ended before the terminal receipt");
        }
    }
}

struct ApprovedRoute<'a> {
    registry: &'a Registry,
    target: &'a Target,
    handle: &'a Arc<WebRtcCrossNetworkHandle>,
    state: &'a super::WebRtcSessionState,
}

impl Registry {
    // A request can have waited in a channel while file sharing was
    // disabled and enabled, or the authenticated peer was replaced.
    fn require_registration(
        &self,
        target: &Target,
        device: &str,
        signer: &str,
    ) -> Result<(), String> {
        let reference = operator::session_reference(target.token, device, signer)
            .ok_or("the file session does not have a verified signer")?;
        let entries = self.entries.lock();
        let registered = entries.get(&target.session).is_some_and(|entry| {
            entry.token == target.token
                && entry.reference.as_deref() == Some(&reference)
                && entry.reference == target.reference
                && entry
                    .closed
                    .upgrade()
                    .is_some_and(|closed| !closed.load(Ordering::Acquire))
        });
        if !registered {
            return Err("selected file registration is no longer current".into());
        }
        Ok(())
    }
}

impl ApprovedRoute<'_> {
    async fn require_current(&self) -> Result<String, String> {
        let peer = super::exact_trusted_webrtc_peer(self.handle, self.state).await?;
        self.state.runtime_settings.require_webrtc_files()?;
        self.registry.require_registration(
            self.target,
            &peer.device_id,
            &peer.public_key_fingerprint,
        )?;
        Ok(peer.device_id)
    }
}

fn response_deadline(expected: &FileResponseExpectation) -> Duration {
    match expected {
        // The recipient gets the full decision window. The allowance covers delivery of its ACK.
        FileResponseExpectation::Metadata => {
            Duration::from_secs(super::INCOMING_TRANSFER_DECISION_TIMEOUT_SECS + 15)
        }
        _ => Duration::from_secs(30),
    }
}

// An ordered channel may return up to two extra receipts when an ACK is late.
// Only copies of the last confirmed index *and* byte offset are harmless.
const CHUNK_ATTEMPTS: usize = 3;

struct FileReceipts {
    inbox: mpsc::Receiver<Message>,
    late: Option<(FileResponseExpectation, usize)>,
}

impl FileReceipts {
    fn new(inbox: mpsc::Receiver<Message>) -> Self {
        Self { inbox, late: None }
    }

    fn consume_late(&mut self, id: &str, message: &Message) -> bool {
        let Some((expected, remaining)) = &mut self.late else {
            return false;
        };
        if expected.classify(id, message) != Ok(FileReceiptStatus::Accepted) {
            return false;
        }
        *remaining -= 1;
        if *remaining == 0 {
            self.late = None;
        }
        true
    }

    async fn receive(
        &mut self,
        id: &str,
        expected: &FileResponseExpectation,
        sent: usize,
    ) -> Result<FileReceiptStatus, String> {
        loop {
            let response = self.inbox.recv().await.ok_or("file response owner ended")?;
            if self.consume_late(id, &response) {
                continue;
            }
            let status = expected.classify(id, &response).map_err(str::to_string)?;
            self.late = (status == FileReceiptStatus::Accepted
                && sent > 1
                && matches!(expected, FileResponseExpectation::Chunk { .. }))
            .then(|| (expected.clone(), sent - 1));
            return Ok(status);
        }
    }
}

fn transmission_limit(expected: &FileResponseExpectation) -> usize {
    match expected {
        FileResponseExpectation::Chunk { .. } => CHUNK_ATTEMPTS,
        FileResponseExpectation::Metadata | FileResponseExpectation::Complete { .. } => 1,
    }
}

async fn exchange(
    route: &ApprovedRoute<'_>,
    responses: &mut FileReceipts,
    message: Message,
    expected: FileResponseExpectation,
    completion_attempted: Option<&AtomicBool>,
) -> Result<(), String> {
    let id = &message.transfer_id;
    let limit = transmission_limit(&expected);
    let mut sent = 0;
    loop {
        route.require_current().await?;
        if let Some(data) = &message.chunk_data {
            let length = u32::try_from(data.len()).map_err(|_| "chunk size exceeds wire range")?;
            route.registry.engine.pace_outbound_chunk(length).await;
            route.require_current().await?;
        }
        let bytes = serde_json::to_vec(&message)
            .map_err(|error| format!("file message encoding failed: {error}"))?;
        if let Some(flag) = completion_attempted {
            flag.store(true, Ordering::Release);
        }
        // A write failure, revocation, peer refusal or malformed receipt is terminal.
        // Re-submit the same immutable chunk through the normal encryption queue
        // only after the transport finished the write and no ACK arrived.
        route
            .handle
            .send_app_payload_and_wait(bytes, AppSecurePacketType::FileTransfer)
            .await
            .map_err(|error| error.to_string())?;
        sent += 1;
        let receipt = tokio::time::timeout(
            response_deadline(&expected),
            responses.receive(id, &expected, sent),
        )
        .await;
        route.require_current().await?;
        match receipt {
            Ok(Ok(FileReceiptStatus::Accepted)) => return Ok(()),
            Ok(Ok(FileReceiptStatus::Rejected)) => {
                if let Some(flag) = completion_attempted {
                    flag.store(false, Ordering::Release);
                }
                return Err("peer rejected or cancelled the file transfer".into());
            }
            Ok(Err(reason)) => return Err(reason),
            Err(_) if sent < limit => {
                tracing::warn!(sent, limit, "WebRTC chunk acknowledgement timed out");
            }
            Err(_) => return Err("peer file receipt timed out".into()),
        }
    }
}

use gtk4::{self as gtk, gio, glib, prelude::*};
use skybridge_ui::utils::{localized_text as tr, text};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

struct SendControls {
    registry: Arc<Registry>,
    parent: glib::WeakRef<gtk::Window>,
    picker: gtk::DropDown,
    files_label: gtk::Label,
    selection_rows: gtk::Box,
    local_files: gtk::Box,
    draft: RefCell<Vec<PathBuf>>,
    previews: preview::Windows,
    pinned: RefCell<Option<Target>>,
    unconfirmed: RefCell<HashSet<(Target, PathBuf)>>,
    send: gtk::Button,
    cancel: gtk::Button,
    pause: gtk::Button,
    status: gtk::Label,
    observed_status: gio::SimpleAction,
    targets: RefCell<Vec<(Target, String)>>,
    cancellation: RefCell<Option<watch::Sender<bool>>>,
    busy: Cell<bool>,
    stopped: Cell<bool>,
    timer: RefCell<Option<glib::SourceId>>,
}

/// A batch retains the exact registration selected by the user. The next file
/// enters that registration only after the previous receiver receipt verifies.
async fn send_batch(
    registry: &Arc<Registry>,
    target: &Target,
    files: &[PathBuf],
    cancelled: watch::Receiver<bool>,
) -> BatchResult {
    let mut receipts = Vec::with_capacity(files.len());
    for (verified, path) in files.iter().enumerate() {
        if *cancelled.borrow() {
            return Err((verified, text("Cancelled").into(), false));
        }
        let (completion, receipt) = oneshot::channel();
        let completion_attempted = Arc::new(AtomicBool::new(false));
        registry
            .submit(
                target,
                Request {
                    path: path.clone(),
                    cancelled: cancelled.clone(),
                    completion_attempted: completion_attempted.clone(),
                    completion,
                },
            )
            .map_err(|reason| (verified, reason, false))?;
        let result = receipt.await.map_err(|_| {
            (
                verified,
                "File transfer owner ended without a completion receipt".to_owned(),
                completion_attempted.load(Ordering::Acquire),
            )
        })?;
        receipts.push(result.map_err(|reason| {
            (
                verified,
                reason,
                completion_attempted.load(Ordering::Acquire),
            )
        })?);
    }
    Ok(receipts)
}
const MAX_SELECTED_FILES: usize = 256;
// Validate the whole addition before modifying an existing or interrupted batch.
fn append_selection(draft: &mut Vec<PathBuf>, files: Vec<PathBuf>) -> Result<(), ()> {
    let mut added = Vec::new();
    for path in files {
        if !draft.contains(&path) && !added.contains(&path) {
            added.push(path);
        }
    }
    if draft.len() + added.len() > MAX_SELECTED_FILES {
        return Err(());
    }
    draft.extend(added);
    Ok(())
}

impl SendControls {
    fn selected(&self) -> Option<Target> {
        let index = usize::try_from(self.picker.selected())
            .ok()?
            .checked_sub(1)?;
        self.targets.borrow().get(index).map(|(id, _)| id.clone())
    }
    fn buttons(&self) {
        let idle = !self.busy.get() && !self.stopped.get();
        self.local_files.set_sensitive(idle);
        self.selection_rows.set_sensitive(idle);
        self.picker
            .set_sensitive(idle && !self.targets.borrow().is_empty());
        let can_send = self.selected().is_some_and(|id| {
            self.pinned
                .borrow()
                .as_ref()
                .is_none_or(|p| p.same_recipient(&id))
        });
        let resumable = self
            .registry
            .classic
            .as_ref()
            .is_some_and(|c| c.paused.lock().is_some());
        self.send.set_label(if resumable {
            tr("继续传输", "Continue", "転送を再開")
        } else {
            text("Send file")
        });
        self.send
            .set_sensitive(idle && can_send && !self.draft.borrow().is_empty());
    }
    fn show_draft(self: &Rc<Self>) {
        let files = self.draft.borrow();
        self.previews.retain(&files);
        let label = match files.as_slice() {
            [] => tr(
                "拖拽文件到此处",
                "Drag files here",
                "ここにファイルをドラッグ",
            )
            .to_owned(),
            [one] => one
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            _ => format!(
                "{} · {}",
                tr("已选文件", "Selected files", "選択したファイル"),
                files.len()
            ),
        };
        self.files_label.set_text(&label);
        while let Some(child) = self.selection_rows.first_child() {
            self.selection_rows.remove(&child);
        }
        self.selection_rows.set_visible(!files.is_empty());
        if !files.is_empty() {
            let clear =
                gtk::Button::with_label(tr("清空待发送文件", "Clear selection", "選択を解除"));
            clear.set_halign(gtk::Align::End);
            let weak = Rc::downgrade(self);
            clear.connect_clicked(move |_| {
                if let Some(owner) = weak.upgrade() {
                    owner.remove_from_draft(None);
                }
            });
            self.selection_rows.append(&clear);
        }
        for path in files.iter() {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            let label = gtk::Label::builder()
                .label(path.file_name().unwrap_or_default().to_string_lossy())
                .tooltip_text(path.to_string_lossy())
                .ellipsize(gtk::pango::EllipsizeMode::Middle)
                .hexpand(true)
                .xalign(0.)
                .build();
            let details = gtk::Box::new(gtk::Orientation::Vertical, 2);
            details.set_hexpand(true);
            details.append(&label);
            preview::show_size(path, &details);
            row.append(&details);
            preview::Windows::add_button(&row, self, path);
            let remove = gtk::Button::with_label(tr("移除", "Remove", "削除"));
            let weak = Rc::downgrade(self);
            let path = path.clone();
            remove.connect_clicked(move |_| {
                if let Some(owner) = weak.upgrade() {
                    owner.remove_from_draft(Some(&path));
                }
            });
            row.append(&remove);
            self.selection_rows.append(&row);
        }
        self.buttons();
    }
    fn remove_from_draft(self: &Rc<Self>, path: Option<&PathBuf>) {
        if self.busy.get() || self.stopped.get() {
            return;
        }
        if let Some(target) = self.pinned.borrow().as_ref() {
            self.unconfirmed.borrow_mut().retain(|(peer, file)| {
                peer != target
                    || !self.draft.borrow().contains(file)
                    || path.is_some_and(|removed| removed != file)
            });
        }
        self.registry.discard_prefix(path);
        self.draft
            .borrow_mut()
            .retain(|item| path.is_some_and(|path| item != path));
        if self.draft.borrow().is_empty() {
            self.pinned.borrow_mut().take();
            self.picker.set_selected(0);
        }
        self.show_draft();
    }
    fn refresh(&self) {
        if self.stopped.get() || self.busy.get() {
            return;
        }
        let targets = self.registry.targets();
        if *self.targets.borrow() != targets {
            self.unconfirmed.borrow_mut().retain(|(peer, _)| {
                peer.classic.is_some() || targets.iter().any(|(live, _)| live == peer)
            });
            let previous = self.selected();
            let selected = previous.and_then(|old| targets.iter().position(|(id, _)| *id == old));
            let placeholder = if targets.is_empty() {
                tr(
                    "等待已配对的设备",
                    "Waiting for a paired device",
                    "ペアリング済みデバイスを待機中",
                )
            } else {
                tr("选择接收设备", "Choose a recipient", "受信デバイスを選択")
            };
            let names = std::iter::once(placeholder)
                .chain(targets.iter().map(|(_, name)| name.as_str()))
                .collect::<Vec<_>>();
            let model = gtk::StringList::new(&names);
            *self.targets.borrow_mut() = targets;
            self.picker.set_model(Some(&model));
            self.picker
                .set_selected(selected.map_or(0, |i| i as u32 + 1));
        }
        self.buttons();
    }

    async fn pick(&self, from_folder: bool) -> Result<Vec<gio::File>, glib::Error> {
        let parent = self.parent.upgrade();
        let dialog = gtk::FileDialog::builder()
            .title(tr("选择文件", "Choose files", "ファイルを選択"))
            .modal(true)
            .build();
        if from_folder {
            let folder = gtk::FileDialog::builder()
                .title(tr("选择文件夹", "Choose a folder", "フォルダーを選択"))
                .modal(true)
                .build()
                .select_folder_future(parent.as_ref())
                .await?;
            dialog.set_initial_folder(Some(&folder));
        }
        let model = dialog.open_multiple_future(parent.as_ref()).await?;
        if model.n_items() as usize > MAX_SELECTED_FILES {
            return Err(glib::Error::new(
                gio::IOErrorEnum::InvalidArgument,
                tr(
                    "每批最多选择 256 个文件",
                    "Select up to 256 files per batch",
                    "一度に選択できるのは256ファイルまでです",
                ),
            ));
        }
        model
            .iter::<gio::File>()
            .map(|item| {
                item.map_err(|_| {
                    glib::Error::new(
                        gio::IOErrorEnum::InvalidData,
                        "File picker returned an invalid item",
                    )
                })
            })
            .collect()
    }
    async fn stage(&self, items: Vec<gio::File>) -> Result<(), String> {
        if items.is_empty() || items.len() > MAX_SELECTED_FILES {
            return Err(tr(
                "请选择 1 至 256 个文件",
                "Choose between 1 and 256 files",
                "1〜256個のファイルを選択してください",
            )
            .into());
        }
        let mut files = Vec::with_capacity(items.len());
        for item in items {
            let path = item.path().filter(|p| p.is_absolute()).ok_or_else(|| {
                tr(
                    "请选择本地文件",
                    "Choose local files",
                    "ローカルファイルを選択してください",
                )
                .to_string()
            })?;
            let info = item
                .query_info_future(
                    "standard::type",
                    gio::FileQueryInfoFlags::NONE,
                    glib::Priority::DEFAULT,
                )
                .await
                .map_err(|_| {
                    tr(
                        "无法读取所选文件",
                        "Could not read the selection",
                        "ファイルを読み取れません",
                    )
                    .to_owned()
                })?;
            if info.file_type() != gio::FileType::Regular {
                return Err(tr(
                    "请选择普通文件",
                    "Choose regular files",
                    "通常のファイルを選択してください",
                )
                .into());
            }
            files.push(path);
        }
        if !self.stopped.get() {
            append_selection(&mut self.draft.borrow_mut(), files).map_err(|()| {
                tr(
                    "每批最多选择 256 个文件",
                    "Select up to 256 files per batch",
                    "一度に選択できるのは256ファイルまでです",
                )
                .to_owned()
            })?;
            self.status.set_text(tr(
                "选择已配对的接收设备，然后发送。",
                "Choose a paired recipient, then send.",
                "ペアリング済みの受信デバイスを選んで送信します。",
            ));
        }
        Ok(())
    }
    fn choose(self: &Rc<Self>, from_folder: bool, drop_files: Option<Vec<gio::File>>) {
        if self.stopped.get() || self.busy.replace(true) {
            return;
        }
        self.buttons();
        let owner = self.clone();
        glib::MainContext::default().spawn_local(async move {
            let picked = match drop_files {
                Some(files) => Ok(files),
                None => owner.pick(from_folder).await,
            };
            match picked {
                Ok(files) => {
                    if let Err(reason) = owner.stage(files).await {
                        owner.status.set_text(&reason);
                    }
                }
                Err(error) if error.matches(gtk::DialogError::Dismissed) => {}
                Err(error) => owner.status.set_text(&error.to_string()),
            }
            owner.busy.set(false);
            owner.show_draft();
            owner.refresh();
        });
    }
    fn send_draft(self: &Rc<Self>) {
        let Some(target) = self.selected() else {
            return;
        };
        if self
            .pinned
            .borrow()
            .as_ref()
            .is_some_and(|p| !p.same_recipient(&target))
        {
            self.status.set_text(text("Selected connection has ended"));
            return;
        }
        let files = self.draft.borrow().clone();
        if !files.is_empty() && !self.busy.get() {
            *self.pinned.borrow_mut() = Some(target.clone());
            self.start(target, files, true, None);
        }
    }

    async fn confirm_retries(
        &self,
        target: &Target,
        files: &[PathBuf],
        cancelled: &mut watch::Receiver<bool>,
    ) -> Result<(), String> {
        let pending: Vec<_> = files
            .iter()
            .filter(|file| {
                self.unconfirmed
                    .borrow()
                    .iter()
                    .any(|(peer, path)| peer.same_recipient(target) && path == *file)
            })
            .collect();
        for file in pending {
            if *cancelled.borrow() || self.stopped.get() {
                return Err(text("Cancelled").into());
            }
            let parent = self
                .parent
                .upgrade()
                .ok_or_else(|| text("Cancelled").to_owned())?;
            let dialog = gtk::AlertDialog::builder()
                .message(tr(
                    "请先在接收设备上检查文件",
                    "Check the file on the receiving device first",
                    "先に受信側でファイルを確認してください",
                ))
                .detail(
                    file.file_name()
                        .unwrap_or(file.as_os_str())
                        .to_string_lossy(),
                )
                .modal(true)
                .build();
            dialog.set_buttons(&[
                text("Cancel"),
                tr("已检查，重新发送", "Checked, send again", "確認して再送"),
            ]);
            dialog.set_cancel_button(0);
            dialog.set_default_button(0);
            let selection = tokio::select! {
                biased;
                _ = cancelled.changed() => return Err(text("Cancelled").into()),
                result = dialog.choose_future(Some(&parent)) => result.map_err(|e| e.to_string())?,
            };
            if selection != 1 {
                return Err(text("Cancelled").into());
            }
            self.unconfirmed
                .borrow_mut()
                .retain(|(peer, path)| !peer.same_recipient(target) || path != file);
        }
        // Each serialized batch can leave one uncertain file. Keep a bounded set even for CLI requests.
        if self.unconfirmed.borrow().len() >= MAX_SELECTED_FILES {
            return Err(tr(
                "请先核对待确认的文件",
                "Check the pending deliveries first",
                "先に未確認の転送を確認してください",
            )
            .into());
        }
        Ok(())
    }

    fn start(
        self: &Rc<Self>,
        target: Target,
        files: Vec<PathBuf>,
        from_draft: bool,
        operator: Option<operator::Call>,
    ) {
        if self.stopped.get() || self.busy.replace(true) {
            if let Some(request) = operator {
                request.finish(Err((0, "file transfer unavailable or busy".into(), false)));
            }
            return;
        }
        if from_draft {
            self.previews.retain(&[]);
        }
        let cancel = operator
            .as_ref()
            .map(|r| r.cancel.clone())
            .unwrap_or_else(|| watch::Sender::new(false));
        let mut cancelled = cancel.subscribe();
        *self.cancellation.borrow_mut() = Some(cancel);
        self.buttons();
        self.cancel.set_sensitive(true);
        if let Some(classic) = &self.registry.classic {
            classic.pause.store(false, Ordering::Release);
        }
        self.pause.set_sensitive(true);
        self.pause
            .set_visible(from_draft && target.classic.as_ref().is_some_and(|peer| peer.resume));
        self.status.set_text(text("Preparing and sending file"));
        self.observed_status.set_state(&"sending".to_variant());
        let owner = self.clone();
        glib::MainContext::default().spawn_local(async move {
            let result = match owner.confirm_retries(&target, &files, &mut cancelled).await {
                Ok(()) => send_batch(&owner.registry, &target, &files, cancelled).await,
                Err(reason) => Err((0, reason, false)),
            };
            if let Some(request) = operator {
                request.finish(result.clone());
            }
            owner.cancellation.borrow_mut().take();
            owner.busy.set(false);
            owner.cancel.set_sensitive(false);
            owner.pause.set_visible(false);
            if owner.stopped.get() {
                return;
            }
            let verified = match result {
                Ok(receipts) => {
                    owner.status.set_text(text("File verified by receiver"));
                    owner.observed_status.set_state(&"completed".to_variant());
                    receipts.len()
                }
                Err((verified, reason, uncertain)) => {
                    let reason = if uncertain {
                        owner
                            .unconfirmed
                            .borrow_mut()
                            .insert((target.clone(), files[verified].clone()));
                        format!(
                            "{reason} · {}",
                            tr(
                                "重发前请核对接收端文件",
                                "Check the receiver before resending",
                                "再送前に受信側を確認してください"
                            )
                        )
                    } else {
                        reason
                    };
                    owner
                        .status
                        .set_text(&format!("{verified}/{} · {reason}", files.len()));
                    let retained = owner
                        .registry
                        .classic
                        .as_ref()
                        .is_some_and(|c| c.paused.lock().is_some());
                    owner
                        .observed_status
                        .set_state(&(if retained { "paused" } else { "failed" }).to_variant());
                    verified
                }
            };
            if from_draft {
                owner.draft.borrow_mut().drain(..verified);
                if owner.draft.borrow().is_empty() {
                    owner.pinned.borrow_mut().take();
                }
                owner.show_draft();
            }
            owner.refresh();
        });
    }
    fn cancel(&self) {
        if let Some(cancel) = self.cancellation.borrow().as_ref() {
            cancel.send_replace(true);
        }
    }
    fn stop(&self) {
        self.stopped.set(true);
        self.previews.retain(&[]);
        self.cancel();
        if let Some(timer) = self.timer.borrow_mut().take() {
            timer.remove();
        }
    }
}

pub(super) fn install_ui(
    registry: Arc<Registry>,
    app: &libadwaita::Application,
    parent: &libadwaita::ApplicationWindow,
    page: &skybridge_ui::TransfersPage,
) {
    let skybridge_ui::FileSelectionControls {
        local_files,
        files_label,
        selection_rows,
        choose,
        folder,
        picker,
        send,
        pause,
        cancel,
        status,
    } = page.add_file_selection();
    let observed_status =
        gio::SimpleAction::new_stateful("outbound-transfer-status", None, &"idle".to_variant());
    observed_status.set_enabled(false);
    app.add_action(&observed_status);
    let recipients = gio::SimpleAction::new_stateful("file-recipients", None, &"[]".to_variant());
    let receipts =
        gio::SimpleAction::new_stateful("file-delivery-receipts", None, &"[]".to_variant());
    for action in [&recipients, &receipts] {
        action.set_enabled(false);
        app.add_action(action);
    }
    let observed_registry = registry.clone();

    let owner = Rc::new(SendControls {
        registry,
        parent: parent.clone().upcast::<gtk::Window>().downgrade(),
        picker,
        files_label,
        selection_rows,
        local_files,
        draft: RefCell::new(Vec::new()),
        previews: preview::Windows::default(),
        pinned: RefCell::new(None),
        unconfirmed: RefCell::default(),
        send,
        pause,
        cancel,
        status,
        observed_status,
        targets: RefCell::new(Vec::new()),
        cancellation: RefCell::new(None),
        busy: Cell::new(false),
        stopped: Cell::new(false),
        timer: RefCell::new(None),
    });
    page.choose_shortcut.set_sensitive(true);
    page.folder_shortcut.set_sensitive(true);
    for (button, from_folder) in [
        (choose, false),
        (folder, true),
        (page.choose_shortcut.clone(), false),
        (page.folder_shortcut.clone(), true),
    ] {
        let weak = Rc::downgrade(&owner);
        button.connect_clicked(move |_| {
            if let Some(owner) = weak.upgrade() {
                owner.choose(from_folder, None);
            }
        });
    }
    let drop = gtk::DropTarget::new(
        gtk::gdk::FileList::static_type(),
        gtk::gdk::DragAction::COPY,
    );
    let weak = Rc::downgrade(&owner);
    drop.connect_drop(move |_, value, _, _| {
        let Some(owner) = weak.upgrade().filter(|o| !o.busy.get() && !o.stopped.get()) else {
            return false;
        };
        let Ok(list) = value.get::<gtk::gdk::FileList>() else {
            return false;
        };
        owner.choose(false, Some(list.files()));
        true
    });
    owner.local_files.add_controller(drop);
    let weak = Rc::downgrade(&owner);
    owner.picker.connect_selected_notify(move |_| {
        if let Some(owner) = weak.upgrade() {
            owner.buttons();
        }
    });
    owner.show_draft();
    let weak = Rc::downgrade(&owner);
    owner.send.connect_clicked(move |_| {
        if let Some(owner) = weak.upgrade() {
            owner.send_draft();
        }
    });
    let weak = Rc::downgrade(&owner);
    owner.pause.connect_clicked(move |button| {
        if let Some(owner) = weak.upgrade()
            && let Some(classic) = &owner.registry.classic
        {
            classic.pause.store(true, Ordering::Release);
            button.set_sensitive(false);
        }
    });
    let weak = Rc::downgrade(&owner);
    owner.cancel.connect_clicked(move |_| {
        if let Some(owner) = weak.upgrade() {
            owner.cancel();
        }
    });
    let weak = Rc::downgrade(&owner);
    *owner.timer.borrow_mut() = Some(glib::timeout_add_seconds_local(1, move || {
        let Some(owner) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        owner.refresh();
        let live: Vec<_> = observed_registry.targets().into_iter().map(|(target,name)| {
            serde_json::json!({"recipient":name,"reference":format!("peer:{}", target.token),
                "device_ref":target.reference, "transport":target.transport(),
                "session_ref":format!("sha256:{}",hex::encode(&Sha256::digest(target.session.as_bytes())[..8]))})
        }).collect();
        for (action, projection) in [
            (&recipients, serde_json::json!(live)),
            (
                &receipts,
                serde_json::json!(&*observed_registry.receipts.lock()),
            ),
        ] {
            let next = projection.to_string().to_variant();
            if action.state().as_ref() != Some(&next) {
                action.set_state(&next);
            }
        }
        glib::ControlFlow::Continue
    }));
    // The CLI action uses the same selected-file, exact-session and receipt path.
    let action = gio::SimpleAction::new(
        "send-file",
        Some(&<(String, String)>::static_variant_type()),
    );
    let weak = Rc::downgrade(&owner);
    action.connect_activate(move |_, parameter| {
        if let Some(owner) = weak.upgrade()
            && let Some((session, path)) =
                parameter.and_then(|value| value.get::<(String, String)>())
        {
            // Existing peer: references retain their per-registration scope.
            // Never reinterpret an unbound room name as a live route.
            if let Ok(target) = operator::resolve_action(&owner.registry, &session) {
                if owner
                    .registry
                    .classic
                    .as_ref()
                    .is_some_and(|c| c.paused.lock().is_some())
                {
                    owner.status.set_text(tr(
                        "请先处理暂停的传输",
                        "Resume or remove the paused file first",
                        "一時停止したファイルを先に処理してください",
                    ));
                    return;
                }
                owner.start(target, vec![PathBuf::from(path)], false, None);
            } else {
                owner.status.set_text(text("Selected connection has ended"));
                owner.observed_status.set_state(&"failed".to_variant());
            }
        }
    });
    app.add_action(&action);
    #[cfg(target_os = "linux")]
    operator::install(app, &owner);
    owner.refresh();
    app.connect_shutdown(move |_| owner.stop());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_chunk_ack_allows_three_writes() {
        assert_eq!(transmission_limit(&FileResponseExpectation::Metadata), 1);
        assert_eq!(
            transmission_limit(&FileResponseExpectation::Complete {
                size: 12,
                sha256: [9; 32]
            }),
            1
        );
        let chunk = FileResponseExpectation::Chunk {
            index: 0,
            received_bytes: 12,
        };
        assert_eq!(transmission_limit(&chunk), 3);
        assert_eq!(response_deadline(&chunk), Duration::from_secs(30));
    }

    fn chunk_receipt(index: i32, bytes: i64) -> Message {
        let mut m = Message::new(Op::ChunkAck, "file".to_string());
        m.chunk_index = Some(index);
        m.received_bytes = Some(bytes);
        m
    }

    #[tokio::test]
    async fn delayed_acknowledgments_cannot_confirm_another_chunk_or_reset_the_deadline() {
        let (sender, inbox) = mpsc::channel(CHUNK_ATTEMPTS);
        let mut queue = FileReceipts::new(inbox);
        let first = FileResponseExpectation::Chunk {
            index: 0,
            received_bytes: 4,
        };
        let next = FileResponseExpectation::Chunk {
            index: 1,
            received_bytes: 6,
        };
        let ack = chunk_receipt(0, 4);
        sender.try_send(ack.clone()).unwrap();
        assert_eq!(
            queue.receive("file", &first, 3).await.unwrap(),
            FileReceiptStatus::Accepted
        );
        sender.try_send(ack.clone()).unwrap();
        sender.try_send(ack.clone()).unwrap();
        sender.try_send(chunk_receipt(1, 6)).unwrap();
        assert_eq!(
            queue.receive("file", &next, 1).await.unwrap(),
            FileReceiptStatus::Accepted
        );
        assert!(queue.late.is_none());
        sender.try_send(ack).unwrap();
        assert!(queue.receive("file", &next, 1).await.is_err());
    }

    #[tokio::test]
    async fn late_receipt_allowance_never_hides_refusal_or_changed_bytes() {
        let (sender, inbox) = mpsc::channel(CHUNK_ATTEMPTS);
        let mut queue = FileReceipts::new(inbox);
        let expected = FileResponseExpectation::Chunk {
            index: 0,
            received_bytes: 4,
        };
        let final_ack = FileResponseExpectation::Complete {
            size: 4,
            sha256: [7; 32],
        };
        sender.try_send(chunk_receipt(0, 4)).unwrap();
        assert_eq!(
            queue.receive("file", &expected, 2).await.unwrap(),
            FileReceiptStatus::Accepted
        );
        assert!(!queue.consume_late("other", &chunk_receipt(0, 4)));
        assert!(!queue.consume_late("file", &chunk_receipt(0, 5)));
        let mut extra = chunk_receipt(0, 4);
        extra.file_sha256 = Some(vec![7; 32]);
        assert!(!queue.consume_late("file", &extra));
        let mut error = Message::new(Op::Error, "file".into());
        error.message = Some("declined".into());
        sender.try_send(error).unwrap();
        assert_eq!(
            queue.receive("file", &final_ack, 1).await.unwrap(),
            FileReceiptStatus::Rejected
        );
        drop(sender);
        assert!(
            queue
                .receive("file", &expected, 1)
                .await
                .unwrap_err()
                .contains("owner ended")
        );
    }

    #[test]
    fn metadata_deadline_covers_the_receivers_full_review_window() {
        assert_eq!(
            response_deadline(&FileResponseExpectation::Metadata),
            Duration::from_secs(75)
        );
        assert_eq!(
            response_deadline(&FileResponseExpectation::Chunk {
                index: 0,
                received_bytes: 1
            }),
            Duration::from_secs(30)
        );
        assert_eq!(
            response_deadline(&FileResponseExpectation::Complete {
                size: 1,
                sha256: [0; 32]
            }),
            Duration::from_secs(30)
        );
    }

    fn request() -> Request {
        let (_, cancelled) = watch::channel(false);
        let (completion, _) = oneshot::channel();
        Request {
            path: PathBuf::from("selected-file.txt"),
            cancelled,
            completion_attempted: Arc::default(),
            completion,
        }
    }

    #[test]
    fn queued_file_cannot_cross_reapproval_of_the_same_room() {
        let registry = Registry::new(Arc::new(FileTransferEngine::new()));
        let open = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = mpsc::channel(1);
        let pin = "ab".repeat(32);
        let first = registry.register("room", "device".into(), &pin, tx.clone(), &open);
        let target = registry.targets().remove(0).0;
        registry.submit(&target, request()).unwrap();
        let queued = rx.try_recv().unwrap();
        registry
            .require_registration(&queued.target, "device", &pin)
            .unwrap();
        assert!(
            registry
                .require_registration(&queued.target, "device", &"cd".repeat(32))
                .is_err()
        );
        assert!(
            registry
                .require_registration(&queued.target, "other", &pin)
                .is_err()
        );
        drop(first);
        let _second = registry.register("room", "device".into(), &pin, tx, &open);
        assert!(
            registry
                .require_registration(&queued.target, "device", &pin)
                .is_err()
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn file_picker_cannot_deliver_to_a_replacement_session() {
        let registry = Registry::new(Arc::new(FileTransferEngine::new()));
        let old_owner = Arc::new(AtomicBool::new(false));
        let (old_tx, _old_rx) = mpsc::channel(1);
        let old = registry.register(
            "reused-session",
            "first".into(),
            &"01".repeat(32),
            old_tx,
            &old_owner,
        );
        let selected = registry.targets()[0].0.clone();
        let new_owner = Arc::new(AtomicBool::new(false));
        let (new_tx, mut new_rx) = mpsc::channel(1);
        let _replacement = registry.register(
            "reused-session",
            "second".into(),
            &"01".repeat(32),
            new_tx,
            &new_owner,
        );
        assert!(registry.submit(&selected, request()).is_err());
        assert!(matches!(
            new_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        drop(old);
        let selected_now = registry.targets()[0].0.clone();
        registry
            .submit(&selected_now, request())
            .expect("new selection");
        assert!(new_rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn remainder_of_batch_cannot_enter_a_replacement_registration_after_a_receipt() {
        let registry = Registry::new(Arc::new(FileTransferEngine::new()));
        let old_owner = Arc::new(AtomicBool::new(false));
        let new_owner = Arc::new(AtomicBool::new(false));
        let (old_tx, mut old_rx) = mpsc::channel(2);
        let _old = registry.register(
            "room",
            "original".into(),
            &"01".repeat(32),
            old_tx,
            &old_owner,
        );
        let selected = registry.targets()[0].0.clone();
        let (_control, cancelled) = watch::channel(false);
        let files = [PathBuf::from("first"), PathBuf::from("remaining")];
        let (new_tx, mut new_rx) = mpsc::channel(2);
        let receiver = async {
            let first = old_rx.recv().await.unwrap().request;
            assert_eq!(first.path, files[0]);
            assert!(old_rx.try_recv().is_err());
            let replacement = registry.register(
                "room",
                "replacement".into(),
                &"01".repeat(32),
                new_tx,
                &new_owner,
            );
            first
                .completion
                .send(Ok(VerifiedDelivery {
                    transfer_id: uuid::Uuid::new_v4().to_string(),
                    bytes: 5,
                    sha256: hex::encode(Sha256::digest(b"first")),
                }))
                .unwrap();
            replacement
        };
        let (result, _replacement) = tokio::join!(
            send_batch(&registry, &selected, &files, cancelled),
            receiver
        );
        let (verified, reason, uncertain) = result.unwrap_err();
        assert_eq!(verified, 1);
        assert!(!uncertain);
        assert!(reason.contains("no longer available"));
        assert!(matches!(
            new_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(old_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_missing_file_receipt_stops_the_batch_at_that_file() {
        let registry = Registry::new(Arc::new(FileTransferEngine::new()));
        let owner = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = mpsc::channel(2);
        let _active = registry.register("room", "peer".into(), &"01".repeat(32), tx, &owner);
        let selected = registry.targets()[0].0.clone();
        let (_control, cancelled) = watch::channel(false);
        let files = [PathBuf::from("a"), PathBuf::from("b")];
        let (result, ()) =
            tokio::join!(send_batch(&registry, &selected, &files, cancelled), async {
                let request = rx.recv().await.unwrap().request;
                request.completion_attempted.store(true, Ordering::Release);
                drop(request.completion);
            });
        let (verified, reason, uncertain) = result.unwrap_err();
        assert_eq!(verified, 0);
        assert!(uncertain);
        assert!(reason.contains("without a completion receipt"));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn subsequent_file_selections_append_in_order_and_overflow_preserves_the_batch() {
        let mut draft = vec![PathBuf::from("first")];
        append_selection(
            &mut draft,
            ["second", "first", "third", "second"]
                .map(PathBuf::from)
                .to_vec(),
        )
        .unwrap();
        assert_eq!(draft, ["first", "second", "third"].map(PathBuf::from));
        let previous = draft.clone();
        assert!(
            append_selection(
                &mut draft,
                (0..MAX_SELECTED_FILES)
                    .map(|i| PathBuf::from(i.to_string()))
                    .collect()
            )
            .is_err()
        );
        assert_eq!(draft, previous);
    }

    #[test]
    fn exact_session_and_transfer_own_the_terminal_response() {
        let source = SessionFiles::default();
        let other = SessionFiles::default();
        let id = uuid::Uuid::new_v4().to_string();
        let (tx, mut rx) = mpsc::channel(1);
        source.routes.lock().active.insert(id.clone(), tx);
        let expected = FileResponseExpectation::Complete {
            size: 7,
            sha256: [1; 32],
        };
        let mut receipt = Message::new(Op::CompleteAck, id.clone());
        receipt.received_bytes = Some(7);
        receipt.file_sha256 = Some(vec![1; 32]);
        assert!(!other.deliver(&receipt).unwrap());
        assert!(source.deliver(&receipt).unwrap());
        expected.validate(&id, &rx.try_recv().unwrap()).unwrap();
        receipt.file_sha256 = Some(vec![2; 32]);
        assert!(source.deliver(&receipt).unwrap());
        assert!(expected.validate(&id, &rx.try_recv().unwrap()).is_err());
        source.retire(&id);
        assert!(source.deliver(&receipt).unwrap());
        assert!(rx.try_recv().is_err());
    }
}
