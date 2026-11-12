//! User-selected files over the existing authenticated WebRTC file protocol.

use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use skybridge_core::{
    discovery::DeviceCapability,
    transfer::{FileTransferEngine, PreparedOutgoingFile},
    webrtc::{
        AppSecurePacketType, CrossNetworkFileTransferMessage as Message,
        CrossNetworkFileTransferOp as Op, FileResponseExpectation, WebRtcCrossNetworkHandle,
    },
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::PathBuf,
    sync::{Arc, Weak},
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Duration, Instant};

const CHUNK_BYTES: usize = 64 * 1024;
const MAX_RETIRED: usize = 128;

pub(super) struct Request {
    pub path: PathBuf,
    pub cancelled: watch::Receiver<bool>,
    pub completion: oneshot::Sender<Result<(), String>>,
}

struct Entry {
    token: uuid::Uuid,
    label: String,
    sender: mpsc::Sender<Request>,
    closed: Weak<std::sync::atomic::AtomicBool>,
}

pub(super) struct Registry {
    entries: Mutex<BTreeMap<String, Entry>>,
    pub engine: Arc<FileTransferEngine>,
}

impl Registry {
    pub fn new(engine: Arc<FileTransferEngine>) -> Arc<Self> {
        Arc::new(Self {
            entries: Mutex::new(BTreeMap::new()),
            engine,
        })
    }

    pub fn targets(&self) -> Vec<(String, String)> {
        self.entries
            .lock()
            .iter()
            .filter(|(_, entry)| {
                entry
                    .closed
                    .upgrade()
                    .is_some_and(|closed| !closed.load(std::sync::atomic::Ordering::Acquire))
            })
            .map(|(id, entry)| (id.clone(), entry.label.clone()))
            .collect()
    }

    pub fn submit(&self, session: &str, request: Request) -> Result<(), String> {
        let entries = self.entries.lock();
        let entry = entries
            .get(session)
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
            .try_send(request)
            .map_err(|_| "session send queue is unavailable or full".into())
    }

    pub fn register(
        self: &Arc<Self>,
        session: &str,
        label: String,
        sender: mpsc::Sender<Request>,
        closed: &Arc<std::sync::atomic::AtomicBool>,
    ) -> Registration {
        let token = uuid::Uuid::new_v4();
        self.entries.lock().insert(
            session.into(),
            Entry {
                token,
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
        request: Request,
        handle: Arc<WebRtcCrossNetworkHandle>,
        state: super::WebRtcSessionState,
        engine: Arc<FileTransferEngine>,
        local_device: String,
    ) {
        let Request {
            path,
            mut cancelled,
            completion,
        } = request;
        let id = uuid::Uuid::new_v4().to_string();
        let (sender, mut responses) = mpsc::channel(2);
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
        let mut registered = false;
        let mut metadata_attempted = false;
        let transfer = async {
            let peer = validate_owner(&handle, &state).await?;
            let mut source = PreparedOutgoingFile::open(&path)
                .await
                .map_err(|error| format!("cannot prepare selected file: {error}"))?;
            validate_owner(&handle, &state).await?;
            let metadata = source.metadata().clone();
            engine
                .register_prepared_send(id.clone(), path, metadata.clone(), peer)
                .await?;
            registered = true;
            let size = i64::try_from(metadata.size).map_err(|_| "file size exceeds wire range")?;
            let total_chunks = i32::try_from(metadata.size.div_ceil(CHUNK_BYTES as u64))
                .map_err(|_| "chunk count exceeds wire range")?;
            let mut message = Message::new(Op::Metadata, id.clone());
            message.sender_device_id = Some(local_device);
            message.file_name = Some(metadata.name);
            message.file_size = Some(size);
            message.chunk_size = Some(CHUNK_BYTES as i32);
            message.total_chunks = Some(total_chunks);
            message.mime_type = metadata.mime_type;
            metadata_attempted = true;
            exchange(
                &handle,
                &state,
                &mut responses,
                message,
                FileResponseExpectation::Metadata,
            )
            .await?;
            let mut received = 0_i64;
            for index in 0..total_chunks {
                validate_owner(&handle, &state).await?;
                let bytes = source
                    .read_chunk(CHUNK_BYTES)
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
                    &handle,
                    &state,
                    &mut responses,
                    chunk,
                    FileResponseExpectation::Chunk {
                        index,
                        received_bytes: received,
                    },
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
                &handle,
                &state,
                &mut responses,
                complete,
                FileResponseExpectation::Complete {
                    size,
                    sha256: digest,
                },
            )
            .await?;
            validate_owner(&handle, &state).await?;
            engine
                .record_outbound_receipt(&id, metadata.size, true)
                .await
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
        if let Err(error) = &result {
            if registered
                && let Err(projection_error) = engine.fail_transfer(&id, error.clone()).await
            {
                result = Err(format!(
                    "{error}; transfer status update failed: {projection_error}"
                ));
            }
            if metadata_attempted && !handle.is_closed() {
                let mut cancel = Message::new(Op::Cancel, id.clone());
                cancel.message = Some("sender stopped the transfer".into());
                match serde_json::to_vec(&cancel) {
                    Ok(bytes) => {
                        if let Err(error) = handle
                            .send_app_payload_and_wait(bytes, AppSecurePacketType::FileTransfer)
                            .await
                        {
                            result = Err(format!(
                                "{}; cancellation delivery failed: {error}",
                                result
                                    .as_ref()
                                    .err()
                                    .map(String::as_str)
                                    .unwrap_or("file transfer failed")
                            ));
                        }
                    }
                    Err(error) => {
                        result = Err(format!(
                            "file transfer failed; cancellation encoding failed: {error}"
                        ))
                    }
                }
            }
        }
        self.retire(&id);
        if completion.send(result).is_err() {
            tracing::debug!("outbound file UI owner ended before the terminal receipt");
        }
    }
}

async fn validate_owner(
    handle: &Arc<WebRtcCrossNetworkHandle>,
    state: &super::WebRtcSessionState,
) -> Result<String, String> {
    if handle.is_closed() || state.closed.load(std::sync::atomic::Ordering::Acquire) {
        return Err("file transfer session has ended".into());
    }
    let settings = state.runtime_settings.require_current()?;
    if !settings
        .device
        .capabilities
        .contains(&DeviceCapability::FileTransfer)
    {
        return Err("file transfer is disabled in local settings".into());
    }
    Ok(super::exact_trusted_webrtc_peer(handle, state)
        .await?
        .device_id)
}

async fn exchange(
    handle: &Arc<WebRtcCrossNetworkHandle>,
    state: &super::WebRtcSessionState,
    responses: &mut mpsc::Receiver<Message>,
    message: Message,
    expected: FileResponseExpectation,
) -> Result<(), String> {
    validate_owner(handle, state).await?;
    let id = message.transfer_id.clone();
    let bytes = serde_json::to_vec(&message)
        .map_err(|error| format!("file message encoding failed: {error}"))?;
    handle
        .send_app_payload_and_wait(bytes, AppSecurePacketType::FileTransfer)
        .await
        .map_err(|error| error.to_string())?;
    let response = tokio::time::timeout(Duration::from_secs(30), responses.recv())
        .await
        .map_err(|_| "peer file receipt timed out")?
        .ok_or("file response owner ended")?;
    validate_owner(handle, state).await?;
    expected.validate(&id, &response).map_err(str::to_string)
}

use gtk4::{self as gtk, gio, glib, prelude::*};
use skybridge_ui::utils::text;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

struct SendControls {
    registry: Arc<Registry>,
    parent: glib::WeakRef<gtk::Window>,
    picker: gtk::DropDown,
    send: gtk::Button,
    cancel: gtk::Button,
    status: gtk::Label,
    observed_status: gio::SimpleAction,
    targets: RefCell<Vec<(String, String)>>,
    cancellation: RefCell<Option<watch::Sender<bool>>>,
    busy: Cell<bool>,
    stopped: Cell<bool>,
    timer: RefCell<Option<glib::SourceId>>,
}

impl SendControls {
    fn refresh(&self) {
        if self.stopped.get() || self.busy.get() {
            return;
        }
        let targets = self.registry.targets();
        if *self.targets.borrow() != targets {
            let old_selection = self
                .targets
                .borrow()
                .get(self.picker.selected() as usize)
                .map(|(id, _)| id.clone());
            let labels = targets
                .iter()
                .map(|(_, label)| label.as_str())
                .collect::<Vec<_>>();
            self.picker.set_model(Some(&gtk::StringList::new(&labels)));
            let selected = old_selection
                .and_then(|id| targets.iter().position(|(candidate, _)| candidate == &id))
                .unwrap_or(0);
            if !targets.is_empty() {
                self.picker.set_selected(selected as u32);
            }
            *self.targets.borrow_mut() = targets;
        }
        let ready = !self.targets.borrow().is_empty();
        self.picker.set_sensitive(ready);
        self.send.set_sensitive(ready);
        if !ready {
            self.status
                .set_text(text("Connect and approve a device to send files"));
        }
    }

    fn choose(self: &Rc<Self>) {
        if self.busy.replace(true) {
            return;
        }
        let selected = self
            .targets
            .borrow()
            .get(self.picker.selected() as usize)
            .map(|(id, _)| id.clone());
        let Some(session) = selected else {
            self.busy.set(false);
            self.refresh();
            return;
        };
        self.send.set_sensitive(false);
        self.picker.set_sensitive(false);
        let owner = self.clone();
        glib::MainContext::default().spawn_local(async move {
            let dialog = gtk::FileDialog::builder()
                .title(text("Choose a file to send"))
                .modal(true)
                .build();
            let result = dialog.open_future(owner.parent.upgrade().as_ref()).await;
            owner.busy.set(false);
            if owner.stopped.get() {
                return;
            }
            match result {
                Ok(file) => match file.path() {
                    Some(path) => owner.start(session, path),
                    None => owner.status.set_text("The selected file has no local path"),
                },
                Err(error) if error.matches(gtk::DialogError::Dismissed) => {}
                Err(error) => owner
                    .status
                    .set_text(&format!("File selection failed: {error}")),
            }
            owner.refresh();
        });
    }

    fn start(self: &Rc<Self>, session: String, path: PathBuf) {
        if self.stopped.get() || self.busy.replace(true) {
            return;
        }
        let (cancel, cancelled) = watch::channel(false);
        let (completion, result) = oneshot::channel();
        if let Err(error) = self.registry.submit(
            &session,
            Request {
                path,
                cancelled,
                completion,
            },
        ) {
            self.busy.set(false);
            self.status.set_text(&error);
            self.observed_status.set_state(&"failed".to_variant());
            self.refresh();
            return;
        }
        *self.cancellation.borrow_mut() = Some(cancel);
        self.picker.set_sensitive(false);
        self.send.set_sensitive(false);
        self.cancel.set_sensitive(true);
        self.status.set_text(text("Preparing and sending file"));
        self.observed_status.set_state(&"sending".to_variant());
        let owner = self.clone();
        glib::MainContext::default().spawn_local(async move {
            let result = result.await.unwrap_or_else(|_| {
                Err("File transfer owner ended without a completion receipt".into())
            });
            owner.cancellation.borrow_mut().take();
            owner.busy.set(false);
            owner.cancel.set_sensitive(false);
            if owner.stopped.get() {
                return;
            }
            match result {
                Ok(()) => {
                    owner.status.set_text(text("File verified by receiver"));
                    owner.observed_status.set_state(&"completed".to_variant());
                }
                Err(error) => {
                    owner.status.set_text(&error);
                    owner.observed_status.set_state(&"failed".to_variant());
                }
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
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let picker = gtk::DropDown::from_strings(&[]);
    picker.set_hexpand(true);
    let send = gtk::Button::with_label(text("Send file"));
    send.add_css_class("suggested-action");
    let cancel = gtk::Button::with_label(text("Cancel"));
    cancel.set_sensitive(false);
    row.append(&picker);
    row.append(&send);
    row.append(&cancel);
    let status = gtk::Label::builder()
        .label(text("Connect and approve a device to send files"))
        .xalign(0.0)
        .wrap(true)
        .build();
    page.outgoing_controls.append(&row);
    page.outgoing_controls.append(&status);
    page.outgoing_controls.set_visible(true);
    let observed_status =
        gio::SimpleAction::new_stateful("outbound-transfer-status", None, &"idle".to_variant());
    observed_status.set_enabled(false);
    app.add_action(&observed_status);
    let owner = Rc::new(SendControls {
        registry,
        parent: parent.clone().upcast::<gtk::Window>().downgrade(),
        picker,
        send,
        cancel,
        status,
        observed_status,
        targets: RefCell::new(Vec::new()),
        cancellation: RefCell::new(None),
        busy: Cell::new(false),
        stopped: Cell::new(false),
        timer: RefCell::new(None),
    });
    let weak = Rc::downgrade(&owner);
    owner.send.connect_clicked(move |_| {
        if let Some(owner) = weak.upgrade() {
            owner.choose();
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
            owner.start(session, PathBuf::from(path));
        }
    });
    app.add_action(&action);
    owner.refresh();
    app.connect_shutdown(move |_| owner.stop());
}
