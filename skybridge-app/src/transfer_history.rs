//! Optional local history contains terminal outcome metadata and never authorizes a transfer.
use serde::{Deserialize, Serialize};
use skybridge_core::transfer::{
    FileTransfer, IncomingTransferCompleted, IncomingTransferSource, TransferDirection,
    TransferState,
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

const CAPACITY: usize = 128;
const MAX_BYTES: u64 = 512 * 1024;
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    id: String,
    peer: Option<String>,
    route: String,
    name: String,
    bytes: u64,
    completed: bool,
}
impl Entry {
    pub(super) fn incoming(event: &IncomingTransferCompleted) -> Self {
        let route = match event.source {
            IncomingTransferSource::WebRtcDataChannel => "webrtc-in",
            IncomingTransferSource::MacLanJson => "tcp-in",
            IncomingTransferSource::QuantumWire => "p2p-in",
        };
        Self {
            id: event.transfer_id.clone(),
            peer: event.sender_device_id.clone(),
            route: route.into(),
            name: event.file_name.clone(),
            bytes: event.received_bytes,
            completed: event.success,
        }
    }
    pub(super) fn outgoing(file: &FileTransfer) -> Option<Self> {
        if file.direction != TransferDirection::Send || !file.is_complete() {
            return None;
        }
        Some(Self {
            id: file.id.clone(),
            peer: Some(file.remote_device_id.clone()),
            route: "send".into(),
            name: file.metadata.name.clone(),
            bytes: file.progress.bytes_transferred,
            completed: file.state == TransferState::Completed,
        })
    }
    pub(super) fn label(&self) -> String {
        use skybridge_ui::utils::localized_text as tr;
        let direction = if self.route == "send" {
            tr("发送", "Sent", "送信")
        } else {
            tr("接收", "Received", "受信")
        };
        let outcome = if self.completed {
            tr("已完成", "Completed", "完了")
        } else {
            tr("未完成", "Incomplete", "未完了")
        };
        format!("{direction} · {} · {} B · {outcome}", self.name, self.bytes)
    }
    fn valid(&self) -> bool {
        !self.id.is_empty()
            && self.id.len() <= 256
            && self.peer.as_ref().is_none_or(|v| v.len() <= 256)
            && matches!(
                self.route.as_str(),
                "webrtc-in" | "tcp-in" | "p2p-in" | "send"
            )
            && !self.name.is_empty()
            && self.name.len() <= 1024
            && skybridge_core::transfer::validate_transfer_file_name(&self.name, 1024).is_ok()
    }
    fn same_transfer(&self, other: &Self) -> bool {
        self.route == other.route && self.peer == other.peer && self.id == other.id
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    version: u8,
    entries: Vec<Entry>,
}

enum Operation {
    Merge(Vec<Entry>),
    Clear,
}

fn apply(dir: &Path, operation: &Operation) -> io::Result<Vec<Entry>> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(dir.join("transfer-history.lock"))?;
    apply_with_lock(lock, dir, operation)
}

fn apply_with_lock(lock: File, dir: &Path, operation: &Operation) -> io::Result<Vec<Entry>> {
    // A different process may have an outstanding write. Report contention without blocking GTK.
    lock.try_lock().map_err(io::Error::from)?;
    // Closing this descriptor alone does not release flock while another
    // process is between fork and exec. End the critical section explicitly.
    let outcome = apply_locked(dir, operation);
    match (outcome, lock.unlock()) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(release)) => Err(io::Error::new(
            error.kind(),
            format!("history operation failed ({error}); unlocking also failed ({release})"),
        )),
    }
}

fn apply_locked(dir: &Path, operation: &Operation) -> io::Result<Vec<Entry>> {
    let path = dir.join("transfer-history.json");
    let Operation::Merge(additions) = operation else {
        match std::fs::remove_file(&path) {
            Ok(()) => File::open(dir)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        return Ok(Vec::new());
    };
    let mut entries = match File::open(&path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "transfer history exceeds its limit",
                ));
            }
            let doc: Ledger = serde_json::from_slice(&bytes)?;
            if doc.version != 1
                || doc.entries.len() > CAPACITY
                || !doc.entries.iter().all(Entry::valid)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid transfer history",
                ));
            }
            doc.entries
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let mut changed = false;
    for entry in additions {
        if !entry.valid() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid terminal transfer metadata",
            ));
        }
        if let Some(index) = entries.iter().position(|v| v.same_transfer(entry)) {
            if &entries[index] == entry {
                continue;
            }
            entries.remove(index);
        }
        changed = true;
        entries.insert(0, entry.clone());
        entries.truncate(CAPACITY);
    }
    if changed {
        let doc = Ledger {
            version: 1,
            entries,
        };
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut temp, &doc)?;
        temp.flush()?;
        temp.as_file().sync_all()?;
        temp.persist(&path).map_err(|e| e.error)?;
        File::open(dir)?.sync_all()?;
        entries = doc.entries;
    }
    Ok(entries)
}
/// Serialize store reads and writes on one worker. Every accepted event is drained at shutdown.
pub(crate) struct Archive {
    sender: std::cell::RefCell<Option<std::sync::mpsc::SyncSender<(u64, Operation)>>>,
    worker: std::cell::RefCell<Option<std::thread::JoinHandle<()>>>,
    seen: std::cell::RefCell<std::collections::VecDeque<Entry>>,
    active: std::cell::Cell<Option<bool>>,
    generation: Arc<AtomicU64>,
    // Polls can include transfers that ended before a clear or while retention was off.
    retain_outgoing_after: std::cell::Cell<Option<time::UtcDateTime>>,
    page: std::rc::Rc<skybridge_ui::TransfersPage>,
}

impl Archive {
    pub(super) fn new(page: &std::rc::Rc<skybridge_ui::TransfersPage>) -> std::rc::Rc<Self> {
        use gtk4::prelude::*;
        let owner = std::rc::Rc::new(Self {
            sender: Default::default(),
            worker: Default::default(),
            seen: Default::default(),
            active: Default::default(),
            generation: Default::default(),
            retain_outgoing_after: Default::default(),
            page: page.clone(),
        });
        let weak = std::rc::Rc::downgrade(&owner);
        page.clear_history.connect_clicked(move |_| {
            if let Some(owner) = weak.upgrade() {
                owner.clear();
            }
        });
        owner
    }
    pub(super) fn enable(self: &std::rc::Rc<Self>, enabled: bool) {
        use gtk4::prelude::*;
        let previous = self.active.replace(Some(enabled));
        if previous == Some(enabled) {
            return;
        }
        if self.sender.borrow().is_none() {
            let (updates, incoming) = std::sync::mpsc::sync_channel::<(u64, Operation)>(64);
            let (reply, mut views) =
                tokio::sync::mpsc::unbounded_channel::<(u64, Result<Vec<Entry>, String>)>();
            let latest_clear = self.generation.clone();
            let handle = std::thread::Builder::new()
                .name("transfer-history".into())
                .spawn(move || {
                    let mut applied_clear = 0;
                    while let Ok((generation, operation)) = incoming.recv() {
                        let required = latest_clear.load(Ordering::Acquire);
                        let result = skybridge_ui::AppSettings::config_dir()
                            .and_then(|root| {
                                let dir = root.join("history");
                                if applied_clear != required {
                                    apply(&dir, &Operation::Clear)?;
                                    applied_clear = required;
                                }
                                if generation == required && !matches!(operation, Operation::Clear)
                                {
                                    apply(&dir, &operation)
                                } else {
                                    Ok(Vec::new())
                                }
                            })
                            .map_err(|error| error.to_string());
                        if let Err(err) = reply.send((required, result))
                            && err.0.1.is_err()
                        {
                            tracing::error!("transfer history could not be saved during shutdown");
                        }
                    }
                });
            let handle = match handle {
                Ok(handle) => handle,
                Err(reason) => {
                    self.active.set(None);
                    self.show_error(&reason.to_string());
                    return;
                }
            };
            self.sender.replace(Some(updates));
            self.worker.replace(Some(handle));
            let weak = std::rc::Rc::downgrade(self);
            gtk4::glib::MainContext::default().spawn_local(async move {
                while let Some((generation, result)) = views.recv().await {
                    let Some(owner) = weak.upgrade() else {
                        break;
                    };
                    if generation != owner.generation.load(Ordering::Acquire) {
                        continue;
                    }
                    match result {
                        Ok(rows) => {
                            let lines = rows
                                .iter()
                                .filter(|entry| {
                                    let source = match entry.route.as_str() {
                                        "webrtc-in" => IncomingTransferSource::WebRtcDataChannel,
                                        "tcp-in" => IncomingTransferSource::MacLanJson,
                                        "p2p-in" => IncomingTransferSource::QuantumWire,
                                        _ => return true,
                                    };
                                    !owner.page.shows_receipt(
                                        source,
                                        &entry.id,
                                        entry.peer.as_deref(),
                                    )
                                })
                                .map(Entry::label)
                                .collect::<Vec<_>>();
                            owner.page.set_recent_files(
                                rows.iter()
                                    .map(|entry| (entry.name.as_str(), entry.completed)),
                            );
                            owner.page.saved_history.set_text(&lines.join("\n"));
                            owner.page.saved_history.set_visible(!lines.is_empty());
                            owner
                                .page
                                .clear_history
                                .set_sensitive(!rows.is_empty() || owner.page.has_receipts());
                        }
                        Err(reason) => owner.show_error(&reason),
                    }
                }
            });
        }
        if enabled {
            if previous == Some(false) {
                self.retain_outgoing_after
                    .set(Some(time::UtcDateTime::now()));
            }
            self.enqueue(Operation::Merge(Vec::new()));
        } else {
            self.clear();
        }
    }
    fn clear(&self) {
        use gtk4::prelude::*;
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.retain_outgoing_after
            .set(Some(time::UtcDateTime::now()));
        self.seen.borrow_mut().clear();
        self.page.clear_session_history();
        self.page.saved_history.set_text("");
        self.page.saved_history.set_visible(false);
        self.page.clear_history.set_sensitive(false);
        self.enqueue(Operation::Clear);
    }
    pub(super) fn add_outgoing(&self, transfers: &[FileTransfer]) {
        let after = self.retain_outgoing_after.get();
        self.add(
            transfers
                .iter()
                .rev()
                .filter(|file| {
                    after.is_none_or(|cutoff| file.completed_at.is_some_and(|time| time > cutoff))
                })
                .filter_map(Entry::outgoing),
        );
    }
    fn show_error(&self, reason: &str) {
        use gtk4::prelude::*;
        let label = skybridge_ui::utils::localized_text(
            "无法读取或保存传输历史",
            "Could not read or save transfer history",
            "転送履歴を読み書きできません",
        );
        self.page
            .saved_history
            .set_text(&format!("{label} · {reason}"));
        self.page.saved_history.set_visible(true);
        self.page.clear_history.set_sensitive(true);
    }
    fn enqueue(&self, operation: Operation) -> bool {
        if let Some(sender) = self.sender.borrow().as_ref() {
            match sender.try_send((self.generation.load(Ordering::Acquire), operation)) {
                Ok(()) => return true,
                Err(reason) => self.show_error(&reason.to_string()),
            }
        }
        false
    }
    pub(super) fn add(&self, entries: impl IntoIterator<Item = Entry>) {
        if self.active.get() != Some(true) {
            return;
        }
        let entries = entries
            .into_iter()
            .filter(|entry| !self.seen.borrow().contains(entry))
            .collect::<Vec<_>>();
        if entries.is_empty() {
            return;
        }
        if self.enqueue(Operation::Merge(entries.clone())) {
            let mut seen = self.seen.borrow_mut();
            for entry in entries {
                seen.retain(|e| !e.same_transfer(&entry));
                seen.push_front(entry);
            }
            seen.truncate(CAPACITY);
        }
    }
    pub(super) fn close(&self) {
        self.sender.borrow_mut().take();
        if let Some(worker) = self.worker.borrow_mut().take()
            && worker.join().is_err()
        {
            tracing::error!("transfer history worker exited unexpectedly");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipt_history_releases_its_lock_even_while_an_inherited_descriptor_remains_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transfer-history.lock");
        let lock = File::create(&path).unwrap();
        let inherited = lock.try_clone().unwrap();
        apply_with_lock(lock, dir.path(), &Operation::Clear).unwrap();
        assert!(apply(dir.path(), &Operation::Clear).unwrap().is_empty());
        let other = File::open(&path).unwrap();
        other.try_lock().unwrap();
        assert_eq!(
            apply(dir.path(), &Operation::Clear).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        other.unlock().unwrap();
        std::fs::write(dir.path().join("transfer-history.json"), b"broken").unwrap();
        assert!(
            apply_with_lock(
                inherited.try_clone().unwrap(),
                dir.path(),
                &Operation::Merge(vec![])
            )
            .is_err()
        );
        assert!(apply(dir.path(), &Operation::Clear).unwrap().is_empty());
        drop(inherited);
    }

    #[test]
    fn receipt_history_roundtrips_without_paths_and_preserves_malformed_originals() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let one = Entry {
            id: "one".into(),
            peer: Some("peer".into()),
            route: "send".into(),
            name: "first.txt".into(),
            bytes: 37,
            completed: true,
        };
        let different = Entry {
            peer: Some("another".into()),
            ..one.clone()
        };
        let list = apply(
            dir.path(),
            &Operation::Merge(vec![one.clone(), different.clone(), one.clone()]),
        )
        .unwrap();
        assert_eq!(list, [different, one]);
        assert_eq!(list, apply(dir.path(), &Operation::Merge(vec![])).unwrap());
        let path = dir.path().join("transfer-history.json");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::write(&path, b"broken").unwrap();
        assert!(apply(dir.path(), &Operation::Merge(list.clone())).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"broken");
        assert!(apply(dir.path(), &Operation::Clear).unwrap().is_empty());
        assert!(!path.exists());
        assert!(
            apply(dir.path(), &Operation::Merge(vec![]))
                .unwrap()
                .is_empty()
        );
        assert!(apply(dir.path(), &Operation::Clear).unwrap().is_empty());
        assert_eq!(
            apply(dir.path(), &Operation::Merge(vec![list[0].clone()])).unwrap(),
            list[..1]
        );
    }
}
