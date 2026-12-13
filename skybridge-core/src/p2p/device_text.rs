//! Text on an already authorized MAIN connection. A matching protocol signer and
//! locally persisted receipt are required independently of a successful network write.
use super::{PeerIdentity, TrustAction, TrustError, TrustStore, trust::PairingPin};
use crate::crypto::signature::SignatureAlgorithm;
use directories::ProjectDirs;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc, watch};
use unicode_segmentation::UnicodeSegmentation;
use uuid::Uuid;

mod follow;
mod store;
pub use follow::{
    ClipboardEvent, ClipboardTargets, DeviceConnection, FollowApproval, FollowMode,
    INLINE_CLIPBOARD_BYTES,
};
#[cfg(test)]
mod tests;

/// Non-sensitive categories, suitable for user interface status and diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Invalid wire payload or draft.
    Invalid,
    /// The local account or the verified device identity changed.
    NotCurrent,
    /// Message ID or receipt does not belong to this delivery.
    Conflict,
    /// All available queue slots are occupied.
    Full,
    /// No usable private history or durable transaction.
    Storage,
    /// The secure store could not return or retain the history key.
    Keyring,
    /// The selected connection changed or did not finish closing in time.
    Disconnect,
}

/// Local state for a row in conversation history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum Delivery {
    /// Incoming text committed locally.
    Received = 0,
    /// Waiting for a verified direct route.
    Queued = 1,
    /// Committed attempt without a matching receipt yet.
    AwaitingReceipt = 2,
    /// The peer confirmed exactly this attempt.
    Delivered = 3,
    /// Retry budget exhausted.
    Failed = 4,
    /// Delivery window closed.
    Expired = 5,
}
impl TryFrom<i64> for Delivery {
    type Error = Error;
    fn try_from(value: i64) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Received),
            1 => Ok(Self::Queued),
            2 => Ok(Self::AwaitingReceipt),
            3 => Ok(Self::Delivered),
            4 => Ok(Self::Failed),
            5 => Ok(Self::Expired),
            _ => Err(Error::Storage),
        }
    }
}

/// A message for presentation. Its content must not be logged.
pub struct Row {
    /// Validated and decrypted message body.
    pub text: String,
    /// Whole Unix seconds for presentation. Original precision is retained for deduplication.
    pub sent_at: i64,
    /// Durable delivery state.
    pub state: Delivery,
}

/// Snapshot for one device and one signing key.
pub struct Conversation {
    /// Pass this back when polling an open window.
    pub revision: i64,
    /// Explicit connection and clipboard choice for this paired signer.
    pub follow: FollowMode,
    /// Ascending local commit order.
    pub items: Vec<Row>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
struct Letter {
    id: Uuid,
    text: String,
    #[serde(rename = "sentAt")]
    sent_at: f64,
    #[serde(rename = "deliveryAttemptID", skip_serializing_if = "Option::is_none")]
    attempt: Option<Uuid>,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Receipt {
    #[serde(rename = "messageID")]
    message: Uuid,
    #[serde(rename = "deliveryAttemptID")]
    attempt: Uuid,
    #[serde(rename = "receivedAt")]
    received_at: f64,
}

impl Letter {
    fn timestamp(&self) -> Result<i64, Error> {
        if !self.sent_at.is_finite() {
            return Err(Error::Invalid);
        }
        let seconds = (self.sent_at.floor() as i64)
            .checked_add(978_307_200)
            .ok_or(Error::Invalid)?;
        if !(-62_135_596_800..=253_402_300_799).contains(&seconds) {
            return Err(Error::Invalid);
        }
        Ok(seconds)
    }
}

// Accept the single historical Swift associated-value box. Deserialize directly
// into typed fields so duplicate keys and mixed representations cannot collapse.
fn payload<'de, D, T>(decoder: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged, deny_unknown_fields)]
    enum Representation<T> {
        Current(T),
        Legacy { _0: T },
    }
    Ok(match Representation::deserialize(decoder)? {
        Representation::Current(value) | Representation::Legacy { _0: value } => value,
    })
}

#[derive(Serialize, Deserialize)]
enum Frame {
    #[serde(rename = "textMessage")]
    Text(#[serde(deserialize_with = "payload")] Letter),
    #[serde(rename = "textMessageReceipt")]
    Confirm(#[serde(deserialize_with = "payload")] Receipt),
}

fn normalize(input: &str) -> Result<String, Error> {
    let value = input.trim();
    if value.is_empty() || value.len() > 65536 || value.graphemes(true).nth(8000).is_some() {
        return Err(Error::Invalid);
    }
    Ok(value.to_owned())
}
fn digest(parts: &[&str]) -> String {
    let mut hash = Sha256::new();
    for p in parts {
        hash.update((p.len() as u64).to_be_bytes());
        hash.update(p.as_bytes());
    }
    hex::encode(hash.finalize())
}

/// An exact persistent P2P pairing. Never constructed from advertisements or names.
#[derive(Clone, PartialEq, Eq)]
pub struct Peer {
    device: String,
    fingerprint: String,
    algorithm: SignatureAlgorithm,
    instance: Option<Uuid>,
    digest: String,
}
impl Peer {
    fn new(device: &str, fingerprint: &str, algorithm: SignatureAlgorithm) -> Result<Self, Error> {
        let fingerprint = fingerprint.trim().to_ascii_lowercase();
        if device.is_empty()
            || device.len() > 512
            || device.trim() != device
            || device.chars().any(char::is_control)
            || fingerprint.len() != 64
            || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            device: device.to_owned(),
            instance: None,
            digest: digest(&["device-text/peer/1", device, &fingerprint]),
            fingerprint,
            algorithm,
        })
    }
    fn for_instance(mut self, instance: Option<Uuid>) -> Self {
        if let Some(value) = instance {
            self.digest = digest(&[
                "device-text/peer/2",
                &self.device,
                &self.fingerprint,
                &value.to_string(),
            ]);
            self.instance = Some(value);
        }
        self
    }
    fn pin(&self) -> PairingPin {
        PairingPin {
            id: self.device.clone(),
            algorithm: self.algorithm,
            fingerprint: self.fingerprint.clone(),
            instance: self.instance,
        }
    }
    /// Device ID from the trust store.
    pub fn device_id(&self) -> &str {
        &self.device
    }
    /// Exact protocol signing fingerprint.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
    fn current(&self) -> Result<(), Error> {
        let trust = TrustStore::load().map_err(|_| Error::Storage)?;
        self.pin().check(&trust).map_err(|_| Error::NotCurrent)
    }

    /// Enumerate approved signing authorities, including an offline peer.
    pub fn approved() -> Result<Vec<Self>, Error> {
        let trust = TrustStore::load().map_err(|_| Error::Storage)?;
        Self::from_trust(&trust)
    }
    fn from_trust(trust: &TrustStore) -> Result<Vec<Self>, Error> {
        let mut peers = Vec::new();
        for summary in trust.list_peers() {
            for alg in [
                SignatureAlgorithm::MlDsa65,
                SignatureAlgorithm::Ed25519,
                SignatureAlgorithm::P256Ecdsa,
            ] {
                if let Some(fp) =
                    trust.peer_pinned_fingerprint_for_algorithm(&summary.device_id, alg)
                {
                    let peer = Self::new(&summary.device_id, &fp, alg)?
                        .for_instance(trust.pairing_instance(&summary.device_id));
                    if !peers.contains(&peer) {
                        peers.push(peer);
                    }
                }
            }
        }
        Ok(peers)
    }
}

#[derive(Default)]
struct DatabaseSlot {
    store: Option<store::Store>,
    // An unattended retry must not redisplay a dismissed keyring prompt every
    // fifteen seconds. A deliberate history read or submission can retry.
    blocked: Option<Error>,
}

#[derive(Clone, Copy)]
enum Access {
    User,
    Background,
}

struct Owner {
    scope: String,
    live: AtomicBool,
    db: Mutex<DatabaseSlot>,
    wake: watch::Sender<()>,
    follow: follow::Registry,
}
impl Owner {
    fn new(device: &str, account: Option<(&str, &str, &str)>, events: follow::Events) -> Self {
        let scope = match account {
            Some((authority, subject, tenant)) => digest(&[
                "device-text/account/1",
                device,
                "account",
                authority,
                subject,
                tenant,
            ]),
            None => digest(&["device-text/account/1", device, "local"]),
        };
        Self {
            scope,
            live: AtomicBool::new(true),
            db: Mutex::default(),
            wake: watch::channel(()).0,
            follow: follow::Registry::new(events),
        }
    }
}

/// Application-owned registry. A local device and each signed-in account use separate histories.
#[derive(Clone)]
pub struct DeviceMessages {
    local: String,
    current: Arc<RwLock<Arc<Owner>>>,
    events: follow::Events,
}
impl DeviceMessages {
    /// Prepare a local scope without opening storage or contacting a peer.
    pub fn new(local_id: &str) -> Self {
        let events = follow::Events::new();
        Self {
            local: local_id.to_owned(),
            current: Arc::new(RwLock::new(Arc::new(Owner::new(
                local_id,
                None,
                events.clone(),
            )))),
            events,
        }
    }
    /// Retire all prior conversation and session capabilities when the account changes.
    pub fn set_account(&self, session: Option<&crate::auth::AuthSession>) -> Result<(), Error> {
        let Some(session) = session else {
            self.switch(None);
            return Ok(());
        };
        let (Some(origin), Ok(tenant)) = (
            session.authority(),
            crate::account_devices::account_request_tenant(session),
        ) else {
            self.close();
            return Err(Error::NotCurrent);
        };
        self.switch(Some((origin, &session.user.user_id, &tenant)));
        Ok(())
    }

    /// Stop background work without implicitly switching to another history.
    pub fn close(&self) {
        let owner = self.current.read();
        owner.live.store(false, Ordering::Release);
        owner.follow.invalidate();
        owner.wake.send_replace(());
    }

    fn switch(&self, account: Option<(&str, &str, &str)>) {
        let updated = Owner::new(&self.local, account, self.events.clone());
        let mut current = self.current.write();
        if current.scope != updated.scope || !current.live.load(Ordering::Acquire) {
            current.live.store(false, Ordering::Release);
            current.follow.invalidate();
            current.wake.send_replace(());
            *current = Arc::new(updated);
        }
    }
    /// Capture one account epoch for a window or an authenticated session.
    pub fn mailbox(&self) -> Mailbox {
        Mailbox(self.current.read().clone())
    }
}

/// A credential-free reference to one account's device messages.
#[derive(Clone)]
pub struct Mailbox(Arc<Owner>);
impl Mailbox {
    /// Apply an explicit local decision to the exact enrollment shown in the UI.
    /// This does not require opening history or unlocking the desktop keyring.
    pub fn maintain_pairing(&self, peer: &Peer, action: TrustAction) -> Result<(), Error> {
        if !self.is_current() {
            return Err(Error::NotCurrent);
        }
        let mut trust = TrustStore::load().map_err(|_| Error::Storage)?;
        let related = trust
            .maintain_pairing(&peer.pin(), action, || {
                if self.is_current() {
                    Ok(())
                } else {
                    Err(TrustError::ApprovalExpired)
                }
            })
            .map_err(|error| match error {
                TrustError::ApprovalExpired
                | TrustError::ApprovalRequired
                | TrustError::Conflict(_) => Error::NotCurrent,
                _ => Error::Storage,
            })?;
        if action == TrustAction::Forget {
            self.0.follow.retire(&related);
            self.0.wake.send_replace(());
        }
        Ok(())
    }

    /// False immediately after the owning account is replaced or removed.
    pub fn is_current(&self) -> bool {
        self.0.live.load(Ordering::Acquire)
    }
    fn check(&self, peer: &Peer) -> Result<(), Error> {
        if !self.is_current() {
            return Err(Error::NotCurrent);
        }
        peer.current()
    }
    fn transact<T>(
        &self,
        peer: &Peer,
        access: Access,
        action: impl FnOnce(&mut store::History<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.check(peer)?;
        let mut slot = self.0.db.lock();
        if let (Access::Background, Some(error)) = (access, slot.blocked) {
            return Err(error);
        }
        if slot.store.is_none() {
            self.check(peer)?;
            let path = self.path()?;
            match store::Store::open(&path, &self.0.scope) {
                Ok(store) => {
                    slot.store = Some(store);
                    if slot.blocked.take().is_some() {
                        self.0.follow.wake_after_recovery();
                    }
                }
                Err(error) => {
                    slot.blocked = Some(error);
                    return Err(error);
                }
            }
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Storage)?
            .as_millis();
        let now = i64::try_from(now).map_err(|_| Error::Storage)?;
        slot.store
            .as_mut()
            .ok_or(Error::Storage)?
            .write(peer, now, || self.check(peer), action)
    }
    fn path(&self) -> Result<std::path::PathBuf, Error> {
        Ok(ProjectDirs::from("com", "SkyBridge", "Compass")
            .ok_or(Error::Storage)?
            .data_dir()
            .join("messages")
            .join(format!("{}.sqlite3", self.0.scope)))
    }
    /// Read only changed history. Run on the blocking pool.
    pub fn read(&self, peer: &Peer, after: Option<i64>) -> Result<Option<Conversation>, Error> {
        self.transact(peer, Access::User, |history| history.read(after))
    }
    /// Return the ID only after durable insertion, including while offline. Run on the blocking pool.
    pub fn enqueue(&self, peer: &Peer, text: &str) -> Result<Uuid, Error> {
        let id = self.transact(peer, Access::User, |history| history.enqueue(text))?;
        self.0.wake.send_replace(());
        Ok(id)
    }
    fn process(&self, peer: &Peer, frame: Option<Frame>) -> Result<Option<Frame>, Error> {
        match frame {
            Some(Frame::Text(text)) => self.transact(peer, Access::Background, |history| {
                history.accept(text).map(|item| item.map(Frame::Confirm))
            }),
            Some(Frame::Confirm(receipt)) => self.transact(peer, Access::Background, |history| {
                history.confirm(&receipt).map(|_| None)
            }),
            None => {
                if self.0.db.lock().store.is_none()
                    && !self.path()?.try_exists().map_err(|_| Error::Storage)?
                {
                    return Ok(None);
                }
                self.transact(peer, Access::Background, |history| {
                    history.claim().map(|item| item.map(Frame::Text))
                })
            }
        }
    }
}

// One shutdown request per transport. The task replies after releasing
// its streams and file registrations, never just on accepting the request.
pub(super) type DisconnectSender = mpsc::Sender<tokio::sync::oneshot::Sender<()>>;

struct Active {
    peer: Peer,
    route: follow::Registration,
    incoming: mpsc::Sender<Frame>,
    outgoing: mpsc::Receiver<(u64, Vec<u8>)>,
    worker: tokio::task::JoinHandle<()>,
}
impl Drop for Active {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

/// The MAIN reader and heartbeat never wait on SQLite, desktop UI or a keyring prompt.
pub(super) struct Link {
    owner: Option<Mailbox>,
    active: Option<Active>,
}
impl Link {
    pub(super) fn new(owner: Option<Mailbox>) -> Self {
        Self {
            owner,
            active: None,
        }
    }
    pub(super) fn bind(
        &mut self,
        id: &str,
        identity: &PeerIdentity,
        instance: Option<Uuid>,
        direct: bool,
        disconnect: &DisconnectSender,
    ) {
        let Some(owner) = self.owner.as_ref() else {
            return;
        };
        if !owner.is_current() {
            self.active = None;
            self.owner = None;
            return;
        }
        if let Some(active) = &self.active {
            if active.peer.device != id
                || active.peer.instance != instance
                || active.peer.algorithm != identity.signing_algorithm
                || !active
                    .peer
                    .fingerprint
                    .eq_ignore_ascii_case(&identity.public_key_fingerprint)
            {
                tracing::warn!("Device text stopped after a signer change");
                self.active = None;
                self.owner = None;
            }
            return;
        }
        let Ok(peer) = Peer::new(
            id,
            &identity.public_key_fingerprint,
            identity.signing_algorithm,
        ) else {
            tracing::warn!("The authenticated peer cannot receive device messages");
            self.owner = None;
            return;
        };
        let peer = peer.for_instance(instance);
        let (tx, rx) = mpsc::channel(16);
        let (writer, outgoing) = mpsc::channel(8);
        let worker = tokio::spawn(deliver(owner.clone(), peer.clone(), rx, writer));
        self.active = Some(Active {
            route: owner.register(peer.clone(), direct, disconnect.clone()),
            peer,
            incoming: tx,
            outgoing,
            worker,
        });
    }

    pub(super) fn clipboard(&self, bytes: &[u8]) -> Result<(), Error> {
        self.active
            .as_ref()
            .ok_or(Error::NotCurrent)?
            .route
            .offer(follow::parse_clipboard(bytes)?)
    }

    pub(super) fn offer(&self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > 524288 {
            return Err(Error::Invalid);
        }
        let frame = serde_json::from_slice::<Frame>(bytes).map_err(|_| Error::Invalid)?;
        let active = self.active.as_ref().ok_or(Error::NotCurrent)?;
        active.incoming.try_send(frame).map_err(|_| Error::Full)
    }

    pub(super) async fn next(&mut self) -> Option<Vec<u8>> {
        let Some(active) = &mut self.active else {
            return std::future::pending().await;
        };
        let reply = tokio::select! {
            message = active.outgoing.recv() => message,
            update = active.route.next() => return update,
        };
        match reply {
            Some((revision, bytes))
                if self.owner.as_ref().is_some_and(Mailbox::is_current)
                    && TrustStore::revision() == revision =>
            {
                Some(bytes)
            }
            Some(_) => {
                tracing::warn!("Desktop message authority changed before submission");
                None
            }
            None => {
                self.active = None;
                self.owner = None;
                None
            }
        }
    }
}

async fn deliver(
    owner: Mailbox,
    peer: Peer,
    mut incoming: mpsc::Receiver<Frame>,
    outgoing: mpsc::Sender<(u64, Vec<u8>)>,
) {
    let mut wake = owner.0.wake.subscribe();
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(2),
        Duration::from_secs(15),
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while owner.is_current() {
        let frame = tokio::select! {
            event=incoming.recv()=>match event{Some(frame)=>Some(frame),None=>return},
            _=tick.tick()=>None,
            changed=wake.changed()=>if changed.is_err() || !owner.is_current(){return;}else{None},
        };
        let mut request = frame;
        for _ in 0..8 {
            let revision = TrustStore::revision();
            let response = request.is_some();
            let account = owner.clone();
            let recipient = peer.clone();
            let work = request.take();
            let result =
                tokio::task::spawn_blocking(move || account.process(&recipient, work)).await;
            let reply = match result {
                Ok(Ok(Some(reply))) => reply,
                Ok(Ok(None)) => break,
                Ok(Err(error)) => {
                    tracing::warn!(?error, "Device message was not committed");
                    break;
                }
                Err(_) => {
                    tracing::error!("Device message worker did not complete");
                    return;
                }
            };
            let Ok(bytes) = serde_json::to_vec(&reply) else {
                tracing::error!("Device message serialization failed");
                return;
            };
            if !owner.is_current() || outgoing.send((revision, bytes)).await.is_err() {
                return;
            }
            if response {
                break;
            }
        }
    }
}
