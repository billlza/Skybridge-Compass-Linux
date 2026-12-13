//! Per-signer opt-in. Discovery supplies a route, never pairing or desktop authority.
use super::{Access, DeviceMessages, DisconnectSender, Error, Mailbox, Owner, Peer, TrustStore};
use crate::p2p::{AppMessage, ClipboardPayload, PeerIdentity, SwiftDateSeconds};
use base64::{Engine, engine::general_purpose::STANDARD};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::HashMap,
    sync::{Arc, Weak, atomic::Ordering},
};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use uuid::Uuid;

/// Apple P2PControlFramePolicy's inline limit. The session transport is 1 MiB.
pub const INLINE_CLIPBOARD_BYTES: usize = 750 * 1024;

/// Durable user decision for one approved peer, isolated by account.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum FollowMode {
    /// Never initiate a connection automatically.
    #[default]
    Manual = 0,
    /// Connect for device messages. No clipboard or desktop.
    Connect = 1,
    /// Also permit clipboard after the global clipboard switch is enabled.
    ConnectWithClipboard = 2,
}

/// A revocable authorization, never constructed from an advertisement.
#[derive(Clone)]
pub struct FollowApproval {
    peer: Peer,
    retired: watch::Receiver<()>,
    owner: Weak<Owner>,
}
impl FollowApproval {
    /// Exact approved protocol signer.
    pub fn peer(&self) -> &Peer {
        &self.peer
    }
    /// False on any retirement, including removal followed by re-enrollment.
    pub fn is_current(&self) -> bool {
        matches!(self.retired.has_changed(), Ok(false))
            && self
                .owner
                .upgrade()
                .is_some_and(|owner| owner.live.load(Ordering::Acquire))
    }
    pub(in crate::p2p) fn belongs(&self, service: &DeviceMessages) -> bool {
        self.owner.ptr_eq(&Arc::downgrade(&service.current.read())) && self.is_current()
    }
    /// Resolve on user opt-out or account change.
    pub async fn revoked(&self) {
        let _ = self.retired.clone().changed().await;
    }
    pub(in crate::p2p) fn matches(&self, identity: &PeerIdentity) -> bool {
        self.is_current()
            && self.peer.device == identity.device_id
            && self.peer.algorithm == identity.signing_algorithm
            && self
                .peer
                .fingerprint
                .eq_ignore_ascii_case(&identity.public_key_fingerprint)
    }
    pub(in crate::p2p) fn trusted(&self) -> bool {
        self.is_current() && self.peer.current().is_ok()
    }
}

#[derive(Clone)]
pub(super) struct Events {
    changes: watch::Sender<()>,
    clipboard: broadcast::Sender<ClipboardEvent>,
}
impl Events {
    pub(super) fn new() -> Self {
        Self {
            changes: watch::channel(()).0,
            clipboard: broadcast::channel(4).0,
        }
    }
}

struct Decision {
    peer: Peer,
    mode: FollowMode,
    lifetime: watch::Sender<()>,
    trust: u64,
}
impl Decision {
    fn approval(&self, owner: &Arc<Owner>) -> FollowApproval {
        FollowApproval {
            peer: self.peer.clone(),
            retired: self.lifetime.subscribe(),
            owner: Arc::downgrade(owner),
        }
    }
}
struct Route {
    peer: Peer,
    sender: mpsc::Sender<Update>,
    disconnect: Option<DisconnectSender>,
    direct: bool,
}
#[derive(Default)]
struct State {
    master: bool,
    clipboard: bool,
    generation: u64,
    grants: HashMap<String, Decision>,
    suspended: std::collections::HashSet<String>,
    loaded: Option<(u64, std::time::Instant)>,
    routes: HashMap<Uuid, Route>,
}
impl State {
    fn clipboard_route(&self, id: Uuid) -> Option<&Route> {
        let route = self.routes.get(&id)?;
        let choice = self.grants.get(&route.peer.digest)?;
        (choice.trust == TrustStore::revision()
            && route.direct
            && route.disconnect.is_some()
            && self.master
            && self.clipboard
            && choice.mode == FollowMode::ConnectWithClipboard
            && choice.peer == route.peer)
            .then_some(route)
    }
}

pub(super) struct Registry {
    state: RwLock<State>,
    events: Events,
    // Only disk operations take this lock. Never block a transport or GTK on it.
    refresh: Mutex<()>,
}
impl Registry {
    pub(super) fn new(events: Events) -> Self {
        Self {
            state: RwLock::default(),
            events,
            refresh: Mutex::new(()),
        }
    }
    pub(super) fn wake_after_recovery(&self) {
        self.events.changes.send_replace(());
    }
    pub(super) fn retire(&self, ids: &std::collections::HashSet<String>) {
        let mut state = self.state.write();
        state.generation += 1;
        state.loaded = None;
        state
            .grants
            .retain(|_, grant| !ids.contains(&grant.peer.device));
        state
            .routes
            .retain(|_, route| !ids.contains(&route.peer.device));
        self.events.changes.send_replace(());
    }
    pub(super) fn invalidate(&self) {
        let mut state = self.state.write();
        state.generation += 1;
        state.loaded = None;
        state.master = false;
        state.clipboard = false;
        state.grants.clear();
        state.routes.clear();
        self.events.changes.send_replace(());
    }

    fn publish(
        &self,
        owner: &Arc<Owner>,
        trust: u64,
        desired: Vec<(Peer, FollowMode)>,
    ) -> Vec<FollowApproval> {
        let mut state = self.state.write();
        if !state.master {
            return vec![];
        }
        state.loaded = Some((trust, std::time::Instant::now()));
        let count = state.grants.len();
        state.grants.retain(|_, saved| {
            desired
                .iter()
                .any(|(peer, mode)| peer == &saved.peer && mode == &saved.mode)
        });
        let mut changed = state.grants.len() != count;
        for (peer, mode) in desired {
            if mode == FollowMode::Manual || state.suspended.contains(&peer.digest) {
                continue;
            }
            state
                .grants
                .entry(peer.digest.clone())
                .and_modify(|entry| {
                    if entry.trust != trust {
                        changed = true;
                        entry.trust = trust;
                    }
                })
                .or_insert_with(|| {
                    changed = true;
                    Decision {
                        peer,
                        mode,
                        trust,
                        lifetime: watch::channel(()).0,
                    }
                });
        }
        if changed {
            state.generation += 1;
        }
        state.grants.values().map(|d| d.approval(owner)).collect()
    }
}

impl DeviceMessages {
    /// Publish validated global gates. This cannot grant a new device permission.
    pub fn set_follow_policy(&self, master: bool, clipboard: bool) {
        let owner = self.current.read();
        let mut state = owner.follow.state.write();
        if state.master == master && state.clipboard == clipboard {
            return;
        }
        state.loaded = None;
        state.master = master;
        state.clipboard = clipboard;
        state.generation += 1;
        if !master {
            state.grants.clear();
        }
        self.events.changes.send_replace(());
    }

    /// Whether any opted-in device currently needs periodic reconciliation.
    pub fn has_follow_choices(&self) -> bool {
        let owner = self.current.read();
        let state = owner.follow.state.read();
        owner.live.load(Ordering::Acquire) && state.master && !state.grants.is_empty()
    }

    /// Changes to the current user, per-peer grants or global preferences.
    pub fn follow_changes(&self) -> watch::Receiver<()> {
        self.events.changes.subscribe()
    }

    /// A bounded, live-only feed. No clipboard data is persisted.
    pub fn clipboard_events(&self) -> broadcast::Receiver<ClipboardEvent> {
        self.events.clipboard.subscribe()
    }

    /// Capture the eligible connections before asynchronous platform clipboard reads.
    pub fn clipboard_targets(&self) -> Option<ClipboardTargets> {
        let owner = self.current.read();
        if !owner.live.load(Ordering::Acquire) {
            return None;
        }
        let state = owner.follow.state.read();
        let routes: Vec<_> = state
            .routes
            .keys()
            .copied()
            .filter(|id| state.clipboard_route(*id).is_some())
            .collect();
        (!routes.is_empty()).then(|| ClipboardTargets {
            owner: Arc::downgrade(&owner),
            generation: state.generation,
            routes,
        })
    }
}

impl Mailbox {
    /// Save an exact scope and immediately retire any earlier grant for this peer.
    pub fn set_follow(&self, peer: &Peer, mode: FollowMode) -> Result<(), Error> {
        let registry = &self.0.follow;
        let _guard = registry.refresh.lock();
        let result = self.transact(peer, Access::User, |history| history.set_mode(mode));
        {
            let mut state = registry.state.write();
            state.generation += 1;
            state.loaded = None;
            state.grants.remove(&peer.digest);
            if result.is_ok() {
                state.suspended.remove(&peer.digest);
            } else {
                // No retry of an old on-disk consent after a failed opt-out.
                state.suspended.insert(peer.digest.clone());
            }
        }
        registry.events.changes.send_replace(());
        result
    }

    /// Load only persisted, still trusted choices. Run on the blocking pool.
    pub fn automatic_peers(&self) -> Result<Vec<FollowApproval>, Error> {
        let registry = &self.0.follow;
        let _guard = registry.refresh.lock();
        if !self.is_current() {
            return Err(Error::NotCurrent);
        }
        let trust = TrustStore::revision();
        {
            let state = registry.state.read();
            if !state.master {
                return Ok(vec![]);
            }
            // Discovery bursts must not decrypt every peer's grant for each
            // advertisement. In-process edits immediately invalidate this view.
            if state.loaded.is_some_and(|(revision, at)| {
                revision == trust && at.elapsed() < std::time::Duration::from_secs(15)
            }) {
                return Ok(state.grants.values().map(|a| a.approval(&self.0)).collect());
            }
        }
        let load = || -> Result<Vec<(Peer, FollowMode)>, Error> {
            if self.0.db.lock().store.is_none()
                && !self.path()?.try_exists().map_err(|_| Error::Storage)?
            {
                return Ok(vec![]);
            }
            let mut items = Vec::new();
            for peer in Peer::approved()? {
                let mode = self.transact(&peer, Access::Background, |h| h.mode())?;
                if mode != FollowMode::Manual {
                    items.push((peer, mode));
                }
            }
            Ok(items)
        };
        match load() {
            Ok(items) if self.is_current() && trust == TrustStore::revision() => {
                Ok(registry.publish(&self.0, trust, items))
            }
            stale => {
                let mut state = registry.state.write();
                state.loaded = None;
                state.generation += 1;
                state.grants.clear();
                match stale {
                    Ok(_) => Err(Error::NotCurrent),
                    Err(error) => Err(error),
                }
            }
        }
    }

    /// A second session must not replace a connected manual, automatic or USB peer.
    pub fn connected(&self, peer: &Peer) -> bool {
        self.0
            .follow
            .state
            .read()
            .routes
            .values()
            .any(|r| r.peer.device == peer.device)
    }

    /// Capture the direct connections for this exact account, signer and
    /// enrollment before displaying a confirmation. No network or disk I/O.
    pub fn connection(&self, peer: &Peer) -> Option<DeviceConnection> {
        let state = self.0.follow.state.read();
        if !self.is_current() {
            return None;
        }
        let ids = state
            .routes
            .iter()
            .filter(|(_, r)| &r.peer == peer)
            .map(|(id, r)| r.disconnect.as_ref().map(|_| *id))
            .collect::<Option<Vec<_>>>()?;
        (!ids.is_empty()).then(|| DeviceConnection {
            owner: Arc::downgrade(&self.0),
            peer: peer.clone(),
            ids,
        })
    }

    pub(super) fn register(
        &self,
        peer: Peer,
        direct: bool,
        disconnect: DisconnectSender,
    ) -> Registration {
        let (sender, receiver) = mpsc::channel(2);
        let id = Uuid::new_v4();
        let mut state = self.0.follow.state.write();
        state.generation += 1;
        state.routes.insert(
            id,
            Route {
                peer,
                sender,
                disconnect: Some(disconnect),
                direct,
            },
        );
        if state.master && !state.grants.is_empty() {
            self.0.follow.events.changes.send_replace(());
        }
        Registration {
            owner: Arc::downgrade(&self.0),
            id,
            receiver,
        }
    }
}

/// A confirmation applies only to the connections the user saw. Closing
/// these connections does not revoke trust, change follow mode or clear history.
pub struct DeviceConnection {
    owner: Weak<Owner>,
    peer: Peer,
    ids: Vec<Uuid>,
}

impl DeviceConnection {
    /// Check the profile and saved approval away from the GTK thread. A
    /// reconnect while the dialog was open invalidates the entire selection.
    pub async fn disconnect(self) -> Result<(), Error> {
        let replies = tokio::task::spawn_blocking(move || {
            let mailbox = Mailbox(self.owner.upgrade().ok_or(Error::NotCurrent)?);
            let revision = TrustStore::revision();
            mailbox.check(&self.peer)?;
            self.request(&mailbox, revision)
        })
        .await
        .map_err(|_| Error::Disconnect)??;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            for reply in replies {
                reply.await.map_err(|_| Error::Disconnect)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| Error::Disconnect)?
    }

    fn request(
        &self,
        mailbox: &Mailbox,
        revision: u64,
    ) -> Result<Vec<oneshot::Receiver<()>>, Error> {
        let mut state = mailbox.0.follow.state.write();
        if !mailbox.is_current() || TrustStore::revision() != revision {
            return Err(Error::NotCurrent);
        }
        if state
            .routes
            .values()
            .filter(|r| r.peer == self.peer)
            .count()
            != self.ids.len()
            || self.ids.iter().any(|id| {
                !state
                    .routes
                    .get(id)
                    .is_some_and(|r| r.peer == self.peer && r.disconnect.is_some())
            })
        {
            return Err(Error::Disconnect);
        }
        // Stop accepting clipboard work at the same boundary as the request.
        state.generation += 1;
        let mut replies = Vec::with_capacity(self.ids.len());
        for id in &self.ids {
            let tx = state
                .routes
                .get_mut(id)
                .and_then(|r| r.disconnect.take())
                .ok_or(Error::Disconnect)?;
            let (reply, rx) = oneshot::channel();
            tx.try_send(reply).map_err(|_| Error::Disconnect)?;
            replies.push(rx);
        }
        Ok(replies)
    }
}

struct Update {
    generation: u64,
    trust: u64,
    bytes: Arc<Vec<u8>>,
}
pub(super) struct Registration {
    owner: Weak<Owner>,
    id: Uuid,
    receiver: mpsc::Receiver<Update>,
}
impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.upgrade() {
            let mut state = owner.follow.state.write();
            state.generation += 1;
            state.routes.remove(&self.id);
            if state.master && !state.grants.is_empty() {
                owner.follow.events.changes.send_replace(());
            }
        }
    }
}

impl Registration {
    pub(super) async fn next(&mut self) -> Option<Vec<u8>> {
        let Some(update) = self.receiver.recv().await else {
            return std::future::pending().await;
        };
        let owner = self.owner.upgrade()?;
        let state = owner.follow.state.read();
        if state.generation != update.generation
            || TrustStore::revision() != update.trust
            || !owner.live.load(Ordering::Acquire)
            || state.clipboard_route(self.id).is_none()
        {
            tracing::warn!("Direct clipboard permission expired before submission");
            return None;
        }
        Some(Arc::unwrap_or_clone(update.bytes))
    }

    pub(super) fn offer(&self, item: ClipboardPayload) -> Result<(), Error> {
        let owner = self.owner.upgrade().ok_or(Error::NotCurrent)?;
        let state = owner.follow.state.read();
        if !owner.live.load(Ordering::Acquire) || state.clipboard_route(self.id).is_none() {
            return Err(Error::NotCurrent);
        }
        if !item.sent_at.0.is_finite()
            || item.sent_at.0 <= 0.0
            || item.data_base64.len() > INLINE_CLIPBOARD_BYTES.div_ceil(3) * 4
        {
            return Err(Error::Invalid);
        }
        let data = STANDARD
            .decode(&item.data_base64)
            .map_err(|_| Error::Invalid)?;
        if STANDARD.encode(&data) != item.data_base64 {
            return Err(Error::Invalid);
        }
        validate(&item.mime_type, &data)?;
        owner
            .follow
            .events
            .clipboard
            .send(ClipboardEvent {
                owner: self.owner.clone(),
                id: self.id,
                generation: state.generation,
                trust: TrustStore::revision(),
                mime: item.mime_type,
                data: Arc::new(data),
            })
            .map_err(|_| Error::NotCurrent)?;
        Ok(())
    }
}

// The shared AppMessage compatibility decoder first materializes a Value.
// Retain the raw-byte check here: a map would lose duplicate envelope keys.
pub(super) fn parse_clipboard(bytes: &[u8]) -> Result<ClipboardPayload, Error> {
    #[derive(serde::Deserialize)]
    enum Envelope {
        #[serde(rename = "clipboard")]
        Clipboard(#[serde(deserialize_with = "super::payload")] ClipboardPayload),
    }
    if bytes.len() > 1_048_576 {
        return Err(Error::Invalid);
    }
    let Envelope::Clipboard(item) = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    Ok(item)
}

fn validate(mime: &str, data: &[u8]) -> Result<(), Error> {
    if data.is_empty() || data.len() > INLINE_CLIPBOARD_BYTES {
        return Err(Error::Invalid);
    }
    let good = match mime {
        "text/plain" | "text/plain;charset=utf-8" => {
            !data.contains(&0) && std::str::from_utf8(data).is_ok()
        }
        "image/png" => data.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => data.starts_with(&[255, 216, 255]),
        "image/tiff" => data.starts_with(b"II*\0") || data.starts_with(b"MM\0*"),
        _ => false,
    };
    good.then_some(()).ok_or(Error::Invalid)
}

/// A received clipboard item tied to one live, authorized connection.
#[derive(Clone)]
pub struct ClipboardEvent {
    owner: Weak<Owner>,
    id: Uuid,
    generation: u64,
    trust: u64,
    mime: String,
    data: Arc<Vec<u8>>,
}
impl ClipboardEvent {
    /// MIME type, excluding file lists and rich content.
    pub fn mime(&self) -> &str {
        &self.mime
    }
    /// Application bytes, never included in diagnostics.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    /// Recheck authority atomically with the synchronous native clipboard operation.
    pub fn commit<T>(&self, apply: impl FnOnce() -> T) -> Result<T, Error> {
        let owner = self.owner.upgrade().ok_or(Error::NotCurrent)?;
        let state = owner.follow.state.read();
        if !owner.live.load(Ordering::Acquire)
            || self.generation != state.generation
            || TrustStore::revision() != self.trust
            || state.clipboard_route(self.id).is_none()
        {
            return Err(Error::NotCurrent);
        }
        Ok(apply())
    }
}

/// A snapshot of already authorized destinations, never future connections.
pub struct ClipboardTargets {
    owner: Weak<Owner>,
    generation: u64,
    routes: Vec<Uuid>,
}
impl ClipboardTargets {
    /// Validate, then enqueue one update per current route. Never queue offline.
    pub fn send(&self, mime: &str, data: &[u8]) -> Result<usize, Error> {
        validate(mime, data)?;
        let owner = self.owner.upgrade().ok_or(Error::NotCurrent)?;
        let bytes = Arc::new(
            serde_json::to_vec(&AppMessage::Clipboard(ClipboardPayload {
                mime_type: mime.to_owned(),
                data_base64: STANDARD.encode(data),
                sent_at: SwiftDateSeconds::now(),
            }))
            .map_err(|_| Error::Invalid)?,
        );
        let state = owner.follow.state.read();
        if self.generation != state.generation || !owner.live.load(Ordering::Acquire) {
            return Err(Error::NotCurrent);
        }
        let revision = TrustStore::revision();
        let destinations = self
            .routes
            .iter()
            .map(|id| {
                let route = state.clipboard_route(*id).ok_or(Error::NotCurrent)?;
                route.sender.try_reserve().map_err(|_| Error::Full)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let count = destinations.len();
        for slot in destinations {
            slot.send(Update {
                generation: self.generation,
                trust: revision,
                bytes: bytes.clone(),
            });
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> Peer {
        Peer::new(
            "desktop-test",
            &"a".repeat(64),
            crate::crypto::signature::SignatureAlgorithm::MlDsa65,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn disconnect_is_bound_to_the_confirmed_routes_and_enrollment_only() {
        let service = DeviceMessages::new("test");
        let mailbox = service.mailbox();
        let p = peer().for_instance(Some(Uuid::new_v4()));
        let other = Peer::new("second", &"b".repeat(64), p.algorithm).unwrap();
        let (other_tx, mut other_requests) = mpsc::channel(1);
        let _other = mailbox.register(other.clone(), true, other_tx);
        let (tx, mut old_requests) = mpsc::channel(1);
        let old = mailbox.register(p.clone(), true, tx);
        assert!(mailbox.connection(&peer()).is_none());
        let mistaken = peer().for_instance(Some(Uuid::new_v4()));
        assert!(mailbox.connection(&mistaken).is_none());
        let shown = mailbox.connection(&p).unwrap();
        drop(old);
        assert!(old_requests.recv().await.is_none());
        let (tx, mut current) = mpsc::channel(1);
        let _fresh = mailbox.register(p.clone(), true, tx);
        assert!(matches!(
            shown.request(&mailbox, TrustStore::revision()),
            Err(Error::Disconnect)
        ));
        let before_cable = mailbox.connection(&p).unwrap();
        let (cable, mut usb) = mpsc::channel(1);
        let _cable = mailbox.register(p.clone(), false, cable);
        assert!(matches!(
            before_cable.request(&mailbox, TrustStore::revision()),
            Err(Error::Disconnect)
        ));
        assert!(current.try_recv().is_err() && usb.try_recv().is_err());
        let confirmed = mailbox.connection(&p).unwrap();
        let replies = confirmed.request(&mailbox, TrustStore::revision()).unwrap();
        assert_eq!(replies.len(), 2);
        assert!(mailbox.connection(&p).is_none());
        assert!(matches!(
            confirmed.request(&mailbox, TrustStore::revision()),
            Err(Error::Disconnect)
        ));
        current.try_recv().unwrap().send(()).unwrap();
        usb.try_recv().unwrap().send(()).unwrap();
        for result in replies {
            result.await.unwrap();
        }
        let kept = mailbox.connection(&other).unwrap();
        assert!(other_requests.try_recv().is_err());
        service.close();
        assert!(matches!(kept.disconnect().await, Err(Error::NotCurrent)));
        assert!(other_requests.recv().await.is_none());
    }

    #[test]
    fn control_grants_and_clipboard_are_independent_and_retire_synchronously() {
        let service = DeviceMessages::new("test");
        let mailbox = service.mailbox();
        let p = peer();
        let registry = &mailbox.0.follow;
        let mode = FollowMode::ConnectWithClipboard;
        assert!(
            registry
                .publish(&mailbox.0, TrustStore::revision(), vec![(p.clone(), mode)])
                .is_empty()
        );
        service.set_follow_policy(true, true);
        let grant = registry
            .publish(
                &mailbox.0,
                TrustStore::revision(),
                vec![(p.clone(), FollowMode::Connect)],
            )
            .remove(0);
        let route = mailbox.register(p.clone(), true, mpsc::channel(1).0);
        assert!(mailbox.connected(&p));
        assert!(service.clipboard_targets().is_none());
        let allowed = registry
            .publish(&mailbox.0, TrustStore::revision(), vec![(p.clone(), mode)])
            .remove(0);
        assert!(!grant.is_current() && allowed.is_current());
        service.set_follow_policy(true, false);
        assert!(allowed.is_current() && service.clipboard_targets().is_none());
        drop(route);
        assert!(!mailbox.connected(&p));
        let _usb = mailbox.register(p.clone(), false, mpsc::channel(1).0);
        service.set_follow_policy(true, true);
        assert!(service.clipboard_targets().is_none());
        service.set_follow_policy(false, false);
        assert!(!allowed.is_current());
        service.set_follow_policy(true, true);
        assert!(!allowed.is_current());
        let current = registry
            .publish(&mailbox.0, TrustStore::revision(), vec![(p, mode)])
            .remove(0);
        service.close();
        assert!(!current.is_current());
    }

    #[test]
    fn clipboard_envelope_rejects_duplicates_and_mixed_legacy_shapes() {
        let body = r#"{"mimeType":"text/plain","dataBase64":"YQ==","sentAt":1}"#;
        for valid in [
            format!(r#"{{"clipboard":{body}}}"#),
            format!(r#"{{"clipboard":{{"_0":{body}}}}}"#),
        ] {
            let item = parse_clipboard(valid.as_bytes()).unwrap();
            assert_eq!(item.data_base64, "YQ==");
        }
        for invalid in [
            format!(r#"{{"clipboard":{body},"clip\u0062oard":{body}}}"#),
            format!(r#"{{"clipboard":{{"_0":{body},"sentAt":1}}}}"#),
            r#"{"clipboard":{"mimeType":"text/plain","dataBase64":"YQ==","dataBase64":"Yg==","sentAt":1}}"#.into(),
        ] {
            assert_eq!(parse_clipboard(invalid.as_bytes()),Err(Error::Invalid));
        }
    }

    #[test]
    fn bounded_inline_formats_never_admit_files_or_mismatched_images() {
        assert!(validate("text/plain", "local 📝".as_bytes()).is_ok());
        assert!(validate("text/plain", &vec![b'x'; INLINE_CLIPBOARD_BYTES]).is_ok());
        assert_eq!(
            validate("text/plain", &vec![b'x'; INLINE_CLIPBOARD_BYTES + 1]),
            Err(Error::Invalid)
        );
        assert_eq!(validate("text/plain", b"broken\0text"), Err(Error::Invalid));
        assert_eq!(validate("text/plain", &[0xff]), Err(Error::Invalid));
        assert_eq!(
            validate("text/uri-list", b"file:///sample"),
            Err(Error::Invalid)
        );
        assert_eq!(validate("image/png", b"wrong"), Err(Error::Invalid));
    }
}
