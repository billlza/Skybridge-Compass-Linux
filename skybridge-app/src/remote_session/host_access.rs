//! Authorization for the local keyboard and mouse is shared by the LAN
//! invitations and the WebRTC worker. No GTK object or socket is stored here.
//! A handoff goes through the actual media workers, never directly through
//! the UI. The old worker must release held input and publish its demotion
//! before the next worker can issue a fresh control lease.
use super::{Arc, Duration, Entry, Mutex, Ordering, mpsc, oneshot};
use std::collections::BTreeMap;
use tokio::time::Instant;
use uuid::Uuid;

pub(super) const LIMIT: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Waiting,
    Preparing(bool),
    Observer,
    Controller,
    Revoking,
    Granting(Option<Uuid>),
    Retiring,
    Exclusive,
}

struct Slot {
    entry: Arc<Entry>,
    peer: String,
    phase: Phase,
    eligible: bool,
    clipboard: bool,
    commands: mpsc::Sender<Change>,
}

impl Slot {
    fn live(&self) -> bool {
        !self.entry.closed.load(Ordering::Acquire) && !*self.entry.local_departure.borrow()
    }
}

#[derive(Default)]
struct State {
    slots: BTreeMap<Uuid, Slot>,
    epoch: Uuid,
    uncertain_release: bool,
}

impl State {
    fn current(&self, id: Uuid) -> Result<&Slot, String> {
        self.slots
            .get(&id)
            .filter(|s| s.live())
            .ok_or_else(|| "the selected viewer disconnected".into())
    }
    fn controller(&self) -> Option<Uuid> {
        self.slots
            .iter()
            .find_map(|(&id, s)| (s.phase == Phase::Controller).then_some(id))
    }
    fn stable(&self) -> bool {
        self.slots
            .values()
            .all(|s| s.live() && matches!(s.phase, Phase::Observer | Phase::Controller))
    }
    fn can_assign(&self) -> Result<(), String> {
        if self.uncertain_release {
            return Err(
                "previous input release failed; restart the application before granting control"
                    .into(),
            );
        }
        Ok(())
    }
    fn change_phase(&mut self, id: Uuid, phase: Phase) -> Result<(), String> {
        let slot = self.slots.get_mut(&id).ok_or("the viewer has left")?;
        slot.phase = phase;
        self.epoch = Uuid::new_v4();
        Ok(())
    }
}

/// A decision stays bound to the set of viewers the operator actually saw.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Intent {
    epoch: Uuid,
    previous: Option<Uuid>,
    target: Option<Uuid>,
    pub grant: bool,
    pub clipboard: bool,
}

#[derive(Default)]
pub(super) struct HostPool {
    state: Mutex<State>,
    transfer: tokio::sync::Mutex<()>,
}

pub(super) struct Ticket {
    pool: Arc<HostPool>,
    id: Uuid,
    pub incoming: mpsc::Receiver<Change>,
    initial: bool,
    exclusive_input: bool,
}

pub(super) struct Change {
    pub grant: bool,
    pub reply: oneshot::Sender<Result<(), String>>,
    expires: Instant,
}

impl Change {
    pub fn withdrawn(&self) -> bool {
        self.reply.is_closed() || Instant::now() >= self.expires
    }
}

// A cancelled or expired request cannot leave an unobserved grant behind.
struct Pending {
    entry: Arc<Entry>,
    completed: bool,
}
impl Drop for Pending {
    fn drop(&mut self) {
        if !self.completed {
            self.entry.local_departure.send_replace(true);
        }
    }
}

impl HostPool {
    pub fn reserve(
        self: &Arc<Self>,
        entry: Arc<Entry>,
        peer: Option<&str>,
    ) -> Result<Ticket, String> {
        let mut state = self.state.lock();
        if entry.closed.load(Ordering::Acquire) || *entry.local_departure.borrow() {
            return Err("the viewer has already left".into());
        }
        let initial = state.slots.is_empty();
        let exclusive = peer.is_none();
        let peer = peer.unwrap_or_default().trim().to_ascii_lowercase();
        if !exclusive && peer.is_empty() {
            return Err("missing verified viewer".into());
        }
        if state.slots.len() >= LIMIT {
            return Err("the two desktop viewer slots are occupied".into());
        }
        if (!state.slots.is_empty() && exclusive)
            || state.slots.values().any(|s| s.phase == Phase::Exclusive)
        {
            return Err("this screen transport requires exclusive access".into());
        }
        if state
            .slots
            .values()
            .any(|s| s.peer == peer || s.entry.token == entry.token)
        {
            return Err("this viewer is already connected".into());
        }
        if exclusive {
            state.can_assign()?;
        }
        let id = entry.token;
        let (commands, incoming) = mpsc::channel(1);
        state.slots.insert(
            id,
            Slot {
                entry,
                peer,
                eligible: false,
                clipboard: false,
                commands,
                phase: if exclusive {
                    Phase::Exclusive
                } else {
                    Phase::Waiting
                },
            },
        );
        state.epoch = Uuid::new_v4();
        Ok(Ticket {
            pool: self.clone(),
            id,
            incoming,
            initial,
            exclusive_input: false,
        })
    }

    pub fn has_peer(&self, peer: &str) -> bool {
        self.state
            .lock()
            .slots
            .values()
            .any(|s| s.peer.eq_ignore_ascii_case(peer.trim()))
    }

    pub fn can_invite(&self) -> bool {
        let state = self.state.lock();
        state.slots.len() < LIMIT && state.stable()
    }

    pub fn intent(&self, id: Uuid) -> Option<Intent> {
        let state = self.state.lock();
        let slot = state.current(id).ok()?;
        if !slot.eligible
            || state.uncertain_release
            || (slot.phase != Phase::Controller
                && (slot.phase != Phase::Observer || !state.stable()))
        {
            return None;
        }
        let grant = slot.phase == Phase::Observer;
        Some(Intent {
            epoch: state.epoch,
            previous: state.controller(),
            target: grant.then_some(id),
            grant,
            clipboard: slot.clipboard,
        })
    }

    pub async fn transfer(&self, plan: Intent) -> Result<(), String> {
        let _transaction = self
            .transfer
            .try_lock()
            .map_err(|_| "another handoff is in progress")?;
        if let Some(old) = plan.previous {
            self.change(old, false, plan).await?;
        }
        if let Some(next) = plan.target {
            self.change(next, true, plan).await?;
        }
        Ok(())
    }

    async fn change(&self, id: Uuid, grant: bool, plan: Intent) -> Result<(), String> {
        let (reply, received) = oneshot::channel();
        let expires = Instant::now() + Duration::from_secs(6);
        let mut pending = {
            let mut state = self.state.lock();
            if (!grant || plan.previous.is_none())
                && (state.epoch != plan.epoch || state.controller() != plan.previous)
            {
                return Err("the desktop viewers changed; choose again".into());
            }
            if grant
                && let Some(old) = plan.previous
                && state.current(old)?.phase != Phase::Observer
            {
                return Err("previous viewer has not relinquished control".into());
            }
            if grant {
                state.can_assign()?;
                if !state.stable() || state.controller().is_some() {
                    return Err("the previous input grant was not retired".into());
                }
            }
            let slot = state.current(id)?;
            if !slot.eligible
                || slot.phase
                    != if grant {
                        Phase::Observer
                    } else {
                        Phase::Controller
                    }
            {
                return Err("the selected grant is no longer current".into());
            }
            let permit = slot
                .commands
                .clone()
                .try_reserve_owned()
                .map_err(|_| "the desktop worker is not available")?;
            let entry = slot.entry.clone();
            state.change_phase(
                id,
                if grant {
                    Phase::Granting(plan.previous)
                } else {
                    Phase::Revoking
                },
            )?;
            if !grant {
                // Invalidate any delayed clipboard operation before suspending.
                entry.snapshot.lock().clipboard = false;
            }
            permit.send(Change {
                grant,
                reply,
                expires,
            });
            Pending {
                entry,
                completed: false,
            }
        };
        let result = tokio::time::timeout_at(expires, received)
            .await
            .map_err(|_| "desktop input handoff timed out")?
            .map_err(|_| "the desktop worker stopped before confirming the handoff")?;
        result?;
        // A ready reply may win a timeout poll after both were delayed.
        // A stale receipt cannot authorize the next viewer.
        if Instant::now() >= expires {
            return Err("desktop input handoff expired before confirmation".into());
        }
        pending.completed = true;
        Ok(())
    }
}

impl Ticket {
    pub fn arm_exclusive(&mut self) {
        self.exclusive_input = true;
    }

    pub fn approve(&self, eligible: bool, clipboard: bool) -> Result<bool, String> {
        let mut state = self.pool.state.lock();
        if state.current(self.id)?.phase != Phase::Waiting {
            return Err("the desktop invitation is no longer pending".into());
        }
        if eligible {
            state.can_assign()?;
        }
        // A second viewer starts as an observer even with explicit permission
        // to take control later. A vacancy never promotes another viewer.
        let control = self.initial && eligible;
        let slot = state.slots.get_mut(&self.id).ok_or("viewer withdrawn")?;
        slot.eligible = eligible;
        slot.clipboard = eligible && clipboard;
        state.change_phase(self.id, Phase::Preparing(control))?;
        Ok(control)
    }

    pub fn publish(&self, control: bool, trust_revision: u64, status: &str) -> Result<(), String> {
        self.publish_with_focus(control, trust_revision, status, true)
    }

    // A budget change can withdraw clipboard focus, never change the role.
    pub fn update_profile(&self, focused: bool, revision: u64, status: &str) -> Result<(), String> {
        let state = self.pool.state.lock();
        let slot = state.current(self.id)?;
        let mut snapshot = slot.entry.snapshot.lock();
        snapshot.generation = snapshot
            .generation
            .checked_add(1)
            .ok_or("clipboard generation exhausted")?;
        snapshot.clipboard = focused
            && !state.uncertain_release
            && slot.phase == Phase::Controller
            && slot.clipboard;
        snapshot.revision = revision;
        snapshot.status = status.into();
        Ok(())
    }

    pub fn publish_with_focus(
        &self,
        control: bool,
        trust_revision: u64,
        status: &str,
        focused: bool,
    ) -> Result<(), String> {
        let mut state = self.pool.state.lock();
        let slot = state.current(self.id)?;
        match (slot.phase, control) {
            (Phase::Preparing(initial), _) if initial == control => {}
            (Phase::Granting(previous), true) => {
                if let Some(old) = previous
                    && state.current(old)?.phase != Phase::Observer
                {
                    return Err("the former controller left during handoff".into());
                }
            }
            (Phase::Revoking, false) => {}
            _ => return Err("the pending desktop role changed".into()),
        }
        if control {
            state.can_assign()?;
            if !slot.eligible || state.controller().is_some() {
                return Err("the controller is no longer eligible".into());
            }
        }
        // Serialize clipboard publication with the authority transition.
        // An in-flight read keeps the old generation even after a round trip.
        {
            let mut snapshot = slot.entry.snapshot.lock();
            snapshot.generation = snapshot
                .generation
                .checked_add(1)
                .ok_or("clipboard generation exhausted")?;
            snapshot.clipboard = focused && control && slot.clipboard;
            snapshot.revision = trust_revision;
            snapshot.status = status.into();
        }
        state.change_phase(
            self.id,
            if control {
                Phase::Controller
            } else {
                Phase::Observer
            },
        )
    }

    pub fn permits_input(&self) -> bool {
        let state = self.pool.state.lock();
        !state.uncertain_release
            && state
                .current(self.id)
                .is_ok_and(|s| s.phase == Phase::Controller)
    }

    pub fn retire(&self, released: bool) {
        let mut state = self.pool.state.lock();
        state.uncertain_release |= !released;
        if let Some(s) = state.slots.get_mut(&self.id) {
            s.phase = Phase::Retiring;
            state.epoch = Uuid::new_v4();
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = self.pool.state.lock();
        if let Some(slot) = state.slots.remove(&self.id) {
            state.uncertain_release |= matches!(slot.phase, Phase::Controller | Phase::Revoking)
                || (slot.phase == Phase::Exclusive && self.exclusive_input);
            state.epoch = Uuid::new_v4();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    fn viewer(name: &str) -> Arc<Entry> {
        Entry::new(name, Arc::new(AtomicBool::new(false)), true, "test").0
    }
    fn active(pool: &Arc<HostPool>, id: &str, eligible: bool) -> (Arc<Entry>, Ticket) {
        let entry = viewer(id);
        let ticket = pool.reserve(entry.clone(), Some(id)).unwrap();
        let grant = ticket.approve(eligible, true).unwrap();
        assert!(!ticket.permits_input());
        ticket.publish(grant, 7, "ready").unwrap();
        assert_eq!(ticket.permits_input(), grant);
        assert_eq!(entry.snapshot.lock().clipboard, grant);
        (entry, ticket)
    }
    fn begin(pool: &Arc<HostPool>, plan: Intent) -> tokio::task::JoinHandle<Result<(), String>> {
        let pool = pool.clone();
        tokio::spawn(async move { pool.transfer(plan).await })
    }
    async fn next(ticket: &mut Ticket, expect: bool) -> Change {
        let change = tokio::time::timeout(Duration::from_secs(2), ticket.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(change.grant, expect);
        change
    }

    #[test]
    fn an_expired_control_request_is_withdrawn_even_with_a_live_receiver() {
        let (reply, _receiver) = oneshot::channel();
        let change = Change {
            grant: true,
            reply,
            expires: Instant::now(),
        };
        assert!(!change.reply.is_closed());
        assert!(change.withdrawn());
    }

    #[test]
    fn one_peer_per_slot_and_unleased_transport_is_exclusive() {
        let pool = Arc::<HostPool>::default();
        let (first, a) = active(&pool, "A", true);
        assert!(pool.can_invite());
        assert!(pool.has_peer("a"));
        assert!(pool.reserve(viewer("alias"), Some("a")).is_err());
        assert!(pool.reserve(first.clone(), Some("new")).is_err());
        assert!(pool.reserve(viewer("rtc"), None).is_err());
        let (second, b) = active(&pool, "B", false);
        assert!(pool.reserve(viewer("third"), Some("C")).is_err());
        assert!(pool.intent(second.token).is_none());
        assert!(!pool.can_invite());
        assert!(a.permits_input() && !b.permits_input());
        a.retire(true);
        drop(a);
        assert!(pool.can_invite());
        assert!(!b.permits_input() && pool.intent(second.token).is_none());
        drop(b);
        let mut solo = pool.reserve(viewer("rtc"), None).unwrap();
        solo.arm_exclusive();
        assert!(!pool.can_invite());
        assert!(pool.reserve(viewer("other"), Some("C")).is_err());
        solo.retire(true);
        drop(solo);
        assert!(pool.can_invite());
    }

    #[tokio::test]
    async fn secondary_never_becomes_controller_by_disconnection_or_delayed_approval() {
        let pool = Arc::<HostPool>::default();
        let (entry, first) = active(&pool, "one", true);
        let stale = pool.intent(entry.token).unwrap();
        let b = pool.reserve(viewer("two"), Some("two")).unwrap();
        assert!(pool.transfer(stale).await.is_err());
        first.retire(true);
        drop(first);
        assert!(!b.approve(true, true).unwrap());
        assert!(b.publish(true, 7, "invalid").is_err());
        b.publish(false, 7, "ready").unwrap();
        assert!(!b.permits_input());
    }

    #[tokio::test]
    async fn handoff_waits_for_release_and_both_live_receipts_before_control() {
        let pool = Arc::<HostPool>::default();
        let (one, mut a) = active(&pool, "one", true);
        let (two, mut b) = active(&pool, "two", true);
        let plan = pool.intent(two.token).unwrap();
        assert!(plan.grant && plan.clipboard);
        let working = begin(&pool, plan);
        let release = next(&mut a, false).await;
        assert!(!a.permits_input() && !b.permits_input());
        assert!(!one.snapshot.lock().clipboard);
        assert!(b.incoming.try_recv().is_err());
        assert!(pool.transfer(plan).await.is_err());
        a.publish(false, 7, "observer").unwrap();
        assert!(b.incoming.try_recv().is_err());
        release.reply.send(Ok(())).unwrap();
        let grant = next(&mut b, true).await;
        assert!(!a.permits_input() && !b.permits_input());
        b.publish(true, 7, "controller").unwrap();
        grant.reply.send(Ok(())).unwrap();
        working.await.unwrap().unwrap();
        assert!(pool.transfer(plan).await.is_err());
        assert!(!a.permits_input() && b.permits_input());
        assert!(!one.snapshot.lock().clipboard && two.snapshot.lock().clipboard);
        let reclaim = pool.intent(two.token).unwrap();
        assert!(!reclaim.grant);
        let reclaim = begin(&pool, reclaim);
        let command = next(&mut b, false).await;
        b.publish(false, 7, "observer").unwrap();
        command.reply.send(Ok(())).unwrap();
        reclaim.await.unwrap().unwrap();
        assert!(!b.permits_input());
        let restore = begin(&pool, pool.intent(one.token).unwrap());
        let command = next(&mut a, true).await;
        a.publish(true, 7, "controller").unwrap();
        command.reply.send(Ok(())).unwrap();
        restore.await.unwrap().unwrap();
        assert_eq!(one.snapshot.lock().generation, 3);
        assert!(a.permits_input() && !b.permits_input());
        a.retire(true);
        b.retire(true);
    }

    #[tokio::test]
    async fn failed_native_release_blocks_the_new_owner_and_does_not_restore_the_old_one() {
        let pool = Arc::<HostPool>::default();
        let (one, mut a) = active(&pool, "one", true);
        let (two, mut b) = active(&pool, "two", true);
        let change = begin(&pool, pool.intent(two.token).unwrap());
        let release = next(&mut a, false).await;
        release.reply.send(Err("release failed".into())).unwrap();
        assert_eq!(change.await.unwrap(), Err("release failed".into()));
        assert!(*one.local_departure.borrow());
        a.retire(false);
        drop(a);
        assert!(!b.permits_input() && b.incoming.try_recv().is_err());
        assert!(pool.intent(two.token).is_none());
        drop(b);
        assert!(pool.reserve(viewer("rtc"), None).is_err());
        let c = pool.reserve(viewer("c"), Some("c")).unwrap();
        assert!(c.approve(true, false).is_err());
    }

    #[tokio::test]
    async fn withdrawal_during_publication_cannot_leave_a_new_controller() {
        let pool = Arc::<HostPool>::default();
        let (_first, mut a) = active(&pool, "one", true);
        let (second, mut b) = active(&pool, "two", true);
        let task = begin(&pool, pool.intent(second.token).unwrap());
        let release = next(&mut a, false).await;
        a.publish(false, 7, "observer").unwrap();
        release.reply.send(Ok(())).unwrap();
        let grant = next(&mut b, true).await;
        drop(a);
        assert!(b.publish(true, 7, "controller").is_err());
        drop(grant);
        assert!(task.await.unwrap().is_err());
        assert!(*second.local_departure.borrow());
        assert!(!b.permits_input());
    }

    #[tokio::test]
    async fn abandoned_handoff_stops_only_the_in_flight_worker() {
        let pool = Arc::<HostPool>::default();
        let (one, mut a) = active(&pool, "one", true);
        let (two, b) = active(&pool, "two", true);
        let task = begin(&pool, pool.intent(two.token).unwrap());
        let release = next(&mut a, false).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(release.reply.is_closed());
        assert!(*one.local_departure.borrow() && !*two.local_departure.borrow());
        assert!(!a.permits_input() && !b.permits_input());
        a.retire(true);
        b.retire(true);
    }
}
