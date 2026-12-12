use super::{
    Endpoint, Mode,
    lossless::Codecs,
    membership::{self, Login, Moment, Pair, Registry},
    wire::{Format, Stop},
};
use crate::{
    account_devices::{AccountDeviceList, AccountDeviceTarget},
    auth::{AuthSession, AuthenticationService},
    webrtc::{SignalingControlError, SignalingVersionInfo},
};
use parking_lot::Mutex;
use std::{
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

/// State of one local playback receiver. One output can serve one stream at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// No output is selected.
    Disabled,
    /// Ready to receive an offer on an approved MAIN connection.
    Waiting,
    /// Checking the exact device pair against the authenticated account.
    Checking,
    /// A one-stream prompt is pending.
    Approval,
    /// Opening the approved endpoint and buffering source frames.
    Preparing,
    /// Playing the current stream.
    Playing,
    /// The grant retains its original expiration while renewal is unavailable.
    RenewalPending,
    /// The verified stream drained, released its output and sent its receipt.
    Completed,
    /// The local operator or the peer ended the operation.
    Stopped,
    /// The playback failed to verify membership.
    AuthorizationEnded,
    /// No grant or continuation survives this endpoint error.
    OutputFailed,
    /// The verified source was incomplete, corrupt or discontinuous.
    InvalidSource,
    /// The source or device failed to make progress.
    TimedOut,
    /// An output worker failed to release cleanly. The process must exit.
    ReleaseUnconfirmed,
}

/// A single pending decision with a frozen source, identity and destination.
pub struct Prompt {
    owner: Arc<Owner>,
    decision: oneshot::Sender<bool>,
    start: Instant,
}
impl Prompt {
    /// Exact device from the verified signer and the current account roster.
    pub fn sender(&self) -> &AccountDeviceTarget {
        &self.owner.pair.peer
    }
    /// Local sink label fixed before this request.
    pub fn endpoint(&self) -> &Endpoint {
        &self.owner.output
    }
    /// A file approval covers the offered byte length and complete SHA-256.
    /// Device format is unknown until the held file has been verified.
    pub fn original_file(&self) -> Option<(u64, [u8; 32])> {
        match &self.owner.source {
            Source::Original(request) => Some((request.len, request.digest)),
            Source::Capture(_) => None,
        }
    }
    /// Source declaration bound to this exact approval request.
    pub fn description(&self) -> String {
        let f = match &self.owner.source {
            Source::Capture(format) => *format,
            Source::Original(file) => {
                return format!("{} B · SHA-256 {}", file.len, hex::encode(file.digest));
            }
        };
        format!(
            "{} Hz · {} ch · {} bit · {:?}",
            f.rate, f.channels, f.valid_bits, f.encoding
        )
    }
    /// A stale dialog must close without confirmation.
    pub fn current(&self) -> bool {
        !self.decision.is_closed()
            && self.start.elapsed() < Duration::from_secs(60)
            && self.owner.membership().is_ok()
    }
    /// Resolve this exact request once. A delayed click cannot approve another one.
    pub fn decide(self, allowed: bool) -> bool {
        self.current() && self.decision.send(allowed).is_ok()
    }
}

/// Audio control errors have no account identifiers or credentials.
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum ControlError {
    /// Login or authenticated account information is unavailable.
    #[error("audio account unavailable")]
    Account,
    /// Finish or stop the active stream before enabling a new endpoint.
    #[error("audio endpoint is busy")]
    Busy,
    /// An installed lossless decoder did not meet the native ABI contract.
    #[error("packaged audio decoder unavailable")]
    Decoder,
    /// The previous endpoint did not close successfully.
    #[error("audio release unconfirmed")]
    Release,
}

struct State {
    registry: Option<Arc<dyn Registry>>,
    output: Option<Endpoint>,
    codecs: Arc<Codecs>,
    active: Option<Arc<Owner>>,
    status: Status,
    cache: Vec<(Pair, Moment)>,
    closed: bool,
}
struct Shared {
    state: Mutex<State>,
    change: watch::Sender<()>,
    prompts: mpsc::Sender<Prompt>,
}

/// One user-controlled playback service shared by authenticated LAN and USB owners.
/// The host never creates or registers account devices.
#[derive(Clone)]
pub struct PlaybackHost(Arc<Shared>);

impl PlaybackHost {
    /// Install the dialog consumer before enabling an output.
    pub fn new() -> (Self, mpsc::Receiver<Prompt>) {
        let (prompts, rx) = mpsc::channel(1);
        (
            Self(Arc::new(Shared {
                state: Mutex::new(State {
                    registry: None,
                    output: None,
                    codecs: Arc::default(),
                    active: None,
                    status: Status::Disabled,
                    cache: Vec::new(),
                    closed: false,
                }),
                change: watch::channel(()).0,
                prompts,
            })),
            rx,
        )
    }
    /// Bind the current authenticated application login. Replacing any login
    /// ends old playback and requires explicit enablement for the new account.
    pub fn sign_in(
        &self,
        auth: Arc<tokio::sync::Mutex<AuthenticationService>>,
        session: &AuthSession,
        origin: String,
        key: String,
        version: SignalingVersionInfo,
    ) -> Result<(), ControlError> {
        let login = match Login::new(auth, session, origin, key, version) {
            Ok(login) => login,
            Err(_) => {
                self.sign_out();
                return Err(ControlError::Account);
            }
        };
        if self
            .account()
            .is_some_and(|current| current.same_login(&login))
        {
            // Profile sync may update names or rotate a token within the same login.
            return Ok(());
        }
        self.sign_out();
        self.install(Arc::new(login))
    }
    pub(super) fn install(&self, account: Arc<dyn Registry>) -> Result<(), ControlError> {
        let mut state = self.0.state.lock();
        if state.closed {
            return Err(ControlError::Release);
        }
        if state.registry.is_some() {
            return Err(ControlError::Busy);
        }
        state.registry = Some(account);
        Ok(())
    }
    /// Clear even unexpired evidence and revoke any live or pending prompt.
    pub fn sign_out(&self) {
        let mut state = self.0.state.lock();
        state.cache.clear();
        state.registry = None;
        self.stop(&mut state, Stop::Account);
    }
    /// Enable only the selected local output.
    pub fn enable(&self, output: Endpoint) -> Result<(), ControlError> {
        let codecs = if output.mode() == Mode::Direct {
            Arc::new(Codecs::installed().map_err(|_| ControlError::Decoder)?)
        } else {
            Arc::default()
        };
        let mut state = self.0.state.lock();
        if state.closed || self.0.prompts.is_closed() {
            return Err(ControlError::Release);
        }
        if state.registry.is_none() {
            return Err(ControlError::Account);
        }
        if state.output.is_some() || state.active.is_some() {
            return Err(ControlError::Busy);
        }
        state.codecs = codecs;
        state.output = Some(output);
        state.status = Status::Waiting;
        self.0.change.send_replace(());
        Ok(())
    }
    /// Stop listening and cancel native playback. A pending release still owns its slot.
    pub fn disable(&self) {
        self.stop(&mut self.0.state.lock(), Stop::User);
    }
    fn stop(&self, state: &mut State, reason: Stop) {
        state.output = None;
        state.codecs = Arc::default();
        if let Some(owner) = &state.active {
            owner.cancel(reason);
        }
        if state.status != Status::ReleaseUnconfirmed {
            state.status = Status::Disabled;
        }
        self.0.change.send_replace(());
    }
    /// Refuse new work and retire all current account grants.
    pub fn close(&self) {
        self.0.state.lock().closed = true;
        self.sign_out();
    }
    /// Snapshot for the local control, excluding all bearer and stream material.
    pub fn snapshot(&self) -> (bool, Option<Endpoint>, Status, bool) {
        let state = self.0.state.lock();
        (
            state.registry.is_some() && !state.closed,
            state.output.clone(),
            state.status,
            state.active.is_some(),
        )
    }
    pub(super) fn owns(&self, owner: &Arc<Owner>) -> bool {
        self.0
            .state
            .lock()
            .active
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, owner))
    }
    pub(super) fn changes(&self) -> watch::Receiver<()> {
        self.0.change.subscribe()
    }
    pub(super) fn account(&self) -> Option<Arc<dyn Registry>> {
        self.0.state.lock().registry.clone()
    }
    pub(super) fn codecs(&self) -> (bool, bool) {
        self.0.state.lock().codecs.capabilities()
    }
    pub(super) fn mode(&self, account: &Arc<dyn Registry>) -> Option<Mode> {
        let state = self.0.state.lock();
        let current = state.registry.as_ref()?;
        if !Arc::ptr_eq(current, account) || self.0.prompts.is_closed() || state.closed {
            return None;
        }
        state.output.as_ref().map(Endpoint::mode)
    }
    pub(super) fn claim(
        &self,
        account: &Arc<dyn Registry>,
        stream: Uuid,
        pair: Pair,
        mode: Mode,
        source: impl Into<Source>,
    ) -> Result<Arc<Owner>, Stop> {
        let source = source.into();
        match &source {
            Source::Capture(format) => format.require_output(mode)?,
            Source::Original(file) if mode == Mode::Direct && file.current() => {}
            Source::Original(_) => return Err(Stop::UnsupportedSource),
        }
        let mut state = self.0.state.lock();
        if state.closed
            || !state
                .registry
                .as_ref()
                .is_some_and(|entry| Arc::ptr_eq(entry, account))
        {
            return Err(Stop::Account);
        }
        if state.active.is_some() {
            return Err(Stop::Declined);
        }
        let output = state
            .output
            .clone()
            .filter(|e| e.mode() == mode)
            .ok_or(Stop::UnsupportedOutput)?;
        let now = Moment::now()?;
        state
            .cache
            .retain(|(_, grant)| grant.remaining(now).is_ok());
        let cached = state
            .cache
            .iter()
            .find(|(entry, _)| entry == &pair)
            .map(|(_, moment)| *moment);
        let owner = Arc::new(Owner {
            stream,
            pair,
            account: account.clone(),
            output,
            source,
            codecs: state.codecs.clone(),
            verified_file: std::sync::OnceLock::new(),
            file_output: super::progress::Observations::default(),
            trust_revision: Mutex::new(None),
            grant: Mutex::new(cached),
            approved: AtomicBool::new(false),
            cancel: watch::channel(None).0,
        });
        state.active = Some(owner.clone());
        state.status = Status::Checking;
        Ok(owner)
    }
    pub(super) fn publish(
        &self,
        owner: &Arc<Owner>,
        old: Option<Moment>,
        new: Moment,
    ) -> Result<(), Stop> {
        let mut state = self.0.state.lock();
        Self::require_owner(&state, owner)?;
        let now = Moment::now()?;
        new.remaining(now)?;
        let mut grant = owner.grant.lock();
        if *grant != old {
            return Err(Stop::Account);
        }
        if let Some(old) = old {
            old.remaining(now)?;
            if !new.supersedes(old) {
                return Err(Stop::Account);
            }
        }
        state
            .cache
            .retain(|(pair, moment)| pair != &owner.pair && moment.remaining(now).is_ok());
        // At most one active stream. Evict only an inactive cached pair.
        if state.cache.len() >= 32 {
            state.cache.remove(0);
        }
        state.cache.push((owner.pair.clone(), new));
        *grant = Some(new);
        Ok(())
    }
    fn require_owner(state: &State, owner: &Arc<Owner>) -> Result<(), Stop> {
        owner.live()?;
        if state.closed
            || !state
                .active
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, owner))
            || state.output.as_ref() != Some(&owner.output)
            || !state
                .registry
                .as_ref()
                .is_some_and(|login| Arc::ptr_eq(login, &owner.account))
        {
            return Err(Stop::Replaced);
        }
        Ok(())
    }
    pub(super) fn phase(&self, owner: &Arc<Owner>, status: Status) -> Result<(), Stop> {
        let mut state = self.0.state.lock();
        Self::require_owner(&state, owner)?;
        state.status = status;
        Ok(())
    }
    pub(super) async fn approve(&self, owner: &Arc<Owner>) -> Result<(), Stop> {
        owner.membership()?;
        self.phase(owner, Status::Approval)?;
        let (decision, rx) = oneshot::channel();
        self.0
            .prompts
            .try_send(Prompt {
                owner: owner.clone(),
                decision,
                start: Instant::now(),
            })
            .map_err(|_| Stop::Declined)?;
        let result = tokio::time::timeout(Duration::from_secs(60), rx)
            .await
            .map_err(|_| Stop::Timeout)?;
        if !matches!(result, Ok(true)) {
            return Err(Stop::Declined);
        }
        owner.membership()?;
        self.phase(owner, Status::Preparing)?;
        owner.approved.store(true, Ordering::Release);
        owner.effect()
    }

    pub(super) fn release(&self, owner: &Arc<Owner>, result: Result<(), Stop>, uncertain: bool) {
        let mut state = self.0.state.lock();
        if state
            .active
            .as_ref()
            .is_none_or(|current| !Arc::ptr_eq(current, owner))
        {
            return;
        }
        state.active = None;
        if matches!(result, Err(Stop::Account | Stop::Permission)) {
            state.cache.retain(|(pair, _)| pair != &owner.pair);
        }
        if uncertain {
            state.status = Status::ReleaseUnconfirmed;
            state.closed = true;
            state.output = None;
            state.codecs = Arc::default();
        } else if state.output.is_some() {
            state.status = match result {
                Ok(()) => Status::Completed,
                Err(Stop::User | Stop::Declined | Stop::Replaced) => Status::Stopped,
                Err(Stop::Account | Stop::Permission) => Status::AuthorizationEnded,
                Err(Stop::Timeout) => Status::TimedOut,
                Err(Stop::OutputLost | Stop::UnsupportedOutput) => Status::OutputFailed,
                Err(_) => Status::InvalidSource,
            };
        }
        self.0.change.send_replace(());
    }
    /// Capture the current login before an independent device-management request.
    /// Responses can invalidate matching evidence but can never issue a grant.
    pub fn observe_request(&self, caller: AccountDeviceTarget) -> Option<Observation> {
        let account = self.account()?;
        Some(Observation {
            host: self.clone(),
            account: Arc::downgrade(&account),
            caller,
            started: Moment::now().ok()?,
        })
    }
}

/// A revocation-only view of the login which initiated a roster transaction.
pub struct Observation {
    host: PlaybackHost,
    account: Weak<dyn Registry>,
    caller: AccountDeviceTarget,
    started: Moment,
}
impl Observation {
    fn reject(&self, contradicted: impl Fn(&Pair) -> bool) {
        let Some(account) = self.account.upgrade() else {
            return;
        };
        let mut state = self.host.0.state.lock();
        if !state
            .registry
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, &account))
        {
            return;
        }
        state.cache.retain(|(pair, _)| !contradicted(pair));
        if let Some(owner) = &state.active
            && contradicted(&owner.pair)
        {
            owner.cancel(Stop::Account);
        }
    }
    /// Observe a fresh response to an existing authenticated request.
    pub fn listed(&self, result: &Result<AccountDeviceList, SignalingControlError>) {
        match result {
            Ok(snapshot)
                if Moment::now().is_ok_and(|now| self.started.timely(now, snapshot))
                    && snapshot
                        .validate(
                            &self.caller.device_id,
                            &self.caller.protocol_signing_algorithm,
                            &self.caller.protocol_public_key_fingerprint,
                        )
                        .is_ok() =>
            {
                self.reject(|pair| pair.contradicted(snapshot));
            }
            Err(error) if membership::denial(error) => self.removed(&self.caller),
            _ => {}
        }
    }
    /// Invalidate grants naming an exactly confirmed device removal.
    pub fn removed(&self, target: &AccountDeviceTarget) {
        self.reject(|pair| pair.includes(target));
    }
}

pub(super) enum Source {
    Capture(Format),
    Original(Arc<crate::transfer::classic::audio::Request>),
}
impl From<Format> for Source {
    fn from(format: Format) -> Self {
        Self::Capture(format)
    }
}

pub(super) struct Owner {
    pub stream: Uuid,
    pub pair: Pair,
    pub account: Arc<dyn Registry>,
    pub output: Endpoint,
    pub source: Source,
    pub codecs: Arc<Codecs>,
    pub verified_file: std::sync::OnceLock<(Format, u64)>,
    pub file_output: super::progress::Observations,
    trust_revision: Mutex<Option<u64>>,
    grant: Mutex<Option<Moment>>,
    approved: AtomicBool,
    cancel: watch::Sender<Option<Stop>>,
}
impl Owner {
    pub fn live(&self) -> Result<(), Stop> {
        if let Source::Original(file) = &self.source
            && !file.current()
        {
            self.cancel(Stop::Replaced);
        }
        match *self.cancel.borrow() {
            None => Ok(()),
            Some(reason) => Err(reason),
        }
    }
    pub fn cancel(&self, reason: Stop) {
        self.cancel.send_if_modified(|status| {
            if status.is_some() {
                false
            } else {
                *status = Some(reason);
                true
            }
        });
    }
    pub async fn cancelled(&self) -> Stop {
        let mut rx = self.cancel.subscribe();
        loop {
            if let Some(reason) = *rx.borrow_and_update() {
                return reason;
            }
            if rx.changed().await.is_err() {
                return Stop::Replaced;
            }
        }
    }
    // A trust-store mutation can retire an already approved peer without
    // a network event. Re-read the exact signer only on revision changes.
    pub fn require_pin(&self) -> Result<(), Stop> {
        use crate::crypto::signature::SignatureAlgorithm;
        use crate::p2p::TrustStore;
        self.live()?;
        let mut seen = self.trust_revision.lock();
        let revision = TrustStore::revision();
        if *seen == Some(revision) {
            return Ok(());
        }
        let peer = &self.pair.peer;
        let algorithm = SignatureAlgorithm::from_protocol_name(&peer.protocol_signing_algorithm)
            .ok_or(Stop::Permission)?;
        let store = TrustStore::load().map_err(|_| Stop::Permission)?;
        if !store
            .peer_pinned_fingerprint_for_algorithm(&peer.device_id, algorithm)
            .is_some_and(|fingerprint| {
                fingerprint.eq_ignore_ascii_case(&peer.protocol_public_key_fingerprint)
            })
        {
            self.cancel(Stop::Permission);
            return Err(Stop::Permission);
        }
        *seen = Some(revision);
        self.live()
    }
    pub fn cached(&self) -> bool {
        self.grant.lock().is_some()
    }
    pub fn membership(&self) -> Result<Moment, Stop> {
        self.require_pin()?;
        let grant = self.grant.lock().ok_or(Stop::Account)?;
        if let Err(reason) = Moment::now().and_then(|now| grant.remaining(now)) {
            self.cancel(reason);
            return Err(reason);
        }
        self.live()?;
        Ok(grant)
    }
    pub fn effect(&self) -> Result<(), Stop> {
        if !self.approved.load(Ordering::Acquire) {
            return Err(Stop::Permission);
        }
        self.membership().map(|_| ())
    }
}
