//! Per-key-epoch audio ownership. The TCP task alone reads frames, admits
//! replies and seals them with the current MAIN keys.
use super::{
    Mode, PlaybackHost,
    host::Owner,
    membership::{Pair, Registry},
    wire::{self, Body, Stop},
    worker,
};
use crate::{
    crypto::suite::CryptoSuite,
    p2p::{
        AppMessage, BusinessEnvelope, BusinessEnvelopeKind, LocalIdentity, P2PError, SessionKeys,
        ValidatedPairingIdentity,
    },
    webrtc::ProtocolIdentityBinding,
};
use std::{collections::HashSet, sync::Arc};
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

fn invalid() -> P2PError {
    P2PError::InvalidMessage("invalid authenticated MAIN audio record".into())
}

struct Active {
    owner: Arc<Owner>,
    input: mpsc::Sender<Body>,
    window: u64,
    received: u64,
    granted: u64,
    ready: bool,
    ended: bool,
    verified: bool,
    peer_stopped: bool,
}
impl Active {
    fn input(&mut self, body: Body) -> Result<(), Stop> {
        if let Body::Stop(reason) = body {
            self.peer_stopped = true;
            return Err(reason);
        }
        if !self.ready || self.ended {
            return Err(Stop::Protocol);
        }
        self.owner.effect()?;
        match &body {
            Body::Data(offset, samples) => {
                if *offset != self.received {
                    return Err(Stop::Protocol);
                }
                if self.received - self.granted + samples.len() as u64 > self.window {
                    return Err(Stop::Overflow);
                }
                self.owner.format.require_samples(samples)?;
                self.received += samples.len() as u64;
            }
            Body::End(n, _) => {
                if self.received != *n {
                    return Err(Stop::Mismatch);
                }
                self.ended = true;
            }
            _ => return Err(Stop::Protocol),
        }
        self.input.try_send(body).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => Stop::Overflow,
            mpsc::error::TrySendError::Closed(_) => Stop::Replaced,
        })
    }
    fn admit(&mut self, body: &Body) -> Result<(), Stop> {
        if matches!(body, Body::Stop(_)) {
            return Ok(());
        }
        self.owner.effect()?;
        let stride = self.owner.format.frame_bytes() as u64;
        match body {
            Body::Accept(bytes)
                if self.window == 0
                    && *bytes > 0
                    && *bytes as usize <= wire::MAX_WINDOW
                    && u64::from(*bytes).is_multiple_of(stride) =>
            {
                self.window = u64::from(*bytes)
            }
            Body::Ready(mode, format)
                if self.window > 0
                    && !self.ready
                    && *mode == self.owner.output.mode()
                    && *format == self.owner.format =>
            {
                self.ready = true
            }
            Body::Credit(retired)
                if self.ready
                    && *retired > self.granted
                    && *retired <= self.received
                    && retired.is_multiple_of(stride) =>
            {
                self.granted = *retired
            }
            Body::Verified(total, _)
                if self.ready && self.ended && !self.verified && *total == self.received =>
            {
                self.verified = true;
            }
            Body::Complete(frames, 0)
                if self.ready
                    && self.ended
                    && self.verified
                    && *frames == self.received / stride
                    && self.granted == self.received => {}
            _ => return Err(Stop::Protocol),
        }
        Ok(())
    }
}

pub(super) struct Delivery {
    pub owner: Arc<Owner>,
    pub body: Body,
    pub done: Option<oneshot::Sender<()>>,
}

pub(crate) struct Write {
    pub frame: Vec<u8>,
    pub done: Option<oneshot::Sender<()>>,
}

enum Pending {
    Refresh,
    Send(Delivery),
    Reject(Uuid, Stop),
}

pub(crate) struct Channel {
    host: Option<PlaybackHost>,
    login: Option<Arc<dyn Registry>>,
    updates: Option<watch::Receiver<()>>,
    pair: Option<(Pair, Vec<u8>)>,
    announced: Option<Mode>,
    active: Option<Active>,
    used: HashSet<Uuid>,
    tx: mpsc::Sender<Delivery>,
    rx: mpsc::Receiver<Delivery>,
    pending: Option<Pending>,
}

impl Drop for Channel {
    fn drop(&mut self) {
        if let Some(active) = &self.active {
            active.owner.cancel(Stop::Replaced);
        }
    }
}

impl Channel {
    pub(crate) fn new(host: Option<PlaybackHost>) -> Self {
        let updates = host.as_ref().map(PlaybackHost::changes);
        let login = host.as_ref().and_then(PlaybackHost::account);
        let (tx, rx) = mpsc::channel(8);
        Self {
            host,
            login,
            updates,
            pair: None,
            announced: None,
            active: None,
            used: HashSet::new(),
            tx,
            rx,
            pending: None,
        }
    }
    pub(crate) fn bind(
        &mut self,
        local: &LocalIdentity,
        keys: &SessionKeys,
        identity: &ValidatedPairingIdentity,
        exact_soa: bool,
    ) -> Result<(), P2PError> {
        if self.login.is_none() {
            return Ok(());
        }
        if !exact_soa {
            if self.pair.is_some() {
                return Err(invalid());
            }
            return Ok(());
        }
        let peer = identity.peer();
        let algorithm = CryptoSuite::from_id(keys.suite_id()).signature;
        if peer.signing_algorithm != algorithm
            || keys.transcript_hash.len() != 32
            || keys.transcript_hash.as_slice() != identity.transcript_hash()
        {
            return Err(invalid());
        }
        let Some(public) = local.signing_public_key(algorithm) else {
            return Err(invalid());
        };
        let raw = local.device_id();
        let local = ProtocolIdentityBinding::new(raw, algorithm, public).map_err(|_| invalid())?;
        if local.account_target().device_id != raw {
            return Err(invalid());
        }
        let remote =
            ProtocolIdentityBinding::new(&peer.device_id, algorithm, &peer.signing_public_key)
                .map_err(|_| invalid())?
                .account_target();
        if remote.device_id != peer.device_id
            || remote.protocol_public_key_fingerprint != peer.public_key_fingerprint
            || remote.device_id == local.account_target().device_id
        {
            return Err(invalid());
        }
        let bound = (
            Pair {
                local,
                peer: remote,
            },
            keys.transcript_hash.clone(),
        );
        if self.pair.as_ref().is_some_and(|prior| prior != &bound) {
            return Err(invalid());
        }
        self.pair = Some(bound);
        Ok(())
    }
    pub(crate) fn invalidate(&mut self) {
        if let Some(active) = self.active.take() {
            active.owner.cancel(Stop::Replaced);
        }
        self.pair = None;
        self.pending = None;
    }
    pub(crate) fn rekey(&mut self) {
        self.invalidate();
        self.used.clear();
    }
    fn mode(&self) -> Option<Mode> {
        self.pair.as_ref()?;
        self.host.as_ref()?.mode(self.login.as_ref()?)
    }
    pub(crate) fn changed(&self) -> bool {
        self.announced != self.mode()
    }
    pub(crate) fn decorate(&mut self, identity: &mut AppMessage) {
        self.announced = self.mode();
        if let (Some(mode), AppMessage::PairingIdentityExchange(message)) =
            (self.announced, identity)
        {
            let capability = match mode {
                Mode::System => "audio_system_pcm_receive_v1",
                Mode::Direct => "audio_capture_receive_v1",
            };
            message
                .capabilities
                .get_or_insert_with(Vec::new)
                .push(capability.to_owned());
        }
    }
    pub(crate) fn receive(&mut self, env: BusinessEnvelope) -> Result<(), P2PError> {
        if env.timestamp_ns != 0 {
            return Err(invalid());
        }
        let (stream, body) = wire::decode(&env.payload).map_err(|_| invalid())?;
        if let Some(active) = self.active.as_mut().filter(|a| a.owner.stream == stream) {
            if let Err(reason) = active.input(body) {
                active.owner.cancel(reason);
            }
            return Ok(());
        }
        if self.used.contains(&stream) {
            return Ok(());
        }
        if !matches!(body, Body::Offer(..) | Body::File(..)) {
            return Err(invalid());
        }
        if self.used.len() >= 64 {
            return Err(P2PError::ResourceLimit(
                "MAIN audio stream limit reached".into(),
            ));
        }
        self.used.insert(stream);
        let claim = match (body, &self.host, &self.login, &self.pair) {
            (Body::Offer(mode, format), Some(host), Some(account), Some((pair, _)))
                if self.active.is_none() && self.announced == Some(mode) =>
            {
                host.claim(account, stream, pair.clone(), mode, format)
            }
            (Body::File(..), ..) => Err(Stop::UnsupportedSource),
            _ => Err(Stop::Declined),
        };
        match claim {
            Err(reason) => self.pending = Some(Pending::Reject(stream, reason)),
            Ok(owner) => {
                let capacity = if owner.output.mode() == Mode::System {
                    128
                } else {
                    8
                };
                let (input, rx) = mpsc::channel(capacity);
                let host = self.host.as_ref().ok_or_else(invalid)?.clone();
                worker::start(host, owner.clone(), rx, self.tx.clone());
                self.active = Some(Active {
                    owner,
                    input,
                    window: 0,
                    received: 0,
                    granted: 0,
                    ready: false,
                    ended: false,
                    verified: false,
                    peer_stopped: false,
                });
            }
        }
        Ok(())
    }

    /// This wait is selected by the existing TCP task. A cancelled select
    /// cannot consume a reply, create a second reader or replace the writer.
    pub(crate) async fn wait(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let change = async {
            if let Some(updates) = &mut self.updates {
                updates.changed().await.ok()
            } else {
                std::future::pending().await
            }
        };
        tokio::select! {
            result=change=>{
                if result.is_none(){self.updates=None;}
                self.pending=Some(Pending::Refresh);
            }
            Some(delivery)=self.rx.recv()=>self.pending=Some(Pending::Send(delivery)),
        }
    }
    pub(crate) fn take(&mut self) -> Result<Option<Write>, P2PError> {
        let (stream, body, done) = match self.pending.take().ok_or_else(invalid)? {
            Pending::Refresh => {
                if let Some(active) = &self.active
                    && self
                        .host
                        .as_ref()
                        .is_none_or(|host| !host.owns(&active.owner))
                {
                    self.active = None;
                }
                return Ok(None);
            }
            Pending::Reject(stream, reason) => (stream, Body::Stop(reason), None),
            Pending::Send(delivery) => {
                let owner = delivery.owner;
                let Some(active) = self
                    .active
                    .as_mut()
                    .filter(|a| Arc::ptr_eq(&owner, &a.owner))
                else {
                    return Ok(None);
                };
                if let Err(reason) = active.admit(&delivery.body) {
                    owner.cancel(reason);
                    return Ok(None);
                }
                if matches!(delivery.body, Body::Stop(_) | Body::Complete(..)) {
                    let peer_stopped = active.peer_stopped;
                    self.active = None;
                    if peer_stopped {
                        if let Some(done) = delivery.done {
                            let _receiver_released = done.send(());
                        }
                        return Ok(None);
                    }
                }
                (owner.stream, delivery.body, delivery.done)
            }
        };
        let payload = wire::encode(stream, &body).map_err(|_| invalid())?;
        let frame = BusinessEnvelope {
            kind: BusinessEnvelopeKind::AudioStream,
            timestamp_ns: 0,
            payload,
        }
        .encode();
        Ok(Some(Write { frame, done }))
    }
}
