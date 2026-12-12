//! Per-key-epoch audio ownership. The TCP task alone reads frames, admits
//! replies and seals them with the current MAIN keys.
use super::{
    Mode, PlaybackHost,
    host::{Owner, Source},
    membership::{Pair, Registry},
    progress::Reporter,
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
use tokio::time::{Instant, sleep_until};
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
    file_accepted: bool,
    usb_routed: bool,
    reporter: Option<Reporter>,
}
impl Active {
    fn input(&mut self, body: Body) -> Result<(), Stop> {
        if let Body::Stop(reason) = body {
            self.peer_stopped = true;
            return Err(reason);
        }
        if let Source::Original(file) = &self.owner.source {
            self.owner.effect()?;
            if !self.file_accepted
                || self.ready
                || self.usb_routed
                || !file.usb()
                || !matches!(body, Body::UsbFileRoute(_))
            {
                return Err(Stop::Protocol);
            }
            self.usb_routed = true;
            return self.input.try_send(body).map_err(|_| Stop::Replaced);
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
                let Source::Capture(format) = self.owner.source else {
                    return Err(Stop::Protocol);
                };
                format.require_samples(samples)?;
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
        let format = match &self.owner.source {
            Source::Original(file) => {
                match body {
                    Body::Accept(0) if !self.file_accepted => self.file_accepted = true,
                    Body::Ready(Mode::Direct, format)
                        if self.file_accepted
                            && !self.ready
                            && self.usb_routed == file.usb()
                            && self
                                .owner
                                .verified_file
                                .get()
                                .is_some_and(|(expected, _)| expected == format) =>
                    {
                        self.ready = true
                    }
                    Body::Complete(frames, 0)
                        if self.ready
                            && self
                                .owner
                                .verified_file
                                .get()
                                .is_some_and(|(_, n)| n == frames) => {}
                    _ => return Err(Stop::Protocol),
                }
                return Ok(());
            }
            Source::Capture(format) => *format,
        };
        let stride = format.frame_bytes() as u64;
        match body {
            Body::Accept(bytes)
                if self.window == 0
                    && *bytes > 0
                    && *bytes as usize <= wire::MAX_WINDOW
                    && u64::from(*bytes).is_multiple_of(stride) =>
            {
                self.window = u64::from(*bytes)
            }
            Body::Ready(mode, ready)
                if self.window > 0
                    && !self.ready
                    && *mode == self.owner.output.mode()
                    && *ready == format =>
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
    done: Option<oneshot::Sender<()>>,
    progress: Option<u64>,
}

enum Pending {
    Refresh,
    Progress,
    Send(Delivery),
    Reject(Uuid, Stop),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FilePath {
    Lan(u16),
    Usb,
}

pub(crate) struct Channel {
    host: Option<PlaybackHost>,
    login: Option<Arc<dyn Registry>>,
    updates: Option<watch::Receiver<()>>,
    pair: Option<(Pair, Vec<u8>)>,
    announced: Option<Mode>,
    files: Option<crate::transfer::classic::audio::Endpoint>,
    advertised_file: Option<(FilePath, (bool, bool))>,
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
            files: None,
            advertised_file: None,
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
        self.files = None;
        self.pending = None;
    }
    pub(crate) fn rekey(&mut self) {
        self.invalidate();
        self.announced = None;
        self.advertised_file = None;
        self.used.clear();
    }
    fn mode(&self) -> Option<Mode> {
        self.pair.as_ref()?;
        self.host.as_ref()?.mode(self.login.as_ref()?)
    }
    pub(crate) fn bind_files(
        &mut self,
        endpoint: Option<crate::transfer::classic::audio::Endpoint>,
    ) {
        if self.files.is_some()
            && endpoint.is_none()
            && let Some(active) = &self.active
            && matches!(active.owner.source, Source::Original(_))
        {
            active.owner.cancel(Stop::Replaced);
        }
        if !endpoint
            .as_ref()
            .is_some_and(|route| route.receives_progress)
            && let Some(active) = &mut self.active
        {
            // Withdrawal is immediate. A later role applies only to a new offer.
            active.reporter = None;
        }
        self.files = endpoint;
    }
    pub(crate) fn needs_listener(&self) -> bool {
        self.mode() == Some(Mode::Direct)
            && self
                .files
                .as_ref()
                .is_some_and(|route| !route.usb() && route.enabled())
    }
    fn file_path(&self, port: Option<u16>) -> Option<(FilePath, (bool, bool))> {
        let route = self.files.as_ref().filter(|route| route.enabled())?;
        if self.mode() != Some(Mode::Direct) {
            return None;
        }
        let path = if route.usb() {
            FilePath::Usb
        } else {
            FilePath::Lan(port?)
        };
        Some((path, self.host.as_ref()?.codecs()))
    }
    pub(crate) fn changed(&self, port: Option<u16>) -> bool {
        self.announced != self.mode() || self.advertised_file != self.file_path(port)
    }
    pub(crate) fn decorate(&mut self, identity: &mut AppMessage, port: Option<u16>) {
        self.announced = self.mode();
        self.advertised_file = self.file_path(port);
        if let (Some(mode), AppMessage::PairingIdentityExchange(message)) =
            (self.announced, identity)
        {
            let capability = match mode {
                Mode::System => "audio_system_pcm_receive_v1",
                Mode::Direct => "audio_capture_receive_v1",
            };
            let caps = message.capabilities.get_or_insert_with(Vec::new);
            caps.push(capability.to_owned());
            if mode == Mode::Direct
                && let Some((path, (flac, alac))) = self.advertised_file
            {
                caps.push("audio_file_receive_v1".into());
                caps.push("audio_file_output_progress_report_v1".into());
                if flac {
                    caps.push("audio_flac_file_receive_v1".into());
                }
                if alac {
                    caps.push("audio_alac_file_receive_v1".into());
                }
                if !caps.iter().any(|cap| cap == "classic_approval_v1") {
                    caps.push("classic_approval_v1".into());
                }
                match path {
                    FilePath::Lan(port) => message.file_transfer_port = Some(port),
                    FilePath::Usb => caps.push("audio_file_usb_return_receive_v1".into()),
                }
            }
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
            (Body::File(id, len, digest), Some(host), Some(account), Some((pair, transcript)))
                if self.active.is_none()
                    && self.announced == Some(Mode::Direct)
                    && self.advertised_file.is_some() =>
            {
                self.files
                    .as_ref()
                    .filter(|route| {
                        self.advertised_file.is_some_and(|(path, codecs)| {
                            route.usb() == matches!(path, FilePath::Usb) && host.codecs() == codecs
                        })
                    })
                    .and_then(|route| {
                        route.request(&pair.peer.device_id, transcript, id, len, digest)
                    })
                    .ok_or(Stop::UnsupportedSource)
                    .and_then(|request| {
                        host.claim(
                            account,
                            stream,
                            pair.clone(),
                            Mode::Direct,
                            Source::Original(request),
                        )
                    })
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
                let negotiated = matches!(owner.source, Source::Original(_))
                    && self
                        .files
                        .as_ref()
                        .is_some_and(|route| route.receives_progress);
                self.active = Some(Active {
                    reporter: negotiated.then(Reporter::new),
                    owner,
                    input,
                    window: 0,
                    received: 0,
                    granted: 0,
                    ready: false,
                    ended: false,
                    verified: false,
                    peer_stopped: false,
                    file_accepted: false,
                    usb_routed: false,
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
        let next = self
            .active
            .as_ref()
            .filter(|a| a.ready && !a.peer_stopped && !a.owner.file_output.finished())
            .and_then(|a| a.reporter.as_ref().map(Reporter::due));
        let due = async {
            match next {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let change = async {
            if let Some(updates) = &mut self.updates {
                updates.changed().await.ok()
            } else {
                std::future::pending().await
            }
        };
        tokio::select! {
            biased;
            result=change=>{
                if result.is_none(){self.updates=None;}
                self.pending=Some(Pending::Refresh);
            }
            Some(delivery)=self.rx.recv()=>self.pending=Some(Pending::Send(delivery)),
            ()=due=>self.pending=Some(Pending::Progress),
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
            Pending::Progress => {
                // Required replies always win. No pressure on the bounded
                // control queue or writer tasks from a busy native endpoint.
                let Some(active) = self.active.as_mut().filter(|a| {
                    self.rx.is_empty()
                        && a.ready
                        && !a.peer_stopped
                        && matches!(a.owner.source, Source::Original(_))
                }) else {
                    return Ok(None);
                };
                let Some(reporter) = active.reporter.as_mut() else {
                    return Ok(None);
                };
                let (_, total) = active.owner.verified_file.get().ok_or_else(invalid)?;
                let observed = active.owner.effect().and_then(|()| {
                    reporter.sample(&active.owner.file_output, *total, Instant::now())
                });
                match observed {
                    Ok(Some(frames)) => {
                        (active.owner.stream, Body::FileOutputProgress(frames), None)
                    }
                    Ok(None) => return Ok(None),
                    Err(reason) => {
                        active.reporter = None;
                        active.owner.cancel(reason);
                        return Ok(None);
                    }
                }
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
        let progress = match body {
            Body::FileOutputProgress(frames) => Some(frames),
            _ => None,
        };
        Ok(Some(Write {
            frame,
            done,
            progress,
        }))
    }

    // The same TCP owner settles the write before polling another audio event.
    pub(crate) fn delivered(&mut self, write: Write) {
        if let Some(frames) = write.progress
            && let Some(reporter) = self.active.as_mut().and_then(|a| a.reporter.as_mut())
        {
            reporter.delivered(frames, Instant::now());
        }
        if let Some(ack) = write.done
            && ack.send(()).is_err()
        {
            tracing::warn!("Audio delivery owner ended during the committed write");
        }
    }
}
