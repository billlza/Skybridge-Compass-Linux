//! One supervised task per approved audio offer. Positive replies are
//! revalidated at the MAIN writer. Closing the native owner precedes completion.
use super::{
    Output, PlaybackHost, Status,
    channel::Delivery,
    flow::Flow,
    host::{Owner, Source},
    lossless::{Input, Prepared},
    membership::{self, Failure, Moment},
    wire::{Body, Format, Stop},
};
use crate::transfer::classic::audio::{Artifact, Request};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    sync::{mpsc, oneshot},
    time::timeout,
};

const DELIVERY: Duration = Duration::from_secs(5);

struct Slot {
    host: PlaybackHost,
    owner: Arc<Owner>,
    settled: bool,
}
impl Slot {
    fn finish(mut self, result: Result<(), Stop>, uncertain: bool) {
        self.host.release(&self.owner, result, uncertain);
        self.settled = true;
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        if !self.settled {
            self.owner.cancel(Stop::Replaced);
            self.host.release(&self.owner, Err(Stop::Replaced), true);
        }
    }
}

pub(super) fn start(
    host: PlaybackHost,
    owner: Arc<Owner>,
    input: mpsc::Receiver<Body>,
    output: mpsc::Sender<Delivery>,
) {
    let slot = Slot {
        host,
        owner,
        settled: false,
    };
    tokio::spawn(async move {
        let owner = &slot.owner;
        let mut uncertain = false;
        let mut result = tokio::select! {
            biased;
            reason=owner.cancelled()=>Err(reason),
            outcome=timeout(Duration::from_secs(100),admit(&slot.host,owner))=>outcome.unwrap_or(Err(Stop::Timeout)),
        };
        if result.is_ok() {
            let work = Native {
                host: slot.host.clone(),
                owner: owner.clone(),
                input,
                output: output.clone(),
            };
            let mut worker = tokio::task::spawn_blocking(move || work.run());
            let completed = tokio::select! {
                completed=&mut worker=>completed,
                refresh=renew(&slot.host,owner)=>{
                    if let Err(reason)=refresh {owner.cancel(reason);}
                    // The existing grant can expire only at its original deadline on
                    // a temporary outage. Its effect checks continue on every frame.
                    worker.await
                }
            };
            result = match completed {
                Ok((outcome, lost)) => {
                    uncertain = lost;
                    outcome
                }
                Err(error) => {
                    tracing::error!(
                        panicked = error.is_panic(),
                        "Playback worker stopped without a clean release"
                    );
                    uncertain = true;
                    Err(Stop::OutputLost)
                }
            };
        }
        if let Err(reason) = result {
            owner.cancel(reason);
            let reason = match owner.live() {
                Err(actual) => actual,
                Ok(()) => reason,
            };
            result = Err(reason);
            let (done, ack) = oneshot::channel();
            let stop = Delivery {
                owner: owner.clone(),
                body: Body::Stop(reason),
                done: Some(done),
            };
            let sent = timeout(DELIVERY, async {
                output.send(stop).await.map_err(|_| Stop::Replaced)?;
                ack.await.map_err(|_| Stop::Replaced)
            })
            .await;
            if !matches!(sent, Ok(Ok(()))) {
                tracing::warn!(
                    ?reason,
                    "Audio stop delivery unavailable on its original MAIN owner"
                );
            }
        }
        slot.finish(result, uncertain);
    });
}

async fn admit(host: &PlaybackHost, owner: &Arc<Owner>) -> Result<(), Stop> {
    owner.require_pin()?;
    if !owner.cached() {
        let fresh = timeout(
            Duration::from_secs(35),
            membership::read(owner.account.as_ref(), &owner.pair),
        )
        .await
        .map_err(|_| Stop::Timeout)?
        .map_err(|error| match error {
            Failure::Permanent(reason) => reason,
            Failure::Temporary => Stop::Account,
        })?;
        host.publish(owner, None, fresh)?;
    }
    host.approve(owner).await
}

async fn renew(host: &PlaybackHost, owner: &Arc<Owner>) -> Result<(), Stop> {
    loop {
        let old = owner.membership()?;
        let mut tried = false;
        let mut refreshed = false;
        for lead in [120_000, 75_000, 40_000] {
            let remaining = old.remaining(Moment::now()?)?;
            if tried && remaining < lead {
                continue;
            }
            tokio::time::sleep(Duration::from_millis(remaining.saturating_sub(lead))).await;
            owner.effect()?;
            let budget = old.remaining(Moment::now()?)?.saturating_sub(1).min(35_000);
            if budget == 0 {
                break;
            }
            tried = true;
            match timeout(
                Duration::from_millis(budget),
                membership::read(owner.account.as_ref(), &owner.pair),
            )
            .await
            .map_err(|_| Stop::Account)?
            {
                Ok(fresh) => {
                    host.publish(owner, Some(old), fresh)?;
                    host.phase(owner, Status::Playing)?;
                    refreshed = true;
                    break;
                }
                Err(Failure::Permanent(reason)) => return Err(reason),
                Err(Failure::Temporary) => {
                    owner.effect()?;
                    host.phase(owner, Status::RenewalPending)?;
                }
            }
        }
        if !refreshed {
            host.phase(owner, Status::RenewalPending)?;
            return Ok(());
        }
    }
}

struct Native {
    host: PlaybackHost,
    owner: Arc<Owner>,
    input: mpsc::Receiver<Body>,
    output: mpsc::Sender<Delivery>,
}

impl Native {
    fn announce(&self, body: Body, confirmed: bool) -> Result<(), Stop> {
        self.owner.effect()?;
        let (done, ack) = oneshot::channel();
        self.output
            .try_send(Delivery {
                owner: self.owner.clone(),
                body,
                done: confirmed.then_some(done),
            })
            .map_err(|failure| match failure {
                mpsc::error::TrySendError::Full(_) => Stop::Overflow,
                mpsc::error::TrySendError::Closed(_) => Stop::Replaced,
            })?;
        if confirmed {
            tokio::runtime::Handle::current().block_on(async {
                timeout(DELIVERY, ack)
                    .await
                    .map_err(|_| Stop::Timeout)?
                    .map_err(|_| Stop::Replaced)
            })?;
            self.owner.effect()?;
        }
        Ok(())
    }

    fn run(mut self) -> (Result<(), Stop>, bool) {
        let Source::Capture(format) = self.owner.source else {
            return self.original();
        };
        let started = Instant::now();
        let opening = Output::open(&self.owner.output, format, &|| {
            self.owner.effect()?;
            if started.elapsed() >= Duration::from_secs(10) {
                return Err(Stop::Timeout);
            }
            Ok(())
        });
        let (mut output, mut flow) = match opening {
            Ok(open) => open,
            Err(reason) => return (Err(reason), false),
        };
        let result = self.play(&mut output, &mut flow);
        if output.close().is_err() {
            tracing::error!(primary=?result.err(),"Native playback shutdown could not be confirmed");
            return (Err(Stop::OutputLost), true);
        }
        let receipt = result.and_then(|frames| self.announce(Body::Complete(frames, 0), true));
        (receipt, false)
    }

    fn original(&mut self) -> (Result<(), Stop>, bool) {
        let Source::Original(request) = &self.owner.source else {
            return (Err(Stop::Protocol), false);
        };
        let request = request.clone();
        let mut file = match self.receive_file(&request) {
            Ok(file) => file,
            Err(reason) => return (Err(reason), false),
        };
        let mut uncertain = false;
        let result = self.play_file(&mut file, &mut uncertain);
        if let Err(error) = file.close() {
            tracing::error!(%error,primary=?result.err(),"Private audio descriptor release was not confirmed");
            return (Err(Stop::Source), true);
        }
        let receipt = result.and_then(|frames| self.announce(Body::Complete(frames, 0), true));
        (receipt, uncertain)
    }

    fn receive_file(&mut self, request: &Arc<Request>) -> Result<Artifact, Stop> {
        self.owner.effect()?;
        let ticket = request.register().map_err(|_| Stop::Declined)?;
        self.announce(Body::Accept(0), true)?;
        let owner = &self.owner;
        let get = async {
            let port = if request.usb() {
                match timeout(Duration::from_secs(60), self.input.recv())
                    .await
                    .map_err(|_| Stop::Timeout)?
                {
                    Some(Body::UsbFileRoute(port)) => Some(port),
                    _ => return Err(Stop::Protocol),
                }
            } else {
                None
            };
            owner.effect()?;
            ticket
                .receive(port, || owner.effect().is_ok())
                .await
                .map_err(|error| {
                    tracing::warn!(kind=?error.kind(),"Original audio reception failed");
                    match error.kind() {
                        std::io::ErrorKind::InvalidData => Stop::Mismatch,
                        std::io::ErrorKind::TimedOut => Stop::Timeout,
                        _ => Stop::Source,
                    }
                })
        };
        tokio::runtime::Handle::current().block_on(async {
            let transfer = timeout(Duration::from_secs(360), get);
            tokio::pin!(transfer);
            loop {
                tokio::select! {
                    biased;
                    reason=owner.cancelled()=>return Err(reason),
                    result=&mut transfer=>return result.map_err(|_|Stop::Timeout)?,
                    _=tokio::time::sleep(Duration::from_millis(25))=>owner.effect()?,
                }
            }
        })
    }

    fn play_file(&self, file: &mut Artifact, uncertain: &mut bool) -> Result<u64, Stop> {
        let started = Instant::now();
        let owner = &self.owner;
        let len = file.len;
        let mut read = |at, buf: &mut [u8]| {
            file.read(at, buf).map_err(|error| match error.kind() {
                std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof => {
                    Stop::Mismatch
                }
                _ => Stop::Source,
            })
        };
        let check = || {
            owner.effect()?;
            if started.elapsed() >= Duration::from_secs(180) {
                return Err(Stop::Timeout);
            }
            Ok(())
        };
        if owner.output.mode() != super::Mode::Direct {
            return Err(Stop::UnsupportedOutput);
        }
        let prepared = Prepared::inspect(
            &mut Input {
                len,
                read_at: &mut read,
                live: &check,
            },
            &owner.codecs,
        )?;
        check()?;
        owner
            .verified_file
            .set((prepared.format, prepared.frames))
            .map_err(|_| Stop::Protocol)?;
        let preparing = Instant::now();
        let deadline = || {
            owner.effect()?;
            if preparing.elapsed() >= Duration::from_secs(10) {
                return Err(Stop::Timeout);
            }
            Ok(())
        };
        let (mut output, mut flow) = Output::open(&owner.output, prepared.format, &deadline)?;
        let stopped = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            // Keep disk, source checks and all native decoder work off the
            // ALSA owner. Two queued blocks plus a partial block suffice.
            let (tx, rx) = std::sync::mpsc::sync_channel(2);
            let live = || {
                if stopped.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(Stop::User);
                }
                owner.effect()
            };
            let stopped = &stopped;
            let prepared = &prepared;
            let producer = std::thread::Builder::new()
                .name("audio-file-reader".into())
                .spawn_scoped(scope, move || {
                    let result = prepared.produce(
                        &mut Input {
                            len,
                            read_at: &mut read,
                            live: &live,
                        },
                        &owner.codecs,
                        |bytes| tx.send(Ok(bytes)).map_err(|_| Stop::User),
                    );
                    if let Err(reason) = result {
                        // Closing the consumer cancels a pending handoff.
                        if tx.send(Err(reason)).is_err()
                            && !stopped.load(std::sync::atomic::Ordering::Acquire)
                        {
                            return Err(Stop::Replaced);
                        }
                    }
                    result
                });
            let mut source = ReadAhead {
                rx,
                position: 0,
                block: None,
            };
            let result = (|| {
                if producer.is_err() {
                    return Err(Stop::Source);
                }
                deadline()?;
                self.announce(Body::Ready(super::Mode::Direct, prepared.format), true)?;
                let mut playing = false;
                let mut progress = Instant::now();
                loop {
                    owner.effect()?;
                    if progress.elapsed() >= Duration::from_secs(10) {
                        return Err(Stop::Timeout);
                    }
                    let previous = flow.retired;
                    source.fill(&mut flow, prepared.format, prepared.bytes())?;
                    let drained = output.tick(&mut flow, &|| owner.effect())?;
                    if flow.submitted != 0 && !playing {
                        self.host.phase(owner, Status::Playing)?;
                        playing = true;
                    }
                    if flow.retired > previous {
                        progress = Instant::now();
                        if playing {
                            owner.file_output.observe(
                                flow.retired / prepared.format.frame_bytes() as u64,
                                prepared.frames,
                            )?;
                        }
                    }
                    if drained {
                        let frames = flow.complete_frames()?;
                        if frames != prepared.frames {
                            return Err(Stop::Mismatch);
                        }
                        return Ok(frames);
                    }
                }
            })();
            owner.file_output.finish();
            if result.is_err() {
                stopped.store(true, std::sync::atomic::Ordering::Release);
            }
            drop(source);
            // Stop the endpoint before joining any blocked producer. The
            // enclosing scope keeps the private file alive until both settle.
            let closed = output.close();
            let decoded = producer
                .map_err(|_| Stop::Source)
                .and_then(|task| task.join().map_err(|_| Stop::Source)?);
            if closed.is_err() {
                tracing::error!(primary=?result.err(),decoder=?decoded.err(),"Original audio output release was not confirmed");
                *uncertain = true;
                return Err(Stop::OutputLost);
            }
            let frames = result?;
            decoded?;
            Ok(frames)
        })
    }
    fn play(&mut self, output: &mut Output, flow: &mut Flow) -> Result<u64, Stop> {
        self.announce(Body::Accept(flow.window() as u32), true)?;
        self.announce(Body::Ready(self.owner.output.mode(), flow.format), true)?;
        let mut last = Instant::now();
        let mut credit = 0;
        let mut playing = false;
        loop {
            self.owner.effect()?;
            if last.elapsed() >= Duration::from_secs(10) {
                return Err(Stop::Timeout);
            }
            // Bound the work between native progress calls, even on a busy inbox.
            for _ in 0..128 {
                let body = match self.input.try_recv() {
                    Ok(body) => body,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => return Err(Stop::Replaced),
                };
                self.owner.effect()?;
                match body {
                    Body::Data(offset, packet) => flow.push(offset, &packet)?,
                    Body::End(bytes, digest) => {
                        flow.end(bytes, digest)?;
                        self.announce(Body::Verified(bytes, digest), false)?;
                    }
                    _ => return Err(Stop::Protocol),
                }
                last = Instant::now();
            }
            let drained = output.tick(flow, &|| self.owner.effect())?;
            if flow.submitted > 0 && !playing {
                self.host.phase(&self.owner, Status::Playing)?;
                playing = true;
            }
            if flow.retired > credit
                && (drained || flow.retired - credit >= flow.window() as u64 / 4)
            {
                self.announce(Body::Credit(flow.retired), false)?;
                credit = flow.retired;
            }
            if drained {
                return flow.complete_frames();
            }
        }
    }
}

type Block = zeroize::Zeroizing<Vec<u8>>;
struct ReadAhead {
    rx: std::sync::mpsc::Receiver<Result<Block, Stop>>,
    block: Option<Block>,
    position: usize,
}
impl ReadAhead {
    fn fill(&mut self, flow: &mut Flow, format: Format, total: u64) -> Result<(), Stop> {
        let stride = format.frame_bytes();
        while flow.received < total {
            let free = flow.window() - (flow.received - flow.retired) as usize;
            if free < stride {
                break;
            }
            if self.block.is_none() {
                self.block = match self.rx.try_recv() {
                    Ok(item) => Some(item?),
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => return Err(Stop::Source),
                };
                self.position = 0;
            }
            let bytes = self.block.as_ref().ok_or(Stop::Source)?;
            let left = bytes.len() - self.position;
            if left == 0 || !left.is_multiple_of(stride) || left as u64 > total - flow.received {
                return Err(Stop::Mismatch);
            }
            let n = free.min(super::wire::MAX_PACKET).min(left);
            let n = n - n % stride;
            if n == 0 {
                return Err(Stop::UnsupportedOutput);
            }
            flow.push(flow.received, &bytes[self.position..self.position + n])?;
            self.position += n;
            if self.position == bytes.len() {
                self.block = None;
            }
        }
        if !flow.verified && flow.received == total {
            flow.seal_file(format, total)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod original_tests {
    use super::super::wave;
    use super::*;
    #[test]
    fn held_audio_preserves_packed_samples_across_partial_retirements() {
        let format = super::super::wire::Format {
            rate: 48000,
            channels: 2,
            encoding: super::super::wire::Encoding::S24,
            valid_bits: 24,
            mask: Some(3),
        };
        let wave = wave::Wave {
            format,
            offset: 68,
            bytes: 288000,
        };
        let expected = (0..wave.bytes).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let mut flow = Flow::new(super::super::Mode::Direct, format, 512).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        let mut source = ReadAhead {
            rx,
            position: 0,
            block: None,
        };
        let mut output = Vec::new();
        let mut at = 0;
        while !flow.verified || flow.available() != 0 {
            if at < expected.len() {
                let end = (at + 65_532).min(expected.len());
                if tx
                    .try_send(Ok(Block::new(expected[at..end].to_vec())))
                    .is_ok()
                {
                    at = end;
                }
            }
            source.fill(&mut flow, wave.format, wave.bytes).unwrap();
            assert!(
                flow.ready()
                    && flow.available() > 0
                    && flow.received - flow.retired <= flow.window() as u64
            );
            let n = flow.available().min(1031 * 6);
            let mut block = vec![0; n];
            flow.read_into(&mut block).unwrap();
            output.extend(block);
            assert!(flow.complete_frames().is_err());
            flow.retire(output.len() as u64).unwrap();
        }
        assert_eq!(flow.complete_frames(), Ok(48000));
        assert_eq!(output, expected);
        assert_eq!(flow.seal_file(wave.format, wave.bytes), Err(Stop::Mismatch));
    }
    #[test]
    fn file_read_failure_never_becomes_valid_early_end() {
        let format = super::super::flow::stereo();
        let wave = wave::Wave {
            format,
            offset: 4000,
            bytes: 96000,
        };
        let mut flow = Flow::new(super::super::Mode::Direct, format, 512).unwrap();
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        let mut source = ReadAhead {
            rx,
            position: 0,
            block: None,
        };
        source.fill(&mut flow, wave.format, wave.bytes).unwrap();
        assert_eq!(flow.received, 0);
        tx.send(Ok(Block::new(vec![0; 4000]))).unwrap();
        tx.send(Err(Stop::Mismatch)).unwrap();
        assert_eq!(
            source.fill(&mut flow, wave.format, wave.bytes),
            Err(Stop::Mismatch)
        );
        assert_eq!(flow.received, 4000);
        drop(tx);
        assert_eq!(
            source.fill(&mut flow, wave.format, wave.bytes),
            Err(Stop::Source)
        );
        assert!(!flow.verified);
        assert!(flow.seal_file(wave.format, wave.bytes).is_err());
        assert!(flow.complete_frames().is_err());
    }
}
