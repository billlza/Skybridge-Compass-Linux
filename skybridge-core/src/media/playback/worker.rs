//! One supervised task per approved audio offer. Positive replies are
//! revalidated at the MAIN writer. Closing the native owner precedes completion.
use super::{
    Output, PlaybackHost, Status,
    channel::Delivery,
    flow::Flow,
    host::Owner,
    membership::{self, Failure, Moment},
    wire::{Body, Stop},
};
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
        let started = Instant::now();
        let opening = Output::open(&self.owner.output, self.owner.format, &|| {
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
