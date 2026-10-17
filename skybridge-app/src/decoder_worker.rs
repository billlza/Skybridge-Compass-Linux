//! Native decoder threads remain owned by a reaper independently of async cancellation.

use std::io;
use std::sync::mpsc;
use std::thread;

pub(crate) type DecoderCompletion = tokio::sync::oneshot::Receiver<Result<(), String>>;

type DecoderJob = Box<dyn FnOnce() + Send + 'static>;

fn spawn_named(name: &str, job: DecoderJob) -> io::Result<thread::JoinHandle<()>> {
    thread::Builder::new().name(name.to_string()).spawn(job)
}

pub(crate) fn spawn_decoder_thread(
    name: &str,
    description: String,
    run: impl FnOnce() + Send + 'static,
) -> Result<DecoderCompletion, String> {
    spawn_with(name, description, Box::new(run), spawn_named, spawn_named)
}

fn spawn_with<ReaperSpawner, DecoderSpawner>(
    name: &str,
    description: String,
    run: DecoderJob,
    spawn_reaper: ReaperSpawner,
    spawn_decoder: DecoderSpawner,
) -> Result<DecoderCompletion, String>
where
    ReaperSpawner: FnOnce(&str, DecoderJob) -> io::Result<thread::JoinHandle<()>>,
    DecoderSpawner: FnOnce(&str, DecoderJob) -> io::Result<thread::JoinHandle<()>> + Send + 'static,
{
    let (startup_tx, startup_rx) = mpsc::sync_channel(1);
    let (completion_tx, completion_rx) = tokio::sync::oneshot::channel();
    let decoder_name = name.to_string();
    let decoder_description = description.clone();

    // Start the reaper before creating a decoder. A failed thread spawn drops its
    // closure, so moving an already-running decoder's JoinHandle into that closure
    // would lose its owner on the very failure path that needs it most.
    let reaper = spawn_reaper(
        "skybridge-rd-reaper",
        Box::new(move || match spawn_decoder(&decoder_name, run) {
            Ok(decoder) => {
                let _ = startup_tx.send(Ok(()));
                let result = decoder
                    .join()
                    .map_err(|_| format!("{decoder_description} panicked"));
                let _ = completion_tx.send(result);
            }
            Err(error) => {
                let _ = startup_tx.send(Err(format!(
                    "{decoder_description} could not start: {error}"
                )));
            }
        }),
    )
    .map_err(|error| format!("{description} reaper could not start: {error}"))?;

    let primary = match startup_rx.recv() {
        Ok(Ok(())) => {
            // The reaper now owns the native JoinHandle and reports the actual join
            // through completion_rx, even if its async observer is cancelled.
            drop(reaper);
            return Ok(completion_rx);
        }
        Ok(Err(error)) => error,
        Err(error) => format!("{description} startup observer closed: {error}"),
    };
    // No native decoder exists on a failed startup. Join the finite startup
    // reaper before returning its error rather than detaching it.
    match reaper.join() {
        Ok(()) => Err(primary),
        Err(_) => Err(format!("{primary}; {description} startup reaper panicked")),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    struct DropCounter(Arc<AtomicUsize>);

    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn fail_spawn(_name: &str, _job: DecoderJob) -> io::Result<thread::JoinHandle<()>> {
        Err(io::Error::other("injected thread creation failure"))
    }

    #[test]
    fn failed_reaper_start_never_creates_a_decoder_and_releases_its_inputs() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let input = DropCounter(Arc::clone(&dropped));
        let worker_started = Arc::clone(&started);
        let error = spawn_with(
            "decoder-start-test",
            "test decoder".to_string(),
            Box::new(move || {
                worker_started.fetch_add(1, Ordering::SeqCst);
                drop(input);
            }),
            fail_spawn,
            spawn_named,
        )
        .expect_err("reaper creation must fail explicitly");
        assert!(error.contains("reaper could not start: injected thread creation failure"));
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(started.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn failed_decoder_start_joins_its_reaper_before_returning_the_error() {
        const DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);
        let dropped = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let input = DropCounter(Arc::clone(&dropped));
        let worker_started = Arc::clone(&started);
        let (reaper_done_tx, reaper_done_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let owner = thread::spawn(move || {
            let result = spawn_with(
                "decoder-start-test",
                "test decoder".to_string(),
                Box::new(move || {
                    worker_started.fetch_add(1, Ordering::SeqCst);
                    drop(input);
                }),
                move |name: &str, job: DecoderJob| {
                    spawn_named(
                        name,
                        Box::new(move || {
                            job();
                            reaper_done_tx.send(()).expect("startup observer");
                            let _ = release_rx.recv();
                        }),
                    )
                },
                fail_spawn,
            );
            result_tx.send(result).expect("test owner");
        });
        reaper_done_rx
            .recv_timeout(DEADLINE)
            .expect("reaper reached its exit barrier");
        assert!(matches!(
            result_rx.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        release_tx.send(()).expect("release the startup reaper");
        let error = result_rx
            .recv_timeout(DEADLINE)
            .expect("startup result after actual reaper join")
            .expect_err("decoder creation must fail explicitly");
        owner.join().expect("startup owner must exit");
        assert_eq!(
            error,
            "test decoder could not start: injected thread creation failure"
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(started.load(Ordering::SeqCst), 0);
    }
}
