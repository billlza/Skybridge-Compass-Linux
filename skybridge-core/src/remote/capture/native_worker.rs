use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use tokio::sync::Notify;

use super::CaptureError;

#[derive(Debug)]
pub(super) enum NativeWorkerError {
    Failed(CaptureError),
    Panicked,
    TimedOut { timeout: Duration },
}

struct WorkerCompletion {
    result: Mutex<Option<Result<(), NativeWorkerError>>>,
    notify: Notify,
}

impl WorkerCompletion {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            notify: Notify::new(),
        }
    }

    fn result(&self) -> MutexGuard<'_, Option<Result<(), NativeWorkerError>>> {
        match self.result.lock() {
            Ok(result) => result,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn finish(&self, result: Result<(), NativeWorkerError>) {
        *self.result() = Some(result);
        self.notify.notify_one();
    }

    async fn wait(&self) -> Result<(), NativeWorkerError> {
        loop {
            let notified = self.notify.notified();
            if let Some(result) = self.result().take() {
                return result;
            }
            notified.await;
        }
    }
}

pub(super) struct NativeCaptureWorker {
    cancel: Arc<AtomicBool>,
    completion: Arc<WorkerCompletion>,
}

impl NativeCaptureWorker {
    pub(super) fn spawn<F>(name: &'static str, run: F) -> io::Result<Self>
    where
        F: FnOnce(Arc<AtomicBool>) -> Result<(), CaptureError> + Send + 'static,
    {
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel);
        let worker = thread::Builder::new()
            .name(name.to_string())
            .spawn(move || run(worker_cancel))
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("failed to spawn {name} native worker: {error}"),
                )
            })?;

        let completion = Arc::new(WorkerCompletion::new());
        let reaper_completion = Arc::clone(&completion);
        let reaper_name = format!("{name}-reaper");
        if let Err(error) = thread::Builder::new().name(reaper_name).spawn(move || {
            let result = match worker.join() {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(NativeWorkerError::Failed(error)),
                Err(_) => Err(NativeWorkerError::Panicked),
            };
            reaper_completion.finish(result);
        }) {
            cancel.store(true, Ordering::Release);
            return Err(io::Error::new(
                error.kind(),
                format!("failed to spawn {name} native worker reaper: {error}"),
            ));
        }

        Ok(Self { cancel, completion })
    }

    pub(super) fn request_cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub(super) async fn cancel_and_wait(self, timeout: Duration) -> Result<(), NativeWorkerError> {
        self.request_cancel();
        match tokio::time::timeout(timeout, self.completion.wait()).await {
            Ok(result) => result,
            Err(_) => Err(NativeWorkerError::TimedOut { timeout }),
        }
    }
}

impl Drop for NativeCaptureWorker {
    fn drop(&mut self) {
        self.request_cancel();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Instant;

    use super::*;

    #[test]
    fn hung_native_worker_times_out_without_blocking_runtime_drop() {
        const STOP_TIMEOUT: Duration = Duration::from_millis(25);
        const TEST_DEADLINE: Duration = Duration::from_secs(1);

        let release = Arc::new(AtomicBool::new(false));
        let worker_release = Arc::clone(&release);
        let (started_tx, started_rx) = mpsc::sync_channel(1);
        let (exited_tx, exited_rx) = mpsc::sync_channel(1);

        let worker = NativeCaptureWorker::spawn("hung-capture-test", move |_cancel| {
            let _ = started_tx.send(());
            while !worker_release.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(5));
            }
            let _ = exited_tx.send(());
            Ok(())
        })
        .expect("test worker should spawn");
        started_rx
            .recv_timeout(TEST_DEADLINE)
            .expect("test worker should start");

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("test runtime should build");
        let wait_started = Instant::now();
        let error = runtime
            .block_on(worker.cancel_and_wait(STOP_TIMEOUT))
            .expect_err("worker ignores cancellation and must time out");
        assert!(matches!(
            error,
            NativeWorkerError::TimedOut {
                timeout: STOP_TIMEOUT
            }
        ));
        assert!(wait_started.elapsed() < TEST_DEADLINE);

        let drop_started = Instant::now();
        drop(runtime);
        assert!(
            drop_started.elapsed() < TEST_DEADLINE,
            "Tokio runtime drop waited for a detached native worker"
        );

        release.store(true, Ordering::Release);
        exited_rx
            .recv_timeout(TEST_DEADLINE)
            .expect("detached test worker should be released");
    }

    #[test]
    fn completed_worker_failure_is_preserved() {
        let worker = NativeCaptureWorker::spawn("failed-capture-test", move |_cancel| {
            Err(CaptureError::X11("expected worker failure".to_string()))
        })
        .expect("test worker should spawn");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("test runtime should build");

        let error = runtime
            .block_on(worker.cancel_and_wait(Duration::from_secs(1)))
            .expect_err("worker failure must reach the async owner");
        match error {
            NativeWorkerError::Failed(CaptureError::X11(message)) => {
                assert_eq!(message, "expected worker failure");
            }
            other => panic!("unexpected worker result: {other:?}"),
        }
    }
}
