//! Optional connection-stage diagnostics. The record type cannot contain a peer name, address, code, message or payload.
use skybridge_ui::ConnectionPhase;
use std::{
    fs::File,
    hash::{BuildHasher, RandomState},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

struct Stage {
    at: u64,
    phase: ConnectionPhase,
    owner: Option<u64>,
}
impl Stage {
    fn write(&self, file: &mut impl Write) -> io::Result<()> {
        let state = match self.phase {
            ConnectionPhase::Discovering => "discovering",
            ConnectionPhase::Connecting => "connecting",
            ConnectionPhase::Handshaking => "handshaking",
            ConnectionPhase::Connected => "connected",
            ConnectionPhase::Disconnected => "disconnected",
            ConnectionPhase::Failed => "failed",
        };
        match self.owner {
            Some(token) => writeln!(file, "{} {token:016x} {state}", self.at),
            None => writeln!(file, "{} - {state}", self.at),
        }
    }
}
fn append(folder: &Path, event: &Stage) -> io::Result<()> {
    use std::fs::OpenOptions;
    const LIMIT: u64 = 256 * 1024;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(folder.join("network.lock"))?;
    lock.try_lock().map_err(io::Error::from)?;
    let path = folder.join("network.log");
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&path)?;
    if file.metadata()?.len() >= LIMIT {
        drop(file);
        std::fs::rename(&path, folder.join("network.previous.log"))?;
        file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        File::open(folder)?.sync_all()?;
    }
    event.write(&mut file)?;
    file.sync_data()
}
pub(super) struct NetworkLog {
    salt: RandomState,
    queue: Option<std::sync::mpsc::SyncSender<Stage>>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl NetworkLog {
    pub fn new() -> Self {
        Self {
            salt: RandomState::new(),
            queue: None,
            worker: None,
        }
    }
    pub fn record(&mut self, phase: ConnectionPhase, owner: Option<&str>) -> io::Result<()> {
        if self.queue.is_none() {
            let (sender, receiver) = std::sync::mpsc::sync_channel(64);
            let folder = skybridge_ui::AppSettings::config_dir()?.join("diagnostics");
            let worker=std::thread::Builder::new().name("connection-stage-log".into()).spawn(move||{
                for event in receiver{
                    if let Err(error)=append(&folder,&event){tracing::error!(kind=?error.kind(),"could not persist the connection stage");}
                }
            })?;
            self.queue = Some(sender);
            self.worker = Some(worker);
        }
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let event = Stage {
            at,
            phase,
            owner: owner.map(|id| self.salt.hash_one(id)),
        };
        self.queue
            .as_ref()
            .ok_or_else(|| io::Error::other("connection log unavailable"))?
            .try_send(event)
            .map_err(|_| io::Error::other("connection log queue unavailable"))
    }
}
impl Drop for NetworkLog {
    fn drop(&mut self) {
        self.queue.take();
        if let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            tracing::error!("connection log worker terminated unexpectedly");
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stage_log_has_only_time_per_process_owner_and_phase() {
        let event = Stage {
            at: 12,
            phase: ConnectionPhase::Disconnected,
            owner: Some(42),
        };
        let dir = tempfile::tempdir().unwrap();
        append(dir.path(), &event).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("network.log")).unwrap(),
            "12 000000000000002a disconnected\n"
        );
    }
}
