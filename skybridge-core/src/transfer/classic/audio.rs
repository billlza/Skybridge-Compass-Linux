//! Private original-audio handoff on the already admitted classic carrier.
//! One playback grant, no general destination, overwrite or resume permission.
use super::{
    Carrier, FileTransferEngine, Session, TransferKeyStore,
    wire::{self, Error, Key, Metadata, Result},
};
use crate::transfer::{InboundTransferSpec, LocalFilePolicy, SleepLease, inbound};
use parking_lot::{Mutex, RwLock};
use sha2::{Digest, Sha256};
use skybridge_desktop_usb::UsbStream;
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::Path,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) const MAX_BYTES: u64 = wire::MAX_FILE;
const BLOCK: usize = 65536;

struct Policy {
    engine: Arc<FileTransferEngine>,
    local: LocalFilePolicy,
}
#[derive(Default)]
pub(crate) struct Registry {
    policy: RwLock<Option<Arc<Policy>>>,
    owner: Mutex<Weak<Request>>,
}
impl TransferKeyStore {
    /// Permit private files for a separately enabled, one-shot playback owner.
    /// Does not enable delivery to a folder or start a listener on its own.
    pub fn configure_audio_files(
        &self,
        settings: Option<(Arc<FileTransferEngine>, LocalFilePolicy)>,
    ) {
        let mut policy = self.audio.policy.write();
        if let (Some(old), Some((engine, local))) = (policy.as_ref(), &settings)
            && Arc::ptr_eq(&old.engine, engine)
            && old.local == *local
        {
            return;
        }
        *policy = settings.map(|(engine, local)| Arc::new(Policy { engine, local }));
    }
}
impl Registry {
    pub(super) fn pending(&self, id: &str) -> Option<Arc<Request>> {
        let transfer = Uuid::parse_str(id).ok()?;
        self.owner
            .lock()
            .upgrade()
            .filter(|grant| grant.transfer == transfer)
    }
}

#[derive(Clone)]
pub(crate) struct Endpoint {
    store: Arc<TransferKeyStore>,
    connection: String,
    usb: bool,
    pub(crate) receives_progress: bool,
}
impl Endpoint {
    pub(crate) fn new(
        store: &Arc<TransferKeyStore>,
        connection: &str,
        carrier: &Carrier,
        caps: &[String],
    ) -> Option<Self> {
        let usb = match carrier {
            Carrier::Network(_) => false,
            Carrier::Usb(link) => {
                if !link.has_file_ports()
                    || !caps.iter().any(|s| s == "audio_file_usb_return_send_v1")
                    || !caps.iter().any(|s| s == "classic_approval_v1")
                {
                    return None;
                }
                true
            }
        };
        Some(Self {
            store: store.clone(),
            connection: connection.to_owned(),
            usb,
            receives_progress: caps
                .iter()
                .any(|v| v == "audio_file_output_progress_receive_v1"),
        })
    }
    pub(crate) fn usb(&self) -> bool {
        self.usb
    }
    pub(crate) fn enabled(&self) -> bool {
        self.store.audio.policy.read().is_some()
    }
    pub(crate) fn request(
        &self,
        peer: &str,
        transcript: &[u8],
        transfer: Uuid,
        len: u64,
        digest: [u8; 32],
    ) -> Option<Arc<Request>> {
        if transfer.is_nil() || !(1..=MAX_BYTES).contains(&len) {
            return None;
        }
        let policy = self.store.audio.policy.read().clone()?;
        let session = self
            .store
            .classic_session(peer, None, Some(&self.connection))?;
        if session.route.transcript != transcript
            || matches!(session.route.carrier, Carrier::Usb(_)) != self.usb
            || session.route.peer.device_id != peer
            || session.authorize().is_err()
            || len > policy.engine.inbound_governor().limits().max_file_size
        {
            return None;
        }
        Some(Arc::new(Request {
            endpoint: self.clone(),
            policy,
            session,
            transfer,
            len,
            digest,
            waiting: Mutex::new(None),
        }))
    }
}

struct Incoming {
    stream: UsbStream,
    file: Metadata,
    key: Key,
}
pub(crate) struct Request {
    endpoint: Endpoint,
    policy: Arc<Policy>,
    session: Session,
    transfer: Uuid,
    pub len: u64,
    pub digest: [u8; 32],
    waiting: Mutex<Option<oneshot::Sender<Incoming>>>,
}
impl Request {
    pub(crate) fn usb(&self) -> bool {
        self.endpoint.usb
    }
    pub(crate) fn current(&self) -> bool {
        self.session.authorize().is_ok()
            && self
                .endpoint
                .store
                .audio
                .policy
                .read()
                .as_ref()
                .is_some_and(|p| Arc::ptr_eq(p, &self.policy))
    }
    fn authorize(&self) -> Result<()> {
        if self.current() {
            Ok(())
        } else {
            Err(Error::Revoked)
        }
    }
    fn authenticate(&self, file: &Metadata) -> Result<Key> {
        self.authorize()?;
        if file.transfer_id.len() != 36
            || Uuid::parse_str(&file.transfer_id).ok() != Some(self.transfer)
            || file.sender_device_id != self.session.route.peer.device_id
            || file.file_size != self.len
            || file.file_hash != hex::encode(self.digest)
            || (self.usb() && file.approval_protocol.as_deref() != Some(wire::APPROVAL_PROTOCOL))
        {
            return Err(Error::Invalid("private file binding"));
        }
        // UUID equality alone cannot authenticate an offer. Preserve the
        // original spelling when deriving the classic transfer key.
        let key = self.session.key(&file.transfer_id)?;
        file.verify(&key)?;
        InboundTransferSpec::classic(
            file.transfer_id.clone(),
            &file.file_name,
            file.file_size,
            file.chunk_size,
            file.file_hash.clone(),
            self.policy.engine.inbound_governor().limits(),
        )?;
        Ok(key)
    }
    pub(super) fn deliver(
        &self,
        connection: &str,
        stream: TcpStream,
        file: Metadata,
    ) -> Result<()> {
        if self.usb() || self.endpoint.connection != connection {
            return Err(Error::Revoked);
        }
        let key = self.authenticate(&file)?;
        self.waiting
            .lock()
            .take()
            .ok_or(Error::Revoked)?
            .send(Incoming {
                stream: Box::new(stream),
                file,
                key,
            })
            .map_err(|_| Error::Revoked)
    }
    /// Called only after fresh account evidence and the one-stream decision,
    /// before issuing zero credit to the file sender.
    pub(crate) fn register(self: &Arc<Self>) -> io::Result<Ticket> {
        self.authorize().map_err(as_io)?;
        let mut current = self.endpoint.store.audio.owner.lock();
        if current.upgrade().is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let capacity = self
            .policy
            .engine
            .inbound_governor()
            .try_reserve(self.len)?;
        let channel = if self.usb() {
            None
        } else {
            let (tx, rx) = oneshot::channel();
            *self.waiting.lock() = Some(tx);
            Some(rx)
        };
        *current = Arc::downgrade(self);
        Ok(Ticket {
            request: self.clone(),
            channel,
            capacity,
        })
    }
}

fn as_io(error: Error) -> io::Error {
    let kind = match &error {
        Error::Invalid(_) => io::ErrorKind::InvalidData,
        Error::Io(e) | Error::Interrupted(e) => e.kind(),
        Error::Revoked => io::ErrorKind::PermissionDenied,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

pub(crate) struct Ticket {
    request: Arc<Request>,
    channel: Option<oneshot::Receiver<Incoming>>,
    capacity: inbound::InboundReservation,
}

// tempfile 3.27 creates Linux O_TMPFILE descriptors with the default creation
// mode. Set the private mode at open, without changing the process-wide umask.
// O_EXCL also prevents linking the anonymous file into a directory later.
fn private_staging_file(directory: &Path) -> io::Result<File> {
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_TMPFILE | libc::O_EXCL)
        .open(directory)
    {
        Ok(file) => file,
        // Filesystems without O_TMPFILE use an empty private file, removed
        // before granting approval and before any payload can be written.
        Err(error)
            if matches!(
                error.raw_os_error(),
                Some(libc::EOPNOTSUPP | libc::EISDIR | libc::ENOENT)
            ) =>
        {
            unlinked_staging_file(directory)?
        }
        Err(error) => return Err(error),
    };
    let info = file.metadata()?;
    if !info.is_file() || info.nlink() != 0 || info.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no private staging descriptor",
        ));
    }
    Ok(file)
}

fn unlinked_staging_file(directory: &Path) -> io::Result<File> {
    let (file, name) = tempfile::NamedTempFile::new_in(directory)?.into_parts();
    name.close()?;
    Ok(file)
}

impl Ticket {
    pub(crate) async fn receive(
        self,
        port: Option<u16>,
        live: impl Fn() -> bool,
    ) -> io::Result<Artifact> {
        self.receive_inner(port, live).await.map_err(as_io)
    }
    async fn receive_inner(self, port: Option<u16>, live: impl Fn() -> bool) -> Result<Artifact> {
        let request = &self.request;
        let check = || {
            if !live() {
                return Err(Error::Revoked);
            }
            request.authorize()
        };
        check()?;
        let Incoming {
            mut stream,
            file,
            key,
        } = match (&request.session.route.carrier, self.channel, port) {
            (Carrier::Network(_), Some(rx), None) => {
                tokio::time::timeout(Duration::from_secs(60), rx)
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
                    .map_err(|_| Error::Revoked)?
            }
            (Carrier::Usb(link), None, Some(port)) if port != 0 && link.has_file_ports() => {
                let mut stream = link.file(port).await?;
                check()?;
                let file: Metadata = wire::expect(&mut stream, wire::METADATA, 5).await?;
                let key = request.authenticate(&file)?;
                Incoming { stream, file, key }
            }
            _ => return Err(Error::Invalid("wrong audio carrier")),
        };
        check()?;
        let _awake = SleepLease::acquire(request.policy.local.keep_awake).await?;
        check()?;
        let held = tokio::task::spawn_blocking(|| private_staging_file(&std::env::temp_dir()))
            .await
            .map_err(io::Error::other)??;
        let mut target = tokio::fs::File::from_std(held);
        check()?;
        if file.approval_protocol.is_some() {
            wire::write(
                &mut stream,
                wire::APPROVAL,
                &wire::Approval::new(&file, None, &key)?,
            )
            .await?;
        }
        let mut written = 0;
        let mut hash = Sha256::new();
        while written < file.file_size {
            check()?;
            let part: wire::Chunk =
                wire::expect(&mut stream, wire::CHUNK, wire::FRAME_SECS).await?;
            let clear = part.open(&file, written, &key)?;
            check()?;
            target.write_all(&clear).await?;
            hash.update(&clear);
            written += clear.len() as u64;
        }
        let (kind, tail) = wire::read(&mut stream, wire::FRAME_SECS).await?;
        if kind != wire::COMPLETE
            || !tail.is_empty()
            || written != request.len
            || hash.finalize()[..] != request.digest
        {
            return Err(Error::Invalid("incomplete or changed audio file"));
        }
        target.flush().await?;
        target.sync_all().await?;
        check()?;
        if let Some(scan) = request.policy.local.scan {
            scan.inspect(&mut target, written).await?;
        }
        check()?;
        let verified =
            Artifact::verify(target, written, request.digest, self.capacity, &check).await?;
        check()?;
        wire::write(
            &mut stream,
            wire::RECEIPT,
            &wire::Receipt::new(&file, written, None, &key)?,
        )
        .await?;
        tokio::time::timeout(Duration::from_secs(5), stream.shutdown())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        check()?;
        Ok(verified)
    }
}

/// The decoder only reads committed bytes from the original unnamed descriptor.
/// The cache holds at most one block of verified source bytes.
pub(crate) struct Artifact {
    file: File,
    pub len: u64,
    blocks: Vec<[u8; 32]>,
    cache: Zeroizing<Vec<u8>>,
    index: Option<usize>,
    _capacity: inbound::InboundReservation,
}
impl Artifact {
    async fn verify(
        mut target: tokio::fs::File,
        len: u64,
        expected: [u8; 32],
        capacity: inbound::InboundReservation,
        check: &impl Fn() -> Result<()>,
    ) -> Result<Self> {
        if target.metadata().await?.len() != len {
            return Err(Error::Invalid("changed private audio length"));
        }
        target.rewind().await?;
        let mut hash = Sha256::new();
        let mut blocks = Vec::with_capacity(len.div_ceil(BLOCK as u64) as usize);
        let mut buf = Zeroizing::new(vec![0; BLOCK]);
        let mut left = len;
        while left > 0 {
            check()?;
            let n = left.min(BLOCK as u64) as usize;
            target.read_exact(&mut buf[..n]).await?;
            hash.update(&buf[..n]);
            blocks.push(Sha256::digest(&buf[..n]).into());
            left -= n as u64;
        }
        if hash.finalize()[..] != expected || target.metadata().await?.len() != len {
            return Err(Error::Invalid("private audio readback mismatch"));
        }
        Ok(Self {
            file: target.into_std().await,
            len,
            blocks,
            cache: buf,
            index: None,
            _capacity: capacity,
        })
    }

    pub(crate) fn read(&mut self, mut offset: u64, mut out: &mut [u8]) -> io::Result<()> {
        if out.len() > BLOCK
            || offset
                .checked_add(out.len() as u64)
                .is_none_or(|end| end > self.len)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        while !out.is_empty() {
            let i = (offset / BLOCK as u64) as usize;
            let start = i as u64 * BLOCK as u64;
            let length = (self.len - start).min(BLOCK as u64) as usize;
            if self.index != Some(i) {
                self.index = None;
                self.file.read_exact_at(&mut self.cache[..length], start)?;
                if self.file.metadata()?.len() != self.len
                    || Sha256::digest(&self.cache[..length])[..] != self.blocks[i]
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.index = Some(i);
            }
            let at = (offset - start) as usize;
            let n = out.len().min(length - at);
            out[..n].copy_from_slice(&self.cache[at..at + n]);
            out = &mut out[n..];
            offset += n as u64;
        }
        Ok(())
    }
    pub(crate) fn close(self) -> io::Result<()> {
        nix::unistd::close(self.file).map_err(Into::into)
    }
}

#[cfg(test)]
pub(crate) async fn offer_test_original(
    port: u16,
    sender: &str,
    keys: &crate::p2p::SessionKeys,
    id: Uuid,
    bytes: &[u8],
    approved: bool,
) {
    let id = id.to_string().to_uppercase();
    let key = Key::derive(
        keys.app_secure_send_key(),
        keys.app_secure_receive_key(),
        &id,
    )
    .unwrap();
    let mut file = Metadata {
        transfer_id: id,
        file_name: "exact.wav".into(),
        file_size: bytes.len() as u64,
        file_hash: hex::encode(Sha256::digest(bytes)),
        chunk_size: 65536,
        security_version: 2,
        metadata_auth_tag: String::new(),
        compression: None,
        sender_device_id: sender.into(),
        sender_device_name: None,
        sender_platform: Some("iOS".into()),
        sender_os_version: None,
        sender_model_name: None,
        sender_chip: None,
        approval_protocol: Some(wire::APPROVAL_PROTOCOL.into()),
    };
    file.sign(&key).unwrap();
    let open = || TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port));
    let mut channel = open().await.unwrap();
    if !approved {
        wire::write(&mut channel, wire::METADATA, &file)
            .await
            .unwrap();
        assert_eq!(channel.read(&mut [0]).await.unwrap(), 0);
        return;
    }
    // Bad metadata and a general resume request cannot consume the slot.
    let mut other = open().await.unwrap();
    let resume = wire::Resume::new(&file, file.file_size.min(65536), &key).unwrap();
    wire::write(&mut other, wire::RESUME, &resume)
        .await
        .unwrap();
    assert_eq!(other.read(&mut [0]).await.unwrap(), 0);
    let mut wrong = open().await.unwrap();
    let mut mismatch = file.clone();
    mismatch.file_hash = hex::encode([0u8; 32]);
    mismatch.sign(&key).unwrap();
    wire::write(&mut wrong, wire::METADATA, &mismatch)
        .await
        .unwrap();
    assert_eq!(wrong.read(&mut [0]).await.unwrap(), 0);
    wire::write(&mut channel, wire::METADATA, &file)
        .await
        .unwrap();
    let permission: wire::Approval = wire::expect(&mut channel, wire::APPROVAL, 3).await.unwrap();
    permission.verify(&file, &key).unwrap();
    let mut again = open().await.unwrap();
    wire::write(&mut again, wire::METADATA, &file)
        .await
        .unwrap();
    assert_eq!(again.read(&mut [0]).await.unwrap(), 0);
    for (i, part) in bytes.chunks(file.chunk_size).enumerate() {
        wire::write(
            &mut channel,
            wire::CHUNK,
            &wire::Chunk::seal(i as u64, part, &key).unwrap(),
        )
        .await
        .unwrap();
    }
    wire::write(&mut channel, wire::COMPLETE, &())
        .await
        .unwrap();
    let receipt: wire::Receipt = wire::expect(&mut channel, wire::RECEIPT, 5).await.unwrap();
    receipt.verify(&file, &key).unwrap();
    assert_eq!(channel.read(&mut [0]).await.unwrap(), 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_staging_has_no_live_path_or_shared_access_before_the_first_byte() {
        let dir = tempfile::tempdir().unwrap();
        for create in [private_staging_file, unlinked_staging_file] {
            let file = create(dir.path()).unwrap();
            let info = file.metadata().unwrap();
            assert!(info.is_file());
            assert_eq!(info.nlink(), 0);
            assert_eq!(info.mode() & 0o077, 0);
            assert_eq!(info.len(), 0);
            assert!(dir.path().read_dir().unwrap().next().is_none());
            file.write_all_at(b"sample", 0).unwrap();
            let mut read = [0; 6];
            file.read_exact_at(&mut read, 0).unwrap();
            assert_eq!(&read, b"sample");
        }
        let invalid = dir.path().join("missing");
        assert_eq!(
            private_staging_file(&invalid).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[tokio::test]
    async fn checked_descriptor_survives_block_edges_but_rejects_changes() {
        let bytes = (0..(BLOCK * 3 + 3))
            .map(|n| (n % 251) as u8)
            .collect::<Vec<_>>();
        let len = bytes.len() as u64;
        let reservation = crate::transfer::InboundTransferGovernor::default()
            .try_reserve(len)
            .unwrap();
        let mut file =
            tokio::fs::File::from_std(private_staging_file(&std::env::temp_dir()).unwrap());
        file.write_all(&bytes).await.unwrap();
        file.flush().await.unwrap();
        let other = file.try_clone().await.unwrap().into_std().await;
        let mut reader = Artifact::verify(
            file,
            len,
            Sha256::digest(&bytes).into(),
            reservation,
            &|| Ok(()),
        )
        .await
        .unwrap();
        let mut out = [0; 32];
        reader.read((BLOCK - 9) as u64, &mut out).unwrap();
        assert_eq!(&out, &bytes[BLOCK - 9..BLOCK + 23]);
        reader.read(len - 32, &mut out).unwrap();
        assert_eq!(&out, &bytes[bytes.len() - 32..]);
        assert!(reader.read(len - 31, &mut out).is_err());
        assert!(reader.read(u64::MAX, &mut out).is_err());
        assert!(reader.read(0, &mut vec![0; BLOCK + 1]).is_err());
        other.write_all_at(&[99], 0).unwrap();
        assert_eq!(
            reader.read(0, &mut out).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        drop(other);
        reader.close().unwrap();
    }
}
