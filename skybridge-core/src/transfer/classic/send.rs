use super::{
    ClassicTarget, Session,
    wire::{self, Error, Metadata, Result},
};
use crate::transfer::{FileTransferEngine, PreparedOutgoingFile, SleepLease, TransferKeyStore};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;

/// Owned by a pending selection. No keys or sockets are persisted by the draft.
#[derive(Default)]
pub struct ClassicAttempt {
    file: Option<Metadata>,
    peer: Option<(String, String)>,
    offered: u64,
    accepted: Option<u64>,
    resumable: bool,
}

impl ClassicAttempt {
    /// The only safe basis for manual continuation. A lost final receipt does not qualify.
    pub fn can_continue(&self) -> bool {
        self.resumable && self.offered > 0
    }

    /// The original transfer identifier, used when retiring a paused selection.
    pub fn id(&self) -> Option<&str> {
        self.file.as_ref().map(|m| m.transfer_id.as_str())
    }

    /// Number of bytes offered, which can exceed the peer's retained prefix.
    pub fn offered(&self) -> u64 {
        self.offered
    }

    fn check_source(&self, file: &Metadata, source: &PreparedOutgoingFile) -> Result<()> {
        let metadata = source.metadata();
        if metadata.name != file.file_name
            || metadata.size != file.file_size
            || metadata.hash.as_ref() != Some(&file.file_hash)
        {
            return Err(Error::Invalid(
                "choose the original unchanged file to continue",
            ));
        }
        Ok(())
    }
}

/// User intent and cancellation for one selected file.
pub struct ClassicSend {
    /// Original local path chosen in the draft.
    pub path: PathBuf,
    /// Cancellation discards continuation authority.
    pub cancelled: watch::Receiver<bool>,
    /// A pause takes effect only at a fully transmitted chunk boundary.
    pub pause: Arc<AtomicBool>,
    /// Set before the completion frame, cleared only by a verified decision.
    pub completion_attempted: Arc<AtomicBool>,
}

/// Data confirmed by the receiver's authenticated, full-file receipt.
pub struct Delivery {
    /// Exact ID shared with the receiver.
    pub transfer_id: String,
    /// Original file name.
    pub name: String,
    /// File size confirmed by the receiver.
    pub bytes: u64,
    /// Verified SHA-256 of the full file.
    pub sha256: String,
    /// Last authenticated resume offset, if any.
    pub accepted_offset: Option<u64>,
}

impl TransferKeyStore {
    /// Send over the selected authenticated route, with bounded transport-only retries.
    pub async fn send_classic(
        &self,
        target: &ClassicTarget,
        mut request: ClassicSend,
        attempt: &mut ClassicAttempt,
        engine: &FileTransferEngine,
    ) -> std::result::Result<Delivery, String> {
        let session = self
            .classic_session(&target.device_id, Some(target.generation), None)
            .filter(|s| s.route.target(target.generation) == *target)
            .ok_or("the selected file connection is no longer current")?;
        let mut live = session.live.clone();
        let mut registered = false;
        let mut cancel = request.cancelled.clone();
        if *cancel.borrow() {
            return Err("transfer cancelled".into());
        }
        let outcome = tokio::select! {
            biased;
            _=cancel.changed()=>Err(Error::State("transfer cancelled".into())),
            _=live.changed()=>Err(Error::Revoked),
            outcome=tokio::time::timeout(Duration::from_secs(3600),
                session.send(&mut request,attempt,engine,&mut registered))=>
                outcome.unwrap_or_else(|_|Err(Error::State("transfer deadline expired".into()))),
        };
        if let Err(error) = &outcome
            && registered
        {
            attempt.resumable = target.resume
                && attempt.offered > 0
                && !request.completion_attempted.load(Ordering::Acquire)
                && (matches!(error, Error::Paused(_) | Error::Interrupted(_))
                    || (matches!(error, Error::Revoked) && session.interrupted()));
            let id = attempt.id().ok_or("no prepared file")?;
            let status = if attempt.resumable {
                engine.pause_transfer(id).await
            } else {
                engine.fail_transfer(id, error.to_string()).await
            };
            if let Err(failure) = status {
                return Err(format!("{error}. Transfer status failed: {failure}"));
            }
        }
        outcome.map_err(|e| e.to_string())
    }
}

impl Session {
    async fn send(
        &self,
        request: &mut ClassicSend,
        attempt: &mut ClassicAttempt,
        engine: &FileTransferEngine,
        registered: &mut bool,
    ) -> Result<Delivery> {
        let options = engine.config();
        let _sleep = SleepLease::acquire(options.local_policy.keep_awake).await?;
        let owner = (
            self.route.peer.device_id.clone(),
            self.route.peer.public_key_fingerprint.clone(),
        );
        if attempt.file.is_some()
            && (!attempt.can_continue()
                || !self.route.resume
                || attempt.peer.as_ref() != Some(&owner))
        {
            return Err(Error::Invalid(
                "use the original device and a resume-capable connection",
            ));
        }
        let source = PreparedOutgoingFile::open(&request.path).await?;
        let original = source.metadata();
        let continuing = attempt.can_continue();
        let mut file = if let Some(file) = attempt.file.as_ref() {
            attempt.check_source(file, &source)?;
            if file.sender_device_id != self.route.local_id {
                return Err(Error::Revoked);
            }
            file.clone()
        } else {
            Metadata {
                transfer_id: uuid::Uuid::new_v4().to_string(),
                file_name: original.name.clone(),
                file_size: original.size,
                file_hash: original
                    .hash
                    .clone()
                    .ok_or(Error::Invalid("source SHA-256 missing"))?,
                chunk_size: options.chunk_size,
                security_version: 2,
                metadata_auth_tag: String::new(),
                compression: None,
                sender_device_id: self.route.local_id.clone(),
                sender_device_name: None,
                sender_platform: Some("Ubuntu".into()),
                sender_os_version: crate::p2p::local_ubuntu_version_id(),
                sender_model_name: None,
                sender_chip: None,
                approval_protocol: self.route.approval.then(|| wire::APPROVAL_PROTOCOL.into()),
            }
        };
        let key = self.key(&file.transfer_id)?;
        file.sign(&key)?;
        engine
            .register_selected_send(
                file.transfer_id.clone(),
                request.path.clone(),
                original.clone(),
                owner.0.clone(),
                continuing,
            )
            .await
            .map_err(Error::State)?;
        *registered = true;
        attempt.file = Some(file.clone());
        attempt.peer = Some(owner);
        attempt.resumable = false;
        let mut source = Some(source);
        let mut retries = 0;
        loop {
            self.authorize()?;
            let prepared = match source.take() {
                Some(value) => value,
                None => {
                    let value = PreparedOutgoingFile::open(&request.path).await?;
                    attempt.check_source(&file, &value)?;
                    value
                }
            };
            let result = self
                .send_once(prepared, &file, request, attempt, engine, &key)
                .await;
            match result {
                Ok(()) => break,
                Err(Error::Interrupted(_))
                    if options.resume_enabled
                        && self.route.resume
                        && retries < options.classic_retries
                        && retries < 10
                        && attempt.offered > 0
                        && attempt.offered < file.file_size
                        && !request.completion_attempted.load(Ordering::Acquire)
                        && !request.pause.load(Ordering::Acquire) =>
                {
                    tracing::info!(
                        retry = retries + 1,
                        bytes = attempt.offered,
                        "reconnecting interrupted classic stream"
                    );
                    tokio::time::sleep(Duration::from_millis(500 << retries.min(3))).await;
                    retries += 1;
                }
                Err(e) => return Err(e),
            }
        }
        engine
            .record_outbound_receipt(&file.transfer_id, file.file_size, true)
            .await
            .map_err(Error::State)?;
        Ok(Delivery {
            transfer_id: file.transfer_id,
            name: file.file_name,
            bytes: file.file_size,
            sha256: file.file_hash,
            accepted_offset: attempt.accepted,
        })
    }

    async fn send_once(
        &self,
        mut source: PreparedOutgoingFile,
        file: &Metadata,
        request: &ClassicSend,
        attempt: &mut ClassicAttempt,
        engine: &FileTransferEngine,
        key: &wire::Key,
    ) -> Result<()> {
        let port = self.route.port.ok_or(Error::Revoked)?;
        let mut stream =
            tokio::time::timeout(Duration::from_secs(10), self.route.carrier.open(port))
                .await
                .map_err(|_| Error::Interrupted(std::io::ErrorKind::TimedOut.into()))?
                .map_err(wire::network_error)?;
        self.authorize()?;
        if attempt.offered > 0 {
            let resume = wire::Resume::new(file, attempt.offered, key)?;
            wire::write(&mut stream, wire::RESUME, &resume).await?;
            let ack: wire::Ack = wire::expect(&mut stream, wire::ACK, 15).await?;
            let accepted = ack.verify(file, attempt.offered, key)?;
            self.authorize()?;
            attempt.accepted = Some(accepted);
            attempt.offered = accepted;
            // Consume and hash the prefix from the same opened descriptor.
            let mut cursor = 0;
            while cursor < accepted {
                cursor += source.read_chunk(file.chunk_size).await?.len() as u64;
            }
            if cursor != accepted {
                return Err(Error::Invalid("source offset mismatch"));
            }
        } else {
            wire::write(&mut stream, wire::METADATA, file).await?;
            if file.approval_protocol.is_some() {
                let decision: wire::Approval =
                    wire::expect(&mut stream, wire::APPROVAL, 90).await?;
                decision.verify(file, key)?;
            }
        }
        // This is a full-duplex connection. A successful write does not
        // establish that the peer can still return a decision. Observe EOF
        // and signed refusals throughout pacing, source reads and writes.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut reader, mut writer) = tokio::io::split(stream);
        let upload = async {
            while attempt.offered < file.file_size {
                if attempt.offered > 0 && self.route.resume && request.pause.load(Ordering::Acquire)
                {
                    // A pending denial still has a bounded opportunity to
                    // arrive before orderly EOF. Only ResumeAck proves a prefix.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    tokio::time::timeout(Duration::from_secs(5), writer.shutdown())
                        .await
                        .map_err(|_| Error::Interrupted(std::io::ErrorKind::TimedOut.into()))?
                        .map_err(wire::network_error)?;
                    self.authorize()?;
                    return Err(Error::Paused(attempt.offered));
                }
                let clear = source.read_chunk(file.chunk_size).await?;
                let count =
                    u32::try_from(clear.len()).map_err(|_| Error::Invalid("file chunk size"))?;
                engine.pace_outbound_chunk(count).await;
                self.authorize()?;
                let chunk =
                    wire::Chunk::seal(attempt.offered / file.chunk_size as u64, &clear, key)?;
                wire::write(&mut writer, wire::CHUNK, &chunk).await?;
                attempt.offered += u64::from(count);
                engine
                    .report_classic_bytes(&file.transfer_id, attempt.offered)
                    .await
                    .map_err(Error::State)?;
            }
            source.finish().await?;
            Ok::<(), Error>(())
        };
        tokio::select! {
            biased;
            first = reader.read_u8() => {
                let first = first.map_err(wire::network_error)?;
                return premature_receipt(first, &mut reader, file, key).await;
            }
            sent = upload => sent?,
        }
        self.authorize()?;
        request.completion_attempted.store(true, Ordering::Release);
        wire::write(&mut writer, wire::COMPLETE, &()).await?;
        let receipt: wire::Receipt = wire::expect(&mut reader, wire::RECEIPT, 120).await?;
        let verified = receipt.verify(file, key);
        self.authorize()?;
        if matches!(verified, Err(Error::Declined(_))) {
            request.completion_attempted.store(false, Ordering::Release);
        }
        verified
    }
}

// A partial receipt is a protocol failure, never a transport-only retry.
// A valid denial takes precedence over pause or any later write failure.
async fn premature_receipt(
    first: u8,
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    file: &Metadata,
    key: &wire::Key,
) -> Result<()> {
    use tokio::io::AsyncReadExt;
    const LIMIT: Duration = Duration::from_secs(5);
    let mut reply = std::io::Cursor::new([first]).chain(stream);
    let terminal: wire::Receipt = tokio::time::timeout(
        LIMIT,
        wire::expect(&mut reply, wire::RECEIPT, LIMIT.as_secs()),
    )
    .await
    .map_err(|_| Error::Invalid("incomplete receipt before completion"))?
    .map_err(|error| match error {
        Error::Interrupted(_) => Error::Invalid("incomplete receipt before completion"),
        other => other,
    })?;
    terminal.verify(file, key)?;
    Err(Error::Invalid("receipt arrived before completion"))
}
