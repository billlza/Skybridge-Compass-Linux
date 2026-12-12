use super::{
    ReceiveOptions, Session,
    store::{Lease, Owner, Prefix},
    wire::{self, Error, Key, Metadata, Result},
};
use crate::transfer::{
    AtomicInboundFile, InboundTransferSpec, IncomingTransferCompleted,
    IncomingTransferPeerEvidence, IncomingTransferRequest, IncomingTransferSource,
    TransferKeyStore, inbound,
};
use std::io;
use tokio::net::TcpStream;

struct Admission<'a> {
    session: Session,
    store: &'a TransferKeyStore,
    options: &'a ReceiveOptions,
    key: Key,
}

impl Admission<'_> {
    fn authorize(&self) -> Result<()> {
        self.session.authorize()?;
        self.check_receiver()
    }

    fn check_receiver(&self) -> Result<()> {
        if self
            .store
            .receiver
            .read()
            .as_ref()
            .is_none_or(|c| c.generation != self.options.generation)
        {
            return Err(Error::Revoked);
        }
        Ok(())
    }

    fn lease(&self, id: &str) -> Result<Lease> {
        let route = &self.session.route;
        Lease::acquire(
            &self.options.checkpoints,
            Owner {
                local: route.local_id.clone(),
                local_fingerprint: route.local_signer.clone(),
                peer: route.peer.device_id.clone(),
                peer_fingerprint: route.peer.public_key_fingerprint.clone(),
                destination: self.options.destination.clone(),
            },
            id,
        )
    }

    async fn open(&self, file: &Metadata, retained: Option<&Prefix>) -> Result<AtomicInboundFile> {
        let governor = self.options.engine.inbound_governor();
        let spec = InboundTransferSpec::classic(
            file.transfer_id.clone(),
            &file.file_name,
            file.file_size,
            file.chunk_size,
            file.file_hash.clone(),
            governor.limits(),
        )?;
        let (path, overwrite) = if let Some(prefix) = retained {
            // An earlier approval cannot authorize overwriting a newly created file.
            (prefix.path.clone(), false)
        } else {
            let peer = &self.session.route.peer;
            let peer_evidence = IncomingTransferPeerEvidence::authenticated(
                peer.device_id.clone(),
                file.sender_device_name.clone(),
                peer.signing_algorithm,
                peer.public_key_fingerprint.clone(),
            )
            .ok_or(Error::Revoked)?;
            let decision = self
                .options
                .prompt
                .request_decision(IncomingTransferRequest {
                    source: IncomingTransferSource::MacLanJson,
                    transfer_id: file.transfer_id.clone(),
                    file_name: file.file_name.clone(),
                    file_size: file.file_size,
                    peer_evidence,
                    target_dir: self.options.destination.clone(),
                })
                .await;
            if !decision.accept {
                return Err(Error::Declined("denied".into()));
            }
            (
                decision
                    .save_path
                    .ok_or(Error::Invalid("no approved save path"))?,
                decision.overwrite,
            )
        };
        self.authorize()?;
        let parent = path
            .parent()
            .filter(|_| path.is_absolute() && path.file_name().is_some())
            .ok_or(Error::Invalid("invalid save destination"))?;
        if parent.ancestors().any(|dir| dir.is_symlink()) || (!overwrite && path.try_exists()?) {
            return Err(Error::Invalid("destination changed or already exists"));
        }
        Ok(AtomicInboundFile::create_with_policy(
            path,
            overwrite,
            spec,
            &governor,
            self.options.engine.config().local_policy,
        )
        .await?)
    }

    async fn read_content(
        &self,
        stream: &mut TcpStream,
        file: &Metadata,
        stage: &mut AtomicInboundFile,
    ) -> Result<()> {
        let mut live = self.session.live.clone();
        while stage.bytes_written() < file.file_size {
            self.authorize()?;
            let frame = tokio::select! {
                biased;
                _=live.changed()=>return Err(Error::Revoked),
                result=wire::expect::<wire::Chunk>(stream,wire::CHUNK,wire::FRAME_SECS)=>result,
            };
            let chunk = frame?;
            let clear = chunk.open(file, stage.bytes_written(), &self.key)?;
            self.authorize()?;
            stage
                .write_legacy_chunk(&file.transfer_id, stage.next_chunk(), file.total(), &clear)
                .await?;
        }
        let complete = tokio::select! {
            biased;
            _=live.changed()=>return Err(Error::Revoked),
            result=wire::read(stream,wire::FRAME_SECS)=>result,
        };
        match complete {
            Ok((wire::COMPLETE, _)) => {}
            Ok(_) => return Err(Error::Invalid("missing completion")),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    async fn receive(
        &self,
        stream: &mut TcpStream,
        file: &Metadata,
        lease: &Lease,
        mut stage: AtomicInboundFile,
        resumed: bool,
    ) -> Result<()> {
        if let Err(error) = self.read_content(stream, file, &mut stage).await {
            let main_lost = self.session.interrupted();
            // Never restore authority to an expired session. On transport loss
            // only the already verified, non-public prefix may survive.
            if stage.bytes_written() > 0
                && (matches!(error, Error::Interrupted(_))
                    || (matches!(error, Error::Revoked) && main_lost))
            {
                if main_lost {
                    self.check_receiver()?;
                } else {
                    self.authorize()?;
                }
                lease.save(file, &mut stage).await?;
                return Err(Error::Paused(stage.bytes_written()));
            }
            return Err(error);
        }
        self.authorize()?;
        stage.verify_disk_content().await?;
        let hash = inbound::decode_sha256_hex(&file.file_hash)?;
        if resumed {
            lease.remove()?;
        }
        // Do not emit a negative receipt for an ambiguous post-publication error.
        let committed = stage
            .commit_with_authority(&file.transfer_id, &hash, || async {
                self.authorize().map_err(io::Error::other)
            })
            .await?;
        self.options
            .prompt
            .publish_completion(IncomingTransferCompleted {
                source: IncomingTransferSource::MacLanJson,
                transfer_id: file.transfer_id.clone(),
                file_name: file.file_name.clone(),
                save_path: Some(committed.final_path().to_owned()),
                success: true,
                received_bytes: committed.file_size(),
                error: None,
                sender_device_id: Some(self.session.route.peer.device_id.clone()),
                sender_device_name: file.sender_device_name.clone(),
            });
        self.authorize()?;
        wire::write(
            stream,
            wire::RECEIPT,
            &wire::Receipt::new(file, committed.file_size(), None, &self.key)?,
        )
        .await
    }

    async fn initial(&self, stream: &mut TcpStream, file: Metadata) -> Result<()> {
        file.verify(&self.key)?;
        let prepare = async {
            let lease = self.lease(&file.transfer_id)?;
            if lease.load()?.is_some() {
                return Err(Error::Invalid("retained file requires a resume request"));
            }
            let stage = self.open(&file, None).await?;
            Ok((lease, stage))
        };
        let mut live = self.session.live.clone();
        let result = tokio::select! {
            biased;
            _=live.changed()=>return Err(Error::Revoked),
            result=prepare=>result,
        };
        self.authorize()?;
        let (lease, stage) = match result {
            Ok(value) => value,
            Err(e) => {
                let reason = if matches!(e, Error::Declined(_)) {
                    "denied"
                } else {
                    "unavailable"
                };
                if file.approval_protocol.is_some() {
                    wire::write(
                        stream,
                        wire::APPROVAL,
                        &wire::Approval::new(&file, Some(reason), &self.key)?,
                    )
                    .await?;
                } else {
                    wire::write(
                        stream,
                        wire::RECEIPT,
                        &wire::Receipt::new(&file, 0, Some(reason), &self.key)?,
                    )
                    .await?;
                }
                return Err(e);
            }
        };
        if file.approval_protocol.is_some() {
            wire::write(
                stream,
                wire::APPROVAL,
                &wire::Approval::new(&file, None, &self.key)?,
            )
            .await?;
        }
        self.receive(stream, &file, &lease, stage, false).await
    }

    async fn resume(&self, stream: &mut TcpStream, request: wire::Resume) -> Result<()> {
        request.verify(&self.key)?;
        let prepare = async {
            let lease = self.lease(&request.transfer_id)?;
            let (input, prefix) = lease
                .load()?
                .ok_or(Error::Invalid("resume state unavailable"))?;
            prefix.metadata.offset(request.resume_offset)?;
            let accepted = prefix.offset.min(request.resume_offset);
            let mut stage = self.open(&prefix.metadata, Some(&prefix)).await?;
            prefix.restore(input, &mut stage, accepted).await?;
            Ok::<_, Error>((lease, prefix.metadata, stage, accepted))
        };
        let mut live = self.session.live.clone();
        let result = tokio::select! {
            biased;
            _=live.changed()=>return Err(Error::Revoked),
            result=prepare=>result,
        };
        self.authorize()?;
        let (lease, file, stage, accepted) = match result {
            Ok(value) => value,
            Err(e) => {
                wire::write(
                    stream,
                    wire::ACK,
                    &wire::Ack::new(
                        &request.transfer_id,
                        0,
                        Some("resume_state_unavailable"),
                        &self.key,
                    )?,
                )
                .await?;
                return Err(e);
            }
        };
        wire::write(
            stream,
            wire::ACK,
            &wire::Ack::new(&request.transfer_id, accepted, None, &self.key)?,
        )
        .await?;
        self.receive(stream, &file, &lease, stage, true).await
    }
}

#[cfg(test)]
pub(super) async fn serve(
    stream: TcpStream,
    store: &TransferKeyStore,
    connection: &str,
    options: &ReceiveOptions,
) -> Result<()> {
    serve_scoped(stream, store, connection, Some(options)).await
}

pub(super) async fn serve_scoped(
    mut stream: TcpStream,
    store: &TransferKeyStore,
    connection: &str,
    options: Option<&ReceiveOptions>,
) -> Result<()> {
    let (kind, bytes) = wire::read(&mut stream, 5).await?;
    let authorize = |peer: &str, id: &str| -> Result<Admission<'_>> {
        let options = options.ok_or(Error::Revoked)?;
        let session = store
            .classic_session(peer, None, Some(connection))
            .ok_or(Error::Revoked)?;
        let key = session.key(id)?;
        let grant = Admission {
            session,
            key,
            store,
            options,
        };
        grant.authorize()?;
        Ok(grant)
    };
    match kind {
        wire::METADATA => {
            let file = wire::decode::<Metadata>(&bytes)?;
            #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
            if let Some(grant) = store.audio.pending(&file.transfer_id) {
                // Never let a mismatched private grant fall through to Downloads.
                return grant.deliver(connection, stream, file);
            }
            authorize(&file.sender_device_id, &file.transfer_id)?
                .initial(&mut stream, file)
                .await
        }
        wire::RESUME => {
            let request = wire::decode::<wire::Resume>(&bytes)?;
            #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
            if store.audio.pending(&request.transfer_id).is_some() {
                return Err(Error::Revoked);
            }
            authorize(&request.sender_device_id, &request.transfer_id)?
                .resume(&mut stream, request)
                .await
        }
        _ => Err(Error::Invalid("expected metadata or a resume request")),
    }
}
