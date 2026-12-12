//! Authenticated classic file transfer over a separate, session-bound byte stream.
#[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
pub(crate) mod audio;
mod store;
mod wire;

mod receive;
mod send;

use super::{FileTransferEngine, IncomingTransferPromptConfig, TransferKeyStore};
use crate::p2p::{
    LocalIdentity, PairingIdentityExchangePayload, PeerIdentity, SessionKeys,
    ValidatedPairingIdentity,
};
pub use send::{ClassicAttempt, ClassicSend, Delivery};
use std::{io, net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::sync::watch;
pub(crate) use wire::connection_lost;

pub(super) fn validate_identifier(id: &str) -> io::Result<()> {
    wire::validate_id(id).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// A selectable in-process capability, never constructed from discovery data.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClassicTarget {
    /// Authenticated remote device ID.
    pub device_id: String,
    /// The exact signing-key fingerprint bound to the session.
    pub signer: String,
    /// Local, unique key generation. Invalidated by disconnect or rekey.
    pub generation: uuid::Uuid,
    /// Whether the receiver advertises authenticated approval before content.
    pub approval: bool,
    /// Verified file-resume advertisement.
    pub resume: bool,
    /// True only for a cable-bound MAIN session.
    pub usb: bool,
}

/// The carrier comes from the established control session. A remote port
/// cannot redirect a cable transfer to an IP address, even during a retry.
#[derive(Clone)]
pub(crate) enum Carrier {
    Network(SocketAddr),
    Usb(Arc<skybridge_desktop_usb::UsbLink>),
}

impl Carrier {
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Network(a), Self::Network(b)) => a == b,
            (Self::Usb(a), Self::Usb(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    async fn open(&self, port: u16) -> io::Result<skybridge_desktop_usb::UsbStream> {
        match self {
            Self::Network(address) => {
                let mut address = *address;
                address.set_port(port);
                let stream = tokio::net::TcpStream::connect(address).await?;
                // A receiver may report an error after each verified chunk.
                // Do not strand the end of a paced chunk until the next write.
                stream.set_nodelay(true)?;
                Ok(Box::new(stream))
            }
            Self::Usb(link) => link.file(port).await,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Route {
    local_id: String,
    local_signer: String,
    pub(super) peer: PeerIdentity,
    pub(super) carrier: Carrier,
    pub(super) port: Option<u16>,
    pub(super) transcript: Vec<u8>,
    approval: bool,
    resume: bool,
}

impl Route {
    pub(crate) fn from_pairing(
        identity: &LocalIdentity,
        pairing: &ValidatedPairingIdentity,
        payload: &PairingIdentityExchangePayload,
        carrier: Carrier,
    ) -> io::Result<Self> {
        let features = payload.capabilities.as_deref().unwrap_or_default();
        if features.len() > 64
            || features
                .iter()
                .any(|f| f.is_empty() || f.len() > 256 || f.chars().any(char::is_control))
            || payload.file_transfer_port == Some(0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid file capabilities",
            ));
        }
        let has = |name: &str| features.iter().any(|f| f.trim().eq_ignore_ascii_case(name));
        let supports_port = match &carrier {
            Carrier::Network(_) => true,
            Carrier::Usb(link) => link.has_file_ports(),
        };
        let port = payload
            .file_transfer_port
            .filter(|_| supports_port && has("file_transfer"));
        Ok(Self {
            local_id: identity.device_id.clone(),
            local_signer: identity
                .primary_signing_fingerprint()
                .ok_or_else(|| io::Error::other("missing local signing identity"))?,
            peer: pairing.peer().clone(),
            carrier,
            port,
            transcript: pairing.transcript_hash().to_vec(),
            approval: has("classic_approval_v1"),
            resume: has("classic_resume"),
        })
    }
    pub(super) fn same_offer(&self, other: &Self) -> bool {
        self.port == other.port
            && self.carrier.same(&other.carrier)
            && self.transcript == other.transcript
            && self.peer.device_id == other.peer.device_id
            && self.peer.public_key_fingerprint == other.peer.public_key_fingerprint
            && self.approval == other.approval
            && self.resume == other.resume
    }
    pub(super) fn target(&self, generation: uuid::Uuid) -> ClassicTarget {
        ClassicTarget {
            device_id: self.peer.device_id.clone(),
            signer: self.peer.public_key_fingerprint.clone(),
            generation,
            approval: self.approval,
            resume: self.resume,
            usb: matches!(self.carrier, Carrier::Usb(_)),
        }
    }
}

pub(super) struct Session {
    pub(super) route: Route,
    pub(super) keys: SessionKeys,
    pub(super) live: watch::Receiver<SessionState>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SessionState {
    Live,
    Interrupted,
}

impl Session {
    fn interrupted(&self) -> bool {
        *self.live.borrow() == SessionState::Interrupted
    }

    fn key(&self, id: &str) -> wire::Result<wire::Key> {
        self.authorize()?;
        wire::Key::derive(
            self.keys.app_secure_send_key(),
            self.keys.app_secure_receive_key(),
            id,
        )
    }
    fn authorize(&self) -> wire::Result<()> {
        if !matches!(self.live.has_changed(), Ok(false))
            || self.route.transcript != self.keys.transcript_hash()
        {
            return Err(wire::Error::Revoked);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) struct ReceiveOptions {
    engine: Arc<FileTransferEngine>,
    prompt: IncomingTransferPromptConfig,
    destination: PathBuf,
    checkpoints: PathBuf,
    generation: uuid::Uuid,
}

impl TransferKeyStore {
    /// Enables or revokes the per-peer listener. The separate, unauthenticated
    /// compatibility protocol remains loopback-only regardless of this setting.
    pub fn configure_classic_receiver(
        &self,
        enabled: bool,
        engine: Arc<FileTransferEngine>,
        prompt: IncomingTransferPromptConfig,
        destination: PathBuf,
        checkpoints: PathBuf,
    ) {
        *self.receiver.write() = enabled.then(|| ReceiveOptions {
            engine,
            prompt,
            destination,
            checkpoints,
            generation: uuid::Uuid::new_v4(),
        });
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListenerPurpose {
    Files(uuid::Uuid),
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    Playback,
}

/// A per-control-session socket. There is no general listener on all interfaces and
/// no unencrypted legacy protocol on this port. Dropping its owner aborts all workers.
#[derive(Default)]
pub(crate) struct Listener {
    workers: tokio::task::JoinSet<io::Result<()>>,
    drain: Option<tokio::sync::oneshot::Sender<()>>,
    active: Option<(ListenerPurpose, u16)>,
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    pub(crate) playback: bool,
}

impl Listener {
    /// Stop accepting and give already approved workers a bounded window to
    /// flush verified bytes. Explicit shutdown instead aborts them immediately.
    pub(crate) async fn transport_interrupted(&mut self, lease: Option<super::TransferKeyLease>) {
        if let Some(lease) = lease {
            lease.transport_interrupted();
        }
        self.active = None;
        let Some(stop) = self.drain.take() else {
            return;
        };
        if stop.send(()).is_err() {
            tracing::warn!("classic file listener ended before transport shutdown");
        }
        let drained = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while let Some(result) = self.workers.join_next().await {
                result.map_err(io::Error::other)??;
            }
            Ok::<_, io::Error>(())
        })
        .await;
        match drained {
            Ok(Ok(())) => {}
            Ok(Err(error)) => tracing::warn!(%error, "file listener shutdown failed"),
            Err(_) => {
                tracing::warn!("timed out retaining interrupted file prefixes");
                self.workers.shutdown().await;
            }
        }
    }

    pub(crate) fn port(&self) -> Option<u16> {
        match self.active {
            Some((ListenerPurpose::Files(_), port)) => Some(port),
            #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
            Some((ListenerPurpose::Playback, _)) => None,
            None => None,
        }
    }

    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    pub(crate) fn playback_port(&self) -> Option<u16> {
        self.active.filter(|_| self.playback).map(|(_, port)| port)
    }

    pub(crate) async fn refresh(
        &mut self,
        store: &Arc<TransferKeyStore>,
        local: SocketAddr,
        remote: SocketAddr,
        connection: &str,
    ) -> io::Result<bool> {
        if let Some(result) = self.workers.try_join_next() {
            result.map_err(io::Error::other)??;
            return Err(io::Error::other("file listener terminated unexpectedly"));
        }
        let config = store.receiver.read().clone();
        let purpose = config
            .as_ref()
            .map(|c| ListenerPurpose::Files(c.generation));
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        let purpose = purpose.or_else(|| self.playback.then_some(ListenerPurpose::Playback));
        if self.active.map(|(current, _)| current) == purpose {
            return Ok(false);
        }
        self.workers.shutdown().await;
        self.drain = None;
        self.active = None;
        if let Some(purpose) = purpose {
            let mut bind = local;
            bind.set_port(0);
            let socket = tokio::net::TcpListener::bind(bind).await?;
            self.active = Some((purpose, socket.local_addr()?.port()));
            let store = Arc::clone(store);
            let connection = connection.to_string();
            let (stop, mut drain) = tokio::sync::oneshot::channel();
            self.drain = Some(stop);
            self.workers.spawn(async move{
                let mut clients=tokio::task::JoinSet::new();
                loop{
                    tokio::select!{
                        biased;
                        result = &mut drain => {
                            result.map_err(io::Error::other)?;
                            drop(socket);
                            while let Some(done) = clients.join_next().await {
                                done.map_err(io::Error::other)?;
                            }
                            return Ok(());
                        }
                        Some(done)=clients.join_next(), if !clients.is_empty()=>{done.map_err(io::Error::other)?;}
                        accepted=socket.accept(), if clients.len()<5=>{
                            let (stream,addr)=accepted?;
                            if addr.ip()!=remote.ip(){continue;}
                            let owner=store.clone();
                            let config=config.clone();
                            let connection=connection.clone();
                            clients.spawn(async move{
                                match tokio::time::timeout(std::time::Duration::from_secs(3600),receive::serve_scoped(stream,&owner,&connection,config.as_ref())).await {
                                    Ok(Ok(()))=>{},
                                    Ok(Err(wire::Error::Paused(bytes)))=>tracing::info!(bytes,"retained approved classic file prefix"),
                                    Ok(Err(error))=>tracing::warn!(error=%error,"classic file reception failed"),
                                    Err(_)=>tracing::warn!("classic file receive deadline expired"),
                                }
                            });
                        }
                    }
                }
            });
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests;
