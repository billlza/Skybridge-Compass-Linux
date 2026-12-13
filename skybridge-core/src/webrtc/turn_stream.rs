//! WebRTC 0.21 gathers TURN allocations through its datagram interface.
//! This session-local runtime supplies datagram boundaries on a TURN stream.
//! No local listener is opened. Each stream belongs to one ICE socket, one
//! configured server and one allocation, and ends with that socket.
mod wire;

use super::turn_uri::Endpoint;
use futures::channel::mpsc;
use parking_lot::Mutex;
use std::{
    fmt,
    future::Future,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::sync::{
    Semaphore,
    mpsc::{Receiver, Sender, channel},
};
use webrtc::runtime::{
    AsyncInterval, AsyncTcpListener, AsyncTcpStream, AsyncUdpSocket, JoinHandle, RecvMeta, Runtime,
    TokioRuntime, Transmit,
};

const RECORD_QUEUE: usize = 32;
const MAX_CONNECTIONS: usize = 32;
pub(super) const VIRTUAL_HOST: &str = "stream-turn.invalid";

/// The relayer indexes allocations by socket and resolved server address.
/// Its private keys use an unspecified address that cannot represent a
/// remote server. A UDP server on the same real host and port stays distinct.
pub(super) fn key_url(index: usize) -> String {
    format!("turn:{VIRTUAL_HOST}:{}?transport=udp", index + 1)
}

#[derive(Debug)]
pub(super) struct RelayRuntime {
    routes: Arc<[Endpoint]>,
    permits: Arc<Semaphore>,
    trust: wire::Trust,
}

impl RelayRuntime {
    pub fn new(routes: Vec<Endpoint>) -> Self {
        Self {
            routes: routes.into(),
            permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            trust: Default::default(),
        }
    }
}

type PendingIo<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;
type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

impl Runtime for RelayRuntime {
    fn wrap_udp_socket(&self, socket: UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        let local = socket.local_addr()?;
        let ordinary = TokioRuntime.wrap_udp_socket(socket)?;
        let (incoming, rx) = channel(RECORD_QUEUE);
        Ok(Arc::new(RelaySocket {
            ordinary,
            local,
            incoming,
            rx: Mutex::new(rx),
            routes: self.routes.clone(),
            streams: (0..self.routes.len()).map(|_| Mutex::new(None)).collect(),
            prefer_stream: AtomicBool::new(true),
            trust: self.trust.clone(),
            permits: self.permits.clone(),
        }))
    }

    fn resolve_host<'a>(&'a self, host: &'a str) -> PendingIo<'a, Vec<SocketAddr>> {
        if let Some((VIRTUAL_HOST, port)) = host.split_once(':') {
            return Box::pin(async move {
                let slot = port
                    .parse::<u16>()
                    .map_err(|_| io::ErrorKind::InvalidInput)?;
                if slot == 0 || usize::from(slot) > self.routes.len() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                Ok(vec![SocketAddr::from((Ipv4Addr::UNSPECIFIED, slot))])
            });
        }
        Box::pin(async move {
            let mut addrs = TokioRuntime.resolve_host(host).await?;
            addrs.retain(|addr| !addr.ip().is_unspecified());
            if addrs.is_empty() {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
            Ok(addrs)
        })
    }

    fn wrap_tcp_listener(&self, listener: TcpListener) -> io::Result<Arc<dyn AsyncTcpListener>> {
        TokioRuntime.wrap_tcp_listener(listener)
    }
    fn connect_tcp(&self, remote: SocketAddr) -> PendingIo<'_, Arc<dyn AsyncTcpStream>> {
        TokioRuntime.connect_tcp(remote)
    }
    fn spawn(&self, future: Task) -> Box<dyn JoinHandle> {
        TokioRuntime.spawn(future)
    }
    fn spawn_reactor(&self, pool: usize, future: Task) -> Box<dyn JoinHandle> {
        TokioRuntime.spawn_reactor(pool, future)
    }
    fn sleep(&self, duration: Duration) -> Task {
        TokioRuntime.sleep(duration)
    }
    fn interval(&self, period: Duration) -> Box<dyn AsyncInterval> {
        TokioRuntime.interval(period)
    }
    fn yield_now(&self) -> Task {
        TokioRuntime.yield_now()
    }
    fn block_on(&self, future: Pin<Box<dyn Future<Output = ()> + '_>>) {
        TokioRuntime.block_on(future)
    }
}

struct Allocation {
    send: mpsc::Sender<Vec<u8>>,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for Allocation {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

struct RelaySocket {
    ordinary: Arc<dyn AsyncUdpSocket>,
    local: SocketAddr,
    routes: Arc<[Endpoint]>,
    streams: Vec<Mutex<Option<Allocation>>>,
    trust: wire::Trust,
    permits: Arc<Semaphore>,
    incoming: Sender<wire::Received>,
    rx: Mutex<Receiver<wire::Received>>,
    prefer_stream: AtomicBool,
}

impl fmt::Debug for RelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySocket")
            .field("routes", &self.routes.len())
            .finish_non_exhaustive()
    }
}

impl RelaySocket {
    fn allocate(&self, key: SocketAddr, endpoint: Endpoint) -> io::Result<Allocation> {
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::ErrorKind::ResourceBusy)?;
        let (send, rx) = mpsc::channel(RECORD_QUEUE - 1);
        let (trust, local, incoming) = (self.trust.clone(), self.local, self.incoming.clone());
        let worker = tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = wire::exchange(&endpoint, local, key, trust, rx, incoming).await {
                // A failing candidate must not tear down a viable ICE pair.
                tracing::warn!(transport=?endpoint.transport,reason=?error.kind(),"TURN stream ended");
            }
        });
        Ok(Allocation { send, worker })
    }

    fn poll_stream(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (addr, data) = ready!(self.rx.lock().poll_recv(cx)).ok_or(io::ErrorKind::BrokenPipe)?;
        let n = data.len();
        let target = bufs
            .first_mut()
            .and_then(|buf| buf.get_mut(..n))
            .ok_or(io::ErrorKind::InvalidInput)?;
        let info = meta.first_mut().ok_or(io::ErrorKind::InvalidInput)?;
        target.copy_from_slice(&data);
        *info = RecvMeta::default();
        info.addr = addr;
        info.len = n;
        info.stride = n;
        Poll::Ready(Ok(1))
    }
}

impl AsyncUdpSocket for RelaySocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.ordinary.local_addr()
    }
    fn max_gro_segments(&self) -> usize {
        self.ordinary.max_gro_segments()
    }
    fn max_gso_segments(&self) -> usize {
        self.ordinary.max_gso_segments()
    }

    fn poll_send(&self, cx: &mut Context<'_>, tx: &Transmit<'_>) -> Poll<io::Result<usize>> {
        let key = tx.destination;
        if !key.ip().is_unspecified() {
            return self.ordinary.poll_send(cx, tx);
        }
        let Some(slot) = usize::from(key.port()).checked_sub(1) else {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        };
        let (Some(endpoint), Some(state)) = (self.routes.get(slot), self.streams.get(slot)) else {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        };
        if !key.is_ipv4() || tx.segment_size.is_some() {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        let mut stream = state.lock();
        if stream.is_none() {
            // Only an ICE-owned Allocate request starts a connection.
            if !tx.contents.starts_with(&[0, 3]) {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            let packet = wire::encode(tx.contents)?;
            let mut allocation = self.allocate(key, endpoint.clone())?;
            allocation
                .send
                .start_send(packet)
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            *stream = Some(allocation);
        } else if let Some(active) = stream.as_mut() {
            ready!(active.send.poll_ready(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
            active
                .send
                .start_send(wire::encode(tx.contents)?)
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
        Poll::Ready(Ok(tx.contents.len()))
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Alternate priority under load. A pending poll registers both wakers.
        let first = self.prefer_stream.fetch_xor(true, Ordering::Relaxed);
        if first && let Poll::Ready(result) = self.poll_stream(cx, bufs, meta) {
            return Poll::Ready(result);
        }
        if let Poll::Ready(result) = self.ordinary.poll_recv(cx, bufs, meta) {
            let count = result?;
            if meta
                .iter()
                .take(count)
                .any(|entry| entry.addr.ip().is_unspecified())
            {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            return Poll::Ready(Ok(count));
        }
        if first {
            Poll::Pending
        } else {
            self.poll_stream(cx, bufs, meta)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn private_route_exchanges_only_turn_records_and_releases_on_socket_drop() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ep = Endpoint::parse(&format!(
                "turn:{}?transport=tcp",
                server.local_addr().unwrap()
            ))
            .unwrap();
            let runtime = RelayRuntime::new(vec![ep]);
            let socket = runtime
                .wrap_udp_socket(UdpSocket::bind("127.0.0.1:0").unwrap())
                .unwrap();
            assert!(
                runtime
                    .resolve_host(&format!("{VIRTUAL_HOST}:2"))
                    .await
                    .is_err()
            );
            let key = runtime
                .resolve_host(&format!("{VIRTUAL_HOST}:1"))
                .await
                .unwrap()[0];
            assert!(key.ip().is_unspecified());
            assert!(socket.send_to(b"not a TURN request", key).await.is_err());
            assert_eq!(runtime.permits.available_permits(), MAX_CONNECTIONS);

            let mut allocate = [0; 20];
            allocate[1] = 3;
            allocate[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
            assert_eq!(socket.send_to(&allocate, key).await.unwrap(), 20);
            let (mut tcp, _) = server.accept().await.unwrap();
            let mut sent = [0; 20];
            tcp.read_exact(&mut sent).await.unwrap();
            assert_eq!(sent, allocate);
            assert_eq!(runtime.permits.available_permits(), MAX_CONNECTIONS - 1);
            // Datagrams may be resubmitted by the ICE transaction timer.
            // A stream must carry just one copy of the request.
            assert_eq!(socket.send_to(&allocate, key).await.unwrap(), 20);
            let channel = [0x40, 0, 0, 2, 4, 5];
            let padded = [0x40, 0, 0, 2, 4, 5, 0, 0];
            socket.send_to(&channel, key).await.unwrap();
            let mut frame = [0; 8];
            tcp.read_exact(&mut frame).await.unwrap();
            assert_eq!(frame, padded);
            tcp.write_all(&padded).await.unwrap();
            let mut rx = [0; 128];
            let (n, src) = socket.recv_from(&mut rx).await.unwrap();
            assert_eq!(src, key);
            assert_eq!(&rx[..n], channel);

            // Datagram routes, even on the same IP and port, must continue using UDP.
            let udp = tokio::net::UdpSocket::bind(server.local_addr().unwrap())
                .await
                .unwrap();
            udp.send_to(b"udp", socket.local_addr().unwrap())
                .await
                .unwrap();
            let (n, src) = socket.recv_from(&mut rx).await.unwrap();
            assert_eq!(src, udp.local_addr().unwrap());
            assert_eq!(&rx[..n], b"udp");
            socket.send_to(b"reply", src).await.unwrap();
            let (n, _) = udp.recv_from(&mut rx).await.unwrap();
            assert_eq!(&rx[..n], b"reply");
            drop(socket);
            assert_eq!(tcp.read(&mut rx).await.unwrap(), 0);
            let all = runtime
                .permits
                .acquire_many(MAX_CONNECTIONS.try_into().unwrap())
                .await
                .unwrap();
            drop(all);
        })
        .await
        .unwrap();
    }
}
