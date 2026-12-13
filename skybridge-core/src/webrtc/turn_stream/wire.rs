//! TURN's client leg is a byte stream over TCP/TLS. The relayed transport
//! stays UDP. The existing ICE agent owns all TURN transactions and grants.
use super::super::turn_uri::{Endpoint, Transport};
use futures::{StreamExt, channel::mpsc};
use rustls::{ClientConfig, crypto::aws_lc_rs, pki_types::ServerName};
use rustls_platform_verifier::BuilderVerifierExt;
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpSocket, TcpStream, lookup_host},
    sync::{OnceCell, mpsc::Sender},
    time::timeout,
};
use tokio_rustls::TlsConnector;

// The smallest input buffer of the pinned ICE driver is 2000 bytes.
// Normal DTLS/SCTP fragments fit even with their TURN envelope.
const MAX_RECORD: usize = 2000;
const IO_LIMIT: Duration = Duration::from_secs(8);
const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub(super) type Trust = Arc<OnceCell<Arc<ClientConfig>>>;
pub(super) type Received = (SocketAddr, Vec<u8>);

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid TURN stream record")
}

// RFC 8656 §12.5. ChannelData excludes alignment bytes from its length.
// A STUN header's length excludes its first 20 bytes and includes padding.
fn lengths(header: &[u8]) -> io::Result<(usize, usize)> {
    let [a, _, c, d, ..] = *header else {
        return Err(invalid());
    };
    let body = usize::from(u16::from_be_bytes([c, d]));
    let len = match a {
        0x00..=0x3f if body.is_multiple_of(4) => 20 + body,
        0x40..=0x7f => 4 + body,
        _ => return Err(invalid()),
    };
    if len > MAX_RECORD {
        return Err(invalid());
    }
    Ok((len, len.next_multiple_of(4)))
}

fn check_stun(bytes: &[u8]) -> io::Result<()> {
    if bytes[0] < 0x40 && bytes.get(4..8) != Some(STUN_COOKIE.as_slice()) {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn encode(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let (len, padded) = lengths(bytes)?;
    if bytes.len() != len && bytes.len() != padded {
        return Err(invalid());
    }
    check_stun(bytes)?;
    // A virtual address is never a route for direct ICE probes or application data.
    if bytes[0] < 0x40
        && !matches!(
            u16::from_be_bytes([bytes[0], bytes[1]]),
            0x0003 | 0x0004 | 0x0008 | 0x0009 | 0x0016
        )
    {
        return Err(invalid());
    }
    let mut buffer = Vec::with_capacity(padded);
    buffer.extend_from_slice(&bytes[..len]);
    buffer.resize(padded, 0);
    Ok(buffer)
}

async fn read<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    // A quiet allocation may remain idle between refreshes. Once the first
    // byte arrives bound the time for the whole record, including padding.
    reader.read_exact(&mut header[..1]).await?;
    timeout(IO_LIMIT, async {
        reader.read_exact(&mut header[1..]).await?;
        let (len, padded) = lengths(&header)?;
        let mut bytes = vec![0; padded];
        bytes[..4].copy_from_slice(&header);
        reader.read_exact(&mut bytes[4..]).await?;
        check_stun(&bytes)?;
        bytes.truncate(len);
        Ok(bytes)
    })
    .await?
}

async fn connect(endpoint: &Endpoint, local: SocketAddr) -> io::Result<TcpStream> {
    let mut last = io::ErrorKind::AddrNotAvailable.into();
    let addresses = lookup_host((endpoint.host.as_str(), endpoint.port)).await?;
    for remote in addresses
        .filter(|addr| {
            addr.is_ipv4() == local.is_ipv4()
                && !addr.ip().is_unspecified()
                && !addr.ip().is_multicast()
        })
        .take(4)
    {
        let socket = if remote.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.bind(SocketAddr::new(local.ip(), 0))?;
        match timeout(Duration::from_secs(3), socket.connect(remote)).await {
            Ok(Ok(stream)) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Ok(Err(error)) => last = error,
            Err(error) => last = error.into(),
        }
    }
    Err(last)
}

async fn platform_config() -> io::Result<Arc<ClientConfig>> {
    // Platform trust can require blocking access to the system's roots.
    tokio::task::spawn_blocking(|| {
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_platform_verifier()
            .map_err(io::Error::other)?
            .with_no_client_auth();
        Ok(Arc::new(config))
    })
    .await
    .map_err(io::Error::other)?
}

trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

async fn open(endpoint: &Endpoint, local: SocketAddr, trust: Trust) -> io::Result<Box<dyn Wire>> {
    let stream = connect(endpoint, local).await?;
    match endpoint.transport {
        Transport::Tcp => Ok(Box::new(stream)),
        Transport::Tls => {
            let server_name = ServerName::try_from(endpoint.host.clone()).map_err(|_| invalid())?;
            let config = trust.get_or_try_init(platform_config).await?;
            let secured = TlsConnector::from(config.clone())
                .connect(server_name, stream)
                .await?;
            Ok(Box::new(secured))
        }
        Transport::Udp => Err(invalid()),
    }
}

// The datagram TURN agent repeats outstanding requests on its UDP timer.
// RFC 8489 §6.2.2 leaves retransmission to the reliable transport. Keep
// only transaction identifiers and request digests for a single connection.
#[derive(Default)]
struct WrittenRequests(std::collections::HashMap<[u8; 12], (std::time::Instant, [u8; 32])>);

impl WrittenRequests {
    fn first_write(&mut self, packet: &[u8], now: std::time::Instant) -> io::Result<bool> {
        use sha2::{Digest, Sha256};
        // ChannelData and Send indications must pass through on every send.
        if packet[0] >= 0x40 || packet[1] & 0x10 != 0 {
            return Ok(true);
        }
        let id: [u8; 12] = packet
            .get(8..20)
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?;
        let digest: [u8; 32] = Sha256::digest(packet).into();
        self.0.retain(|_, (sent, _)| {
            now.saturating_duration_since(*sent) < Duration::from_millis(39_500)
        });
        if let Some((_, previous)) = self.0.get(&id) {
            return if *previous == digest {
                Ok(false)
            } else {
                Err(invalid())
            };
        }
        if self.0.len() >= 1024 {
            return Err(io::ErrorKind::ResourceBusy.into());
        }
        self.0.insert(id, (now, digest));
        Ok(true)
    }
}

pub(super) async fn exchange(
    endpoint: &Endpoint,
    local: SocketAddr,
    key: SocketAddr,
    trust: Trust,
    mut outgoing: mpsc::Receiver<Vec<u8>>,
    incoming: Sender<Received>,
) -> io::Result<()> {
    let socket = timeout(IO_LIMIT, open(endpoint, local, trust)).await??;
    let (mut reader, mut writer) = tokio::io::split(socket);
    let send = async {
        let mut requests = WrittenRequests::default();
        while let Some(bytes) = outgoing.next().await {
            if !requests.first_write(&bytes, std::time::Instant::now())? {
                continue;
            }
            timeout(IO_LIMIT, async {
                writer.write_all(&bytes).await?;
                writer.flush().await
            })
            .await??;
        }
        Ok(())
    };
    let receive = async {
        loop {
            let bytes = read(&mut reader).await?;
            timeout(IO_LIMIT, incoming.send((key, bytes)))
                .await?
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
        }
    };
    // A partial write or read terminates just this allocation. Neither
    // half can resume a stream at a guessed boundary.
    tokio::select! {r=send=>r,r=receive=>r}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transaction_filter_never_discards_a_payload_or_a_new_allocation() {
        let mut sent = WrittenRequests::default();
        let now = std::time::Instant::now();
        let mut record = [0; 20];
        record[1] = 3;
        record[4..8].copy_from_slice(&STUN_COOKIE);
        assert!(sent.first_write(&record, now).unwrap());
        assert!(
            !sent
                .first_write(&record, now + Duration::from_secs(3))
                .unwrap()
        );
        record[1] = 4;
        assert!(sent.first_write(&record, now).is_err());
        record[1] = 0x16;
        for _ in 0..3 {
            assert!(sent.first_write(&record, now).unwrap());
            assert!(sent.first_write(&[0x40, 0, 0, 0], now).unwrap());
        }
        record[1] = 3;
        assert!(
            sent.first_write(&record, now + Duration::from_secs(40))
                .unwrap()
        );
        assert!(
            WrittenRequests::default()
                .first_write(&record, now)
                .unwrap()
        );
    }

    #[tokio::test]
    async fn fragmented_and_coalesced_stream_records_preserve_alignment() {
        let (mut a, mut b) = tokio::io::duplex(3);
        let mut stun = vec![0; 20];
        stun[1] = 3;
        stun[4..8].copy_from_slice(&STUN_COOKIE);
        let payload = vec![0x40, 1, 0, 3, 9, 8, 7];
        let mut both = encode(&payload).unwrap();
        assert_eq!(both.len(), 8);
        assert_eq!(encode(&both).unwrap(), both);
        both[7] = 42;
        both.extend_from_slice(&encode(&stun).unwrap());
        let writer = tokio::spawn(async move { a.write_all(&both).await.unwrap() });
        assert_eq!(read(&mut b).await.unwrap(), payload);
        assert_eq!(read(&mut b).await.unwrap(), stun);
        writer.await.unwrap();
        assert_eq!(
            read(&mut b).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn short_invalid_and_excessive_records_do_not_become_datagrams() {
        for raw in [
            &[0x40, 1, 0, 3, 0][..],
            &[0x40, 1, 0, 1, 5, 0],
            &[0x40, 1, 0xff, 0xff],
            &[0x80, 0, 0, 0],
            &[0, 3, 0, 3],
            &[0; 20],
        ] {
            assert!(encode(raw).is_err());
            assert!(read(&mut &raw[..]).await.is_err());
        }
        let mut binding = [0; 20];
        binding[1] = 1;
        binding[4..8].copy_from_slice(&STUN_COOKIE);
        assert!(encode(&binding).is_err());
    }
    #[tokio::test]
    async fn tls_verifies_the_authority_and_intended_server_before_any_turn_bytes() {
        use rustls::{
            CertificateError, RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer,
        };
        use tokio_rustls::TlsAcceptor;
        for (name, trusted) in [
            ("127.0.0.1", true),
            ("127.0.0.2", true),
            ("127.0.0.1", false),
        ] {
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
            let provider = Arc::new(aws_lc_rs::default_provider());
            let server = ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
                )
                .unwrap();
            let tls = TlsAcceptor::from(Arc::new(server));
            let mut roots = RootCertStore::empty();
            if trusted {
                roots.add(cert.der().clone()).unwrap();
            }
            let config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let trust = Arc::new(OnceCell::new_with(Some(Arc::new(config))));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint =
                Endpoint::parse(&format!("turns:{}", listener.local_addr().unwrap())).unwrap();
            let client = open(&endpoint, "127.0.0.1:0".parse().unwrap(), trust);
            let server = async {
                let (tcp, _) = listener.accept().await.unwrap();
                tls.accept(tcp).await
            };
            let (result, accepted) = timeout(IO_LIMIT, async { tokio::join!(client, server) })
                .await
                .unwrap();
            if name == "127.0.0.1" && trusted {
                assert!(result.is_ok() && accepted.is_ok());
            } else {
                let Err(problem) = result else {
                    panic!("unexpected successful TLS handshake")
                };
                assert!(accepted.is_err());
                let reason = problem
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>());
                let Some(rustls::Error::InvalidCertificate(certificate)) = reason else {
                    panic!("unexpected TLS error {problem:?}")
                };
                if trusted {
                    assert!(matches!(
                        certificate,
                        CertificateError::NotValidForName
                            | CertificateError::NotValidForNameContext { .. }
                    ));
                } else {
                    assert_eq!(certificate, &CertificateError::UnknownIssuer);
                }
            }
        }
    }
}
