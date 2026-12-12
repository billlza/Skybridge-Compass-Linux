//! Android accessory record alignment and the client side of USBLinkEpochProtocol.
//! The physical generation is a liveness check. It never authenticates an account.
use crate::invalid;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::{Mutex, oneshot},
    time::{Instant, timeout},
};

type Nonce = [u8; 32];
const NONE: Nonce = [0; 32];
const MAX: usize = 16384;
const OFFER: u8 = 0;
const SELECT: u8 = 1;
const ACCEPT: u8 = 2;
const READY: u8 = 3;
const DATA: u8 = 4;
const CLOSE: u8 = 5;
const START: Duration = Duration::from_secs(15);
const WRITE: Duration = Duration::from_secs(5);

#[derive(PartialEq, Eq)]
struct Record {
    kind: u8,
    sender: Nonce,
    recipient: Nonce,
    body: Vec<u8>,
}

impl Record {
    fn validate(&self) -> io::Result<()> {
        if self.kind > CLOSE
            || self.sender == NONE
            || self.sender == self.recipient
            || (self.recipient == NONE) != (self.kind == OFFER)
            || (self.kind == DATA) == self.body.is_empty()
            || self.body.len() > MAX
        {
            return Err(invalid("invalid USB link record"));
        }
        Ok(())
    }
    fn encode(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let mut raw = Vec::with_capacity(self.body.len() + 76);
        raw.extend_from_slice(b"SBUL\x02");
        raw.push(self.kind);
        raw.extend_from_slice(&self.sender);
        raw.extend_from_slice(&self.recipient);
        raw.extend_from_slice(&(self.body.len() as u16).to_be_bytes());
        raw.extend_from_slice(&self.body);
        raw.extend_from_slice(&crc32fast::hash(&raw).to_le_bytes());
        let mut wire = Vec::with_capacity(raw.len() + 2);
        wire.push(0x7e);
        for b in raw {
            if matches!(b, 0x7d | 0x7e) {
                wire.extend_from_slice(&[0x7d, b ^ 0x20]);
            } else {
                wire.push(b);
            }
        }
        wire.push(0x7e);
        Ok(wire)
    }

    // Control and data share the OUT endpoint. Own it through the last
    // fragment and flush, including time waiting for it in the write budget.
    async fn write_to(&self, writer: &Mutex<impl AsyncWrite + Unpin>) -> io::Result<()> {
        let bytes = self.encode()?;
        timeout(WRITE, async {
            let mut writer = writer.lock().await;
            for part in bytes.chunks(MAX) {
                writer.write_all(part).await?;
            }
            writer.flush().await
        })
        .await?
    }
}

#[derive(Default)]
struct Decoder {
    aligned: bool,
    prefix: usize,
    escape: bool,
    malformed: bool,
    encoded: usize,
    raw: Vec<u8>,
    discarded: usize,
}

impl Decoder {
    fn feed(&mut self, b: u8, starting: bool) -> io::Result<Option<Record>> {
        if !self.aligned {
            if b == 0x7e {
                self.aligned = true;
            } else {
                self.prefix += 1;
                if self.prefix > 32921 {
                    return Err(invalid("USB alignment limit"));
                }
            }
            return Ok(None);
        }
        if b != 0x7e {
            self.encoded += 1;
            if self.encoded > 32920 {
                return Err(invalid("USB frame over capacity"));
            }
            if self.malformed {
                return Ok(None);
            }
            let byte = if self.escape {
                self.escape = false;
                if !matches!(b, 0x5d | 0x5e) {
                    self.malformed = true;
                    return Ok(None);
                }
                b ^ 0x20
            } else if b == 0x7d {
                self.escape = true;
                return Ok(None);
            } else {
                b
            };
            if self.raw.len() >= MAX + 76 {
                return Err(invalid("USB record too long"));
            }
            self.raw.push(byte);
            return Ok(None);
        }
        if self.encoded == 0 {
            return Ok(None);
        }
        self.encoded = 0;
        let corrupt = self.escape || self.malformed;
        self.escape = false;
        self.malformed = false;
        let raw = std::mem::take(&mut self.raw);
        if !corrupt && raw.len() >= 76 && (&raw[..5] != b"SBUL\x02" || raw[5] > CLOSE) {
            return Err(invalid("unsupported USB link version or record kind"));
        }
        if corrupt
            || raw.len() < 76
            || usize::from(u16::from_be_bytes([raw[70], raw[71]])) + 76 != raw.len()
            || crc32fast::hash(&raw[..raw.len() - 4]).to_le_bytes() != raw[raw.len() - 4..]
        {
            if !starting || self.discarded >= 8 {
                return Err(invalid("USB link framing or checksum error"));
            }
            self.discarded += 1;
            return Ok(None);
        }
        let mut sender = NONE;
        let mut recipient = NONE;
        sender.copy_from_slice(&raw[6..38]);
        recipient.copy_from_slice(&raw[38..70]);
        let record = Record {
            kind: raw[5],
            sender,
            recipient,
            body: raw[72..raw.len() - 4].to_vec(),
        };
        record.validate()?;
        Ok(Some(record))
    }
}

struct Client {
    local: Nonce,
    selected: Option<Nonce>,
    candidates: Vec<(Nonce, bool)>,
    started: bool,
    ready: bool,
    sent: usize,
    received: usize,
    stale: usize,
    bytes: usize,
}

impl Client {
    fn new(local: Nonce) -> io::Result<Self> {
        if local == NONE {
            return Err(invalid("invalid USB generation nonce"));
        }
        Ok(Self {
            local,
            selected: None,
            candidates: Vec::new(),
            started: false,
            ready: false,
            sent: 0,
            received: 0,
            stale: 0,
            bytes: 0,
        })
    }
    fn stale(&mut self) -> io::Result<Effect> {
        self.stale += 1;
        if self.stale > 128 {
            return Err(invalid("stale USB record limit exceeded"));
        }
        Ok(Effect::Discard)
    }
    fn accept(&mut self, record: Record) -> io::Result<Effect> {
        record.validate()?;
        if record.sender == self.local || record.kind == OFFER {
            return Err(invalid("invalid USB direction"));
        }
        if !self.ready || record.kind != DATA {
            self.received += 1;
            if self.received > 128 {
                return Err(invalid("USB control budget exceeded"));
            }
        }
        if record.recipient != self.local {
            return self.stale();
        }
        let source = record.sender;
        let known = self
            .candidates
            .iter()
            .find(|(n, _)| *n == source)
            .map(|(_, probe)| *probe);
        match record.kind {
            SELECT if self.started => {
                if self.selected != Some(source) {
                    if known == Some(false) {
                        return self.stale();
                    }
                    if known.is_none() {
                        if self.candidates.len() >= 4 {
                            return Err(invalid("too many USB generation candidates"));
                        }
                        self.candidates.push((source, self.ready));
                    }
                    if !self.ready {
                        self.selected = Some(source);
                    }
                }
                Ok(Effect::Accept(source))
            }
            READY if self.selected == Some(source) => {
                if !self.ready {
                    self.ready = true;
                    self.received = 0;
                }
                Ok(Effect::Ready)
            }
            READY if self.ready && known == Some(true) => Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "USB peer restarted",
            )),
            READY => self.stale(),
            DATA if self.ready && self.selected == Some(source) => Ok(Effect::Payload(record.body)),
            DATA if self.selected != Some(source) && (!self.ready || known.is_some()) => {
                self.stale()
            }
            CLOSE if self.selected != Some(source) => self.stale(),
            CLOSE => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "USB peer closed link",
            )),
            _ => Err(invalid(
                "USB record is outside its authenticated transport generation",
            )),
        }
    }
    async fn send_control(
        &mut self,
        writer: &Mutex<impl AsyncWrite + Unpin>,
        kind: u8,
        recipient: Nonce,
    ) -> io::Result<()> {
        self.sent += 1;
        if self.sent > 64 {
            return Err(invalid("USB outbound control budget exceeded"));
        }
        Record {
            kind,
            sender: self.local,
            recipient,
            body: vec![],
        }
        .write_to(writer)
        .await?;
        if kind == OFFER {
            self.started = true;
        }
        Ok(())
    }
}

enum Effect {
    Accept(Nonce),
    Ready,
    Payload(Vec<u8>),
    Discard,
}

// Keep polling the IN endpoint when OUT is full, and vice versa. The two
// futures share one owner. A failure or cancellation drops both immediately.
pub(super) async fn run(
    reader: impl AsyncRead + Unpin,
    writer: impl AsyncWrite + Unpin,
    data: DuplexStream,
    ready: oneshot::Sender<()>,
) -> io::Result<()> {
    let writer = Mutex::new(writer);
    let (mut outgoing, incoming) = tokio::io::split(data);
    let (activate, active) = oneshot::channel();
    let input = receive_records(reader, &writer, incoming, ready, activate);
    let output = async {
        // The owner fixes these nonces once. A restart retires this link.
        let (sender, recipient) = active.await.map_err(|_| io::ErrorKind::Interrupted)?;
        let mut bytes = [0; MAX];
        loop {
            let n = outgoing.read(&mut bytes).await?;
            if n == 0 {
                return Ok(());
            }
            Record {
                kind: DATA,
                sender,
                recipient,
                body: bytes[..n].to_vec(),
            }
            .write_to(&writer)
            .await?;
        }
    };
    tokio::select! {
        result = input => result,
        result = output => result,
    }
}

async fn receive_records(
    mut reader: impl AsyncRead + Unpin,
    writer: &Mutex<impl AsyncWrite + Unpin>,
    mut data: impl AsyncWrite + Unpin,
    ready: oneshot::Sender<()>,
    activate: oneshot::Sender<(Nonce, Nonce)>,
) -> io::Result<()> {
    let mut nonce = NONE;
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let mut client = Client::new(nonce)?;
    let mut ready = Some((ready, activate));
    let mut decoder = Decoder::default();
    let mut inbound = [0; MAX];
    let deadline = Instant::now() + START;
    let mut next_offer = Instant::now();
    let mut last_input = Instant::now();
    loop {
        if !client.ready && Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let wake = if client.ready {
            last_input + Duration::from_secs(35)
        } else {
            next_offer.min(deadline)
        };
        let n = tokio::select! {
            biased;
            _ = tokio::time::sleep_until(wake) => {
                if client.ready || Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                tokio::time::timeout_at(deadline, client.send_control(writer, OFFER, NONE)).await??;
                next_offer = Instant::now() + Duration::from_millis(500);
                continue;
            }
            result = reader.read(&mut inbound) => result?,
        };
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if !client.ready {
            client.bytes += n;
            if client.bytes > 1_048_576 {
                return Err(invalid("USB startup byte limit"));
            }
        }
        for b in &inbound[..n] {
            let Some(record) = decoder.feed(*b, !client.ready)? else {
                continue;
            };
            if !client.ready && client.received + decoder.discarded >= 128 {
                return Err(invalid("USB startup record limit"));
            }
            match client.accept(record)? {
                Effect::Accept(peer) => {
                    let end = if client.ready {
                        Instant::now() + WRITE
                    } else {
                        deadline
                    };
                    tokio::time::timeout_at(end, client.send_control(writer, ACCEPT, peer))
                        .await??;
                }
                Effect::Ready => {
                    if let Some((report, activate)) = ready.take() {
                        if Instant::now() >= deadline {
                            return Err(io::ErrorKind::TimedOut.into());
                        }
                        last_input = Instant::now();
                        let peer = client
                            .selected
                            .ok_or_else(|| invalid("missing active USB generation"))?;
                        report.send(()).map_err(|_| io::ErrorKind::Interrupted)?;
                        activate
                            .send((client.local, peer))
                            .map_err(|_| io::ErrorKind::Interrupted)?;
                    }
                }
                Effect::Payload(bytes) => {
                    last_input = Instant::now();
                    timeout(WRITE, data.write_all(&bytes)).await??;
                }
                Effect::Discard => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    fn record(kind: u8, sender: u8, recipient: u8, body: &[u8]) -> Record {
        Record {
            kind,
            sender: [sender; 32],
            recipient: [recipient; 32],
            body: body.to_vec(),
        }
    }

    #[test]
    fn swift_record_escapes_and_stream_recovery_budgets() {
        let value = record(DATA, 1, 2, &[0x7d, 0x7e, 0, 0xff]);
        let mut encoded = value.encode().unwrap();
        assert_eq!(
            STANDARD.encode(&encoded),
            "flNCVUwCBAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIABH1dfV4A/+RkLF5+"
        );
        let mut decoder = Decoder::default();
        let decoded = encoded
            .iter()
            .filter_map(|b| decoder.feed(*b, false).unwrap())
            .collect::<Vec<_>>();
        assert!(decoded == [value]);
        encoded[17] ^= 1;
        assert!(encoded.iter().any(|b| decoder.feed(*b, false).is_err()));
        let mut retry = Decoder::default();
        for _ in 0..8 {
            for b in &encoded {
                assert!(retry.feed(*b, true).unwrap().is_none());
            }
        }
        assert!(encoded.iter().any(|b| retry.feed(*b, true).is_err()));
        let mut prefix = Decoder::default();
        for _ in 0..32921 {
            assert!(prefix.feed(0, true).unwrap().is_none());
        }
        assert!(prefix.feed(0, true).is_err());
    }

    #[test]
    fn stale_input_is_quarantined_and_confirmed_replacement_retires_owner() {
        let mut client = Client::new([1; 32]).unwrap();
        client.started = true;
        assert!(matches!(
            client.accept(record(SELECT, 2, 1, &[])),
            Ok(Effect::Accept(_))
        ));
        assert!(matches!(
            client.accept(record(SELECT, 3, 1, &[])),
            Ok(Effect::Accept(_))
        ));
        assert!(matches!(
            client.accept(record(READY, 2, 1, &[])),
            Ok(Effect::Discard)
        ));
        assert!(!client.ready);
        assert!(matches!(
            client.accept(record(READY, 3, 1, &[])),
            Ok(Effect::Ready)
        ));
        assert!(matches!(
            client.accept(record(DATA, 2, 1, b"stale")),
            Ok(Effect::Discard)
        ));
        assert!(
            matches!(client.accept(record(DATA,3,1,b"fresh")),Ok(Effect::Payload(bytes)) if bytes==b"fresh")
        );
        assert!(matches!(
            client.accept(record(SELECT, 4, 1, &[])),
            Ok(Effect::Accept(_))
        ));
        assert!(client.accept(record(READY, 4, 1, &[])).is_err());
        assert!(client.accept(record(DATA, 5, 1, b"unknown")).is_err());
    }

    async fn read(stream: &mut DuplexStream, decoder: &mut Decoder) -> Record {
        loop {
            if let Some(record) = decoder
                .feed(stream.read_u8().await.unwrap(), false)
                .unwrap()
            {
                return record;
            }
        }
    }

    fn reply(recipient: Nonce, kind: u8, body: Vec<u8>) -> Vec<u8> {
        Record {
            sender: [7; 32],
            recipient,
            kind,
            body,
        }
        .encode()
        .unwrap()
    }

    async fn acknowledge(peer: &mut DuplexStream, decoder: &mut Decoder) -> Nonce {
        let offer = read(peer, decoder).await;
        assert_eq!(offer.kind, OFFER);
        peer.write_all(&reply(offer.sender, SELECT, vec![]))
            .await
            .unwrap();
        let accept = read(peer, decoder).await;
        assert_eq!(
            (accept.kind, accept.sender, accept.recipient),
            (ACCEPT, offer.sender, [7; 32])
        );
        offer.sender
    }

    #[tokio::test]
    async fn close_retires_pending_writes_before_and_after_ready() {
        for connected in [false, true] {
            timeout(Duration::from_secs(3), async {
                let (physical, mut peer) = tokio::io::duplex(256);
                let (reader, writer) = tokio::io::split(physical);
                let (bytes, mut app) = tokio::io::duplex(32768);
                let (ready, mut notice) = oneshot::channel();
                app.write_all(&[0x7e; MAX]).await.unwrap();
                let exchange = async {
                    let mut decoder = Decoder::default();
                    let host = acknowledge(&mut peer, &mut decoder).await;
                    assert_eq!(notice.try_recv(), Err(oneshot::error::TryRecvError::Empty));
                    if connected {
                        peer.write_all(&reply(host, READY, vec![])).await.unwrap();
                        (&mut notice).await.unwrap();
                        assert_eq!(peer.read_u8().await.unwrap(), 0x7e);
                    }
                    peer.write_all(&reply(host, CLOSE, vec![])).await.unwrap();
                    let mut rest = Vec::new();
                    peer.read_to_end(&mut rest).await.unwrap();
                    if !connected {
                        assert!(rest.is_empty());
                        assert!(notice.await.is_err());
                    }
                    assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
                };
                let (result, ()) = tokio::join!(run(reader, writer, bytes, ready), exchange);
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                assert_eq!(error.to_string(), "USB peer closed link");
            })
            .await
            .expect("a closed link must interrupt a pending native write");
        }
    }

    #[tokio::test]
    async fn reads_peer_payload_while_native_bulk_write_is_backpressured() {
        // The two USB bulk endpoints are independent. Force a write to span
        // multiple native reads and require the incoming direction to progress
        // before the peer makes any more room on the outgoing endpoint.
        let (physical, mut peer) = tokio::io::duplex(256);
        let (reader, writer) = tokio::io::split(physical);
        let (bytes, mut app) = tokio::io::duplex(32768);
        let (ready, connected) = oneshot::channel();
        let exchange = async {
            let mut decoder = Decoder::default();
            let host_nonce = acknowledge(&mut peer, &mut decoder).await;
            peer.write_all(&reply(host_nonce, READY, vec![]))
                .await
                .unwrap();
            connected.await.unwrap();

            let outgoing = vec![0x7d; MAX];
            let incoming = vec![0x7e; MAX];
            app.write_all(&outgoing).await.unwrap();
            let start = peer.read_u8().await.unwrap();
            assert_eq!(start, 0x7e);
            assert!(decoder.feed(start, false).unwrap().is_none());
            peer.write_all(&reply(host_nonce, DATA, incoming.clone()))
                .await
                .unwrap();
            let mut received = vec![0; MAX];
            app.read_exact(&mut received).await.unwrap();
            assert_eq!(received, incoming);
            let mut sent = Vec::new();
            while sent.len() < outgoing.len() {
                let next = read(&mut peer, &mut decoder).await;
                assert_eq!(
                    (next.kind, next.sender, next.recipient),
                    (DATA, host_nonce, [7; 32])
                );
                sent.extend_from_slice(&next.body);
            }
            assert_eq!(sent, outgoing);
        };
        tokio::select! {
            result = run(reader, writer, bytes, ready) => panic!("USB owner stopped during exchange: {result:?}"),
            () = exchange => {}
            _ = tokio::time::sleep(WRITE + Duration::from_secs(1)) => panic!("blocked USB read while writing"),
        }
    }

    #[tokio::test]
    async fn host_opens_one_real_yamux_stream_only_after_ready() {
        timeout(Duration::from_secs(5), async {
            let (host, mut peer) = tokio::io::duplex(65536);
            let (reader, writer) = tokio::io::split(host);
            let host = async {
                let link = crate::android::Android::start(
                    uuid::Uuid::new_v4().to_string(),
                    reader,
                    writer,
                )
                .await
                .unwrap();
                let mut stream = link.stream().await.unwrap();
                stream.write_all(b"hello").await.unwrap();
                stream.flush().await.unwrap();
                let mut response = [0; 5];
                stream.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"world");
            };
            let server = async {
                let mut decoder = Decoder::default();
                let host_nonce = acknowledge(&mut peer, &mut decoder).await;
                peer.write_all(&reply(host_nonce, READY, vec![]))
                    .await
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 17 {
                    let next = read(&mut peer, &mut decoder).await;
                    assert_eq!(
                        (next.kind, next.sender, next.recipient),
                        (DATA, host_nonce, [7; 32])
                    );
                    bytes.extend_from_slice(&next.body);
                    while bytes.len() >= 12 && bytes[1] == 2 {
                        let mut pong: Vec<_> = bytes.drain(..12).collect();
                        pong[3] = 2;
                        peer.write_all(&reply(host_nonce, DATA, pong))
                            .await
                            .unwrap();
                    }
                }
                assert_eq!(&bytes[..12], &[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 5]);
                assert_eq!(&bytes[12..17], b"hello");
                let mut body = vec![0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 5];
                body.extend_from_slice(b"world");
                peer.write_all(&reply(host_nonce, DATA, body))
                    .await
                    .unwrap();
            };
            tokio::join!(host, server);
        })
        .await
        .expect("USB handshake deadline");
    }
}
