//! Android accessory record alignment and the client side of USBLinkEpochProtocol.
//! The physical generation is a liveness check. It never authenticates an account.
use crate::invalid;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::oneshot,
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
    async fn send(
        &mut self,
        writer: &mut (impl AsyncWrite + Unpin),
        kind: u8,
        recipient: Nonce,
        body: Vec<u8>,
    ) -> io::Result<()> {
        if kind != DATA {
            self.sent += 1;
            if self.sent > 64 {
                return Err(invalid("USB outbound control budget exceeded"));
            }
        }
        let bytes = Record {
            kind,
            sender: self.local,
            recipient,
            body,
        }
        .encode()?;
        timeout(WRITE, async {
            for part in bytes.chunks(MAX) {
                writer.write_all(part).await?;
            }
            writer.flush().await
        })
        .await??;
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

// A single writer owns the physical link. Inbound frames are not delivered before the
// matching ACCEPT has actually flushed. Bytes arriving during a write stay in the bounded
// native reader until the same owner can process them. No dispatch is retried after a write.
pub(super) async fn run(
    mut reader: impl AsyncRead + Unpin,
    mut writer: impl AsyncWrite + Unpin,
    mut data: DuplexStream,
    ready: oneshot::Sender<()>,
) -> io::Result<()> {
    let mut nonce = NONE;
    getrandom::fill(&mut nonce).map_err(io::Error::other)?;
    let mut client = Client::new(nonce)?;
    let mut ready = Some(ready);
    let mut decoder = Decoder::default();
    let mut inbound = [0; MAX];
    let mut outbound = [0; MAX];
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
        tokio::select! {
            biased;
            _=tokio::time::sleep_until(wake)=>{
                if client.ready || Instant::now()>=deadline{return Err(io::ErrorKind::TimedOut.into());}
                tokio::time::timeout_at(deadline,client.send(&mut writer,OFFER,NONE,vec![])).await??;
                next_offer=Instant::now()+Duration::from_millis(500);
            }
            result=reader.read(&mut inbound)=>{
                let n=result?;
                if n==0{return Err(io::ErrorKind::UnexpectedEof.into());}
                if !client.ready{
                    client.bytes+=n;
                    if client.bytes>1_048_576{return Err(invalid("USB startup byte limit"));}
                }
                for b in &inbound[..n]{
                    let Some(record)=decoder.feed(*b,!client.ready)? else {continue};
                    if !client.ready && client.received+decoder.discarded>=128{return Err(invalid("USB startup record limit"));}
                    match client.accept(record)?{
                        Effect::Accept(peer)=>{
                            let end=if client.ready{Instant::now()+WRITE}else{deadline};
                            tokio::time::timeout_at(end,client.send(&mut writer,ACCEPT,peer,vec![])).await??;
                        }
                        Effect::Ready=>{
                            if let Some(report)=ready.take(){
                                if Instant::now()>=deadline{return Err(io::ErrorKind::TimedOut.into());}
                                last_input=Instant::now();
                                report.send(()).map_err(|_|io::ErrorKind::Interrupted)?;
                            }
                        }
                        Effect::Payload(bytes)=>{
                            last_input=Instant::now();
                            timeout(WRITE,data.write_all(&bytes)).await??;
                        }
                        Effect::Discard=>{}
                    }
                }
            }
            result=data.read(&mut outbound), if client.ready=>{
                let n=result?;
                if n==0{return Ok(());}
                let peer=client.selected.ok_or_else(||invalid("missing active USB generation"))?;
                client.send(&mut writer,DATA,peer,outbound[..n].to_vec()).await?;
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
                let offer = read(&mut peer, &mut decoder).await;
                assert_eq!(offer.kind, OFFER);
                let reply = |kind, body| {
                    Record {
                        sender: [7; 32],
                        recipient: offer.sender,
                        kind,
                        body,
                    }
                    .encode()
                    .unwrap()
                };
                peer.write_all(&reply(SELECT, vec![])).await.unwrap();
                let accept = read(&mut peer, &mut decoder).await;
                assert_eq!(
                    (accept.kind, accept.sender, accept.recipient),
                    (ACCEPT, offer.sender, [7; 32])
                );
                peer.write_all(&reply(READY, vec![])).await.unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 17 {
                    let next = read(&mut peer, &mut decoder).await;
                    assert_eq!(
                        (next.kind, next.sender, next.recipient),
                        (DATA, offer.sender, [7; 32])
                    );
                    bytes.extend_from_slice(&next.body);
                    while bytes.len() >= 12 && bytes[1] == 2 {
                        let mut pong: Vec<_> = bytes.drain(..12).collect();
                        pong[3] = 2;
                        peer.write_all(&reply(DATA, pong)).await.unwrap();
                    }
                }
                assert_eq!(&bytes[..12], &[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 5]);
                assert_eq!(&bytes[12..17], b"hello");
                let mut body = vec![0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 5];
                body.extend_from_slice(b"world");
                peer.write_all(&reply(DATA, body)).await.unwrap();
            };
            tokio::join!(host, server);
        })
        .await
        .expect("USB handshake deadline");
    }
}
