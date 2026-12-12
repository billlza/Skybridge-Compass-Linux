//! Bounded RTSP/1.0 and interleaved binary framing. A timer or UI cancel
//! interrupting a read cannot lose the prefix of the next message.
use super::{auth::Authentication, endpoint::Endpoint};
use crate::{Request, closed, invalid};
use rustls_platform_verifier::BuilderVerifierExt;
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, crypto::aws_lc_rs, pki_types::ServerName},
};
use zeroize::Zeroizing;
const HEADER: usize = 32 * 1024;
const BODY: usize = 256 * 1024;
const BUFFER: usize = 512 * 1024;
trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

pub(super) struct Response {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl Response {
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter_map(move |(k, v)| (k == name).then_some(v.as_str()))
    }
    pub fn one<'a>(&'a self, name: &'a str) -> io::Result<Option<&'a str>> {
        let mut iter = self.all(name);
        let first = iter.next();
        if iter.next().is_some() {
            return Err(invalid("Ambiguous RTSP response header"));
        }
        Ok(first)
    }
    pub fn required<'a>(&'a self, name: &'a str) -> io::Result<&'a str> {
        self.one(name)?
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid("Missing RTSP response header"))
    }
    pub fn check(&self, sequence: u32) -> io::Result<()> {
        if decimal(self.required("cseq")?)? != sequence {
            return Err(invalid("RTSP sequence mismatch"));
        }
        Ok(())
    }
    pub fn success(&self) -> io::Result<()> {
        match self.status {
            200..=299 => Ok(()),
            401 | 403 => Err(crate::denied("Camera access was denied")),
            _ => Err(io::Error::other(format!(
                "Camera returned RTSP {}",
                self.status
            ))),
        }
    }
    pub fn session(&self) -> io::Result<(String, Duration)> {
        let mut fields = self.required("session")?.split(';').map(str::trim);
        let id = fields
            .next()
            .ok_or_else(|| invalid("RTSP session is missing"))?;
        if id.is_empty()
            || id.len() > 256
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+~".contains(&b))
        {
            return Err(invalid("Invalid RTSP session"));
        }
        let mut ttl = None;
        for field in fields {
            if let Some((name, value)) = field.split_once('=')
                && name.eq_ignore_ascii_case("timeout")
            {
                let secs = decimal(value)?;
                if secs == 0 || ttl.replace(secs).is_some() {
                    return Err(invalid("Invalid RTSP session timeout"));
                }
            }
        }
        Ok((
            id.into(),
            Duration::from_millis(u64::from(ttl.unwrap_or(60).min(60)) * 500),
        ))
    }
    pub fn interleaved(&self) -> io::Result<()> {
        let value = self.required("transport")?.to_ascii_lowercase();
        let parts: Vec<_> = value.split(';').map(str::trim).collect();
        if value.contains(',')
            || parts.first() != Some(&"rtp/avp/tcp")
            || parts.contains(&"multicast")
            || !parts.contains(&"unicast")
            || parts
                .iter()
                .filter(|s| s.starts_with("interleaved="))
                .count()
                != 1
            || !parts.contains(&"interleaved=0-1")
        {
            return Err(invalid(
                "The camera did not accept interleaved unicast RTP over TCP",
            ));
        }
        Ok(())
    }
    pub(super) fn parse(header: &[u8]) -> io::Result<Self> {
        if header.len() > HEADER
            || !header
                .iter()
                .all(|&b| b == 9 || b == 10 || b == 13 || (32..=126).contains(&b))
        {
            return Err(invalid("Invalid RTSP header"));
        }
        let mut lines = std::str::from_utf8(header)
            .map_err(|_| invalid("Invalid RTSP response"))?
            .split("\r\n");
        let status_line = lines.next().ok_or_else(|| invalid("Missing RTSP status"))?;
        if status_line.contains(['\r', '\n']) {
            return Err(invalid("Invalid RTSP status line"));
        }
        let mut parts = status_line.split_ascii_whitespace();
        if parts.next() != Some("RTSP/1.0") {
            return Err(invalid("Expected RTSP/1.0 response"));
        }
        let status = parts
            .next()
            .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
            .filter(|s| *s >= 100)
            .ok_or_else(|| invalid("Invalid RTSP status code"))?;
        let mut headers = vec![];
        for line in lines {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| invalid("Malformed RTSP header"))?;
            if headers.len() >= 128
                || name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                || value.contains(['\r', '\n'])
            {
                return Err(invalid("Invalid RTSP header field"));
            }
            headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
        }
        Ok(Self {
            status,
            headers,
            body: vec![],
        })
    }
}
fn decimal(s: &str) -> io::Result<u32> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid("Invalid RTSP number"));
    }
    s.parse().map_err(|_| invalid("Invalid RTSP number"))
}
pub(super) enum Packet {
    Reply(Response),
    Rtp(Vec<u8>),
    Rtcp,
}
pub(super) struct Connection {
    stream: Box<dyn Transport>,
    buffer: Vec<u8>,
    start: usize,
    sequence: u32,
    pub auth: Authentication,
}
impl Connection {
    pub async fn open(endpoint: &Endpoint) -> io::Result<Self> {
        let tcp = TcpStream::connect(endpoint.address).await?;
        tcp.set_nodelay(true)?;
        if !endpoint.secure {
            return Ok(Self::new(tcp));
        }
        let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid("RTSPS protocol setup failed"))?
            .with_platform_verifier()
            .map_err(|_| invalid("System certificate verification unavailable"))?
            .with_no_client_auth();
        let secure = TlsConnector::from(Arc::new(config))
            .connect(ServerName::IpAddress(endpoint.address.ip().into()), tcp)
            .await
            .map_err(|_| {
                crate::denied("RTSPS connection or system certificate validation failed")
            })?;
        Ok(Self::new(secure))
    }
    pub fn new<T: AsyncRead + AsyncWrite + Unpin + Send + 'static>(stream: T) -> Self {
        Self {
            stream: Box::new(stream),
            buffer: Vec::with_capacity(65536),
            start: 0,
            sequence: 0,
            auth: Authentication::default(),
        }
    }
    pub async fn send(
        &mut self,
        request: &Request,
        method: &str,
        uri: &str,
        session: Option<&str>,
    ) -> io::Result<u32> {
        let next = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("Camera sequence exhausted"))?;
        let auth = self.auth.header(request, method, uri)?;
        let header = match method {
            "DESCRIBE" => "Accept: application/sdp\r\n",
            "SETUP" => "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n",
            "PLAY" | "OPTIONS" | "TEARDOWN" => "",
            _ => return Err(invalid("Unsupported RTSP operation")),
        };
        let mut bytes = Zeroizing::new(format!(
            "{method} {uri} RTSP/1.0\r\nCSeq: {next}\r\nUser-Agent: SkyBridgeCameraKit/1\r\n{header}"
        ));
        if let Some(id) = session {
            bytes.push_str("Session: ");
            bytes.push_str(id);
            bytes.push_str("\r\n");
        }
        bytes.push_str(&auth);
        bytes.push_str("\r\n");
        if bytes.len() > HEADER {
            return Err(invalid("Camera request too large"));
        }
        self.stream.write_all(bytes.as_bytes()).await?;
        self.stream.flush().await?;
        self.sequence = next;
        Ok(next)
    }
    fn parse(&mut self) -> io::Result<Option<Packet>> {
        let bytes = &self.buffer[self.start..];
        if bytes.is_empty() {
            return Ok(None);
        }
        if bytes[0] == b'$' {
            if bytes.len() < 4 {
                return Ok(None);
            }
            let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            if len == 0 || bytes[1] > 1 {
                return Err(invalid("Unexpected camera interleaved channel or length"));
            }
            if bytes.len() < 4 + len {
                return Ok(None);
            }
            self.start += 4 + len;
            return Ok(Some(if bytes[1] == 0 {
                Packet::Rtp(bytes[4..4 + len].to_vec())
            } else {
                Packet::Rtcp
            }));
        }
        let Some(end) = bytes.windows(4).position(|s| s == b"\r\n\r\n") else {
            if bytes.len() > HEADER {
                return Err(invalid("Camera response header too large"));
            }
            return Ok(None);
        };
        let mut reply = Response::parse(&bytes[..end])?;
        if reply.one("transfer-encoding")?.is_some() {
            return Err(invalid("Unsupported RTSP transfer encoding"));
        }
        let len = reply
            .one("content-length")?
            .map(decimal)
            .transpose()?
            .unwrap_or(0) as usize;
        if len > BODY {
            return Err(invalid("RTSP response exceeds the body limit"));
        }
        if bytes.len() < end + 4 + len {
            return Ok(None);
        }
        reply.body = bytes[end + 4..end + 4 + len].to_vec();
        self.start += end + 4 + len;
        Ok(Some(Packet::Reply(reply)))
    }
    pub async fn next(&mut self) -> io::Result<Packet> {
        loop {
            if let Some(packet) = self.parse()? {
                return Ok(packet);
            }
            if self.start != 0 {
                self.buffer.drain(..self.start);
                self.start = 0;
            }
            let mut chunk = [0; 16384];
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(closed());
            }
            if n + self.buffer.len() > BUFFER {
                return Err(invalid("Camera receive buffer exhausted"));
            }
            self.buffer.extend_from_slice(&chunk[..n]);
        }
    }
    pub async fn request(
        &mut self,
        request: &Request,
        method: &str,
        url: &str,
        session: Option<&str>,
    ) -> io::Result<Response> {
        tokio::time::timeout(Duration::from_secs(10), async {
            let seq = self.send(request, method, url, session).await?;
            let Packet::Reply(reply) = self.next().await? else {
                return Err(invalid("Media preceded RTSP response"));
            };
            reply.check(seq)?;
            Ok(reply)
        })
        .await?
    }
}
