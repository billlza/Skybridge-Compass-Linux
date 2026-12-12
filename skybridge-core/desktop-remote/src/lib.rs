//! Native interactive sessions shared by the Linux and Windows applications.
//! A single producer owns each transport. A bounded mailbox carries actions,
//! and the display only retains the newest terminal screen or decoded frame.
mod camera;
#[cfg(feature = "ffi")]
mod ffi;
mod metrics;
mod ssh;
mod vnc;

pub use metrics::PictureStats;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Error, ErrorKind},
    net::IpAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, watch},
    time::timeout,
};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Ssh,
    Vnc,
    Camera,
}

/// Passwords are never formatted, echoed, serialized back or reused for retry.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub allow_plaintext: bool,
    pub ssh_pin: Option<String>,
}
impl Drop for Request {
    fn drop(&mut self) {
        self.password.zeroize();
        self.address.zeroize();
    }
}

pub fn normalize_host(raw: &str) -> io::Result<String> {
    if raw.is_empty() || raw.len() > 253 || raw.trim() != raw {
        return Err(invalid("Invalid host"));
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return inner
            .parse::<std::net::Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| invalid("Invalid IPv6 address"));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if raw.bytes().all(|b| b == b'.' || b.is_ascii_digit())
        || raw.split('.').any(|part| {
            part.is_empty()
                || part.len() > 63
                || part.starts_with('-')
                || part.ends_with('-')
                || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid(
            "Enter a DNS name or IP address without a scheme, credentials or port",
        ));
    }
    Ok(raw.to_ascii_lowercase())
}
/// An opaque lookup key scoped to the normalized host and exact port.
pub fn host_key_id(host: &str, port: u16) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    if port == 0 {
        return Err(invalid("Invalid port"));
    }
    Ok(hex::encode(Sha256::digest(format!(
        "ssh/{}/{port}",
        normalize_host(host)?
    ))))
}
impl Request {
    fn validate(&mut self) -> io::Result<()> {
        if self.username.len() > 255
            || self.username.chars().any(char::is_control)
            || self.password.len() > 16384
            || self.password.contains('\0')
        {
            return Err(invalid("Invalid credentials"));
        }
        if self.protocol != Protocol::Ssh && self.ssh_pin.is_some() {
            return Err(invalid("Unexpected SSH authority"));
        }
        if self.protocol == Protocol::Camera {
            camera::Endpoint::parse(self)?;
            return Ok(());
        }
        if self.port == 0 {
            return Err(invalid("Port must be in 1..65535"));
        }
        self.address = normalize_host(&self.address)?;
        match self.protocol {
            Protocol::Ssh => {
                if self.username.trim().is_empty()
                    || self.allow_plaintext
                    || self.ssh_pin.as_ref().is_some_and(|s| !ssh::valid_pin(s))
                {
                    return Err(invalid(
                        "SSH requires a username and a valid host key policy",
                    ));
                }
            }
            Protocol::Vnc => {
                if !self.allow_plaintext {
                    return Err(invalid("Confirm the unencrypted VNC transport first"));
                }
                if !self.username.is_empty() || self.password.len() > 8 {
                    return Err(invalid(
                        "VNC classic authentication accepts at most eight password bytes and no username",
                    ));
                }
            }
            Protocol::Camera => return Err(invalid("Unexpected camera endpoint")),
        }
        Ok(())
    }

    async fn dial(&self) -> io::Result<TcpStream> {
        let stream = timeout(
            Duration::from_secs(10),
            TcpStream::connect((self.address.as_str(), self.port)),
        )
        .await??;
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}
fn invalid(s: &'static str) -> Error {
    Error::new(ErrorKind::InvalidData, s)
}
fn denied(s: &'static str) -> Error {
    Error::new(ErrorKind::PermissionDenied, s)
}
fn closed() -> Error {
    Error::new(ErrorKind::BrokenPipe, "The remote session closed")
}
fn dimensions(width: usize, height: usize) -> io::Result<usize> {
    if width == 0 || height == 0 || width > 8192 || height > 8192 || width * height > 4096 * 2304 {
        return Err(invalid("Remote picture exceeds the desktop frame limits"));
    }
    Ok(width * height * 4)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Input {
    Trust { fingerprint: String },
    Terminal { data: String },
    Resize { cols: u16, rows: u16 },
    Key { down: bool, keysym: u32 },
    Pointer { x: u16, y: u16, mask: u8 },
}
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum State {
    Starting,
    VerifyHost { fingerprint: String },
    Active,
    Ended { error: Option<String> },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Terminal {
    pub lines: Vec<String>,
    pub row: u16,
    pub column: u16,
    pub hide_cursor: bool,
    pub application_cursor: bool,
}
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
    pub stats: Option<PictureStats>,
}
pub enum Display {
    Picture(Frame),
    Text(Terminal),
}
pub enum Event {
    State(State),
    Display(Arc<Display>),
}

struct Worker {
    state: watch::Sender<State>,
    screen: watch::Sender<Option<Arc<Display>>>,
    input: mpsc::Receiver<Input>,
    cancel: watch::Receiver<bool>,
    trust: watch::Receiver<Option<String>>,
}
impl Worker {
    fn active(&self) {
        self.state.send_replace(State::Active);
    }
    fn show(&self, picture: Display) -> io::Result<()> {
        self.screen
            .send(Some(Arc::new(picture)))
            .map_err(|_| closed())
    }
}

#[derive(Clone)]
pub struct Control {
    protocol: Protocol,
    state: watch::Receiver<State>,
    input: mpsc::Sender<Input>,
    cancel: watch::Sender<bool>,
    trust: watch::Sender<Option<String>>,
}
impl Control {
    /// Nonblocking input. No input is accepted before the protocol-specific
    /// authenticated state. Trust decisions cannot be sent as terminal bytes.
    pub fn send(&self, command: Input) -> io::Result<()> {
        if *self.cancel.borrow() {
            return Err(closed());
        }
        let phase = self.state.borrow();
        if let Input::Trust { fingerprint } = &command {
            if self.protocol != Protocol::Ssh
                || !matches!(&*phase,State::VerifyHost{fingerprint:expected} if expected==fingerprint)
            {
                return Err(denied(
                    "SSH trust decision no longer matches the pending host",
                ));
            }
            return self
                .trust
                .send(Some(fingerprint.clone()))
                .map_err(|_| closed());
        }
        if !matches!(*phase, State::Active) {
            return Err(closed());
        }
        match (self.protocol, &command) {
            (Protocol::Vnc, Input::Key { keysym, .. }) if *keysym != 0 => {}
            (Protocol::Vnc, Input::Pointer { mask, .. }) if *mask < 128 => {}
            (Protocol::Ssh, Input::Terminal { data })
                if !data.is_empty() && data.len() <= 16384 => {}
            (
                Protocol::Ssh,
                Input::Resize {
                    cols: 40..=240,
                    rows: 10..=100,
                },
            ) => {}
            _ => return Err(invalid("Unsupported or oversized input for this session")),
        }
        self.input.try_send(command).map_err(|e| match e {
            mpsc::error::TrySendError::Closed(_) => closed(),
            mpsc::error::TrySendError::Full(_) => {
                Error::new(ErrorKind::WouldBlock, "Remote input queue is full")
            }
        })
    }
    pub fn stop(&self) {
        self.cancel.send_replace(true);
    }
}
pub struct Session {
    control: Control,
    state: watch::Receiver<State>,
    screen: watch::Receiver<Option<Arc<Display>>>,
    terminal: bool,
}
impl Session {
    /// Must be called on the owning Tokio runtime.
    pub fn start(mut request: Request) -> io::Result<Self> {
        request.validate()?;
        let (state, states) = watch::channel(State::Starting);
        let (screen, frames) = watch::channel(None);
        let (input, commands) = mpsc::channel(128);
        let (cancel, stop) = watch::channel(false);
        let (trust, approval) = watch::channel(None);
        let control = Control {
            protocol: request.protocol,
            state: states.clone(),
            input,
            cancel,
            trust,
        };
        let worker = Worker {
            state: state.clone(),
            screen,
            input: commands,
            cancel: stop,
            trust: approval,
        };
        tokio::spawn(async move {
            let result = match request.protocol {
                Protocol::Camera => camera::run(request, worker).await,
                Protocol::Ssh => ssh::run(request, worker).await,
                Protocol::Vnc => vnc::run(request, worker).await,
            };
            state.send_replace(State::Ended {
                error: result.err().map(|err| err.to_string()),
            });
        });
        Ok(Self {
            control,
            state: states,
            screen: frames,
            terminal: false,
        })
    }
    pub fn control(&self) -> Control {
        self.control.clone()
    }
    pub async fn next_event(&mut self) -> Option<Event> {
        if self.terminal {
            return None;
        }
        let phase = tokio::select! {
            biased;
            result=self.state.changed()=>{
                if result.is_ok(){ self.state.borrow_and_update().clone() }
                else {State::Ended{error:Some("The session worker stopped unexpectedly".into())}}
            },
            update=self.screen.changed()=>{
                if update.is_ok() && let Some(frame)=self.screen.borrow_and_update().clone(){
                    return Some(Event::Display(frame));
                }
                match self.state.changed().await {
                    Ok(())=>self.state.borrow_and_update().clone(),
                    Err(_)=>State::Ended{error:Some("The session worker stopped unexpectedly".into())},
                }
            },
        };
        self.terminal = matches!(phase, State::Ended { .. });
        Some(Event::State(phase))
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.control.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn manual_hosts_are_scoped_to_the_exact_endpoint() {
        for raw in [
            "",
            " server",
            "-p",
            "user@host",
            "localhost:22",
            "abc\r\n",
            "host/path",
            "0x01.0.0.1:22",
            "127.1",
            "1.2.3.456",
            "[fe80::1%eth0]",
        ] {
            assert!(normalize_host(raw).is_err(), "{raw:?}");
        }
        assert_eq!(normalize_host("[::1]").unwrap(), "::1");
        assert_eq!(
            host_key_id("LOCALHOST", 22).unwrap(),
            host_key_id("localhost", 22).unwrap()
        );
        assert_ne!(
            host_key_id("localhost", 22).unwrap(),
            host_key_id("localhost", 2222).unwrap()
        );
    }
}

#[cfg(test)]
mod loopback;
