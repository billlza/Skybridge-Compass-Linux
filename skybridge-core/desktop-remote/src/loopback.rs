//! Isolated loopback peers. These tests open no external endpoint and run no command.
use super::*;
use russh::{
    Channel, ChannelId, Pty,
    keys::{HashAlg, PrivateKey, ssh_key::private::Ed25519Keypair},
    server::{self, Session as Server},
};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

async fn event(session: &mut Session) -> Event {
    timeout(Duration::from_secs(8), session.next_event())
        .await
        .expect("session stalled")
        .expect("session closed")
}
struct TerminalPeer(Arc<AtomicBool>);
impl server::Handler for TerminalPeer {
    type Error = russh::Error;
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        self.0.store(true, Ordering::SeqCst);
        Ok(if user == "viewer" && password == "session fixture" {
            server::Auth::Accept
        } else {
            server::Auth::reject()
        })
    }
    async fn channel_open_session(
        &mut self,
        _: Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Server,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }
    async fn pty_request(
        &mut self,
        id: ChannelId,
        term: &str,
        width: u32,
        height: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Server,
    ) -> Result<(), Self::Error> {
        assert_eq!((term, width, height), ("xterm", 96, 28));
        session.channel_success(id)
    }
    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Server,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        session.data(id, "Welcome\r\n")
    }
    async fn data(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Server,
    ) -> Result<(), Self::Error> {
        session.data(id, data.to_vec())
    }
}

async fn ssh_peer() -> (
    Request,
    String,
    Arc<AtomicBool>,
    tokio::task::JoinHandle<Result<(), russh::Error>>,
) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "").unwrap();
    let pin = key.public_key().fingerprint(HashAlg::Sha256).to_string();
    let attempted = Arc::new(AtomicBool::new(false));
    let peer = TerminalPeer(attempted.clone());
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let config = server::Config {
            keys: vec![key],
            inactivity_timeout: Some(Duration::from_secs(8)),
            ..Default::default()
        };
        server::run_stream(Arc::new(config), tcp, peer).await?.await
    });
    (
        Request {
            protocol: Protocol::Ssh,
            address: "127.0.0.1".into(),
            port,
            username: "viewer".into(),
            password: "session fixture".into(),
            allow_plaintext: false,
            ssh_pin: None,
        },
        pin,
        attempted,
        task,
    )
}
#[tokio::test]
async fn real_ssh_requires_the_exact_host_before_auth_and_only_reports_ready_after_pty() {
    let (request, pin, attempted, server) = ssh_peer().await;
    let mut session = Session::start(request).unwrap();
    let Event::State(State::VerifyHost { fingerprint }) = event(&mut session).await else {
        panic!("expected verification")
    };
    assert_eq!(fingerprint, pin);
    assert!(!attempted.load(Ordering::SeqCst));
    let control = session.control();
    assert!(
        control
            .send(Input::Trust {
                fingerprint: "different".into()
            })
            .is_err()
    );
    assert!(
        control
            .send(Input::Terminal {
                data: "test".into()
            })
            .is_err()
    );
    control.send(Input::Trust { fingerprint }).unwrap();
    loop {
        match event(&mut session).await {
            Event::State(State::Starting) => {}
            Event::State(State::Active) => break,
            Event::State(s) => panic!("SSH state {s:?}"),
            _ => panic!("premature terminal"),
        }
    }
    assert!(attempted.load(Ordering::SeqCst));
    control.send(Input::Resize { cols: 80, rows: 24 }).unwrap();
    control
        .send(Input::Terminal {
            data: "\x1b[34mHello\x1b[0m".into(),
        })
        .unwrap();
    loop {
        let Event::Display(view) = event(&mut session).await else {
            panic!("missing terminal")
        };
        let Display::Text(t) = &*view else {
            panic!("wrong surface")
        };
        assert!(!t.lines.iter().any(|s| s.contains('\x1b')));
        if t.lines.iter().any(|s| s == "Hello") {
            assert_eq!(t.lines.len(), 24);
            break;
        }
    }
    control.stop();
    assert!(matches!(
        event(&mut session).await,
        Event::State(State::Ended { error: None })
    ));
    timeout(Duration::from_secs(4), server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
#[tokio::test]
async fn changed_ssh_pin_stops_before_any_login_message() {
    let (mut request, _, attempted, server) = ssh_peer().await;
    request.ssh_pin = Some(format!("SHA256:{}", "A".repeat(43)));
    let mut session = Session::start(request).unwrap();
    assert!(matches!(
        event(&mut session).await,
        Event::State(State::Ended { error: Some(_) })
    ));
    assert!(!attempted.load(Ordering::SeqCst));
    let status = timeout(Duration::from_secs(4), server)
        .await
        .unwrap()
        .unwrap();
    assert!(status.is_err() || !attempted.load(Ordering::SeqCst));
}

fn viewer(port: u16) -> Request {
    Request {
        protocol: Protocol::Vnc,
        address: "127.0.0.1".into(),
        port,
        username: String::new(),
        password: String::new(),
        allow_plaintext: true,
        ssh_pin: None,
    }
}
#[tokio::test]
async fn vnc_frame_pointer_keyboard_and_disconnect_are_real_wire_operations() {
    let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = socket.accept().await.unwrap();
        stream.write_all(b"RFB 003.008\n").await.unwrap();
        let mut version = [0; 12];
        stream.read_exact(&mut version).await.unwrap();
        assert_eq!(&version, b"RFB 003.008\n");
        stream.write_all(&[1, 1]).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 1);
        stream.write_u32(0).await.unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 1);
        stream.write_all(&[0, 2, 0, 1]).await.unwrap();
        stream.write_all(&[0; 20]).await.unwrap();
        let mut messages = [0; 50];
        stream.read_exact(&mut messages).await.unwrap();
        assert_eq!(&messages[40..], &[3, 0, 0, 0, 0, 0, 0, 2, 0, 1]);
        stream
            .write_all(&[
                0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 12, 35, 59, 0, 129, 150, 10, 0,
            ])
            .await
            .unwrap();
        let mut actions = [0; 24];
        stream.read_exact(&mut actions).await.unwrap();
        assert_eq!(&actions[10..], &[5, 1, 0, 1, 0, 0, 4, 1, 0, 0, 0, 0, 0, 97]);
        // One pixel is copied from its neighbour. Only four coordinate
        // bytes were received, not another eight-byte framebuffer.
        stream
            .write_all(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0])
            .await
            .unwrap();
        let mut next = [0; 18];
        stream.read_exact(&mut next).await.unwrap();
        assert_eq!(&next[10..], &[4, 0, 0, 0, 0, 0, 0, 97]);
    });
    let mut session = Session::start(viewer(port)).unwrap();
    assert!(matches!(
        event(&mut session).await,
        Event::State(State::Active)
    ));
    let Event::Display(frame) = event(&mut session).await else {
        panic!("no frame")
    };
    let Display::Picture(p) = &*frame else {
        panic!("wrong display")
    };
    assert_eq!(p.bgra, [12, 35, 59, 255, 129, 150, 10, 255]);
    assert!(p.stats.is_none());
    let control = session.control();
    control
        .send(Input::Pointer {
            x: 1,
            y: 0,
            mask: 1,
        })
        .unwrap();
    control
        .send(Input::Key {
            down: true,
            keysym: 97,
        })
        .unwrap();
    let Event::Display(next) = event(&mut session).await else {
        panic!("no CopyRect update")
    };
    let Display::Picture(copy) = &*next else {
        panic!("wrong display")
    };
    assert_eq!(copy.bgra, [129, 150, 10, 255, 129, 150, 10, 255]);
    let stats = copy.stats.expect("second update provides a sample");
    assert_eq!(stats.payload_bytes(), 4);
    assert!(stats.frame_ms() > 0.0 && stats.mbps() > 0.0);
    assert!((stats.mbps() * stats.frame_ms() * 1000.0 - 32.0).abs() < 1e-7);
    control
        .send(Input::Key {
            down: false,
            keysym: 97,
        })
        .unwrap();
    assert!(matches!(
        event(&mut session).await,
        Event::State(State::Ended { error: Some(_) })
    ));
    peer.await.unwrap();
}

#[tokio::test]
async fn vnc_password_never_falls_back_to_no_authentication() {
    let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let mut request = viewer(socket.local_addr().unwrap().port());
    request.allow_plaintext = false;
    assert!(request.validate().is_err());
    request.allow_plaintext = true;
    request.password = "fixture".into();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = socket.accept().await.unwrap();
        stream.write_all(b"RFB 003.008\n").await.unwrap();
        let mut version = [0; 12];
        stream.read_exact(&mut version).await.unwrap();
        stream.write_all(&[1, 1]).await.unwrap();
        assert_eq!(stream.read(&mut version).await.unwrap(), 0);
    });
    let mut session = Session::start(request).unwrap();
    assert!(matches!(
        event(&mut session).await,
        Event::State(State::Ended { error: Some(_) })
    ));
    peer.await.unwrap();
}
