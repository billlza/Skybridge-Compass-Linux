use super::*;
use crate::{Protocol, State};
use openh264::{encoder::Encoder, formats::YUVBuffer, nal_units};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream},
    sync::{mpsc, watch},
};

fn input() -> Request {
    Request {
        protocol: Protocol::Camera,
        address: "rtsp://192.168.10.20/live/".into(),
        port: 0,
        username: "observer".into(),
        password: "fixture value".into(),
        allow_plaintext: true,
        ssh_pin: None,
    }
}
fn reply(text: &str) -> wire::Response {
    wire::Response::parse(
        format!("RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: {text}").as_bytes(),
    )
    .unwrap()
}

#[test]
fn authentication_prefers_sha_and_never_sends_clear_password_over_rtsp() {
    let mut auth = auth::Authentication::default();
    let mut request = input();
    assert!(
        auth.challenge(&request, &reply("Basic realm=\"local\""), false)
            .is_err()
    );
    assert!(auth.challenge(&request,&reply("Digest realm=\"camera\", nonce=\"n\", algorithm=SHA-512, qop=auth, Basic realm=\"local\""),true).is_err());
    let combined = reply(
        "Digest realm=\"old\", nonce=\"n\", algorithm=MD5, qop=auth, Digest realm=\"cam,1\", nonce=\"n2\", algorithm=SHA-256, qop=\"auth,auth-int\"",
    );
    auth.challenge(&request, &combined, false).unwrap();
    let header = auth.header(&request, "DESCRIBE", &request.address).unwrap();
    assert!(
        header.contains("algorithm=SHA-256")
            && header.contains("realm=\"cam,1\"")
            && header.contains("nc=00000001")
    );
    assert!(!header.contains(&request.password));
    let wrong =
        reply("Digest realm=\"other\", nonce=\"next\", algorithm=SHA-256, qop=auth, stale=true");
    assert!(auth.challenge(&request, &wrong, false).is_err());
    let fresh =
        reply("Digest realm=\"cam,1\", nonce=\"next\", algorithm=SHA-256, qop=auth, stale=true");
    auth.challenge(&request, &fresh, false).unwrap();
    assert!(auth.challenge(&request, &fresh, false).is_err());
    request.allow_plaintext = false;
    assert!(Endpoint::parse(&request).is_err());
    request.address = "rtsps://10.1.2.3/".into();
    auth = auth::Authentication::default();
    auth.challenge(&request, &reply("Basic realm=\"local\""), true)
        .unwrap();
    assert!(
        auth.header(&request, "DESCRIBE", &request.address)
            .unwrap()
            .starts_with("Authorization: Basic ")
    );
    request.password.clear();
    assert!(Endpoint::parse(&request).is_err());
}
#[test]
fn control_transport_and_sequences_never_escape_the_selected_origin() {
    let endpoint = Endpoint::parse(&input()).unwrap();
    let mut response=wire::Response::parse(b"RTSP/1.0 200 OK\r\nContent-Type: application/sdp\r\nCSeq: 123\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-3").unwrap();
    assert!(response.interleaved().is_err());
    assert!(response.check(12).is_err());
    for bad in [
        "rtsp://10.0.0.2/a",
        "rtsps://192.168.10.20:554/",
        "rtsp://user@192.168.10.20/",
        "*",
    ] {
        response.body = format!(
            "v=0\r\nm=video 5004 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:{bad}\r\n"
        )
        .into_bytes();
        assert!(Track::from_response(&endpoint, &response).is_err());
    }
}
async fn request(stream: &mut BufReader<DuplexStream>) -> String {
    let mut message = String::new();
    loop {
        let n = stream.read_line(&mut message).await.unwrap();
        assert!(n != 0 && message.len() < 32768);
        if message.ends_with("\r\n\r\n") {
            break;
        }
    }
    message
}
fn encoded() -> Vec<Vec<u8>> {
    let mut encoder = Encoder::new().unwrap();
    let bytes = encoder.encode(&YUVBuffer::new(64, 48)).unwrap().to_vec();
    nal_units(&bytes)
        .map(|unit| {
            let start = unit.iter().position(|&b| b == 1).unwrap() + 1;
            unit[start..].to_vec()
        })
        .collect()
}
#[tokio::test]
async fn describe_setup_play_decoded_pixels_and_bounded_teardown() {
    timeout(Duration::from_secs(12),async{
        let (client,peer)=tokio::io::duplex(8192);
        let mut io=BufReader::new(peer);
        let request_input=input();
        let endpoint=Endpoint::parse(&request_input).unwrap();
        let (cancel,stop)=watch::channel(false);
        let (state,mut phases)=watch::channel(State::Starting);
        let (screen,mut frames)=watch::channel(None);
        let (_tx,input)=mpsc::channel(2);
        let (_approved,trust)=watch::channel(None);
        let worker=Worker{state,screen,cancel:stop,input,trust};
        let task=tokio::spawn(stream(request_input,endpoint,worker,Connection::new(client)));
        let describe=request(&mut io).await;
        assert!(describe.starts_with("DESCRIBE rtsp://192.168.10.20/live/ RTSP/1.0"));
        assert!(!describe.contains("Authorization"));
        io.get_mut().write_all(b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Digest realm=\"test\", nonce=\"initial\", algorithm=SHA-256, qop=\"auth\"\r\n\r\n").await.unwrap();
        let second=request(&mut io).await;
        assert!(second.contains("Authorization: Digest ")&&!second.contains("fixture value"));
        let body="v=0\r\na=control:*\r\nm=audio 4080 RTP/AVP 0\r\nm=video 4082 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\na=fmtp:96 packetization-mode=1\r\n";
        let full=format!("RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: {}\r\n\r\n{body}",body.len());
        for bytes in full.as_bytes().chunks(9){io.get_mut().write_all(bytes).await.unwrap();}
        let setup=request(&mut io).await;
        assert!(setup.starts_with("SETUP rtsp://192.168.10.20/live/track1 ")&&setup.contains("interleaved=0-1"));
        io.get_mut().write_all(b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: camera-1;timeout=60\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n").await.unwrap();
        let play=request(&mut io).await;
        assert!(play.starts_with("PLAY ")&&play.contains("Session: camera-1"));
        io.get_mut().write_all(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: camera-1\r\n\r\n").await.unwrap();
        assert!(matches!(*phases.borrow(),State::Starting));
        let nals=encoded();
        assert!(nals.len()>=3);
        for (index,nal) in nals.iter().enumerate(){
            let marker=if index+1==nals.len(){128}else{0};
            let [a,b]=u16::try_from(nal.len()+12).unwrap().to_be_bytes();
            io.get_mut().write_all(&[b'$',0,a,b,128,marker|96,0,index as u8,0,0,0,1,0,0,0,44]).await.unwrap();
            io.get_mut().write_all(nal).await.unwrap();
        }
        frames.changed().await.unwrap();
        phases.changed().await.unwrap();
        assert!(matches!(*phases.borrow(),State::Active));
        {
            let view=frames.borrow();
            let Some(Display::Picture(frame))=view.as_deref() else{panic!("missing pixels")};
            assert_eq!((frame.width,frame.height,frame.bgra.len()),(64,48,64*48*4));
            assert!(frame.bgra.iter().skip(3).step_by(4).all(|a|*a==255));
        }
        cancel.send(true).unwrap();
        let end=request(&mut io).await;
        assert!(end.starts_with("TEARDOWN ")&&end.contains("Session: camera-1"));
        io.get_mut().write_all(b"RTSP/1.0 200 OK\r\nCSeq: 5\r\n\r\n").await.unwrap();
        task.await.unwrap().unwrap();
    }).await.unwrap();
}
