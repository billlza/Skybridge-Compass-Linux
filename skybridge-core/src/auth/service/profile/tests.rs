use super::super::{AuthEndpoint, NebulaIdGenerator, tests::test_session};
use super::*;
use serde_json::{Value, json};
use time::UtcDateTime;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

const SUBJECT: &str = "72c071e4-1936-48a5-bf49-db65b00d5669";
const OTHER: &str = "02690215-779b-47f8-9fe5-c6c99cb491be";
const MARKERS: &[u8] = &[0xff, 0xd8, 1, 2, 3, 0xff, 0xd9];

fn fixture(url: String) -> AuthenticationService {
    let mut session = test_session(UtcDateTime::from_unix_timestamp(4102444800).unwrap());
    session.user.user_id = SUBJECT.into();
    AuthenticationService {
        client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap(),
        endpoints: AuthEndpoint::default(),
        id_generator: NebulaIdGenerator::auto().unwrap(),
        current_session: Some(session),
        supabase_config: Some(SupabaseConfig {
            url,
            anon_key: "local-test-only".into(),
        }),
    }
}

fn request(service: &AuthenticationService) -> AccountRequest<'_> {
    AccountRequest {
        service,
        config: service.supabase_config.as_ref().unwrap(),
        session: service.current_session.as_ref().unwrap(),
    }
}

async fn read(listener: &TcpListener) -> (TcpStream, String, Vec<u8>) {
    let (stream, remote) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    assert!(remote.ip().is_loopback());
    let mut reader = BufReader::new(stream);
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        assert!(reader.read_line(&mut head).await.unwrap() > 0 && head.len() < 4096);
    }
    let normalized = head.to_ascii_lowercase();
    assert!(normalized.contains("\r\napikey: local-test-only\r\n"));
    assert!(normalized.contains("\r\nauthorization: bearer access-token\r\n"));
    let size = normalized
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .map(|n| n.parse().unwrap())
        .unwrap_or(0);
    assert!(size < 4096);
    let mut data = vec![0; size];
    reader.read_exact(&mut data).await.unwrap();
    (
        reader.into_inner(),
        head.lines()
            .next()
            .unwrap()
            .strip_suffix(" HTTP/1.1")
            .unwrap()
            .to_owned(),
        data,
    )
}
async fn reply(mut stream: TcpStream, code: &str, body: Value) {
    let data = serde_json::to_vec(&body).unwrap();
    stream.write_all(format!("HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",data.len()).as_bytes()).await.unwrap();
    stream.write_all(&data).await.unwrap();
    stream.shutdown().await.unwrap();
}

#[tokio::test]
async fn same_subject_new_login_retires_unsent_edits() {
    let mut service = fixture("https://example.supabase.co".into());
    let snapshot = service.profile_snapshot().unwrap();
    service.current_session.as_mut().unwrap().session_id = NebulaId::new(2, 2026);
    assert_eq!(
        service
            .save_profile(&snapshot, ProfileEdit::Photo(MARKERS.to_vec()))
            .await,
        Err(ProfileError::SessionChanged)
    );
    let fresh = service.profile_snapshot().unwrap();
    let fields = |name: &str, email: &str, phone: &str| ProfileEdit::Details {
        name: name.into(),
        email: email.into(),
        phone: phone.into(),
    };
    for edit in [
        fields("x\nx", snapshot.email(), snapshot.phone()),
        fields("x", "invalid", snapshot.phone()),
        fields("x", snapshot.email(), "+123"),
        ProfileEdit::Photo(vec![1, 2, 3]),
    ] {
        assert!(matches!(
            Changes::prepare(&fresh, edit),
            Err(ProfileError::Invalid)
        ));
    }
    assert_eq!(
        service
            .save_profile(&fresh, fields(fresh.name(), fresh.email(), fresh.phone()))
            .await,
        Err(ProfileError::Unchanged)
    );
}

#[tokio::test]
async fn nickname_and_contact_require_same_subject_readback_and_retain_unconfirmed_email() {
    for mode in [
        "pending",
        "confirmed",
        "wrong_read",
        "wrong_write",
        "wrong_phone",
        "rejected",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let service = fixture(format!("http://{}", listener.local_addr().unwrap()));
        let server = tokio::spawn(async move {
            let (stream, op, body) = read(&listener).await;
            assert_eq!(op, "PUT /auth/v1/user");
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"email":"new@example.org","data":{"display_name":"周宁","phone_number":"+44123456789"}})
            );
            if mode == "rejected" {
                reply(stream, "403 Forbidden", json!({})).await;
                return;
            }
            reply(
                stream,
                "200 OK",
                json!({"id":if mode=="wrong_write"{OTHER}else{SUBJECT}}),
            )
            .await;
            if mode == "wrong_write" {
                return;
            }
            let (stream, op, body) = read(&listener).await;
            assert_eq!(op, "GET /auth/v1/user");
            assert!(body.is_empty());
            reply(stream,"200 OK",json!({"id":if mode=="wrong_read"{OTHER}else{SUBJECT},"email":if mode=="confirmed"{"new@example.org"}else{"linux@example.com"},"new_email":"new@example.org",
                "user_metadata":{"display_name":"周宁","phone_number":if mode=="wrong_phone"{"+44123456788"}else{"+44123456789"}}})).await;
        });
        let mut changes = Changes {
            name: Some("周宁".into()),
            phone: Some("+44123456789".into()),
            email: Some("new@example.org".into()),
            photo: None,
        };
        let result = request(&service).send(&mut changes).await;
        server.await.unwrap();
        match mode {
            "confirmed" | "pending" => {
                let (status, photo) = result.unwrap();
                let mut target = service.current_session().unwrap().clone();
                changes.apply(&mut target, &status, photo);
                assert_eq!(target.user.phone.as_deref(), Some("+44123456789"));
                assert_eq!(target.user.display_name.as_deref(), Some("周宁"));
                if mode == "pending" {
                    assert_eq!(status, ProfileSaved::ConfirmEmail);
                    assert_eq!(target.user.email.as_deref(), Some("linux@example.com"));
                } else {
                    assert_eq!(status, ProfileSaved::Verified);
                    assert_eq!(target.user.email.as_deref(), Some("new@example.org"));
                }
            }
            "rejected" => assert_eq!(result, Err(ProfileError::Rejected)),
            _ => assert_eq!(result, Err(ProfileError::Unconfirmed)),
        }
    }
}

#[tokio::test]
async fn avatar_requires_bound_finalize_projection_and_distinct_cleanup_on_uncertain_delivery() {
    for mode in [
        "complete",
        "mirror_pending",
        "inactive",
        "wrong_owner",
        "wrong_projection",
        "stale",
        "refused",
        "lost",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let service = fixture(origin.clone());
        let server = tokio::spawn(async move {
            let (stream, op, body) = read(&listener).await;
            let path = op
                .strip_prefix("POST /storage/v1/object/avatars/")
                .unwrap()
                .to_string();
            let (id, file) = path.split_once('/').unwrap();
            assert_eq!(id, SUBJECT);
            assert!(Uuid::parse_str(file.strip_suffix(".jpg").unwrap()).is_ok());
            assert_eq!(body, MARKERS);
            reply(stream, "201 Created", json!({})).await;
            let (stream, op, body) = read(&listener).await;
            assert_eq!(op, "POST /functions/v1/avatar-finalize");
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"storage_path":path,"mime_type":"image/jpeg","file_size":MARKERS.len()})
            );
            let url = format!("{origin}/storage/v1/object/public/avatars/{path}");
            if mode == "lost" {
                drop(stream);
                assert!(
                    tokio::time::timeout(Duration::from_millis(200), listener.accept())
                        .await
                        .is_err()
                );
                return url;
            }
            if mode == "refused" {
                reply(stream, "403 Forbidden", json!({})).await;
                let (stream, op, body) = read(&listener).await;
                assert_eq!(op, format!("DELETE /storage/v1/object/avatars/{path}"));
                assert!(body.is_empty());
                reply(stream, "200 OK", json!({})).await;
                return url;
            }
            reply(stream,"200 OK",json!({"auth_user_id":if mode=="wrong_owner"{OTHER}else{SUBJECT},"avatar_id":Uuid::new_v4(),
                "is_active":mode!="inactive","universal_user_id":Uuid::new_v4(),"avatar_url":url,"storage_path":path,
                "auth_metadata_mirrored":mode!="mirror_pending",
                "projection_status":if mode=="mirror_pending"{"projected_only"}else{"projected_and_mirrored"}})).await;
            if !matches!(mode, "inactive" | "wrong_owner") {
                let (stream, op, body) = read(&listener).await;
                assert!(
                    op.starts_with("GET /rest/v1/user_profiles?")
                        && op.contains(&format!("id=eq.{SUBJECT}"))
                        && op.contains("limit=2")
                );
                assert!(body.is_empty());
                let avatar = if mode == "stale" { None } else { Some(&url) };
                reply(stream,"200 OK",json!([{"id":if mode=="wrong_projection"{OTHER}else{SUBJECT},"avatar_url":avatar}])).await;
            }
            url
        });
        let result = request(&service).photo(MARKERS.to_vec()).await;
        let url = server.await.unwrap();
        assert_eq!(
            result,
            match mode {
                "complete" => Ok((ProfileSaved::Verified, url)),
                "mirror_pending" => Ok((ProfileSaved::AvatarProjected, url)),
                "refused" => Err(ProfileError::Rejected),
                _ => Err(ProfileError::Unconfirmed),
            }
        );
    }
}
