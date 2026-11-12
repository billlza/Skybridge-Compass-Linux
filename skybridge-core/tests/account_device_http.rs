#[cfg(feature = "webrtc")]
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
};

struct Request {
    line: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn fixture(status: &str, content_type: &str, body: Vec<u8>) -> (String, JoinHandle<Request>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let task = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0; 1024];
            let end = loop {
                if let Some(end) = bytes.windows(4).position(|s| s == b"\r\n\r\n") {
                    break end + 4;
                }
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read > 0);
                bytes.extend_from_slice(&buffer[..read]);
                assert!(bytes.len() <= 32 * 1024);
            };
            let text = std::str::from_utf8(&bytes[..end]).unwrap();
            let line = text.lines().next().unwrap().to_owned();
            let headers: BTreeMap<_, _> = text
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
                .collect();
            let length: usize = headers
                .get("content-length")
                .map(|v| v.parse().unwrap())
                .unwrap_or(0);
            assert!(length <= 32 * 1024);
            while bytes.len() - end < length {
                let read = stream.read(&mut buffer).await.unwrap();
                assert!(read > 0);
                bytes.extend_from_slice(&buffer[..read]);
            }
            stream.write_all(response.as_bytes()).await.unwrap();
            // A client rejecting an oversized response may close without consuming its body.
            if body.len() <= 2 * 1024 * 1024 {
                stream.write_all(&body).await.unwrap();
            }
            Request {
                line,
                headers,
                body: bytes[end..end + length].to_vec(),
            }
        })
        .await
        .expect("fixture timed out")
    });
    (url, task)
}

#[tokio::test]
async fn avatar_loads_real_bytes_without_account_credentials() {
    let bytes = b"image-fixture".to_vec();
    let (url, server) = fixture("200 OK", "image/png", bytes.clone()).await;
    assert_eq!(
        skybridge_core::auth::fetch_avatar_bytes(&url)
            .await
            .unwrap(),
        bytes
    );
    let request = server.await.unwrap();
    assert!(request.line.starts_with("GET / HTTP/1.1"));
    assert!(
        request.body.is_empty(),
        "public avatar GET must not send a request body"
    );
    assert!(!request.headers.contains_key("authorization"));
    assert!(!request.headers.contains_key("x-skybridge-tenant-id"));
}

#[tokio::test]
async fn avatar_rejects_invalid_urls_provider_errors_and_oversized_content() {
    use skybridge_core::auth::{AvatarError, fetch_avatar_bytes};
    assert!(matches!(
        fetch_avatar_bytes("file:///private/profile").await,
        Err(AvatarError::InvalidUrl)
    ));
    assert!(matches!(
        fetch_avatar_bytes("https://user:secret@example.com/image").await,
        Err(AvatarError::InvalidUrl)
    ));
    for (status, content_type, body, expected) in [
        ("403 Forbidden", "image/png", vec![1], "avatar_http_403"),
        ("200 OK", "text/html", vec![1], "invalid_avatar_content"),
        (
            "200 OK",
            "image/png",
            vec![1; 2 * 1024 * 1024 + 1],
            "invalid_avatar_content",
        ),
    ] {
        let (url, server) = fixture(status, content_type, body).await;
        assert_eq!(
            fetch_avatar_bytes(&url).await.unwrap_err().to_string(),
            expected
        );
        server.await.unwrap();
    }
}

#[cfg(feature = "webrtc")]
mod devices {
    use super::*;
    use skybridge_core::{
        account_devices::AccountDeviceTarget,
        crypto::SignatureAlgorithm,
        webrtc::{
            ProtocolIdentityBinding, SignalingControlClient, SignalingControlError,
            SignalingVersionInfo,
        },
    };

    fn binding() -> ProtocolIdentityBinding {
        ProtocolIdentityBinding::new(
            "linux-caller-device-0001",
            SignatureAlgorithm::Ed25519,
            &[7; 32],
        )
        .unwrap()
    }
    fn client(url: &str) -> SignalingControlClient {
        SignalingControlClient::new(url, None, SignalingVersionInfo::new("1.0.2", "1").unwrap())
            .unwrap()
            .with_user_auth(Some("fixture-bearer".into()), Some("tenant-fixture".into()))
            .unwrap()
    }
    fn target() -> AccountDeviceTarget {
        AccountDeviceTarget {
            device_id: "linux-peer-device-0001".into(),
            protocol_signing_algorithm: "Ed25519".into(),
            protocol_public_key_fingerprint: "a".repeat(64),
        }
    }
    fn removed(target: &AccountDeviceTarget) -> Value {
        let mut row = json!(target);
        row["status"] = json!("revoked");
        json!({"removed":true,"target":row})
    }

    #[tokio::test]
    async fn native_client_uses_one_authenticated_registration_list_and_removal_contract() {
        let binding = binding();
        let caller = binding.account_target();
        let target = target();
        let responses = [
            json!({"registered":true,"device":{"tenant_id":"tenant-fixture","user_id":"owner-fixture",
                "device_id":caller.device_id,"protocol_signing_algorithm":caller.protocol_signing_algorithm,
                "protocol_public_key_fingerprint":caller.protocol_public_key_fingerprint,"status":"active"}}),
            json!({"generatedAt":1,"callerDeviceId":caller.device_id,"truncated":false,"devices":[
                {"deviceId":caller.device_id,"status":"active","protocolSigningAlgorithm":caller.protocol_signing_algorithm,
                 "protocolPublicKeyFingerprint":caller.protocol_public_key_fingerprint,"online":true,"isCaller":true},
                {"deviceId":target.device_id,"status":"active","protocolSigningAlgorithm":target.protocol_signing_algorithm,
                 "protocolPublicKeyFingerprint":target.protocol_public_key_fingerprint,"online":false,"isCaller":false}]}),
            removed(&target),
        ];
        for (index, response) in responses.iter().enumerate() {
            let (url, server) = fixture(
                "200 OK",
                "application/json",
                serde_json::to_vec(response).unwrap(),
            )
            .await;
            let client = client(&url);
            match index {
                0 => client
                    .register_account_device(&binding, "Linux fixture", "owner-fixture")
                    .await
                    .unwrap(),
                1 => assert_eq!(
                    client
                        .list_account_devices(&binding)
                        .await
                        .unwrap()
                        .devices
                        .len(),
                    2
                ),
                _ => client
                    .remove_account_device(&binding, &target)
                    .await
                    .unwrap(),
            }
            let request = server.await.unwrap();
            assert_eq!(request.headers["authorization"], "Bearer fixture-bearer");
            assert_eq!(request.headers["x-skybridge-tenant-id"], "tenant-fixture");
            if index == 1 {
                assert!(request.line.starts_with("GET /api/devices/list?"));
                assert!(
                    request
                        .line
                        .contains(&caller.protocol_public_key_fingerprint)
                );
                assert_eq!(request.headers["x-skybridge-client-version"], "1.0.2");
            } else {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                assert_eq!(body["deviceId"], caller.device_id);
                assert_eq!(
                    body["protocolSigningAlgorithm"],
                    caller.protocol_signing_algorithm
                );
                assert_eq!(
                    body["protocolPublicKeyFingerprint"],
                    caller.protocol_public_key_fingerprint
                );
                assert_eq!(body["clientVersion"], "1.0.2");
                assert_eq!(body["protocolVersion"], "1");
                assert!(body.get("tenantId").is_none());
                assert!(body.get("userId").is_none());
                if index == 2 {
                    assert!(request.line.starts_with("POST /api/devices/remove "));
                    assert_eq!(body["target"], json!(target));
                } else {
                    assert!(
                        request
                            .line
                            .starts_with("POST /api/devices/register-current ")
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn removal_requires_exact_receipt_and_preserves_explicit_server_failure() {
        let binding = binding();
        let target = target();
        for (field, value) in [
            ("deviceId", json!("different-device-0001")),
            ("protocolSigningAlgorithm", json!("ML-DSA-65")),
            ("protocolPublicKeyFingerprint", json!("b".repeat(64))),
            ("status", json!("active")),
        ] {
            let mut response = removed(&target);
            response["target"][field] = value;
            let (url, server) = fixture(
                "200 OK",
                "application/json",
                serde_json::to_vec(&response).unwrap(),
            )
            .await;
            assert!(matches!(
                client(&url).remove_account_device(&binding, &target).await,
                Err(SignalingControlError::MalformedResponse {
                    class: "unconfirmed_account_removal"
                })
            ));
            server.await.unwrap();
        }
        let (url, server) = fixture(
            "409 Conflict",
            "application/json",
            serde_json::to_vec(&json!({"error":"target_identity_mismatch"})).unwrap(),
        )
        .await;
        assert!(matches!(
            client(&url).remove_account_device(&binding, &target).await,
            Err(SignalingControlError::ServerRejected {
                status: 409,
                class: "target_identity_mismatch"
            })
        ));
        server.await.unwrap();
    }
}
