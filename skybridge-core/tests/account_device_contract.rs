use base64::Engine;
use serde_json::json;
use skybridge_core::account_devices::{AccountDeviceList, account_request_tenant};
use skybridge_core::auth::{AuthSession, NebulaId, SessionToken, UserProfile};

fn session(claims: serde_json::Value) -> AuthSession {
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&claims).unwrap());
    AuthSession::new(
        NebulaId::parse("NEBULA-2026-000000000001").unwrap(),
        UserProfile {
            user_id: "account-user".into(),
            nebula_id: None,
            display_name: None,
            email: None,
            phone: None,
            avatar_url: None,
            created_at: time::UtcDateTime::now(),
            last_login: None,
        },
        SessionToken::new(
            format!("e30.{payload}.fixture-signature"),
            None,
            "bearer".into(),
            time::UtcDateTime::now() + time::SignedDuration::hours(1),
        ),
    )
}

#[test]
fn account_scope_uses_only_protected_consistent_claims() {
    assert_eq!(
        account_request_tenant(&session(
            json!({"sub":"account-user","user_metadata":{"tenant_id":"forged"}})
        ))
        .unwrap(),
        "account-user"
    );
    assert_eq!(
        account_request_tenant(&session(
            json!({"sub":"account-user","app_metadata":{"tenant_id":"tenant"}})
        ))
        .unwrap(),
        "tenant"
    );
    assert!(
        account_request_tenant(&session(
            json!({"sub":"account-user","app_metadata":{"tenant_id":"one","org_id":"two"}})
        ))
        .is_err()
    );
    assert!(account_request_tenant(&session(json!({"sub":"different-user"}))).is_err());
}

#[test]
fn roster_rejects_forged_caller_markers_and_duplicate_identities() {
    let fp = "a".repeat(64);
    let row = json!({"deviceId":"caller-device-0001","deviceName":"Linux","status":"active","protocolSigningAlgorithm":"Ed25519",
        "protocolPublicKeyFingerprint":fp,"online":true,"isCaller":true});
    let mut snapshot:AccountDeviceList=serde_json::from_value(json!({"generatedAt":1,"callerDeviceId":"caller-device-0001","truncated":false,"devices":[row]})).unwrap();
    assert!(
        snapshot
            .validate("caller-device-0001", "Ed25519", &fp)
            .is_ok()
    );
    snapshot.devices[0].is_caller = false;
    assert!(
        snapshot
            .validate("caller-device-0001", "Ed25519", &fp)
            .is_err()
    );
    snapshot.devices[0].is_caller = true;
    snapshot.devices.push(snapshot.devices[0].clone());
    assert!(
        snapshot
            .validate("caller-device-0001", "Ed25519", &fp)
            .is_err()
    );
}
