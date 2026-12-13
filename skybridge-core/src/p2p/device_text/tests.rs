use super::*;

fn peer(symbol: char) -> Peer {
    Peer::new(
        "desktop",
        &symbol.to_string().repeat(64),
        SignatureAlgorithm::MlDsa65,
    )
    .unwrap()
}

fn db(root: &Path, create: bool) -> store::Store {
    store::Store::database(
        &root.join("messages.db"),
        "owner",
        Zeroizing::new(vec![0x78; 32]),
        create,
    )
    .unwrap()
}

use std::path::Path;
use zeroize::Zeroizing;

#[test]
fn swift_grapheme_and_wire_contract() {
    assert_eq!(normalize(" \t云桥\n").unwrap(), "云桥");
    assert!(normalize(&"e\u{301}".repeat(8000)).is_ok());
    assert!(normalize(&"a".repeat(8001)).is_err());
    assert!(normalize(&format!("a{}", "\u{0301}".repeat(32768))).is_err());
    assert!(normalize("\n").is_err());
    assert!(Peer::new("bad\nid", &"a".repeat(64), SignatureAlgorithm::Ed25519).is_err());
    let id = Uuid::new_v4();
    let attempt = Uuid::new_v4();
    let mut wire = serde_json::json!({"textMessage":{"id":id,"text":"exact","sentAt":0.5,"deliveryAttemptID":attempt}});
    let Frame::Text(parsed) = serde_json::from_value(wire.clone()).unwrap() else {
        panic!("expected text");
    };
    assert_eq!(parsed.attempt, Some(attempt));
    assert_eq!(serde_json::to_value(Frame::Text(parsed)).unwrap(), wire);
    wire["textMessage"]["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<Frame>(wire).is_err());
    assert!(
        serde_json::from_str::<Frame>(r#"{"textMessage":{"id":"missing"},"ping":{}}"#).is_err()
    );
    let expected = serde_json::json!({"textMessageReceipt":{"messageID":id,"deliveryAttemptID":attempt,"receivedAt":1.5}});
    let receipt = Receipt {
        message: id,
        attempt,
        received_at: 1.5,
    };
    assert_eq!(
        serde_json::to_value(Frame::Confirm(receipt)).unwrap(),
        expected
    );
}

#[test]
fn exact_legacy_associated_value_and_strict_keys() {
    let id = Uuid::new_v4();
    let body = format!(r#"{{"id":"{id}","text":"legacy","sentAt":1.5}}"#);
    let legacy = format!(r#"{{"textMessage":{{"_0":{body}}}}}"#);
    let Frame::Text(parsed) = serde_json::from_str(&legacy).unwrap() else {
        panic!("expected text");
    };
    assert_eq!(parsed.id, id);
    assert!(parsed.attempt.is_none());
    assert_eq!(parsed.timestamp().unwrap(), 978_307_201);
    assert_eq!(
        (Letter {
            sent_at: f64::MAX,
            ..parsed
        })
        .timestamp(),
        Err(Error::Invalid)
    );
    let ack = serde_json::json!({"textMessageReceipt":{"_0":{"messageID":id,"deliveryAttemptID":Uuid::new_v4(),"receivedAt":2}}});
    assert!(matches!(serde_json::from_value::<Frame>(ack),Ok(Frame::Confirm(r)) if r.message==id));
    for invalid in [
        format!(r#"{{"textMessage":{{"_0":{body},"extra":false}}}}"#),
        format!(r#"{{"textMessage":{{"_0":{body},"_0":{body}}}}}"#),
        legacy.replace(r#""text":"#, r#""text":"first","text":"#),
        format!(r#"{{"textMessage":{body},"text\u004dessage":{body}}}"#),
    ] {
        assert!(serde_json::from_str::<Frame>(&invalid).is_err());
    }
}

#[test]
fn restart_and_stale_claims_cannot_confirm_delivery() {
    let tmp = tempfile::tempdir().unwrap();
    let p = peer('a');
    let mut store = db(tmp.path(), true);
    let now = 1_750_000_000_000;
    let id = store
        .write(&p, now, || Ok(()), |h| h.enqueue("private synthetic body"))
        .unwrap();
    drop(store);
    assert!(
        !std::fs::read(tmp.path().join("messages.db"))
            .unwrap()
            .windows(22)
            .any(|b| b == b"private synthetic body")
    );
    let mut store = db(tmp.path(), false);
    let claim = |db: &mut store::Store, p: &Peer, elapsed| {
        db.write(p, now + elapsed, || Ok(()), |h| h.claim())
            .unwrap()
    };
    let first = claim(&mut store, &p, 0).unwrap();
    assert_eq!(first.id, id);
    let receipt = Receipt {
        message: id,
        attempt: first.attempt.unwrap(),
        received_at: first.sent_at,
    };
    assert!(claim(&mut store, &peer('b'), 20).is_none());
    assert_eq!(
        store.write(&peer('b'), now, || Ok(()), |h| h.confirm(&receipt)),
        Err(Error::Conflict)
    );
    assert!(claim(&mut store, &p, 59999).is_none());
    assert!(claim(&mut store, &p, 89999).is_none());
    let next = claim(&mut store, &p, 90000).unwrap();
    assert_eq!(next.id, first.id);
    assert_eq!(next.sent_at, first.sent_at);
    assert_ne!(first.attempt, next.attempt);
    assert_eq!(
        store.write(&p, now + 90001, || Ok(()), |h| h.confirm(&receipt)),
        Err(Error::Conflict)
    );
    let final_ack = Receipt {
        attempt: next.attempt.unwrap(),
        ..receipt.clone()
    };
    for _ in 0..2 {
        store
            .write(&p, now + 90002, || Ok(()), |h| h.confirm(&final_ack))
            .unwrap();
    }
    assert_eq!(
        store.write(&p, now + 90003, || Ok(()), |h| h.confirm(&receipt)),
        Err(Error::Conflict)
    );
    let rows = store
        .write(&p, now + 90003, || Ok(()), |h| h.read(None))
        .unwrap()
        .unwrap();
    assert_eq!(rows.items[0].state, Delivery::Delivered);
}

#[test]
fn durable_receipt_deduplicates_retries_but_rejects_id_collisions() {
    let tmp = tempfile::tempdir().unwrap();
    let mut store = db(tmp.path(), true);
    let p = peer('b');
    let letter = Letter {
        id: Uuid::new_v4(),
        text: "test".into(),
        attempt: Some(Uuid::new_v4()),
        sent_at: 813521537.3991642,
    };
    let accept = |store: &mut store::Store, p: &Peer, incoming| {
        store.write(p, 2500, || Ok(()), |h| h.accept(incoming))
    };
    let first = accept(&mut store, &p, letter.clone()).unwrap().unwrap();
    assert_eq!(first.message, letter.id);
    drop(store);
    let mut store = db(tmp.path(), false);
    let duplicate = Letter {
        attempt: Some(Uuid::new_v4()),
        ..letter.clone()
    };
    assert_eq!(
        accept(&mut store, &p, duplicate.clone())
            .unwrap()
            .unwrap()
            .attempt,
        duplicate.attempt.unwrap()
    );
    assert!(matches!(
        accept(&mut store, &peer('c'), letter.clone()),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        accept(
            &mut store,
            &p,
            Letter {
                text: "replacement".into(),
                ..letter.clone()
            }
        ),
        Err(Error::Conflict)
    ));
    assert!(matches!(
        accept(
            &mut store,
            &p,
            Letter {
                sent_at: 1.0,
                ..letter.clone()
            }
        ),
        Err(Error::Conflict)
    ));
    let rows = store
        .write(&p, 2500, || Ok(()), |h| h.read(None))
        .unwrap()
        .unwrap();
    assert_eq!(rows.items.len(), 1);
    let legacy = Letter {
        id: Uuid::new_v4(),
        attempt: None,
        ..letter
    };
    assert!(accept(&mut store, &p, legacy).unwrap().is_none());
}

#[test]
fn queue_capacity_expiry_retry_limit_and_aborted_commit_are_durable() {
    let tmp = tempfile::tempdir().unwrap();
    let mut store = db(tmp.path(), true);
    let p = peer('e');
    let checks = std::cell::Cell::new(0);
    let answer = store.write(
        &p,
        0,
        || {
            let n = checks.get();
            checks.set(n + 1);
            if n > 0 {
                Err(Error::NotCurrent)
            } else {
                Ok(())
            }
        },
        |h| h.enqueue("uncommitted"),
    );
    assert_eq!(answer, Err(Error::NotCurrent));
    for _ in 0..100 {
        store
            .write(&p, 0, || Ok(()), |h| h.enqueue("queued"))
            .unwrap();
    }
    assert_eq!(
        store.write(&p, 0, || Ok(()), |h| h.enqueue("overflow")),
        Err(Error::Full)
    );
    let mut now = 86_400_000;
    let rows = store
        .write(&p, now, || Ok(()), |h| h.read(None))
        .unwrap()
        .unwrap();
    assert_eq!(rows.items.len(), 100);
    assert!(rows.items.iter().all(|row| row.state == Delivery::Expired));
    store
        .write(&p, now, || Ok(()), |h| h.enqueue("timeout"))
        .unwrap();
    for i in 0..5 {
        assert!(
            store
                .write(&p, now, || Ok(()), |h| h.claim())
                .unwrap()
                .is_some()
        );
        now += 60_000 + (30_000 << i);
    }
    assert!(
        store
            .write(&p, now, || Ok(()), |h| h.claim())
            .unwrap()
            .is_none()
    );
    let rows = store
        .write(&p, now, || Ok(()), |h| h.read(None))
        .unwrap()
        .unwrap();
    assert_eq!(rows.items.last().unwrap().state, Delivery::Failed);
}

#[test]
fn storage_key_and_account_epoch_are_not_interchangeable() {
    let tmp = tempfile::tempdir().unwrap();
    let p = peer('a');
    db(tmp.path(), true)
        .write(&p, 0, || Ok(()), |h| h.enqueue("private"))
        .unwrap();
    for (owner, key) in [("next", 0x78), ("owner", 0x79)] {
        let mut store = store::Store::database(
            &tmp.path().join("messages.db"),
            owner,
            Zeroizing::new(vec![key; 32]),
            false,
        )
        .unwrap();
        assert!(matches!(
            store.write(&p, 0, || Ok(()), |h| h.read(None)),
            Err(Error::Storage)
        ));
    }
    let owner = DeviceMessages::new("local");
    let guest = owner.mailbox();
    owner.switch(Some(("https://one.invalid", "first", "tenant")));
    assert!(!guest.is_current());
    let first = owner.mailbox();
    owner.switch(Some(("https://one.invalid", "first", "tenant")));
    assert!(first.is_current());
    owner.switch(Some(("https://two.invalid", "first", "tenant")));
    assert!(!first.is_current());
    let next = owner.mailbox();
    owner.switch(Some(("https://two.invalid", "first", "other")));
    assert!(!next.is_current());
    let other = owner.mailbox();
    owner.switch(Some(("https://two.invalid", "second", "other")));
    assert!(!other.is_current());
    owner.close();
    assert!(!owner.mailbox().is_current());
    owner.set_account(None).unwrap();
    assert!(owner.mailbox().is_current());
    assert_eq!(owner.mailbox().0.scope, guest.0.scope);
    assert!(!guest.is_current());
    assert!(!first.is_current());
    assert_eq!(first.enqueue(&p, "private"), Err(Error::NotCurrent));
}

#[test]
fn initialization_never_overwrites_empty_or_existing_histories() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("messages.db");
    let open = |create| store::Store::database(&path, "owner", Zeroizing::new(vec![7; 32]), create);
    std::fs::write(&path, []).unwrap();
    assert!(matches!(open(true), Err(Error::Storage)));
    assert!(matches!(open(false), Err(Error::Storage)));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    std::fs::remove_file(&path).unwrap();
    let p = peer('c');
    open(true)
        .unwrap()
        .write(&p, 40, || Ok(()), |h| h.enqueue("first"))
        .unwrap();
    assert!(matches!(open(true), Err(Error::Storage)));
    let snapshot = open(false)
        .unwrap()
        .write(&p, 41, || Ok(()), |h| h.read(None))
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.items.len(), 1);
    assert_eq!(snapshot.items[0].text, "first");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn encrypted_follow_decisions_bind_owner_signer_and_persisted_consent() {
    let tmp = tempfile::tempdir().unwrap();
    let a = peer('a');
    let b = peer('b');
    let mut record = db(tmp.path(), true);
    assert_eq!(
        record.write(&a, 10, || Ok(()), |h| h.mode()),
        Ok(FollowMode::Manual)
    );
    record
        .write(
            &a,
            11,
            || Ok(()),
            |h| h.set_mode(FollowMode::ConnectWithClipboard),
        )
        .unwrap();
    drop(record);
    let mut record = db(tmp.path(), false);
    assert_eq!(
        record.write(&a, 12, || Ok(()), |h| h.mode()),
        Ok(FollowMode::ConnectWithClipboard)
    );
    assert_eq!(
        record.write(&b, 12, || Ok(()), |h| h.mode()),
        Ok(FollowMode::Manual)
    );
    let mut other = store::Store::database(
        &tmp.path().join("messages.db"),
        "different",
        Zeroizing::new(vec![0x78; 32]),
        false,
    )
    .unwrap();
    assert_eq!(
        other.write(&a, 13, || Ok(()), |h| h.mode()),
        Err(Error::Storage)
    );
    drop(other);
    let sql = rusqlite::Connection::open(tmp.path().join("messages.db")).unwrap();
    sql.execute("UPDATE grants SET peer=?1", [&b.digest])
        .unwrap();
    assert_eq!(
        record.write(&b, 14, || Ok(()), |h| h.mode()),
        Err(Error::Storage)
    );
    record
        .write(&b, 15, || Ok(()), |h| h.set_mode(FollowMode::Manual))
        .unwrap();
    assert_eq!(
        record.write(&b, 16, || Ok(()), |h| h.mode()),
        Ok(FollowMode::Manual)
    );
}

#[test]
fn reenrollment_with_the_same_signer_cannot_restore_grants_or_queued_messages() {
    use crate::p2p::{ApprovedPeerTrustTransaction, ValidatedPairingIdentity};
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("peers.json");
    let mut trust = TrustStore::load_at(path.clone()).unwrap();
    let enroll = |trust: &mut TrustStore| {
        trust
            .commit_approved_peer(ApprovedPeerTrustTransaction {
                pairing: ValidatedPairingIdentity {
                    transcript_hash: vec![8; 32],
                    verification_code: "123456".into(),
                    expires_at: std::time::Instant::now() + Duration::from_secs(60),
                    kem_public_keys: Default::default(),
                    peer: PeerIdentity {
                        device_id: "selected".into(),
                        public_key_fingerprint: "b".repeat(64),
                        signing_algorithm: SignatureAlgorithm::MlDsa65,
                        signing_public_key: vec![2; SignatureAlgorithm::MlDsa65.public_key_size()],
                        kem_public_key: vec![],
                        platform: crate::discovery::Platform::Ubuntu,
                        protocol_version: "2".into(),
                    },
                },
            })
            .unwrap();
        Peer::from_trust(&TrustStore::load_at(path.clone()).unwrap())
            .unwrap()
            .pop()
            .unwrap()
    };
    let old = enroll(&mut trust);
    let mut history = db(tmp.path(), true);
    history
        .write(
            &old,
            10,
            || Ok(()),
            |h| {
                h.set_mode(FollowMode::ConnectWithClipboard)?;
                h.enqueue("offline before removal")
            },
        )
        .unwrap();
    assert!(enroll(&mut trust) == old);
    trust.remove_peer(old.device_id()).unwrap();
    let new = enroll(&mut trust);
    assert_eq!(
        history.write(&new, 11, || Ok(()), |h| h.mode()),
        Ok(FollowMode::Manual)
    );
    assert!(
        history
            .write(&new, 12, || Ok(()), |h| h.read(None))
            .unwrap()
            .unwrap()
            .items
            .is_empty()
    );
    assert_ne!(old.digest, new.digest);
}
