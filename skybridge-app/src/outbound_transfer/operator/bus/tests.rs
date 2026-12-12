use super::command::{Action, execute};
use super::*;

#[test]
fn file_bus_binds_a_live_window_and_rejects_stale_or_unconfirmed_delivery() {
    let Some(root) =
        crate::private_gtk::session("SKYBRIDGE_FILE_COMMAND_CHILD", "Private file bus verified")
    else {
        return;
    };
    let app = libadwaita::Application::builder()
        .application_id(crate::APP_ID)
        .build();
    app.register(gio::Cancellable::NONE).unwrap();
    assert!(!app.is_remote());
    let window = libadwaita::ApplicationWindow::builder()
        .application(&app)
        .build();
    let page = skybridge_ui::TransfersPage::new();
    let registry = Registry::new(Arc::new(FileTransferEngine::new()));
    crate::outbound_transfer::install_ui(registry.clone(), &app, &window, &page);
    let source = root.join("own-file.txt");
    std::fs::write(&source, b"test only").unwrap();
    let link = root.join("not-a-file");
    std::os::unix::fs::symlink(&source, &link).unwrap();
    assert!(require_source(&link).is_err() && require_source(&root).is_err());
    let open = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::channel(1);
    let pin = "ac".repeat(32);
    let first = registry.register("same-room", "same peer".into(), &pin, tx.clone(), &open);
    glib::MainContext::default().block_on(async {
        let list = async || {
            serde_json::from_str::<Catalog>(&execute(Action::List, true).await.unwrap()).unwrap()
        };
        let sending = |reference: String| Action::Send {
            reference,
            path: source.to_str().unwrap().into(),
            seconds: 1,
        };
        let old = list().await;
        assert_eq!(old.recipients.len(), 1);
        let stale = old.recipients[0].device_ref.clone();
        assert!(is_reference(&stale));
        drop(first);
        let _new = registry.register("same-room", "same peer".into(), &pin, tx, &open);
        assert_eq!(
            execute(sending(stale.clone()), true).await.unwrap_err(),
            "file_recipient_no_longer_current"
        );
        let catalog = list().await;
        let current = catalog.recipients[0].device_ref.clone();
        assert_ne!(stale, current);
        assert!(rx.try_recv().is_err());
        let check_timeout = async {
            let mut queued = rx.recv().await.unwrap();
            assert_eq!(queued.target.reference.as_deref(), Some(current.as_str()));
            assert_eq!(queued.request.path, source);
            queued.request.cancelled.changed().await.unwrap();
            assert!(*queued.request.cancelled.borrow());
            queued
                .request
                .completion
                .send(Err("cancelled".into()))
                .unwrap();
        };
        let (result, ()) = tokio::join!(execute(sending(current.clone()), true), check_timeout);
        assert_eq!(result.unwrap_err(), "transfer_timed_out");
        let interrupted = async {
            let queued = rx.recv().await.unwrap();
            queued
                .request
                .completion_attempted
                .store(true, Ordering::Release);
            drop(queued);
        };
        let (result, ()) = tokio::join!(execute(sending(current), true), interrupted);
        assert_eq!(result.unwrap_err(), UNKNOWN);
        open.store(true, Ordering::Release);
        assert!(list().await.recipients.is_empty());
    });
    window.close();
    println!("Private file bus verified");
}

#[test]
fn receipt_is_bound_to_the_selected_route_and_cannot_report_queued_work_as_delivered() {
    let reference = format!("file-{}", "01".repeat(32));
    let mut result = Receipt {
        runtime_target: RUNTIME.into(),
        device_ref: reference.clone(),
        transport: "network".into(),
        receipt_verified: false,
        delivery: VerifiedDelivery {
            transfer_id: Uuid::new_v4().to_string(),
            bytes: 5,
            sha256: hex::encode(Sha256::digest(b"hello")),
        },
    };
    assert_eq!(result.check(&reference, "network"), Err(UNKNOWN));
    result.receipt_verified = true;
    assert_eq!(result.check(&reference, "network"), Ok(()));
    assert_eq!(result.check(&reference, "usb"), Err(UNKNOWN));
    assert_eq!(
        result.check(&format!("file-{}", "02".repeat(32)), "network"),
        Err(UNKNOWN)
    );
    result.delivery.sha256.clear();
    assert_eq!(result.check(&reference, "network"), Err(UNKNOWN));
}
