use super::*;
use serde_json::{Value, json};
use skybridge_core::{discovery::Platform, webrtc::StreamConfigurationTransactionWire};

fn selection() -> Selection {
    let address = "192.0.2.73:9101".parse().unwrap();
    let mut device = DiscoveredDevice::new(
        "11111111-1111-4111-8111-111111111111".into(),
        "Lab".into(),
        "ab".repeat(32),
        Platform::Windows,
    );
    device.remote_addresses.push(address);
    device
        .capabilities
        .push(DeviceCapability::RemoteDesktopView);
    Selection {
        device,
        address,
        clipboard: true,
        sound: false,
        identity: RemoteControlSecurityIdentityWire {
            account_display_name: Some("Viewer".into()),
            nebula_id: None,
            device_id: Some(Uuid::new_v4().to_string()),
            device_name: Some("Lab viewer".into()),
        },
    }
}

fn grant(revision: u64, lease: Option<Uuid>) -> RemoteControlAccessWire {
    RemoteControlAccessWire {
        version: 1,
        revision,
        role: if lease.is_some() {
            "controller"
        } else {
            "observer"
        }
        .into(),
        lease,
    }
}

fn receipt(
    request: &StreamConfigurationWire,
    role: RemoteControlAccessWire,
    version: Option<u8>,
) -> Vec<u8> {
    let mut receipt = StreamConfigurationAckWire::accepting(
        request,
        request.stream_configuration_transaction.unwrap(),
        73.2,
    );
    receipt.control_access = Some(role);
    let mut value = serde_json::to_value(receipt).unwrap();
    if let Some(v) = version {
        value["sessionTerminationVersion"] = v.into();
    }
    serde_json::to_vec(&value).unwrap()
}

#[test]
fn only_the_selected_desktop_transaction_can_change_the_stream_budget() {
    let high = StreamConfigurationWire::viewer(30, true, 52.);
    let previous = high.stream_configuration_transaction.unwrap();
    let mut low = focus::background(&high);
    low.stream_configuration_transaction = Some(StreamConfigurationTransactionWire::new());
    let lease = Uuid::new_v4();
    let controller = grant(3, Some(lease));
    let high_ack = receipt(&high, controller.clone(), Some(1));
    let low_ack = receipt(&low, controller.clone(), Some(1));
    let mut access = Access::default();
    assert!(access.replace(previous, &low, &low_ack).is_err());
    access.acknowledge(&high, &high_ack).unwrap();
    assert!(access.acknowledge(&low, &low_ack).is_err());
    assert!(access.replace(previous, &low, &high_ack).is_err());
    assert!(
        access
            .replace(previous, &low, &receipt(&low, grant(1, None), Some(1)))
            .is_err()
    );
    assert!(
        access
            .replace(previous, &low, &receipt(&low, controller, None))
            .is_err()
    );
    assert_eq!(access.lease().unwrap(), lease);
    access.replace(previous, &low, &low_ack).unwrap();
    assert!(access.replace(previous, &low, &low_ack).is_err());
    assert!(access.acknowledge(&high, &high_ack).is_err());
    let mut restored = high;
    restored.stream_configuration_transaction = Some(StreamConfigurationTransactionWire::new());
    access
        .replace(
            low.stream_configuration_transaction.unwrap(),
            &restored,
            &receipt(&restored, grant(4, None), Some(1)),
        )
        .unwrap();
    assert!(access.lease().is_err());
}

#[test]
fn both_viewers_request_the_selected_video_controls_without_enabling_sound() {
    let selection = selection();
    for fast in [false, true] {
        let mut settings = AppSettings::default();
        settings.remote_desktop.low_latency = fast;
        settings.remote_desktop.key_frame_interval = 210;
        settings.remote_desktop.prefer_apple_encoder = !fast;
        settings.remote_desktop.framerate = 75;
        settings.validate().unwrap();
        for stream in [
            viewer_configuration(&settings, false).unwrap(),
            request(&settings, &selection).unwrap(),
        ] {
            assert_eq!(
                (stream.target_frame_rate, stream.key_frame_interval),
                (75, 210)
            );
            assert_eq!(stream.low_latency_mode, fast);
            assert_eq!(stream.enable_apple_silicon_optimization, !fast);
            assert_eq!(
                stream.refresh_strategy.as_deref(),
                Some(if fast { "instant" } else { "balanced" })
            );
            assert_eq!(stream.jitter_buffer_frames, Some(if fast { 1 } else { 2 }));
            assert_eq!(
                stream.loss_recovery_mode.as_deref(),
                Some(if fast { "fast-retransmit" } else { "balanced" })
            );
            assert_eq!(stream.audio_redirection_enabled, Some(false));
        }
    }
}

#[test]
fn desktop_configuration_offers_only_implemented_channels_and_scopes_all_input() {
    let selected = selection();
    let cfg = request(&AppSettings::default(), &selected).unwrap();
    let raw = encode(
        RemoteMessageTypeWire::StreamConfiguration,
        &ManagedConfiguration {
            config: &cfg,
            remote_control_access_version: 1,
            session_termination_version: TERMINATION_VERSION,
        },
        None,
    )
    .unwrap();
    let outer: RemoteMessageWire = serde_json::from_slice(&raw).unwrap();
    assert_eq!(outer.msg_type, RemoteMessageTypeWire::StreamConfiguration);
    let request: Value = serde_json::from_slice(&outer.payload).unwrap();
    assert_eq!(request["remoteControlAccessVersion"], 1);
    assert_eq!(request["sessionTerminationVersion"], 1);
    assert_eq!(request["screenFrameTransport"], "sbrf-v1");
    assert_eq!(request["supportedVideoFormats"], json!(["h264"]));
    assert_eq!(request["audioRedirectionEnabled"], false);
    assert_eq!(request["clipboardSyncEnabled"], true);
    for name in [
        "framePresentationAckVersion",
        "keyboardCodeNamespace",
        "screenDataChannelEnabled",
        "mediaAudioEndpoint",
    ] {
        assert!(request.get(name).is_none(), "{name}");
    }
    let lease = Uuid::new_v4();
    assert!(
        encode(
            RemoteMessageTypeWire::StreamConfiguration,
            &cfg,
            Some(lease)
        )
        .is_err()
    );
    for kind in [
        RemoteMessageTypeWire::KeyboardEvent,
        RemoteMessageTypeWire::MouseEvent,
        RemoteMessageTypeWire::Clipboard,
    ] {
        for invalid in [None, Some(Uuid::nil())] {
            assert!(encode(kind, &0, invalid).is_err());
        }
        let value: Value = serde_json::from_slice(&encode(kind, &0, Some(lease)).unwrap()).unwrap();
        assert_eq!(value["inputControlLease"], lease.to_string());
    }
}

#[test]
fn grants_do_not_activate_before_the_receipt_or_after_demotion() {
    let request = request(&AppSettings::default(), &selection()).unwrap();
    let lease = Uuid::new_v4();
    let controller = grant(9, Some(lease));
    let ack = receipt(&request, controller.clone(), Some(1));
    let mut access = Access::default();
    assert!(
        !access
            .update(&serde_json::to_vec(&controller).unwrap())
            .unwrap()
    );
    assert!(access.lease().is_err());
    let unrelated = StreamConfigurationWire::viewer(30, true, 52.);
    assert!(access.acknowledge(&unrelated, &ack).is_err());
    assert!(!access.acknowledged());
    assert!(access.acknowledge(&request, &ack).unwrap());
    assert!(!access.acknowledge(&request, &ack).unwrap());
    assert_eq!(access.lease().unwrap(), lease);
    for bad in [
        grant(9, None),
        grant(8, None),
        grant(10, Some(lease)),
        grant(10, Some(Uuid::nil())),
    ] {
        assert!(access.update(&serde_json::to_vec(&bad).unwrap()).is_err());
        assert_eq!(access.lease().unwrap(), lease);
    }
    assert!(
        access
            .update(&serde_json::to_vec(&grant(10, None)).unwrap())
            .unwrap()
    );
    assert!(access.lease().is_err());
    assert!(access.acknowledge(&request, &ack).is_err());
    assert!(access.lease().is_err());
}

#[test]
fn swift_termination_is_versioned_and_bound_to_an_acknowledged_transaction() {
    let request = request(&AppSettings::default(), &selection()).unwrap();
    let tx = request.stream_configuration_transaction.unwrap();
    let end = |v: u8, transaction: StreamConfigurationTransactionWire, reason: &str| {
        serde_json::to_vec(&json!({"version":v,"transaction":transaction,"reason":reason})).unwrap()
    };
    let ack = receipt(&request, grant(1, None), Some(1));
    let legacy = receipt(&request, grant(1, None), None);
    let mut old = Access::default();
    assert!(old.acknowledge(&request, &legacy).unwrap());
    assert!(old.end(&end(1, tx, "userStopped")).is_err());
    assert!(old.acknowledge(&request, &ack).is_err());
    let mut access = Access::default();
    assert!(access.end(&end(1, tx, "userStopped")).is_err());
    assert!(
        access
            .acknowledge(&request, &receipt(&request, grant(1, None), Some(2)))
            .is_err()
    );
    assert!(access.acknowledge(&request, &ack).unwrap());
    assert!(access.acknowledge(&request, &legacy).is_err());
    for invalid in [
        end(0, tx, "userStopped"),
        end(
            1,
            StreamConfigurationTransactionWire::new(),
            "captureFailed",
        ),
        end(1, tx, "unknown"),
    ] {
        assert!(access.end(&invalid).is_err());
    }
    for (reason, expected) in [
        ("userStopped", EndReason::UserStopped),
        ("permissionRevoked", EndReason::PermissionRevoked),
        ("captureFailed", EndReason::CaptureFailed),
    ] {
        assert_eq!(access.end(&end(1, tx, reason)).unwrap(), expected);
    }
}

#[test]
fn swift_receipt_and_end_payloads_match_the_current_desktop_contract() {
    let vector: Value = serde_json::from_str(include_str!(
        "../../../../skybridge-core/tests/fixtures/mac-session-ended-v1.json"
    ))
    .unwrap();
    let ack = &vector["acknowledgement"];
    let mut config = request(&AppSettings::default(), &selection()).unwrap();
    config.stream_configuration_transaction =
        Some(serde_json::from_value(ack["transaction"].clone()).unwrap());
    let mut access = Access::default();
    assert!(
        access
            .acknowledge(&config, &serde_json::to_vec(ack).unwrap())
            .unwrap()
    );
    assert!(access.lease().is_err());
    for (i, reason) in [
        EndReason::UserStopped,
        EndReason::PermissionRevoked,
        EndReason::CaptureFailed,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            access
                .end(&serde_json::to_vec(&vector["endings"][i]).unwrap())
                .unwrap(),
            reason
        );
    }
}

#[test]
fn pictures_require_an_approved_refresh_and_ordered_frame_numbers() {
    let request = request(&AppSettings::default(), &selection()).unwrap();
    let mut access = Access::default();
    let mut order = PictureOrder::default();
    let mut frame = ScreenDataWire {
        width: 320,
        height: 192,
        image_data: vec![0, 0, 0, 1],
        timestamp: 5.,
        format: Some("h264".into()),
        is_sync_frame: Some(true),
        sequence_number: Some(1),
    };
    assert!(order.accept(&access, &frame).is_err());
    assert!(
        access
            .acknowledge(&request, &receipt(&request, grant(2, None), None))
            .unwrap()
    );
    frame.is_sync_frame = None;
    assert!(order.accept(&access, &frame).is_err());
    frame.is_sync_frame = Some(true);
    order.accept(&access, &frame).unwrap();
    assert!(order.accept(&access, &frame).is_err());
    frame.sequence_number = Some(2);
    frame.is_sync_frame = Some(false);
    for t in [f64::NAN, f64::INFINITY, 4.999] {
        frame.timestamp = t;
        assert!(order.accept(&access, &frame).is_err());
    }
    frame.timestamp = 5.01;
    frame.format = Some("jpeg".into());
    assert!(order.accept(&access, &frame).is_err());
    frame.format = Some("h264".into());
    order.accept(&access, &frame).unwrap();
    assert_eq!(desktop_point((1., 1.), 320, 192).unwrap(), (319., 191.));
    for p in [(f64::NAN, 0.), (-0.01, 1.), (1., 1.01)] {
        assert!(desktop_point(p, 320, 192).is_err());
    }
    assert!(desktop_point((0., 0.), 1, 2).is_err());
}

#[test]
fn a_live_owner_cannot_be_replaced_and_ambiguous_clipboards_are_paused() {
    let (registry, _bridge) = Registry::new();
    let make = |id: &str| {
        let (entry, _cmd) = Entry::new(id, Arc::new(AtomicBool::new(false)), true, "Test");
        {
            let mut s = entry.snapshot.lock();
            s.clipboard = true;
            s.generation = 1;
            s.revision = TrustStore::revision();
        }
        entry
    };
    let first = make("one");
    let registered = registry.register(first.clone()).unwrap();
    assert!(registry.owns_clipboard(&first, 1));
    let next = make("one");
    assert!(registry.register(next.clone()).is_err());
    let other = make("two");
    let second = registry.register(other.clone()).unwrap();
    assert!(registry.only_clipboard_owner().is_none());
    drop(second);
    first.closed.store(true, Ordering::Release);
    let _replacement = registry.register(next.clone()).unwrap();
    drop(registered);
    assert!(registry.owns_clipboard(&next, 1));
    assert!(!registry.owns_clipboard(&first, 1));
    assert!(registry.request_departure(next.token));
    assert!(*next.local_departure.borrow());
    assert!(!registry.request_departure(first.token));
    next.snapshot.lock().generation = 2;
    assert!(!registry.owns_clipboard(&next, 1));
    registry.stopped.store(true, Ordering::Release);
    assert!(!registry.owns_clipboard(&next, 2));
}

// A real GTK clipboard is required to detect charset conversion and
// asynchronous re-publication. Always start a private X server first.
#[test]
fn clipboard_round_trips_native_utf8_and_png_on_a_private_display() {
    if crate::private_gtk::session("SKYBRIDGE_CLIPBOARD_CHILD", "Private clipboard verified")
        .is_none()
    {
        return;
    }
    use gtk4::{gdk, glib, prelude::*};
    #[cfg(target_os = "linux")]
    chooser::check_consent_dialog();
    let ctx = glib::MainContext::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    ctx.block_on(async {
        let clipboard = gdk::Display::default().unwrap().clipboard();
        clipboard.set_text("Local only");
        let (registry, bridge) = Registry::new();
        let task = ctx.spawn_local(bridge);
        let (entry, mut events) =
            Entry::new("private", Arc::new(AtomicBool::new(false)), true, "Test");
        let _registration = registry.register(entry.clone()).unwrap();
        {
            let mut s = entry.snapshot.lock();
            s.clipboard = true;
            s.generation = 1;
            s.revision = TrustStore::revision();
        }
        let wait = || glib::timeout_future(Duration::from_millis(225));
        wait().await;
        assert!(events.try_recv().is_err());
        let item = |mime: &str, data: Vec<u8>| RemoteClipboardWire {
            mime_type: mime.into(),
            data,
            sent_at: now().unwrap(),
        };
        let text = "Windows 共享 📎";
        registry
            .apply_clipboard(&entry, item("text/plain", text.as_bytes().to_vec()))
            .await
            .unwrap();
        assert_eq!(
            clipboard.read_text_future().await.unwrap().as_deref(),
            Some(text)
        );
        wait().await;
        assert!(events.try_recv().is_err());
        let mut png = std::io::Cursor::new(Vec::new());
        image::RgbaImage::from_pixel(5, 3, image::Rgba([12, 65, 150, 255]))
            .write_to(&mut png, image::ImageFormat::Png)
            .unwrap();
        registry
            .apply_clipboard(&entry, item("image/png", png.into_inner()))
            .await
            .unwrap();
        let texture = clipboard.read_texture_future().await.unwrap().unwrap();
        assert_eq!((texture.width(), texture.height()), (5, 3));
        wait().await;
        assert!(events.try_recv().is_err());
        clipboard.set_text("Linux 共有 📎");
        wait().await;
        let (1, Command::Clipboard(value)) = events.try_recv().unwrap() else {
            panic!("wrong owner or command")
        };
        assert_eq!(value.data, "Linux 共有 📎".as_bytes());
        clipboard.set_text("Local after revocation");
        entry.snapshot.lock().generation = 2;
        wait().await;
        assert!(events.try_recv().is_err());
        entry.closed.store(true, Ordering::Release);
        assert!(
            registry
                .apply_clipboard(&entry, item("text/plain", b"late".to_vec()))
                .await
                .is_err()
        );
        assert_eq!(
            clipboard.read_text_future().await.unwrap().as_deref(),
            Some("Local after revocation")
        );
        registry.stopped.store(true, Ordering::Release);
        task.await.unwrap();
        println!("Private clipboard verified");
    });
}
