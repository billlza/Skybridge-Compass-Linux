//! GTK signal and model regressions in the private native runtime display.
use gtk4::{self as gtk, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_core::discovery::{DiscoveredDevice, Platform};
use skybridge_ui::{
    ConnectionPhase, ConnectionUpdate, StreamingStatus,
    pages::{
        DashboardPage, DevicesPage, RemotePage, SettingsChange, SettingsPage, TransfersPage,
        UsbDeviceSummary, UsbPage,
    },
    settings::AppSettings,
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

fn descendants(widget: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut result = vec![widget.clone()];
    let mut child = widget.first_child();
    while let Some(widget) = child {
        child = widget.next_sibling();
        result.extend(descendants(&widget));
    }
    result
}
fn settle() {
    let until = Instant::now() + Duration::from_millis(300);
    let context = gtk::glib::MainContext::default();
    while Instant::now() < until {
        while context.pending() {
            context.iteration(false);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        std::env::var("SKYBRIDGE_ISOLATED_DISPLAY").as_deref(),
        Ok("1")
    );
    adw::init()?;
    let page = DevicesPage::new();
    let mut laptop = DiscoveredDevice::new(
        "peer-laptop".into(),
        "MacBook Pro".into(),
        String::new(),
        Platform::MacOS,
    );
    laptop.addresses.push("127.0.0.1:51821".parse()?);
    let mut phone = DiscoveredDevice::new(
        "peer-phone".into(),
        "Phone".into(),
        String::new(),
        Platform::Android,
    );
    phone.addresses.push("127.0.0.1:51822".parse()?);
    page.update_devices(&[laptop, phone]);
    let widgets = descendants(page.widget.upcast_ref());
    let list = widgets
        .iter()
        .find_map(|w| w.downcast_ref::<gtk::ListBox>())
        .expect("live device list");
    let search = widgets
        .iter()
        .find_map(|w| w.downcast_ref::<gtk::SearchEntry>())
        .expect("device search control");
    assert!(list.row_at_index(0).unwrap().is_child_visible());
    assert!(list.row_at_index(1).unwrap().is_child_visible());
    search.set_text("macbook");
    settle();
    assert!(
        list.row_at_index(0).unwrap().is_child_visible(),
        "matching actual button rows must remain visible"
    );
    assert!(
        !list.row_at_index(1).unwrap().is_child_visible(),
        "nonmatching peer must be filtered"
    );
    search.set_text("");
    settle();
    assert!(
        list.row_at_index(1).unwrap().is_child_visible(),
        "clearing search restores peers"
    );
    let settings = AppSettings::default();
    let settings_page = SettingsPage::new(&settings)?;
    let controls = descendants(settings_page.widget.upcast_ref());
    let title = skybridge_ui::utils::localized_text(
        "发现同一网络中的设备",
        "Discover devices on this network",
        "同じネットワークで検出",
    );
    let toggle = controls
        .iter()
        .find_map(|w| {
            w.downcast_ref::<adw::SwitchRow>()
                .filter(|row| row.title() == title)
        })
        .expect("live discovery preference");
    let original = toggle.is_active();
    let attempts = Rc::new(Cell::new(0));
    let failed = attempts.clone();
    settings_page.connect_settings_changed(move |change| {
        assert!(matches!(change, SettingsChange::Mdns(_)));
        failed.set(failed.get() + 1);
        Err("expected validation failure".into())
    });
    toggle.set_active(!original);
    assert_eq!(attempts.get(), 1, "rollback must not resubmit the edit");
    assert_eq!(
        toggle.is_active(),
        original,
        "failed preferences must not look applied"
    );
    let applied = Rc::new(RefCell::new(settings));
    let current = applied.clone();
    current.borrow_mut().device.name = "An unrelated concurrent update".into();
    settings_page.connect_settings_changed(move |change| change.apply(&mut current.borrow_mut()));
    toggle.set_active(!original);
    assert_eq!(applied.borrow().network.enable_mdns, !original);
    assert_eq!(
        applied.borrow().device.name,
        "An unrelated concurrent update"
    );
    let labels = |root: &gtk::Widget| {
        descendants(root)
            .iter()
            .filter_map(|widget| {
                widget
                    .downcast_ref::<gtk::Label>()
                    .map(|label| label.text().to_string())
            })
            .collect::<Vec<_>>()
    };
    let usb = UsbPage::new();
    let initial = labels(usb.widget.upcast_ref()).join(" ");
    assert!(
        !initial.contains("iPhone 16 Pro") && !initial.contains("Nebula Secure Key"),
        "runtime USB must not load fixtures"
    );
    usb.update_devices(&[UsbDeviceSummary {
        name: "Kernel USB device".into(),
        manufacturer: None,
        vendor_id: 0x05ac,
        product_id: 0x1234,
        port: "1-2".into(),
        speed_mbps: Some(480.0),
    }]);
    let populated = labels(usb.widget.upcast_ref()).join(" ");
    assert!(populated.contains("05ac:1234") && populated.contains("480 Mb/s"));
    assert!(!populated.contains("MFi Certified") && !populated.contains("USB-8F92A-11"));
    usb.update_devices(&[]);
    assert!(
        !labels(usb.widget.upcast_ref())
            .join(" ")
            .contains("Kernel USB device")
    );
    usb.set_unavailable();
    assert!(
        labels(usb.widget.upcast_ref())
            .contains(&skybridge_ui::utils::text("USB inventory unavailable").to_owned())
    );

    let dashboard = DashboardPage::new();
    let account_counter = descendants(dashboard.widget.upcast_ref())
        .into_iter()
        .find_map(|w| {
            w.downcast::<gtk::Label>().ok().filter(|label| {
                label.tooltip_text().as_deref()
                    == Some(skybridge_ui::utils::text(
                        "Online devices in the synchronized account roster",
                    ))
            })
        })
        .expect("account online counter");
    assert_eq!(account_counter.text(), "—");
    let roster = skybridge_core::account_devices::AccountDeviceList {
        generated_at: 1,
        caller_device_id: "peer".into(),
        truncated: false,
        devices: vec![skybridge_core::account_devices::AccountDeviceRecord {
            device_id: "peer".into(),
            device_name: Some("Account peer".into()),
            status: "active".into(),
            protocol_signing_algorithm: "ed25519".into(),
            protocol_public_key_fingerprint: "a".repeat(64),
            platform: Some("linux".into()),
            device_model: None,
            os_version: None,
            app_version: None,
            last_seen_at: Some(1),
            online: true,
            is_caller: true,
        }],
    };
    dashboard
        .account_devices
        .render(Some(&roster), "synced", 1, false, true);
    assert_eq!(account_counter.text(), "1");
    dashboard.update_devices(&[]);
    assert_eq!(
        account_counter.text(),
        "1",
        "LAN discovery must not overwrite account presence"
    );
    dashboard
        .account_devices
        .render(None, "expired", 1, false, true);
    assert_eq!(
        account_counter.text(),
        "—",
        "expired presence is unknown, not offline"
    );
    let remote = RemotePage::new();
    let update = |streaming, phase| ConnectionUpdate {
        message: "test session".into(),
        phase,
        connection_id: Some("test-remote".into()),
        peer_id: Some("peer".into()),
        peer_name: None,
        streaming,
    };
    let mut connected = update(None, ConnectionPhase::Connected);
    connected.peer_name = Some("Actual peer name".into());
    dashboard.update_connection_status(connected);
    assert!(
        dashboard.remote_sessions().is_empty(),
        "paired connection is not active streaming"
    );
    dashboard.update_connection_status(update(
        Some(StreamingStatus {
            active: true,
            message: Some("Receiving".into()),
        }),
        ConnectionPhase::Connected,
    ));
    assert_eq!(
        dashboard.remote_sessions()[0].title,
        "Actual peer name",
        "stream updates preserve peer metadata"
    );
    remote.update_sessions(&dashboard.remote_sessions());
    let texture = gtk::gdk::MemoryTexture::new(
        1,
        1,
        gtk::gdk::MemoryFormat::B8g8r8a8,
        &gtk::glib::Bytes::from_owned(vec![0u8, 0, 0, 255]),
        4,
    );
    remote.set_preview_frame("test-remote", &texture);
    let picture = descendants(remote.widget.upcast_ref())
        .into_iter()
        .find_map(|w| w.downcast::<gtk::Picture>().ok())
        .expect("live preview");
    assert!(picture.paintable().is_some());
    dashboard.update_connection_status(update(None, ConnectionPhase::Failed));
    remote.update_sessions(&dashboard.remote_sessions());
    assert!(
        picture.paintable().is_none(),
        "terminal update clears stale remote pixels"
    );
    assert!(!dashboard.is_stream_active("test-remote"));
    let transfer_page = TransfersPage::new();
    transfer_page.record_completion(&skybridge_core::transfer::IncomingTransferCompleted {
        source: skybridge_core::transfer::IncomingTransferSource::MacLanJson,
        transfer_id: "receipt".into(),
        file_name: "received.txt".into(),
        save_path: None,
        success: false,
        received_bytes: 17,
        error: Some("hash mismatch".into()),
        sender_device_id: Some("peer".into()),
        sender_device_name: None,
    });
    let transfer_labels = labels(transfer_page.widget.upcast_ref()).join(" ");
    assert!(transfer_labels.contains("received.txt") && transfer_labels.contains("hash mismatch"));
    assert!(!transfer_labels.contains("Quantum transfer in progress"));
    println!(
        "NATIVE_UI_VERIFIED: GTK discovery filtering, settings rollback, account presence and expiry, live USB model, transfer failure receipt, remote session identity and terminal preview cleanup"
    );
    Ok(())
}
