//! Native signals for the shipping manual form and cable row selection.
#[path = "../src/advanced_remote/mod.rs"]
mod advanced_remote;
#[cfg(all(target_os = "linux", feature = "webrtc", feature = "audio"))]
#[path = "../src/audio_reception/mod.rs"]
mod audio_reception;
#[path = "../src/desktop_pointer.rs"]
mod desktop_pointer;
use gtk4::{self as gtk, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_ui::{desktop::DesktopWindow, pages::UsbDeviceSummary};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

fn find(widget: &gtk::Widget, id: &str) -> Option<gtk::Widget> {
    if widget.widget_name() == id {
        return Some(widget.clone());
    }
    let mut child = widget.first_child();
    while let Some(item) = child {
        if let Some(found) = find(&item, id) {
            return Some(found);
        }
        child = item.next_sibling();
    }
    None
}
fn drain() {
    let context = gtk::glib::MainContext::default();
    let end = Instant::now() + Duration::from_millis(140);
    while Instant::now() < end {
        context.iteration(false);
        std::thread::sleep(Duration::from_millis(2));
    }
}
fn field<T: IsA<gtk::Widget>>(win: &gtk::Window, id: &str) -> T {
    find(win.upcast_ref(), id)
        .unwrap_or_else(|| panic!("missing {id}"))
        .downcast()
        .expect("wrong widget type")
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("SKYBRIDGE_ISOLATED_DISPLAY").as_deref() != Ok("1") {
        return Err("Private display required".into());
    }
    adw::init()?;
    let app = adw::Application::builder()
        .application_id("com.skybridge.compass.connectionscheck")
        .build();
    app.register(gtk::gio::Cancellable::NONE)?;
    skybridge_ui::utils::init_css()?;
    let window = adw::ApplicationWindow::builder()
        .application(&app)
        .title("SkyBridge connections")
        .default_width(1280)
        .default_height(772)
        .build();
    window.add_css_class("main-window");
    let settings = skybridge_ui::AppSettings::default();
    let ui = DesktopWindow::new(&window, &settings)?;
    let controller = advanced_remote::Controller::install(
        &window,
        &ui.remote_page,
        &ui.settings_page,
        Rc::new(move || {
            Ok(desktop_pointer::PointerSettings::from(
                &settings.remote_desktop,
            ))
        }),
        Arc::new(tokio::runtime::Runtime::new()?),
    );
    window.set_content(Some(&ui.main_paned));
    ui.view_stack.set_visible_child_name("remote");
    window.present();
    drain();
    assert!(ui.remote_page.new_connection.is_mapped());
    ui.remote_page.new_connection.emit_clicked();
    drain();
    let form = gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Window>().ok())
        .find(|d| d.is_visible() && find(d.upcast_ref(), "advanced-protocol").is_some())
        .ok_or("new connection did not open")?;
    let mode: gtk::DropDown = field(&form, "advanced-protocol");
    let host: gtk::Entry = field(&form, "advanced-host");
    let port: gtk::Entry = field(&form, "advanced-port");
    let user: gtk::Entry = field(&form, "advanced-user");
    let password: gtk::PasswordEntry = field(&form, "advanced-password");
    let confirm: gtk::CheckButton = field(&form, "advanced-consent");
    let action: gtk::Button = field(&form, "advanced-connect");
    assert_eq!(port.text(), "3389");
    assert!(!action.is_sensitive());
    host.set_text("desktop.local");
    user.set_text("viewer");
    assert!(action.is_sensitive());
    port.set_text("65536");
    assert!(!action.is_sensitive());
    mode.set_selected(1);
    assert_eq!(port.text(), "5900");
    assert!(host.text().is_empty());
    host.set_text("desktop.local");
    assert!(!action.is_sensitive());
    confirm.set_active(true);
    assert!(action.is_sensitive());
    port.set_text("5901");
    assert!(!action.is_sensitive() && !confirm.is_active());
    mode.set_selected(2);
    assert_eq!(port.text(), "22");
    host.set_text("host.local");
    user.set_text("viewer");
    password.set_text("input fixture");
    assert!(action.is_sensitive());
    mode.set_selected(3);
    assert!(!gtk::prelude::WidgetExt::is_visible(&port) && password.text().is_empty());
    host.set_text("rtsp://192.168.1.2/live");
    assert!(!action.is_sensitive());
    confirm.set_active(true);
    assert!(action.is_sensitive());
    host.set_text("rtsp://192.168.1.3/live");
    assert!(!action.is_sensitive() && !confirm.is_active());
    host.set_text("rtsps://192.168.1.3/live");
    assert!(action.is_sensitive() && !confirm.is_visible());
    user.set_text("viewer");
    assert!(!action.is_sensitive());
    password.set_text("input fixture");
    assert!(action.is_sensitive());
    controller.stop();
    drain();
    assert!(password.text().is_empty() && !form.is_visible());

    // UI projection only. A cancelled picker creates no session. Check the
    // history widget with display-only rows, including two identical names.
    let remote = ui.remote_page.widget.upcast_ref();
    let recent = find(remote, "remote-recent-list").ok_or("missing recent connections")?;
    assert!(recent.first_child().is_none());
    for i in 0..33 {
        ui.remote_page
            .record_manual_close(&format!("Desk {i}"), "VNC · RFB")?;
    }
    assert_eq!(recent.observe_children().n_items(), 32);
    assert!(
        recent
            .first_child()
            .and_then(|row| row.tooltip_text())
            .is_some_and(|s| s.starts_with("Desk 32 · VNC · RFB · "))
    );
    assert!(
        recent
            .last_child()
            .and_then(|row| row.tooltip_text())
            .is_some_and(|s| s.starts_with("Desk 1 · "))
    );
    let search = find(remote, "remote-session-search")
        .ok_or("session search missing")?
        .downcast::<gtk::SearchEntry>()
        .expect("session search type");
    let latest = recent.first_child().ok_or("empty recent list")?;
    search.set_text("desk 31");
    search.emit_by_name::<()>("search-changed", &[]);
    assert!(!latest.is_visible() && latest.next_sibling().is_some_and(|row| row.is_visible()));
    search.set_text("");
    search.emit_by_name::<()>("search-changed", &[]);
    assert!(latest.is_visible());
    let reconnect = find(&latest, "remote-recent-open")
        .ok_or("no reconnect action")?
        .downcast::<gtk::Button>()
        .expect("reconnect button");
    reconnect.emit_clicked();
    drain();
    let fresh = gtk::Window::list_toplevels()
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Window>().ok())
        .find(|d| d.is_visible() && find(d.upcast_ref(), "advanced-protocol").is_some())
        .ok_or("reconnect did not open a form")?;
    assert_ne!(form, fresh);
    assert!(
        field::<gtk::Entry>(&fresh, "advanced-host")
            .text()
            .is_empty()
    );
    assert!(
        field::<gtk::Entry>(&fresh, "advanced-user")
            .text()
            .is_empty()
    );
    assert!(
        field::<gtk::PasswordEntry>(&fresh, "advanced-password")
            .text()
            .is_empty()
    );
    assert!(!field::<gtk::CheckButton>(&fresh, "advanced-consent").is_active());
    assert!(!field::<gtk::Button>(&fresh, "advanced-connect").is_sensitive());
    fresh.close();
    ui.remote_page.record_manual_close("Desk 32", "VNC · RFB")?;
    let remove = find(&latest, "remote-recent-remove")
        .ok_or("no history removal")?
        .downcast::<gtk::Button>()
        .expect("remove button");
    remove.emit_clicked();
    assert!(latest.parent().is_none());
    assert_eq!(recent.observe_children().n_items(), 31);
    assert!(
        recent
            .first_child()
            .and_then(|row| row.tooltip_text())
            .is_some_and(|s| s.starts_with("Desk 32 · "))
    );
    reconnect.emit_clicked();
    drain();
    assert!(
        !gtk::Window::list_toplevels()
            .iter()
            .any(|w| w.is_visible() && find(w, "advanced-protocol").is_some())
    );
    controller.stop();
    assert!(recent.first_child().is_none() && !recent.is_visible());
    println!(
        "GTK recent rows, filtering, blank reconnect, exact removal and sign-out cleanup passed"
    );

    ui.view_stack.set_visible_child_name("usb");
    let observed = Rc::new(RefCell::new(None));
    let clicked = observed.clone();
    ui.usb_page.on_connect(move |device| {
        clicked.replace(Some(device));
    });
    let page = ui.usb_page.widget.upcast_ref();
    let mut device = UsbDeviceSummary {
        name: "Storage".to_string(),
        vendor_id: 0x0781,
        product_id: 0x55ab,
        port: "1-2".into(),
        manufacturer: None,
        speed_mbps: None,
        functions: None,
    };
    ui.usb_page.update_devices(std::slice::from_ref(&device));
    drain();
    assert!(find(page, "usb-verify-selected").is_none());
    for (vendor, product) in [(0x05ac, 0x12a8), (0x18d1, 0x2d01)] {
        device.vendor_id = vendor;
        device.product_id = product;
        device.name = "Test attachment".into();
        ui.usb_page.update_devices(std::slice::from_ref(&device));
        drain();
        let open = find(page, "usb-verify-selected")
            .ok_or("missing action")?
            .downcast::<gtk::Button>()
            .expect("expected action");
        assert!(open.is_mapped());
        open.emit_clicked();
        assert_eq!(observed.take(), Some(device.clone()));
    }
    ui.usb_page.update_devices(&[]);
    assert!(find(page, "usb-verify-selected").is_none());

    ui.view_stack.set_visible_child_name("devices");
    #[cfg(all(target_os = "linux", feature = "webrtc", feature = "audio"))]
    {
        let host = audio_reception::install(
            window.upcast_ref(),
            &ui.devices_page.audio_action,
            Arc::new(tokio::runtime::Runtime::new()?),
        );
        drain();
        let action = field::<gtk::Button>(window.upcast_ref(), "sb-ui-audio-reception");
        assert!(action.is_mapped() && action.is_sensitive());
        action.emit_clicked();
        drain();
        let panel = gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|w| w.downcast::<gtk::Window>().ok())
            .find(|d| {
                d.is_visible() && find(d.upcast_ref(), "sb-ui-audio-reception-toggle").is_some()
            })
            .ok_or("missing audio chooser")?;
        let toggle = field::<gtk::Button>(&panel, "sb-ui-audio-reception-toggle");
        let refresh = field::<gtk::Button>(&panel, "sb-ui-audio-refresh");
        let status = field::<gtk::Label>(&panel, "sb-ui-audio-reception-status");
        for index in 0..2 {
            if index == 1 {
                refresh.emit_clicked();
                drain();
            }
            let started = Instant::now();
            while !refresh.is_sensitive() && started.elapsed() < Duration::from_secs(6) {
                drain();
            }
            assert!(refresh.is_sensitive() && !toggle.is_sensitive() && !status.text().is_empty());
            assert!(toggle.is_mapped() && refresh.is_mapped() && status.is_mapped());
            assert!(host.snapshot().1.is_none() && !host.snapshot().3);
        }
        panel.close();
        host.close();
        drain();
        println!("GTK audio chooser refresh cannot enable reception without a verified account");
    }
    ui.devices_page
        .bind_lan_share(window.upcast_ref(), None, || {
            panic!("a stopped listener should not prepare device information")
        });
    for key in ["sb-ui-lan-share-nearby", "sb-ui-lan-share-qr"] {
        if key.ends_with("-qr") {
            ui.devices_page.show_pairing_options();
        }
        drain();
        let button = field::<gtk::Button>(window.upcast_ref(), key);
        assert!(button.is_mapped() && button.is_sensitive());
        button.emit_clicked();
        drain();
        let dialog = gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|w| w.downcast::<gtk::Window>().ok())
            .find(|d| d.is_visible() && find(d.upcast_ref(), "sb-ui-lan-share-refresh").is_some())
            .ok_or("LAN connection information did not open")?;
        let refresh = field::<gtk::Button>(&dialog, "sb-ui-lan-share-refresh");
        let copy = field::<gtk::Button>(&dialog, "sb-ui-lan-share-copy");
        let preview = field::<gtk::Picture>(&dialog, "sb-ui-lan-share-code");
        for step in 0..2 {
            if step == 1 {
                refresh.emit_clicked();
                drain();
            }
            assert!(!copy.is_sensitive() && !preview.is_mapped() && preview.paintable().is_none());
            assert!(refresh.is_sensitive() && refresh.is_mapped());
        }
        dialog.close();
        drain();
    }
    println!("GTK nearby and QR panels refuse to share a stopped listener after refresh");
    window.close();
    println!(
        "GTK desktop endpoint form, consent reset, credential clearing and USB row selection passed"
    );
    Ok(())
}
