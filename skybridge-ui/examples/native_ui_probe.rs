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
fn resolved_family(label: &gtk::Label) -> Result<String, Box<dyn std::error::Error>> {
    let run = label
        .layout()
        .iter()
        .run_readonly()
        .ok_or("missing shaped text")?;
    Ok(run
        .item()
        .analysis()
        .font()
        .describe()
        .family()
        .ok_or("missing font family")?
        .to_string())
}

fn check_webrtc_picker() -> Result<(), Box<dyn std::error::Error>> {
    use skybridge_ui::{DesktopHandshakeMode::*, WebRtcPqcSuite::*};
    let mut original = AppSettings::default();
    original.security.webrtc_suite = Some(XWing);
    original.validate()?;
    let page = SettingsPage::new(&original)?;
    let title = skybridge_ui::utils::localized_text(
        "WebRTC 握手方式",
        "WebRTC handshake",
        "WebRTC の接続方式",
    );
    let find = || {
        descendants(page.widget.upcast_ref())
            .into_iter()
            .filter_map(|w| w.downcast::<gtk::Label>().ok())
            .find(|l| l.text().as_str() == title)
            .and_then(|label| label.mnemonic_widget())
            .and_then(|widget| widget.downcast::<gtk::DropDown>().ok())
    };
    if skybridge_core::p2p::qperiapt_is_environment_requested() {
        assert!(
            find().is_none(),
            "environment requires Q on every transport"
        );
        return Ok(());
    }
    let picker = find().ok_or("missing WebRTC suite picker")?;
    let saved = picker.selected();
    assert_ne!(saved, 0, "an explicit choice must survive loading");
    let model = picker
        .model()
        .and_then(|m| m.downcast::<gtk::StringList>().ok())
        .ok_or("missing suite list")?;
    let label = model.string(saved).ok_or("missing saved X-Wing")?;
    assert!(label.starts_with("X-Wing"));
    assert_eq!(label.contains(" · "), !Only(XWing).available());
    assert_eq!(model.n_items(), 2 + u32::from(Only(MlKem768).available()));

    let state = Rc::new(RefCell::new(original));
    let edits = Rc::new(Cell::new(0u32));
    let current = state.clone();
    let writes = edits.clone();
    page.connect_settings_changed(move |change| {
        assert!(matches!(change, SettingsChange::WebRtcSuite(_)));
        writes.set(writes.get() + 1);
        change.apply(&mut current.borrow_mut())
    });
    picker.set_selected(0);
    assert_eq!(edits.get(), 1);
    assert_eq!(state.borrow().security.webrtc_suite, None);
    if !Only(XWing).available() {
        picker.set_selected(saved);
        assert_eq!(edits.get(), 2, "rollback resubmitted a failed edit");
        assert_eq!(picker.selected(), 0);
        assert_eq!(state.borrow().security.webrtc_suite, None);
    }

    // The settings model can change before an old widget is retired.
    state.borrow_mut().security.set_desktop_mode(ClassicOnly);
    let before = edits.get();
    picker.set_selected(saved);
    assert_eq!(edits.get(), before + 1);
    assert_eq!(picker.selected(), 0);
    assert_eq!(state.borrow().security.desktop_mode(), ClassicOnly);
    assert_eq!(state.borrow().security.webrtc_suite, None);
    page.reload_editor(&state.borrow())?;
    assert!(
        find().is_none(),
        "unexpected override for exact desktop policy"
    );
    println!(
        "WEBRTC_PICKER_VERIFIED: saved choice, explicit clear and rollback after policy change"
    );
    Ok(())
}

fn check_desktop_font() -> Result<(), Box<dyn std::error::Error>> {
    let settings = gtk::Settings::default().ok_or("missing GTK settings")?;
    let original = settings.gtk_font_name();
    let app = gtk::Window::new();
    app.add_css_class("main-window");
    let native = gtk::Window::new();
    let left = gtk::Label::new(Some("SkyBridge Compass"));
    let right = gtk::Label::new(Some("SkyBridge Compass"));
    app.set_child(Some(&left));
    native.set_child(Some(&right));
    app.present();
    native.present();
    let mut families = Vec::new();
    for font in ["serif 11", "monospace 11"] {
        // This GtkSettings property belongs to the private probe process.
        settings.set_gtk_font_name(Some(font));
        settle();
        let family = resolved_family(&left)?;
        assert_eq!(
            family,
            resolved_family(&right)?,
            "SkyBridge must follow GTK's actual shaped face"
        );
        families.push(family);
    }
    assert_ne!(
        families[0], families[1],
        "changing the desktop font must reach the existing window"
    );
    settings.set_gtk_font_name(original.as_deref());
    app.close();
    native.close();
    println!("Native text matched GTK for both live desktop font settings: {families:?}");
    Ok(())
}

/// Exercise the actual X11 surface and the normal GTK pages. A size request on an unshown
/// widget would miss the GtkBox minimum-size failure seen when expanding the real desktop.
fn check_responsive_pages(
    settings: &SettingsPage,
    devices: &DevicesPage,
    dashboard: &DashboardPage,
    transfers: &TransfersPage,
    remote: &RemotePage,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    skybridge_ui::utils::init_css()?;
    check_desktop_font()?;
    let window = gtk::Window::builder()
        .title("SkyBridge native resize regression")
        .default_width(1280)
        .default_height(772)
        .build();
    window.add_css_class("main-window");
    let pages = gtk::Stack::new();
    pages.add_named(&settings.widget, Some("settings"));
    pages.add_named(&devices.widget, Some("devices"));
    pages.add_named(&dashboard.widget, Some("dashboard"));
    pages.add_named(&transfers.widget, Some("transfers"));
    pages.add_named(&remote.widget, Some("remote"));
    window.set_child(Some(&pages));
    skybridge_ui::theme::track_window(&window, skybridge_ui::utils::STYLE_CSS);
    window.present();
    settle();
    let output = Command::new("xdotool")
        .args([
            "search",
            "--all",
            "--onlyvisible",
            "--pid",
            &std::process::id().to_string(),
            "--name",
            "^SkyBridge native resize regression$",
        ])
        .output()?;
    assert!(
        output.status.success(),
        "private native window was not mapped"
    );
    let id = String::from_utf8(output.stdout)?;
    assert_eq!(id.lines().count(), 1);
    let surface = window.surface().expect("native probe surface");
    for (width, height, page) in [
        (1280, 772, "settings"),
        (1280, 772, "devices"),
        (1024, 680, "settings"),
        (1024, 680, "devices"),
        (1280, 772, "dashboard"),
    ]
    .into_iter()
    .cycle()
    .take(10)
    {
        let outcome = Command::new("xdotool")
            .args([
                "windowsize",
                id.trim(),
                &width.to_string(),
                &height.to_string(),
            ])
            .status()?;
        assert!(outcome.success());
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            settle();
            if surface.width() == width && surface.height() == height {
                break;
            }
            assert!(
                Instant::now() < until,
                "native surface never reached {width} × {height}"
            );
        }
        pages.set_visible_child_name(page);
        settle();
        assert_eq!(pages.visible_child_name().as_deref(), Some(page));
        assert!(
            (skybridge_ui::theme::rendered_scale(&window).expect("allocated viewport")
                - skybridge_ui::theme::factor_for(width, height))
            .abs()
                < 0.01
        );
    }
    for (width, height) in [(1280, 772), (1024, 680)] {
        let status = Command::new("xdotool")
            .args([
                "windowsize",
                id.trim(),
                &width.to_string(),
                &height.to_string(),
            ])
            .status()?;
        assert!(status.success());
        for (page, class, reference) in [
            ("transfers", "file-quick-rail", 240.0),
            ("remote", "remote-session-rail", 272.0),
        ] {
            pages.set_visible_child_name(page);
            settle();
            assert_eq!((surface.width(), surface.height()), (width, height));
            let child = pages.visible_child().expect("visible product page");
            let rail = descendants(&child)
                .into_iter()
                .find(|w| w.has_css_class(class))
                .expect("visible page rail");
            let measured = rail.compute_bounds(&window).expect("mapped bounds").width();
            let expected = reference * skybridge_ui::theme::factor_for(width, height) as f32;
            assert!(
                (measured - expected).abs() <= 1.0,
                "{page} rail measured {measured} instead of {expected} at {width}"
            );
        }
    }
    window.close();
    settle();
    Ok(())
}
/// Exercise the application's own titlebar and sidebar with both desktop layouts.
/// The optional WM run also checks that the mapped X11 toplevel changes state.
fn check_window_controls(with_manager: bool) -> Result<(), Box<dyn std::error::Error>> {
    use skybridge_ui::components::{
        ShellVariant, SidebarFooterModel, SidebarModel, build_sidebar, desktop_titlebar,
    };
    let app = adw::Application::builder()
        .application_id("com.skybridge.validation.controls")
        .build();
    app.register(gtk::gio::Cancellable::NONE)?;
    let window = adw::ApplicationWindow::builder()
        .application(&app)
        .title("SkyBridge native window controls")
        .default_width(960)
        .default_height(620)
        .build();
    let sidebar = build_sidebar(
        ShellVariant::Runtime,
        &SidebarModel {
            title: "SkyBridge Compass",
            subtitle: "",
            device_label: String::new(),
            items: Vec::new(),
            footer: SidebarFooterModel {
                avatar_text: "S".into(),
                display_name: "SkyBridge".into(),
                secondary_text: String::new(),
                show_settings_button: false,
            },
            width_request: 280,
        },
    );
    let detail = gtk::Box::new(gtk::Orientation::Vertical, 0);
    detail.set_hexpand(true);
    let title = desktop_titlebar(&window, &gtk::Label::new(Some("SkyBridge")));
    detail.append(&title);
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    row.append(&sidebar.widget);
    row.append(&detail);
    window.set_content(Some(&row));
    window.present();
    settle();
    let settings = gtk::Settings::default().ok_or("private GTK display required")?;
    let original = settings.gtk_decoration_layout();
    let toggle = descendants(sidebar.widget.upcast_ref())
        .into_iter()
        .find(|w| w.has_css_class("sidebar-toggle"))
        .and_then(|w| w.downcast::<gtk::ToggleButton>().ok())
        .ok_or("missing sidebar toggle")?;
    let groups: Vec<_> = descendants(row.upcast_ref())
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::WindowControls>().ok())
        .collect();
    assert_eq!(groups.len(), 2);
    for (layout, side) in [
        ("close,minimize,maximize:", gtk::PackType::Start),
        (":minimize,maximize,close", gtk::PackType::End),
    ] {
        settings.set_gtk_decoration_layout(Some(layout));
        settle();
        let owner = groups
            .iter()
            .find(|c| c.side() == side)
            .expect("native group at selected edge");
        for compact in [false, true] {
            toggle.set_active(compact);
            settle();
            assert!(
                owner.is_mapped() && owner.is_visible(),
                "desktop controls hidden with compact={compact}"
            );
            let close = descendants(owner.upcast_ref())
                .into_iter()
                .find(|w| w.has_css_class("close"))
                .expect("desktop close button");
            let b = close
                .compute_bounds(&window)
                .expect("mapped native control");
            assert!(if side == gtk::PackType::Start {
                b.center().x() < window.width() as f32 * 0.30
            } else {
                b.center().x() > window.width() as f32 * 0.70
            });
        }
    }
    toggle.set_active(false);
    if with_manager {
        let visible_button = |class: &str| -> Result<gtk::Button, Box<dyn std::error::Error>> {
            descendants(row.upcast_ref())
                .into_iter()
                .filter(|w| w.is_mapped() && w.has_css_class(class))
                .find_map(|w| w.downcast::<gtk::Button>().ok())
                .ok_or_else(|| format!("missing mapped {class} button").into())
        };
        let bounded = |message: &str, predicate: &dyn Fn() -> bool| {
            let until = Instant::now() + Duration::from_secs(4);
            while !predicate() && Instant::now() < until {
                settle();
            }
            assert!(predicate(), "{message}");
        };
        let toplevel = window
            .surface()
            .ok_or("missing native surface")?
            .dynamic_cast::<gtk::gdk::Toplevel>()
            .map_err(|_| "not a native toplevel")?;
        visible_button("minimize")?.emit_clicked();
        bounded("window manager did not minimize", &|| {
            toplevel
                .state()
                .contains(gtk::gdk::ToplevelState::MINIMIZED)
        });
        window.unminimize();
        window.present();
        bounded("window manager did not restore", &|| {
            !toplevel
                .state()
                .contains(gtk::gdk::ToplevelState::MINIMIZED)
        });
        visible_button("maximize")?.emit_clicked();
        bounded("maximize state not set", &|| {
            window.is_maximized() && !window.is_fullscreen()
        });
        visible_button("maximize")?.emit_clicked();
        bounded("maximize did not restore", &|| !window.is_maximized());
        visible_button("window-fullscreen-control")?.emit_clicked();
        bounded("fullscreen state not set", &|| window.is_fullscreen());
        visible_button("window-fullscreen-control")?.emit_clicked();
        bounded("fullscreen did not restore", &|| !window.is_fullscreen());
        visible_button("close")?.emit_clicked();
        bounded("native close did not close the window", &|| {
            !window.is_visible()
        });
        println!(
            "WINDOW_MANAGER_VERIFIED: minimize, restore, maximize, restore, fullscreen, restore, close"
        );
    } else {
        window.close();
    }
    settings.set_gtk_decoration_layout(original.as_deref());
    settle();
    println!(
        "WINDOW_LAYOUT_VERIFIED: left and right desktop preference in expanded and collapsed sidebars"
    );
    Ok(())
}

fn check_sign_in_layout() {
    use skybridge_ui::{LoginPage, utils::localized_text as tr};
    let page = LoginPage::new();
    let tree = descendants(page.widget.upcast_ref());
    let tagged = |class: &str| {
        let widgets: Vec<_> = tree.iter().filter(|w| w.has_css_class(class)).collect();
        assert_eq!(
            widgets.len(),
            1,
            "expected one {class} in the real sign-in page"
        );
        widgets[0].clone()
    };
    assert!(
        tree.iter()
            .filter_map(|w| w.downcast_ref::<gtk::Label>())
            .any(|label| label.text()
                == tr(
                    "跨网无感，安全即达。",
                    "Seamless across networks, secure by default.",
                    "ネットワークを越えて、自然に安全へ。",
                )),
        "missing Mac sign-in headline"
    );
    assert_eq!(
        tree.iter()
            .filter(|w| w.has_css_class("auth-benefit"))
            .count(),
        3
    );
    let tabs = ["auth-apple", "auth-nebula", "auth-phone", "auth-email"]
        .map(|name| tagged(name).downcast::<gtk::ToggleButton>().unwrap());
    let deck = tagged("auth-forms").downcast::<gtk::Stack>().unwrap();
    let current = |slot: usize, name: &str| {
        assert_eq!(deck.visible_child_name().as_deref(), Some(name));
        for (i, tab) in tabs.iter().enumerate() {
            assert_eq!(tab.is_active(), i == slot);
            let mark = descendants(tab.upcast_ref())
                .into_iter()
                .find(|w| w.has_css_class("auth-check"))
                .unwrap();
            assert_eq!(mark.is_visible(), i == slot);
        }
    };
    current(0, "apple");
    assert!(!tabs[1].is_sensitive());
    assert!(!tagged("auth-guest").is_sensitive());
    tabs[2].emit_clicked();
    current(2, "phone");
    tabs[3].emit_clicked();
    current(3, "email");
    let toggle = tagged("auth-sign-up")
        .downcast::<gtk::ToggleButton>()
        .unwrap();
    let register = tagged("auth-register").downcast::<gtk::Button>().unwrap();
    let login = tagged("auth-submit-email")
        .downcast::<gtk::Button>()
        .unwrap();
    let original_label = login.label().unwrap();
    assert_eq!(
        original_label,
        tr("邮箱登录", "Sign in with Email", "メールでログイン")
    );
    let registrations = Rc::new(Cell::new(0u8));
    let called = registrations.clone();
    page.connect_register(move |_, _| called.set(called.get() + 1));
    let sign_ins = Rc::new(Cell::new(0u8));
    let called = sign_ins.clone();
    page.connect_login(move |_, _| called.set(called.get() + 1));
    let fields: Vec<_> = tree
        .iter()
        .filter_map(|w| w.downcast_ref::<gtk::PasswordEntry>())
        .collect();
    let [password, confirm] = fields.as_slice() else {
        panic!("expected separate password and confirmation fields");
    };
    password.set_text("sample");
    password.emit_activate();
    assert_eq!((sign_ins.get(), registrations.get()), (1, 0));
    toggle.emit_clicked();
    assert!(register.is_visible() && !login.is_visible());
    assert_eq!(
        registrations.get(),
        0,
        "changing the form must never submit it"
    );
    password.emit_activate();
    confirm.set_text("mismatch");
    confirm.emit_activate();
    assert!(tagged("login-status").is_visible());
    assert_eq!((sign_ins.get(), registrations.get()), (1, 0));
    confirm.set_text("sample");
    confirm.emit_activate();
    assert_eq!((sign_ins.get(), registrations.get()), (1, 1));
    page.clear_private_fields();
    assert!(password.text().is_empty() && confirm.text().is_empty());
    assert!(!toggle.is_active() && !tagged("login-status").is_visible());
    assert!(!register.is_visible() && login.is_visible());
    page.set_loading(true);
    assert!(tabs.iter().all(|tab| !tab.is_sensitive()));
    assert!(!login.is_sensitive());
    password.emit_activate();
    assert_eq!((sign_ins.get(), registrations.get()), (1, 1));
    page.set_loading(false);
    assert_eq!(login.label().unwrap(), original_label);
    assert!(tabs[3].is_sensitive() && !tabs[1].is_sensitive());
    page.show_error("test status");
    assert!(tagged("login-status").is_visible());
    page.clear_status();
    assert!(!tagged("login-status").is_visible());
    println!(
        "SIGN_IN_LAYOUT_VERIFIED: header, methods, registration, busy state and localized controls"
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(
        std::env::var("SKYBRIDGE_ISOLATED_DISPLAY").as_deref(),
        Ok("1")
    );
    adw::init()?;
    if std::env::args().nth(1).as_deref() == Some("--window-manager") {
        return check_window_controls(true);
    }
    check_sign_in_layout();
    let page = DevicesPage::new();
    page.qr.start_scan("old-room");
    page.qr.start_scan("current-room");
    page.qr
        .update_scan(Some("old-room"), "stale QR result", true);
    page.qr
        .update_scan(Some("current-room"), "current QR result", true);
    page.qr
        .update_scan(Some("current-room"), "late QR result", false);
    let scanner_labels: Vec<_> = descendants(page.qr.widget.upcast_ref())
        .into_iter()
        .filter_map(|widget| {
            widget
                .downcast::<gtk::Label>()
                .ok()
                .map(|v| v.text().to_string())
        })
        .collect();
    assert!(scanner_labels.iter().any(|v| v == "current QR result"));
    assert!(
        !scanner_labels
            .iter()
            .any(|v| v == "late QR result" || v == "stale QR result")
    );
    page.qr.reject_scan("expired QR result");
    assert!(descendants(page.qr.widget.upcast_ref()).iter().any(|w| {
        w.downcast_ref::<gtk::Label>()
            .is_some_and(|l| l.text() == "expired QR result")
    }));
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
    let mut present = DiscoveredDevice::new(
        "visible".into(),
        "Online".into(),
        String::new(),
        Platform::Linux,
    );
    present.is_online = true;
    let mut absent = DiscoveredDevice::new(
        "absent".into(),
        "Offline".into(),
        String::new(),
        Platform::MacOS,
    );
    absent.is_online = false;
    page.update_devices(&[present, absent]);
    let mut appearance = skybridge_ui::AppearanceSettings {
        hide_offline_devices: true,
        show_device_icons: false,
        ..Default::default()
    };
    page.apply_device_presentation(&appearance);
    assert!(list.row_at_index(0).is_some() && list.row_at_index(1).is_none());
    let icons: Vec<_> = descendants(list.upcast_ref())
        .into_iter()
        .filter(|w| w.has_css_class("device-row-icon"))
        .collect();
    assert_eq!(icons.len(), 1);
    assert!(!icons[0].is_visible());
    appearance.hide_offline_devices = false;
    appearance.show_device_icons = true;
    page.apply_device_presentation(&appearance);
    assert!(list.row_at_index(1).is_some());
    assert!(
        descendants(list.upcast_ref())
            .into_iter()
            .filter(|w| w.has_css_class("device-row-icon"))
            .all(|w| w.is_visible())
    );
    check_webrtc_picker()?;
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
    // Exercise native controls, then independently inspect their consumers.
    let checked = |title: &str| -> gtk::CheckButton {
        descendants(settings_page.widget.upcast_ref())
            .into_iter()
            .find_map(|w| {
                w.downcast::<gtk::CheckButton>()
                    .ok()
                    .filter(|b| b.label().as_deref() == Some(title))
            })
            .expect("a labeled native settings control")
    };
    let metric_title = skybridge_ui::utils::localized_text("CPU 使用率", "CPU usage", "CPU使用率");
    let cpu_toggle = checked(metric_title);
    cpu_toggle.set_active(false);
    let configured = applied.borrow().clone();
    assert!(!configured.monitoring.show_cpu);
    let monitor = skybridge_ui::pages::MonitorPage::new();
    monitor.apply_settings(&configured.monitoring);
    let cpu_card = descendants(monitor.widget.upcast_ref())
        .into_iter()
        .find(|w| w.has_css_class("monitor-cpu"))
        .expect("actual CPU card");
    assert!(!cpu_card.is_visible());
    cpu_toggle.set_active(true);
    monitor.apply_settings(&applied.borrow().monitoring);
    assert!(cpu_card.is_visible());
    let bar = DashboardPage::new();
    let latency = checked(skybridge_ui::utils::localized_text(
        "显示网络延迟",
        "Show network latency",
        "ネットワーク遅延を表示",
    ));
    latency.set_active(false);
    bar.apply_top_bar_settings(&applied.borrow().appearance);
    let pills: Vec<_> = descendants(bar.widget.upcast_ref())
        .into_iter()
        .filter(|w| w.has_css_class("dashboard-network-pill"))
        .collect();
    assert_eq!(pills.len(), 3);
    assert_eq!(pills.iter().filter(|w| w.is_visible()).count(), 2);
    latency.set_active(true);
    bar.apply_top_bar_settings(&applied.borrow().appearance);
    assert!(pills.iter().all(|w| w.is_visible()));
    let header_buttons: Vec<_> = descendants(settings_page.header.upcast_ref())
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Button>().ok())
        .filter_map(|b| b.action_name())
        .collect();
    for action in [
        "win.export-interface",
        "win.import-interface",
        "win.reset-interface",
    ] {
        assert!(header_buttons.iter().any(|name| name == action));
    }
    let security_tab = descendants(settings_page.widget.upcast_ref())
        .into_iter()
        .find_map(|w| {
            let b = w.downcast::<gtk::ToggleButton>().ok()?;
            let text = descendants(b.upcast_ref())
                .into_iter()
                .find_map(|w| w.downcast::<gtk::Label>().ok())?;
            (text.text().as_str()
                == skybridge_ui::utils::localized_text("权限", "Permissions", "権限"))
            .then_some(b)
        })
        .ok_or("missing permissions category")?;
    security_tab.set_active(true);
    let permission_rows: Vec<_> = descendants(settings_page.widget.upcast_ref())
        .into_iter()
        .filter(|widget| widget.has_css_class("permission-row"))
        .collect();
    assert_eq!(permission_rows.len(), 5);
    for row in permission_rows {
        let slot = row
            .first_child()
            .and_then(|widget| widget.downcast::<gtk::CenterBox>().ok())
            .ok_or("missing permission symbol slot")?;
        let symbol = slot.center_widget().ok_or("missing permission symbol")?;
        assert_eq!(slot.width_request(), skybridge_ui::theme::px(20));
        assert_eq!(symbol.width_request(), skybridge_ui::theme::px(16));
        let column = row
            .last_child()
            .and_then(|widget| widget.downcast::<gtk::Box>().ok())
            .ok_or("missing permission status column")?;
        assert_eq!(column.orientation(), gtk::Orientation::Vertical);
        let status = column.first_child().ok_or("missing permission status")?;
        assert!(status.has_css_class("permission-value"));
        assert_eq!(status.halign(), gtk::Align::End);
    }
    let prefs = skybridge_ui::InterfacePreferences::from_appearance(&applied.borrow().appearance);
    settings_page.apply_change(SettingsChange::Interface(prefs))?;
    settings_page.reload_editor(&applied.borrow())?;
    let restored = descendants(settings_page.widget.upcast_ref())
        .into_iter()
        .filter_map(|w| w.downcast::<gtk::Stack>().ok())
        .any(|s| s.visible_child_name().as_deref() == Some("security"));
    assert!(restored, "import lost the selected settings page");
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
        functions: None,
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
    assert!(transfer_page.clear_history.is_sensitive() && transfer_page.has_receipts());
    transfer_page.clear_session_history();
    assert!(!transfer_page.clear_history.is_sensitive() && !transfer_page.has_receipts());
    assert!(
        !labels(transfer_page.widget.upcast_ref())
            .join(" ")
            .contains("received.txt")
    );
    println!(
        "NATIVE_UI_VERIFIED: GTK discovery filtering, settings rollback, account presence and expiry, live USB model, transfer failure receipt, remote session identity and terminal preview cleanup"
    );
    check_responsive_pages(&settings_page, &page, &dashboard, &transfer_page, &remote)?;
    check_window_controls(false)?;
    Ok(())
}
