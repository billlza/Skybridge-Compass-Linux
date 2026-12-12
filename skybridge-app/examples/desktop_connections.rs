//! Native signals for the shipping manual form and cable row selection.
#[path = "../src/advanced_remote/mod.rs"]
mod advanced_remote;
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
    let ui = DesktopWindow::new(&window, &skybridge_ui::AppSettings::default())?;
    let controller = advanced_remote::Controller::install(
        &window,
        &ui.remote_page,
        &ui.settings_page,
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
    window.close();
    println!(
        "GTK desktop endpoint form, consent reset, credential clearing and USB row selection passed"
    );
    Ok(())
}
