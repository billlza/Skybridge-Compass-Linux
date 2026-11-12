//! GTK signal and model regressions in the private native runtime display.
use gtk4::{self as gtk, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_core::discovery::{DiscoveredDevice, Platform};
use skybridge_ui::{
    pages::{DevicesPage, SettingsChange, SettingsPage},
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
    println!(
        "NATIVE_UI_VERIFIED: real GTK device filtering, clear-search, settings dispatch and failure rollback"
    );
    Ok(())
}
