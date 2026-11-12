//! Devices Page

use gtk4::prelude::*;
use gtk4::{self as gtk};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::components::{DeviceCard, build_shell_header};
use crate::utils;
use skybridge_core::discovery::DiscoveredDevice;

type DeviceActivatedCallback = Rc<dyn Fn(DiscoveredDevice)>;
type SharedDeviceActivatedCallback = Rc<RefCell<Option<DeviceActivatedCallback>>>;

/// Devices page
pub struct DevicesPage {
    pub account_devices: Rc<crate::pages::account_devices::AccountDevicesPanel>,
    page_stack: gtk::Stack,
    account_tab: gtk::ToggleButton,
    /// Root widget
    pub widget: gtk::Box,
    /// Device list
    device_list: gtk::ListBox,
    devices: Rc<RefCell<Vec<DiscoveredDevice>>>,
    stack: gtk::Stack,
    /// Status label
    status_label: gtk::Label,
    discovery_enabled: Cell<bool>,
    /// Panel summary label
    panel_summary: gtk::Label,
    /// Activated callback
    on_device_activated: SharedDeviceActivatedCallback,
}

impl DevicesPage {
    /// Create a new devices page
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string()])
            .build();

        // Header
        let header = build_shell_header(
            utils::text("Device Discovery"),
            utils::text("No peers discovered"),
            "status-discovering",
        );
        let chip = header.status_label.clone();

        root.append(&header.header);
        let page_stack = gtk::Stack::new();
        page_stack.set_vexpand(true);
        let tabs = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        tabs.add_css_class("discovery-tabs");
        let account_tab = gtk::ToggleButton::with_label(utils::text("Account devices"));
        let nearby_tab = gtk::ToggleButton::with_label(utils::text("Nearby devices"));
        nearby_tab.set_group(Some(&account_tab));
        for (button, page) in [(&account_tab, "account"), (&nearby_tab, "nearby")] {
            button.set_hexpand(true);
            let stack = page_stack.clone();
            let status = chip.clone();
            button.connect_toggled(move |button| {
                if button.is_active() {
                    stack.set_visible_child_name(page);
                    status.set_text(utils::text(if page == "account" {
                        "Account devices"
                    } else {
                        "Nearby devices"
                    }));
                }
            });
            tabs.append(button);
        }
        root.append(&tabs);
        let account_devices =
            Rc::new(crate::pages::account_devices::AccountDevicesPanel::discovery());
        let account_scroll = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();
        account_scroll.set_child(Some(&account_devices.widget));
        page_stack.add_named(&account_scroll, Some("account"));

        // Device list
        let scrolled = gtk::ScrolledWindow::builder().vexpand(true).build();
        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .margin_start(20)
            .margin_end(20)
            .margin_top(20)
            .margin_bottom(24)
            .build();

        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .css_classes(vec![
                "panel".to_string(),
                "ultra-thin-material".to_string(),
                "feature-panel".to_string(),
                "devices-surface-panel".to_string(),
            ])
            .build();
        let panel_header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let panel_title = gtk::Label::builder()
            .label(utils::text("Discovered Devices"))
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        let panel_summary = gtk::Label::builder()
            .label(utils::text("Scanning…"))
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .build();
        panel_header.append(&panel_title);
        panel_header.append(&panel_summary);
        panel.append(&panel_header);

        let list_frame = gtk::Frame::builder()
            .css_classes(vec![
                "panel-content".to_string(),
                "devices-panel-content".to_string(),
            ])
            .build();
        list_frame.set_height_request(316);

        let stack = gtk::Stack::builder().vexpand(true).build();

        let device_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(vec!["page-list".to_string(), "device-list".to_string()])
            .build();
        let search = gtk::SearchEntry::builder()
            .placeholder_text(utils::text("Search devices..."))
            .hexpand(true)
            .build();
        let query = Rc::new(RefCell::new(String::new()));
        let devices = Rc::new(RefCell::new(Vec::<DiscoveredDevice>::new()));
        let query_for_filter = query.clone();
        let devices_for_filter = devices.clone();
        device_list.set_filter_func(move |row| {
            let query = query_for_filter.borrow();
            usize::try_from(row.index())
                .ok()
                .and_then(|index| {
                    devices_for_filter
                        .borrow()
                        .get(index)
                        .map(|device| matches_device_query(&device.name, &query))
                })
                .unwrap_or(false)
        });
        let filtered_list = device_list.clone();
        search.connect_search_changed(move |entry| {
            *query.borrow_mut() = entry.text().trim().to_lowercase();
            filtered_list.invalidate_filter();
        });
        panel.insert_child_after(&search, Some(&panel_header));
        device_list.set_placeholder(Some(&gtk::Label::new(Some(utils::text(
            "No matching devices",
        )))));
        let empty_icon = utils::resolved_icon_name("system-search-symbolic");
        let empty_state = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .valign(gtk::Align::Center)
            .halign(gtk::Align::Center)
            .vexpand(true)
            .build();
        let empty_icon_widget = gtk::Image::from_icon_name(&empty_icon);
        empty_icon_widget.set_pixel_size(64);
        empty_icon_widget.add_css_class("dim-label");
        let empty_title = gtk::Label::builder()
            .label(utils::text("No Devices Found"))
            .css_classes(vec!["title-3".to_string()])
            .build();
        let empty_desc = gtk::Label::builder()
            .label(utils::text("Check your network connection"))
            .css_classes(vec!["dim-label".to_string()])
            .build();
        empty_state.append(&empty_icon_widget);
        empty_state.append(&empty_title);
        empty_state.append(&empty_desc);
        stack.add_named(&empty_state, Some("empty"));
        let list_scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();
        list_scrolled.set_child(Some(&device_list));
        stack.add_named(&list_scrolled, Some("list"));
        stack.set_visible_child_name("empty");

        list_frame.set_child(Some(&stack));
        panel.append(&list_frame);
        content.append(&panel);
        scrolled.set_child(Some(&content));
        page_stack.add_named(&scrolled, Some("nearby"));
        nearby_tab.set_active(true);
        root.append(&page_stack);

        Self {
            widget: root,
            account_devices,
            page_stack,
            account_tab,
            device_list,
            devices,
            stack,
            status_label: chip,
            discovery_enabled: Cell::new(true),
            panel_summary,
            on_device_activated: Rc::new(RefCell::new(None)),
        }
    }

    pub fn show_account_devices(&self) {
        self.account_tab.set_active(true);
        self.page_stack.set_visible_child_name("account");
    }

    fn set_nearby_status(&self, value: &str) {
        if self.page_stack.visible_child_name().as_deref() == Some("nearby") {
            self.status_label.set_text(value);
        }
    }

    /// Update device list
    pub fn update_devices(&self, devices: &[DiscoveredDevice]) {
        *self.devices.borrow_mut() = devices.to_vec();
        // Clear existing
        while let Some(child) = self.device_list.first_child() {
            self.device_list.remove(&child);
        }

        let callback = self.on_device_activated.borrow().clone();
        if devices.is_empty() {
            self.set_nearby_status(utils::text(if self.discovery_enabled.get() {
                "No peers discovered"
            } else {
                "Device discovery is disabled"
            }));
            self.panel_summary.set_text(utils::text("Empty"));
            self.stack.set_visible_child_name("empty");
        } else {
            self.set_nearby_status(utils::text("Nearby peers available"));
            self.panel_summary
                .set_text(&format!("{} {}", devices.len(), utils::text("devices")));
            self.stack.set_visible_child_name("list");

            for device in devices {
                let card = DeviceCard::new(device);
                if let Some(cb) = callback.as_ref() {
                    let device_clone = device.clone();
                    let cb = cb.clone();
                    card.connect_activated(move || cb(device_clone.clone()));
                }
                self.device_list.append(&card.widget);
            }
        }
    }

    /// Set a callback to run when a device is activated.
    pub fn set_on_device_activated<F>(&self, callback: F)
    where
        F: Fn(DiscoveredDevice) + 'static,
    {
        *self.on_device_activated.borrow_mut() = Some(Rc::new(callback));
    }

    pub fn set_discovery_enabled(&self, enabled: bool) {
        self.discovery_enabled.set(enabled);
        self.set_nearby_status(utils::text(if enabled {
            "Scanning..."
        } else {
            "Device discovery is disabled"
        }));
    }

    /// Set scanning state
    pub fn set_scanning(&self, scanning: bool) {
        if scanning {
            self.set_nearby_status(utils::text("Scanning..."));
            self.panel_summary.set_text(utils::text("Scanning…"));
            if self.device_list.first_child().is_none() {
                self.stack.set_visible_child_name("empty");
            }
        } else if self.device_list.first_child().is_none() {
            self.set_nearby_status(utils::text(if self.discovery_enabled.get() {
                "No peers discovered"
            } else {
                "Device discovery is disabled"
            }));
            self.panel_summary.set_text(utils::text("Empty"));
        }
    }
}

impl Default for DevicesPage {
    fn default() -> Self {
        Self::new()
    }
}

fn matches_device_query(name: &str, query: &str) -> bool {
    name.to_lowercase().contains(query.trim())
}

#[cfg(test)]
mod tests {
    use super::matches_device_query;
    #[test]
    fn device_search_matches_names_without_changing_identity() {
        assert!(matches_device_query("MacBook Pro", "macbook"));
        assert!(matches_device_query("会议室电脑", "会议室"));
        assert!(matches_device_query("Phone", " "));
        assert!(!matches_device_query("Phone", "macbook"));
    }
}
