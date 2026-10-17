import os

settings_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/settings.rs'
with open(settings_path, 'r') as f:
    settings_rs = f.read()

# Completely rewrite SettingsPage to use HStack (Box + Stack) parity
new_settings_rs = """use gtk4::prelude::*;
use gtk4::{self as gtk};
use crate::components::{build_shell_header};
use crate::utils;

pub struct SettingsPage {
    pub widget: gtk::Box,
}

impl SettingsPage {
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string()])
            .build();

        let header = build_shell_header("Settings", "Application configuration", "status-idle");
        root.append(&header.header);

        let h_stack = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(0)
            .hexpand(true)
            .vexpand(true)
            .build();

        // Left Sidebar (macOS layout parity)
        let sidebar = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .width_request(200)
            .css_classes(vec!["settings-sidebar".to_string()])
            .build();

        let sidebar_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .css_classes(vec!["navigation-sidebar".to_string()])
            .build();

        let create_nav_item = |name: &str, icon: &str| -> gtk::ListBoxRow {
            let row = gtk::ListBoxRow::builder().build();
            let box_ = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(8)
                .css_classes(vec!["settings-sidebar-item".to_string()])
                .build();
            let img = utils::image_from_icon_name(icon);
            let lbl = gtk::Label::builder().label(name).build();
            box_.append(&img);
            box_.append(&lbl);
            row.set_child(Some(&box_));
            row
        };

        let general_row = create_nav_item("General", "preferences-system-symbolic");
        let network_row = create_nav_item("Network", "network-wired-symbolic");
        let devices_row = create_nav_item("Devices", "phone-symbolic");
        let advanced_row = create_nav_item("Advanced", "applications-engineering-symbolic");

        sidebar_list.append(&general_row);
        sidebar_list.append(&network_row);
        sidebar_list.append(&devices_row);
        sidebar_list.append(&advanced_row);

        sidebar.append(&sidebar_list);

        // Right Detail Pane
        let detail_stack = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .hexpand(true)
            .vexpand(true)
            .css_classes(vec!["settings-detail-pane".to_string()])
            .build();

        // 1. General Settings
        let general_box = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(16).build();
        let lang_lbl = gtk::Label::builder().label("Language: System Default").xalign(0.0).build();
        let dark_switch = gtk::Box::builder().orientation(gtk::Orientation::Horizontal).spacing(8).build();
        let d_lbl = gtk::Label::builder().label("Dark Mode").build();
        let d_sw = gtk::Switch::builder().active(true).build();
        dark_switch.append(&d_lbl);
        dark_switch.append(&d_sw);
        general_box.append(&lang_lbl);
        general_box.append(&dark_switch);
        detail_stack.add_titled(&general_box, Some("general"), "General");

        // 2. Network Settings
        let network_box = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(16).build();
        let sync_lbl = gtk::Label::builder().label("Cloud Sync: Up to date").xalign(0.0).build();
        network_box.append(&sync_lbl);
        detail_stack.add_titled(&network_box, Some("network"), "Network");

        // 3. Devices
        let devices_box = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(16).build();
        let bt_lbl = gtk::Label::builder().label("Bluetooth: Scanning...").xalign(0.0).build();
        devices_box.append(&bt_lbl);
        detail_stack.add_titled(&devices_box, Some("devices"), "Devices");
        
        // 4. Advanced
        let advanced_box = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(16).build();
        let pqc_lbl = gtk::Label::builder().label("PQC Hybrid TLS: Enabled").xalign(0.0).build();
        advanced_box.append(&pqc_lbl);
        detail_stack.add_titled(&advanced_box, Some("advanced"), "Advanced");

        // Wiring Selection
        let stack_clone = detail_stack.clone();
        sidebar_list.connect_row_selected(move |_, row| {
            if let Some(r) = row {
                let index = r.index();
                let name = match index {
                    0 => "general",
                    1 => "network",
                    2 => "devices",
                    _ => "advanced",
                };
                stack_clone.set_visible_child_name(name);
            }
        });

        // Add to main split view
        h_stack.append(&sidebar);
        h_stack.append(&detail_stack);
        root.append(&h_stack);

        Self { widget: root }
    }
}

impl Default for SettingsPage {
    fn default() -> Self {
        Self::new()
    }
}
"""

with open(settings_path, 'w') as f:
    f.write(new_settings_rs)

