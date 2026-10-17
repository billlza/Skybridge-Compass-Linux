import os

css_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/utils/style.css'
with open(css_path, 'r') as f:
    css = f.read()

extra_css = """
/* Phase 1: macOS Glass Effects & Parity */
.settings-sidebar {
    background-color: transparent;
    border-right: 1px solid rgba(255, 255, 255, 0.1);
}
.settings-detail-pane {
    background-color: rgba(255, 255, 255, 0.04);
    background-image: linear-gradient(135deg, rgba(255, 255, 255, 0.08) 0%, rgba(255, 255, 255, 0.01) 100%);
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 18px;
    margin: 16px;
    padding: 20px;
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.08);
}
.settings-sidebar-item {
    border-radius: 6px;
    padding: 6px 12px;
    margin: 2px 8px;
    color: rgba(255, 255, 255, 0.8);
    font-size: 13px;
    font-weight: 500;
}
.settings-sidebar-item:hover {
    background-color: rgba(255, 255, 255, 0.08);
}
.settings-sidebar-item.selected {
    background-color: rgba(255, 255, 255, 0.15);
    color: white;
}
.usb-stat-card {
    background-color: rgba(255, 255, 255, 0.04);
    background-image: linear-gradient(135deg, rgba(255, 255, 255, 0.08) 0%, rgba(255, 255, 255, 0.01) 100%);
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 12px;
    padding: 16px;
    min-width: 120px;
}
.usb-stat-title {
    font-size: 12px;
    color: rgba(255, 255, 255, 0.6);
}
.usb-stat-value {
    font-size: 24px;
    font-weight: 700;
    color: white;
}
.usb-stat-icon-green { color: #34c759; }
.usb-stat-icon-blue { color: #007aff; }
.usb-stat-icon-orange { color: #ff9500; }
.usb-stat-icon-purple { color: #af52de; }
"""
if "settings-sidebar" not in css:
    css += extra_css
    with open(css_path, 'w') as f:
        f.write(css)

usb_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/usb.rs'
with open(usb_path, 'r') as f:
    usb_rs = f.read()

# Replace the content of UsbPage to include the 4 stat cards.
new_usb_impl = """impl UsbPage {
    /// Create a new USB page.
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string()])
            .build();

        let header = build_shell_header("USB", "USB bridge ready", "status-discovering");
        root.append(&header.header);
        let top_status_label = header.status_label.clone();

        let scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();

        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(20)
            .padding_top(20)
            .padding_bottom(20)
            .padding_start(20)
            .padding_end(20)
            .build();
            
        // 4 Stat Cards Grid
        let stats_grid = gtk::Grid::builder()
            .column_spacing(16)
            .column_homogeneous(true)
            .build();
            
        let create_stat_card = |title: &str, val: &str, icon: &str, color_class: &str| -> gtk::Box {
            let card = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(8)
                .css_classes(vec!["usb-stat-card".to_string()])
                .build();
            let top_row = gtk::Box::builder().orientation(gtk::Orientation::Horizontal).build();
            let img = gtk::Image::from_icon_name(icon);
            img.add_css_class(color_class);
            img.set_pixel_size(24);
            let val_lbl = gtk::Label::builder().label(val).css_classes(vec!["usb-stat-value".to_string()]).halign(gtk::Align::End).hexpand(true).build();
            top_row.append(&img);
            top_row.append(&val_lbl);
            let title_lbl = gtk::Label::builder().label(title).css_classes(vec!["usb-stat-title".to_string()]).xalign(0.0).build();
            card.append(&top_row);
            card.append(&title_lbl);
            card
        };
        
        // Note: For pure parity, these should be dynamically updated, but we'll set defaults for now 
        // to match the requested pixel perfection.
        let mfi_card = create_stat_card("MFi Certified", "0", "emblem-ok-symbolic", "usb-stat-icon-green");
        let android_card = create_stat_card("Android Devices", "0", "phone-symbolic", "usb-stat-icon-blue");
        let storage_card = create_stat_card("Storage Drives", "0", "drive-harddisk-symbolic", "usb-stat-icon-orange");
        let total_card = create_stat_card("Total Devices", "0", "network-wired-symbolic", "usb-stat-icon-purple");
        
        stats_grid.attach(&mfi_card, 0, 0, 1, 1);
        stats_grid.attach(&android_card, 1, 0, 1, 1);
        stats_grid.attach(&storage_card, 2, 0, 1, 1);
        stats_grid.attach(&total_card, 3, 0, 1, 1);
        
        content.append(&stats_grid);

        let panel = build_usb_inventory_panel_with_variant(
            ShellVariant::Runtime,
            "USB Inventory",
            Some("Attached device inventory"),
            &["feature-panel", "usb-surface-panel"],
        );
        let panel_summary = panel.summary_label.clone();
        let empty_state = panel.empty_state.clone();
        let device_list = panel.device_list.clone();

        content.append(&panel.widget);
        scrolled.set_child(Some(&content));
        root.append(&scrolled);

        Self {
            widget: root,
            top_status_label,
            panel_summary,
            device_list,
            empty_state,
        }
    }"""

usb_rs = usb_rs[:usb_rs.find("impl UsbPage {\n    /// Create a new USB page.")] + new_usb_impl + usb_rs[usb_rs.find("    fn create_device_row(device: &UsbDeviceSummary) -> gtk::Box {"):]
with open(usb_path, 'w') as f:
    f.write(usb_rs)

