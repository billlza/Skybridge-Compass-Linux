import os
import re

file_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/dashboard.rs'

with open(file_path, 'r') as f:
    content = f.read()

# 1. Remove WebRTC callbacks from imports
content = re.sub(r'type WebRtcHostCallback = Rc<dyn Fn\(\)>;\n', '', content)
content = re.sub(r'type WebRtcJoinCallback = Rc<dyn Fn\(String\)>;\n', '', content)
content = re.sub(r'type SharedWebRtcHostCallback = Rc<RefCell<Option<WebRtcHostCallback>>>;\n', '', content)
content = re.sub(r'type SharedWebRtcJoinCallback = Rc<RefCell<Option<WebRtcJoinCallback>>>;\n', '', content)

# 2. Update struct DashboardPage fields
struct_pattern = r'    /// Active sessions by connection ID\n    active_sessions: Rc<RefCell<HashMap<String, SessionInfo>>>,\n    /// Device connect callback\n    on_device_connect: SharedDeviceConnectCallback,\n    /// Cross-network host callback \(generate code / start offerer\)\n    on_webrtc_host: SharedWebRtcHostCallback,\n    /// Cross-network join callback \(code\)\n    on_webrtc_join: SharedWebRtcJoinCallback,\n    /// Cross-network connection code label\n    cross_network_code: gtk::Label,\n    /// Cross-network peer mapping label\n    cross_network_peer_hint: gtk::Label,\n    /// Cross-network signaling / room status label\n    cross_network_room_status: gtk::Label,'
new_struct_fields = '''    /// Active sessions by connection ID
    active_sessions: Rc<RefCell<HashMap<String, SessionInfo>>>,
    /// Device connect callback
    on_device_connect: SharedDeviceConnectCallback,'''
content = re.sub(struct_pattern, new_struct_fields, content)

# 3. Update DashboardPage::new() variables
new_vars_pattern = r'        let on_device_connect: SharedDeviceConnectCallback = Rc::new\(RefCell::new\(None\)\);\n        let on_webrtc_host: SharedWebRtcHostCallback = Rc::new\(RefCell::new\(None\)\);\n        let on_webrtc_join: SharedWebRtcJoinCallback = Rc::new\(RefCell::new\(None\)\);'
new_vars_replacement = '''        let on_device_connect: SharedDeviceConnectCallback = Rc::new(RefCell::new(None));'''
content = re.sub(new_vars_pattern, new_vars_replacement, content)

# 4. Replace cross_panel usage in new()
cross_panel_pattern = r'        // Cross-network \(WebRTC\) panel\n        let \(\n            cross_panel,\n            cross_code_label,\n            cross_peer_hint,\n            cross_room_status,\n            join_entry,\n            host_btn,\n            join_btn,\n        \) = Self::create_cross_network_panel\(\);\n        \{\n            let cb = on_webrtc_host\.clone\(\);\n            host_btn\.connect_clicked\(move \|_\| \{\n                if let Some\(cb\) = cb\.borrow\(\)\.as_ref\(\) \{\n                    cb\(\);\n                \}\n            \}\);\n        \}\n        \{\n            let cb = on_webrtc_join\.clone\(\);\n            let entry = join_entry\.clone\(\);\n            join_btn\.connect_clicked\(move \|_\| \{\n                let code = entry\.text\(\)\.to_string\(\);\n                if let Some\(cb\) = cb\.borrow\(\)\.as_ref\(\) \{\n                    cb\(code\);\n                \}\n            \}\);\n        \}\n        dashboard\.bottom_left_slot\.append\(&cross_panel\);'
quick_actions_replacement = '''        // Quick Actions Panel
        let quick_actions_panel = Self::create_quick_actions_panel();
        dashboard.bottom_left_slot.append(&quick_actions_panel);'''
content = re.sub(cross_panel_pattern, quick_actions_replacement, content)

# 5. Replace overview_panel usage in new()
overview_pattern = r'        let overview_panel = Self::create_overview_panel\(\);\n        dashboard\.bottom_right_slot\.append\(&overview_panel\);'
system_info_replacement = '''        let system_info_panel = Self::create_system_info_panel();
        dashboard.bottom_right_slot.append(&system_info_panel);'''
content = re.sub(overview_pattern, system_info_replacement, content)

# 6. Update struct instantiation in new()
instantiation_pattern = r'            on_webrtc_host,\n            on_webrtc_join,\n            cross_network_code: cross_code_label,\n            cross_network_peer_hint: cross_peer_hint,\n            cross_network_room_status: cross_room_status,'
instantiation_replacement = ''
content = re.sub(instantiation_pattern, instantiation_replacement, content)

# 7. Add Quick Actions and System Info methods, remove WebRTC and Overview methods
# We will do this by finding 'fn create_cross_network_panel' and replacing it and overview panel.
# We will use string splitting to replace the methods cleanly.

def replace_block(text, start_str, end_str, new_str):
    start_idx = text.find(start_str)
    if start_idx == -1: return text
    end_idx = text.find(end_str, start_idx)
    if end_idx == -1: return text
    return text[:start_idx] + new_str + text[end_idx:]

new_methods = '''    fn create_quick_actions_panel() -> gtk::Box {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .css_classes(vec![
                "panel".to_string(),
                "dashboard-quick-actions-panel".to_string(),
            ])
            .build();

        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();

        let header_icon = utils::image_from_icon_name("view-app-grid-symbolic");
        let header_title = gtk::Label::builder()
            .label("Quick Actions")
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        header.append(&header_icon);
        header.append(&header_title);
        panel.append(&header);

        let grid = gtk::Grid::builder()
            .column_spacing(12)
            .row_spacing(12)
            .row_homogeneous(true)
            .column_homogeneous(true)
            .hexpand(true)
            .build();

        let scan_btn = gtk::Button::builder()
            .label("Scan Devices")
            .icon_name("system-search-symbolic")
            .css_classes(vec!["quick-action-button".to_string(), "action-blue".to_string()])
            .build();
        
        let transfer_btn = gtk::Button::builder()
            .label("File Transfer")
            .icon_name("folder-symbolic")
            .css_classes(vec!["quick-action-button".to_string(), "action-orange".to_string()])
            .build();

        let monitor_btn = gtk::Button::builder()
            .label("System Monitor")
            .icon_name("utilities-system-monitor-symbolic")
            .css_classes(vec!["quick-action-button".to_string(), "action-green".to_string()])
            .build();

        let settings_btn = gtk::Button::builder()
            .label("Settings")
            .icon_name("preferences-system-symbolic")
            .css_classes(vec!["quick-action-button".to_string(), "action-gray".to_string()])
            .build();

        grid.attach(&scan_btn, 0, 0, 1, 1);
        grid.attach(&transfer_btn, 1, 0, 1, 1);
        grid.attach(&monitor_btn, 0, 1, 1, 1);
        grid.attach(&settings_btn, 1, 1, 1, 1);

        panel.append(&grid);

        panel
    }

    fn create_system_info_panel() -> gtk::Box {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .css_classes(vec![
                "panel".to_string(),
                "dashboard-system-info-panel".to_string(),
            ])
            .build();

        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let header_icon = utils::image_from_icon_name("cpu-symbolic");
        let header_title = gtk::Label::builder()
            .label("System Performance")
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        header.append(&header_icon);
        header.append(&header_title);
        panel.append(&header);

        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .build();

        let arch_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let arch_info = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        let arch_label = gtk::Label::builder()
            .label("Processor Architecture")
            .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
            .xalign(0.0)
            .build();
        let arch_val = gtk::Label::builder()
            .label(std::env::consts::ARCH)
            .css_classes(vec!["title-3".to_string(), "status-excellent".to_string()])
            .xalign(0.0)
            .build();
        arch_info.append(&arch_label);
        arch_info.append(&arch_val);

        let opt_info = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(4)
            .halign(gtk::Align::End)
            .hexpand(true)
            .build();
        let opt_icon = gtk::Image::from_icon_name("weather-storm-symbolic");
        opt_icon.add_css_class("status-warning");
        let opt_label = gtk::Label::builder()
            .label("Optimization Enabled")
            .css_classes(vec!["caption".to_string(), "status-warning".to_string()])
            .build();
        opt_info.append(&opt_icon);
        opt_info.append(&opt_label);

        arch_row.append(&arch_info);
        arch_row.append(&opt_info);
        content.append(&arch_row);

        let cores_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(20)
            .build();
        
        let cores_count = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        let p_core = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        let p_core_label = gtk::Label::builder()
            .label("Total Cores")
            .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
            .xalign(0.0)
            .build();
        let p_core_val = gtk::Label::builder()
            .label(&cores_count.to_string())
            .css_classes(vec!["title-3".to_string(), "action-blue".to_string()])
            .xalign(0.0)
            .build();
        p_core.append(&p_core_label);
        p_core.append(&p_core_val);
        cores_row.append(&p_core);

        content.append(&cores_row);

        let opt_check_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(4)
            .build();
        let opt_check_icon = gtk::Image::from_icon_name("emblem-ok-symbolic");
        opt_check_icon.add_css_class("status-excellent");
        let opt_check_label = gtk::Label::builder()
            .label("Multi-core optimization enabled")
            .css_classes(vec!["caption".to_string(), "dim-label".to_string()])
            .build();
        opt_check_row.append(&opt_check_icon);
        opt_check_row.append(&opt_check_label);
        content.append(&opt_check_row);

        panel.append(&content);
        panel
    }'''

content = replace_block(content, "    fn create_cross_network_panel() ->", "    /// Create a status card widget", new_methods + "\n\n")
content = replace_block(content, "    fn create_overview_panel() -> gtk::Box {", "    /// Update statistics display", "")

# Remove the unused methods at the end
content = replace_block(content, "    /// Set a callback for hosting a cross-network session.", "    pub fn set_ambient_snapshot", "")

with open(file_path, 'w') as out:
    out.write(content)

