import os

dash_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/dashboard.rs'
with open(dash_path, 'r') as f:
    content = f.read()

missing_methods = """    fn create_quick_actions_panel() -> gtk::Box {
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

        let content_box = gtk::Box::builder()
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
        content_box.append(&arch_row);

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

        content_box.append(&cores_row);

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
        content_box.append(&opt_check_row);

        panel.append(&content_box);
        panel
    }
"""

if "create_quick_actions_panel" not in content:
    # Find the last brace of the impl DashboardPage
    last_impl_brace = content.rfind("}")
    
    # We need to find the specific impl block. 
    # Let's just insert before the very last `}` in the file since Default impl is the last thing.
    # Wait, the end of the file is:
    # impl Default for DashboardPage {
    #     fn default() -> Self {
    #         Self::new()
    #     }
    # }
    
    # Find `impl Default for DashboardPage`
    impl_default_idx = content.rfind("impl Default for DashboardPage")
    if impl_default_idx != -1:
        # Insert right before impl Default
        content = content[:impl_default_idx] + missing_methods + "\n" + content[impl_default_idx:]
    else:
        # Just append before the last brace of impl DashboardPage
        impl_idx = content.rfind("impl DashboardPage")
        impl_end = content.find("}", content.rfind("fn "))
        # Safer string replace:
        pass
    
    with open(dash_path, 'w') as f:
        f.write(content)

