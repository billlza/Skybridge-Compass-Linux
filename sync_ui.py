import os
import re

css_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/utils/style.css'
dash_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/dashboard.rs'
shell_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/components/shell.rs'

with open(css_path, 'r') as f:
    css = f.read()

# Add Liquid Glass styles to CSS
liquid_glass_css = """
/* Liquid Glass Parity */
.liquid-glass-card {
    background-color: rgba(255, 255, 255, 0.04);
    background-image: linear-gradient(135deg, rgba(255, 255, 255, 0.08) 0%, rgba(255, 255, 255, 0.01) 100%);
    border: 1px solid rgba(255, 255, 255, 0.12);
    border-radius: 20px;
    box-shadow: 0 4px 12px rgba(0, 0, 0, 0.08);
    padding: 18px 20px;
}
.liquid-glass-weather-icon-bg {
    background-image: radial-gradient(circle, rgba(100, 180, 255, 0.3) 0%, rgba(100, 180, 255, 0) 70%);
    border-radius: 999px;
}
.weather-temp {
    font-size: 40px;
    font-weight: 200;
    color: #ffffff;
}
.weather-location {
    font-size: 16px;
    font-weight: 700;
    color: #ffffff;
}
.weather-condition {
    font-size: 14px;
    font-weight: 500;
    color: rgba(255, 255, 255, 0.9);
}
.weather-metric-val {
    font-size: 12px;
    font-weight: 700;
    color: #ffffff;
}
.weather-metric-lbl {
    font-size: 10px;
    color: rgba(255, 255, 255, 0.6);
}
.divider-subtle {
    min-height: 1px;
    background-color: rgba(255, 255, 255, 0.1);
    margin: 8px 0;
}
"""
if "liquid-glass-card" not in css:
    css += liquid_glass_css
    with open(css_path, 'w') as f:
        f.write(css)

# Update dashboard.rs ambient panel to perfectly match WeatherDashboardCard
with open(dash_path, 'r') as f:
    dash = f.read()

def replace_block(text, start_str, end_str, new_str):
    start_idx = text.find(start_str)
    if start_idx == -1: return text
    end_idx = text.find(end_str, start_idx)
    if end_idx == -1: return text
    return text[:start_idx] + new_str + text[end_idx:]

weather_panel_rust = """    fn create_ambient_panel() -> (
        gtk::Box,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
        gtk::Label,
    ) {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(20)
            .hexpand(true)
            .css_classes(vec!["liquid-glass-card".to_string()])
            .build();

        // Left side: Icon and Temp
        let left_col = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .valign(gtk::Align::Center)
            .width_request(110)
            .build();

        let icon_box = gtk::Box::builder()
            .width_request(80)
            .height_request(80)
            .halign(gtk::Align::Center)
            .css_classes(vec!["liquid-glass-weather-icon-bg".to_string()])
            .build();
        let weather_icon = utils::image_from_icon_name("weather-clear-symbolic");
        weather_icon.set_pixel_size(44);
        weather_icon.set_valign(gtk::Align::Center);
        weather_icon.set_halign(gtk::Align::Center);
        icon_box.append(&weather_icon);

        let temperature = gtk::Label::builder()
            .label("24°")
            .css_classes(vec!["weather-temp".to_string()])
            .build();
        
        left_col.append(&icon_box);
        left_col.append(&temperature);
        panel.append(&left_col);

        // Right side: Details
        let right_col = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .hexpand(true)
            .build();

        let loc_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(6)
            .build();
        let loc_icon = gtk::Image::from_icon_name("find-location-symbolic");
        loc_icon.add_css_class("status-good");
        let location = gtk::Label::builder()
            .label("SkyBridge Ambient")
            .css_classes(vec!["weather-location".to_string()])
            .build();
        let refresh_btn = gtk::Button::builder()
            .icon_name("view-refresh-symbolic")
            .css_classes(vec!["flat".to_string(), "circular".to_string()])
            .halign(gtk::Align::End)
            .hexpand(true)
            .build();
        loc_row.append(&loc_icon);
        loc_row.append(&location);
        loc_row.append(&refresh_btn);
        right_col.append(&loc_row);

        let condition = gtk::Label::builder()
            .label("Ready for trusted discovery")
            .css_classes(vec!["weather-condition".to_string()])
            .xalign(0.0)
            .build();
        right_col.append(&condition);

        let divider = gtk::Box::builder()
            .css_classes(vec!["divider-subtle".to_string()])
            .build();
        right_col.append(&divider);

        let metrics_grid = gtk::Grid::builder()
            .column_spacing(10)
            .row_spacing(10)
            .column_homogeneous(true)
            .build();

        let build_metric = |icon_name: &str, label: &str, val: &str, color_class: &str, row: i32, col: i32| -> gtk::Label {
            let m_box = gtk::Box::builder().orientation(gtk::Orientation::Horizontal).spacing(6).build();
            let m_icon = gtk::Image::from_icon_name(icon_name);
            m_icon.add_css_class(color_class);
            let m_vbox = gtk::Box::builder().orientation(gtk::Orientation::Vertical).spacing(2).build();
            let m_lbl = gtk::Label::builder().label(label).css_classes(vec!["weather-metric-lbl".to_string()]).xalign(0.0).build();
            let m_val = gtk::Label::builder().label(val).css_classes(vec!["weather-metric-val".to_string()]).xalign(0.0).build();
            m_vbox.append(&m_lbl);
            m_vbox.append(&m_val);
            m_box.append(&m_icon);
            m_box.append(&m_vbox);
            metrics_grid.attach(&m_box, col, row, 1, 1);
            m_val
        };

        let humidity = build_metric("weather-showers-scattered-symbolic", "Humidity", "45%", "status-good", 0, 0);
        let wind = build_metric("weather-wind-symbolic", "Wind Speed", "12km/h", "status-excellent", 0, 1);
        let visibility = build_metric("eye-not-looking-symbolic", "Visibility", "10km", "status-good", 1, 0);
        let aqi = build_metric("face-smile-symbolic", "AQI", "32", "status-excellent", 1, 1);
        right_col.append(&metrics_grid);

        let footer_row = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(16)
            .build();
        let source_lbl = gtk::Label::builder()
            .label("Local Sensors")
            .css_classes(vec!["weather-metric-lbl".to_string()])
            .build();
        let updated = gtk::Label::builder()
            .label("Just now")
            .css_classes(vec!["weather-metric-lbl".to_string()])
            .halign(gtk::Align::End)
            .hexpand(true)
            .build();
        footer_row.append(&source_lbl);
        footer_row.append(&updated);
        right_col.append(&footer_row);

        panel.append(&right_col);

        (
            panel,
            location,
            condition,
            temperature,
            humidity,
            visibility,
            wind,
            updated,
        )
    }"""

dash = replace_block(dash, "    fn create_ambient_panel() -> (", "    fn create_status_card(", weather_panel_rust + "\n\n")

# Update Discovery Panel layout to match macOS
discovery_panel_rust = """    fn create_discovery_panel() -> (gtk::Box, gtk::ListBox, gtk::Label) {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .hexpand(true)
            .css_classes(vec!["panel".to_string()])
            .build();

        let header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();

        let header_icon = utils::image_from_icon_name("system-search-symbolic");
        let header_title = gtk::Label::builder()
            .label("Device Discovery")
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        header.append(&header_icon);
        header.append(&header_title);

        let header_status = gtk::Label::builder()
            .label("Scanning…")
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .build();
        header.append(&header_status);
        panel.append(&header);

        let controls_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .build();

        let toolbar = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();

        let compat_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(4)
            .build();
        let compat_switch = gtk::Switch::builder().active(true).valign(gtk::Align::Center).build();
        let compat_label = gtk::Label::builder().label("Compatibility").css_classes(vec!["caption".to_string()]).build();
        compat_box.append(&compat_switch);
        compat_box.append(&compat_label);
        toolbar.append(&compat_box);

        let ext_btn = gtk::Button::builder()
            .label("Extended Search")
            .css_classes(vec!["flat".to_string(), "caption".to_string(), "baseline-prompt-button".to_string()])
            .build();
        toolbar.append(&ext_btn);

        let man_btn = gtk::Button::builder()
            .label("Manual Connect")
            .css_classes(vec!["flat".to_string(), "caption".to_string(), "baseline-prompt-button".to_string()])
            .build();
        toolbar.append(&man_btn);

        let search_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .css_classes(vec!["baseline-field".to_string()])
            .hexpand(true)
            .build();
        let search_icon = gtk::Image::from_icon_name("edit-find-symbolic");
        search_icon.add_css_class("baseline-field-icon");
        let search_entry = gtk::Entry::builder()
            .placeholder_text("Search devices...")
            .hexpand(true)
            .has_frame(false)
            .build();
        search_box.append(&search_icon);
        search_box.append(&search_entry);
        toolbar.append(&search_box);

        let refresh_btn = gtk::Button::builder()
            .icon_name("view-refresh-symbolic")
            .css_classes(vec!["flat".to_string(), "circular".to_string()])
            .build();
        toolbar.append(&refresh_btn);

        controls_box.append(&toolbar);
        panel.append(&controls_box);

        let list_frame = gtk::Frame::builder()
            .css_classes(vec!["panel-content".to_string(), "discovery-panel-content".to_string()])
            .vexpand(true)
            .build();

        let device_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(vec!["boxed-list".to_string()])
            .build();

        let empty_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .valign(gtk::Align::Center)
            .halign(gtk::Align::Center)
            .vexpand(true)
            .build();
        let empty_icon = utils::image_from_icon_name("system-search-symbolic");
        empty_icon.set_pixel_size(64);
        empty_icon.add_css_class("dim-label");
        let empty_label = gtk::Label::builder().label("No Devices Found").css_classes(vec!["title-3".to_string(), "empty-state-title".to_string()]).build();
        let empty_subtitle = gtk::Label::builder().label("Check your network connection").css_classes(vec!["dim-label".to_string(), "empty-state-subtitle".to_string()]).build();
        empty_box.append(&empty_icon);
        empty_box.append(&empty_label);
        empty_box.append(&empty_subtitle);
        device_list.set_placeholder(Some(&empty_box));
        list_frame.set_child(Some(&device_list));
        panel.append(&list_frame);

        let status = gtk::Label::builder()
            .label("Scanning…")
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .xalign(0.0)
            .build();
        header_status.bind_property("label", &status, "label").sync_create().build();

        (panel, device_list, status)
    }"""

dash = replace_block(dash, "    fn create_discovery_panel() -> (gtk::Box, gtk::ListBox, gtk::Label) {", "    /// Create remote sessions panel", discovery_panel_rust + "\n\n")

with open(dash_path, 'w') as f:
    f.write(dash)

