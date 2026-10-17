import os
import re

def rewrite_empty_state(file_path):
    with open(file_path, 'r') as f:
        content = f.read()

    # Replace adw::StatusPage with custom gtk::Box
    adw_pattern = r'        let empty_state = adw::StatusPage::builder\(\)\n            \.icon_name\(.*?empty_icon.*?\)\n            \.title\("(.*?)"\)\n            \.description\("(.*?)"\)\n            \.build\(\);'
    
    def custom_empty(match):
        title = match.group(1)
        desc = match.group(2)
        return f"""        let empty_state = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .valign(gtk::Align::Center)
            .halign(gtk::Align::Center)
            .vexpand(true)
            .build();
        let empty_icon_widget = gtk::Image::from_icon_name(&empty_icon);
        empty_icon_widget.set_pixel_size(64);
        empty_icon_widget.add_css_class("dim-label");
        let empty_title = gtk::Label::builder().label("{title}").css_classes(vec!["title-3".to_string()]).build();
        let empty_desc = gtk::Label::builder().label("{desc}").css_classes(vec!["dim-label".to_string()]).build();
        empty_state.append(&empty_icon_widget);
        empty_state.append(&empty_title);
        empty_state.append(&empty_desc);"""

    content = re.sub(adw_pattern, custom_empty, content, flags=re.DOTALL)
    
    # Specific fix for transfers.rs which doesn't use the empty_icon variable directly but a string
    adw_pattern_transfers = r'        let empty_state = adw::StatusPage::builder\(\)\n            \.icon_name\("(.*?)"\)\n            \.title\("(.*?)"\)\n            \.description\("(.*?)"\)\n            \.build\(\);'
    def custom_empty_transfers(match):
        icon = match.group(1)
        title = match.group(2)
        desc = match.group(3)
        return f"""        let empty_state = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .valign(gtk::Align::Center)
            .halign(gtk::Align::Center)
            .vexpand(true)
            .build();
        let empty_icon_widget = gtk::Image::from_icon_name("{icon}");
        empty_icon_widget.set_pixel_size(64);
        empty_icon_widget.add_css_class("dim-label");
        let empty_title = gtk::Label::builder().label("{title}").css_classes(vec!["title-3".to_string()]).build();
        let empty_desc = gtk::Label::builder().label("{desc}").css_classes(vec!["dim-label".to_string()]).build();
        empty_state.append(&empty_icon_widget);
        empty_state.append(&empty_title);
        empty_state.append(&empty_desc);"""

    content = re.sub(adw_pattern_transfers, custom_empty_transfers, content, flags=re.DOTALL)

    # Add .ultra-thin-material to panels
    content = content.replace('"feature-panel".to_string(),', '"ultra-thin-material".to_string(), "feature-panel".to_string(),')
    
    with open(file_path, 'w') as f:
        f.write(content)

# Apply to devices and transfers
rewrite_empty_state('/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/devices.rs')
rewrite_empty_state('/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/transfers.rs')

# Apply to monitor and remote
def rewrite_material(file_path):
    with open(file_path, 'r') as f:
        content = f.read()
    content = content.replace('"feature-panel".to_string(),', '"ultra-thin-material".to_string(), "feature-panel".to_string(),')
    # For cards, add ultra-thin-material and remove standard card background if needed.
    content = content.replace('"card".to_string(),', '"ultra-thin-material".to_string(), "card".to_string(),')
    with open(file_path, 'w') as f:
        f.write(content)

rewrite_material('/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/monitor.rs')
rewrite_material('/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/remote.rs')

# Apply to login
def rewrite_login(file_path):
    with open(file_path, 'r') as f:
        content = f.read()
    content = content.replace('"login-box".to_string()', '"login-box".to_string(), "ultra-thin-material".to_string()')
    with open(file_path, 'w') as f:
        f.write(content)

rewrite_login('/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/login.rs')

