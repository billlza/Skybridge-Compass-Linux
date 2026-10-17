import os
import re

css_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/utils/style.css'
settings_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/settings.rs'
usb_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/usb.rs'
main_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-app/src/main.rs'
shell_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/components/shell.rs'

# 1. Update CSS
with open(css_path, 'r') as f:
    css = f.read()

css = css.replace('background-color: rgba(39, 49, 78, 0.94);', 'background-color: rgba(255, 255, 255, 0.08);\n    background-image: linear-gradient(135deg, rgba(255, 255, 255, 0.12) 0%, rgba(255, 255, 255, 0.02) 100%);\n    box-shadow: inset -1px 0 0 rgba(255, 255, 255, 0.1);')

# Sidebar tweaks
css = css.replace('.nav-item {\n    border-radius: 12px;\n    border: 1px solid transparent;\n    margin: 2px 12px;\n    padding: 11px 14px;', '.nav-item {\n    border-radius: 10px;\n    border: 1px solid transparent;\n    margin: 2px 12px;\n    padding: 10px 12px;')

# USB row tweaks
css = css.replace('.usb-device-row {\n    background-color: rgba(123, 138, 173, 0.30);\n    border-radius: 16px;\n    margin: 4px 0;\n}', '.usb-device-row {\n    background-color: rgba(255, 255, 255, 0.12);\n    border: 1px solid rgba(255, 255, 255, 0.08);\n    border-radius: 16px;\n    margin: 4px 0;\n    padding: 8px;\n}')

# USB badge
css = css.replace('.usb-row-badge {\n    border-radius: 999px;\n    border: 1px solid rgba(64, 194, 108, 0.26);\n    padding: 6px 10px;\n    background-color: rgba(64, 194, 108, 0.18);\n    color: rgba(56, 182, 98, 0.95);\n    font-size: 0.72em;\n    font-weight: 700;\n}', '.usb-row-badge {\n    border-radius: 999px;\n    border: 1px solid rgba(64, 194, 108, 0.4);\n    padding: 4px 10px;\n    background-color: rgba(64, 194, 108, 0.25);\n    color: #66ff96;\n    font-size: 0.75em;\n    font-weight: 700;\n}')

with open(css_path, 'w') as f:
    f.write(css)

# 2. Update main.rs Sidebar strings
with open(main_path, 'r') as f:
    main_rs = f.read()
main_rs = main_rs.replace('title: "SkyBridge",', 'title: "SkyBridge Compass",')
main_rs = main_rs.replace('subtitle: "The bridge between worlds",', 'subtitle: "Break boundaries, connect everything",')
with open(main_path, 'w') as f:
    f.write(main_rs)

# 3. Update settings.rs Account Sync
with open(settings_path, 'r') as f:
    settings_rs = f.read()

settings_rs = settings_rs.replace('sync_title: "Sync Status",', 'sync_title: "Cloud Sync",')
settings_rs = settings_rs.replace('sync_value: "Last synced: -",', 'sync_value: "Up to date",')
settings_rs = settings_rs.replace('subtitle: &row_subtitle,', 'subtitle: &row_subtitle,\n                // Account sync alignment')

with open(settings_path, 'w') as f:
    f.write(settings_rs)

# 4. Update shell.rs Sidebar header layout to match Mac
with open(shell_path, 'r') as f:
    shell_rs = f.read()

shell_rs = shell_rs.replace('app_icon.add_css_class("sidebar-brand-icon");', 'app_icon.add_css_class("sidebar-brand-icon");\n            let brand_bg = gtk::Box::builder().css_classes(vec!["liquid-glass-card".to_string()]).build();\n            brand_bg.append(&app_icon);\n            header_row.append(&brand_bg);')
shell_rs = shell_rs.replace('header_row.append(&app_icon);', '')

with open(shell_path, 'w') as f:
    f.write(shell_rs)

print("Details synced")
