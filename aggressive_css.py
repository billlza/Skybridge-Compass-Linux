import os

css_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/utils/style.css'
with open(css_path, 'r') as f:
    css = f.read()

# Aggressive macOS CSS overrides
mac_css = """
/* AGGRESSIVE MAC OS PARITY OVERRIDES */

/* Base font to match Apple ecosystem */
* {
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro", "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}

/* Sidebar Branding matching macOS */
.sidebar-brand-title {
    font-size: 14px;
    font-weight: 700;
    letter-spacing: -0.2px;
}
.sidebar-brand-subtitle {
    font-size: 11px;
    font-weight: 400;
    color: rgba(255, 255, 255, 0.5);
}

/* Nav items pixel perfect matching macOS SwiftUI */
.nav-item {
    border-radius: 6px !important;
    margin: 2px 8px !important;
    padding: 6px 12px !important;
}

/* .ultraThinMaterial Parity */
.ultra-thin-material {
    background-color: rgba(255, 255, 255, 0.05) !important;
    background-image: linear-gradient(135deg, rgba(255, 255, 255, 0.08) 0%, rgba(255, 255, 255, 0.01) 100%) !important;
    border: 1px solid rgba(255, 255, 255, 0.12) !important;
    border-radius: 18px !important;
    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.12) !important;
}

/* Settings Page Absolute Parity */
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

/* USB Device Card absolute parity */
.device-card-row {
    background-color: rgba(255, 255, 255, 0.04);
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 12px;
    padding: 16px;
    margin-bottom: 12px;
}
.device-card-title {
    font-size: 15px;
    font-weight: 600;
}
.device-card-subtitle {
    font-size: 13px;
    color: rgba(255, 255, 255, 0.6);
}
.device-card-badge {
    border-radius: 999px;
    padding: 4px 8px;
    font-size: 10px;
    font-weight: 600;
}
.badge-green {
    background-color: rgba(52, 199, 89, 0.1);
    color: #34c759;
}
"""

if "AGGRESSIVE MAC OS PARITY" not in css:
    css += mac_css
    with open(css_path, 'w') as f:
        f.write(css)

