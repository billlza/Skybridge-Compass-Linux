import os

settings_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/settings.rs'
with open(settings_path, 'r') as f:
    settings_rs = f.read()

# Aggressive rewrite of the Right Detail Pane to use .ultraThinMaterial exact parity
# Find the stack creation and modify it
import re

stack_pattern = r'        // Right Detail Pane\n        let detail_stack = gtk::Stack::builder\(\)\n            \.transition_type\(gtk::StackTransitionType::Crossfade\)\n            \.hexpand\(true\)\n            \.vexpand\(true\)\n            \.css_classes\(vec\!\["settings-detail-pane"\.to_string\(\)\]\)\n            \.build\(\);'
new_stack = """        // Right Detail Pane
        let detail_stack = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .hexpand(true)
            .vexpand(true)
            .css_classes(vec!["ultra-thin-material".to_string()])
            .margin_top(16)
            .margin_bottom(16)
            .margin_end(16)
            .build();"""

settings_rs = re.sub(stack_pattern, new_stack, settings_rs)

with open(settings_path, 'w') as f:
    f.write(settings_rs)

