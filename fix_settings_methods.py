import os

settings_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/settings.rs'
with open(settings_path, 'r') as f:
    settings_rs = f.read()

dummy_methods = """
    pub fn set_sync_busy(&self, _busy: bool) {}
    pub fn set_sync_status(&self, _status: &str) {}
    pub fn refresh_account_state(&self) {}
    pub fn is_signed_in(&self) -> bool { false }
"""

impl_idx = settings_rs.rfind("impl SettingsPage {")
if impl_idx != -1:
    end_of_impl = settings_rs.find("}", settings_rs.find("Self { widget: root }"))
    if end_of_impl != -1:
        # Insert before the last brace of impl SettingsPage
        settings_rs = settings_rs[:end_of_impl] + dummy_methods + settings_rs[end_of_impl:]
        with open(settings_path, 'w') as f:
            f.write(settings_rs)

