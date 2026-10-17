import os

settings_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/settings.rs'
with open(settings_path, 'r') as f:
    settings_rs = f.read()

# Fix the syntax error: we accidentally inserted methods inside the struct initialization `Self { widget: root }`
settings_rs = settings_rs.replace("""        Self { widget: root 
    pub fn set_sync_busy(&self, _busy: bool) {}
    pub fn set_sync_status(&self, _status: &str) {}
    pub fn refresh_account_state(&self) {}
    pub fn is_signed_in(&self) -> bool { false }
}""", """        Self { widget: root }
    }

    pub fn set_sync_busy(&self, _busy: bool) {}
    pub fn set_sync_status(&self, _status: &str) {}
    pub fn refresh_account_state(&self) {}
    pub fn is_signed_in(&self) -> bool { false }
""")

with open(settings_path, 'w') as f:
    f.write(settings_rs)

