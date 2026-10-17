import os

usb_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/usb.rs'
with open(usb_path, 'r') as f:
    usb_rs = f.read()

import re
# Remove the unused `label` method since we are rendering the custom badge directly now.
label_pattern = r'impl UsbDeviceKind \{\n    fn label\(self\) -> \&\'static str \{\n        match self \{\n            Self::AppleTrusted => "Attached",\n            Self::Android => "Ready",\n            Self::Storage => "Secure",\n            Self::Accessory => "Review",\n        \}\n    \}\n\}\n'

usb_rs = re.sub(label_pattern, '', usb_rs)

with open(usb_path, 'w') as f:
    f.write(usb_rs)

