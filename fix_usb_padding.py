import os

usb_path = '/Users/bill/Desktop/SkyBridge Compass Ubuntu/skybridge-ui/src/pages/usb.rs'
with open(usb_path, 'r') as f:
    usb_rs = f.read()

# Replace GTK 4 padding functions with margin functions
usb_rs = usb_rs.replace('.padding_top(20)', '.margin_top(20)')
usb_rs = usb_rs.replace('.padding_bottom(20)', '.margin_bottom(20)')
usb_rs = usb_rs.replace('.padding_start(20)', '.margin_start(20)')
usb_rs = usb_rs.replace('.padding_end(20)', '.margin_end(20)')

with open(usb_path, 'w') as f:
    f.write(usb_rs)

