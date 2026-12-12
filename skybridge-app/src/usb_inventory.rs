//! Read-only Linux USB inventory. No pairing or MFi claims are inferred from a VID.
use skybridge_ui::pages::{UsbDeviceSummary, UsbFunctionClasses};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};

const MAX_ENTRIES: usize = 2048;
const MAX_ATTRIBUTE_BYTES: u64 = 4096;

fn attribute(path: &Path) -> io::Result<String> {
    let mut value = String::new();
    fs::File::open(path)?
        .take(MAX_ATTRIBUTE_BYTES + 1)
        .read_to_string(&mut value)?;
    if value.len() > MAX_ATTRIBUTE_BYTES as usize || value.trim().chars().any(char::is_control) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid USB attribute",
        ));
    }
    Ok(value.trim().to_owned())
}

fn optional_attribute(path: &Path) -> io::Result<Option<String>> {
    match attribute(path) {
        Ok(value) if value.is_empty() => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn hex_id(path: &Path) -> io::Result<u16> {
    let value = attribute(path)?;
    if value.len() != 4 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid USB identifier",
        ));
    }
    u16::from_str_radix(&value, 16)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn function_classes(path: &Path, port: &str) -> io::Result<Option<UsbFunctionClasses>> {
    let Some(number) = optional_attribute(&path.join("bNumInterfaces"))? else {
        return Ok(None);
    };
    let expected = number
        .parse::<u8>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut classes = UsbFunctionClasses::default();
    let mut observed = 0;
    for (i, item) in fs::read_dir(path)?.enumerate() {
        if i >= MAX_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "USB interface directory exceeds entry limit",
            ));
        }
        let item = item?;
        let name = item.file_name();
        if !name
            .to_str()
            .and_then(|s| s.strip_prefix(port))
            .is_some_and(|s| s.starts_with(':'))
        {
            continue;
        }
        let mut fields = [0u8; 3];
        for (field, value) in [
            "bInterfaceClass",
            "bInterfaceSubClass",
            "bInterfaceProtocol",
        ]
        .iter()
        .zip(&mut fields)
        {
            let Some(raw) = optional_attribute(&item.path().join(field))? else {
                return Ok(None);
            };
            if raw.len() != 2 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid USB interface descriptor",
                ));
            }
            *value = u8::from_str_radix(&raw, 16)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
        classes.imaging |= fields == [0x06, 0x01, 0x01];
        classes.adb |= fields == [0xff, 0x42, 0x01];
        classes.mass_storage |= fields[0] == 0x08;
        observed += 1;
    }
    Ok((observed == usize::from(expected)).then_some(classes))
}

fn device(path: &Path, port: String) -> io::Result<UsbDeviceSummary> {
    let vendor_id = hex_id(&path.join("idVendor"))?;
    let product_id = hex_id(&path.join("idProduct"))?;
    let name = optional_attribute(&path.join("product"))?
        .unwrap_or_else(|| format!("USB {vendor_id:04x}:{product_id:04x}"));
    let manufacturer = optional_attribute(&path.join("manufacturer"))?;
    let speed_mbps = optional_attribute(&path.join("speed"))?
        .map(|value| {
            value
                .parse::<f64>()
                .ok()
                .filter(|v| v.is_finite() && *v > 0.0)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid USB link speed"))
        })
        .transpose()?;
    let functions = function_classes(path, &port)?;
    // A device may be unplugged between attribute reads. Recheck its required identity.
    if hex_id(&path.join("idVendor"))? != vendor_id
        || hex_id(&path.join("idProduct"))? != product_id
    {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "USB device changed during enumeration",
        ));
    }
    Ok(UsbDeviceSummary {
        name,
        manufacturer,
        vendor_id,
        product_id,
        port,
        speed_mbps,
        functions,
    })
}

pub(crate) fn scan(root: &Path) -> io::Result<Vec<UsbDeviceSummary>> {
    let mut devices = Vec::new();
    for (count, entry) in fs::read_dir(root)?.enumerate() {
        if count >= MAX_ENTRIES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "USB inventory exceeds entry limit",
            ));
        }
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid USB port name"))?;
        // usbN represents a host root hub; entries with ':' are interfaces of a device.
        if name.starts_with("usb") || name.contains(':') {
            continue;
        }
        if name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'-' || b == b'.')
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid USB port name",
            ));
        }
        match device(&entry.path(), name.to_owned()) {
            Ok(device) => devices.push(device),
            // Hot unplug is a normal enumeration race. Other failures remain visible.
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
    }
    devices.sort_by(|a, b| a.port.cmp(&b.port));
    Ok(devices)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_real_attributes_without_inventing_trust_or_optional_metadata() {
        let root = std::env::temp_dir().join(format!("skybridge-usb-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&root).unwrap();
        let result = std::panic::catch_unwind(|| {
            for name in ["usb1", "1-2:1.0", "1-2", "1-3"] {
                fs::create_dir(root.join(name)).unwrap();
            }
            let device = root.join("1-2");
            fs::write(device.join("idVendor"), "05ac\n").unwrap();
            fs::write(device.join("idProduct"), "1234\n").unwrap();
            fs::write(device.join("speed"), "480\n").unwrap();
            let devices = scan(&root).unwrap();
            assert_eq!(devices.len(), 1); // Interfaces, root hubs, and removed devices are excluded.
            assert_eq!(devices[0].name, "USB 05ac:1234");
            assert_eq!(devices[0].manufacturer, None);
            assert_eq!(devices[0].speed_mbps, Some(480.0));
            assert!(devices[0].functions.is_none());
            fs::write(device.join("bNumInterfaces"), "2").unwrap();
            for (number, values) in [["ff", "42", "01"], ["08", "06", "50"]].iter().enumerate() {
                let dir = device.join(format!("{}:1.{number}", devices[0].port));
                fs::create_dir(&dir).unwrap();
                for (field, value) in [
                    "bInterfaceClass",
                    "bInterfaceSubClass",
                    "bInterfaceProtocol",
                ]
                .iter()
                .zip(values)
                {
                    fs::write(dir.join(field), value).unwrap();
                }
            }
            assert_eq!(
                scan(&root).unwrap()[0].functions,
                Some(UsbFunctionClasses {
                    adb: true,
                    imaging: false,
                    mass_storage: true
                })
            );
            fs::write(device.join("bNumInterfaces"), "3").unwrap();
            assert!(scan(&root).unwrap()[0].functions.is_none());
            fs::write(device.join("product"), "Actual device\n").unwrap();
            assert_eq!(scan(&root).unwrap()[0].name, "Actual device");
            fs::write(device.join("speed"), "NaN").unwrap();
            assert_eq!(scan(&root).unwrap_err().kind(), io::ErrorKind::InvalidData);
            fs::write(device.join("speed"), "480").unwrap();
            fs::write(device.join("product"), vec![b'x'; 4097]).unwrap();
            assert_eq!(scan(&root).unwrap_err().kind(), io::ErrorKind::InvalidData);
        });
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(scan(&root).unwrap_err().kind(), io::ErrorKind::NotFound);
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }
}
