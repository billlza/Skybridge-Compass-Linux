//! Physical keyboard contract shared by Linux and Apple peers.
//!
//! Values are USB HID Keyboard/Keypad page 0x07 usages, never native keycodes.
//! The receiving desktop retains its keyboard layout. Consumer/system controls,
//! reserved usages and keys without a shared platform mapping are not admitted.

use serde::{Deserialize, Serialize};

/// Explicitly negotiated wire namespace for physical keyboard events.
pub const KEYBOARD_NAMESPACE: &str = "usb-hid-keyboard-v1";

/// One admitted physical key. Deserialization validates before any OS effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct HidKey(u16);

/// A reserved or unsupported usage cannot be interpreted as a native keycode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unsupported HID keyboard usage {0:#06x}")]
pub struct UnsupportedHidKey(pub u16);

impl TryFrom<u16> for HidKey {
    type Error = UnsupportedHidKey;

    fn try_from(usage: u16) -> Result<Self, Self::Error> {
        if MAPPINGS.iter().any(|mapping| mapping.hid == usage) {
            Ok(Self(usage))
        } else {
            Err(UnsupportedHidKey(usage))
        }
    }
}

impl From<HidKey> for u16 {
    fn from(key: HidKey) -> Self {
        key.0
    }
}

impl HidKey {
    fn mapping(self) -> &'static Mapping {
        MAPPINGS
            .iter()
            .find(|mapping| mapping.hid == self.0)
            .expect("HidKey is constructed only through the validated mapping")
    }

    /// USB HID Keyboard/Keypad page usage.
    pub fn usage(self) -> u16 {
        self.0
    }

    /// Linux evdev code required by the RemoteDesktop portal.
    pub fn evdev_code(self) -> u16 {
        self.mapping().evdev
    }

    /// Physical XKB key name. The X server resolves its actual keycode.
    pub fn xkb_name(self) -> [u8; 4] {
        self.mapping().xkb
    }

    /// Apple virtual keycode from HIToolbox Events.h, for contract verification.
    pub fn mac_virtual_key(self) -> u16 {
        self.mapping().mac
    }

    /// Resolve an Apple virtual key only if the same physical key has an
    /// admitted cross-platform HID mapping. Native codes are never forwarded.
    pub fn from_mac_virtual_key(code: u16) -> Option<Self> {
        MAPPINGS.iter().find(|m| m.mac == code).map(|m| Self(m.hid))
    }

    /// Resolve an observed XKB physical key name, without guessing a keycode base.
    pub fn from_xkb_name(name: [u8; 4]) -> Option<Self> {
        MAPPINGS
            .iter()
            .find(|mapping| mapping.xkb == name)
            .map(|mapping| Self(mapping.hid))
    }

    /// Resolve a Linux kernel evdev keycode.
    pub fn from_evdev(code: u16) -> Option<Self> {
        MAPPINGS
            .iter()
            .find(|mapping| mapping.evdev == code)
            .map(|mapping| Self(mapping.hid))
    }
}

struct Mapping {
    hid: u16,
    evdev: u16,
    xkb: [u8; 4],
    mac: u16,
}

macro_rules! key {
    ($hid:expr, $evdev:expr, $xkb:expr, $mac:expr) => {
        Mapping {
            hid: $hid,
            evdev: $evdev,
            xkb: *$xkb,
            mac: $mac,
        }
    };
}

// USB-IF HID Usage Tables 1.7, page 0x07; Linux input-event-codes.h /
// xkeyboard-config keycodes/evdev; Apple HIToolbox Events.h.
const MAPPINGS: &[Mapping] = &[
    key!(0x04, 30, b"AC01", 0),
    key!(0x05, 48, b"AB05", 11),
    key!(0x06, 46, b"AB03", 8),
    key!(0x07, 32, b"AC03", 2),
    key!(0x08, 18, b"AD03", 14),
    key!(0x09, 33, b"AC04", 3),
    key!(0x0a, 34, b"AC05", 5),
    key!(0x0b, 35, b"AC06", 4),
    key!(0x0c, 23, b"AD08", 34),
    key!(0x0d, 36, b"AC07", 38),
    key!(0x0e, 37, b"AC08", 40),
    key!(0x0f, 38, b"AC09", 37),
    key!(0x10, 50, b"AB07", 46),
    key!(0x11, 49, b"AB06", 45),
    key!(0x12, 24, b"AD09", 31),
    key!(0x13, 25, b"AD10", 35),
    key!(0x14, 16, b"AD01", 12),
    key!(0x15, 19, b"AD04", 15),
    key!(0x16, 31, b"AC02", 1),
    key!(0x17, 20, b"AD05", 17),
    key!(0x18, 22, b"AD07", 32),
    key!(0x19, 47, b"AB04", 9),
    key!(0x1a, 17, b"AD02", 13),
    key!(0x1b, 45, b"AB02", 7),
    key!(0x1c, 21, b"AD06", 16),
    key!(0x1d, 44, b"AB01", 6),
    key!(0x1e, 2, b"AE01", 18),
    key!(0x1f, 3, b"AE02", 19),
    key!(0x20, 4, b"AE03", 20),
    key!(0x21, 5, b"AE04", 21),
    key!(0x22, 6, b"AE05", 23),
    key!(0x23, 7, b"AE06", 22),
    key!(0x24, 8, b"AE07", 26),
    key!(0x25, 9, b"AE08", 28),
    key!(0x26, 10, b"AE09", 25),
    key!(0x27, 11, b"AE10", 29),
    key!(0x28, 28, b"RTRN", 36),
    key!(0x29, 1, b"ESC\0", 53),
    key!(0x2a, 14, b"BKSP", 51),
    key!(0x2b, 15, b"TAB\0", 48),
    key!(0x2c, 57, b"SPCE", 49),
    key!(0x2d, 12, b"AE11", 27),
    key!(0x2e, 13, b"AE12", 24),
    key!(0x2f, 26, b"AD11", 33),
    key!(0x30, 27, b"AD12", 30),
    key!(0x31, 43, b"BKSL", 42),
    key!(0x33, 39, b"AC10", 41),
    key!(0x34, 40, b"AC11", 39),
    key!(0x35, 41, b"TLDE", 50),
    key!(0x36, 51, b"AB08", 43),
    key!(0x37, 52, b"AB09", 47),
    key!(0x38, 53, b"AB10", 44),
    key!(0x39, 58, b"CAPS", 57),
    key!(0x3a, 59, b"FK01", 122),
    key!(0x3b, 60, b"FK02", 120),
    key!(0x3c, 61, b"FK03", 99),
    key!(0x3d, 62, b"FK04", 118),
    key!(0x3e, 63, b"FK05", 96),
    key!(0x3f, 64, b"FK06", 97),
    key!(0x40, 65, b"FK07", 98),
    key!(0x41, 66, b"FK08", 100),
    key!(0x42, 67, b"FK09", 101),
    key!(0x43, 68, b"FK10", 109),
    key!(0x44, 87, b"FK11", 103),
    key!(0x45, 88, b"FK12", 111),
    key!(0x49, 110, b"INS\0", 114),
    key!(0x4a, 102, b"HOME", 115),
    key!(0x4b, 104, b"PGUP", 116),
    key!(0x4c, 111, b"DELE", 117),
    key!(0x4d, 107, b"END\0", 119),
    key!(0x4e, 109, b"PGDN", 121),
    key!(0x4f, 106, b"RGHT", 124),
    key!(0x50, 105, b"LEFT", 123),
    key!(0x51, 108, b"DOWN", 125),
    key!(0x52, 103, b"UP\0\0", 126),
    key!(0x53, 69, b"NMLK", 71),
    key!(0x54, 98, b"KPDV", 75),
    key!(0x55, 55, b"KPMU", 67),
    key!(0x56, 74, b"KPSU", 78),
    key!(0x57, 78, b"KPAD", 69),
    key!(0x58, 96, b"KPEN", 76),
    key!(0x59, 79, b"KP1\0", 83),
    key!(0x5a, 80, b"KP2\0", 84),
    key!(0x5b, 81, b"KP3\0", 85),
    key!(0x5c, 75, b"KP4\0", 86),
    key!(0x5d, 76, b"KP5\0", 87),
    key!(0x5e, 77, b"KP6\0", 88),
    key!(0x5f, 71, b"KP7\0", 89),
    key!(0x60, 72, b"KP8\0", 91),
    key!(0x61, 73, b"KP9\0", 92),
    key!(0x62, 82, b"KP0\0", 82),
    key!(0x63, 83, b"KPDL", 65),
    key!(0x64, 86, b"LSGT", 10),
    key!(0x65, 127, b"COMP", 110),
    key!(0x67, 117, b"KPEQ", 81),
    key!(0x68, 183, b"FK13", 105),
    key!(0x69, 184, b"FK14", 107),
    key!(0x6a, 185, b"FK15", 113),
    key!(0x6b, 186, b"FK16", 106),
    key!(0x6c, 187, b"FK17", 64),
    key!(0x6d, 188, b"FK18", 79),
    key!(0x6e, 189, b"FK19", 80),
    key!(0x6f, 190, b"FK20", 90),
    key!(0xe0, 29, b"LCTL", 59),
    key!(0xe1, 42, b"LFSH", 56),
    key!(0xe2, 56, b"LALT", 58),
    key!(0xe3, 125, b"LWIN", 55),
    key!(0xe4, 97, b"RCTL", 62),
    key!(0xe5, 54, b"RTSH", 60),
    key!(0xe6, 100, b"RALT", 61),
    key!(0xe7, 126, b"RWIN", 54),
];

/// Resolve a GDK hardware keycode through the actual XKB physical key names on
/// X11. Wayland GDK reports evdev+8, as defined by its wl_keyboard adapter.
#[cfg(target_os = "linux")]
pub fn from_gdk_hardware_code(code: u32) -> Result<HidKey, String> {
    use super::capture::DisplayServer;
    if DisplayServer::detect() == DisplayServer::Wayland {
        return code
            .checked_sub(8)
            .and_then(|code| u16::try_from(code).ok())
            .and_then(HidKey::from_evdev)
            .ok_or_else(|| "unsupported Wayland physical key".into());
    }
    use x11rb::{
        connection::Connection,
        protocol::xkb::{self, ConnectionExt},
    };
    let (connection, _) = x11rb::connect(None).map_err(|e| e.to_string())?;
    let supported = connection
        .xkb_use_extension(1, 0)
        .map_err(|e| e.to_string())?
        .reply()
        .map_err(|e| e.to_string())?;
    if !supported.supported {
        return Err("XKB extension is unavailable".into());
    }
    let names = connection
        .xkb_get_names(u16::from(xkb::ID::USE_CORE_KBD), xkb::NameDetail::KEY_NAMES)
        .map_err(|e| e.to_string())?
        .reply()
        .map_err(|e| e.to_string())?;
    let values = names
        .value_list
        .key_names
        .ok_or("XKB physical names are unavailable")?;
    if values.len() != usize::from(names.n_keys) {
        return Err("inconsistent XKB physical names".into());
    }
    let setup = connection.setup();
    if code < u32::from(setup.min_keycode) || code > u32::from(setup.max_keycode) {
        return Err("GDK keycode is outside the active XKB map".into());
    }
    let index = code
        .checked_sub(u32::from(names.first_key))
        .ok_or("unmapped GDK keycode")? as usize;
    values
        .get(index)
        .and_then(|name| HidKey::from_xkb_name(name.name))
        .ok_or_else(|| "unsupported XKB physical key".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn native_codes_are_not_wire_usages() {
        let a = HidKey::try_from(4).unwrap();
        assert_eq!(a.mac_virtual_key(), 0);
        assert_eq!(a.evdev_code(), 30);
        assert_eq!(a.xkb_name(), *b"AC01");
        assert_eq!(HidKey::try_from(0xe3).unwrap().evdev_code(), 125);
        assert_eq!(HidKey::try_from(0xe0).unwrap().evdev_code(), 29);
    }

    #[test]
    fn reserved_and_system_controls_never_become_native_keys() {
        for usage in [0, 1, 2, 3, 0x32, 0x46, 0x47, 0x48, 0x66, 0x70, u16::MAX] {
            assert!(HidKey::try_from(usage).is_err());
            assert!(serde_json::from_str::<HidKey>(&usage.to_string()).is_err());
        }
    }

    #[test]
    fn no_two_wire_keys_share_one_pressed_native_key() {
        let mut usages = HashSet::new();
        let mut evdev = HashSet::new();
        let mut xkb = HashSet::new();
        let mut mac = HashSet::new();
        for mapping in MAPPINGS {
            assert!(usages.insert(mapping.hid));
            assert!(evdev.insert(mapping.evdev));
            assert!(xkb.insert(mapping.xkb));
            assert!(mac.insert(mapping.mac));
            let key = HidKey::try_from(mapping.hid).unwrap();
            assert_eq!(HidKey::from_evdev(mapping.evdev), Some(key));
            assert_eq!(HidKey::from_mac_virtual_key(mapping.mac), Some(key));
            assert_eq!(HidKey::from_xkb_name(mapping.xkb), Some(key));
        }
    }
}
