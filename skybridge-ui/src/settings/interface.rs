//! Portable UI preferences contain no device identity, authorization or network state.
use super::{AppearanceMode, AppearanceSettings, InterfaceLanguage};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Format {
    #[serde(rename = "skybridge-interface-v1")]
    V1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyPreferences {
    format: Format,
    language: InterfaceLanguage,
    mode: AppearanceMode,
    system_notifications: bool,
    show_device_details: bool,
    show_connection_stats: bool,
    animations: bool,
    glass: bool,
}

impl LegacyPreferences {
    pub fn from_appearance(a: &AppearanceSettings) -> Self {
        Self {
            format: Format::V1,
            language: a.language,
            mode: a.mode,
            system_notifications: a.system_notifications,
            show_device_details: a.show_device_details,
            show_connection_stats: a.show_connection_stats,
            animations: a.animations,
            glass: a.glass,
        }
    }
    pub fn apply(&self, a: &mut AppearanceSettings) {
        a.language = self.language;
        a.mode = self.mode;
        a.system_notifications = self.system_notifications;
        a.show_device_details = self.show_device_details;
        a.show_connection_stats = self.show_connection_stats;
        a.animations = self.animations;
        a.glass = self.glass;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum CurrentFormat {
    #[serde(rename = "skybridge-interface-v2")]
    V2,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DisplayPreferences {
    compact_mode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accent: Option<[u8; 3]>,
    top_bar_location: bool,
    top_bar_speed: bool,
    top_bar_latency: bool,
    hide_offline_devices: bool,
    show_device_icons: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CurrentDocument {
    format: CurrentFormat,
    interface: LegacyPreferences,
    display: DisplayPreferences,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum Document {
    Current(CurrentDocument),
    Legacy(LegacyPreferences),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct InterfacePreferences(Document);

impl InterfacePreferences {
    pub fn from_appearance(a: &AppearanceSettings) -> Self {
        Self(Document::Current(CurrentDocument {
            format: CurrentFormat::V2,
            interface: LegacyPreferences::from_appearance(a),
            display: DisplayPreferences {
                compact_mode: a.compact_mode,
                accent: a.accent,
                top_bar_location: a.top_bar_location,
                top_bar_speed: a.top_bar_speed,
                top_bar_latency: a.top_bar_latency,
                hide_offline_devices: a.hide_offline_devices,
                show_device_icons: a.show_device_icons,
            },
        }))
    }

    pub fn apply(&self, a: &mut AppearanceSettings) {
        match &self.0 {
            Document::Legacy(legacy) => legacy.apply(a),
            Document::Current(doc) => {
                doc.interface.apply(a);
                a.compact_mode = doc.display.compact_mode;
                a.accent = doc.display.accent;
                a.top_bar_location = doc.display.top_bar_location;
                a.top_bar_speed = doc.display.top_bar_speed;
                a.top_bar_latency = doc.display.top_bar_latency;
                a.hide_offline_devices = doc.display.hide_offline_devices;
                a.show_device_icons = doc.display.show_device_icons;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::AppSettings;
    #[test]
    fn portable_preferences_roundtrip_only_the_listed_interface_fields() {
        let mut base = AppSettings::default();
        base.appearance.background_image = Some("/private/workspace/wallpaper".into());
        base.appearance.realtime_weather = true;
        base.device.name = "local host".into();
        let old = serde_json::to_value(&base).unwrap();
        let mut current = base.appearance.clone();
        current.mode = AppearanceMode::Dark;
        current.glass = false;
        current.compact_mode = true;
        current.top_bar_speed = false;
        let data = serde_json::to_value(InterfacePreferences::from_appearance(&current)).unwrap();
        assert_eq!(data.as_object().unwrap().len(), 3);
        assert_eq!(data["format"], "skybridge-interface-v2");
        assert_eq!(data["interface"].as_object().unwrap().len(), 8);
        assert_eq!(data["display"].as_object().unwrap().len(), 6);
        assert!(data["interface"].get("background_image").is_none());
        assert!(data["display"].get("background_image").is_none());
        let mut legacy_recipient = AppearanceSettings::default();
        serde_json::from_value::<InterfacePreferences>(data["interface"].clone())
            .unwrap()
            .apply(&mut legacy_recipient);
        assert!(!legacy_recipient.glass);
        assert!(!legacy_recipient.compact_mode && legacy_recipient.top_bar_speed);
        for field in ["interface", "display"] {
            let mut tampered = data.clone();
            tampered[field]["security"] = serde_json::json!({"allow_classic":true});
            assert!(serde_json::from_value::<InterfacePreferences>(tampered).is_err());
        }
        assert!(data.get("background_image").is_none());
        serde_json::from_value::<InterfacePreferences>(data.clone())
            .unwrap()
            .apply(&mut base.appearance);
        assert_eq!(base.appearance, current);
        let mut expected = old;
        expected["appearance"] = serde_json::to_value(&current).unwrap();
        assert_eq!(serde_json::to_value(&base).unwrap(), expected);
        let mut unknown = data.clone();
        unknown["security"] = serde_json::json!({"allow_classic":true});
        assert!(serde_json::from_value::<InterfacePreferences>(unknown).is_err());
        let mut invalid = data;
        invalid["format"] = serde_json::json!("future");
        assert!(serde_json::from_value::<InterfacePreferences>(invalid).is_err());
    }
}
