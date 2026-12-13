//! Explicit, portable preference fields. Device IDs, credentials, file paths, trust,
//! scanner policy, recording and access permissions are outside the document.
use super::{
    AppSettings, AppearanceSettings, DeveloperSettings, HudCorner, InterfacePreferences,
    MonitorChart, MonitorSettings, NetworkSettings, RemoteDesktopSettings, SamplingPrecision,
    TransferSettings, VideoResolution,
};
use serde::{Deserialize, Serialize};
use skybridge_core::remote::{EncoderPreset, HardwareEncoder, VideoCodec};

macro_rules! preference_group {
    ($name:ident, $source:ty, {$($field:ident : $ty:ty),+ $(,)?}) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct $name { $( $field: $ty ),+ }
        impl $name {
            fn capture(s: &$source) -> Self { Self { $($field: Clone::clone(&s.$field)),+ } }
            fn apply(&self, s: &mut $source) { $(s.$field.clone_from(&self.$field);)+ }
        }
    };
}
preference_group!(Discovery, NetworkSettings, {
    scan_at_start: bool,
    scan_when_hidden: bool,
    scan_interval_secs: u32,
    show_hidden_wifi: bool,
    prefer_fast_wifi: bool,
    wifi_scan_timeout_secs: u32,
    discovery_timeout_secs: u32,
    connection_timeout_secs: u32,
    custom_services: Vec<String>,
    discover_apple_tv: bool,
    show_homepod: bool,
    show_third_party_airplay: bool,
});
preference_group!(Devices, AppearanceSettings, {
    connectable_devices_only: bool,
    show_bluetooth_rssi: bool,
    sort_bluetooth_by_signal: bool,
    minimum_bluetooth_rssi: Option<i16>,
    bluetooth_weight_percent: u8,
});
preference_group!(Files, TransferSettings, {
    max_concurrent: usize,
    max_parallel_chunks: usize,
    enable_resume: bool,
    rate_limit_mib_per_sec: u32,
    notify_on_complete: bool,
});
preference_group!(Video, RemoteDesktopSettings, {
    resolution: VideoResolution,
    fullscreen_preview: bool,
    prefer_apple_encoder: bool,
    codec: VideoCodec,
    hardware_encoder: HardwareEncoder,
    preset: EncoderPreset,
    bitrate_mbps: u32,
    framerate: u32,
    quality: u8,
    low_latency: bool,
    tune_screen: bool,
    show_cursor: bool,
    display_compression_percent: Option<u8>,
    bandwidth_limit_mbps: u32,
    adaptive_bitrate: bool,
    adaptive_bandwidth: bool,
    trackpad_gestures: bool,
    mouse_sensitivity_tenths: u8,
});
preference_group!(Pointer, RemoteDesktopSettings, {
    scroll_sensitivity_tenths: u8,
    mouse_acceleration: bool,
    context_menu: bool,
    double_click_interval_ms: u16,
});
preference_group!(Monitor, MonitorSettings, {
    realtime: bool,
    show_trends: bool,
    history_days: u32,
    max_points: u32,
    optimize_memory: bool,
    chart: MonitorChart,
    interval_seconds: u32,
    show_cpu: bool,
    show_memory: bool,
    show_network: bool,
    show_temperature: bool,
    show_disk: bool,
    show_fan: bool,
    temperature_alerts: bool,
    throttle_alerts: bool,
    fan_alerts: bool,
    disk_threshold: u32,
    fan_threshold: u32,
    alerts: bool,
    notify: bool,
    sound: bool,
    precision: SamplingPrecision,
    cpu_threshold: u32,
    memory_threshold: u32,
    temperature_threshold: u32,
});
preference_group!(Performance, DeveloperSettings, {
    live_metrics: bool,
    show_hud: bool,
    hud_fps: bool,
    hud_memory: bool,
    hud_corner: HudCorner,
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Format {
    #[serde(rename = "skybridge-desktop-v1")]
    Desktop,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DesktopDocument {
    format: Format,
    appearance: InterfacePreferences,
    discovery: Discovery,
    devices: Devices,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    peer_signal: Option<super::PeerSignalPreferences>,
    files: Files,
    chunk_size_kib: u32,
    video: Video,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_frame_interval: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pointer: Option<Pointer>,
    monitor: Monitor,
    performance: Performance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    background_performance: Option<super::PerformanceMode>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum Document {
    Desktop(Box<DesktopDocument>),
    Interface(InterfacePreferences),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PortablePreferences(Document);
impl From<InterfacePreferences> for PortablePreferences {
    fn from(value: InterfacePreferences) -> Self {
        Self(Document::Interface(value))
    }
}
impl PortablePreferences {
    pub fn capture(s: &AppSettings) -> Self {
        Self(Document::Desktop(Box::new(DesktopDocument {
            format: Format::Desktop,
            appearance: InterfacePreferences::from_appearance(&s.appearance),
            discovery: Discovery::capture(&s.network),
            devices: Devices::capture(&s.appearance),
            peer_signal: Some(s.appearance.peer_signal),
            files: Files::capture(&s.transfer),
            chunk_size_kib: (s.transfer.chunk_size_bytes() / 1024) as u32,
            video: Video::capture(&s.remote_desktop),
            key_frame_interval: Some(s.remote_desktop.key_frame_interval),
            pointer: Some(Pointer::capture(&s.remote_desktop)),
            monitor: Monitor::capture(&s.monitoring),
            performance: Performance::capture(&s.developer),
            background_performance: Some(s.appearance.performance_mode),
        })))
    }
    pub fn apply(&self, target: &mut AppSettings) -> Result<(), String> {
        let mut next = target.clone();
        match &self.0 {
            Document::Interface(legacy) => legacy.apply(&mut next.appearance),
            Document::Desktop(doc) => {
                doc.appearance.apply(&mut next.appearance);
                doc.devices.apply(&mut next.appearance);
                if let Some(signal) = doc.peer_signal {
                    next.appearance.peer_signal = signal;
                }
                doc.discovery.apply(&mut next.network);
                doc.files.apply(&mut next.transfer);
                next.transfer.set_chunk_size_kib(doc.chunk_size_kib)?;
                doc.video.apply(&mut next.remote_desktop);
                if let Some(k) = doc.key_frame_interval {
                    next.remote_desktop.key_frame_interval = k;
                }
                if let Some(pointer) = &doc.pointer {
                    pointer.apply(&mut next.remote_desktop);
                }
                doc.monitor.apply(&mut next.monitoring);
                doc.performance.apply(&mut next.developer);
                if let Some(mode) = doc.background_performance {
                    next.appearance.performance_mode = mode;
                }
            }
        }
        next.validate().map_err(|e| e.to_string())?;
        *target = next;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_export_has_a_scene_rate_without_enabling_diagnostics() {
        use crate::PerformanceMode;
        let mut source = AppSettings::default();
        source.appearance.performance_mode = PerformanceMode::Extreme;
        source.developer.verbose_logging = true;
        let mut json = serde_json::to_value(PortablePreferences::capture(&source)).unwrap();
        let mut local = AppSettings::default();
        let imported: PortablePreferences = serde_json::from_value(json.clone()).unwrap();
        imported.apply(&mut local).unwrap();
        assert_eq!(local.appearance.performance_mode, PerformanceMode::Extreme);
        assert!(!local.developer.verbose_logging);
        json.as_object_mut()
            .unwrap()
            .remove("background_performance")
            .unwrap();
        local.appearance.performance_mode = PerformanceMode::PowerSaving;
        let legacy: PortablePreferences = serde_json::from_value(json.clone()).unwrap();
        legacy.apply(&mut local).unwrap();
        assert_eq!(
            local.appearance.performance_mode,
            PerformanceMode::PowerSaving
        );
        json["background_performance"] = "unsupported".into();
        assert!(serde_json::from_value::<PortablePreferences>(json).is_err());
    }
    #[test]
    fn desktop_pointer_settings_roundtrip_preserves_legacy_choices_and_local_permissions() {
        let mut source = AppSettings::default();
        source.remote_desktop.mouse_sensitivity_tenths = 50;
        source.remote_desktop.scroll_sensitivity_tenths = 1;
        source.remote_desktop.context_menu = false;
        source.remote_desktop.mouse_acceleration = false;
        source.remote_desktop.double_click_interval_ms = 350;
        source.remote_desktop.allow_control = true;
        let mut json = serde_json::to_value(PortablePreferences::capture(&source)).unwrap();
        let mut local = AppSettings::default();
        let imported: PortablePreferences = serde_json::from_value(json.clone()).unwrap();
        imported.apply(&mut local).unwrap();
        let saved = &local.remote_desktop;
        assert_eq!(
            (
                saved.mouse_sensitivity_tenths,
                saved.scroll_sensitivity_tenths,
                saved.double_click_interval_ms
            ),
            (50, 1, 350)
        );
        assert!(!saved.allow_control && !saved.context_menu && !saved.mouse_acceleration);
        json["pointer"]["double_click_interval_ms"] = 199.into();
        let invalid: PortablePreferences = serde_json::from_value(json.clone()).unwrap();
        let original = serde_json::to_value(&local).unwrap();
        assert!(invalid.apply(&mut local).is_err());
        assert_eq!(original, serde_json::to_value(&local).unwrap());
        json.as_object_mut().unwrap().remove("pointer").unwrap();
        local.remote_desktop.scroll_sensitivity_tenths = 25;
        let legacy: PortablePreferences = serde_json::from_value(json).unwrap();
        legacy.apply(&mut local).unwrap();
        assert_eq!(local.remote_desktop.scroll_sensitivity_tenths, 25);
    }

    #[test]
    fn portable_groups_roundtrip_without_credentials_permissions_scan_or_trust_policy() {
        let mut source = AppSettings::default();
        source.monitoring.max_points = 127;
        source.transfer.set_chunk_size_kib(128).unwrap();
        source.remote_desktop.mouse_sensitivity_tenths = 17;
        source.remote_desktop.key_frame_interval = 150;
        let exported = serde_json::to_value(PortablePreferences::capture(&source)).unwrap();
        let mut target = AppSettings::default();
        target.security.allow_classic_only = false;
        target.security.require_verification = true;
        target.network.webrtc_turn_password = "local-only-test-marker".into();
        target.transfer.scan_files = true;
        let mut expected = target.clone();
        expected.monitoring.max_points = 127;
        expected.transfer.set_chunk_size_kib(128).unwrap();
        expected.remote_desktop.mouse_sensitivity_tenths = 17;
        expected.remote_desktop.key_frame_interval = 150;
        let ro = serde_json::to_string(&PortablePreferences::capture(&target)).unwrap();
        assert!(!ro.contains("local-only-test-marker"));
        serde_json::from_value::<PortablePreferences>(exported.clone())
            .unwrap()
            .apply(&mut target)
            .unwrap();
        assert_eq!(
            serde_json::to_value(&target).unwrap(),
            serde_json::to_value(&expected).unwrap()
        );
        for (group, field) in [
            ("files", "scan_files"),
            ("video", "allow_control"),
            ("discovery", "webrtc_signaling_url"),
            ("monitor", "security"),
        ] {
            let mut altered = exported.clone();
            altered[group][field] = serde_json::json!(false);
            assert!(serde_json::from_value::<PortablePreferences>(altered).is_err());
        }
        let original = serde_json::to_value(&target).unwrap();
        let mut invalid = exported;
        invalid["video"]["framerate"] = serde_json::json!(901);
        let parsed = serde_json::from_value::<PortablePreferences>(invalid).unwrap();
        assert!(parsed.apply(&mut target).is_err());
        assert_eq!(original, serde_json::to_value(&target).unwrap());
    }
}
