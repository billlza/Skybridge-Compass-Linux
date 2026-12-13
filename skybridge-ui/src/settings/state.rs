//! Settings State
//!
//! Application settings with persistence support.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

use skybridge_core::DEFAULT_TCP_PORT;
use skybridge_core::crypto::suite::CryptoSuiteId;
use skybridge_core::discovery::DeviceCapability;
use skybridge_core::media::AudioMode;
use skybridge_core::p2p::{
    ConnectionSecurityPolicy, ConnectionTrustPolicy, CryptoTier, HandshakePolicy,
    LocalCryptoSuitePolicy, LocalIdentityStore, PqcSuitePreference,
};
use skybridge_core::remote::{EncoderPreset, HardwareEncoder, VideoCodec};
use skybridge_core::transfer::{CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES, CompressionStrategy};

static SETTINGS_TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
const MAX_SETTINGS_FILE_BYTES: u64 = 1024 * 1024;
const MIN_ZSTD_LEVEL: i32 = 1;
const MAX_ZSTD_LEVEL: i32 = 22;
const MAX_CONCURRENT_TRANSFERS: usize = 8;
const MAX_PARALLEL_CHUNKS_PER_TRANSFER: usize = 8;
const MAX_TRANSFER_WORK_ITEMS: usize = MAX_CONCURRENT_TRANSFERS * MAX_PARALLEL_CHUNKS_PER_TRANSFER;
const MAX_REMOTE_BITRATE_MBPS: u32 = 100;
const MAX_REMOTE_FRAMERATE: u32 = 120;

#[derive(Clone, Copy)]
enum MissingSettingsPolicy {
    UseDefaults,
    ReturnError,
}

#[derive(Clone, Copy)]
enum SettingsFormat {
    Json,
    Toml,
}

/// Application settings
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppSettings {
    /// Appearance and shell presentation settings.
    #[serde(default)]
    pub appearance: AppearanceSettings,
    /// Host monitor presentation and alert policy.
    #[serde(default)]
    pub monitoring: super::MonitorSettings,
    /// Device settings
    pub device: DeviceSettings,
    /// Transfer settings
    pub transfer: TransferSettings,
    /// Remote desktop settings
    pub remote_desktop: RemoteDesktopSettings,
    /// Security settings
    pub security: SecuritySettings,
    /// Network settings
    pub network: NetworkSettings,
    /// Deployment profile and production hardening toggles
    #[serde(default)]
    pub deployment: DeploymentSettings,
    /// Developer settings
    #[serde(default)]
    pub developer: DeveloperSettings,
}

/// Persisted appearance mode.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppearanceMode {
    #[default]
    System,
    Light,
    Dark,
}

impl AppearanceMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }
}

/// Backgrounds exposed by the desktop palette.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WallpaperTheme {
    #[default]
    StarryNight,
    DeepSpace,
    Aurora,
    Classic,
    Custom,
}
impl WallpaperTheme {
    pub const ALL: [Self; 5] = [
        Self::StarryNight,
        Self::DeepSpace,
        Self::Aurora,
        Self::Classic,
        Self::Custom,
    ];
    pub fn key(self) -> &'static str {
        match self {
            Self::StarryNight => "starry-night",
            Self::DeepSpace => "deep-space",
            Self::Aurora => "aurora",
            Self::Classic => "classic",
            Self::Custom => "custom",
        }
    }
    pub fn label(self) -> &'static str {
        use crate::utils::localized_text as tr;
        match self {
            Self::StarryNight => tr("星空夜晚", "Starry night", "星空の夜"),
            Self::DeepSpace => tr("深空探索", "Deep space", "深宇宙"),
            Self::Aurora => tr("极光幻境", "Aurora", "オーロラ"),
            Self::Classic => tr("经典模式", "Classic", "クラシック"),
            Self::Custom => tr("自定义背景", "Custom background", "カスタム背景"),
        }
    }
}
/// UI language selected by the user. System follows the desktop language order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceLanguage {
    #[default]
    System,
    Chinese,
    English,
    Japanese,
}

/// Wallpaper and weather cadence. Remote desktop video has its own negotiated rate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PerformanceMode {
    Extreme,
    #[default]
    Balanced,
    PowerSaving,
}

impl PerformanceMode {
    pub const fn frame_target(self) -> u32 {
        match self {
            Self::Extreme => 60,
            Self::Balanced => 30,
            Self::PowerSaving => 15,
        }
    }
}

/// Missing fields in existing preferences use the same defaults as the Mac.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppearanceSettings {
    pub language: InterfaceLanguage,
    pub system_notifications: bool,
    pub show_device_details: bool,
    pub show_connection_stats: bool,
    pub compact_mode: bool,
    pub accent: Option<[u8; 3]>,
    pub top_bar_location: bool,
    pub top_bar_speed: bool,
    pub top_bar_latency: bool,
    pub hide_offline_devices: bool,
    pub show_device_icons: bool,
    pub connectable_devices_only: bool,
    pub peer_signal: super::PeerSignalPreferences,
    pub show_bluetooth_rssi: bool,
    pub sort_bluetooth_by_signal: bool,
    pub minimum_bluetooth_rssi: Option<i16>,
    pub bluetooth_weight_percent: u8,
    pub realtime_weather: bool,
    pub mode: AppearanceMode,
    pub wallpaper: WallpaperTheme,
    pub animations: bool,
    pub performance_mode: PerformanceMode,
    pub glass: bool,
    pub background_image: Option<PathBuf>,
}
impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            realtime_weather: false,
            language: InterfaceLanguage::System,
            system_notifications: true,
            show_device_details: true,
            show_connection_stats: true,
            compact_mode: false,
            accent: None,
            top_bar_location: true,
            top_bar_speed: true,
            top_bar_latency: true,
            hide_offline_devices: false,
            show_device_icons: true,
            connectable_devices_only: false,
            peer_signal: super::PeerSignalPreferences::default(),
            show_bluetooth_rssi: true,
            sort_bluetooth_by_signal: false,
            minimum_bluetooth_rssi: None,
            bluetooth_weight_percent: 100,
            mode: AppearanceMode::System,
            wallpaper: WallpaperTheme::StarryNight,
            animations: true,
            performance_mode: PerformanceMode::default(),
            glass: true,
            background_image: None,
        }
    }
}

impl AppSettings {
    /// Local media preference is an upper bound even when a peer requests hardware encoding.
    pub fn local_media_encoder(&self) -> HardwareEncoder {
        if self.developer.media_hardware_acceleration {
            self.remote_desktop.hardware_encoder
        } else {
            HardwareEncoder::Software
        }
    }

    pub fn allows_webrtc_files(&self) -> bool {
        self.allows_file_transfers()
    }

    pub fn allows_file_transfers(&self) -> bool {
        self.remote_desktop.enable_file_transfer
            && self
                .device
                .capabilities
                .contains(&DeviceCapability::FileTransfer)
    }

    fn settings_override_path() -> Result<Option<PathBuf>, std::io::Error> {
        Self::settings_override_path_from(std::env::var("SKYBRIDGE_SETTINGS_PATH"))
    }

    fn settings_override_path_from(
        value: Result<String, std::env::VarError>,
    ) -> Result<Option<PathBuf>, std::io::Error> {
        match value {
            Ok(value) => {
                if value.trim().is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "SKYBRIDGE_SETTINGS_PATH must not be empty",
                    ));
                }
                Ok(Some(PathBuf::from(value)))
            }
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "SKYBRIDGE_SETTINGS_PATH must contain valid UTF-8",
            )),
        }
    }

    fn settings_path_from_config_dir(
        override_path: Option<PathBuf>,
        config_dir: Option<&Path>,
    ) -> Result<PathBuf, std::io::Error> {
        if let Some(path) = override_path {
            return Ok(path);
        }
        config_dir
            .map(|directory| directory.join("settings.json"))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "application settings directory is unavailable",
                )
            })
    }

    fn resolved_settings_path() -> Result<PathBuf, std::io::Error> {
        let override_path = Self::settings_override_path()?;
        let project_dirs = directories::ProjectDirs::from("com", "skybridge", "compass");
        Self::settings_path_from_config_dir(
            override_path,
            project_dirs
                .as_ref()
                .map(directories::ProjectDirs::config_dir),
        )
    }

    fn settings_format(path: &Path) -> Result<SettingsFormat, std::io::Error> {
        let Some(extension) = path.extension() else {
            return Ok(SettingsFormat::Json);
        };
        let extension = extension.to_str().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "settings path has a non-UTF-8 extension: {}",
                    path.display()
                ),
            )
        })?;
        if extension.eq_ignore_ascii_case("json") {
            Ok(SettingsFormat::Json)
        } else if extension.eq_ignore_ascii_case("toml") {
            Ok(SettingsFormat::Toml)
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "unsupported settings file extension .{extension}: {}",
                    path.display()
                ),
            ))
        }
    }

    fn decode_settings(content: &str, path: &Path) -> Result<Self, std::io::Error> {
        let decoded = match Self::settings_format(path)? {
            SettingsFormat::Toml => toml::from_str(content).map_err(|error| error.to_string()),
            SettingsFormat::Json => {
                serde_json::from_str(content).map_err(|error| error.to_string())
            }
        };
        decoded.map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid settings file {}: {error}", path.display()),
            )
        })
    }

    fn path_io_error(action: &str, path: &Path, error: std::io::Error) -> std::io::Error {
        std::io::Error::new(
            error.kind(),
            format!("failed to {action} settings {}: {error}", path.display()),
        )
    }

    fn read_settings_file(path: &Path) -> Result<String, std::io::Error> {
        #[cfg(unix)]
        {
            let path_metadata = std::fs::symlink_metadata(path)?;
            if !path_metadata.file_type().is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "settings path must be a regular file and must not be a symlink: {}",
                        path.display()
                    ),
                ));
            }

            let mut file = std::fs::File::open(path)?;
            let opened_metadata = file.metadata()?;
            if path_metadata.dev() != opened_metadata.dev()
                || path_metadata.ino() != opened_metadata.ino()
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "settings path changed while it was being opened: {}",
                        path.display()
                    ),
                ));
            }
            if opened_metadata.permissions().mode() & 0o777 != 0o600 {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            Self::read_bounded_utf8(&mut file, opened_metadata.len(), path)
        }

        #[cfg(not(unix))]
        {
            let mut file = std::fs::File::open(path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("settings path must be a regular file: {}", path.display()),
                ));
            }
            Self::read_bounded_utf8(&mut file, metadata.len(), path)
        }
    }

    fn read_bounded_utf8(
        file: &mut std::fs::File,
        declared_bytes: u64,
        path: &Path,
    ) -> Result<String, std::io::Error> {
        if declared_bytes > MAX_SETTINGS_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "settings file exceeds the {MAX_SETTINGS_FILE_BYTES}-byte limit: {}",
                    path.display()
                ),
            ));
        }
        let initial_capacity = usize::try_from(declared_bytes).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "settings file length cannot be represented: {}",
                    path.display()
                ),
            )
        })?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(initial_capacity).map_err(|error| {
            std::io::Error::other(format!(
                "failed to reserve bounded settings buffer for {}: {error}",
                path.display()
            ))
        })?;
        file.take(MAX_SETTINGS_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        let actual_bytes = u64::try_from(bytes.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "settings file length cannot be represented: {}",
                    path.display()
                ),
            )
        })?;
        if actual_bytes > MAX_SETTINGS_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "settings file grew beyond the {MAX_SETTINGS_FILE_BYTES}-byte limit: {}",
                    path.display()
                ),
            ));
        }
        String::from_utf8(bytes).map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("settings file is not UTF-8 {}: {error}", path.display()),
            )
        })
    }

    fn load_with_identity_sync<F>(
        path: &Path,
        missing_policy: MissingSettingsPolicy,
        sync_identity: F,
    ) -> Result<Self, std::io::Error>
    where
        F: FnOnce(&mut Self) -> Result<bool, std::io::Error>,
    {
        let (mut settings, was_missing) = match Self::read_settings_file(path) {
            Ok(content) => (Self::decode_settings(&content, path)?, false),
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && matches!(missing_policy, MissingSettingsPolicy::UseDefaults) =>
            {
                (Self::default(), true)
            }
            Err(error) => return Err(Self::path_io_error("read", path, error)),
        };
        settings
            .validate()
            .map_err(|error| Self::path_io_error("validate", path, error))?;
        let identity_changed = sync_identity(&mut settings)?;
        if was_missing || identity_changed {
            settings.save_to_path(path)?;
        }
        settings.apply_deployment_policy();
        settings
            .validate()
            .map_err(|error| Self::path_io_error("validate", path, error))?;
        Ok(settings)
    }

    fn encode_settings(&self, path: &Path) -> Result<String, std::io::Error> {
        match Self::settings_format(path)? {
            SettingsFormat::Toml => toml::to_string_pretty(self).map_err(std::io::Error::other),
            SettingsFormat::Json => {
                serde_json::to_string_pretty(self).map_err(std::io::Error::other)
            }
        }
    }

    /// Load and validate settings from the canonical path.
    ///
    /// Only a genuinely absent file creates defaults. Existing unreadable or
    /// malformed settings fail explicitly so security policy never widens.
    pub fn try_load() -> Result<Self, std::io::Error> {
        let path = Self::resolved_settings_path()?;
        Self::load_with_identity_sync(
            &path,
            MissingSettingsPolicy::UseDefaults,
            Self::sync_identity,
        )
    }

    /// Load settings from an arbitrary path
    pub fn load_from_path(path: &Path) -> Result<Self, std::io::Error> {
        Self::load_with_identity_sync(
            path,
            MissingSettingsPolicy::ReturnError,
            Self::sync_identity,
        )
    }

    /// Save settings to disk
    pub fn save(&self) -> Result<(), std::io::Error> {
        self.save_to_path(&Self::resolved_settings_path()?)
    }

    /// Save settings to an arbitrary path
    pub fn save_to_path(&self, path: &Path) -> Result<(), std::io::Error> {
        self.validate()
            .map_err(|error| Self::path_io_error("validate before saving", path, error))?;
        let content = self.encode_settings(path)?;
        let encoded_bytes = u64::try_from(content.len()).map_err(|_| {
            Self::path_io_error(
                "validate encoded size before saving",
                path,
                invalid_settings_data("encoded settings length cannot be represented"),
            )
        })?;
        if encoded_bytes > MAX_SETTINGS_FILE_BYTES {
            return Err(Self::path_io_error(
                "validate encoded size before saving",
                path,
                invalid_settings_data(format!(
                    "encoded settings exceed the {MAX_SETTINGS_FILE_BYTES}-byte limit"
                )),
            ));
        }
        Self::atomic_write(path, content.as_bytes())
            .map_err(|error| Self::path_io_error("atomically save", path, error))
    }

    /// Reset settings on disk to defaults
    pub fn reset_on_disk() -> Result<(), std::io::Error> {
        let mut defaults = Self::default();
        defaults.sync_identity()?;
        defaults.save()
    }

    /// Get config directory path
    pub fn config_dir() -> Result<PathBuf, std::io::Error> {
        directories::ProjectDirs::from("com", "skybridge", "compass")
            .map(|d| d.config_dir().to_path_buf())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "application config directory is unavailable",
                )
            })
    }

    /// Get cache directory path
    pub fn cache_dir() -> Result<PathBuf, std::io::Error> {
        directories::ProjectDirs::from("com", "skybridge", "compass")
            .map(|d| d.cache_dir().to_path_buf())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "application cache directory is unavailable",
                )
            })
    }

    /// Get data directory path
    pub fn data_dir() -> Result<PathBuf, std::io::Error> {
        directories::ProjectDirs::from("com", "skybridge", "compass")
            .map(|d| d.data_dir().to_path_buf())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "application data directory is unavailable",
                )
            })
    }

    fn atomic_write(path: &Path, content: &[u8]) -> Result<(), std::io::Error> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let (temporary_path, mut temporary) = loop {
            let sequence = SETTINGS_TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(
                ".skybridge-settings-{}-{sequence}.tmp",
                std::process::id()
            ));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            match options.open(&candidate) {
                Ok(file) => break (candidate, file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        };
        let write_result = (|| {
            temporary.write_all(content)?;
            temporary.sync_all()?;
            drop(temporary);
            std::fs::rename(&temporary_path, path)?;
            std::fs::File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if let Err(primary) = write_result {
            return match std::fs::remove_file(&temporary_path) {
                Ok(()) => Err(primary),
                Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => Err(primary),
                Err(cleanup) => Err(std::io::Error::new(
                    primary.kind(),
                    format!(
                        "settings write failed ({primary}); temporary-file cleanup failed ({cleanup})"
                    ),
                )),
            };
        }
        Ok(())
    }

    fn sync_identity(&mut self) -> Result<bool, std::io::Error> {
        let identity = LocalIdentityStore::load_or_generate(CryptoSuiteId::all())
            .map_err(std::io::Error::other)?;
        let mut changed = false;
        if self.device.device_id != identity.device_id() {
            self.device.device_id = identity.device_id().to_string();
            changed = true;
        }
        let fingerprint = identity
            .discovery_fingerprint(self.security.connection_security_policy())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "local identity has no discovery signing key for this policy",
                )
            })?;
        if self.device.public_key_fingerprint != fingerprint {
            self.device.public_key_fingerprint = fingerprint;
            changed = true;
        }
        Ok(changed)
    }

    fn apply_deployment_policy(&mut self) {
        if self.deployment.profile != DeploymentProfile::CloudTerminal {
            return;
        }

        self.network.enable_remote_control_server = false;
        self.network.enable_vnc_server = false;
        self.network.enable_webrtc = true;

        if self.deployment.clipboard_policy == ClipboardPolicy::Disabled {
            self.device
                .capabilities
                .retain(|cap| *cap != DeviceCapability::Clipboard);
        }

        if self.remote_desktop.codec == VideoCodec::Av1 {
            self.remote_desktop.codec = VideoCodec::Auto;
        }
    }

    /// Validate every persisted value that controls allocation, concurrency, or media rate.
    pub fn validate(&self) -> Result<(), std::io::Error> {
        let peer = self.appearance.peer_signal;
        if !(10..=95).contains(&peer.history_percent)
            || peer
                .minimum_dbm
                .is_some_and(|dbm| !(-100..=-30).contains(&dbm))
        {
            return Err(invalid_settings_data(
                "invalid peer signal history weight or dBm threshold",
            ));
        }
        if self
            .appearance
            .minimum_bluetooth_rssi
            .is_some_and(|v| !(-100..=-30).contains(&v))
        {
            return Err(invalid_settings_data(
                "minimum Bluetooth signal strength must be -100 to -30 dBm",
            ));
        }
        if !(1..=100).contains(&self.appearance.bluetooth_weight_percent)
            || !(1..=4).contains(&self.network.webrtc_session_limit)
        {
            return Err(invalid_settings_data(
                "invalid Bluetooth smoothing or WebRTC concurrency setting",
            ));
        }
        self.monitoring.validate()?;
        self.transfer.validate()?;
        self.remote_desktop.validate()?;
        self.security.validate()?;
        self.network.validate()?;
        Ok(())
    }

    /// True when the settings are pinned to the hardened cloud-terminal profile.
    pub fn is_cloud_terminal(&self) -> bool {
        self.deployment.profile == DeploymentProfile::CloudTerminal
    }
}

/// Device settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceSettings {
    /// Device display name
    pub name: String,
    /// Device ID (from local identity)
    #[serde(default)]
    pub device_id: String,
    /// Device fingerprint (SHA-256)
    #[serde(default)]
    pub public_key_fingerprint: String,
    /// Enabled capabilities
    pub capabilities: Vec<DeviceCapability>,
    /// Respect explicit per-signer background connection choices.
    #[serde(default = "paired_auto_connect_default")]
    pub auto_connect_paired_devices: bool,
    /// Start on login
    pub start_on_login: bool,
    /// Show in system tray
    pub show_tray_icon: bool,
    /// Minimize to tray on close
    pub minimize_to_tray: bool,
}

fn paired_auto_connect_default() -> bool {
    // Existing profiles have no signed per-device grant. This master switch
    // alone never initiates a connection or enables clipboard sharing.
    true
}

impl Default for DeviceSettings {
    fn default() -> Self {
        Self {
            name: hostname::get()
                .map(|h| h.to_string_lossy().to_string())
                .unwrap_or_else(|_| "Ubuntu Device".to_string()),
            device_id: String::new(),
            public_key_fingerprint: String::new(),
            capabilities: vec![
                DeviceCapability::FileTransfer,
                DeviceCapability::RemoteDesktopView,
            ],
            auto_connect_paired_devices: paired_auto_connect_default(),
            start_on_login: false,
            show_tray_icon: true,
            minimize_to_tray: true,
        }
    }
}

/// Transfer settings
#[derive(Debug, Clone, Serialize)]
pub struct TransferSettings {
    /// Default save location
    pub save_location: PathBuf,
    /// Compression strategy
    pub compression: CompressionStrategy,
    /// Zstd compression level (1-22)
    pub zstd_level: i32,
    /// Cross-platform wire chunk size in KiB (64..=512).
    chunk_size_kib: usize,
    /// Maximum concurrent transfers
    pub max_concurrent: usize,
    /// Maximum parallel chunks per transfer
    pub max_parallel_chunks: usize,
    /// Enable transfer resume
    pub enable_resume: bool,
    /// Receive from a verified control connection only after a local opt-in.
    pub receive_classic: bool,
    /// Retries of an interrupted classic stream with an authenticated checkpoint.
    pub classic_retries: u8,
    /// Verify chunks with BLAKE3
    pub verify_chunks: bool,
    /// Auto-accept from trusted devices
    pub auto_accept_trusted: bool,
    /// Ask before overwriting files
    pub confirm_overwrite: bool,
    /// Aggregate outgoing file payload rate in MiB/s; zero is unlimited.
    pub rate_limit_mib_per_sec: u32,
    /// Show notification on complete
    pub notify_on_complete: bool,
    pub keep_history: bool,
    pub keep_awake: bool,
    pub scan_files: bool,
    pub scan_level: skybridge_core::transfer::FileScanLevel,
}

impl Default for TransferSettings {
    fn default() -> Self {
        let save_location = directories::UserDirs::new()
            .map(|directories| {
                directories
                    .download_dir()
                    .unwrap_or_else(|| directories.home_dir())
                    .to_path_buf()
            })
            .unwrap_or_else(|| std::env::temp_dir().join("SkyBridge Downloads"));
        Self {
            save_location,
            compression: CompressionStrategy::Adaptive,
            zstd_level: 10,
            chunk_size_kib: 128,
            max_concurrent: 3,
            max_parallel_chunks: 4,
            enable_resume: true,
            receive_classic: false,
            classic_retries: 3,
            verify_chunks: true,
            auto_accept_trusted: false,
            confirm_overwrite: true,
            rate_limit_mib_per_sec: 0,
            notify_on_complete: true,
            keep_history: true,
            keep_awake: false,
            scan_files: false,
            scan_level: Default::default(),
        }
    }
}

#[derive(Deserialize)]
struct TransferSettingsWire {
    save_location: PathBuf,
    compression: CompressionStrategy,
    zstd_level: i32,
    #[serde(default)]
    chunk_size_kib: Option<usize>,
    #[serde(default)]
    chunk_size_mb: Option<usize>,
    max_concurrent: usize,
    max_parallel_chunks: usize,
    enable_resume: bool,
    #[serde(default)]
    receive_classic: bool,
    #[serde(default)]
    classic_retries: Option<u8>,
    verify_chunks: bool,
    auto_accept_trusted: bool,
    confirm_overwrite: bool,
    #[serde(default)]
    rate_limit_mib_per_sec: u32,
    #[serde(default)]
    keep_history: bool,
    #[serde(default)]
    keep_awake: bool,
    #[serde(default)]
    scan_files: bool,
    #[serde(default)]
    scan_level: skybridge_core::transfer::FileScanLevel,
    notify_on_complete: bool,
}

impl<'de> Deserialize<'de> for TransferSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;

        let wire = TransferSettingsWire::deserialize(deserializer)?;
        let chunk_size_kib = match (wire.chunk_size_kib, wire.chunk_size_mb) {
            (Some(_), Some(_)) => {
                return Err(D::Error::custom(
                    "transfer settings cannot contain both chunk_size_kib and legacy chunk_size_mb",
                ));
            }
            (Some(value), None) => value,
            (None, Some(0)) => {
                return Err(D::Error::custom(
                    "legacy transfer chunk_size_mb must be positive",
                ));
            }
            (None, Some(legacy_mb)) => {
                let migrated_kib = CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES / 1024;
                tracing::warn!(
                    legacy_mb,
                    migrated_kib,
                    "migrating legacy transfer chunk size to the 512 KiB cross-platform wire maximum"
                );
                migrated_kib
            }
            (None, None) => CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES / 1024,
        };
        if !(64..=(CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES / 1024)).contains(&chunk_size_kib) {
            return Err(D::Error::custom(
                "transfer chunk_size_kib must be between 64 and 512",
            ));
        }

        Ok(Self {
            save_location: wire.save_location,
            compression: wire.compression,
            zstd_level: wire.zstd_level,
            chunk_size_kib,
            max_concurrent: wire.max_concurrent,
            max_parallel_chunks: wire.max_parallel_chunks,
            enable_resume: wire.enable_resume,
            receive_classic: wire.receive_classic,
            classic_retries: wire.classic_retries.unwrap_or(3),
            verify_chunks: wire.verify_chunks,
            auto_accept_trusted: wire.auto_accept_trusted,
            confirm_overwrite: wire.confirm_overwrite,
            rate_limit_mib_per_sec: wire.rate_limit_mib_per_sec,
            notify_on_complete: wire.notify_on_complete,
            keep_history: wire.keep_history,
            keep_awake: wire.keep_awake,
            scan_files: wire.scan_files,
            scan_level: wire.scan_level,
        })
    }
}

impl TransferSettings {
    pub fn local_policy(&self) -> skybridge_core::transfer::LocalFilePolicy {
        skybridge_core::transfer::LocalFilePolicy {
            keep_awake: self.keep_awake,
            scan: self.scan_files.then_some(self.scan_level),
        }
    }

    pub fn set_chunk_size_kib(&mut self, size: u32) -> Result<(), String> {
        let size = size as usize;
        if !(64..=CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES / 1024).contains(&size) {
            return Err("Transfer chunk size outside the supported 64–512 KiB range".into());
        }
        self.chunk_size_kib = size;
        Ok(())
    }

    /// Validated cross-platform wire chunk size in bytes.
    pub const fn chunk_size_bytes(&self) -> usize {
        self.chunk_size_kib * 1024
    }

    fn validate(&self) -> Result<(), std::io::Error> {
        if self.classic_retries > 10 {
            return Err(invalid_settings_data("classic file retry limit exceeds 10"));
        }
        if self.rate_limit_mib_per_sec > 500 {
            return Err(invalid_settings_data(
                "transfer rate limit exceeds 500 MiB/s",
            ));
        }
        let chunk_size_bytes = self.chunk_size_kib.checked_mul(1024).ok_or_else(|| {
            invalid_settings_data("transfer.chunk_size_kib overflows a byte count")
        })?;
        if !(64 * 1024..=CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES).contains(&chunk_size_bytes) {
            return Err(invalid_settings_data(
                "transfer.chunk_size_kib must be between 64 and 512",
            ));
        }
        let work_items = self
            .max_concurrent
            .checked_mul(self.max_parallel_chunks)
            .ok_or_else(|| invalid_settings_data("transfer concurrency product overflows"))?;
        if !(1..=MAX_CONCURRENT_TRANSFERS).contains(&self.max_concurrent) {
            return Err(invalid_settings_data(
                "transfer.max_concurrent must be between 1 and 8",
            ));
        }
        if !(1..=MAX_PARALLEL_CHUNKS_PER_TRANSFER).contains(&self.max_parallel_chunks) {
            return Err(invalid_settings_data(
                "transfer.max_parallel_chunks must be between 1 and 8",
            ));
        }
        if work_items > MAX_TRANSFER_WORK_ITEMS {
            return Err(invalid_settings_data(
                "aggregate transfer work items exceed the bounded maximum",
            ));
        }
        if !(MIN_ZSTD_LEVEL..=MAX_ZSTD_LEVEL).contains(&self.zstd_level) {
            return Err(invalid_settings_data(
                "transfer.zstd_level must be between 1 and 22",
            ));
        }
        Ok(())
    }
}

/// Default audio profile: conversational latency over maximum fidelity.
fn default_audio_mode() -> AudioMode {
    AudioMode::LowLatency
}

/// Limit the video dimensions without cropping the monitor or remapping the pointer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VideoResolution {
    #[default]
    Native,
    FullHd,
    Qhd,
    UltraHd,
    FiveK,
}

impl VideoResolution {
    pub fn size(self) -> Option<(u32, u32)> {
        match self {
            Self::Native => None,
            Self::FullHd => Some((1920, 1080)),
            Self::Qhd => Some((2560, 1440)),
            Self::UltraHd => Some((3840, 2160)),
            Self::FiveK => Some((5120, 2880)),
        }
    }
}

/// Remote desktop settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDesktopSettings {
    /// None preserves the existing encoder target and omits the optional viewer request.
    #[serde(default)]
    pub display_compression_percent: Option<u8>,
    #[serde(default)]
    pub bandwidth_limit_mbps: u32,
    #[serde(default)]
    pub adaptive_bitrate: bool,
    #[serde(default)]
    pub adaptive_bandwidth: bool,
    #[serde(default = "default_pointer_switch")]
    pub trackpad_gestures: bool,
    #[serde(default = "default_mouse_sensitivity")]
    pub mouse_sensitivity_tenths: u8,
    #[serde(default = "default_mouse_sensitivity")]
    pub scroll_sensitivity_tenths: u8,
    #[serde(default = "default_pointer_switch")]
    pub mouse_acceleration: bool,
    #[serde(default = "default_pointer_switch")]
    pub context_menu: bool,
    #[serde(default = "default_click_interval")]
    pub double_click_interval_ms: u16,
    #[serde(default)]
    pub resolution: VideoResolution,
    #[serde(default)]
    pub fullscreen_preview: bool,
    #[serde(default)]
    pub prefer_apple_encoder: bool,
    /// Additional local permission for files on authenticated WebRTC sessions.
    #[serde(default = "remote_files_enabled_by_default")]
    pub enable_file_transfer: bool,
    /// Video codec
    pub codec: VideoCodec,
    /// Hardware encoder preference
    pub hardware_encoder: HardwareEncoder,
    /// Encoder preset
    pub preset: EncoderPreset,
    /// Target bitrate in Mbps
    pub bitrate_mbps: u32,
    /// Target framerate
    pub framerate: u32,
    /// Requested H.264 refresh period in frames, independent of frame rate.
    #[serde(default = "default_key_frame_interval")]
    pub key_frame_interval: u32,
    /// Quality level (1-51, lower = better)
    pub quality: u8,
    /// Enable low latency mode
    pub low_latency: bool,
    /// Enable screen content tuning
    pub tune_screen: bool,
    /// Show cursor
    pub show_cursor: bool,
    /// Capture audio
    pub capture_audio: bool,
    /// Send and receive remote-session audio over the authenticated media path.
    ///
    /// Off by default: audio leaves the machine, so it is an explicit opt-in
    /// rather than something a remote peer can switch on by asking for it.
    #[serde(default)]
    pub audio_redirection: bool,
    /// UDP permission for WebRTC screen publication and desktop audio.
    /// Does not grant recording, remote control or file transfer by itself.
    #[serde(default = "default_remote_udp")]
    pub enable_udp_transport: bool,
    /// Audio profile requested when audio redirection is enabled.
    #[serde(default = "default_audio_mode")]
    pub audio_mode: AudioMode,
    /// Allow this device's screen to be shared with an authenticated peer.
    /// This is intentionally separate from viewing or controlling a remote device.
    #[serde(default)]
    pub allow_screen_sharing: bool,
    /// Allow remote control (not just view)
    pub allow_control: bool,
    /// Require confirmation for remote access
    pub require_confirmation: bool,
}

fn default_remote_udp() -> bool {
    true
}

fn remote_files_enabled_by_default() -> bool {
    true
}

fn default_pointer_switch() -> bool {
    true
}
fn default_key_frame_interval() -> u32 {
    60
}
fn default_click_interval() -> u16 {
    500
}
fn default_mouse_sensitivity() -> u8 {
    10
}

impl Default for RemoteDesktopSettings {
    fn default() -> Self {
        Self {
            display_compression_percent: None,
            bandwidth_limit_mbps: 0,
            adaptive_bitrate: false,
            adaptive_bandwidth: false,
            trackpad_gestures: default_pointer_switch(),
            enable_file_transfer: remote_files_enabled_by_default(),
            mouse_sensitivity_tenths: default_mouse_sensitivity(),
            scroll_sensitivity_tenths: default_mouse_sensitivity(),
            mouse_acceleration: default_pointer_switch(),
            context_menu: default_pointer_switch(),
            double_click_interval_ms: default_click_interval(),
            resolution: VideoResolution::Native,
            fullscreen_preview: false,
            prefer_apple_encoder: true,
            codec: VideoCodec::H264,
            hardware_encoder: HardwareEncoder::Auto,
            preset: EncoderPreset::Fast,
            bitrate_mbps: 8,
            framerate: 30,
            key_frame_interval: default_key_frame_interval(),
            quality: 23,
            low_latency: false,
            tune_screen: true,
            show_cursor: true,
            capture_audio: false,
            audio_redirection: false,
            audio_mode: default_audio_mode(),
            enable_udp_transport: default_remote_udp(),
            allow_screen_sharing: false,
            allow_control: false,
            require_confirmation: true,
        }
    }
}

impl RemoteDesktopSettings {
    /// Effective transport and audio preferences, before per-viewer consent.
    pub fn allows_desktop_audio(&self) -> bool {
        self.enable_udp_transport && self.audio_redirection
    }

    /// A direct LAN screen uses TCP and has its own invitation and approval.
    pub fn allows_webrtc_screen(&self) -> bool {
        self.enable_udp_transport && self.allow_screen_sharing
    }

    /// Apply a complete user-selected profile in one settings update. Session grants are independent.
    pub fn apply_video_profile(&mut self, profile: &str) -> Result<(), &'static str> {
        use VideoResolution::{FiveK, FullHd, UltraHd};
        let (resolution, framerate, preset, quality, adaptive) = match profile {
            "balanced" => (FullHd, 30, EncoderPreset::Fast, 23, true),
            "performance" => (FiveK, 120, EncoderPreset::VeryFast, 30, true),
            "quality" => (UltraHd, 60, EncoderPreset::Slow, 18, false),
            "latency" => (FullHd, 60, EncoderPreset::LowLatency, 30, true),
            _ => return Err("unknown video profile"),
        };
        self.resolution = resolution;
        self.framerate = framerate;
        self.preset = preset;
        self.low_latency = profile == "latency";
        self.quality = quality;
        self.adaptive_bitrate = adaptive;
        if self.hardware_encoder == HardwareEncoder::Software {
            self.hardware_encoder = HardwareEncoder::Auto;
        }
        Ok(())
    }

    /// The Apple viewer sends a percentage. A Linux host applies the same bounded rate scale
    /// as ScreenCaptureKitStreamer, followed by its own bandwidth ceiling.
    pub fn video_bitrate_bps(
        &self,
        requested_compression: Option<i32>,
    ) -> Result<u32, &'static str> {
        let level = requested_compression
            .or(self.display_compression_percent.map(i32::from))
            .unwrap_or(50);
        if !(0..=100).contains(&level) {
            return Err("invalid requested display compression");
        }
        let scale = (1350 - 7 * level).clamp(650, 1250) as u64;
        let scaled = u64::from(self.bitrate_mbps) * 1000 * scale;
        let limit = if self.bandwidth_limit_mbps == 0 {
            MAX_REMOTE_BITRATE_MBPS
        } else {
            self.bandwidth_limit_mbps.min(MAX_REMOTE_BITRATE_MBPS)
        };
        u32::try_from(scaled.min(u64::from(limit) * 1_000_000))
            .map_err(|_| "video bitrate exceeds encoder range")
    }

    fn validate(&self) -> Result<(), std::io::Error> {
        if self.display_compression_percent.is_some_and(|n| n > 100)
            || self.bandwidth_limit_mbps > 1000
            || !(1..=50).contains(&self.mouse_sensitivity_tenths)
            || !(1..=50).contains(&self.scroll_sensitivity_tenths)
            || !(200..=1000).contains(&self.double_click_interval_ms)
        {
            return Err(invalid_settings_data(
                "invalid remote display compression, bandwidth limit or pointer settings",
            ));
        }
        let bitrate = self
            .bitrate_mbps
            .checked_mul(1_000_000)
            .ok_or_else(|| invalid_settings_data("remote_desktop.bitrate_mbps overflows bps"))?;
        bitrate
            .checked_add(bitrate / 2)
            .ok_or_else(|| invalid_settings_data("remote_desktop maximum bitrate overflows"))?;
        if !(1..=MAX_REMOTE_BITRATE_MBPS).contains(&self.bitrate_mbps) {
            return Err(invalid_settings_data(
                "remote_desktop.bitrate_mbps must be between 1 and 100",
            ));
        }
        self.framerate
            .checked_mul(2)
            .ok_or_else(|| invalid_settings_data("remote_desktop keyframe interval overflows"))?;
        if !(30..=240).contains(&self.key_frame_interval)
            || !self.key_frame_interval.is_multiple_of(30)
        {
            return Err(invalid_settings_data(
                "remote_desktop.key_frame_interval must be a multiple of 30 in 30..=240",
            ));
        }
        if !(1..=MAX_REMOTE_FRAMERATE).contains(&self.framerate) {
            return Err(invalid_settings_data(
                "remote_desktop.framerate must be between 1 and 120",
            ));
        }
        if !(1..=51).contains(&self.quality) {
            return Err(invalid_settings_data(
                "remote_desktop.quality must be between 1 and 51",
            ));
        }
        Ok(())
    }
}

fn invalid_settings_data(message: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
}

/// Exact desktop or additional WebRTC restriction. The manager intersects the selected suite with
/// the current signed identity, admitted runtime, local policy and the peer offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WebRtcPqcSuite {
    MlKem768,
    XWing,
    QPeriaptAbi2,
}
impl WebRtcPqcSuite {
    pub fn suite_id(self) -> CryptoSuiteId {
        match self {
            Self::MlKem768 => CryptoSuiteId::MlKem768Aes256GcmMlDsa65,
            Self::XWing => CryptoSuiteId::XWingAes256GcmMlDsa65,
            Self::QPeriaptAbi2 => CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65,
        }
    }
}

/// A settings edit selects one complete policy. Existing stored profiles
/// retain their own classic permissions and independent WebRTC restriction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopHandshakeMode {
    Automatic,
    Compatible,
    Only(WebRtcPqcSuite),
    ClassicOnly,
}

impl DesktopHandshakeMode {
    pub fn available(self) -> bool {
        match self {
            Self::Automatic => [WebRtcPqcSuite::MlKem768, WebRtcPqcSuite::XWing]
                .iter()
                .any(|s| LocalCryptoSuitePolicy::runtime_supports_choice(s.suite_id())),
            Self::Only(s) => LocalCryptoSuitePolicy::runtime_supports_choice(s.suite_id()),
            Self::Compatible | Self::ClassicOnly => true,
        }
    }
}

/// Security settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webrtc_suite: Option<WebRtcPqcSuite>,
    /// An exact all-transport requirement, independent of a legacy WebRTC-only choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_pqc_suite: Option<WebRtcPqcSuite>,
    /// Enable post-quantum cryptography
    pub enable_pqc: bool,
    /// Prefer hybrid PQC (X-Wing)
    pub prefer_hybrid: bool,
    /// Explicitly require the Q-Periapt ABI2 beta suite for new handshakes.
    #[serde(default)]
    pub prefer_qperiapt_beta: bool,
    /// Allow classic-only connections (for older devices)
    pub allow_classic_only: bool,
    /// Require device verification
    pub require_verification: bool,
    /// Block unknown devices
    pub block_unknown: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            webrtc_suite: None,
            required_pqc_suite: None,
            enable_pqc: true,
            prefer_hybrid: true,
            prefer_qperiapt_beta: false,
            allow_classic_only: true,
            require_verification: false,
            block_unknown: false,
        }
    }
}

impl SecuritySettings {
    pub fn desktop_mode(&self) -> DesktopHandshakeMode {
        use DesktopHandshakeMode::*;
        if self.prefer_qperiapt_beta {
            Only(WebRtcPqcSuite::QPeriaptAbi2)
        } else if let Some(chosen) = self.required_pqc_suite {
            Only(chosen)
        } else if !self.enable_pqc {
            ClassicOnly
        } else if self.allow_classic_only {
            Compatible
        } else {
            Automatic
        }
    }

    pub fn set_desktop_mode(&mut self, mode: DesktopHandshakeMode) {
        use DesktopHandshakeMode::*;
        // Only a deliberate all-transport selection can replace the existing
        // WebRTC-only choice. Never do this during load or provider failure.
        self.enable_pqc = mode != ClassicOnly;
        self.allow_classic_only = matches!(mode, Compatible | ClassicOnly);
        self.prefer_qperiapt_beta = mode == Only(WebRtcPqcSuite::QPeriaptAbi2);
        self.required_pqc_suite = match mode {
            Only(suite) => Some(suite),
            _ => None,
        };
        self.webrtc_suite = None;
    }

    fn handshake_policy(&self) -> HandshakePolicy {
        if self.prefer_qperiapt_beta {
            return HandshakePolicy {
                require_pqc: true,
                allow_classic_fallback: false,
                minimum_tier: CryptoTier::QPeriaptPqc,
                require_secure_enclave_pop: false,
            };
        }
        let mut policy = HandshakePolicy::default_policy();
        if !self.enable_pqc {
            policy.require_pqc = false;
            policy.allow_classic_fallback = false;
            policy.minimum_tier = CryptoTier::Classic;
        } else if self.allow_classic_only {
            policy.require_pqc = false;
            policy.allow_classic_fallback = true;
            policy.minimum_tier = CryptoTier::Classic;
        } else {
            policy.require_pqc = true;
            policy.allow_classic_fallback = false;
            policy.minimum_tier = if self.prefer_hybrid {
                CryptoTier::NativePqc
            } else {
                CryptoTier::LiboqsPqc
            };
        }
        policy
    }

    fn local_crypto_suite_policy(&self) -> LocalCryptoSuitePolicy {
        if self.prefer_qperiapt_beta {
            return LocalCryptoSuitePolicy::QPeriaptBetaOnly;
        }
        if let Some(required) = self.required_pqc_suite {
            return match required {
                WebRtcPqcSuite::MlKem768 => LocalCryptoSuitePolicy::MlKemOnly,
                WebRtcPqcSuite::XWing => LocalCryptoSuitePolicy::XWingOnly,
                WebRtcPqcSuite::QPeriaptAbi2 => LocalCryptoSuitePolicy::QPeriaptBetaOnly,
            };
        }
        let preference = if self.prefer_hybrid {
            PqcSuitePreference::HybridFirst
        } else {
            PqcSuitePreference::MlKemFirst
        };
        if !self.enable_pqc {
            LocalCryptoSuitePolicy::ClassicOnly
        } else if self.allow_classic_only {
            LocalCryptoSuitePolicy::PqcPreferred { preference }
        } else {
            LocalCryptoSuitePolicy::PqcRequired { preference }
        }
    }

    fn connection_trust_policy(&self) -> ConnectionTrustPolicy {
        ConnectionTrustPolicy {
            block_unknown: self.block_unknown,
            require_verification: self.require_verification,
        }
    }

    /// One mapping for the signing identity shown in settings, the record
    /// advertised to nearby devices and the next connection's policy.
    pub fn connection_security_policy(&self) -> ConnectionSecurityPolicy {
        ConnectionSecurityPolicy::with_local_crypto_suite_policy(
            self.handshake_policy(),
            self.local_crypto_suite_policy(),
            self.connection_trust_policy(),
        )
    }

    pub fn exact_webrtc_suites(&self) -> Option<Vec<CryptoSuiteId>> {
        self.required_pqc_suite
            .or(self.webrtc_suite)
            .map(|choice| vec![choice.suite_id()])
    }

    fn validate(&self) -> Result<(), std::io::Error> {
        if let Some(required) = self.required_pqc_suite
            && (!self.enable_pqc
                || self.allow_classic_only
                || (required == WebRtcPqcSuite::QPeriaptAbi2) != self.prefer_qperiapt_beta
                || self.webrtc_suite.is_some_and(|suite| suite != required))
        {
            return Err(invalid_settings_data(
                "An exact desktop suite requires the same PQC policy on every transport",
            ));
        }
        if let Some(selected) = self.webrtc_suite
            && (!self.enable_pqc
                || (selected == WebRtcPqcSuite::QPeriaptAbi2) != self.prefer_qperiapt_beta)
        {
            return Err(invalid_settings_data(
                "WebRTC suite selection conflicts with the configured PQC admission policy",
            ));
        }
        if self.prefer_qperiapt_beta && !self.enable_pqc {
            return Err(invalid_settings_data(
                "security.prefer_qperiapt_beta requires security.enable_pqc",
            ));
        }
        if self.prefer_qperiapt_beta && self.allow_classic_only {
            return Err(invalid_settings_data(
                "security.prefer_qperiapt_beta requires classic fallback to be disabled",
            ));
        }
        Ok(())
    }
}

/// Network settings
#[derive(Clone, Serialize, Deserialize)]
pub struct NetworkSettings {
    /// Start the device browser automatically. Advertising our real listener is independent.
    #[serde(default = "scan_at_start_default")]
    pub scan_at_start: bool,
    #[serde(default = "scan_at_start_default")]
    pub scan_when_hidden: bool,
    #[serde(default)]
    pub dial_retries: u8,
    #[serde(default = "default_webrtc_session_limit")]
    pub webrtc_session_limit: u8,
    #[serde(default)]
    pub show_hidden_wifi: bool,
    #[serde(default)]
    pub prefer_fast_wifi: bool,
    #[serde(default = "wifi_scan_deadline")]
    pub wifi_scan_timeout_secs: u32,
    #[serde(default)]
    pub custom_services: Vec<String>,
    #[serde(default)]
    pub discover_apple_tv: bool,
    #[serde(default = "scan_at_start_default")]
    pub show_homepod: bool,
    #[serde(default = "scan_at_start_default")]
    pub show_third_party_airplay: bool,
    /// Zero keeps continuous browsing. Positive values schedule bounded scan windows.
    #[serde(default)]
    pub scan_interval_secs: u32,
    /// QUIC port for P2P connections
    pub quic_port: u16,
    /// Enable mDNS discovery
    pub enable_mdns: bool,
    /// Enable Bluetooth discovery
    pub enable_bluetooth: bool,
    /// Enable Wi-Fi Direct
    pub enable_wifi_direct: bool,
    /// Prefer IPv6
    pub prefer_ipv6: bool,
    /// Connection timeout in seconds
    pub connection_timeout_secs: u32,
    /// Discovery timeout in seconds
    pub discovery_timeout_secs: u32,
    /// Latency threshold for LAN detection (ms)
    pub lan_latency_threshold_ms: u32,
    /// Enable macOS-compatible remote control server
    #[serde(default)]
    pub enable_remote_control_server: bool,
    /// Remote control server port (advertised via _skybridge-remote._tcp)
    #[serde(default)]
    pub remote_control_port: u16,
    /// Enable VNC server
    #[serde(default)]
    pub enable_vnc_server: bool,
    /// VNC server port
    #[serde(default)]
    pub vnc_port: u16,
    /// Enable file transfer server
    #[serde(default)]
    pub enable_transfer_server: bool,
    /// File transfer server port
    #[serde(default)]
    pub transfer_port: u16,

    /// Enable cross-network WebRTC transport
    #[serde(default)]
    pub enable_webrtc: bool,
    /// WebSocket signaling URL
    #[serde(default)]
    pub webrtc_signaling_url: String,
    /// HTTPS signaling control plane base URL
    #[serde(default)]
    pub webrtc_signaling_server_url: String,
    /// Optional client API key for TURN/signaling control plane
    #[serde(default)]
    pub webrtc_client_api_key: String,
    /// STUN URL (e.g. stun:host:port)
    #[serde(default)]
    pub webrtc_stun_url: String,
    /// TURN URL (e.g. turn:host:port)
    #[serde(default)]
    pub webrtc_turn_url: String,
    /// TURN username (optional)
    #[serde(default)]
    pub webrtc_turn_username: String,
    /// TURN password (optional)
    #[serde(default)]
    pub webrtc_turn_password: String,
}

fn default_webrtc_session_limit() -> u8 {
    4
}

fn wifi_scan_deadline() -> u32 {
    10
}

fn scan_at_start_default() -> bool {
    true
}

impl std::fmt::Debug for NetworkSettings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NetworkSettings")
            .field("quic_port", &self.quic_port)
            .field("enable_mdns", &self.enable_mdns)
            .field("enable_bluetooth", &self.enable_bluetooth)
            .field("enable_wifi_direct", &self.enable_wifi_direct)
            .field("prefer_ipv6", &self.prefer_ipv6)
            .field("connection_timeout_secs", &self.connection_timeout_secs)
            .field("discovery_timeout_secs", &self.discovery_timeout_secs)
            .field("lan_latency_threshold_ms", &self.lan_latency_threshold_ms)
            .field(
                "enable_remote_control_server",
                &self.enable_remote_control_server,
            )
            .field("remote_control_port", &self.remote_control_port)
            .field("enable_vnc_server", &self.enable_vnc_server)
            .field("vnc_port", &self.vnc_port)
            .field("enable_transfer_server", &self.enable_transfer_server)
            .field("transfer_port", &self.transfer_port)
            .field("enable_webrtc", &self.enable_webrtc)
            .field(
                "webrtc_signaling_url_configured",
                &!self.webrtc_signaling_url.trim().is_empty(),
            )
            .field(
                "webrtc_signaling_server_url_configured",
                &!self.webrtc_signaling_server_url.trim().is_empty(),
            )
            .field(
                "webrtc_client_api_key",
                &if self.webrtc_client_api_key.is_empty() {
                    "[NOT CONFIGURED]"
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "webrtc_stun_url_configured",
                &!self.webrtc_stun_url.trim().is_empty(),
            )
            .field(
                "webrtc_turn_url_configured",
                &!self.webrtc_turn_url.trim().is_empty(),
            )
            .field(
                "webrtc_turn_username",
                &if self.webrtc_turn_username.is_empty() {
                    "[NOT CONFIGURED]"
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "webrtc_turn_password",
                &if self.webrtc_turn_password.is_empty() {
                    "[NOT CONFIGURED]"
                } else {
                    "[REDACTED]"
                },
            )
            .finish()
    }
}

impl Default for NetworkSettings {
    fn default() -> Self {
        Self {
            quic_port: 51820,
            enable_mdns: true,
            scan_at_start: true,
            scan_when_hidden: true,
            dial_retries: 0,
            webrtc_session_limit: default_webrtc_session_limit(),
            show_hidden_wifi: false,
            prefer_fast_wifi: false,
            wifi_scan_timeout_secs: wifi_scan_deadline(),
            custom_services: Vec::new(),
            discover_apple_tv: false,
            show_homepod: true,
            show_third_party_airplay: true,
            scan_interval_secs: 0,
            enable_bluetooth: false,
            enable_wifi_direct: false,
            prefer_ipv6: false,
            connection_timeout_secs: 30,
            discovery_timeout_secs: 10,
            lan_latency_threshold_ms: 5,
            enable_remote_control_server: false,
            remote_control_port: 5901,
            enable_vnc_server: false,
            vnc_port: 5900,
            enable_transfer_server: false,
            transfer_port: DEFAULT_TCP_PORT,

            enable_webrtc: true,
            webrtc_signaling_url: "wss://api.nebula-technologies.net/ws".to_string(),
            webrtc_signaling_server_url: "https://api.nebula-technologies.net".to_string(),
            webrtc_client_api_key: String::new(),
            webrtc_stun_url: "stun:54.92.79.99:3478".to_string(),
            webrtc_turn_url: String::new(),
            webrtc_turn_username: String::new(),
            webrtc_turn_password: String::new(),
        }
    }
}

impl NetworkSettings {
    fn validate(&self) -> Result<(), std::io::Error> {
        let mut unique = std::collections::BTreeSet::new();
        if self.custom_services.len() > 12
            || self.custom_services.iter().any(|item| {
                skybridge_core::discovery::service_type(item)
                    .map_or(true, |kind| !unique.insert(kind))
            })
        {
            return Err(invalid_settings_data(
                "invalid or duplicate custom DNS-SD service type",
            ));
        }
        if self.dial_retries > 3
            || !(1..=120).contains(&self.wifi_scan_timeout_secs)
            || ![0, 15, 30, 60, 120, 300].contains(&self.scan_interval_secs)
            || !(1..=120).contains(&self.discovery_timeout_secs)
            || !(1..=120).contains(&self.connection_timeout_secs)
        {
            return Err(invalid_settings_data(
                "invalid discovery interval or connection timeout",
            ));
        }
        if self.quic_port == 0 {
            return Err(invalid_settings_data(
                "network.quic_port must be between 1 and 65535",
            ));
        }

        let enabled_tcp_listeners = [
            (
                "network.remote_control_port",
                self.enable_remote_control_server,
                self.remote_control_port,
            ),
            ("network.vnc_port", self.enable_vnc_server, self.vnc_port),
            (
                "network.transfer_port",
                self.enable_transfer_server,
                self.transfer_port,
            ),
        ];
        let mut occupied_ports = [("network.quic_port", self.quic_port); 4];
        let mut occupied_count = 1;
        for (field, enabled, port) in enabled_tcp_listeners {
            if !enabled {
                continue;
            }
            if port == 0 {
                return Err(invalid_settings_data(format!(
                    "{field} must be between 1 and 65535 while its listener is enabled"
                )));
            }
            if let Some((conflicting_field, _)) = occupied_ports[..occupied_count]
                .iter()
                .find(|(_, occupied_port)| *occupied_port == port)
            {
                return Err(invalid_settings_data(format!(
                    "{field} conflicts with {conflicting_field} on TCP port {port}"
                )));
            }
            occupied_ports[occupied_count] = (field, port);
            occupied_count += 1;
        }
        Ok(())
    }
}

/// Deployment hardening settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentSettings {
    /// Runtime deployment profile.
    #[serde(default)]
    pub profile: DeploymentProfile,
    /// Clipboard behavior for production-facing remote sessions.
    #[serde(default)]
    pub clipboard_policy: ClipboardPolicy,
    /// Force WebRTC into relay-only mode for hardened cloud terminals.
    #[serde(default)]
    pub relay_only_webrtc: bool,
}

impl Default for DeploymentSettings {
    fn default() -> Self {
        Self {
            profile: DeploymentProfile::Desktop,
            clipboard_policy: ClipboardPolicy::Disabled,
            relay_only_webrtc: false,
        }
    }
}

/// Supported deployment profiles.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentProfile {
    /// Traditional desktop/lab deployment.
    #[default]
    Desktop,
    /// Hardened cloud-hosted Linux terminal profile.
    CloudTerminal,
}

/// Clipboard policy for deployment profiles.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClipboardPolicy {
    /// Clipboard sync is available.
    Enabled,
    /// Clipboard sync is intentionally disabled.
    #[default]
    Disabled,
}

/// The on-screen performance display follows the logical corners of the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HudCorner {
    TopLeft,
    #[default]
    TopRight,
    BottomLeft,
    BottomRight,
}

/// Developer settings
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DeveloperSettings {
    /// Machine-local permission to select a hardware capture or encode path.
    pub media_hardware_acceleration: bool,
    pub save_network_stages: bool,
    pub live_metrics: bool,
    pub show_hud: bool,
    pub hud_fps: bool,
    pub hud_memory: bool,
    pub hud_corner: HudCorner,
    /// Detailed diagnostics override the live threshold without replacing the selected level.
    pub verbose_logging: bool,
    /// Log verbosity level
    #[serde(default)]
    pub log_level: LogLevel,
}

impl Default for DeveloperSettings {
    fn default() -> Self {
        Self {
            media_hardware_acceleration: true,
            live_metrics: false,
            save_network_stages: false,
            show_hud: false,
            hud_fps: true,
            hud_memory: true,
            hud_corner: HudCorner::default(),
            verbose_logging: false,
            log_level: LogLevel::default(),
        }
    }
}

impl DeveloperSettings {
    pub fn effective_log_level(&self) -> LogLevel {
        if self.verbose_logging {
            LogLevel::Debug
        } else {
            self.log_level
        }
    }
}

/// Log level preference
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum LogLevel {
    /// Error only
    Error,
    /// Warning and error
    Warn,
    /// Info, warning, and error
    #[default]
    Info,
    /// Debug logging
    Debug,
    /// Trace logging
    Trace,
}

#[cfg(test)]
mod tests {
    use super::{
        AppSettings, MAX_SETTINGS_FILE_BYTES, MissingSettingsPolicy, NetworkSettings,
        RemoteDesktopSettings, SecuritySettings, TransferSettings,
    };
    use skybridge_core::media::AudioMode;
    use skybridge_core::transfer::CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES;
    use std::cell::Cell;
    use std::path::{Path, PathBuf};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let sequence =
                super::SETTINGS_TEMP_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "skybridge-ui-settings-{label}-{}-{sequence}",
                std::process::id()
            ));
            std::fs::create_dir(&path).expect("create isolated settings test directory");
            Self(path)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn desktop_handshake_mode_round_trips_and_restricts_every_transport() {
        use super::{DesktopHandshakeMode::*, WebRtcPqcSuite::*};
        let mut p = SecuritySettings::default();
        assert_eq!(p.desktop_mode(), Compatible);
        for suite in [QPeriaptAbi2, MlKem768, XWing] {
            p.set_desktop_mode(Only(suite));
            p.validate().unwrap();
            let bytes = serde_json::to_vec(&p).unwrap();
            let mut stored: SecuritySettings = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(stored.desktop_mode(), Only(suite));
            let applied = stored.connection_security_policy();
            assert!(applied.handshake.require_pqc);
            assert!(!applied.handshake.allow_classic_fallback);
            assert_eq!(
                applied
                    .local_crypto_suite_policy
                    .control_path_suite_allowlist(),
                [suite.suite_id()]
            );
            assert_eq!(stored.exact_webrtc_suites(), Some(vec![suite.suite_id()]));
            stored.allow_classic_only = true;
            assert!(stored.validate().is_err());
            stored.allow_classic_only = false;
            stored.webrtc_suite = Some(if suite == MlKem768 { XWing } else { MlKem768 });
            assert!(stored.validate().is_err());
        }
        p.set_desktop_mode(Automatic);
        assert!(p.connection_security_policy().handshake.require_pqc);
        assert_eq!(p.exact_webrtc_suites(), None);
        p.set_desktop_mode(Compatible);
        assert!(
            p.connection_security_policy()
                .handshake
                .allow_classic_fallback
        );
        p.set_desktop_mode(ClassicOnly);
        assert!(
            !p.connection_security_policy()
                .local_crypto_suite_policy
                .allows_pqc()
        );
        p.validate().unwrap();
    }

    #[test]
    fn a_webrtc_suite_selection_is_an_additional_single_suite_restriction() {
        use super::WebRtcPqcSuite::*;
        use skybridge_core::crypto::suite::CryptoSuiteId;
        let mut policy = SecuritySettings::default();
        assert!(policy.exact_webrtc_suites().is_none());
        for choice in [MlKem768, XWing] {
            policy.webrtc_suite = Some(choice);
            policy.validate().unwrap();
            assert_eq!(policy.exact_webrtc_suites(), Some(vec![choice.suite_id()]));
        }
        policy.enable_pqc = false;
        assert!(policy.validate().is_err());
        policy.enable_pqc = true;
        policy.webrtc_suite = Some(QPeriaptAbi2);
        assert!(policy.validate().is_err());
        policy.prefer_qperiapt_beta = true;
        policy.allow_classic_only = false;
        policy.validate().unwrap();
        assert_eq!(
            policy.exact_webrtc_suites(),
            Some(vec![CryptoSuiteId::QPeriaptAbi2PolicyBoundAes256GcmMlDsa65])
        );
        policy.webrtc_suite = Some(MlKem768);
        assert!(policy.validate().is_err());
        assert!(serde_json::from_str::<super::WebRtcPqcSuite>(r#""classic""#).is_err());
    }
    #[test]
    fn composite_video_profiles_change_stream_quality_without_granting_screen_or_input_access() {
        let mut prefs = RemoteDesktopSettings::default();
        for (id, size, fps, adaptive) in [
            ("balanced", Some((1920, 1080)), 30, true),
            ("quality", Some((3840, 2160)), 60, false),
            ("performance", Some((5120, 2880)), 120, true),
            ("latency", Some((1920, 1080)), 60, true),
        ] {
            prefs.prefer_apple_encoder = false;
            prefs.apply_video_profile(id).unwrap();
            assert_eq!(prefs.low_latency, id == "latency");
            assert!(!prefs.prefer_apple_encoder);
            assert_eq!(
                (
                    prefs.resolution.size(),
                    prefs.framerate,
                    prefs.adaptive_bitrate
                ),
                (size, fps, adaptive)
            );
            assert!(
                !prefs.allow_screen_sharing
                    && !prefs.allow_control
                    && !prefs.audio_redirection
                    && prefs.require_confirmation
            );
        }
        let old = serde_json::to_value(&prefs).unwrap();
        assert!(prefs.apply_video_profile("unknown").is_err());
        assert_eq!(old, serde_json::to_value(prefs).unwrap());
    }
    #[test]
    fn key_frame_choices_keep_existing_latency_and_encoder_preferences_on_upgrade() {
        let current = RemoteDesktopSettings::default();
        assert_eq!(current.key_frame_interval, 60);
        assert!(!current.low_latency && current.prefer_apple_encoder);
        let mut old = serde_json::to_value(&current).unwrap();
        old.as_object_mut()
            .unwrap()
            .remove("key_frame_interval")
            .unwrap();
        old["low_latency"] = true.into();
        old["prefer_apple_encoder"] = false.into();
        let mut stored: RemoteDesktopSettings = serde_json::from_value(old).unwrap();
        assert!(stored.low_latency && !stored.prefer_apple_encoder);
        assert_eq!(stored.key_frame_interval, 60);
        for k in [0, 29, 31, 60, 180, 240, 270, u32::MAX] {
            stored.key_frame_interval = k;
            assert_eq!(stored.validate().is_ok(), matches!(k, 60 | 180 | 240));
        }
    }
    #[test]
    fn desktop_pointer_accepts_the_mac_interaction_range() {
        for gain in [1, 10, 30, 31, 50] {
            let settings = RemoteDesktopSettings {
                mouse_sensitivity_tenths: gain,
                ..Default::default()
            };
            assert!(
                settings.validate().is_ok(),
                "rejected pointer gain {gain}/10"
            );
        }
        for gain in [0, 51, u8::MAX] {
            let settings = RemoteDesktopSettings {
                mouse_sensitivity_tenths: gain,
                ..Default::default()
            };
            assert!(settings.validate().is_err());
        }
    }
    #[test]
    fn legacy_pointer_defaults_and_invalid_controls() {
        let mut json = serde_json::to_value(RemoteDesktopSettings::default()).unwrap();
        for key in [
            "mouse_acceleration",
            "context_menu",
            "scroll_sensitivity_tenths",
            "double_click_interval_ms",
        ] {
            json.as_object_mut().unwrap().remove(key).unwrap();
        }
        let mut saved: RemoteDesktopSettings = serde_json::from_value(json).unwrap();
        assert!(saved.mouse_acceleration && saved.context_menu && saved.trackpad_gestures);
        assert_eq!(
            (
                saved.scroll_sensitivity_tenths,
                saved.double_click_interval_ms
            ),
            (10, 500)
        );
        for (scroll, interval) in [
            (1, 200),
            (50, 1000),
            (0, 200),
            (51, 900),
            (10, 199),
            (50, 1001),
        ] {
            saved.scroll_sensitivity_tenths = scroll;
            saved.double_click_interval_ms = interval;
            assert_eq!(
                saved.validate().is_ok(),
                matches!((scroll, interval), (1, 200) | (50, 1000))
            );
        }
    }
    #[test]
    fn remote_compression_matches_apple_rate_scale_and_never_exceeds_the_local_cap() {
        let mut prefs = RemoteDesktopSettings::default();
        assert_eq!(prefs.video_bitrate_bps(None), Ok(8_000_000));
        assert_eq!(prefs.video_bitrate_bps(Some(100)), Ok(5_200_000));
        assert_eq!(prefs.video_bitrate_bps(Some(0)), Ok(10_000_000));
        assert!(prefs.video_bitrate_bps(Some(101)).is_err());
        prefs.bandwidth_limit_mbps = 2;
        assert_eq!(prefs.video_bitrate_bps(Some(1)), Ok(2_000_000));
        prefs.mouse_sensitivity_tenths = 0;
        assert!(prefs.validate().is_err());
    }
    #[test]
    fn local_acceleration_limits_host_even_after_selecting_a_video_profile() {
        use skybridge_core::remote::HardwareEncoder;
        let mut settings = AppSettings::default();
        let mut legacy = serde_json::to_value(&settings).unwrap();
        legacy["developer"]
            .as_object_mut()
            .unwrap()
            .remove("media_hardware_acceleration");
        let restored: AppSettings = serde_json::from_value(legacy).unwrap();
        assert!(restored.developer.media_hardware_acceleration);
        settings.remote_desktop.hardware_encoder = HardwareEncoder::Vaapi;
        crate::SettingsChange::MediaHardwareAcceleration(false)
            .apply(&mut settings)
            .unwrap();
        assert_eq!(settings.local_media_encoder(), HardwareEncoder::Software);
        settings
            .remote_desktop
            .apply_video_profile("balanced")
            .unwrap();
        assert_eq!(settings.local_media_encoder(), HardwareEncoder::Software);
        crate::SettingsChange::MediaHardwareAcceleration(true)
            .apply(&mut settings)
            .unwrap();
        assert_eq!(settings.local_media_encoder(), HardwareEncoder::Vaapi);
        settings.remote_desktop.hardware_encoder = HardwareEncoder::Software;
        assert_eq!(settings.local_media_encoder(), HardwareEncoder::Software);
    }

    #[test]
    fn legacy_remote_files_keep_the_global_capability_and_local_permission_independent() {
        let current = AppSettings::default();
        let mut document = serde_json::to_value(&current).unwrap();
        document["remote_desktop"]
            .as_object_mut()
            .unwrap()
            .remove("enable_file_transfer");
        let mut settings: AppSettings = serde_json::from_value(document).unwrap();
        assert!(settings.allows_webrtc_files());
        settings.remote_desktop.enable_file_transfer = false;
        assert!(!settings.allows_webrtc_files());
        crate::SettingsChange::ResetRemotePreferences
            .apply(&mut settings)
            .unwrap();
        assert!(
            !settings.allows_webrtc_files(),
            "a video reset must preserve the local file restriction"
        );
        crate::settings::PortablePreferences::capture(&current)
            .apply(&mut settings)
            .unwrap();
        assert!(
            !settings.allows_webrtc_files(),
            "portable preferences must preserve the local file restriction"
        );

        assert!(
            settings
                .device
                .capabilities
                .contains(&skybridge_core::discovery::DeviceCapability::FileTransfer)
        );
        settings
            .device
            .capabilities
            .retain(|cap| *cap != skybridge_core::discovery::DeviceCapability::FileTransfer);
        settings.remote_desktop.enable_file_transfer = true;
        assert!(!settings.allows_webrtc_files());
    }

    #[test]
    fn general_preferences_round_trip_without_changing_security_or_device_identity() {
        let legacy: super::AppearanceSettings = serde_json::from_str("{}").unwrap();
        assert!(legacy.show_device_details && legacy.system_notifications);
        assert!(legacy.show_connection_stats);
        assert_eq!(legacy.language, super::InterfaceLanguage::System);
        let mut settings = super::AppSettings {
            appearance: legacy,
            ..Default::default()
        };
        let secure = serde_json::to_value(&settings.security).unwrap();
        let device = serde_json::to_value(&settings.device).unwrap();
        for change in [
            crate::SettingsChange::Language(super::InterfaceLanguage::English),
            crate::SettingsChange::Notifications(false),
            crate::SettingsChange::ShowDeviceDetails(false),
            crate::SettingsChange::ShowConnectionStats(false),
        ] {
            change.apply(&mut settings).unwrap();
        }
        let parsed: super::AppSettings =
            serde_json::from_slice(&serde_json::to_vec(&settings).unwrap()).unwrap();
        assert_eq!(
            parsed.appearance.language,
            super::InterfaceLanguage::English
        );
        assert!(!parsed.appearance.show_device_details && !parsed.appearance.system_notifications);
        assert!(!parsed.appearance.show_connection_stats);
        assert_eq!(serde_json::to_value(parsed.security).unwrap(), secure);
        assert_eq!(serde_json::to_value(parsed.device).unwrap(), device);
    }

    #[test]
    fn existing_appearance_keeps_weather_opt_in_and_round_trips_explicit_effects() {
        let old: super::AppearanceSettings = serde_json::from_str(r#"{"mode":"dark"}"#).unwrap();
        assert_eq!(old.mode, super::AppearanceMode::Dark);
        assert_eq!(old.wallpaper, super::WallpaperTheme::StarryNight);
        assert!(old.glass && old.animations);
        assert!(!old.realtime_weather);
        let mut current = AppSettings {
            appearance: old,
            ..AppSettings::default()
        };
        for change in [
            crate::SettingsChange::Wallpaper(super::WallpaperTheme::Aurora),
            crate::SettingsChange::RealtimeWeather(true),
            crate::SettingsChange::Animations(false),
            crate::SettingsChange::Glass(false),
        ] {
            change.apply(&mut current).unwrap();
        }
        let restored: AppSettings =
            serde_json::from_slice(&serde_json::to_vec(&current).unwrap()).unwrap();
        assert_eq!(restored.appearance, current.appearance);
        assert_eq!(restored.appearance.wallpaper, super::WallpaperTheme::Aurora);
        assert!(restored.appearance.realtime_weather);
        assert!(!restored.appearance.animations && !restored.appearance.glass);
    }

    fn settings_value() -> serde_json::Value {
        serde_json::to_value(TransferSettings::default()).expect("serialize transfer settings")
    }

    #[test]
    fn new_transfer_settings_follow_mac_defaults_without_changing_saved_preferences() {
        let settings = TransferSettings::default();
        assert_eq!(settings.chunk_size_kib, 128);
        assert_eq!(settings.chunk_size_bytes(), 128 * 1024);
        assert_eq!(settings.max_concurrent, 3);
        assert!(settings.keep_history);
        assert!(!settings.auto_accept_trusted && settings.confirm_overwrite);

        let mut saved = settings_value();
        saved["chunk_size_kib"] = serde_json::json!(512);
        saved["max_concurrent"] = serde_json::json!(8);
        saved["keep_history"] = serde_json::json!(false);
        let restored: TransferSettings = serde_json::from_value(saved.clone()).unwrap();
        assert_eq!(
            restored.chunk_size_bytes(),
            CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES
        );
        assert_eq!(restored.max_concurrent, 8);
        assert!(!restored.keep_history);
        saved.as_object_mut().unwrap().remove("keep_history");
        let legacy: TransferSettings = serde_json::from_value(saved).unwrap();
        assert!(!legacy.keep_history);
    }

    #[test]
    fn transfer_settings_serialize_only_the_kib_field() {
        let value = settings_value();
        assert_eq!(value["chunk_size_kib"], 128);
        assert!(value.get("chunk_size_mb").is_none());
    }

    #[test]
    fn legacy_megabyte_chunk_setting_migrates_to_wire_maximum() {
        let mut value = settings_value();
        let object = value.as_object_mut().expect("settings object");
        object.remove("chunk_size_kib");
        object.insert("chunk_size_mb".to_string(), serde_json::json!(2));

        let settings: TransferSettings =
            serde_json::from_value(value).expect("migrate legacy settings");
        assert_eq!(
            settings.chunk_size_kib,
            CROSS_PLATFORM_MAX_CHUNK_SIZE_BYTES / 1024
        );
    }

    #[test]
    fn ambiguous_or_out_of_range_chunk_settings_are_rejected() {
        let mut both = settings_value();
        both.as_object_mut()
            .expect("settings object")
            .insert("chunk_size_mb".to_string(), serde_json::json!(2));
        assert!(serde_json::from_value::<TransferSettings>(both).is_err());

        let mut oversized = settings_value();
        oversized
            .as_object_mut()
            .expect("settings object")
            .insert("chunk_size_kib".to_string(), serde_json::json!(513));
        assert!(serde_json::from_value::<TransferSettings>(oversized).is_err());
    }

    #[test]
    fn canonical_validation_accepts_exact_resource_boundaries() {
        let mut settings = AppSettings::default();
        settings.transfer.zstd_level = 1;
        settings.transfer.max_concurrent = 1;
        settings.transfer.max_parallel_chunks = 1;
        settings.remote_desktop.bitrate_mbps = 1;
        settings.remote_desktop.framerate = 1;
        settings.remote_desktop.quality = 1;
        settings.validate().expect("minimum boundaries");

        settings.transfer.zstd_level = 22;
        settings.transfer.max_concurrent = 8;
        settings.transfer.max_parallel_chunks = 8;
        settings.remote_desktop.bitrate_mbps = 100;
        settings.remote_desktop.framerate = 120;
        settings.remote_desktop.quality = 51;
        settings.validate().expect("maximum boundaries");
    }

    #[test]
    fn qperiapt_beta_settings_are_explicit_strict_and_backward_compatible() {
        let mut legacy = serde_json::to_value(SecuritySettings::default()).expect("security JSON");
        legacy
            .as_object_mut()
            .expect("security object")
            .remove("prefer_qperiapt_beta");
        let decoded: SecuritySettings =
            serde_json::from_value(legacy).expect("legacy settings remain readable");
        assert!(!decoded.prefer_qperiapt_beta);

        let mut settings = AppSettings::default();
        settings.security.prefer_qperiapt_beta = true;
        assert!(settings.validate().is_err());

        settings.security.allow_classic_only = false;
        settings.validate().expect("strict Q-Periapt beta settings");

        settings.security.enable_pqc = false;
        assert!(settings.validate().is_err());
    }

    #[test]
    fn canonical_validation_rejects_out_of_range_and_overflowing_resources() {
        let mut settings = AppSettings::default();
        settings.transfer.zstd_level = 0;
        assert!(settings.validate().is_err());
        settings.transfer.zstd_level = 23;
        assert!(settings.validate().is_err());

        settings = AppSettings::default();
        settings.transfer.max_concurrent = 0;
        assert!(settings.validate().is_err());
        settings.transfer.max_concurrent = 9;
        assert!(settings.validate().is_err());
        settings.transfer.max_concurrent = usize::MAX;
        settings.transfer.max_parallel_chunks = 2;
        assert!(
            settings
                .validate()
                .expect_err("concurrency multiplication must be checked")
                .to_string()
                .contains("overflows")
        );

        settings = AppSettings::default();
        settings.remote_desktop.bitrate_mbps = 0;
        assert!(settings.validate().is_err());
        settings.remote_desktop.bitrate_mbps = 101;
        assert!(settings.validate().is_err());
        settings.remote_desktop.bitrate_mbps = u32::MAX;
        assert!(
            settings
                .validate()
                .expect_err("bitrate multiplication must be checked")
                .to_string()
                .contains("overflows")
        );

        settings = AppSettings::default();
        settings.remote_desktop.framerate = 0;
        assert!(settings.validate().is_err());
        settings.remote_desktop.framerate = 121;
        assert!(settings.validate().is_err());
        settings.remote_desktop.framerate = u32::MAX;
        assert!(
            settings
                .validate()
                .expect_err("keyframe arithmetic must be checked")
                .to_string()
                .contains("overflows")
        );
    }

    #[test]
    fn canonical_validation_rejects_zero_and_conflicting_enabled_listener_ports() {
        let mut settings = AppSettings::default();
        settings.network.quic_port = 0;
        assert!(settings.validate().is_err());

        settings = AppSettings::default();
        settings.network.enable_remote_control_server = true;
        settings.network.remote_control_port = 0;
        assert!(settings.validate().is_err());

        settings = AppSettings::default();
        settings.network.enable_remote_control_server = true;
        settings.network.remote_control_port = settings.network.quic_port;
        let error = settings
            .validate()
            .expect_err("a TCP listener cannot reuse the control listener port");
        assert!(error.to_string().contains("conflicts"));

        settings = AppSettings::default();
        settings.network.enable_remote_control_server = true;
        settings.network.enable_vnc_server = true;
        settings.network.vnc_port = settings.network.remote_control_port;
        assert!(settings.validate().is_err());

        settings = AppSettings::default();
        settings.network.enable_remote_control_server = true;
        settings.network.enable_vnc_server = true;
        settings.network.enable_transfer_server = true;
        settings
            .validate()
            .expect("distinct enabled listener ports");

        settings = AppSettings::default();
        settings.network.remote_control_port = 0;
        settings.network.vnc_port = settings.network.quic_port;
        settings.network.transfer_port = settings.network.quic_port;
        settings
            .validate()
            .expect("disabled listeners do not reserve their configured ports");
    }

    #[test]
    fn invalid_network_semantics_fail_before_identity_sync() {
        let directory = TestDirectory::new("network-semantic-invalid");
        let path = directory.path("settings.json");
        let mut value = serde_json::to_value(AppSettings::default()).expect("settings JSON");
        value["network"]["enable_transfer_server"] = serde_json::json!(true);
        value["network"]["transfer_port"] = value["network"]["quic_port"].clone();
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&value).expect("invalid network settings JSON"),
        )
        .expect("invalid network settings fixture");
        let before = std::fs::read(&path).expect("fixture bytes");
        let sync_called = Cell::new(false);

        let error =
            AppSettings::load_with_identity_sync(&path, MissingSettingsPolicy::ReturnError, |_| {
                sync_called.set(true);
                Ok(false)
            })
            .expect_err("invalid network semantics must make the runtime snapshot Invalid");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(!sync_called.get());
        assert_eq!(std::fs::read(&path).expect("unchanged fixture"), before);
    }

    #[test]
    fn settings_reader_enforces_exact_file_size_budget() {
        let directory = TestDirectory::new("file-budget");
        let exact = directory.path("exact.json");
        std::fs::write(&exact, vec![b' '; MAX_SETTINGS_FILE_BYTES as usize])
            .expect("exact-size fixture");
        assert_eq!(
            AppSettings::read_settings_file(&exact)
                .expect("exact file budget")
                .len(),
            MAX_SETTINGS_FILE_BYTES as usize
        );

        let oversized = directory.path("oversized.json");
        std::fs::write(&oversized, vec![b' '; MAX_SETTINGS_FILE_BYTES as usize + 1])
            .expect("oversized fixture");
        let error = AppSettings::read_settings_file(&oversized)
            .expect_err("file budget plus one must fail before decoding");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

        let mut grown_file = std::fs::File::open(&oversized).expect("growth fixture");
        let error = AppSettings::read_bounded_utf8(&mut grown_file, 0, &oversized)
            .expect_err("actual bytes above the budget must fail even if metadata was stale");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn semantic_validation_fails_before_identity_sync_or_persistence() {
        let directory = TestDirectory::new("semantic-invalid");
        let path = directory.path("settings.json");
        let mut value = serde_json::to_value(AppSettings::default()).expect("settings JSON");
        value["remote_desktop"]["bitrate_mbps"] = serde_json::json!(0);
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(&value).expect("invalid settings JSON"),
        )
        .expect("invalid settings fixture");
        let before = std::fs::read(&path).expect("fixture bytes");
        let sync_called = Cell::new(false);

        let error =
            AppSettings::load_with_identity_sync(&path, MissingSettingsPolicy::ReturnError, |_| {
                sync_called.set(true);
                Ok(false)
            })
            .expect_err("semantic invalidity must make the runtime snapshot Invalid");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(!sync_called.get());
        assert_eq!(std::fs::read(&path).expect("unchanged fixture"), before);
    }

    #[test]
    fn invalid_settings_cannot_overwrite_a_valid_file() {
        let directory = TestDirectory::new("invalid-save");
        let path = directory.path("settings.json");
        AppSettings::default()
            .save_to_path(&path)
            .expect("valid initial settings");
        let before = std::fs::read(&path).expect("valid settings bytes");
        let mut invalid = AppSettings::default();
        invalid.transfer.max_parallel_chunks = 0;

        let error = invalid
            .save_to_path(&path)
            .expect_err("invalid settings must fail before the atomic writer");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).expect("preserved settings"), before);
    }

    #[test]
    fn oversized_encoded_settings_cannot_overwrite_a_valid_file() {
        let directory = TestDirectory::new("oversized-save");
        let path = directory.path("settings.json");
        AppSettings::default()
            .save_to_path(&path)
            .expect("valid initial settings");
        let before = std::fs::read(&path).expect("valid settings bytes");
        let mut oversized = AppSettings::default();
        oversized.device.name = "x".repeat(MAX_SETTINGS_FILE_BYTES as usize);

        let error = oversized
            .save_to_path(&path)
            .expect_err("oversized encoded settings must fail before the atomic writer");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(std::fs::read(&path).expect("preserved settings"), before);
    }

    #[test]
    fn only_missing_settings_use_defaults_and_persist_identity_sync() {
        let directory = TestDirectory::new("missing");
        let path = directory.path("settings.json");
        let settings = AppSettings::load_with_identity_sync(
            &path,
            MissingSettingsPolicy::UseDefaults,
            |settings| {
                settings.device.device_id = "local-device".to_string();
                settings.device.public_key_fingerprint = "local-fingerprint".to_string();
                Ok(true)
            },
        )
        .expect("missing settings should create synchronized defaults");
        assert_eq!(settings.device.device_id, "local-device");
        assert_eq!(settings.device.public_key_fingerprint, "local-fingerprint");

        let persisted = std::fs::read_to_string(&path).expect("persisted settings");
        let persisted: AppSettings = serde_json::from_str(&persisted).expect("valid JSON settings");
        assert_eq!(persisted.device.device_id, "local-device");
        assert_eq!(persisted.device.public_key_fingerprint, "local-fingerprint");
        assert_eq!(
            std::fs::read_dir(&directory.0)
                .expect("settings directory")
                .count(),
            1,
            "atomic save must not leave a temporary file"
        );
    }

    #[test]
    fn audio_settings_default_to_opt_out_low_latency() {
        let settings = RemoteDesktopSettings::default();
        assert!(
            !settings.audio_redirection,
            "audio leaves the machine, so it must be opt-in"
        );
        assert_eq!(settings.audio_mode, AudioMode::LowLatency);
    }

    #[test]
    fn settings_written_before_audio_existed_still_load() {
        // A settings file from a build with no audio fields must keep working,
        // and must come back with audio off rather than silently enabled.
        let legacy = serde_json::json!({
            "codec": "H264",
            "hardware_encoder": "Auto",
            "preset": "Fast",
            "bitrate_mbps": 8,
            "framerate": 30,
            "quality": 23,
            "low_latency": true,
            "tune_screen": true,
            "show_cursor": true,
            "capture_audio": false,
            "allow_control": false,
            "require_confirmation": true
        });
        let settings: RemoteDesktopSettings =
            serde_json::from_value(legacy).expect("legacy settings must load");

        assert!(settings.enable_udp_transport);
        assert!(!settings.allows_desktop_audio() && !settings.allows_webrtc_screen());
        assert!(!settings.audio_redirection);
        assert_eq!(settings.audio_mode, AudioMode::LowLatency);
        assert!(!settings.allow_screen_sharing);
    }

    #[test]
    fn the_audio_mode_persists_with_the_shared_wire_spelling() {
        let settings = RemoteDesktopSettings {
            audio_redirection: true,
            audio_mode: AudioMode::HighFidelity,
            ..Default::default()
        };

        let json = serde_json::to_value(&settings).expect("serialize");
        assert_eq!(json["audio_redirection"], serde_json::json!(true));
        assert_eq!(json["audio_mode"], serde_json::json!("high-fidelity"));

        let reparsed: RemoteDesktopSettings = serde_json::from_value(json).expect("round trip");
        assert!(reparsed.audio_redirection);
        assert_eq!(reparsed.audio_mode, AudioMode::HighFidelity);
    }

    #[test]
    fn malformed_and_non_utf8_settings_fail_before_identity_sync() {
        for (name, contents) in [
            ("malformed.json", b"{not-json".as_slice()),
            ("non-utf8.json", &[0xff, 0xfe, 0xfd]),
        ] {
            let directory = TestDirectory::new(name);
            let path = directory.path(name);
            std::fs::write(&path, contents).expect("write invalid settings fixture");
            let sync_called = Cell::new(false);
            let error = AppSettings::load_with_identity_sync(
                &path,
                MissingSettingsPolicy::UseDefaults,
                |_| {
                    sync_called.set(true);
                    Ok(false)
                },
            )
            .expect_err("existing invalid settings must not default");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(!sync_called.get());
            assert!(error.to_string().contains(&path.display().to_string()));
        }
    }

    #[test]
    fn existing_unreadable_path_does_not_take_the_missing_file_branch() {
        let directory = TestDirectory::new("unreadable");
        let path = directory.path("settings.json");
        std::fs::create_dir(&path).expect("directory masquerading as settings file");
        let sync_called = Cell::new(false);
        let error =
            AppSettings::load_with_identity_sync(&path, MissingSettingsPolicy::UseDefaults, |_| {
                sync_called.set(true);
                Ok(false)
            })
            .expect_err("an unreadable existing path must fail");
        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(!sync_called.get());
    }

    #[test]
    fn explicit_path_load_never_defaults_a_missing_file() {
        let directory = TestDirectory::new("explicit-missing");
        let path = directory.path("settings.json");
        let error =
            AppSettings::load_with_identity_sync(&path, MissingSettingsPolicy::ReturnError, |_| {
                panic!("identity sync must not run for a missing explicit path")
            })
            .expect_err("explicit missing path must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn identity_sync_failure_preserves_existing_settings_bytes() {
        let directory = TestDirectory::new("identity-failure");
        let path = directory.path("settings.json");
        let original = AppSettings::default();
        original.save_to_path(&path).expect("initial settings save");
        let before = std::fs::read(&path).expect("initial settings bytes");

        let error =
            AppSettings::load_with_identity_sync(&path, MissingSettingsPolicy::ReturnError, |_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "identity store unavailable",
                ))
            })
            .expect_err("identity synchronization must fail closed");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read(&path).expect("settings after failure"),
            before
        );
    }

    #[test]
    fn project_directory_and_override_errors_are_explicit() {
        let error = AppSettings::settings_path_from_config_dir(None, None)
            .expect_err("missing project directory must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);

        let explicit = PathBuf::from("/tmp/skybridge-explicit-settings.json");
        assert_eq!(
            AppSettings::settings_path_from_config_dir(Some(explicit.clone()), None)
                .expect("explicit path does not require ProjectDirs"),
            explicit
        );
        assert!(AppSettings::settings_override_path_from(Ok("   ".to_string())).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_override_and_extension_are_rejected() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let non_unicode = OsString::from_vec(vec![0xff]);
        let error = AppSettings::settings_override_path_from(Err(std::env::VarError::NotUnicode(
            non_unicode.clone(),
        )))
        .expect_err("non-UTF-8 override must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

        let path = Path::new("settings").with_extension(non_unicode);
        let error = AppSettings::settings_format(&path)
            .err()
            .expect("non-UTF-8 extension must fail");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn atomic_settings_save_uses_private_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDirectory::new("permissions");
        let path = directory.path("settings.json");
        std::fs::write(&path, b"legacy settings bytes").expect("legacy settings fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("make legacy settings over-permissive");
        AppSettings::default()
            .save_to_path(&path)
            .expect("atomic settings save");
        let mode = std::fs::metadata(&path)
            .expect("settings metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn loading_unchanged_identity_hardens_legacy_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDirectory::new("legacy-permissions");
        let path = directory.path("settings.json");
        AppSettings::default()
            .save_to_path(&path)
            .expect("initial settings save");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("make legacy settings over-permissive");
        let before = std::fs::read(&path).expect("legacy settings bytes");

        AppSettings::load_with_identity_sync(&path, MissingSettingsPolicy::ReturnError, |_| {
            Ok(false)
        })
        .expect("legacy settings permissions should be hardened during load");

        let mode = std::fs::metadata(&path)
            .expect("settings metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            std::fs::read(&path).expect("hardened settings bytes"),
            before,
            "permission migration must not rewrite unchanged settings"
        );
    }

    #[test]
    fn network_settings_debug_redacts_credentials_and_endpoint_values() {
        let settings = NetworkSettings {
            webrtc_signaling_url: "wss://example.invalid/ws?secret=query-secret".to_string(),
            webrtc_signaling_server_url: "https://example.invalid/api?token=query-token"
                .to_string(),
            webrtc_client_api_key: "client-api-key-secret".to_string(),
            webrtc_stun_url: "stun:stun-secret.example.invalid:3478".to_string(),
            webrtc_turn_url: "turn:turn-secret.example.invalid:3478".to_string(),
            webrtc_turn_username: "turn-user-secret".to_string(),
            webrtc_turn_password: "turn-password-secret".to_string(),
            ..NetworkSettings::default()
        };

        let output = format!("{settings:?}");
        for secret in [
            "query-secret",
            "query-token",
            "client-api-key-secret",
            "stun-secret.example.invalid",
            "turn-secret.example.invalid",
            "turn-user-secret",
            "turn-password-secret",
        ] {
            assert!(!output.contains(secret), "debug output exposed {secret}");
        }
        assert!(output.contains("[REDACTED]"));
    }
}
