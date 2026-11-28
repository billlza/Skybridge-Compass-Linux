//! Device Discovery Manager
//!
//! Unified device discovery across multiple channels (mDNS, Bluetooth, Wi-Fi Direct).

use std::sync::Arc;
use std::time::Instant;
use tracing::info;

use super::mdns::{MDNS_OPERATION_TIMEOUT, MdnsAdvertiser, MdnsBrowser};
use super::types::{DeviceCapability, DiscoveredDevice, Platform};
use crate::p2p::HandshakeDriver;
use crate::remote::supported_remote_video_formats;

type DeviceDiscoveredHandler = Arc<dyn Fn(&DiscoveredDevice) + Send + Sync>;
type DeviceRemovedHandler = Arc<dyn Fn(&str) + Send + Sync>;

/// Discovery configuration
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryConfig {
    /// Enable mDNS discovery
    pub enable_mdns: bool,
    /// Enable Bluetooth discovery
    pub enable_bluetooth: bool,
    /// Enable Wi-Fi Direct discovery
    pub enable_wifi_direct: bool,
    /// Discovery timeout in seconds
    pub discovery_timeout_secs: u32,
    /// Prefer IPv6
    pub prefer_ipv6: bool,
    /// Remote-control service port (for _skybridge-rd._tcp advertisement)
    pub remote_port: Option<u16>,
    /// File transfer service port (for _skybridge-xfer._tcp advertisement)
    pub transfer_port: Option<u16>,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            enable_mdns: true,
            enable_bluetooth: false,
            enable_wifi_direct: false,
            discovery_timeout_secs: 10,
            prefer_ipv6: false,
            remote_port: None,
            transfer_port: None,
        }
    }
}

/// Device discovery manager
pub struct DeviceDiscoveryManager {
    /// Local device info
    local_device: DiscoveredDevice,
    /// mDNS browser
    browser: Option<MdnsBrowser>,
    /// mDNS advertiser
    advertiser: Option<MdnsAdvertiser>,
    /// Discovery callback
    on_device_discovered: Option<DeviceDiscoveredHandler>,
    /// Removal callback
    on_device_removed: Option<DeviceRemovedHandler>,
    browse_requested: bool,
    /// Running state
    is_running: bool,
    /// Current port
    current_port: u16,
    /// Configuration
    config: DiscoveryConfig,
}

impl DeviceDiscoveryManager {
    /// Create a new discovery manager
    pub fn new(device_id: String, device_name: String, public_key_fingerprint: String) -> Self {
        let mut local_device = DiscoveredDevice::new(
            device_id,
            device_name,
            public_key_fingerprint,
            Platform::Ubuntu,
        );

        // Set default capabilities
        local_device.capabilities = vec![
            DeviceCapability::FileTransfer,
            DeviceCapability::RemoteDesktopView,
            DeviceCapability::RemoteDesktopControl,
            DeviceCapability::Clipboard,
        ];

        local_device.supported_suites = HandshakeDriver::runtime_advertised_crypto_suites();
        local_device.remote_video_formats = supported_remote_video_formats();

        Self {
            local_device,
            browser: None,
            advertiser: None,
            on_device_discovered: None,
            on_device_removed: None,
            browse_requested: true,
            is_running: false,
            current_port: 0,
            config: DiscoveryConfig::default(),
        }
    }

    /// Create with custom configuration
    pub fn with_config(
        device_id: String,
        device_name: String,
        public_key_fingerprint: String,
        config: DiscoveryConfig,
    ) -> Self {
        let mut manager = Self::new(device_id, device_name, public_key_fingerprint);
        manager.config = config;
        manager
    }

    /// Update configuration
    pub fn set_config(
        &mut self,
        config: DiscoveryConfig,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.set_config_transactionally(config, Self::stop, Self::start)
    }

    fn set_config_transactionally<Stop, Start>(
        &mut self,
        config: DiscoveryConfig,
        mut stop: Stop,
        mut start: Start,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        Stop: FnMut(&mut Self) -> Result<(), Box<dyn std::error::Error>>,
        Start: FnMut(&mut Self, u16) -> Result<(), Box<dyn std::error::Error>>,
    {
        if !self.is_running {
            self.config = config;
            return Ok(());
        }

        let previous_config = self.config.clone();
        let port = self.current_port;
        if let Err(primary_error) = stop(self) {
            self.config = previous_config;
            let rollback = if self.is_running {
                Ok(())
            } else {
                start(self, port)
            };
            return Err(Self::transaction_error(
                "discovery configuration stop",
                primary_error,
                rollback,
            ));
        }

        self.config = config;
        if let Err(primary_error) = start(self, port) {
            self.config = previous_config;
            let rollback = start(self, port);
            return Err(Self::transaction_error(
                "discovery configuration restart",
                primary_error,
                rollback,
            ));
        }
        Ok(())
    }

    fn transaction_error(
        operation: &str,
        primary_error: Box<dyn std::error::Error>,
        rollback: Result<(), Box<dyn std::error::Error>>,
    ) -> Box<dyn std::error::Error> {
        let rollback_context = match rollback {
            Ok(()) => "; previous state restored".to_string(),
            Err(rollback_error) => format!("; rollback failed: {rollback_error}"),
        };
        Box::new(std::io::Error::other(format!(
            "{operation} failed: {primary_error}{rollback_context}"
        )))
    }

    /// Set device discovered callback
    pub fn on_device_discovered<F>(&mut self, callback: F)
    where
        F: Fn(&DiscoveredDevice) + Send + Sync + 'static,
    {
        self.on_device_discovered = Some(Arc::new(callback));
    }

    /// Set device removed callback
    pub fn on_device_removed<F>(&mut self, callback: F)
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.on_device_removed = Some(Arc::new(callback));
    }

    /// Start discovery
    pub fn start(&mut self, port: u16) -> Result<(), Box<dyn std::error::Error>> {
        if self.is_running {
            return Ok(());
        }

        info!("Starting device discovery on port {}", port);
        // Start mDNS if enabled
        if self.config.enable_mdns {
            self.start_mdns(port)?;
        }

        // Start Bluetooth if enabled
        if self.config.enable_bluetooth
            && let Err(error) = self.start_bluetooth()
        {
            let rollback_error = self.stop().err();
            return Err(Self::startup_error("Bluetooth", error, rollback_error));
        }

        // Start Wi-Fi Direct if enabled
        if self.config.enable_wifi_direct
            && let Err(error) = self.start_wifi_direct()
        {
            let rollback_error = self.stop().err();
            return Err(Self::startup_error("Wi-Fi Direct", error, rollback_error));
        }

        self.current_port = port;
        self.is_running = true;
        Ok(())
    }

    fn startup_error(
        component: &str,
        error: Box<dyn std::error::Error>,
        rollback_error: Option<Box<dyn std::error::Error>>,
    ) -> Box<dyn std::error::Error> {
        let rollback_context = rollback_error
            .map(|rollback| format!("; rollback failed: {rollback}"))
            .unwrap_or_default();
        Box::new(std::io::Error::other(format!(
            "{component} discovery startup failed: {error}{rollback_context}"
        )))
    }

    fn create_browser(&self) -> Result<MdnsBrowser, Box<dyn std::error::Error>> {
        let mut browser = MdnsBrowser::new()?;
        browser.set_local_identity(&self.local_device);

        // Wire up callbacks
        if let Some(ref callback) = self.on_device_discovered {
            browser.set_on_discovered(callback.clone());
        }
        if let Some(ref callback) = self.on_device_removed {
            browser.set_on_removed(callback.clone());
        }

        browser.start_browse()?;
        Ok(browser)
    }

    /// Whether the process currently owns a running mDNS browser.
    pub fn is_browsing(&self) -> bool {
        self.browser.is_some()
    }

    /// Browsing may stop while our advertised TCP/QUIC endpoints remain available.
    pub fn set_browsing(&mut self, enabled: bool) -> Result<(), Box<dyn std::error::Error>> {
        if self.is_running && self.config.enable_mdns {
            if enabled && self.browser.is_none() {
                self.browser = Some(self.create_browser()?);
            } else if !enabled && let Some(browser) = self.browser.take() {
                browser.stop_until(Instant::now() + MDNS_OPERATION_TIMEOUT)?;
            }
        }
        self.browse_requested = enabled;
        Ok(())
    }

    fn start_mdns(&mut self, port: u16) -> Result<(), Box<dyn std::error::Error>> {
        let browser = self
            .browse_requested
            .then(|| self.create_browser())
            .transpose()?;

        // Start mDNS advertiser
        let mut advertiser = match MdnsAdvertiser::new() {
            Ok(advertiser) => advertiser,
            Err(error) => {
                let deadline = Instant::now() + MDNS_OPERATION_TIMEOUT;
                let rollback_error = browser.and_then(|b| b.stop_until(deadline).err());
                return Err(Self::startup_error(
                    "mDNS advertiser",
                    Box::new(error),
                    rollback_error.map(|error| Box::new(error) as Box<dyn std::error::Error>),
                ));
            }
        };
        let remote_port = self.config.remote_port;
        if let Err(error) = advertiser.advertise(
            &self.local_device,
            port,
            remote_port,
            self.config.transfer_port,
        ) {
            let deadline = Instant::now() + MDNS_OPERATION_TIMEOUT;
            let mut rollback_failures = Vec::new();
            if let Err(error) = advertiser.shutdown_until(deadline) {
                rollback_failures.push(error.to_string());
            }
            if let Some(browser) = browser
                && let Err(error) = browser.stop_until(deadline)
            {
                rollback_failures.push(error.to_string());
            }
            let rollback_error = (!rollback_failures.is_empty()).then(|| {
                Box::new(std::io::Error::other(rollback_failures.join(" | ")))
                    as Box<dyn std::error::Error>
            });
            return Err(Self::startup_error(
                "mDNS advertisement",
                Box::new(error),
                rollback_error,
            ));
        }
        self.browser = browser;
        self.advertiser = Some(advertiser);

        info!("mDNS discovery started");
        Ok(())
    }

    /// Start Bluetooth discovery.
    ///
    /// Ubuntu currently has no stable cross-distro BLE discovery backend wired in this crate;
    /// reject the unsupported configuration before reporting discovery startup success.
    fn start_bluetooth(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Bluetooth discovery is not implemented on this Ubuntu build",
        )))
    }

    /// Start Wi-Fi Direct discovery.
    ///
    /// Ubuntu currently relies on mDNS for interoperability; reject the unsupported
    /// configuration before reporting discovery startup success.
    fn start_wifi_direct(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Wi-Fi Direct discovery is not implemented on this Ubuntu build",
        )))
    }

    /// Stop discovery
    pub fn stop(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        self.stop_until(Instant::now() + MDNS_OPERATION_TIMEOUT)
    }

    /// Stop discovery before one absolute deadline shared by every mDNS cleanup operation.
    ///
    /// Cleanup requests are still attempted after the deadline has elapsed, but status waits use
    /// a zero duration so callers never receive a fresh per-component timeout budget.
    pub fn stop_until(&mut self, deadline: Instant) -> Result<(), Box<dyn std::error::Error>> {
        if !self.is_running && self.advertiser.is_none() && self.browser.is_none() {
            return Ok(());
        }

        info!("Stopping device discovery");

        let mut failures = Vec::new();
        if let Some(advertiser) = self.advertiser.take()
            && let Err(error) = advertiser.shutdown_until(deadline)
        {
            failures.push(error.to_string());
        }

        if let Some(browser) = self.browser.take()
            && let Err(error) = browser.stop_until(deadline)
        {
            failures.push(error.to_string());
        }
        self.is_running = false;
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Box::new(std::io::Error::other(format!(
                "discovery shutdown failed: {}",
                failures.join(" | ")
            ))))
        }
    }

    /// Re-advertise with current device info (call after updating name/capabilities)
    pub fn re_advertise(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let device = self.local_device.clone();
        if let Some(ref mut advertiser) = self.advertiser {
            advertiser.re_advertise(&device)?;
            info!("Re-advertised with updated device info");
        }
        if let Some(browser) = &self.browser {
            browser.set_local_identity(&device);
        }
        Ok(())
    }

    fn set_local_device_transactionally<Apply>(
        &mut self,
        updated_device: DiscoveredDevice,
        operation: &str,
        mut apply: Apply,
    ) -> Result<(), Box<dyn std::error::Error>>
    where
        Apply: FnMut(&mut Self, &DiscoveredDevice) -> Result<(), Box<dyn std::error::Error>>,
    {
        let previous_device = self.local_device.clone();
        if let Err(primary_error) = apply(self, &updated_device) {
            let rollback = apply(self, &previous_device);
            return Err(Self::transaction_error(operation, primary_error, rollback));
        }
        self.local_device = updated_device;
        if let Some(browser) = &self.browser {
            browser.set_local_identity(&self.local_device);
        }
        Ok(())
    }

    fn apply_advertisement(
        &mut self,
        device: &DiscoveredDevice,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(ref mut advertiser) = self.advertiser {
            advertiser.re_advertise(device)?;
            info!("Re-advertised with updated device info");
        }
        Ok(())
    }

    /// Get all discovered devices
    pub async fn devices(&self) -> Vec<DiscoveredDevice> {
        if let Some(browser) = &self.browser {
            browser.devices().await
        } else {
            Vec::new()
        }
    }

    /// Get online devices only
    pub async fn online_devices(&self) -> Vec<DiscoveredDevice> {
        if let Some(browser) = &self.browser {
            browser.online_devices().await
        } else {
            Vec::new()
        }
    }

    /// Get device by ID
    pub async fn get_device(&self, device_id: &str) -> Option<DiscoveredDevice> {
        if let Some(browser) = &self.browser {
            browser.get_device(device_id).await
        } else {
            None
        }
    }

    /// Get local device info
    pub fn local_device(&self) -> &DiscoveredDevice {
        &self.local_device
    }

    /// Get mutable local device info
    pub fn local_device_mut(&mut self) -> &mut DiscoveredDevice {
        &mut self.local_device
    }

    /// Update local device name and re-advertise
    pub fn set_device_name(&mut self, name: String) -> Result<(), Box<dyn std::error::Error>> {
        let mut updated_device = self.local_device.clone();
        updated_device.name = name;
        self.set_local_device_transactionally(
            updated_device,
            "discovery device-name update",
            Self::apply_advertisement,
        )
    }

    /// Update local device capabilities and re-advertise
    pub fn set_capabilities(
        &mut self,
        capabilities: Vec<DeviceCapability>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut updated_device = self.local_device.clone();
        updated_device.capabilities = capabilities;
        self.set_local_device_transactionally(
            updated_device,
            "discovery capability update",
            Self::apply_advertisement,
        )
    }

    /// Update public key fingerprint and re-advertise
    pub fn set_public_key_fingerprint(
        &mut self,
        fingerprint: String,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut updated_device = self.local_device.clone();
        updated_device.public_key_fingerprint = fingerprint;
        self.set_local_device_transactionally(
            updated_device,
            "discovery fingerprint update",
            Self::apply_advertisement,
        )
    }

    /// Check if discovery is running
    pub fn is_running(&self) -> bool {
        self.is_running
    }

    /// Get current configuration
    pub fn config(&self) -> &DiscoveryConfig {
        &self.config
    }

    /// Refresh discovery (restart browsing)
    pub fn refresh(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        if !self.is_running {
            return Ok(());
        }

        let port = self.current_port;
        self.stop()?;
        self.start(port)?;
        Ok(())
    }
}

impl Drop for DeviceDiscoveryManager {
    fn drop(&mut self) {
        self.is_running = false;
        drop(self.advertiser.take());
        drop(self.browser.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn injected_error(message: &str) -> Box<dyn std::error::Error> {
        Box::new(std::io::Error::other(message.to_string()))
    }

    #[test]
    fn test_discovery_config_default() {
        let config = DiscoveryConfig::default();
        assert!(config.enable_mdns);
        assert!(!config.enable_bluetooth);
        assert!(!config.enable_wifi_direct);
        assert_eq!(config.remote_port, None);
        assert_eq!(config.transfer_port, None);
    }

    #[test]
    fn test_manager_creation() {
        let manager = DeviceDiscoveryManager::new(
            "test-id".to_string(),
            "Test Device".to_string(),
            "fingerprint".to_string(),
        );
        assert!(!manager.is_running());
        assert_eq!(manager.local_device().name, "Test Device");
    }

    #[test]
    fn test_manager_with_config() {
        let config = DiscoveryConfig {
            enable_mdns: false,
            enable_bluetooth: false,
            enable_wifi_direct: true,
            discovery_timeout_secs: 30,
            prefer_ipv6: true,
            remote_port: Some(5901),
            transfer_port: Some(8080),
        };

        let manager = DeviceDiscoveryManager::with_config(
            "test-id".to_string(),
            "Test".to_string(),
            "fp".to_string(),
            config,
        );

        assert!(!manager.config().enable_mdns);
        assert!(manager.config().enable_wifi_direct);
    }

    #[test]
    fn unsupported_optional_discovery_fails_explicitly() {
        for (enable_bluetooth, enable_wifi_direct, expected) in [
            (true, false, "Bluetooth discovery is not implemented"),
            (false, true, "Wi-Fi Direct discovery is not implemented"),
        ] {
            let mut manager = DeviceDiscoveryManager::with_config(
                "test-id".to_string(),
                "Test".to_string(),
                "fingerprint".to_string(),
                DiscoveryConfig {
                    enable_mdns: false,
                    enable_bluetooth,
                    enable_wifi_direct,
                    ..DiscoveryConfig::default()
                },
            );

            let error = manager
                .start(51820)
                .expect_err("unsupported discovery must not report success");
            assert!(error.to_string().contains(expected));
            assert!(!manager.is_running());
        }
    }

    #[test]
    fn config_restart_failure_restores_previous_running_owner_and_can_retry() {
        let previous_config = DiscoveryConfig {
            enable_mdns: false,
            discovery_timeout_secs: 10,
            ..DiscoveryConfig::default()
        };
        let desired_config = DiscoveryConfig {
            enable_mdns: false,
            discovery_timeout_secs: 30,
            ..DiscoveryConfig::default()
        };
        let mut manager = DeviceDiscoveryManager::with_config(
            "test-id".to_string(),
            "Test".to_string(),
            "fingerprint".to_string(),
            previous_config.clone(),
        );
        manager.is_running = true;
        manager.current_port = 51820;
        let start_attempts = std::cell::Cell::new(0usize);

        let error = manager
            .set_config_transactionally(
                desired_config.clone(),
                |owner| {
                    owner.is_running = false;
                    Ok(())
                },
                |owner, port| {
                    let attempt = start_attempts.get() + 1;
                    start_attempts.set(attempt);
                    if attempt == 1 {
                        Err(injected_error("injected new-config start failure"))
                    } else {
                        assert_eq!(owner.config, previous_config);
                        owner.current_port = port;
                        owner.is_running = true;
                        Ok(())
                    }
                },
            )
            .expect_err("new configuration start must fail");

        assert!(
            error
                .to_string()
                .contains("injected new-config start failure")
        );
        assert!(error.to_string().contains("previous state restored"));
        assert_eq!(
            start_attempts.get(),
            2,
            "rollback must restart the old owner"
        );
        assert_eq!(manager.config, previous_config);
        assert!(manager.is_running);
        assert_eq!(manager.current_port, 51820);

        manager
            .set_config_transactionally(
                desired_config.clone(),
                |owner| {
                    owner.is_running = false;
                    Ok(())
                },
                |owner, port| {
                    owner.current_port = port;
                    owner.is_running = true;
                    Ok(())
                },
            )
            .expect("a later retry must be able to apply the desired configuration");
        assert_eq!(manager.config, desired_config);
        assert!(manager.is_running);
    }

    #[test]
    fn config_stop_failure_restores_previous_running_owner_and_can_retry() {
        let previous_config = DiscoveryConfig {
            enable_mdns: false,
            discovery_timeout_secs: 10,
            ..DiscoveryConfig::default()
        };
        let desired_config = DiscoveryConfig {
            enable_mdns: false,
            discovery_timeout_secs: 30,
            ..DiscoveryConfig::default()
        };
        let mut manager = DeviceDiscoveryManager::with_config(
            "test-id".to_string(),
            "Test".to_string(),
            "fingerprint".to_string(),
            previous_config.clone(),
        );
        manager.is_running = true;
        manager.current_port = 51820;

        let error = manager
            .set_config_transactionally(
                desired_config.clone(),
                |owner| {
                    owner.is_running = false;
                    Err(injected_error("injected stop failure"))
                },
                |owner, port| {
                    assert_eq!(owner.config, previous_config);
                    owner.current_port = port;
                    owner.is_running = true;
                    Ok(())
                },
            )
            .expect_err("the initial stop must fail");

        assert!(error.to_string().contains("injected stop failure"));
        assert!(error.to_string().contains("previous state restored"));
        assert_eq!(manager.config, previous_config);
        assert!(manager.is_running);

        manager
            .set_config_transactionally(
                desired_config.clone(),
                |owner| {
                    owner.is_running = false;
                    Ok(())
                },
                |owner, port| {
                    owner.current_port = port;
                    owner.is_running = true;
                    Ok(())
                },
            )
            .expect("the configuration must remain retryable after a stop failure");
        assert_eq!(manager.config, desired_config);
        assert!(manager.is_running);
    }

    #[test]
    fn config_primary_and_rollback_failures_are_both_reported() {
        let previous_config = DiscoveryConfig {
            enable_mdns: false,
            discovery_timeout_secs: 10,
            ..DiscoveryConfig::default()
        };
        let desired_config = DiscoveryConfig {
            enable_mdns: false,
            discovery_timeout_secs: 30,
            ..DiscoveryConfig::default()
        };
        let mut manager = DeviceDiscoveryManager::with_config(
            "test-id".to_string(),
            "Test".to_string(),
            "fingerprint".to_string(),
            previous_config.clone(),
        );
        manager.is_running = true;
        manager.current_port = 51820;

        let error = manager
            .set_config_transactionally(
                desired_config,
                |owner| {
                    owner.is_running = false;
                    Err(injected_error("injected stop failure"))
                },
                |_owner, _port| Err(injected_error("injected rollback start failure")),
            )
            .expect_err("stop and rollback must both fail");

        let message = error.to_string();
        assert!(message.contains("injected stop failure"));
        assert!(message.contains("rollback failed"));
        assert!(message.contains("injected rollback start failure"));
        assert_eq!(manager.config, previous_config);
        assert!(!manager.is_running);
    }

    #[test]
    fn device_name_failure_restores_previous_snapshot_and_can_retry() {
        let mut manager = DeviceDiscoveryManager::new(
            "test-id".to_string(),
            "Old Name".to_string(),
            "fingerprint".to_string(),
        );
        let previous_device = manager.local_device.clone();
        let mut updated_device = previous_device.clone();
        updated_device.name = "New Name".to_string();
        let advertised = std::cell::RefCell::new(previous_device.clone());
        let attempts = std::cell::Cell::new(0usize);

        let error = manager
            .set_local_device_transactionally(
                updated_device.clone(),
                "injected device-name update",
                |_owner, device| {
                    *advertised.borrow_mut() = device.clone();
                    let attempt = attempts.get() + 1;
                    attempts.set(attempt);
                    if attempt == 1 {
                        Err(injected_error("injected name advertisement failure"))
                    } else {
                        Ok(())
                    }
                },
            )
            .expect_err("the first advertisement must fail");

        assert!(
            error
                .to_string()
                .contains("injected name advertisement failure")
        );
        assert!(error.to_string().contains("previous state restored"));
        assert_eq!(manager.local_device.name, previous_device.name);
        assert_eq!(advertised.borrow().name, previous_device.name);

        manager
            .set_local_device_transactionally(
                updated_device.clone(),
                "injected device-name retry",
                |_owner, device| {
                    *advertised.borrow_mut() = device.clone();
                    Ok(())
                },
            )
            .expect("the device-name update must remain retryable");
        assert_eq!(manager.local_device.name, updated_device.name);
        assert_eq!(advertised.borrow().name, updated_device.name);
    }

    #[test]
    fn capability_failure_restores_previous_snapshot_and_can_retry() {
        let mut manager = DeviceDiscoveryManager::new(
            "test-id".to_string(),
            "Test".to_string(),
            "fingerprint".to_string(),
        );
        let previous_device = manager.local_device.clone();
        let mut updated_device = previous_device.clone();
        updated_device.capabilities = vec![DeviceCapability::Clipboard];
        let advertised = std::cell::RefCell::new(previous_device.clone());
        let attempts = std::cell::Cell::new(0usize);

        let error = manager
            .set_local_device_transactionally(
                updated_device.clone(),
                "injected capability update",
                |_owner, device| {
                    *advertised.borrow_mut() = device.clone();
                    let attempt = attempts.get() + 1;
                    attempts.set(attempt);
                    if attempt == 1 {
                        Err(injected_error("injected capability advertisement failure"))
                    } else {
                        Ok(())
                    }
                },
            )
            .expect_err("the first advertisement must fail");

        assert!(
            error
                .to_string()
                .contains("injected capability advertisement failure")
        );
        assert!(error.to_string().contains("previous state restored"));
        assert_eq!(
            manager.local_device.capabilities,
            previous_device.capabilities
        );
        assert_eq!(
            advertised.borrow().capabilities,
            previous_device.capabilities
        );

        manager
            .set_local_device_transactionally(
                updated_device.clone(),
                "injected capability retry",
                |_owner, device| {
                    *advertised.borrow_mut() = device.clone();
                    Ok(())
                },
            )
            .expect("the capability update must remain retryable");
        assert_eq!(
            manager.local_device.capabilities,
            updated_device.capabilities
        );
        assert_eq!(
            advertised.borrow().capabilities,
            updated_device.capabilities
        );
    }
}
