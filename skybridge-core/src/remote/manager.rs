//! Session-owned remote streaming configuration.
//!
//! Network connection and authentication ownership lives in the P2P and
//! WebRTC transports. This module only publishes the encoder and capture
//! configuration consumed by an already-authorized screen sender.

use std::sync::Arc;

use tokio::sync::RwLock;

use super::capture::CaptureConfig;
use super::encoder::EncoderConfig;

/// Stores the latest encoder and capture configuration for remote streaming.
///
/// The manager deliberately does not open VNC or JSON control connections.
/// Those protocols have different authentication and lifecycle contracts and
/// must be selected by their owning transport instead of an implicit fallback.
pub struct RemoteDesktopManager {
    encoder_config: Arc<RwLock<EncoderConfig>>,
    capture_config: Arc<RwLock<CaptureConfig>>,
}

impl RemoteDesktopManager {
    /// Creates a manager with the project defaults.
    pub fn new() -> Self {
        Self {
            encoder_config: Arc::new(RwLock::new(EncoderConfig::default())),
            capture_config: Arc::new(RwLock::new(CaptureConfig::default())),
        }
    }

    /// Atomically publishes the encoder and capture settings for future reads.
    pub async fn update_streaming_config(&self, encoder: EncoderConfig, capture: CaptureConfig) {
        {
            let mut guard = self.encoder_config.write().await;
            *guard = encoder;
        }
        {
            let mut guard = self.capture_config.write().await;
            *guard = capture;
        }
    }

    /// Returns a coherent clone of the currently published stream settings.
    pub async fn streaming_config(&self) -> (EncoderConfig, CaptureConfig) {
        let encoder = self.encoder_config.read().await.clone();
        let capture = self.capture_config.read().await.clone();
        (encoder, capture)
    }
}

impl Default for RemoteDesktopManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streaming_configuration_is_owned_by_one_manager() {
        let manager = RemoteDesktopManager::new();
        let encoder = EncoderConfig {
            bitrate: 7_000_000,
            ..EncoderConfig::default()
        };
        let capture = CaptureConfig {
            target_fps: 24,
            ..CaptureConfig::default()
        };

        manager
            .update_streaming_config(encoder.clone(), capture.clone())
            .await;

        assert_eq!(manager.streaming_config().await, (encoder, capture));
    }
}
