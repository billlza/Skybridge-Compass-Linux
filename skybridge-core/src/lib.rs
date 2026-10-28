//! SkyBridge Core Library
//!
//! Core protocol and service primitives for the Ubuntu SkyBridge Compass client.
//!
//! ## Features
//! - Canonical SkyBridge service discovery records over mDNS
//! - Authenticated P2P and WebRTC transport primitives with post-quantum suites
//! - Bounded, authenticated inbound single-file transfer with atomic landing
//! - Session-owned remote capture, media, and input primitives
//!
//! ## Interoperability
//! The crate implements selected shared wire formats, but source-level support is
//! not proof of full macOS, iOS, or Android interoperability. In particular,
//! transfer resume, clipboard, canonical keyboard control, and automatic VNC or
//! RDP fallback are not advertised as completed cross-platform features.

#![warn(missing_docs)]
#![warn(clippy::all)]

pub mod account_devices;
pub mod audio_streaming;
pub mod auth;
pub mod crypto;
mod device_id;
pub mod discovery;
pub mod media;
pub mod p2p;
mod platform;
pub mod remote;
pub mod transfer;
pub mod webrtc;

pub use auth::{AuthSession, AuthenticationService, NebulaId, NebulaIdGenerator};
pub use crypto::{CryptoProvider, CryptoSuite};
pub use discovery::{DeviceDiscoveryManager, DiscoveredDevice, Platform};
pub use media::{AudioMode, AudioProfile, MediaKeyMaterial, MediaTelemetry};
pub use p2p::{
    LocalIdentity, LocalIdentityError, LocalIdentityStore, P2PConnection, P2PConnectionManager,
    TrustStore,
};
pub use remote::RemoteDesktopManager;
pub use transfer::FileTransferEngine;

/// Ubuntu wire version advertised in discovery and signaling metadata.
///
/// A matching value does not by itself establish cross-platform compatibility.
pub const PROTOCOL_VERSION: &str = "1.0.0";

/// Service type for mDNS discovery
pub const MDNS_SERVICE_TYPE: &str = "_skybridge._tcp.local.";

/// QUIC service type for mDNS discovery
pub const MDNS_QUIC_SERVICE_TYPE: &str = "_skybridge._udp.local.";

/// Default QUIC port
pub const DEFAULT_QUIC_PORT: u16 = 51820;

/// Default TCP port
pub const DEFAULT_TCP_PORT: u16 = 51821;

/// Domain separators for cryptographic operations
pub mod domain_separator {
    /// Protocol domain separator
    pub const PROTOCOL: &[u8] = b"SkyBridge-P2P-v1";
    /// Transcript domain separator
    pub const TRANSCRIPT: &[u8] = b"SkyBridge-P2P-Transcript-v1";
    /// Key derivation domain separator
    pub const KEY_DERIVATION: &[u8] = b"SkyBridge-P2P-KDF-v1";
    /// Signature domain separator
    pub const SIGNATURE: &[u8] = b"SkyBridge-P2P-Sig-v1";
    /// Pairing domain separator
    pub const PAIRING: &[u8] = b"SkyBridge-P2P-Pairing-v1";
}
