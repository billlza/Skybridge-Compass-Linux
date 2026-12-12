//! A LAN v1 code is a public route and signer hint, never a pairing grant.
//! The Linux MAIN listener currently binds IPv4 only.
use super::TcpControlService;
use crate::crypto::suite::CryptoSuite;
use crate::p2p::{HandshakeDriver, security_policy::PairingPolicyWatch};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use if_addrs::IfOperStatus;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use thiserror::Error;
use tokio::{sync::watch, task::AbortHandle};

/// The owner of a live MAIN listener provides these public values. No keys
/// or pairing credentials are retained by the UI or QR renderer.
pub struct LanDirectPublication {
    bound: SocketAddr,
    device: String,
    signer: String,
    policy: PairingPolicyWatch,
    shutdown: watch::Receiver<bool>,
    worker: AbortHandle,
}

/// One concrete host in a snapshot. Choices from another interface, name
/// or listener cannot silently turn into a different code at copy time.
#[derive(Clone, PartialEq, Eq)]
pub struct LanDirectOption {
    address: Ipv4Addr,
    index: Option<u32>,
    interface: String,
    encoded: String,
    owner: tokio::task::Id,
}

impl LanDirectOption {
    /// Human-readable address for the local interface picker.
    pub fn address(&self) -> Ipv4Addr {
        self.address
    }
}

/// Failures to present a current MAIN route.
#[derive(Debug, Error)]
pub enum LanDirectError {
    /// The connection's listener, authority or network binding is no longer current.
    #[error("LAN connection information is stale")]
    Changed,
    /// No active address can receive a connection on this listener.
    #[error("no usable address for the active listener")]
    NoAddress,
    /// Public metadata cannot be encoded according to the LAN v1 contract.
    #[error("device metadata cannot be shared as LAN v1")]
    InvalidFields,
    /// Enumeration failed independently of whether a route was available.
    #[error("could not enumerate active interfaces: {0}")]
    Interfaces(#[from] std::io::Error),
}

pub(super) fn routable(address: Ipv4Addr) -> bool {
    !matches!(address.octets()[0], 0 | 127 | 224..=255) && !address.is_link_local()
}

fn valid_field(s: &str, max: usize) -> bool {
    let boundary = |c: char| c.is_whitespace() || matches!(c, '\u{200b}' | '\u{feff}');
    !s.is_empty()
        && s.encode_utf16().count() <= max
        && !s.chars().any(char::is_control)
        && !s.starts_with(boundary)
        && !s.ends_with(boundary)
}

fn encode(
    host: Ipv4Addr,
    port: u16,
    device: &str,
    signer: &str,
    name: &str,
) -> Result<String, LanDirectError> {
    if port == 0
        || !routable(host)
        || !valid_field(device, 256)
        || device.contains('=')
        || !valid_field(name, 128)
        || signer.len() != 64
        || !signer.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
    {
        return Err(LanDirectError::InvalidFields);
    }
    let text = format!(
        "skybridge://lan/v1/{}/{port}/{}/{signer}/{}/linux",
        URL_SAFE_NO_PAD.encode(host.to_string()),
        URL_SAFE_NO_PAD.encode(device),
        URL_SAFE_NO_PAD.encode(name)
    );
    if text.len() > 2048 {
        return Err(LanDirectError::InvalidFields);
    }
    Ok(text)
}

impl LanDirectPublication {
    pub(super) fn capture(
        service: &TcpControlService,
        bound: SocketAddr,
        shutdown: watch::Receiver<bool>,
        worker: AbortHandle,
    ) -> Option<Arc<Self>> {
        let policy = service.security_policy.pairing_watch();
        let settings = service.security_policy.policy_for_new_handshake().ok()?;
        let algorithm = service.identity.initial_signer(settings);
        if !bound.is_ipv4()
            || !HandshakeDriver::runtime_advertised_crypto_suites()
                .iter()
                .any(|id| {
                    settings.local_crypto_suite_policy.allows_suite(*id)
                        && (!settings.handshake.require_pqc || id.is_pqc())
                        && service.identity.supports_suite(*id)
                        && CryptoSuite::from_id(*id).signature == algorithm
                })
        {
            return None;
        }
        Some(Arc::new(Self {
            bound,
            device: service.identity.device_id().to_owned(),
            signer: service.identity.discovery_fingerprint(settings)?,
            policy,
            shutdown,
            worker,
        }))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn represents(&self, device: &str, signer: &str) -> bool {
        self.device == device && self.signer.eq_ignore_ascii_case(signer)
    }

    fn require_live(&self) -> Result<(), LanDirectError> {
        if self.worker.is_finished() || *self.shutdown.borrow() || self.policy.check().is_err() {
            return Err(LanDirectError::Changed);
        }
        Ok(())
    }

    /// Return at most 32 distinct operational IPv4 addresses in interface order.
    pub fn options(&self, name: &str) -> Result<Vec<LanDirectOption>, LanDirectError> {
        self.require_live()?;
        let interfaces = if_addrs::get_if_addrs()?;
        let mut result = Vec::<LanDirectOption>::new();
        for interface in interfaces {
            let IpAddr::V4(address) = interface.ip() else {
                continue;
            };
            if interface.oper_status != IfOperStatus::Up
                || interface.is_p2p
                || !routable(address)
                || (!self.bound.ip().is_unspecified() && self.bound.ip() != address)
                || result.iter().any(|item| item.address == address)
            {
                continue;
            }
            result.push(LanDirectOption {
                address,
                index: interface.index,
                interface: interface.name,
                owner: self.worker.id(),
                encoded: encode(address, self.bound.port(), &self.device, &self.signer, name)?,
            });
            if result.len() == 32 {
                break;
            }
        }
        self.require_live()?;
        if result.is_empty() {
            return Err(LanDirectError::NoAddress);
        }
        Ok(result)
    }

    /// Recheck the selection immediately before rendering or writing to a clipboard.
    pub fn current_text<'a>(
        &self,
        selection: &'a LanDirectOption,
        name: &str,
    ) -> Result<&'a str, LanDirectError> {
        if !self.options(name)?.contains(selection) {
            return Err(LanDirectError::Changed);
        }
        Ok(&selection.encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::suite::CryptoSuiteId,
        p2p::{HandshakePolicy, LocalIdentity},
    };

    #[test]
    fn lan_direct_matches_apple_text_and_forbids_invalid_fields() {
        let fp = "ab".repeat(32);
        let host = Ipv4Addr::new(192, 168, 1, 55);
        assert_eq!(
            encode(host, 4545, "test-device", &fp, "Desk 1").unwrap(),
            format!("skybridge://lan/v1/MTkyLjE2OC4xLjU1/4545/dGVzdC1kZXZpY2U/{fp}/RGVzayAx/linux")
        );
        assert!(encode(host, 1, "id", &fp, &"😀".repeat(64)).is_ok());
        assert!(encode(host, 1, "id", &fp, &"😀".repeat(65)).is_err());
        for name in ["", "\u{200b}a", "x\u{feff}", "a\u{85}b", "x\n", "a ", " x"] {
            assert!(encode(host, 1, "id", &fp, name).is_err());
        }
        assert!(encode(host, 0, "id", &fp, "Desktop").is_err());
        assert!(encode(host, 1, "id=", &fp, "Desktop").is_err());
        assert!(encode(host, 1, "id", &fp.to_uppercase(), "Desktop").is_err());
        for raw in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(encode(raw.parse().unwrap(), 1, "id", &fp, "Desktop").is_err());
        }
    }

    #[tokio::test]
    async fn lan_direct_observes_policy_replacement_and_listener_stop() {
        let identity =
            LocalIdentity::generate(uuid::Uuid::new_v4().to_string(), CryptoSuiteId::all())
                .unwrap();
        let service = TcpControlService::new(identity, HandshakePolicy::default_policy());
        let listener = service
            .start_listening_ready("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let share = listener.lan_publication().unwrap();
        assert!(matches!(
            share.options("Desk"),
            Err(LanDirectError::NoAddress)
        ));
        service.policy_publisher().publish_invalid();
        assert!(matches!(
            share.options("Desk"),
            Err(LanDirectError::Changed)
        ));
        listener.shutdown().await.unwrap();

        let identity =
            LocalIdentity::generate(uuid::Uuid::new_v4().to_string(), CryptoSuiteId::all())
                .unwrap();
        let service = TcpControlService::new(identity, HandshakePolicy::default_policy());
        let listener = service
            .start_listening_ready("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let share = listener.lan_publication().unwrap();
        share.require_live().unwrap();
        listener.abort();
        assert!(matches!(share.require_live(), Err(LanDirectError::Changed)));
        listener.shutdown().await.unwrap();
    }
}
