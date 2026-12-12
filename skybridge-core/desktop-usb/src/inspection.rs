//! USBPeerDiscovery.v1, including Apple's sorted, slash-preserving JSON transcript.
use crate::invalid;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    issued_at_milliseconds: u64,
    nonce: String,
    version: u8,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    algorithm: String,
    #[serde(rename = "deviceID")]
    device: String,
    fingerprint: String,
    #[serde(rename = "publicKey")]
    public_key: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(rename = "usbPeerDiscoveryResponse")]
    response: Advertisement,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Advertisement {
    identity: Identity,
    name: String,
    platform: String,
    request: Request,
    signature: String,
}

/// Verified discovery hint. The caller still has to match an existing paired key.
#[derive(Serialize)]
pub struct UsbPeer {
    /// Canonical device UUID.
    pub device: String,
    /// Verified, algorithm-specific public key fingerprint.
    pub fingerprint: String,
    /// Signed display name, never an identity.
    pub name: String,
    /// Protocol signing algorithm of the advertisement.
    pub algorithm: String,
}

fn milliseconds() -> io::Result<u64> {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?;
    u64::try_from(time.as_millis()).map_err(io::Error::other)
}

impl Advertisement {
    fn transcript(&self) -> io::Result<Vec<u8>> {
        #[derive(Serialize)]
        struct Transcript<'a> {
            domain: &'a str,
            identity: &'a Identity,
            name: &'a str,
            platform: &'a str,
            request: &'a Request,
        }
        serde_json::to_vec(&Transcript {
            domain: "SkyBridge.USBPeerDiscovery.v1",
            identity: &self.identity,
            name: &self.name,
            platform: &self.platform,
            request: &self.request,
        })
        .map_err(io::Error::other)
    }
}

fn fingerprint(algorithm: &str, key: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update((algorithm.len() as u16).to_le_bytes());
    hash.update(algorithm.as_bytes());
    hash.update((key.len() as u32).to_le_bytes());
    hash.update(key);
    hex::encode(hash.finalize())
}

impl Request {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            version: 1,
            issued_at_milliseconds: milliseconds()?,
            nonce: Uuid::new_v4().to_string().to_ascii_uppercase(),
        })
    }
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec(&serde_json::json!({"usbPeerDiscoveryRequest":self}))
            .map_err(io::Error::other)
    }
    pub fn verify(&self, bytes: &[u8]) -> io::Result<UsbPeer> {
        self.verify_at(bytes, milliseconds()?)
    }

    fn verify_at(&self, bytes: &[u8], now: u64) -> io::Result<UsbPeer> {
        use ml_dsa::{
            EncodedSignature, EncodedVerifyingKey, MlDsa65, MlDsa87, Signature, VerifyingKey,
        };
        let Envelope { response } = serde_json::from_slice(bytes)
            .map_err(|_| invalid("invalid signed USB advertisement"))?;
        let id = &response.identity;
        if response.request != *self
            || self.version != 1
            || self.issued_at_milliseconds > now.saturating_add(5000)
            || self.issued_at_milliseconds.saturating_add(30000) < now
            || response.name.is_empty()
            || response.name.len() > 128
            || response.name.chars().any(char::is_control)
            || !matches!(response.platform.as_str(), "ios" | "macos")
            || !Uuid::parse_str(&id.device)
                .is_ok_and(|uuid| !uuid.is_nil() && uuid.to_string() == id.device)
        {
            return Err(invalid("stale or mismatched USB advertisement"));
        }
        let key = STANDARD
            .decode(&id.public_key)
            .map_err(|_| invalid("missing USB identity key"))?;
        let signature = STANDARD
            .decode(&response.signature)
            .map_err(|_| invalid("missing USB signature"))?;
        if signature.len() > 8192 || id.fingerprint != fingerprint(&id.algorithm, &key) {
            return Err(invalid("USB identity fingerprint mismatch"));
        }
        let transcript = response.transcript()?;
        macro_rules! verify {
            ($suite:ty) => {{
                let public = EncodedVerifyingKey::<$suite>::try_from(key.as_slice())
                    .map_err(|_| invalid("wrong USB identity key size"))?;
                let encoded = EncodedSignature::<$suite>::try_from(signature.as_slice())
                    .map_err(|_| invalid("wrong USB signature size"))?;
                let proof = Signature::<$suite>::decode(&encoded)
                    .ok_or_else(|| invalid("invalid USB signature"))?;
                VerifyingKey::<$suite>::decode(&public).verify_with_context(
                    &transcript,
                    &[],
                    &proof,
                )
            }};
        }
        let valid = match id.algorithm.as_str() {
            "ML-DSA-65" => verify!(MlDsa65),
            "ML-DSA-87" => verify!(MlDsa87),
            _ => false,
        };
        if !valid {
            return Err(invalid("USB advertisement signature failed"));
        }
        Ok(UsbPeer {
            device: id.device.clone(),
            fingerprint: id.fingerprint.clone(),
            name: response.name,
            algorithm: id.algorithm.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Generate as _, MlDsa65, SigningKey, signature::Keypair as _};

    // Generated from USBPeerDiscoveryResponse.signingData, with a disposable
    // CryptoKit MLDSA65 key. The fixture contains only public material.
    #[test]
    fn swift_signed_advertisement_uses_the_same_bytes_and_time_window() {
        let expected = Request {
            issued_at_milliseconds: 1_800_000_000_000,
            nonce: "82A689F1-B469-4068-93A7-6D42B401B263".into(),
            version: 1,
        };
        let bytes = include_bytes!("apple-usb-v1.json");
        let now = expected.issued_at_milliseconds;
        let peer = expected.verify_at(bytes, now + 30_000).unwrap();
        assert_eq!(peer.name, "Tablet / 平板");
        assert_eq!(peer.device, "3e1c4280-9f35-4b37-aebb-e55524b80bad");
        assert!(expected.verify_at(bytes, now - 5000).is_ok());
        assert!(expected.verify_at(bytes, now - 5001).is_err());
        assert!(expected.verify_at(bytes, now + 30_001).is_err());
    }

    #[test]
    fn apple_discovery_is_bound_to_the_fresh_challenge_and_exact_key() {
        let key = SigningKey::<MlDsa65>::generate();
        let public = key.verifying_key().encode();
        let request = Request::new().unwrap();
        let challenge =
            serde_json::from_slice::<serde_json::Value>(&request.encode().unwrap()).unwrap();
        let mut envelope = Envelope {
            response: Advertisement {
                identity: Identity {
                    algorithm: "ML-DSA-65".into(),
                    device: Uuid::new_v4().to_string(),
                    fingerprint: fingerprint("ML-DSA-65", &public),
                    public_key: STANDARD.encode(public),
                },
                platform: "ios".into(),
                name: "iPad (2) / 测试".into(),
                request: serde_json::from_value(challenge["usbPeerDiscoveryRequest"].clone())
                    .unwrap(),
                signature: String::new(),
            },
        };
        let message = envelope.response.transcript().unwrap();
        envelope.response.signature = STANDARD.encode(
            key.expanded_key()
                .sign_deterministic(&message, &[])
                .unwrap()
                .encode(),
        );
        let wire = serde_json::to_vec(&envelope).unwrap();
        assert_eq!(request.verify(&wire).unwrap().name, envelope.response.name);
        assert!(Request::new().unwrap().verify(&wire).is_err());
        envelope.response.name.push('x');
        assert!(
            request
                .verify(&serde_json::to_vec(&envelope).unwrap())
                .is_err()
        );
        envelope.response.name.pop();
        envelope.response.identity.fingerprint = "a".repeat(64);
        assert!(
            request
                .verify(&serde_json::to_vec(&envelope).unwrap())
                .is_err()
        );
    }
}
