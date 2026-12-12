//! Session-bound file commands share the visible transfer queue. Each
//! request gets only its own terminal receipt, never a history lookup.
use super::*;
use uuid::Uuid;

#[cfg(target_os = "linux")]
mod bus;
#[cfg(target_os = "linux")]
pub(super) use bus::install;
#[cfg(target_os = "linux")]
pub(crate) use bus::run_command;

pub(super) struct Call {
    pub cancel: watch::Sender<bool>,
    reply: oneshot::Sender<BatchResult>,
}

impl Call {
    pub fn finish(self, result: BatchResult) {
        if self.reply.send(result).is_err() {
            tracing::warn!("local file client left before the terminal result");
        }
    }
}

impl Target {
    pub(super) fn transport(&self) -> &'static str {
        match &self.classic {
            Some(peer) if peer.usb => "usb",
            Some(_) => "network",
            None => "webrtc",
        }
    }
}

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Match the Apple operator's length-framed, UTF-8 SHA-256 reference.
// Use the local generation, which changes even when a room ID is reused.
pub(super) fn session_reference(generation: Uuid, device: &str, signer: &str) -> Option<String> {
    if generation.is_nil() || device.trim().is_empty() || !is_digest(signer) {
        return None;
    }
    let mut hash = Sha256::new();
    for part in [generation.hyphenated().to_string().as_str(), device, signer] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    Some(format!("file-{}", hex::encode(hash.finalize())))
}

fn is_reference(value: &str) -> bool {
    value.strip_prefix("file-").is_some_and(is_digest)
}

fn exactly_one(mut matches: impl Iterator<Item = Target>) -> Result<Target, &'static str> {
    let target = matches.next().ok_or("file_recipient_no_longer_current")?;
    if matches.next().is_some() {
        return Err("ambiguous_file_recipient");
    }
    Ok(target)
}

pub(super) fn resolve_action(registry: &Registry, value: &str) -> Result<Target, &'static str> {
    let legacy = value
        .strip_prefix("peer:")
        .and_then(|s| Uuid::parse_str(s).ok())
        .filter(|v| !v.is_nil());
    if legacy.is_none() && !is_reference(value) {
        return Err("invalid_recipient");
    }
    exactly_one(registry.targets().into_iter().filter_map(|(target, _)| {
        (legacy == Some(target.token) || target.reference.as_deref() == Some(value))
            .then_some(target)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_frames_utf8_and_binds_signer_device_and_registration() {
        let id = Uuid::parse_str("635ccfd2-026b-4058-8ada-1eed4b06f6d4").unwrap();
        let signer = "aa".repeat(32);
        let original = session_reference(id, "设备-Δ", &signer).unwrap();
        assert_eq!(
            original,
            "file-bd6c95a2a5d945193c9d78a42d168d5f0e9ff1906146c90ed9ed6a78d42ea21e"
        );
        assert!(is_reference(&original));
        for bad in [
            original.to_uppercase(),
            original[1..].to_owned(),
            format!("{original}0"),
        ] {
            assert!(!is_reference(&bad));
        }
        assert!(session_reference(id, "设备-Δ", "").is_none());
        assert!(session_reference(Uuid::nil(), "设备-Δ", &signer).is_none());
        assert!(session_reference(id, "", &signer).is_none());
        assert_ne!(session_reference(id, "Δ", &signer).unwrap(), original);
        assert_ne!(
            session_reference(id, "设备-Δ", &"bb".repeat(32)).unwrap(),
            original
        );
        assert_ne!(
            session_reference(Uuid::new_v4(), "设备-Δ", &signer).unwrap(),
            original
        );
    }

    #[test]
    fn stale_room_names_and_ambiguous_selections_cannot_target_a_new_session() {
        let registry = Registry::new(Arc::new(FileTransferEngine::new()));
        let open = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::channel(1);
        let signer = "ab".repeat(32);
        let first = registry.register("same-room", "same peer".into(), &signer, tx.clone(), &open);
        let old = registry.targets().remove(0).0;
        let value = old.reference.as_deref().unwrap();
        let legacy = format!("peer:{}", old.token);
        assert!(resolve_action(&registry, value).unwrap() == old);
        assert!(resolve_action(&registry, &legacy).unwrap() == old);
        assert!(resolve_action(&registry, "same-room").is_err());
        assert!(exactly_one([old.clone(), old.clone()].into_iter()).is_err());
        let _later = registry.register("same-room", "same peer".into(), &signer, tx, &open);
        drop(first);
        assert!(resolve_action(&registry, value).is_err());
        assert!(resolve_action(&registry, &legacy).is_err());
        let current = registry.targets().remove(0).0;
        let reference = current.reference.as_deref().unwrap();
        assert!(resolve_action(&registry, reference).unwrap() == current);
        open.store(true, Ordering::Release);
        assert!(resolve_action(&registry, reference).is_err());
    }
}
