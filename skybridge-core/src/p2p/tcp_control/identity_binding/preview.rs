//! Transaction-owned, informational comparison. No decision channel or
//! trust-store capability is exposed to a pre-confirmation view.
use crate::p2p::{ValidatedPairingIdentity, security_policy::PairingPolicyWatch};
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// A short-lived receiver display bound to a successfully sent PIB candidate.
pub struct PairingCodePreview {
    device: String,
    digits: String,
    visible_from: Instant,
    deadline: Instant,
    watch: PairingPolicyWatch,
    retired: watch::Receiver<()>,
}

impl PairingCodePreview {
    pub(super) fn new(
        pairing: &ValidatedPairingIdentity,
        remembered: bool,
        watch: PairingPolicyWatch,
        retired: watch::Receiver<()>,
    ) -> Self {
        // A remembered signer often confirms immediately. Delay only the
        // number, never the protocol or the required local decision.
        let grace = if remembered {
            Duration::from_secs(2)
        } else {
            Duration::ZERO
        };
        Self {
            device: pairing.peer().device_id.clone(),
            digits: pairing.verification_code().to_owned(),
            visible_from: Instant::now() + grace,
            deadline: pairing.expires_at,
            watch,
            retired,
        }
    }

    /// Read the device and number only for the current live comparison.
    /// Recheck on the UI thread, including after any dispatcher delay.
    pub fn visible(&self) -> Option<(&str, &str)> {
        let now = Instant::now();
        (now >= self.visible_from
            && now < self.deadline
            && self.watch.check().is_ok()
            && matches!(self.retired.has_changed(), Ok(false)))
        .then_some((&self.device, &self.digits))
    }

    /// Wait on the listener runtime until presentation is appropriate or canceled.
    pub async fn wait_until_visible(&self) -> bool {
        if Instant::now() < self.visible_from {
            tokio::select! {
                biased;
                _ = self.wait_until_retired() => return false,
                _ = tokio::time::sleep_until(self.visible_from.into()) => {}
            }
        }
        self.visible().is_some()
    }

    /// Resolves on confirmation, expiry, listener shutdown or policy replacement.
    pub async fn wait_until_retired(&self) {
        let mut retired = self.retired.clone();
        tokio::select! {
            _ = retired.changed() => {}
            _ = self.watch.invalidated() => {}
            _ = tokio::time::sleep_until(self.deadline.into()) => {}
        }
    }
}
