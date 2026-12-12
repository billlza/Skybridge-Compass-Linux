//! Read-only membership evidence from the signed-in account. A cached
//! decision keeps both original deadlines on reconnect. It cannot approve
//! playback or authenticate a different MAIN identity.
use super::wire::Stop;
use crate::{
    account_devices::{AccountDeviceList, AccountDeviceTarget, account_request_tenant},
    auth::{AuthSession, AuthenticationService},
    webrtc::{
        ProtocolIdentityBinding, SignalingControlClient, SignalingControlError,
        SignalingVersionInfo,
    },
};
use base64::Engine;
use nix::time::{ClockId, clock_gettime};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

const MAX_MS: u64 = 3_600_000;
const REQUEST_MS: u64 = 30_000;

#[derive(PartialEq, Eq)]
struct Scope {
    user: String,
    tenant: String,
    issuer: String,
    session: String,
}
impl Scope {
    fn capture(auth: &AuthSession) -> Result<Self, Stop> {
        let tenant = account_request_tenant(auth).map_err(|_| Stop::Account)?;
        let payload = auth
            .token
            .access_token()
            .split('.')
            .nth(1)
            .ok_or(Stop::Account)?;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| Stop::Account)?;
        let claims: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Stop::Account)?;
        let valid = |s: &&str| {
            !s.is_empty() && s.trim() == *s && s.len() <= 512 && !s.chars().any(char::is_control)
        };
        let issuer = claims["iss"].as_str().filter(valid).ok_or(Stop::Account)?;
        // The authority can rotate access tokens within one authenticated login.
        // Without a server-issued session identifier bind the exact local login.
        let session = match claims.get("session_id") {
            Some(id) => format!("server/{}", id.as_str().filter(valid).ok_or(Stop::Account)?),
            None => format!("local/{}", auth.session_id),
        };
        Ok(Self {
            user: auth.user.user_id.clone(),
            tenant,
            issuer: issuer.to_string(),
            session,
        })
    }
}

pub(super) struct Login {
    scope: Scope,
    auth: Arc<Mutex<AuthenticationService>>,
    client: SignalingControlClient,
}
impl Login {
    pub(super) fn new(
        auth: Arc<Mutex<AuthenticationService>>,
        session: &AuthSession,
        api: String,
        key: String,
        version: SignalingVersionInfo,
    ) -> Result<Self, Stop> {
        let scope = Scope::capture(session)?;
        let client =
            SignalingControlClient::new(api, Some(key), version).map_err(|_| Stop::Account)?;
        Ok(Self {
            scope,
            auth,
            client,
        })
    }
}

// The only production implementation resolves credentials from the existing
// account owner. No bearer, discovery hint or identity comes from the sender.
#[async_trait::async_trait]
pub(super) trait Registry: Send + Sync {
    fn same_login(&self, other: &Login) -> bool;
    async fn client(&self) -> Result<SignalingControlClient, Stop>;
}
#[async_trait::async_trait]
impl Registry for Login {
    fn same_login(&self, other: &Login) -> bool {
        Arc::ptr_eq(&self.auth, &other.auth)
            && self.scope == other.scope
            && self.client.same_control_configuration(&other.client)
    }
    async fn client(&self) -> Result<SignalingControlClient, Stop> {
        let mut auth = self.auth.lock().await;
        let session = auth
            .restore_session()
            .await
            .map_err(|_| Stop::Account)?
            .ok_or(Stop::Account)?;
        if Scope::capture(session)? != self.scope {
            return Err(Stop::Account);
        }
        self.client
            .clone()
            .with_user_auth(
                Some(session.token.access_token().to_owned()),
                Some(self.scope.tenant.clone()),
            )
            .map_err(|_| Stop::Account)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Moment {
    wall: u64,
    boot: u64,
}
impl Moment {
    pub fn now() -> Result<Self, Stop> {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Stop::Account)?
            .as_millis();
        let time = clock_gettime(ClockId::CLOCK_BOOTTIME).map_err(|_| Stop::Account)?;
        let boot = Duration::from(time).as_millis();
        Ok(Self {
            wall: wall.try_into().map_err(|_| Stop::Account)?,
            boot: boot.try_into().map_err(|_| Stop::Account)?,
        })
    }
    fn age(self, now: Self) -> Result<u64, Stop> {
        Ok(now
            .wall
            .checked_sub(self.wall)
            .ok_or(Stop::Account)?
            .max(now.boot.checked_sub(self.boot).ok_or(Stop::Account)?))
    }
    pub fn timely(self, now: Self, snapshot: &AccountDeviceList) -> bool {
        self.age(now).is_ok_and(|age| age <= REQUEST_MS)
            && snapshot.generated_at > 0
            && now.wall.abs_diff(snapshot.generated_at as u64) <= REQUEST_MS
    }
    pub fn remaining(self, now: Self) -> Result<u64, Stop> {
        MAX_MS
            .checked_sub(self.age(now)?)
            .filter(|ms| *ms > 0)
            .ok_or(Stop::Account)
    }
    pub fn supersedes(self, previous: Self) -> bool {
        self.wall > previous.wall && self.boot > previous.boot
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Pair {
    pub local: ProtocolIdentityBinding,
    pub peer: AccountDeviceTarget,
}
impl Pair {
    pub fn includes(&self, target: &AccountDeviceTarget) -> bool {
        target == &self.peer || target == &self.local.account_target()
    }
    pub fn contradicted(&self, snapshot: &AccountDeviceList) -> bool {
        [self.local.account_target(), self.peer.clone()]
            .iter()
            .any(|target| {
                match snapshot
                    .devices
                    .iter()
                    .find(|item| AccountDeviceTarget::from(*item) == *target)
                {
                    Some(item) => item.status != "active",
                    None => !snapshot.truncated,
                }
            })
    }
    pub(super) fn validate(&self, snapshot: &AccountDeviceList) -> Result<(), Stop> {
        let local = self.local.account_target();
        snapshot
            .validate(
                &local.device_id,
                &local.protocol_signing_algorithm,
                &local.protocol_public_key_fingerprint,
            )
            .map_err(|_| Stop::Account)?;
        if local.device_id == self.peer.device_id
            || snapshot.truncated
            || self.contradicted(snapshot)
        {
            return Err(Stop::Account);
        }
        Ok(())
    }
}

pub(super) enum Failure {
    Permanent(Stop),
    Temporary,
}
impl From<Stop> for Failure {
    fn from(value: Stop) -> Self {
        Self::Permanent(value)
    }
}

pub(super) fn denial(error: &SignalingControlError) -> bool {
    matches!(
        error,
        SignalingControlError::ServerRejected {
            class: "device_not_registered"
                | "device_not_active"
                | "device_revoked"
                | "device_frozen"
                | "current_identity_mismatch"
                | "target_identity_mismatch",
            ..
        }
    )
}
pub(super) fn classify(error: SignalingControlError) -> Failure {
    match error {
        SignalingControlError::RequestTimedOut | SignalingControlError::ConnectTimedOut => {
            Failure::Temporary
        }
        SignalingControlError::ServerRejected {
            status: 429 | 500 | 502 | 503 | 504,
            ..
        } if !denial(&error) => Failure::Temporary,
        // A general connection error can include TLS failure. Only a typed
        // temporary response can be retried without changing the expiry.
        _ => Failure::Permanent(Stop::Account),
    }
}

pub(super) async fn read(registry: &dyn Registry, pair: &Pair) -> Result<Moment, Failure> {
    let client = registry.client().await?;
    let started = Moment::now()?;
    let result = tokio::time::timeout(
        Duration::from_millis(REQUEST_MS),
        client.list_account_devices(&pair.local),
    )
    .await
    .map_err(|_| Failure::Temporary)?
    .map_err(classify)?;
    if !started.timely(Moment::now()?, &result) {
        return Err(Stop::Account.into());
    }
    pair.validate(&result)?;
    Ok(started)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn membership_deadline_requires_two_forward_clocks() {
        let initial = Moment {
            wall: 1000,
            boot: 5000,
        };
        for (wall, boot) in [(999, 5100), (1001, 4999), (3601000, 5001), (1001, 3605000)] {
            assert_eq!(initial.remaining(Moment { wall, boot }), Err(Stop::Account));
        }
        assert_eq!(
            initial.remaining(Moment {
                wall: 1100,
                boot: 3604999
            }),
            Ok(1)
        );
        assert!(
            !Moment {
                wall: 1100,
                boot: 5000
            }
            .supersedes(initial)
        );
        assert!(
            !Moment {
                wall: 1000,
                boot: 5010
            }
            .supersedes(initial)
        );
        assert!(
            Moment {
                wall: 1001,
                boot: 5001
            }
            .supersedes(initial)
        );
    }
}
