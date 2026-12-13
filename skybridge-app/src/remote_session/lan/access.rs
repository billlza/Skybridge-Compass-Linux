//! Access and shutdown belong to the acknowledged transaction. Screen bytes
//! and earlier control notices never substitute for a configuration receipt.
use super::*;
use serde::Deserialize;
use skybridge_core::webrtc::StreamConfigurationTransactionWire as Transaction;

pub(super) const TERMINATION_VERSION: u8 = 1;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    #[serde(flatten)]
    ack: StreamConfigurationAckWire,
    session_termination_version: Option<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Termination {
    version: u8,
    transaction: Transaction,
    reason: EndReason,
}

#[derive(Deserialize, Serialize, Debug, Copy, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(super) enum EndReason {
    UserStopped,
    PermissionRevoked,
    CaptureFailed,
}

#[derive(Default)]
pub(super) struct Access {
    grant: Option<RemoteControlAccessWire>,
    committed: Option<Transaction>,
    termination: bool,
}

impl Access {
    pub(super) fn acknowledged(&self) -> bool {
        self.committed.is_some()
    }

    pub(super) fn lease(&self) -> Result<Uuid, String> {
        self.grant
            .as_ref()
            .and_then(|grant| grant.lease)
            .filter(|_| self.acknowledged())
            .ok_or_else(|| "no current desktop control grant".into())
    }

    pub(super) fn acknowledge(
        &mut self,
        request: &StreamConfigurationWire,
        bytes: &[u8],
    ) -> Result<bool, String> {
        self.commit(request, bytes, None)
    }

    // Only an explicitly pending focus change can replace the current
    // transaction. Grant revision and termination negotiation never restart.
    pub(super) fn replace(
        &mut self,
        previous: Transaction,
        request: &StreamConfigurationWire,
        bytes: &[u8],
    ) -> Result<(), String> {
        if self.committed != Some(previous)
            || request
                .stream_configuration_transaction
                .is_none_or(|next| next == previous || next.id.is_nil())
        {
            return Err("the desktop being changed is no longer current".into());
        }
        self.commit(request, bytes, Some(previous)).map(|_| ())
    }

    fn commit(
        &mut self,
        request: &StreamConfigurationWire,
        bytes: &[u8],
        replacing: Option<Transaction>,
    ) -> Result<bool, String> {
        let receipt: Receipt =
            serde_json::from_slice(bytes).map_err(|_| "invalid desktop acknowledgement")?;
        let ack = receipt.ack;
        ack.validate_request(request).map_err(str::to_owned)?;
        let termination = match receipt.session_termination_version {
            None => false,
            Some(TERMINATION_VERSION) => true,
            Some(_) => return Err("invalid desktop termination acknowledgement".into()),
        };
        if ack.accepted_at <= 0.0
            || ack.frame_presentation_ack_version.is_some()
            || self.committed.is_some_and(|tx| {
                tx != replacing.unwrap_or(ack.transaction) || self.termination != termination
            })
        {
            return Err("unexpected desktop acknowledgement options".into());
        }
        let first = !self.acknowledged();
        let changed = self.apply(
            ack.control_access
                .ok_or("the host omitted the managed grant")?,
        )?;
        self.committed = Some(ack.transaction);
        self.termination = termination;
        Ok(first || changed)
    }

    pub(super) fn update(&mut self, bytes: &[u8]) -> Result<bool, String> {
        let grant = serde_json::from_slice(bytes).map_err(|_| "invalid control grant")?;
        Ok(self.apply(grant)? && self.acknowledged())
    }

    fn apply(&mut self, grant: RemoteControlAccessWire) -> Result<bool, String> {
        grant.validate().map_err(str::to_owned)?;
        if let Some(previous) = &self.grant {
            if grant.revision < previous.revision
                || (grant.revision == previous.revision && previous != &grant)
            {
                return Err("the host sent a stale or conflicting input grant".into());
            }
            if previous == &grant {
                return Ok(false);
            }
            if grant.lease.is_some() && grant.lease == previous.lease {
                return Err("the host reused an input lease".into());
            }
        }
        self.grant = Some(grant);
        Ok(true)
    }

    pub(super) fn end(&self, bytes: &[u8]) -> Result<EndReason, String> {
        let end: Termination =
            serde_json::from_slice(bytes).map_err(|_| "invalid desktop termination")?;
        if !self.termination
            || end.version != TERMINATION_VERSION
            || self.committed != Some(end.transaction)
        {
            return Err("desktop termination is outside the agreed stream".into());
        }
        Ok(end.reason)
    }
}

#[derive(Default)]
pub(super) struct PictureOrder {
    sequence: u64,
    timestamp: f64,
}
impl PictureOrder {
    pub(super) fn accept(
        &mut self,
        access: &Access,
        screen: &ScreenDataWire,
    ) -> Result<(), String> {
        let n = screen
            .sequence_number
            .ok_or("missing desktop frame sequence")?;
        if !access.acknowledged()
            || screen.format.as_deref() != Some("h264")
            || n <= self.sequence
            || !screen.timestamp.is_finite()
            || screen.timestamp <= 0.0
            || screen.timestamp < self.timestamp
            || (self.sequence == 0 && screen.is_sync_frame != Some(true))
        {
            return Err("the desktop screen is outside its approved stream".into());
        }
        self.sequence = n;
        self.timestamp = screen.timestamp;
        Ok(())
    }
}
