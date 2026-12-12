//! Listener-owned, bounded transactions. A retry can read the same candidate
//! or committed response, but cannot start a second prompt or consume it twice.
use super::{
    Ack, Candidate, Confirm, ConnectionSecurityPolicy, ConnectionSecurityPolicyPublisher, Envelope,
    Instant, LocalIdentity, PairingCodePreview, Pending, Request, Result, TcpControlCallback,
    TcpControlEvent, commit, invalid, preflight, proof, require_current,
};
use crate::p2p::{
    LocalCryptoSuitePolicy, ValidatedPairingIdentity, driver::HandshakeDriver,
    security_policy::PairingPolicyWatch,
};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Mutex, MutexGuard},
    time::Duration,
};
use uuid::Uuid;

// The signed identity and its policy generation stay with the listener. A
// presentation receives no approval capability and cannot construct a pin.
struct Awaiting {
    watch: PairingPolicyWatch,
    pairing: ValidatedPairingIdentity,
    remembered: bool,
    display: Option<tokio::sync::watch::Sender<()>>,
}

impl Envelope {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| {
            crate::p2p::P2PError::Protocol(format!("encode signed identity reply: {e}"))
        })
    }
}

struct Admitted {
    started: Instant,
    policy: ConnectionSecurityPolicy,
    request: Request,
    candidate: Candidate,
    pending: Option<Awaiting>,
    completed: Option<Ack>,
}

#[derive(Default)]
struct Table {
    entries: HashMap<Uuid, Admitted>,
    attempts: VecDeque<(Instant, String)>,
}

impl Table {
    fn admit(&mut self, pin: &str) -> Result<()> {
        let t = Instant::now();
        self.entries
            .retain(|_, entry| t.duration_since(entry.started) < proof::TTL);
        while self
            .attempts
            .front()
            .is_some_and(|(time, _)| t.duration_since(*time) >= Duration::from_secs(10))
        {
            self.attempts.pop_front();
        }
        if pin.len() != 64
            || self.attempts.len() >= 64
            || self
                .attempts
                .iter()
                .filter(|(_, other)| other == pin)
                .count()
                >= 8
        {
            return Err(invalid("identity binding admission rate exceeded"));
        }
        self.attempts.push_back((t, pin.into()));
        Ok(())
    }

    fn room(&self, request: &Request) -> Result<()> {
        if self.entries.len() >= 32
            || self
                .entries
                .values()
                .filter(|entry| {
                    entry.request.requester_protocol_identity_fingerprint
                        == request.requester_protocol_identity_fingerprint
                })
                .count()
                >= 4
        {
            return Err(invalid("identity binding table is full"));
        }
        Ok(())
    }
}

pub(crate) struct Responder {
    policies: ConnectionSecurityPolicyPublisher,
    table: Mutex<Table>,
}

impl Responder {
    pub(crate) fn new(policies: ConnectionSecurityPolicyPublisher) -> Self {
        Self {
            policies,
            table: Mutex::new(Table::default()),
        }
    }
    fn state(&self) -> Result<MutexGuard<'_, Table>> {
        self.table
            .lock()
            .map_err(|_| invalid("identity transaction state unavailable"))
    }

    pub(crate) async fn process(
        &self,
        message: Envelope,
        identity: &LocalIdentity,
        policy: ConnectionSecurityPolicy,
        callback: Option<&TcpControlCallback>,
    ) -> Result<Envelope> {
        require_current(&self.policies, policy)?;
        match message {
            Envelope::Request(request) => {
                if callback.is_none() {
                    return Err(invalid("no local pairing prompt is available"));
                }
                Ok(Envelope::Candidate(
                    self.start(identity, policy, request).await?,
                ))
            }
            Envelope::Confirm(confirm) => Ok(Envelope::Ack(
                self.finish(identity, confirm, callback).await?,
            )),
            _ => Err(invalid("unsolicited identity binding response")),
        }
    }

    pub(crate) fn sent(
        &self,
        reply: &Envelope,
        callback: Option<&TcpControlCallback>,
    ) -> Result<()> {
        let Envelope::Candidate(candidate) = reply else {
            return Ok(());
        };
        let submit = callback.ok_or_else(|| invalid("no local pairing prompt is available"))?;
        let preview = {
            let mut table = self.state()?;
            let Some(waiting) = table
                .entries
                .get_mut(&candidate.transaction_id)
                .filter(|entry| entry.candidate == *candidate)
                .and_then(|entry| entry.pending.as_mut())
                .filter(|waiting| waiting.display.is_none())
            else {
                // A duplicate write or delayed send completion does not reopen a comparison.
                return Ok(());
            };
            waiting.watch.check()?;
            proof::live(candidate.sent_at, candidate.expires_at, None)?;
            let (owner, retired) = tokio::sync::watch::channel(());
            waiting.display = Some(owner);
            PairingCodePreview::new(
                &waiting.pairing,
                waiting.remembered,
                waiting.watch.clone(),
                retired,
            )
        };
        submit(TcpControlEvent::IdentityBindingCode { preview });
        Ok(())
    }

    async fn start(
        &self,
        identity: &LocalIdentity,
        policy: ConnectionSecurityPolicy,
        r: Request,
    ) -> Result<Candidate> {
        r.shape()?;
        self.state()?
            .admit(&r.requester_protocol_identity_fingerprint)?;
        let allowed = policy
            .local_crypto_suite_policy
            .control_path_suite_allowlist();
        if policy.local_crypto_suite_policy == LocalCryptoSuitePolicy::ClassicOnly
            || !HandshakeDriver::runtime_advertised_crypto_suites()
                .iter()
                .any(|suite| {
                    suite.is_pqc()
                        && policy.handshake.allows_suite(*suite)
                        && identity.supports_suite(*suite)
                        && allowed.contains(suite)
                })
        {
            return Err(invalid(
                "post-quantum control binding is unavailable under this policy",
            ));
        }
        let watch = self.policies.pairing_watch();
        let remembered = preflight(
            &r.requester_device_id,
            &r.requester_protocol_identity_fingerprint,
            policy,
        )?;
        {
            let table = self.state()?;
            if let Some(entry) = table.entries.get(&r.transaction_id) {
                if entry.request != r || (entry.pending.is_none() && entry.completed.is_none()) {
                    return Err(invalid(
                        "identity binding transaction is already consumed or conflicts",
                    ));
                }
                if let Some(pending) = &entry.pending {
                    pending.watch.check()?;
                }
                require_current(&self.policies, entry.policy)?;
                proof::live(entry.candidate.sent_at, entry.candidate.expires_at, None)?;
                return Ok(entry.candidate.clone());
            }
            table.room(&r)?;
        }
        r.verify_request(identity).await?;
        let candidate = Candidate::create(&r, identity).await?;
        let pairing = candidate.approval(&r, false)?;
        require_current(&self.policies, policy)?;
        let mut table = self.state()?;
        table.room(&r)?;
        if table.entries.contains_key(&r.transaction_id) {
            return Err(invalid("a concurrent request already owns this binding"));
        }
        watch.check()?;
        let pending = Awaiting {
            watch,
            pairing,
            remembered,
            display: None,
        };
        table.entries.insert(
            r.transaction_id,
            Admitted {
                started: Instant::now(),
                policy,
                request: r,
                candidate: candidate.clone(),
                pending: Some(pending),
                completed: None,
            },
        );
        Ok(candidate)
    }

    async fn finish(
        &self,
        identity: &LocalIdentity,
        v: Confirm,
        callback: Option<&TcpControlCallback>,
    ) -> Result<Ack> {
        let (request, candidate, policy, started) = {
            let mut table = self.state()?;
            table.admit(&v.requester_protocol_identity_fingerprint)?;
            let entry = table
                .entries
                .get(&v.transaction_id)
                .ok_or_else(|| invalid("identity confirmation expired or unknown"))?;
            (
                entry.request.clone(),
                entry.candidate.clone(),
                entry.policy,
                entry.started,
            )
        };
        require_current(&self.policies, policy)?;
        v.verify_confirm(&request, &candidate).await?;
        let trusted = preflight(
            &v.requester_device_id,
            &v.requester_protocol_identity_fingerprint,
            policy,
        )?;
        let pending = {
            let mut table = self.state()?;
            let entry = table
                .entries
                .get_mut(&v.transaction_id)
                .filter(|entry| entry.started == started && entry.request == request)
                .ok_or_else(|| invalid("identity binding expired"))?;
            if let Some(ack) = &entry.completed {
                if !trusted || ack.confirm_hash_hex != v.hash()? {
                    return Err(invalid("confirmed identity or confirmation changed"));
                }
                proof::live(ack.sent_at, ack.expires_at, Some(v.expires_at))?;
                return Ok(ack.clone());
            }
            entry
                .pending
                .take()
                .ok_or_else(|| invalid("confirmation already in progress or failed"))?
        };
        let remaining = v
            .check(&request, &candidate)?
            .min(proof::TTL.saturating_sub(started.elapsed()));
        // A mismatched signature never takes the entry. Once this exact
        // confirmation owns it, retire its preview before asking for consent.
        drop(pending.display);
        let mut pairing = pending.pairing;
        pairing.expires_at = pairing.expires_at.min(Instant::now() + remaining);
        let approved = Pending::ask(pairing, pending.watch, callback)?
            .approve(remaining)
            .await?;
        let ack = Ack::create(&v, identity).await?;
        let remaining = v
            .check(&request, &candidate)?
            .min(proof::TTL.saturating_sub(started.elapsed()));
        commit(approved, &self.policies, policy, remaining)?;
        // No acknowledgement leaves this process before the durable pin.
        proof::live(ack.sent_at, ack.expires_at, Some(v.expires_at))?;
        let mut table = self.state()?;
        let entry = table
            .entries
            .get_mut(&v.transaction_id)
            .filter(|entry| entry.started == started && entry.request == request)
            .ok_or_else(|| invalid("identity binding expired during commit"))?;
        entry.completed = Some(ack.clone());
        Ok(ack)
    }
}
