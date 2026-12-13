//! Keep one UDP socket and one media epoch while replacing only this
//! device's short-lived relay credential. Never send it to a room peer.
use super::{
    AudioFlow, AudioRuntimeTelemetry, Duration, Instant, Mutex, SystemTime, UNIX_EPOCH,
    UdpMediaTransport, mpsc, watch,
};
use crate::media::transport::{
    RELAY_BIND_ACK_TIMEOUT, RELAY_BINDING_REFRESH_INTERVAL, relay_bind_frame,
};
use crate::webrtc::{MediaRelayLease, MediaRelayRole};
use serde::Deserialize;
use std::pin::Pin;
use tokio::time::timeout;
use zeroize::Zeroizing;

type Renewal = Box<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<MediaRelayLease, String>> + Send>> + Send + Sync,
>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Receipt {
    #[serde(rename = "type")]
    kind: String,
    ok: bool,
    session_id: String,
    role: MediaRelayRole,
    expires_at: u64,
}

#[derive(Clone, Copy)]
struct Deadline {
    unix: f64,
    end: Instant,
    margin: Duration,
}
fn now() -> Result<f64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs_f64())
        .map_err(|e| e.to_string())
}
impl Deadline {
    fn from_lease(lease: &MediaRelayLease) -> Result<Self, String> {
        let unix = lease.endpoint.expires_at.ok_or("missing relay expiry")?;
        let seconds = unix - now()?;
        if !(seconds > 0. && seconds <= 86460.)
            || lease.session_id.is_empty()
            || lease.endpoint.port == 0
            || lease.endpoint.host.is_empty()
            || !(crate::media::MEDIA_PACKET_MAX_LEN..=65507).contains(&lease.max_packet_bytes)
        {
            return Err("invalid relay lifetime or datagram budget".into());
        }
        let budget = Duration::from_secs_f64(seconds);
        Ok(Self {
            unix,
            end: Instant::now() + budget,
            margin: (budget / 4).min(Duration::from_secs(15)),
        })
    }

    fn remaining(self) -> Result<Duration, String> {
        let seconds = self.unix - now()?;
        let monotonic = self.end.saturating_duration_since(Instant::now());
        if seconds <= 0. || monotonic.is_zero() {
            return Err("the local media relay lease expired".into());
        }
        Ok(monotonic.min(Duration::from_secs_f64(seconds)))
    }

    fn confirm(self, lease: &MediaRelayLease, bytes: &[u8]) -> Result<(), String> {
        let receipt =
            serde_json::from_slice::<Receipt>(bytes).map_err(|_| "malformed relay receipt")?;
        let expires = if receipt.expires_at >= 1_000_000_000_000 {
            receipt.expires_at / 1000
        } else {
            receipt.expires_at
        };
        if receipt.kind != "bind-result"
            || !receipt.ok
            || receipt.role != lease.role
            || receipt.session_id != lease.session_id
            || expires != self.unix.floor() as u64
        {
            return Err("relay did not confirm the requested room, role and expiry".into());
        }
        self.remaining().map(|_| ())
    }
}

pub(super) struct Relay {
    pub(super) transport: UdpMediaTransport,
    first: MediaRelayLease,
    deadline: Mutex<Deadline>,
    renew: Renewal,
    packets: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    queue: mpsc::Sender<Vec<u8>>,
    flow: AudioFlow,
}
impl Relay {
    pub(super) async fn open<F, R>(
        lease: MediaRelayLease,
        flow: AudioFlow,
        renew: F,
    ) -> Result<Self, String>
    where
        F: Fn() -> R + Send + Sync + 'static,
        R: Future<Output = Result<MediaRelayLease, String>> + Send + 'static,
    {
        let deadline = Deadline::from_lease(&lease)?;
        let transport = UdpMediaTransport::connect((&lease.endpoint).into())
            .await
            .map_err(|e| e.to_string())?;
        let (queue, packets) = mpsc::channel(32);
        let relay = Self {
            transport,
            deadline: Mutex::new(deadline),
            first: lease,
            renew: Box::new(move || Box::pin(renew())),
            queue,
            packets: tokio::sync::Mutex::new(packets),
            flow,
        };
        relay.bind(&relay.first, deadline, None).await?;
        Ok(relay)
    }

    pub(super) fn check(&self) -> Result<(), String> {
        self.deadline.lock().remaining().map(|_| ())
    }

    pub(super) async fn read(&self, out: &mut [u8]) -> Result<usize, String> {
        let data = self
            .packets
            .lock()
            .await
            .recv()
            .await
            .ok_or("the media relay reader closed")?;
        self.check()?;
        let slot = out
            .get_mut(..data.len())
            .ok_or("relay packet exceeds the receiver budget")?;
        slot.copy_from_slice(&data);
        Ok(data.len())
    }

    fn forward(&self, bytes: &[u8], active: Option<&watch::Receiver<bool>>) -> Result<(), String> {
        if bytes.len() > crate::media::MEDIA_PACKET_MAX_LEN {
            return Err("the relay exceeded the negotiated datagram limit".into());
        }
        if self.flow == AudioFlow::ReceivePlayback && active.is_some_and(|v| *v.borrow()) {
            self.queue
                .try_send(bytes.to_vec())
                .map_err(|_| "the relay audio consumer fell behind")?;
        }
        Ok(())
    }

    async fn bind(
        &self,
        lease: &MediaRelayLease,
        deadline: Deadline,
        active: Option<&watch::Receiver<bool>>,
    ) -> Result<(), String> {
        let token = lease
            .endpoint
            .relay_token
            .as_deref()
            .filter(|t| !t.is_empty() && t.len() <= 4096 && t.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or("invalid local media credential")?;
        let frame = Zeroizing::new(relay_bind_frame(token));
        if frame.len() > lease.max_packet_bytes {
            return Err("oversized relay binding".into());
        }
        let socket = self.transport.socket();
        let wait = deadline.remaining()?.min(RELAY_BIND_ACK_TIMEOUT);
        timeout(wait, async {
            super::send_datagram(&self.transport, &frame).await?;
            let mut bytes = [0u8; 4097];
            loop {
                let n = socket.recv(&mut bytes).await.map_err(|e| e.to_string())?;
                if bytes[..n].first() == Some(&b'{') {
                    if n == bytes.len() {
                        return Err("oversized relay receipt".into());
                    }
                    return deadline.confirm(lease, &bytes[..n]);
                }
                self.forward(&bytes[..n], active)?;
            }
        })
        .await
        .map_err(|_| "relay confirmation timed out")?
    }

    fn require_same_route(&self, lease: &MediaRelayLease) -> Result<(), String> {
        if lease.session_id != self.first.session_id
            || lease.role != self.first.role
            || !lease
                .endpoint
                .host
                .eq_ignore_ascii_case(&self.first.endpoint.host)
            || lease.endpoint.port != self.first.endpoint.port
        {
            return Err("the renewed media lease changed its room, role or route".into());
        }
        Ok(())
    }

    // The same reader processes datagrams while waiting for HTTP and for UDP
    // confirmation. There is no detached task and only one binding in flight.
    pub(super) async fn serve(
        &self,
        active: watch::Receiver<bool>,
        counters: &Mutex<AudioRuntimeTelemetry>,
    ) -> Result<(), String> {
        let socket = self.transport.socket();
        let mut bytes = [0u8; crate::media::MEDIA_PACKET_MAX_LEN + 1];
        let mut renewed = None;
        loop {
            let deadline = *self.deadline.lock();
            let delay = deadline.remaining()?.saturating_sub(deadline.margin);
            let renewal = delay <= RELAY_BINDING_REFRESH_INTERVAL;
            let acquire = async {
                tokio::time::sleep(delay.min(RELAY_BINDING_REFRESH_INTERVAL)).await;
                if !renewal {
                    return Ok::<_, String>(None);
                }
                let next = timeout(Duration::from_secs(8), (self.renew)())
                    .await
                    .map_err(|_| "the media lease request timed out")??;
                self.require_same_route(&next)?;
                let next_deadline = Deadline::from_lease(&next)?;
                if next_deadline.unix <= deadline.unix {
                    return Err("the renewed media lease did not extend the deadline".into());
                }
                Ok(Some((next, next_deadline)))
            };
            let next = timeout(deadline.remaining()?, async {
                tokio::pin!(acquire);
                loop {
                    tokio::select! { biased;
                        next = &mut acquire => return next,
                        read = socket.recv(&mut bytes) => {
                            let n = read.map_err(|e|e.to_string())?;
                            if n == bytes.len() || bytes[..n].first() == Some(&b'{') {
                                counters.lock().rejected_datagrams += 1;
                                continue;
                            }
                            self.forward(&bytes[..n], Some(&active))?;
                        }
                    }
                }
            })
            .await
            .map_err(|_| "the local relay lease expired awaiting renewal")??;
            let (lease, binding) = match next.as_ref() {
                Some((next, updated)) => (next, *updated),
                None => (renewed.as_ref().unwrap_or(&self.first), deadline),
            };
            timeout(
                deadline.remaining()?,
                self.bind(lease, binding, Some(&active)),
            )
            .await
            .map_err(|_| "the local relay lease expired during confirmation")??;
            deadline.remaining()?;
            if let Some((next, updated)) = next {
                *self.deadline.lock() = updated;
                renewed = Some(next);
                counters.lock().relay_renewals += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webrtc::MediaAudioEndpointWire;
    use tokio::net::UdpSocket;
    use tokio::time::sleep;

    fn lease(port: u16, token: &str, expiry: u64) -> MediaRelayLease {
        MediaRelayLease {
            session_id: "room".into(),
            role: MediaRelayRole::Responder,
            endpoint: MediaAudioEndpointWire {
                host: "127.0.0.1".into(),
                port,
                relay_token: Some(token.into()),
                expires_at: Some(expiry as f64),
            },
            max_packet_bytes: 1200,
        }
    }
    fn ack(expiry: u64) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"type":"bind-result","ok":true,
            "sessionId":"room","role":"responder","expiresAt":1000*expiry}))
        .unwrap()
    }

    #[test]
    fn only_the_requested_binding_can_confirm_the_lease() {
        let expiry = now().unwrap() as u64 + 60;
        let lease = lease(40111, "first", expiry);
        let deadline = Deadline::from_lease(&lease).unwrap();
        deadline.confirm(&lease, &ack(expiry)).unwrap();
        for (key, value) in [
            ("ok", serde_json::json!(false)),
            ("type", serde_json::json!("other")),
            ("sessionId", serde_json::json!("other")),
            ("role", serde_json::json!("initiator")),
            ("expiresAt", serde_json::json!(expiry + 60)),
        ] {
            let mut bad: serde_json::Value = serde_json::from_slice(&ack(expiry)).unwrap();
            bad[key] = value;
            assert!(
                deadline
                    .confirm(&lease, &serde_json::to_vec(&bad).unwrap())
                    .is_err()
            );
        }
        assert!(
            deadline
                .confirm(&lease, br#"{"type":"bind-result","ok":true}"#)
                .is_err()
        );
    }

    #[tokio::test]
    async fn renew_in_place_without_consuming_pending_audio_as_a_control_receipt() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let first = now().unwrap() as u64 + 4;
        let end = first + 12;
        let worker = tokio::spawn(async move {
            let mut bytes = [0; 512];
            let (n, peer) = server.recv_from(&mut bytes).await.unwrap();
            assert_eq!(bytes[..n], relay_bind_frame("first"));
            server.send_to(&ack(first), peer).await.unwrap();
            let (n, next) = server.recv_from(&mut bytes).await.unwrap();
            assert_eq!(peer, next);
            assert_eq!(bytes[..n], relay_bind_frame("second"));
            server.send_to(b"before-ack", peer).await.unwrap();
            server.send_to(&ack(end), peer).await.unwrap();
            sleep(Duration::from_secs_f64(
                (first as f64 - now().unwrap()).max(0.) + 0.15,
            ))
            .await;
            server.send_to(b"after-expiry", peer).await.unwrap();
        });
        let relay = Relay::open(
            lease(port, "first", first),
            AudioFlow::ReceivePlayback,
            move || async move { Ok(lease(port, "second", end)) },
        )
        .await
        .unwrap();
        let counters = Mutex::new(AudioRuntimeTelemetry::default());
        let (start, active) = watch::channel(true);
        let verify = async {
            let mut packet = [0; 32];
            for expected in [b"before-ack".as_slice(), b"after-expiry".as_slice()] {
                let n = relay.read(&mut packet).await.unwrap();
                assert_eq!(&packet[..n], expected);
            }
            assert!(*start.borrow());
            assert!(now().unwrap() > first as f64);
            relay.check().unwrap();
            assert_eq!(counters.lock().relay_renewals, 1);
            worker.await.unwrap();
        };
        tokio::select! {
            result=relay.serve(active,&counters)=>panic!("unexpected relay stop {result:?}"),
            result=timeout(Duration::from_secs(8),verify)=>result.unwrap()
        }
        assert!(
            relay
                .require_same_route(&lease(port.wrapping_add(1), "third", end + 15))
                .is_err()
        );
        let mut other = lease(port, "third", end + 15);
        other.role = MediaRelayRole::Initiator;
        assert!(relay.require_same_route(&other).is_err());
        other.role = MediaRelayRole::Responder;
        other.session_id = "different".into();
        assert!(relay.require_same_route(&other).is_err());
    }
}
