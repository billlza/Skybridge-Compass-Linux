//! Send and receive pipelines for one authenticated audio session.
//!
//! The sender accumulates captured PCM, cuts it into profile-sized frames,
//! encodes each with Opus, and seals it into an SBMA v2 datagram. The receiver
//! opens datagrams, rejects replays, reorders through the jitter buffer, and
//! decodes with packet-loss concealment on confirmed gaps.
//!
//! Both halves are deterministic: they take the current time as an argument and
//! never touch a socket, so the full pipeline is exercised in unit tests and the
//! async driver stays a thin shell around them.

use std::time::Duration;

use rand::RngExt;
use thiserror::Error;

use super::codec::{AudioCodecError, AudioDecoder, AudioEncoder};
use super::flags;
use super::jitter::{JitterBuffer, JitterFrame, JitterInsertResult, JitterPop};
use super::keys::{MediaDirectionKeys, MediaEndpointRole};
use super::packet::{self, MediaPacketError, MediaPacketHeader};
use super::profile::{AudioMode, AudioProfile, MediaTelemetry};
use super::replay::MediaReplayWindow;
use super::transport::{MediaEndpoint, RelayBindPolicy};

/// Role of the local endpoint in the media session.
pub type MediaSessionRole = MediaEndpointRole;

/// Failures raised by the audio session pipelines.
#[derive(Debug, Error)]
pub enum AudioSessionError {
    /// The Opus codec failed.
    #[error(transparent)]
    Codec(#[from] AudioCodecError),

    /// A datagram could not be sealed or opened.
    #[error(transparent)]
    Packet(#[from] MediaPacketError),
}

/// Everything needed to start one audio session.
#[derive(Debug, Clone)]
pub struct AudioSessionConfig {
    /// Textual session identifier shared with the peer.
    pub session_id: String,
    /// Negotiated audio mode.
    pub mode: AudioMode,
    /// Remote media endpoint.
    pub endpoint: MediaEndpoint,
    /// How firmly a relay lease must be confirmed before media flows.
    pub relay_bind_policy: RelayBindPolicy,
    /// Local role in the handshake that produced the media secrets.
    pub role: MediaSessionRole,
}

impl AudioSessionConfig {
    /// Creates a configuration with the acknowledgement-required relay policy.
    pub fn new(
        session_id: impl Into<String>,
        mode: AudioMode,
        endpoint: MediaEndpoint,
        role: MediaSessionRole,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            mode,
            endpoint,
            relay_bind_policy: RelayBindPolicy::RequireAcknowledgement,
            role,
        }
    }

    /// Profile implied by the negotiated mode.
    pub fn profile(&self) -> AudioProfile {
        AudioProfile::for_mode(self.mode)
    }
}

/// Capture-side pipeline: PCM in, sealed datagrams out.
#[derive(Debug)]
pub struct AudioSender {
    encoder: AudioEncoder,
    keys: MediaDirectionKeys,
    profile: AudioProfile,
    mode: AudioMode,
    session_id_hash: u64,
    sequence: u64,
    timestamp_samples: u64,
    nonce_counter: u64,
    pending_pcm: Vec<u8>,
    frame_bytes: usize,
    max_pending_frames: usize,
    telemetry: MediaTelemetry,
}

impl AudioSender {
    /// Creates a sender bound to the send half of the session key material.
    ///
    /// The nonce counter starts at a random point in the lower half of the
    /// counter space, matching the Apple sender: a restarted session that reuses
    /// an epoch never replays a nonce it already used, and the upper half stays
    /// free so the `+= 1` per packet cannot wrap during any realistic session.
    pub fn new(
        session_id: &str,
        mode: AudioMode,
        keys: MediaDirectionKeys,
    ) -> Result<Self, AudioSessionError> {
        let profile = AudioProfile::for_mode(mode);
        let encoder = AudioEncoder::with_profile(mode, profile)?;
        let frame_bytes = profile.pcm_byte_count();
        let mut seed = [0u8; 8];
        rand::rng().fill(&mut seed);
        let nonce_counter = (u64::from_be_bytes(seed) % (u64::MAX / 2)) + 1;

        Ok(Self {
            encoder,
            keys,
            profile,
            mode,
            session_id_hash: super::keys::session_id_hash(session_id),
            sequence: 0,
            timestamp_samples: 0,
            nonce_counter,
            pending_pcm: Vec::with_capacity(frame_bytes * 4),
            frame_bytes,
            max_pending_frames: max_pending_pcm_frame_count(mode, &profile),
            telemetry: MediaTelemetry::new("pending"),
        })
    }

    /// Active profile.
    pub fn profile(&self) -> &AudioProfile {
        &self.profile
    }

    /// Active mode.
    pub fn mode(&self) -> AudioMode {
        self.mode
    }

    /// Sequence number the next datagram will carry.
    pub fn next_sequence(&self) -> u64 {
        self.sequence
    }

    /// Capture and codec telemetry. Only the runtime observes socket
    /// completion, so use its snapshot for the successful send count.
    pub fn telemetry(&self) -> &MediaTelemetry {
        &self.telemetry
    }

    /// Datagram copies the sender emits per frame.
    ///
    /// The low-latency profile duplicates every frame because it cannot afford
    /// a retransmission round trip; the high-fidelity profile relies on FEC and
    /// the deeper jitter buffer instead.
    pub fn redundant_copy_count(&self) -> usize {
        match self.mode {
            AudioMode::LowLatency => 2,
            AudioMode::HighFidelity => 1,
        }
    }

    /// Delay between redundant copies, so a single loss burst cannot take both.
    pub fn redundant_stagger(&self) -> Duration {
        Duration::from_millis(u64::from((self.profile.frame_duration_ms / 4).clamp(1, 5)))
    }

    /// Retargets the encoder bitrate within the profile bounds.
    pub fn set_bitrate(&mut self, bits_per_second: u32) -> Result<u32, AudioSessionError> {
        Ok(self.encoder.set_bitrate(bits_per_second)?)
    }

    /// Current encoder bitrate.
    pub fn bitrate(&self) -> u32 {
        self.encoder.bitrate()
    }

    /// Records the active playback or capture route for telemetry.
    pub fn set_route(&mut self, route: impl Into<String>) {
        self.telemetry.playback_route = route.into();
    }

    // A parked host must not send a partial sample from the previous interval.
    // Keep the media keys, sequence, sample clock and nonce counter intact.
    #[cfg(target_os = "linux")]
    pub(super) fn retire_capture(&mut self) -> Result<(), AudioSessionError> {
        self.pending_pcm.fill(0);
        self.pending_pcm.clear();
        let bitrate = self.encoder.bitrate();
        self.encoder = AudioEncoder::with_profile(self.mode, self.profile)?;
        self.encoder.set_bitrate(bitrate)?;
        Ok(())
    }

    /// Accepts captured interleaved little-endian PCM.
    ///
    /// Returns the number of whole frames dropped because the backlog exceeded
    /// the profile bound. Dropping the oldest audio is the correct response to a
    /// stalled network: keeping it would only deepen the delay.
    pub fn push_pcm(&mut self, pcm16_le: &[u8]) -> u64 {
        self.pending_pcm.extend_from_slice(pcm16_le);
        self.telemetry.captured_packets += (pcm16_le.len() / self.frame_bytes.max(1)) as u64;

        let max_bytes = self.max_pending_frames * self.frame_bytes;
        if self.pending_pcm.len() <= max_bytes {
            return 0;
        }
        let overflow = self.pending_pcm.len() - max_bytes;
        let frames_to_drop = overflow.div_ceil(self.frame_bytes).max(1);
        let bytes_to_drop = (frames_to_drop * self.frame_bytes).min(self.pending_pcm.len());
        self.pending_pcm.drain(..bytes_to_drop);
        frames_to_drop as u64
    }

    /// Encodes and seals every whole frame currently buffered.
    ///
    /// The returned datagrams are ready for the wire; the caller is responsible
    /// for emitting [`Self::redundant_copy_count`] copies of each.
    pub fn drain_datagrams(&mut self) -> Result<Vec<Vec<u8>>, AudioSessionError> {
        let mut datagrams = Vec::new();
        while self.pending_pcm.len() >= self.frame_bytes {
            let frame: Vec<u8> = self.pending_pcm.drain(..self.frame_bytes).collect();
            datagrams.push(self.seal_frame(&frame)?);
        }
        Ok(datagrams)
    }

    fn seal_frame(&mut self, pcm16_le: &[u8]) -> Result<Vec<u8>, AudioSessionError> {
        let payload = self.encoder.encode_bytes(pcm16_le)?;
        self.telemetry.encoded_packets += 1;

        let header = MediaPacketHeader {
            session_id_hash: self.session_id_hash,
            stream_id: packet::MEDIA_DEFAULT_STREAM_ID,
            sequence: self.sequence,
            timestamp_samples: self.timestamp_samples,
            flags: flags::for_mode(self.mode),
            wire_direction: self.keys.wire_direction(),
            transcript_prefix: self.keys.transcript_prefix(),
            key_epoch: self.keys.epoch(),
            nonce_counter: self.nonce_counter,
        };

        // Reserve the counters before sealing so a codec failure still burns the
        // nonce rather than reusing it on the next attempt.
        self.sequence = self.sequence.wrapping_add(1);
        self.timestamp_samples = self
            .timestamp_samples
            .wrapping_add(self.profile.timestamp_increment());
        self.nonce_counter = self.nonce_counter.wrapping_add(1);

        Ok(packet::seal(&payload, &header, &self.keys)?)
    }
}

/// Outcome of handing one datagram to the receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveOutcome {
    /// The datagram was authenticated and buffered.
    Buffered,
    /// The datagram was a replay or fell outside the replay window.
    ReplayRejected,
    /// The datagram authenticated but arrived after its playout slot.
    Late,
    /// The datagram authenticated but duplicated a buffered sequence.
    Duplicate,
    /// The datagram was buffered and displaced the oldest buffered frame.
    EvictedOldest,
}

/// Playback-side pipeline: sealed datagrams in, decoded PCM out.
#[derive(Debug)]
pub struct AudioReceiver {
    decoder: AudioDecoder,
    keys: MediaDirectionKeys,
    profile: AudioProfile,
    expected_session_id_hash: u64,
    replay: MediaReplayWindow,
    retired_through: Option<u64>,
    played_at_route_start: u64,
    jitter: JitterBuffer<Vec<u8>>,
    telemetry: MediaTelemetry,
    observed_mode: Option<AudioMode>,
}

impl AudioReceiver {
    /// Creates a receiver bound to the receive half of the session key material.
    pub fn new(
        session_id: &str,
        mode: AudioMode,
        keys: MediaDirectionKeys,
    ) -> Result<Self, AudioSessionError> {
        let profile = AudioProfile::for_mode(mode);
        Ok(Self {
            decoder: AudioDecoder::with_profile(profile)?,
            keys,
            profile,
            expected_session_id_hash: super::keys::session_id_hash(session_id),
            replay: MediaReplayWindow::default(),
            retired_through: None,
            played_at_route_start: 0,
            jitter: JitterBuffer::new(
                profile.jitter_target_ms,
                profile.jitter_max_ms,
                profile.frame_duration_ms,
            ),
            telemetry: MediaTelemetry::new("pending"),
            observed_mode: None,
        })
    }

    /// Telemetry counters accumulated so far.
    pub fn telemetry(&self) -> &MediaTelemetry {
        &self.telemetry
    }

    /// Mode the peer stamped into the most recent authenticated header.
    pub fn observed_mode(&self) -> Option<AudioMode> {
        self.observed_mode
    }

    /// Frames currently held by the jitter buffer.
    pub fn buffered_frame_count(&self) -> usize {
        self.jitter.buffered_frame_count()
    }

    /// Records the active playback route for telemetry.
    pub fn set_route(&mut self, route: impl Into<String>) {
        self.telemetry.playback_route = route.into();
    }

    // Jitter and decoder history are local presentation state. Delayed packets
    // from a previous focus interval must still fail the sequence boundary.
    pub(super) fn retire_playback(&mut self) -> Result<(), AudioSessionError> {
        self.jitter.reset();
        self.retired_through = self.replay.highest_sequence();
        self.played_at_route_start = self.telemetry.played_packets;
        self.decoder = AudioDecoder::with_profile(self.profile)?;
        Ok(())
    }

    /// Authenticates one datagram and buffers its payload.
    ///
    /// Ordering matters: the replay window is only advanced after the AEAD has
    /// verified the packet, so a forged sequence cannot poison the window.
    pub fn accept_datagram(
        &mut self,
        datagram: &[u8],
        now: Duration,
    ) -> Result<ReceiveOutcome, AudioSessionError> {
        let opened = packet::open(
            datagram,
            &self.keys,
            Some(self.expected_session_id_hash),
            Some(packet::MEDIA_DEFAULT_STREAM_ID),
        )?;
        self.telemetry.received_packets += 1;

        if self
            .retired_through
            .is_some_and(|sequence| opened.header.sequence <= sequence)
            || !self.replay.accept(opened.header.sequence)
        {
            self.telemetry.replay_rejected_packets += 1;
            return Ok(ReceiveOutcome::ReplayRejected);
        }
        if let Some(mode) = flags::mode_from_flags(opened.header.flags) {
            self.observed_mode = Some(mode);
        }

        let result = self.jitter.insert(JitterFrame {
            sequence: opened.header.sequence,
            timestamp_samples: opened.header.timestamp_samples,
            inserted_at: now,
            payload: opened.payload,
        });
        Ok(match result {
            JitterInsertResult::Accepted => ReceiveOutcome::Buffered,
            JitterInsertResult::Duplicate => ReceiveOutcome::Duplicate,
            JitterInsertResult::DroppedLate => {
                self.telemetry.late_packets += 1;
                ReceiveOutcome::Late
            }
            JitterInsertResult::EvictedOldest => {
                self.telemetry.lost_packets += 1;
                ReceiveOutcome::EvictedOldest
            }
        })
    }

    /// Produces every frame that is ready for playback at `now`.
    ///
    /// Confirmed gaps are concealed rather than skipped, so the playback device
    /// receives an unbroken stream of profile-sized frames.
    pub fn drain_pcm(&mut self, now: Duration) -> Result<Vec<Vec<i16>>, AudioSessionError> {
        self.drain_for_output(now, usize::MAX, 0)
    }

    // Keep the remaining authenticated packets in the jitter buffer.
    // Decoding and PLC both advance the codec clock and cannot be rolled back.
    pub(crate) fn drain_for_output(
        &mut self,
        now: Duration,
        free_samples: usize,
        queued_samples: usize,
    ) -> Result<Vec<Vec<i16>>, AudioSessionError> {
        self.drain_for_device(now, free_samples, queued_samples, Duration::ZERO)
    }

    pub(super) fn drain_for_device(
        &mut self,
        now: Duration,
        free_samples: usize,
        queued_samples: usize,
        device_tail: Duration,
    ) -> Result<Vec<Vec<i16>>, AudioSessionError> {
        let mut frames = Vec::new();
        let packet = self.frame_sample_count();
        let available = free_samples / packet;
        // Before the first callback, all previously submitted packets are
        // still queued. Do not use the startup pre-roll as a running clock.
        let played = self.telemetry.played_packets - self.played_at_route_start;
        let (software, committed) = if played > (queued_samples / packet) as u64 {
            let samples_per_second =
                u64::from(self.profile.channels) * u64::from(self.profile.sample_rate);
            (
                Duration::from_micros(
                    1_000_000 * queued_samples.min(packet) as u64 / samples_per_second,
                ),
                device_tail,
            )
        } else {
            (Duration::ZERO, Duration::ZERO)
        };
        while frames.len() < available {
            match self.jitter.pop_for_device(now, software, committed) {
                JitterPop::Frame(frame) => {
                    let pcm = self.decoder.decode(&frame.payload)?;
                    self.telemetry.decoded_packets += 1;
                    self.telemetry.played_packets += 1;
                    frames.push(pcm);
                }
                JitterPop::Gap { .. } => {
                    let pcm = self.decoder.conceal()?;
                    self.telemetry.lost_packets += 1;
                    self.telemetry.plc_frames += 1;
                    self.telemetry.played_packets += 1;
                    frames.push(pcm);
                }
                JitterPop::Wait => break,
            }
        }
        self.telemetry.jitter_ms = self.jitter.buffered_millis() as f64;
        Ok(frames)
    }

    /// Interleaved sample count of one decoded frame.
    pub fn frame_sample_count(&self) -> usize {
        self.profile.interleaved_sample_count()
    }
}

/// Largest PCM backlog the sender keeps, expressed in whole frames.
///
/// The low-latency profile keeps a deliberately deep floor so a transient
/// scheduler stall does not shred the stream, while the high-fidelity profile
/// tracks its own jitter ceiling.
fn max_pending_pcm_frame_count(mode: AudioMode, profile: &AudioProfile) -> usize {
    let profile_limit = (profile.jitter_max_ms / profile.frame_duration_ms.max(1)) as usize;
    match mode {
        AudioMode::LowLatency => profile_limit.max(128),
        AudioMode::HighFidelity => profile_limit.max(4),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{AudioReceiver, AudioSender, ReceiveOutcome, max_pending_pcm_frame_count};
    use crate::media::keys::{MediaEndpointRole, MediaKeyMaterial};
    use crate::media::profile::{AudioMode, AudioProfile};

    fn material(role: MediaEndpointRole) -> MediaKeyMaterial {
        let (send, receive) = match role {
            MediaEndpointRole::Initiator => (b"alpha".as_slice(), b"beta".as_slice()),
            MediaEndpointRole::Responder => (b"beta".as_slice(), b"alpha".as_slice()),
        };
        MediaKeyMaterial::derive(send, receive, "session-42", &[4u8; 32], 0, role)
            .expect("derivation")
    }

    fn pcm_frames(profile: &AudioProfile, frames: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(profile.pcm_byte_count() * frames);
        for index in 0..(profile.samples_per_channel() * frames) {
            let phase =
                2.0 * std::f64::consts::PI * 440.0 * index as f64 / profile.sample_rate as f64;
            let sample = (phase.sin() * 10_000.0) as i16;
            for _ in 0..profile.channels {
                bytes.extend_from_slice(&sample.to_le_bytes());
            }
        }
        bytes
    }

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    #[test]
    fn partial_device_periods_hold_complete_opus_packets_without_advancing_the_clock() {
        for mode in [AudioMode::LowLatency, AudioMode::HighFidelity] {
            let profile = AudioProfile::for_mode(mode);
            let mut sender = AudioSender::new(
                "session-42",
                mode,
                material(MediaEndpointRole::Initiator).send,
            )
            .unwrap();
            let mut receiver = AudioReceiver::new(
                "session-42",
                mode,
                material(MediaEndpointRole::Responder).receive,
            )
            .unwrap();
            let mut reference = AudioReceiver::new(
                "session-42",
                mode,
                material(MediaEndpointRole::Responder).receive,
            )
            .unwrap();
            assert_eq!(sender.push_pcm(&pcm_frames(&profile, 4)), 0);
            for packet in sender.drain_datagrams().unwrap() {
                for peer in [&mut receiver, &mut reference] {
                    assert_eq!(
                        peer.accept_datagram(&packet, ms(0)).unwrap(),
                        ReceiveOutcome::Buffered
                    );
                }
            }
            let mut delivered = Vec::new();
            for (free, count) in [
                (0, 0),
                (2 * (960 - 256), 0),
                (2 * (960 - 480), 0),
                (2 * (1920 - 256), 1),
                (3840, 2),
                (1920, 1),
            ] {
                let batch = receiver.drain_for_output(ms(200), free, 0).unwrap();
                assert_eq!(batch.len(), count);
                delivered.extend(batch);
                assert_eq!(receiver.buffered_frame_count(), 4 - delivered.len());
                assert_eq!(receiver.telemetry().decoded_packets, delivered.len() as u64);
            }
            assert_eq!(delivered, reference.drain_pcm(ms(500)).unwrap());
            assert_eq!(receiver.telemetry().plc_frames, 0);
            assert_eq!(receiver.telemetry().lost_packets, 0);
        }
    }

    #[test]
    fn a_ready_packet_can_fill_the_rest_of_the_next_native_period() {
        let mode = AudioMode::LowLatency;
        let mut sender = AudioSender::new(
            "session-42",
            mode,
            material(MediaEndpointRole::Initiator).send,
        )
        .unwrap();
        let mut receiver = AudioReceiver::new(
            "session-42",
            mode,
            material(MediaEndpointRole::Responder).receive,
        )
        .unwrap();
        let profile = AudioProfile::for_mode(mode);
        assert_eq!(sender.push_pcm(&pcm_frames(&profile, 2)), 0);
        let packets = sender.drain_datagrams().unwrap();
        assert_eq!(
            receiver.accept_datagram(&packets[0], ms(0)).unwrap(),
            ReceiveOutcome::Buffered
        );
        assert_eq!(receiver.drain_for_output(ms(40), 9600, 0).unwrap().len(), 1);
        assert_eq!(
            receiver.accept_datagram(&packets[1], ms(60)).unwrap(),
            ReceiveOutcome::Buffered
        );
        // Nothing has played yet. Even a full packet cannot start the
        // next one early while the stream is still being primed.
        assert!(
            receiver
                .drain_for_output(ms(85), 7680, 1920)
                .unwrap()
                .is_empty()
        );
        // 640 frames take 13.333 ms at 48 kHz. A 1024-frame callback
        // arriving now would otherwise insert 384 silent stereo frames.
        assert!(
            receiver
                .drain_for_output(ms(86), 8320, 1280)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            receiver.drain_for_output(ms(98), 8320, 1280).unwrap().len(),
            1
        );
        assert_eq!(receiver.telemetry().plc_frames, 0);
    }

    #[test]
    fn sealing_a_packet_is_not_a_successful_network_send() {
        for mode in AudioMode::all() {
            let profile = AudioProfile::for_mode(mode);
            let mut sender = AudioSender::new(
                "session-42",
                mode,
                material(MediaEndpointRole::Initiator).send,
            )
            .unwrap();
            assert_eq!(sender.push_pcm(&pcm_frames(&profile, 1)), 0);
            let packets = sender.drain_datagrams().unwrap();
            assert_eq!(packets.len(), 1);
            assert_eq!(sender.telemetry().encoded_packets, 1);
            assert_eq!(sender.telemetry().sent_packets, 0);
        }
    }

    #[test]
    fn a_full_session_round_trips_audio() {
        let mode = AudioMode::LowLatency;
        let profile = AudioProfile::for_mode(mode);
        let initiator = material(MediaEndpointRole::Initiator);
        let responder = material(MediaEndpointRole::Responder);

        let mut sender = AudioSender::new("session-42", mode, initiator.send).expect("sender");
        let mut receiver =
            AudioReceiver::new("session-42", mode, responder.receive).expect("receiver");

        assert_eq!(sender.push_pcm(&pcm_frames(&profile, 3)), 0);
        let datagrams = sender.drain_datagrams().expect("drain");
        assert_eq!(datagrams.len(), 3);

        for datagram in &datagrams {
            assert_eq!(
                receiver.accept_datagram(datagram, ms(0)).expect("accept"),
                ReceiveOutcome::Buffered
            );
        }

        let frames = receiver.drain_pcm(ms(200)).expect("drain");
        assert_eq!(frames.len(), 3);
        for frame in &frames {
            assert_eq!(frame.len(), profile.interleaved_sample_count());
        }
        assert_eq!(receiver.telemetry().received_packets, 3);
        assert_eq!(receiver.telemetry().decoded_packets, 3);
        assert_eq!(receiver.telemetry().plc_frames, 0);
        assert_eq!(receiver.observed_mode(), Some(mode));
    }

    #[test]
    fn callback_tail_covers_a_short_refill_without_shortening_reorder_grace() {
        for mode in [AudioMode::LowLatency, AudioMode::HighFidelity] {
            let profile = AudioProfile::for_mode(mode);
            let target = u64::from(profile.jitter_target_ms);
            let mut sender = AudioSender::new(
                "session-42",
                mode,
                material(MediaEndpointRole::Initiator).send,
            )
            .unwrap();
            let mut receiver = AudioReceiver::new(
                "session-42",
                mode,
                material(MediaEndpointRole::Responder).receive,
            )
            .unwrap();
            sender.push_pcm(&pcm_frames(&profile, 4));
            let packets = sender.drain_datagrams().unwrap();
            receiver.accept_datagram(&packets[0], ms(0)).unwrap();
            assert_eq!(receiver.drain_pcm(ms(target)).unwrap().len(), 1);
            receiver.accept_datagram(&packets[1], ms(200)).unwrap();
            // A 1024-frame callback left 192 stereo frames (4 ms) in
            // software. The next packet still needs 23 ms before output.
            let now = ms(200 + target - 23);
            for tail in [0, 18] {
                assert!(
                    receiver
                        .drain_for_device(now, 9216, 384, ms(tail))
                        .unwrap()
                        .is_empty()
                );
            }
            // The captured device period has 62 ms outstanding. Capping
            // the *combined* lead at 20 ms leaves only 192 frames ready.
            let refill = receiver.drain_for_device(now, 9216, 384, ms(62)).unwrap();
            assert_eq!(
                refill.len(),
                1,
                "a ready packet was withheld from a short period"
            );
            assert!(192 + refill[0].len() / 2 >= 1024);
            receiver.accept_datagram(&packets[3], ms(400)).unwrap();
            for tick in [400, 400 + target - 1] {
                assert!(
                    receiver
                        .drain_for_device(ms(tick), 9216, 384, ms(62))
                        .unwrap()
                        .is_empty()
                );
            }
            assert_eq!(receiver.telemetry().plc_frames, 0);
        }
    }

    #[test]
    fn new_focus_requires_its_own_output_callback_before_reading_ahead() {
        let mode = AudioMode::LowLatency;
        let profile = AudioProfile::for_mode(mode);
        let mut sender = AudioSender::new(
            "session-42",
            mode,
            material(MediaEndpointRole::Initiator).send,
        )
        .unwrap();
        let mut receiver = AudioReceiver::new(
            "session-42",
            mode,
            material(MediaEndpointRole::Responder).receive,
        )
        .unwrap();
        sender.push_pcm(&pcm_frames(&profile, 3));
        let packets = sender.drain_datagrams().unwrap();
        receiver.accept_datagram(&packets[0], ms(0)).unwrap();
        assert_eq!(receiver.drain_pcm(ms(40)).unwrap().len(), 1);
        receiver.retire_playback().unwrap();
        receiver.accept_datagram(&packets[1], ms(100)).unwrap();
        receiver.accept_datagram(&packets[2], ms(120)).unwrap();
        assert_eq!(receiver.drain_pcm(ms(140)).unwrap().len(), 1);
        assert_eq!(receiver.telemetry().played_packets, 2);
        // The packet on this route is still in software. The prior
        // route's cumulative counters cannot authorize early playback.
        assert!(
            receiver
                .drain_for_device(ms(145), 7680, 1920, Duration::ZERO)
                .unwrap()
                .is_empty()
        );
        assert_eq!(receiver.drain_pcm(ms(160)).unwrap().len(), 1);
        assert_eq!(receiver.telemetry().played_packets, 3);
    }

    #[test]
    fn native_period_prevents_a_short_refill_without_advancing_startup_or_reorder_grace() {
        let mode = AudioMode::HighFidelity;
        let mut sender = AudioSender::new(
            "session-42",
            mode,
            material(MediaEndpointRole::Initiator).send,
        )
        .unwrap();
        let mut receiver = AudioReceiver::new(
            "session-42",
            mode,
            material(MediaEndpointRole::Responder).receive,
        )
        .unwrap();
        sender.push_pcm(&pcm_frames(&AudioProfile::for_mode(mode), 4));
        let data = sender.drain_datagrams().unwrap();
        receiver.accept_datagram(&data[0], ms(0)).unwrap();
        assert!(
            receiver
                .drain_for_device(ms(130), 9600, 0, ms(100))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            receiver.drain_for_output(ms(140), 9600, 0).unwrap().len(),
            1
        );
        receiver.accept_datagram(&data[1], ms(555)).unwrap();
        // With 128 stereo frames left the next 1,024-frame callback would
        // run short. The previous callback still holds 17 ms of audio.
        assert!(
            receiver
                .drain_for_output(ms(678), 9344, 256)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            receiver
                .drain_for_device(ms(678), 9344, 256, ms(17))
                .unwrap()
                .len(),
            1
        );
        receiver.accept_datagram(&data[3], ms(679)).unwrap();
        assert!(
            receiver
                .drain_for_device(ms(695), 9344, 256, ms(800))
                .unwrap()
                .is_empty()
        );
        assert!(
            receiver
                .drain_for_device(ms(816), 9344, 256, ms(800))
                .unwrap()
                .is_empty()
        );
        assert_eq!(receiver.telemetry().plc_frames, 0);
    }

    #[test]
    fn sequence_timestamp_and_nonce_advance_per_frame() {
        let mode = AudioMode::HighFidelity;
        let profile = AudioProfile::for_mode(mode);
        let initiator = material(MediaEndpointRole::Initiator);
        let mut sender = AudioSender::new("session-42", mode, initiator.send).expect("sender");

        sender.push_pcm(&pcm_frames(&profile, 2));
        let datagrams = sender.drain_datagrams().expect("drain");

        let first = crate::media::packet::peek_header(&datagrams[0]).expect("header");
        let second = crate::media::packet::peek_header(&datagrams[1]).expect("header");
        assert_eq!(second.sequence, first.sequence + 1);
        assert_eq!(
            second.timestamp_samples,
            first.timestamp_samples + profile.timestamp_increment()
        );
        assert_eq!(second.nonce_counter, first.nonce_counter + 1);
        assert_ne!(first.nonce_counter, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn changing_desktop_focus_preserves_media_counters_but_not_buffered_samples() {
        let mode = AudioMode::LowLatency;
        let profile = AudioProfile::for_mode(mode);
        let mut sender = AudioSender::new(
            "session-42",
            mode,
            material(MediaEndpointRole::Initiator).send,
        )
        .unwrap();
        let mut receiver = AudioReceiver::new(
            "session-42",
            mode,
            material(MediaEndpointRole::Responder).receive,
        )
        .unwrap();
        sender.push_pcm(&pcm_frames(&profile, 3));
        let packets = sender.drain_datagrams().unwrap();
        assert_eq!(packets.len(), 3);
        assert_eq!(
            receiver.accept_datagram(&packets[2], ms(0)).unwrap(),
            ReceiveOutcome::Buffered
        );
        sender.push_pcm(&[1, 2, 3, 4]);
        let position = (
            sender.sequence,
            sender.timestamp_samples,
            sender.nonce_counter,
        );
        sender.retire_capture().unwrap();
        assert!(sender.pending_pcm.is_empty());
        assert_eq!(
            position,
            (
                sender.sequence,
                sender.timestamp_samples,
                sender.nonce_counter
            )
        );
        receiver.retire_playback().unwrap();
        assert_eq!(receiver.buffered_frame_count(), 0);
        for packet in packets {
            assert_eq!(
                receiver.accept_datagram(&packet, ms(1)).unwrap(),
                ReceiveOutcome::ReplayRejected
            );
        }
        sender.push_pcm(&pcm_frames(&profile, 1));
        let packet = sender.drain_datagrams().unwrap().pop().unwrap();
        assert_eq!(
            receiver.accept_datagram(&packet, ms(50)).unwrap(),
            ReceiveOutcome::Buffered
        );
        assert_eq!(sender.nonce_counter, position.2 + 1);
    }

    #[test]
    fn a_replayed_datagram_is_rejected() {
        let mode = AudioMode::LowLatency;
        let profile = AudioProfile::for_mode(mode);
        let initiator = material(MediaEndpointRole::Initiator);
        let responder = material(MediaEndpointRole::Responder);
        let mut sender = AudioSender::new("session-42", mode, initiator.send).expect("sender");
        let mut receiver =
            AudioReceiver::new("session-42", mode, responder.receive).expect("receiver");

        sender.push_pcm(&pcm_frames(&profile, 1));
        let datagram = sender.drain_datagrams().expect("drain").remove(0);

        assert_eq!(
            receiver.accept_datagram(&datagram, ms(0)).expect("accept"),
            ReceiveOutcome::Buffered
        );
        assert_eq!(
            receiver.accept_datagram(&datagram, ms(1)).expect("accept"),
            ReceiveOutcome::ReplayRejected
        );
        assert_eq!(receiver.telemetry().replay_rejected_packets, 1);
    }

    #[test]
    fn a_lost_frame_is_concealed_not_skipped() {
        let mode = AudioMode::LowLatency;
        let profile = AudioProfile::for_mode(mode);
        let initiator = material(MediaEndpointRole::Initiator);
        let responder = material(MediaEndpointRole::Responder);
        let mut sender = AudioSender::new("session-42", mode, initiator.send).expect("sender");
        let mut receiver =
            AudioReceiver::new("session-42", mode, responder.receive).expect("receiver");

        sender.push_pcm(&pcm_frames(&profile, 3));
        let datagrams = sender.drain_datagrams().expect("drain");

        // Drop the middle datagram entirely.
        receiver
            .accept_datagram(&datagrams[0], ms(0))
            .expect("accept");
        receiver
            .accept_datagram(&datagrams[2], ms(0))
            .expect("accept");

        // The first drain plays sequence 0 and starts the reorder timer for the
        // hole at sequence 1. Only once the reorder grace has actually elapsed
        // in wall-clock time is the loss declared and concealed.
        let first = receiver.drain_pcm(ms(500)).expect("drain");
        assert_eq!(first.len(), 1);
        assert!(receiver.drain_pcm(ms(520)).expect("drain").is_empty());

        let rest = receiver.drain_pcm(ms(560)).expect("drain");
        assert_eq!(rest.len(), 2, "the gap must be concealed, not collapsed");
        assert_eq!(receiver.telemetry().plc_frames, 1);
        assert_eq!(receiver.telemetry().decoded_packets, 2);
        assert_eq!(receiver.telemetry().played_packets, 3);
        for frame in first.iter().chain(rest.iter()) {
            assert_eq!(frame.len(), profile.interleaved_sample_count());
        }
    }

    #[test]
    fn a_datagram_from_another_session_is_refused() {
        let mode = AudioMode::LowLatency;
        let profile = AudioProfile::for_mode(mode);
        let initiator = material(MediaEndpointRole::Initiator);
        let responder = material(MediaEndpointRole::Responder);
        let mut sender = AudioSender::new("other-session", mode, initiator.send).expect("sender");
        let mut receiver =
            AudioReceiver::new("session-42", mode, responder.receive).expect("receiver");

        sender.push_pcm(&pcm_frames(&profile, 1));
        let datagram = sender.drain_datagrams().expect("drain").remove(0);

        receiver
            .accept_datagram(&datagram, ms(0))
            .expect_err("a foreign session id must be refused");
    }

    #[test]
    fn a_stalled_network_drops_the_oldest_audio() {
        let mode = AudioMode::HighFidelity;
        let profile = AudioProfile::for_mode(mode);
        let initiator = material(MediaEndpointRole::Initiator);
        let mut sender = AudioSender::new("session-42", mode, initiator.send).expect("sender");

        let limit = max_pending_pcm_frame_count(mode, &profile);
        assert_eq!(sender.push_pcm(&pcm_frames(&profile, limit)), 0);
        assert_eq!(sender.push_pcm(&pcm_frames(&profile, 1)), 1);
    }

    #[test]
    fn redundancy_matches_the_profile() {
        let initiator = material(MediaEndpointRole::Initiator);
        let low =
            AudioSender::new("session-42", AudioMode::LowLatency, initiator.send).expect("sender");
        assert_eq!(low.redundant_copy_count(), 2);
        assert_eq!(low.redundant_stagger(), Duration::from_millis(5));

        let responder = material(MediaEndpointRole::Responder);
        let high = AudioSender::new("session-42", AudioMode::HighFidelity, responder.send)
            .expect("sender");
        assert_eq!(high.redundant_copy_count(), 1);
    }

    #[test]
    fn pending_frame_bounds_match_the_shared_table() {
        assert_eq!(
            max_pending_pcm_frame_count(
                AudioMode::LowLatency,
                &AudioProfile::for_mode(AudioMode::LowLatency)
            ),
            128
        );
        assert_eq!(
            max_pending_pcm_frame_count(
                AudioMode::HighFidelity,
                &AudioProfile::for_mode(AudioMode::HighFidelity)
            ),
            18
        );
    }
}
