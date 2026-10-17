# Realtime Audio (Opus / SBMA v2)

This document records the Ubuntu realtime-audio implementation and the evidence
behind its cross-platform compatibility claims.

## What it is

macOS and iOS carry remote-session audio as Opus frames inside an authenticated
`SBMA` v2 datagram, sent over UDP either directly or through a media relay. This
port implements the same stack, so an Ubuntu peer joins that session rather than
negotiating audio away.

Module map, all under `skybridge-core/src/media/`:

| Module | Responsibility | Feature gate |
|---|---|---|
| `keys.rs` | Per-direction HKDF-SHA256 key schedule | always |
| `packet.rs` | SBMA v2 seal / open / header peek | always |
| `replay.rs` | Sliding replay window over sequence numbers | always |
| `jitter.rs` | Reorder buffer with confirmed-loss reporting | always |
| `profile.rs` | Negotiated Opus and buffering parameters, telemetry | always |
| `codec.rs` | libopus encode / decode / FEC / concealment | `audio` |
| `device.rs` | Capture and playback devices | `audio` |
| `transport.rs` | UDP datagrams and relay lease binding | `audio` |
| `session.rs` | Deterministic send and receive pipelines | `audio` |
| `runtime.rs` | Async driver joining devices, codec, and socket | `audio` |
| `apple_vectors.rs` | Cross-language golden vectors | test only |

The wire-format modules are deliberately outside the feature gate, so the
compatibility tests run in every build configuration, including one without
libopus.

## Wire format

One datagram is a 61-byte header, AES-256-GCM ciphertext, and a 16-byte tag. The
full header is the associated data, so every routing field is authenticated.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic `0x53424D41` (`SBMA`), big-endian |
| 4 | 1 | version, `2` |
| 5 | 1 | header length, `61` |
| 6 | 2 | flags |
| 8 | 1 | wire direction: `1` initiator→responder, `2` responder→initiator |
| 9 | 8 | transcript prefix |
| 17 | 8 | session id hash |
| 25 | 4 | stream id |
| 29 | 8 | sequence |
| 37 | 8 | timestamp in samples |
| 45 | 4 | key epoch |
| 49 | 8 | nonce counter |
| 57 | 4 | payload length |
| 61 | N | ciphertext |
| 61+N | 16 | tag |

All integers are big-endian. The maximum plaintext payload is 1100 bytes, which
keeps a sealed packet inside a conservative path MTU.

The AEAD nonce is `nonce_salt || nonce_counter`, four bytes from the key schedule
followed by the eight-byte header counter.

### Flags

| Value | Meaning |
|---:|---|
| `0x0001` | sender is running the low-latency profile |
| `0x0002` | sender is running the high-fidelity profile |

## Key schedule

Per direction:

```
info = "skybridge-media-v1" || 0x00 || session_id || 0x00 || direction || 0x00 || epoch_be32
okm  = HKDF-SHA256(ikm = exported_secret, salt = transcript_hash, info = info, len = 36)
key        = okm[0..32]
nonce_salt = okm[32..36]
```

```
transcript_prefix = SHA256("SkyBridge-Media-Transcript-v1|" || transcript_hash)[0..8]
session_id_hash   = SHA256(session_id)[0..8]
```

An initiator and a responder that share the same pair of exported secrets derive
mirror-image schedules, so a reflected datagram fails the direction binding
before the AEAD is ever consulted.

## Profiles

| | low-latency | high-fidelity |
|---|---:|---:|
| sample rate | 48 000 Hz | 48 000 Hz |
| channels | 2 | 2 |
| frame duration | 20 ms | 20 ms |
| min / target / max bitrate | 96 / 128 / 160 kbit/s | 160 / 224 / 256 kbit/s |
| jitter target / max | 40 / 100 ms | 140 / 360 ms |
| Opus complexity | 7 | 10 |
| in-band FEC | on | on |
| Opus application | `RESTRICTED_LOWDELAY` | `AUDIO` |
| datagram copies per frame | 2 | 1 |
| sender PCM backlog | 128 frames | 18 frames |

Expected packet loss is fixed at 3 % and DTX is off, matching the Apple sender.

## Relay binding

The media socket carries two framings that cannot collide: SBMA datagrams start
with the magic, relay control frames start with `{`.

```
client → relay   {"type":"bind","leaseToken":"..."}
relay  → client  {"type":"bind-result","ok":true}
relay  → client  {"type":"bind-result","ok":false,"error":"..."}
```

A rejected or malformed answer fails the session. An accepted lease is refreshed
every 10 s. The default policy waits up to 2 s for the acknowledgement; the
optimistic policy sends and continues.

## Negotiation

`streamConfiguration` on the remote-control channel carries the audio decision.
The relevant fields are `audioRedirectionEnabled`, `audioTransport`, `audioMode`,
`mediaSessionId`, and `mediaAudioEndpoint`. Authenticated audio requires
`audioRedirectionEnabled == true` and `audioTransport == "pqc-media-v1"`.

`StreamConfigurationNegotiator` in
`skybridge-core/src/webrtc/stream_config_wire.rs` owns that decision, including
transaction idempotence and the acknowledgement.

## Evidence

### What is proven

`skybridge-core/src/media/apple_vectors.rs` pins golden vectors produced by
compiling the actual Apple sources —
`Sources/SkyBridgeRealtimeMedia/{MediaKeys,MediaPacket,MediaProfile}.swift` —
against CryptoKit and running them. The tests assert that this crate:

- derives the same 32-byte key and 4-byte nonce salt for both directions;
- derives the same keys when the transcript hash is empty, which pins that
  CryptoKit's absent-salt behaviour and RFC 5869's agree;
- produces the same 117-byte datagram, byte for byte, for a fixed header and
  payload;
- opens a datagram that the Apple initiator sealed.

The stream-configuration fixtures in `stream_config_wire.rs` were captured the
same way, from `JSONEncoder` output for the real Apple payload structures.

### What is not proven

- No Ubuntu desktop has run this code. Device enumeration, PipeWire routing,
  and the ALSA path all still need a real Ubuntu session.
- No packet has crossed a network to an Apple or Android peer. The vectors prove
  format agreement, not that a live session negotiates, binds a relay lease, and
  plays audio.
- The relay contract is implemented from the client side only. A deployed relay
  must independently prove the same lease semantics.
- Sample-rate conversion is deliberately absent: a device that cannot run at
  48 kHz is reported as an explicit error rather than silently resampled.
