# Ubuntu vs macOS/iOS Current Gap Inventory — 2026-08-11

This is a historical source audit. The November implementation and its separate
runtime qualification boundaries are recorded in `linux-validation.md`; the
tables below must not be read as the current completion status.

## Evidence boundary

- The Ubuntu source directory is not a Git checkout. Every statement below is bound to the live workspace and its final `Cargo.lock`, not to a commit.
- The Apple implementation was reviewed read-only. Its checkout was not a clean reproducible baseline, so Apple source observations identify protocol and product work; they are not proof of a released Apple build.
- Source checks, unit tests, and host builds do not prove desktop integration, signaling/TURN deployment behavior, hardware encoding, or physical Ubuntu↔macOS/iOS interoperability.
- Historical interop artifacts that ended with zero decoded frames are not reused as acceptance evidence.

## Dependency refresh status

- The stable manifest-incompatible updates are implemented: `webrtc 0.17.2 -> 0.20.2` and `ffmpeg-next 8.1.0 -> 9.0.0`.
- Unused direct declarations and the duplicate `dirs`/`directories` ecosystem slot were removed instead of retained as compatibility ballast.
- The authoritative per-direct-dependency disposition is `docs/dependency-refresh-ledger.md`. Counts and gate totals there must come from the final stable workspace; this report intentionally does not reuse the obsolete 230/243-test snapshot.
- `generic-array 0.14.7` remains an upstream transitive exact constraint of the active RustCrypto graph. It is not a safe direct force-update.

## Source controls completed in this workspace

“Completed” means the source boundary and regression tests exist in this workspace. It does not imply Apple/server/device acceptance.

| Area | Current Ubuntu source result | Evidence boundary |
|---|---|---|
| WebRTC product wiring | WebRTC is in the app default feature set; host/join actions feed one bounded session supervisor with same-key single-flight, task ownership, shutdown, and explicit cleanup. A lease carrying one protocol authority narrows that session to the authority's signature-algorithm family and reports that constraint in the UI. | Runtime signaling service and physical peer evidence remain external. Cross-algorithm classic fallback for one WebRTC code requires a coordinated multi-authority PIB/signaling contract rather than a local silent downgrade. |
| WebRTC 0.20 adapter lifecycle | The adapter owns one validated ordered/reliable DataChannel, bounded logical-frame sends, polled event tasks, cancellation-safe shared teardown, panic publication, and bounded close deadlines. | Upstream/native runtime behavior still requires deployment testing. |
| Signaling transport | REST and WebSocket paths are typed, size/time bounded, fail closed on malformed/overflow/receiver failure, redact credentials, require secure non-loopback schemes, and use exact session/owner binding. Version and credential context is constructed once and shared by REST, WS headers, and URL metadata. | The deployed signaling server must independently prove the same authority, role, one-shot token, and lease contract. |
| SDP/ICE state | Role-correct first SDP transitions, exact duplicate idempotence, conflicting replay rejection, sender/to/session ownership, freshness, candidate count/deduplication, and accepted-SDP ICE binding are enforced before native calls. | Cross-language SDP/ICE golden and live candidate-pair evidence remain open. |
| Liveness | Authenticated application traffic owns a 2 s Ping cadence and 12 s watchdog; only matching Pong/valid authenticated traffic refreshes it, and terminal send/timeout closes the session. | Network loss/reconnect behavior still needs live testing. |
| SBP framing and rekey | Outbound/inbound SBP1/SBP2 framing is deterministic. Bootstrap and rekey are distinct typed events; tentative keys are not published as committed file/media keys, rekey has a 30 s active deadline, strict-PQC/no-downgrade rules, and exact authority pre-pins. | Apple byte-for-byte vectors and PIB-authorized authority migration are cross-repository work. |
| Pairing/trust | Unknown network identities are no longer auto-verified. One-shot pending candidates, exact replay/conflict handling, SAS display, bounded approval, atomic authority+KEM commit, generation/liveness cancellation, and explicit decline UI are present. QUIC SBQ/2 is trusted-only in both directions. | This is not Apple PIB-1 v3: signed candidate/confirm/final ACK requires coordinated Apple and server work. |
| TCP/QUIC admission | TCP and QUIC share global/per-address admission and retained-byte budgets, stage deadlines, liveness, bounded stream/frame work, exact final-wire sizing, and owner-scoped teardown. QUIC authenticates v2 envelope type/channel/sequence, uses replay policy, per-channel derived keys, and explicit receive windows. | Kernel/allocator overhead is outside the application budget; distributed source-address exhaustion remains a deployment/firewall boundary. |
| Live security settings | Settings load and atomic persistence fail explicitly; sensitive files are verified regular files and mode `0600`. New TCP/QUIC handshakes consume one coherent Valid/Invalid policy snapshot, while established sessions freeze their accepted policy. | Operator-selected policy and existing-session revocation semantics remain product choices. |
| Remote-view/share authorization | Network media decode/capture requires the exact authenticated persistent authority plus session-local approval where configured. Approval prompts have local non-reusable IDs, visible Decline actions, timeout/dismiss ownership, and bounded ingress. | Immediate revocation during an already-approved session and mature stream-configuration ACK semantics remain open product work. |
| Media resource safety | Encoded input, dimensions/pixels, decoder output, UltraStream assemblies/chunks/TTL, retained bytes, UI frames, and sender concurrency are bounded. Resolved codec identity is carried on the wire and codec/backend changes reinitialize the encoder. | Native decoder allocation before dimension reporting and real VAAPI/NVENC execution require host evidence. |
| UI/event backpressure | Approval and completion bridges are bounded; prompt overflow fails closed. Dashboard state is keyed/latest-value coalesced so terminal state and room codes are not displaced by progress events. Device discovery uses a bounded latest snapshot. | GTK responsiveness still requires desktop testing. |
| Discovery | mDNS device/service state has total/per-device caps, removes a device after its last service disappears, and publishes only a coalesced latest device snapshot to GTK. | Adversarial LAN and long-duration soak evidence remain open. |
| Transfer ownership | Incoming files use bounded metadata/chunks, authenticated evidence types, approval generations, atomic landing, terminal receipts with count/TTL limits, and connection-generation transfer-key leases. Rekey replaces keys without an ownership gap. | Directory/batch/resume/Merkle and full outbound parity remain functional gaps. |
| App/service lifecycle | A single runtime owner supervises services, TCP/QUIC/WebRTC tasks, decoder workers, stream workers, discovery, tray, and shutdown deadlines. Re-activation does not create a parallel runtime. | OS kill/power-loss behavior is not established by graceful-shutdown tests. |
| Authentication/configuration errors | Corrupt configuration, authority-profile synchronization failures, malformed Nebula IDs, invalid OAuth ports, response/body contract errors, and sensitive credential configuration fail explicitly instead of falling back to another identity or permissive defaults. Authentication response bodies have a 256 KiB streaming cap, and server-controlled error bodies are not exposed through application errors. | Supabase availability and deployment configuration remain external. |

## Remaining repository feature gaps

These are real product/parity gaps, but they are not hidden behind success states or advertised as implemented.

| Gap | Current boundary | Required next work |
|---|---|---|
| TURN TCP/TLS | The Rust WebRTC adapter accepts strict `turn:` UDP only and rejects unsupported transports; relay-only fails closed. | Add a runtime with verified TURN/TCP and TURN/TLS candidates plus selected-pair evidence. |
| Clipboard | Clipboard is not advertised and unsupported messages are explicitly rejected. | Implement portal-native read/write, capability negotiation, approval, ACK/error, and tests. |
| Canonical keyboard control | Ubuntu does not advertise full remote-control parity when the canonical Apple keyboard mapping is unavailable. | Define/version the shared keyboard wire and implement portal/X11 mappings before advertising it. |
| Audio | Audio capture/track/playback ownership is absent and is not advertised. | Add negotiated devices/formats, bounded buffering, cancellation, and end-to-end tests. |
| Display selection/hot switch | Portal selection exists, but complete cross-backend enumeration and transactional hot switch do not. | Add a session-owned selection transaction and UI. |
| Stream configuration ACK | Media bounds and approval exist, but Apple-equivalent configuration ACK, sync-frame, damage/cursor/overlay transaction semantics are incomplete. | Extend the existing versioned remote wire; do not add a parallel router. |
| Extended file transfer | Safe inbound single-file transfer exists. Directory/batch extraction, compression negotiation, `missingChunks`, Merkle state, and complete outbound parity are incomplete. | Define bounded relative-path and resume contracts, then add cross-language vectors. |
| Hardware encoding | FFmpeg 9 and real VAAPI code compile behind the existing feature; NVENC is not implemented. | Validate `/dev/dri` encode/force-keyframe/flush/release and independent decode; implement NVENC only with a supported host requirement. |
| Optional suites | Suite IDs `0x0011` and `0x1002` remain catalog/parse-only rather than silently negotiating unsupported crypto. | Add the exact provider/admission contract or keep them unavailable. |
| BLE/Wi-Fi Direct | Both remain explicit unsupported adapters. | Implement only with a defined Ubuntu transport and lifecycle owner. |
| Drag-and-drop and paired visual parity | Transfer controller drag/drop and current Mac↔Ubuntu screenshot pairs are absent. | Add after outbound transfer semantics stabilize, then run the capture manifest/diff gate. |

## Cross-repository protocol work

The following cannot be truthfully completed by changing only this Ubuntu checkout:

1. **SBQ/2 Apple migration.** Ubuntu now accepts only the authenticated `skybridge-sbq/2` ALPN and has no insecure downgrade. The reviewed Apple source still uses `skybridge-p2p`; Apple must implement SBQ/2 AAD, sequence/replay, channel routing, key derivation, and shared vectors before QUIC interoperability can be claimed.
2. **PIB-1 v3.** Apple’s mature bootstrap uses a signed candidate, dual-side SAS decision, confirmation, and signed final ACK before durable pinning. Ubuntu’s bounded SAS/atomic commit closes auto-trust risks but is not that cross-platform transaction. Both peers and the signaling contract must migrate together.
3. **Signaling authority service.** Responder authority, exact role/from/to, token transport, one-shot redemption, expiry, and TURN-admission binding need deployed-server tests. Client-side validation cannot prove server enforcement.
4. **Frozen cross-language vectors.** MessageA/B, transcript, Finished, rekey, SBP, SBQ/2, SDP/ICE, and file/media vectors must be generated from frozen Apple and Ubuntu sources and checked in both repositories.

## External validation still required

1. Ubuntu desktop: Secret Service, GTK/libadwaita startup, tray, X11, Wayland portal, PipeWire capture, input effects, packaging, and graceful logout/shutdown.
2. Hardware: `/dev/dri` VAAPI initialization/encode/decode and any future NVENC path.
3. Network services: direct ICE, UDP relay, relay-only, outage/recovery, selected-pair classification, malformed service responses, and real signaling leases.
4. Physical Ubuntu↔macOS and Ubuntu↔iOS: discovery, approved identity, authenticated handshake, exact file bytes/hash, non-zero decoded frames, observable input, explicit share/view decisions, and recovery.
5. Long-running resource evidence: connection/task/FD/memory soak under queue saturation, cancellation, malformed input, and reconnect.

## Validation record policy

The final stable live-workspace matrix is recorded in `docs/dependency-refresh-ledger.md`: Rust 1.97.1 and 1.92.0 each pass 586 tests across 6 harnesses, with 59 unique external direct dependencies and 558 lock entries. Old 230/243-test and 567-package claims are deliberately not treated as current evidence. These source-bound results do not replace the external validation listed above.

---

# Addendum — 2026-08-25

## Evidence method used in this pass

Two kinds of evidence were produced, and they are not equivalent:

1. **Cross-language golden vectors.** The relevant Apple Swift sources were
   compiled with `swiftc` against CryptoKit/Foundation on the verification host,
   run, and their output pinned as test fixtures in this repository. A vector
   test failing means this port and the Apple implementation genuinely disagree.
   This is stronger than a source reading, because it exercises Apple's real
   encoder, not a transcription of it.
2. **Source reading.** Everything else. Useful, but it proves nothing about a
   running system.

Verification host: macOS with Homebrew GTK 4.22.4, libadwaita 1.9.1, CMake and
Xcode. `cargo check`, `cargo clippy` (workspace, all targets) and
`cargo test --workspace --locked` all pass there with `skybridge-core/audio` on.
The host does not compile the `cfg(target_os = "linux")` modules; the native
Ubuntu gate is still required for those.

## Interoperability defects found and fixed

| Defect | Impact | Evidence |
|---|---|---|
| `ScreenDataWire` denied unknown fields and had neither `isSyncFrame` nor `sequenceNumber`. Apple's `MacWebRTCScreenFrameWorker` sets both on every frame it emits. | **Every populated screen frame from a current macOS or iOS sender failed to decode.** This is the shape of an interop run that ends with zero decoded frames. | Apple's `ScreenDataWire` was compiled and encoded with `JSONEncoder`; the emitted JSON is pinned in `remote_wire.rs` as `APPLE_POPULATED_SCREEN_DATA`. |
| `RemoteMessageTypeWire` had no `streamConfigurationAck` variant, and the envelope denies unknown fields. | Apple's acknowledgement failed to decode, taking the control-channel message with it. | Same method; envelope JSON pinned in `remote_wire.rs`. |
| No `SBWC` application-secure envelope. Ubuntu sealed WebRTC application payloads as bare AES-GCM with empty AAD. | **The entire WebRTC application channel was incompatible.** Apple wraps every data-channel payload in `WebRTCAppSecureEnvelope` and has no path that accepts an unwrapped ciphertext, so no application message could cross in either direction. | Apple's envelope logic was compiled and run with a fixed nonce; the sealed bytes are pinned in `webrtc/app_secure_envelope.rs`. The codec reproduces them byte for byte and opens Apple-sealed packets. |
| `Cargo.lock` carried `h2 0.4.15`. | RUSTSEC-2026-0258, unbounded empty DATA frames. | `cargo audit` before and after; now clean at `h2 0.4.19`. |

## Gaps closed in this pass

| Area | What now exists | Boundary |
|---|---|---|
| Realtime audio | Complete Opus stack under `skybridge-core/src/media/`: SBMA v2 codec, HKDF key schedule, replay window, jitter buffer, profiles, telemetry, libopus wrapper, UDP transport with relay lease binding, deterministic send and receive pipelines, capture and playback devices, async runtime. Advertised through a persisted setting that defaults to off. | Key schedule and packet layout are proven byte-identical to Apple. Device enumeration, PipeWire routing, and a live session with an Apple peer are all unproven. See `docs/realtime-audio.md`. |
| Stream configuration | Full `streamConfiguration` payload, `streamConfigurationAck`, frame-presentation receipt, transaction ingress policy, and a stateful negotiator that decides the audio path. | Fixtures come from Apple's `JSONEncoder`. The negotiator is not yet wired into the app's WebRTC router; the message is still refused there. |
| Application envelope | `SBWC` seal/open, per-subsystem replay lanes, monotonic counter, session binding derived from the transcript, and `SessionKeys` accessors for all of it. | The codec is byte-verified. `p2p/cross_network.rs` still seals with the old bare-AEAD path; switching it over is a separate, behaviour-changing edit. |
| Screen-frame recovery | The JSON video decoder now waits for a decodable reference before feeding a predictive codec, counts sender sequence gaps, and resynchronises after a decode failure. A peer that never stamps the flag is never gated. | Unit-tested. No live H.264 stream has exercised it. |
| UI proportional scaling | One scale factor derived from window size against the macOS 1280x720 reference frame drives both Rust widget metrics and a stylesheet rewriter. Registered widgets are re-sized on every scale change. Capture fixtures stay at 1:1 so the screenshot gate is unaffected. | Compile- and unit-tested. No Ubuntu desktop has rendered it. |
| Typography | The font chain prefers the macOS faces and falls through to the user's own desktop font, parsed from the GTK font setting with Pango, instead of a generic family. `SKYBRIDGE_UI_FONT_FAMILY` overrides it outright. | Sizes stay relative, so the desktop text-scaling factor keeps working. |
| Dependencies | `mdns-sd 0.21.0`, `webrtc 0.20.3`, `uuid 1.25.0`, `lamco-pipewire 0.6.9`, `h2 0.4.19`. Every other direct dependency was checked against crates.io and already resolves the latest stable. | `cargo audit` clean. |

## Gaps that remain open

Unchanged from the main inventory except where noted:

- **Clipboard.** Still unadvertised and refused. Apple's `RemoteClipboardPayload`
  is `{ mimeType, data, sentAt }` on the remote channel and
  `{ mimeType, dataBase64, sentAt }` as an app message.
- **Canonical keyboard control.** `mac_remote_server.rs` still forwards the Apple
  key code straight through as an X11 keysym, which is wrong for every key.
- **Directory, batch, and resumable transfer**, and complete outbound parity.
- **TURN over TCP and TLS.**
- **Display selection and hot switch.**
- **BLE and Wi-Fi Direct.**
- **Live audio negotiation.** The wire and the pipeline exist; the app router
  does not yet act on a `streamConfiguration` that requests audio.
- **SBWC cutover.** The codec exists and is verified; the live path still uses
  the old framing.
