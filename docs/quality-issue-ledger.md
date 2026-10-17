# SkyBridge Quality Issue Ledger

Fields: `ID | Category | Priority (P0-P3) | Impact | Repro/Trigger | Evidence (file:line) | Fix Plan | Regression Test | Status`

## Functional Gaps

| ID | Category | Priority | Impact | Repro/Trigger | Evidence | Fix Plan | Regression Test | Status |
|---|---|---|---|---|---|---|---|---|
| FUNC-001 | Unowned VNC client path | P0 | A detached event pump could outlive its only receiver and report an unusable active session | Removed `VncClient`/`VncEvent` client surface | `skybridge-core/src/remote/manager.rs`, `skybridge-core/src/remote/mod.rs` | Delete the unused client and its direct `vnc` dependency; retain the separately owned VNC server only | Workspace source search plus core/app check | Superseded and removed (2026-08-11) |
| FUNC-002 | Parallel remote-session manager | P0 | A second connection/session owner duplicated authenticated P2P/WebRTC routing and could report false success | Removed `RemoteSession` and manager connect/disconnect API | `skybridge-core/src/remote/manager.rs` | Keep `RemoteDesktopManager` as the single stream-configuration owner used by authenticated transports | Manager configuration regression plus workspace gates | Superseded and removed (2026-08-11) |
| FUNC-003 | Discovery optional transports not implemented | P2 | BLE / Wi-Fi Direct config can mislead operators on Ubuntu builds | Start discovery with optional transports enabled | `skybridge-core/src/discovery/manager.rs` | Reject unsupported Bluetooth/Wi-Fi Direct adapters explicitly and roll back any already-started discovery components | `unsupported_optional_discovery_fails_explicitly` plus the discovery rollback tests | Resolved (2026-08-11) |
| FUNC-004 | Platform/capability parsing compatibility gaps | P1 | macOS aliases may parse inconsistently across channels | Parse legacy TXT aliases from macOS peers | `skybridge-core/src/discovery/types.rs:70` | Added `FromStr` + compatible parser paths and alias mapping | `cargo test --workspace --all-features` (discovery/mdns tests) | Resolved (2026-03-04) |
| FUNC-005 | mDNS multi-service merge gap | P0 | Remote/transfer ports from Mac service advertisements are dropped, causing wrong endpoint selection | Peer advertises `_skybridge-remote._tcp` / `_skybridge-transfer._tcp` alongside control channel | `skybridge-core/src/discovery/mdns.rs:103`, `skybridge-core/src/discovery/types.rs:170`, `skybridge-core/src/remote/manager.rs:167` | Browse all service types, merge endpoints per device, keep online status until last service removed, and use remote endpoint preference in remote manager | `cargo test --workspace --all-features` (mdns + discovery types tests) | Resolved (2026-03-04) |
| FUNC-006 | Handshake identity/signature algorithm mismatch | P0 | Ubuntu may fail peer signature verification against Mac/iOS algorithm advertising (including P-256 compatibility path) | Connect to peer advertising non-default signing algorithm | `skybridge-core/src/crypto/signature.rs:16`, `skybridge-core/src/crypto/provider.rs:80`, `skybridge-core/src/p2p/driver.rs:1382` | Added P-256 ECDSA provider and explicit algorithm-based verification path in handshake driver | `cargo test --workspace --all-features` (`crypto::signature` + `p2p::driver` tests) | Resolved (2026-03-04) |
| FUNC-007 | Handshake wire strictness/legacy decode drift | P1 | Invalid key-share framing may pass parse or legacy identity payloads may decode inconsistently vs Mac/iOS | Feed malformed MessageA/MessageB key-share lengths/order or legacy identity block | `skybridge-core/src/p2p/messages.rs:533`, `skybridge-core/src/p2p/messages.rs:666`, `skybridge-core/src/p2p/messages.rs:809` | Added strict suite/key-share validation and controlled legacy identity fallback (65-byte uncompressed P-256 only) | `cargo test --workspace --all-features` (`p2p::messages` tests) | Resolved (2026-03-04) |
| FUNC-008 | Implicit Mac-JSON→VNC downgrade | P0 | Any JSON connection error silently changed protocol and authentication semantics, including passwordless VNC | Removed fallback and its unused manager entry point | `skybridge-core/src/remote/manager.rs` | Transport selection remains explicit in the authenticated P2P/WebRTC owners; no cross-protocol fallback is retained | Workspace source search plus strict transport tests | Superseded and removed (2026-08-11) |

## Stability & Safety

| ID | Category | Priority | Impact | Repro/Trigger | Evidence | Fix Plan | Regression Test | Status |
|---|---|---|---|---|---|---|---|---|
| STAB-001 | Panic-capable production error paths | P1 | Runtime abort risk at configuration, wire, cryptographic, and lifecycle boundaries | Non-test `.unwrap/.expect` paths plus strict Clippy scan | `skybridge-app/src/main.rs`, `skybridge-core/src/*`, `skybridge-ui/src/*` | Replace boundary panics with typed errors and explicit owner handling; do not suppress the lint | Negative-path unit tests plus production Clippy denying `unwrap/expect/panic/todo/unimplemented` in all-feature and no-default builds on Rust 1.97.1/1.92.0 | Resolved (2026-08-11) |

## Engineering Quality

| ID | Category | Priority | Impact | Repro/Trigger | Evidence | Fix Plan | Regression Test | Status |
|---|---|---|---|---|---|---|---|---|
| ENG-001 | Formatting gate | P1 | CI gate cannot be enforced while the source is changing | `cargo fmt --all -- --check` | Workspace-wide formatting drift during the current refactor | Run one workspace formatter after all source owners stop, then verify with `--check` | `cargo +VER fmt --all -- --check`, run separately with `VER=1.97.1` and `VER=1.92.0` | Resolved (2026-08-11) |
| ENG-002 | Strict warning gate | P1 | `-D warnings` blocks release while any warning remains | `cargo clippy ... -D warnings` | Public-surface documentation and real lint findings exposed after suppression removal | Reduce unnecessary public surface, document retained APIs, and fix every lint without suppression | All-target all-feature Clippy plus production all-feature/no-default strict Clippy on Rust 1.97.1/1.92.0 | Resolved (2026-08-11) |

## UI Parity Tracking (Ubuntu vs Mac baseline)

| ID | Category | Priority | Impact | Repro/Trigger | Evidence | Fix Plan | Regression Test | Status |
|---|---|---|---|---|---|---|---|---|
| UI-001 | Missing shared design tokens | P1 | Inconsistent typography/spacing/colors across pages | Navigate login/dashboard/devices/transfers/settings | `skybridge-ui/src/utils/style.css:3` | Added shared tokenized CSS and standardized component surfaces/states | Manual screenshot diff workflow + CI visual threshold | Resolved (2026-03-04) |
| UI-002 | Page shell/header inconsistency | P1 | Header/title rhythm differs by page | Switch between major pages | `skybridge-ui/src/pages/login.rs:44`, `skybridge-ui/src/pages/dashboard.rs:130`, `skybridge-ui/src/pages/settings.rs:52` | Added common `page-root/page-header/page-title` classes for all major pages | UI baseline checklist run | Resolved (2026-03-04) |
| UI-003 | List row visual inconsistency | P2 | Device and transfer rows differ from Mac visual rhythm | Open Devices and Transfers pages | `skybridge-ui/src/components/device_card.rs:22`, `skybridge-ui/src/components/transfer_row.rs:28` | Unified row radius/border/padding states via shared classes | UI baseline checklist run | Resolved (2026-03-04) |
| UI-004 | Missing automated pixel diff gate | P1 | Pixel parity verification depends on manual reviewer inspection | Compare Ubuntu vs Mac screenshot sets per capture matrix | `docs/mac-baseline/ui-baseline/compare_screenshots.py:1`, `docs/mac-baseline/ui-baseline/capture-manifest.json:1` | Added manifest-driven automated diff script with threshold/hard-fail rules and artifact output | Run baseline compare script and review `summary.json`/`diff/*.png` | In progress (awaiting screenshot bundle) |
| UI-005 | Sidebar/page copy and navigation color parity drift | P2 | Ubuntu navigation labels/state colors differ from Mac baseline and reduce cross-platform consistency | Compare sidebar + page headers against Mac baseline strings | `skybridge-app/src/main.rs:2867`, `skybridge-ui/src/pages/dashboard.rs:142`, `skybridge-ui/src/pages/transfers.rs:43`, `skybridge-ui/src/utils/style.css:67` | Aligned labels (`Main Console`, `System Monitor`, Quantum suffix), empty-state copy, and per-nav selected color styles | UI baseline screenshot diff (`UI-CAP-003/005/007`) | Resolved (2026-03-04) |

## Current Validation Record

Snapshot date: 2026-09-09. Current-path session identity and URI routing passed native Linux ARM64 workspace validation on Rust 1.92.0. This entry records the commands rerun for this change; earlier dependency audits, release builds, rustdoc and dual-toolchain results retain their original dates.

- User connection codes are lookup inputs. Validated server session IDs remain unchanged for ownership, signaling envelopes and exact inbound comparison; only shard and the session-ID request header use the uppercase route value.
- Supported server session IDs retain the existing Ubuntu WebSocket limit: 1–512 bytes of visible ASCII (`0x21..=0x7e`), excluding commas. The URL and client-configuration validators already enforced this range. Lease validation now reports unsupported IDs earlier, while accepting independent code/session IDs within that range. Unicode IDs remain unsupported; ownership values are preserved exactly.
- Register and lookup responses require a validated `wsPath`. The native application and both receiver CLIs use that returned URI path while retaining the existing origin check. Missing, blank, malformed or unsafe paths fail explicitly; no default path is substituted.
- Path validation admits RFC 3986 path characters and checked percent escapes. All 95 printable ASCII bytes are covered, and accepted `%xx` escapes remain unchanged because the signaling server matches the advertised URI path literally.
- Regression coverage includes independent code/session IDs, case-sensitive ownership, missing and malformed lease paths, cross-origin rejection, a real local HTTP response, and a real local WebSocket handshake plus envelope round trip.

| Command | Result |
|---|---|
| `cargo fmt --all --check` | Passed. |
| `cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings` | Passed with zero compiler/lint warnings or errors. |
| `cargo test --workspace --all-features --locked --offline` | 826 passed: 102 application, 636 core, 21 file receiver, 20 screen receiver and 47 UI tests; 0 failed, ignored or filtered. |

The workspace ran with two build jobs, read-only sources, an isolated build target, temporary application state and network-disabled containers. Project format/lint/test diagnostics were zero. Supporting image export emitted one external Lima port-53 forwarding warning; it was retained separately and did not change the quality-gate result. Owned containers and test processes exited, and the original VM configuration, stopped state and default Docker context were restored.

Ubuntu desktop integration, deployed signaling/TURN behavior, hardware encoding and physical Ubuntu↔macOS/iOS interoperability remain separate acceptance gates.

### Historical validation: 2026-08-11

Snapshot date: 2026-08-11. The final live-workspace snapshot was independently verified on Rust 1.97.1 and 1.92.0. Prior 230/243-test and 567-package figures are obsolete and are not reused as current evidence.

- Both toolchains pass the complete format, all-feature/no-default check, strict Clippy, test, build, and `-D warnings` rustdoc matrix with zero compiler/lint/test/doc warnings or errors. Each run contains 6 harnesses and 586 passing tests with 0 failed or ignored.
- The final dependency inventory contains 59 unique external direct packages and 558 lock entries (554 resolved nodes); `cargo machete`, `cargo audit --no-fetch`, full-lock update dry-runs, and direct-upgrade dry-runs pass. Exact commands and immutable hashes are recorded in `docs/dependency-refresh-ledger.md`.
- Source/build gates remain distinct from Ubuntu desktop integration, `/dev/dri` VAAPI execution, deployed signaling/TURN behavior, and physical Ubuntu↔macOS/iOS interoperability.
- Current prioritized source, cross-repository, and external-evidence boundaries are maintained in `docs/mac-parity-gap-inventory.md`.
