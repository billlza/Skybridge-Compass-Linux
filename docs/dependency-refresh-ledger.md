# Dependency Refresh Ledger — 2026-08-11

## Evidence boundary

- This ledger is bound to the live workspace because the source directory is not a Git checkout.
- “Latest” means the newest stable direct version accepted by `cargo upgrade --dry-run --incompatible allow --rust-version 1.92` on 2026-08-11. The final command result is recorded below; the workspace currently declares 59 unique external direct packages.
- The breaking-version candidates listed in `.kiro/specs/mac-parity-and-dependency-refresh/requirements.md` were already at their target versions in the live manifest when this refresh began, except for the explicitly upgraded or removed rows below. They are recorded as retained rather than falsely attributed to this refresh.
- Lock-compatible changes were verified from the before/after lock resolution. Removed declarations were identified with source search and `cargo machete`.

## Current direct dependencies

Every unique external direct dependency declared by the final workspace manifests appears exactly once below. “Locked” is the final all-feature resolution.

| Dependency | Declared by | Locked | Latest | Disposition | Reason |
|---|---|---:|---:|---|---|
| `aes-gcm` | workspace | 0.11.0 | 0.11.0 | 保留（已是最新） | Breaking candidate was already adopted before this refresh; crypto regression gates pass. |
| `anyhow` | workspace/core | 1.0.104 | 1.0.104 | 保留（已是最新） | Core still uses it; redundant app declaration removed. |
| `async-trait` | workspace | 0.1.92 | 0.1.92 | 已升级（0.1.91→0.1.92） | Lock-compatible patch update. |
| `base64` | workspace | 0.23.1 | 0.23.1 | 已升级（0.23.0→0.23.1） | Lock-compatible patch update; 0.23 API was already adopted. |
| `blake3` | core | 1.8.6 | 1.8.6 | 已升级（1.8.5→1.8.6） | Lock-compatible patch update. |
| `bytes` | workspace | 1.12.1 | 1.12.1 | 保留（已是最新） | Current requirement resolves latest stable. |
| `chacha20poly1305` | workspace | 0.11.0 | 0.11.0 | 保留（已是最新） | Breaking candidate was already adopted; crypto regression gates pass. |
| `chrono` | workspace | 0.4.45 | 0.4.45 | 保留（已是最新） | Current requirement resolves latest stable. |
| `directories` | workspace | 6.0.0 | 6.0.0 | 保留（已是最新） | Current requirement resolves latest stable. |
| `ed25519-dalek` | workspace | 3.0.0 | 3.0.0 | 保留（已是最新） | Required breaking candidate was already adopted; signature tests pass. |
| `ffmpeg-next` | core/Linux optional | 9.0.0 | 9.0.0 | 已升级（8.1.0→9.0.0） | Adapter/FFI call sites compile in the pinned Ubuntu FFmpeg 6.1.1 image. |
| `flate2` | core | 1.1.9 | 1.1.9 | 保留（已是最新） | Current requirement resolves latest stable. |
| `futures` | workspace/core/app | 0.3.33 | 0.3.33 | 保留（已是最新） | Still used by core/app; redundant UI declaration removed. |
| `gtk4` | workspace | 0.11.4 | 0.11.4 | 保留（已是最新） | Native GTK 4.14.5 compile gate passes. |
| `hex` | workspace | 0.4.3 | 0.4.3 | 保留（已是最新） | Current requirement resolves latest stable. |
| `hkdf` | workspace | 0.13.0 | 0.13.0 | 保留（已是最新） | Breaking candidate was already adopted; handshake tests pass. |
| `hostname` | workspace | 0.4.2 | 0.4.2 | 保留（已是最新） | Current requirement resolves latest stable. |
| `image` | app | 0.25.10 | 0.25.10 | 保留（已是最新） | PNG-only feature set retained. |
| `jpeg-decoder` | workspace | 0.3.2 | 0.3.2 | 保留（已是最新） | Current requirement resolves latest stable. |
| `jpeg-encoder` | workspace | 0.7.1 | 0.7.1 | 保留（已是最新） | Current requirement resolves latest stable. |
| `keyring` | workspace | 4.1.6 | 4.1.6 | 已升级（4.1.5→4.1.6） | Lock-compatible patch update; 4.1 API was already adopted. |
| `ksni` | app | 0.3.6 | 0.3.6 | 保留（已是最新） | Current requirement resolves latest stable. |
| `lamco-pipewire` | core/Linux | 0.6.5 | 0.6.5 | 保留（已是最新） | Native PipeWire compile gate passes. |
| `libadwaita` | workspace | 0.9.2 | 0.9.2 | 保留（已是最新） | Native libadwaita 1.5 compile gate passes. |
| `libc` | core/Unix | 0.2.189 | 0.2.189 | 保留（已是最新） | Current requirement resolves latest stable. |
| `lz4_flex` | core | 0.14.0 | 0.14.0 | 保留（已是最新） | Current requirement resolves latest stable. |
| `mdns-sd` | workspace | 0.20.3 | 0.20.3 | 保留（已是最新） | Discovery regression tests pass. |
| `mime_guess` | workspace | 2.0.5 | 2.0.5 | 保留（已是最新） | Current requirement resolves latest stable. |
| `nix` | core/Linux | 0.31.3 | 0.31.3 | 保留（已是最新） | Current requirement resolves latest stable. |
| `openh264` | core/Linux | 0.9.8 | 0.9.8 | 已升级（0.9.7→0.9.8） | Lock-compatible patch update; native encode tests pass. |
| `oqs` | workspace | 0.11.0 | 0.11.0 | 保留（已是最新） | Feature-minimized vendored PQ provider retained; PQ handshake tests pass. |
| `p256` | workspace | 0.14.0 | 0.14.0 | 保留（已是最新） | Breaking candidate was already adopted; P-256 signature/ECDH tests pass. |
| `parking_lot` | workspace | 0.12.5 | 0.12.5 | 保留（已是最新） | Current requirement resolves latest stable. |
| `quinn` | workspace | 0.11.11 | 0.11.11 | 保留（已是最新） | Current requirement resolves latest stable. |
| `rand` | workspace/core | 0.10.2 | 0.10.2 | 保留（已是最新） | Core still uses it; redundant app declaration removed. |
| `rcgen` | workspace | 0.14.9 | 0.14.9 | 已升级（0.14.8→0.14.9） | Lock-compatible patch update; QUIC certificate-generation regression gates pass. |
| `reqwest` | workspace | 0.13.4 | 0.13.4 | 保留（已是最新） | Rustls/JSON feature set retained. |
| `ring` | workspace | 0.17.14 | 0.17.14 | 保留（已是最新） | Current requirement resolves latest stable. |
| `rustls` | workspace | 0.23.43 | 0.23.43 | 保留（已是最新） | Current requirement resolves latest stable. |
| `secrecy` | workspace | 0.10.3 | 0.10.3 | 保留（已是最新） | Current requirement resolves latest stable. |
| `serde` | workspace | 1.0.229 | 1.0.229 | 保留（已是最新） | Derive feature retained; wire tests pass. |
| `serde_json` | workspace | 1.0.151 | 1.0.151 | 保留（已是最新） | Wire tests pass. |
| `sha2` | workspace | 0.11.0 | 0.11.0 | 保留（已是最新） | Breaking candidate was already adopted; transcript/hash tests pass. |
| `sha3` | workspace | 0.12.0 | 0.12.0 | 保留（已是最新） | Current requirement resolves latest stable. |
| `tempfile` | core/dev | 3.27.0 | 3.27.0 | 保留（已是最新） | Current requirement resolves latest stable. |
| `thiserror` | workspace | 2.0.20 | 2.0.20 | 已升级（2.0.19→2.0.20） | Lock-compatible patch update. |
| `tokio` | workspace/core/app | 1.53.1 | 1.53.1 | 保留（已是最新） | Still used by core/app; redundant UI declaration removed. |
| `tokio-test` | core/dev | 0.4.5 | 0.4.5 | 保留（已是最新） | Current requirement resolves latest stable. |
| `tokio-tungstenite` | workspace | 0.30.0 | 0.30.0 | 保留（已是最新） | Breaking candidate was already adopted; signaling transport remains feature-gated. |
| `toml` | UI | 1.1.4+spec-1.1.0 | 1.1.4+spec-1.1.0 | 保留（已是最新） | Breaking candidate was already adopted; settings tests pass. |
| `tracing` | workspace | 0.1.44 | 0.1.44 | 保留（已是最新） | Current requirement resolves latest stable. |
| `tracing-subscriber` | workspace | 0.3.23 | 0.3.23 | 保留（已是最新） | Current requirement resolves latest stable. |
| `url` | workspace/core/app | 2.5.8 | 2.5.8 | 保留（已是最新） | Current requirement resolves latest stable. |
| `uuid` | workspace | 1.24.0 | 1.24.0 | 保留（已是最新） | Current requirement resolves latest stable. |
| `webrtc` | workspace/core optional | 0.20.2 | 0.20.2 | 已升级（0.17.2→0.20.2） | Adapted to the upstream Sans-I/O API behind `WebRtcSession`; lifecycle and strict channel tests pass. |
| `x11rb` | core/Linux | 0.14.0 | 0.14.0 | 保留（已是最新） | Breaking candidate was already adopted; Linux native compile gate passes. |
| `x25519-dalek` | workspace | 3.0.0 | 3.0.0 | 保留（已是最新） | Breaking candidate was already adopted; handshake tests pass. |
| `zbus` | core/Linux | 5.19.0 | 5.19.0 | 已升级（5.18.0→5.19.0） | Manifest/lock-compatible minor update; portal code compiles natively. |
| `zstd` | workspace | 0.13.3 | 0.13.3 | 保留（已是最新） | Current requirement resolves latest stable. |

## Removed redundant or unused declarations

These declarations are not part of the final 59-row manifest inventory, but are retained here so removal decisions remain reviewable.

| Dependency declaration | Previous scope | Final lock/latest | Disposition | Reason |
|---|---|---|---|---|
| `bincode` (`bincode-next`) | core | removed / latest 3.1.1 | 已升级（移除未使用声明） | No product source uses it. The inactive `vendor/bincode-next` 3.0.0-rc.4 directory was never selected by a Cargo patch. |
| `dashmap` | core | removed / latest stable 6.2.1 | 已升级（移除未使用声明） | No source use; standard/project synchronization primitives already cover active paths. |
| `elliptic-curve` | core | removed / latest 0.14.1 | 已升级（移除未使用声明） | Required breaking candidate is covered by removal: no direct source use, and active curve crates supply their own exact types. |
| `rand_core` | core | removed / latest 0.10.1 | 已升级（移除未使用声明） | No direct source use. |
| `webpki-roots` | core | removed / latest 1.0.9 | 已升级（移除未使用声明） | No direct source use; active TLS clients select roots through their configured features. |
| `futures` | UI | 0.3.33 | 已升级（移除冗余成员声明） | UI had no source use; workspace/core/app use remains. |
| `tokio` | UI | 1.53.1 | 已升级（移除冗余成员声明） | UI had no source use; workspace/core/app use remains. |
| `anyhow` | app | 1.0.104 | 已升级（移除冗余成员声明） | App had no direct use; workspace/core use remains. |
| `rand` | app | 0.10.2 | 已升级（移除冗余成员声明） | App had no direct use; workspace/core use remains. |
| `dirs` | UI | removed / latest 6.0.0 | 已升级（移除重复生态位） | The only download-directory call now uses the existing `directories::UserDirs`; keeping both crates created duplicate platform-directory ownership. |
| `vnc` | core | removed / latest 0.4.0 | 已升级（移除未拥有的平行客户端） | No workspace caller consumed the client event stream; its implicit passwordless fallback could report an unusable active session. The separately owned loopback VNC server remains. |

## Transitive and tooling disposition

- `Cargo.lock` contains 558 packages after the refresh, down from 584; the resolved all-feature graph contains 554 nodes.
- Full-lock `cargo update --dry-run --verbose` locks zero additional packages on Rust 1.97.1 and 1.92.0. It reports `generic-array 0.14.7` while 0.14.9 exists, but `crypto-common 0.1.7` requires exactly `=0.14.7`; this is a transitive upstream constraint, not a stale direct requirement or a safe forced update.
- `scripts/requirements.txt` now pins the only Python third-party import used by the visual tools: `Pillow==12.3.0`; its version-specific PyPI JSON reports no vulnerabilities.
- Major-upgrade license classes did not change: `webrtc` remains MIT/Apache-2.0 and `ffmpeg-next` remains WTFPL. The repository has no configured `cargo-deny` license allowlist, so release-policy approval of the existing WTFPL dependency remains an owner/legal gate.
- No new native package was introduced. The existing Ubuntu validation image provides FFmpeg 6.1.1, GTK 4.14.5, libadwaita 1.5.0, and PipeWire 1.0.5 development interfaces.

## Validation results

Every command containing `+VER` below was run separately with `VER=1.97.1` and `VER=1.92.0`.

| Gate | Result |
|---|---|
| `cargo +VER fmt --all -- --check` | Passed on both toolchains. |
| `cargo +VER metadata --locked --format-version 1 --no-deps` | Passed on both toolchains: 3 workspace members and 59 unique external direct packages. |
| `cargo +1.97.1 metadata --locked --format-version 1` | Passed; the full resolved graph contains 554 nodes. |
| Direct `Cargo.lock` package-entry count | 558 entries. |
| `cargo +VER check --workspace --all-targets --all-features --locked --quiet` | Passed on both toolchains with zero warnings/errors. |
| `cargo +VER check --workspace --no-default-features --all-targets --locked --quiet` | Passed on both toolchains with zero warnings/errors. |
| `cargo +VER clippy --workspace --all-targets --all-features --locked --quiet -- -D warnings` | Passed on both toolchains with zero warnings/errors. |
| Production `lib`/`bin` Clippy with `-D warnings` and `unwrap/expect/panic/todo/unimplemented` denied, for all features and no default features | Passed on both toolchains with zero warnings/errors. |
| `cargo +VER test --workspace --all-targets --all-features --locked --quiet` | Passed on both toolchains: 6 harnesses, 586 passed, 0 failed/ignored/warnings. |
| `cargo +VER build --workspace --all-targets --all-features --locked --quiet` | Passed on both toolchains with zero warnings/errors. |
| `RUSTDOCFLAGS='-D warnings' cargo +VER doc --workspace --all-features --locked --no-deps --quiet` | Passed on both toolchains with zero warnings/errors. |
| Product suppression/allow and unbounded-queue scans | Passed with zero matches. |
| `cargo machete` | Passed; no unused dependencies. |
| `cargo audit --no-fetch` | Passed against the local 1,200-advisory database; 558 locked packages scanned with no vulnerability output. |
| `cargo +VER update --dry-run --verbose` | Passed on both toolchains; full lock reports `Locking 0 packages`. |
| `cargo +VER upgrade --dry-run --incompatible allow --rust-version 1.92` | Passed on both toolchains; 59 direct packages are at the newest accepted versions and no upgrade is proposed. |
| Fresh temporary venv: `python -m pip install -r scripts/requirements.txt` then `python docs/mac-baseline/ui-baseline/compare_screenshots.py --help` | Prior tooling check passed with `Pillow 12.3.0`; rerun only if the pinned Python input changes. |

The requested Cargo dry-run commands each emit their built-in status warning that the dry run will not write the lockfile; these are tool-mode notices, not compiler, source, lint, test, or rustdoc warnings. The final independently verified aggregate covers 313 `*.rs`, `Cargo.toml`, and `Cargo.lock` inputs (and deliberately excludes documentation to avoid a self-referential receipt); its SHA-256 is `7722b16823def32fc703be9e79babe242a7d5769cd1d5637496d3160f2f4fe7a`. `Cargo.lock` SHA-256 is `2224a8d04b67b78f67f8cd46a8ece16fd71062605ebcdc2c51c8c83f09b7489a`.

These gates establish source/build correctness only. Desktop integration, VAAPI hardware execution, TURN/ICE interoperability, and physical Ubuntu↔macOS/iOS acceptance remain separate evidence gates in `docs/mac-parity-gap-inventory.md`.

## Addendum — 2026-08-25 refresh

### Evidence boundary for this addendum

- Verification host for this pass was macOS with Homebrew GTK 4.22.4, libadwaita 1.9.1, and CMake.
  `cargo check --workspace --all-targets`, `cargo clippy --workspace --all-targets`, and
  `cargo test --workspace` all pass there with `skybridge-core/audio` enabled.
- A macOS host does not compile the `cfg(target_os = "linux")` modules. The Linux-only
  declarations below are recorded as manifest and lock changes only; they still need the
  native Ubuntu gate.
- "Latest" is the `max_stable_version` reported by the crates.io API on 2026-08-25.

### Upgrades applied

| Dependency | Declared by | Before | After | Disposition | Reason |
|---|---|---:|---:|---|---|
| `mdns-sd` | workspace | 0.20.3 | 0.21.0 | 已升级（0.20→0.21） | Breaking minor for a 0.x crate; the discovery API surface this workspace uses is unchanged, and the discovery regression tests pass without source edits. |
| `webrtc` | workspace | 0.20.2 | 0.20.3 | 已升级（0.20.2→0.20.3） | Patch update; pulls the matching `rtc-*` 0.20.3 family. |
| `uuid` | workspace | 1.24.0 | 1.25.0 | 已升级（1.24→1.25） | Lock-compatible minor update. |
| `lamco-pipewire` | core/Linux | 0.6.5 | 0.6.9 | 已升级（0.6.5→0.6.9） | Lock-compatible patch update. Not compiled on the macOS verification host; the native Ubuntu gate is still required. |

### New dependencies

| Dependency | Declared by | Locked | Feature gate | Reason |
|---|---|---:|---|---|
| `opus` | workspace → core | 0.4.0 | `audio` | Safe bindings to libopus for the realtime audio path. Pulls `opusic-sys`, whose default `bundled` feature builds a vendored libopus with CMake — the workspace already requires CMake for liboqs, so this adds no new system package. |
| `cpal` | workspace → core | 0.18.2 | `audio` | Capture and playback devices. On Ubuntu it resolves through ALSA, which PipeWire provides, so the only new build package is `libasound2-dev`. |

### New system build requirement

- `libasound2-dev` (Ubuntu/Debian), `alsa-lib-devel` (Fedora), `alsa-lib` (Arch) for the
  default `audio` feature. `libopus` is deliberately **not** a system requirement.

### Audit result for every other direct dependency

Every remaining direct declaration was checked against crates.io on 2026-08-25 and already
resolves the latest stable version. No other upgrade is available, and nothing declared is
yanked or a pre-release.
