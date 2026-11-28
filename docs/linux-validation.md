# Linux client validation — November 2026

This repository owns the GTK/libadwaita Linux application. The Rust headless CLI
in `Skybridge-Compass/rust` is a separate product surface; its CI does not establish
that this native application works.

## Toolchain and dependencies

`rust-toolchain.toml` pins stable Rust 1.99.1 with rustfmt and Clippy. The workspace
uses the 2024 edition and resolver 3. Registry direct dependencies were checked
against crates.io stable releases on 2026-11-12. The validation container pins the
official Rust 1.99.1 bookworm multi-platform index by digest. The Q-Periapt ABI2
0.2.0 runtime is pinned by archive and shared-library SHA-256 on both architectures.
Build the native release binary, then run `scripts/package_linux.sh target/release/skybridge-compass dist` to assemble the same relocatable archive used by CI. An offline builder can supply the official architecture-specific Q-Periapt archive as a third argument. The archive and library must match the same pinned digests. Builds with a user-owned sysroot can set `SKYBRIDGE_SCHEMA_SOURCE_DIR` to its GLib schema XML directory.

The released `ksni` 0.3.7 still uses zbus 5, whose separate type crates are retired
(RUSTSEC-2026-0370, 0371, 0372). `vendor/ksni` retains the reviewed upstream
[zbus 6 migration](https://github.com/iovxw/ksni/pull/48) at
`93f005b9f94f3da633b3d067665349765089cc31`, including its Unlicense and tests.
The migration is **not an upstream release**. `UPSTREAM.json` records every retained
file's upstream hash. Two unused test helpers are removed by the recorded
`test-helpers.patch`; no upstream test or assertion is removed. Provenance checks
reverse the patch and verify the original upstream bytes. Vendoring avoids
fetching unrelated KDE/GNOME reference submodules.
CI checks these hashes and runs the upstream Tokio/D-Bus tests and examples.
Remove this patch when an upstream release contains the migration, after rerunning
the same native checks. No RustSec advisory is ignored.

Credential storage follows the keyring 4 recommendation to use `keyring-core`
with an explicitly chosen backend. Linux uses the maintained libdbus Secret
Service backend, an encrypted D-Bus session, the existing `service` and `username`
attributes and the same default collection. A missing or locked Secret Service
remains an error. The application does not set a process-global default store.
The native check reads an item created independently by `secret-tool`, verifies
persistent updates and deletion, and checks that an unrelated item survives.

The application now forwards FFmpeg and real VAAPI features into the core, and
includes them in its default desktop build. HEVC decode and the existing real
VAAPI backend are therefore available to the application instead of being
reachable only when building the entire workspace with all features. Hardware
selection still requires a successful device capability probe; this does not
validate GPU hardware on NCC or enable the NVENC stub.

## Live application wire

The shared handshake channel previously sent bare AES-GCM on both TCP and WebRTC.
Apple's WebRTC receiver requires SBWC, so the pure-codec vectors could pass while
the actual connection could exchange no application messages. WebRTC now carries
the authenticated packet type through the bounded queue, channel, event and app
router; JSON shape cannot reinterpret it as a different subsystem. Authentication
precedes replay admission. Replay state resets only after verified rekey Finished.
TCP explicitly selects its existing, distinct Apple AEAD contract at construction.
There is no packet-driven fallback between the two formats.

Apple now emits SBRF v1/v2 binary screen frames. The native application and
screen receiver accept that wire in the authenticated remote-desktop lane and
feed the existing bounded native decoder worker. JSON screen frames remain the
explicit legacy representation in that same lane. The decoder enforces exact
lengths, header flags and the existing dimensions/pixel/encoded-byte budgets
before copying the image. `apple-screen-frame-wire.json` contains vectors
emitted by the unmodified Apple codec, records its source hash, and can be
regenerated with `scripts/export_screen_frame_contract.py --apple-root PATH
--output skybridge-core/tests/fixtures/apple-screen-frame-wire.json` on macOS.
The dedicated `skybridge-screen` DataChannel now has its own exact
`screen-frame-v1` protocol, reliable ordered owner and frame decoder. Legacy
length frames and SBC2 v1 chunks are reconstructed independently of the control
stream. The receiver enforces a 256 KiB message cap, 8,000,000-byte frame cap,
4096-chunk cap, exact identity/order/offset/flag checks and an absolute 10-second
assembly deadline. An incomplete legacy frame cannot reinterpret interior
ciphertext as a chunk header. A complete payload must then pass SBWC
remote-desktop type admission and the same authenticated replay window used by
control-channel media. Neither the second channel nor its OnOpen callback can
start a second control handshake. Teardown owns and joins both channel tasks.

`apple-screen-chunks.json` is emitted by the verbatim static encoder methods in
Apple's `WebRTCSession.swift`, compiled inside a minimal enum/error shell. Its
exporter records both the original file and extracted method hashes; it does not
claim to execute Apple's WebRTC runtime. Native transport regression establishes
real UDP/ICE/DTLS/SCTP peers, delivers control and screen messages through the
production session adapter, and verifies lane assignment and both owners' cleanup.
These checks do not establish a physical Mac-to-Linux remote-desktop session.

The tray owner now distinguishes a missing desktop StatusNotifier host from a
D-Bus or permission failure. One registered owner can wait for the host to appear;
registration alone never marks the icon visible, and close-to-tray remains
unavailable until the watcher confirms visibility. Connection/permission errors
remain failures. Bootstrap logs report LAN readiness without claiming every
optional desktop service succeeded.

## Live desktop workflows

The November update compares the actual running Mac application and the normal
NCC GTK application. The main navigation, account avatar, overview cards and
categorized preferences now use the live product paths. The dashboard, discovery
and account settings share one account-device controller and generation boundary.
Discovery search filters the device model, not an assumed GTK row subtype.
Dashboard shortcuts and keyboard navigation use the same native application actions.
Account removal stays in management settings, with its existing confirmation.

The original desktop contained a fixed 120 FPS badge, static weather and synthetic
monitor status. These are replaced by bounded weather requests to wttr.in and
host measurements from sysinfo 0.40.3. CPU measurement waits for two samples;
unavailable readings remain unavailable. Temperature is labelled as the hottest
exposed sensor. Network throughput is measured, without inventing a link capacity.
Weather errors clear the observation and remain visible; requests have a byte
limit, deadline, single in-flight owner, a 15-second manual-refresh interval and a
15-minute automatic interval. Account credentials never accompany weather requests.

Preferences now have categories and typed edits for implemented appearance,
discovery, device/tray, transfer and video settings. The application applies each
edit to its latest settings, validates it, and uses the existing private atomic
persistence and runtime publisher. UI failure rollback does not resubmit a change.
Audio, clipboard and input settings feed the session's explicit negotiation and
permission checks; enabling a preference does not by itself start a session.

A real account login exposed a backend contract error: password authentication
succeeded, but the old profile query selected nonexistent `profiles.full_name`
and later targeted an absent `users` table. Authentication now reads the canonical
`user_profiles` projection with a subject filter and verifies every returned ID.
It does not repair metadata or upsert old tables during sign-in. Profile failures
are distinct from token rejection and do not clear stored sessions. Authentication
requests do not follow redirects. Account secrets are absent from test fixtures.

X11 capture now uses the server's pixmap storage width, scanline padding, byte
order and TrueColor masks. A depth-24 root commonly stores 32 bits per pixel; the
old three-byte allocation caused the native capture check to fail. Capture output
is normalized to opaque BGRA, and a capture failure closes the worker with its
cause rather than retrying forever and timing out downstream.

The USB page no longer loads capture-fixture phones or infers trust/MFi certification
from attachment. A bounded, read-only sysfs inventory reports kernel VID/PID,
product/manufacturer, port and link speed. Hot-unplug races are excluded; malformed
attributes, permissions and missing sysfs remain explicit unavailable states.
The live transfer page reads a bounded projection from the existing engine, and
records actual incoming completion/failure events independently of notification
preferences. These receipts are session-local and capped at 64, not a fabricated
persistent history. Current inbound transports still need progress-event parity.

The remote page routes device selection through native navigation, projects actual
media-owner state and renders the same decoded texture as the preview window.
Connection updates preserve peer identity. Queued frames recheck their weak media
owner and current view policy before presentation; close/revoke cannot resurrect
a frame after authority expires. Terminal events clear the preview. Video updates
do not repeatedly raise the window, and the explicit preview button can reopen it.
Unmeasured transport/latency values remain unknown. The VAAPI sender advertises
H.264 only, matching its implemented `h264_vaapi` backend rather than driver-level
HEVC support.


## Required checks and evidence limits

`.github/workflows/linux.yml` runs native x86_64 and ARM64 Ubuntu 24.04 builds,
strict Clippy, all-feature and minimal-feature tests, dependency audit, pinned
crypto-runtime qualification, and release-binary native desktop checks. `native-runtime-check.sh`
owns a disposable Xvfb display, D-Bus session and keyring. It checks actual X11
pixels, software H.264 encoding and decoding, actual GTK search/settings signals, normal GTK application startup and
the user-facing graceful Quit action. It does not substitute a UI fixture for
normal app startup.

On a Durham host with Xvfb and xkbcomp in a private dependency prefix, point
`SKYBRIDGE_XVFB`, `SKYBRIDGE_XKBCOMP` and `SKYBRIDGE_DISPLAY_PROOT` at the
three installed executables. From the checkout root, use the following entry point.

```sh
PATH="$PWD/scripts/private-x11:$PATH" SKYBRIDGE_RUNTIME_PROFILE=release bash scripts/native-runtime-check.sh
```

The adapter maps xkbcomp for the X server. The product runs directly on the host.
The gate first launches the release executable with empty configuration, data and
cache directories and its own session bus and keyring. It checks the first window,
both window sizes and normal exit. A second clean profile runs the credential,
media and GUI probes. Both invocations must pass on their first attempt. The
release log retains the first failure and process exit status.

NCC validation uses Slurm CPU nodes and a user-owned dependency prefix; no NCC
system packages are installed. SSH X11 forwarding to XQuartz was also observed
working from a Slurm allocation. Forwarding a window does not establish Wayland
portal, PipeWire audio-device, hardware-encoder or physical Apple-peer acceptance.
Final run IDs and results will be recorded after the candidate checks complete.

The older `mac-parity-gap-inventory.md` is historical evidence. It is not the
current implementation or qualification status.

## November session integration, qualification in progress

The GTK application now owns outbound single-file transfers with per-chunk and
terminal receipts, cancellation, bounded concurrency, held file identities and
authenticated peer checks. Its remote session owner stages video, system audio,
clipboard and physical keyboard input before committing the matching stream ACK.
Input remains tied to the negotiated control grant. USB HID keyboard usages are
explicitly negotiated; X11 resolves physical XKB names and Wayland uses GDK's
[Wayland keycode conversion](https://raw.githubusercontent.com/GNOME/gtk/4.14.5/gdk/wayland/gdkseat-wayland.c). Retired presentation generations cannot revive
queued frames when a new viewer starts on the same connection.

System audio capture uses the PipeWire output monitor. The native playback owner
uses bounded CPAL queues; both run independently of GTK and have explicit cleanup
and terminal errors. The NCC software graph qualified real output-monitor capture,
Opus playback and an independent recorded output monitor on 2026-11-12 (Slurm
1172388): 100 capture frames, no capture drops, 112640 observed samples/channel,
peak 6074 and RMS 3914.24. This is not physical speaker or bilateral network
acceptance. No physical sound card was available on that CPU allocation.

Real Mac-to-NCC connection attempts exposed handshake suite selection, gathered
SDP, join-key bootstrap and authenticated control-message differences that unit
codecs alone had not covered. Route binding now verifies both device identities,
both protocol authorities, the committed session/transcript, endpoint and expiry.
Verified advertisements remain advisory and do not grant trust or change the
active WebRTC route. Slurm 1172469 verified both Apple route kinds against the
signed Mac candidate; the next observed rejection was the Linux pairing bundle's
missing protocol identity keys. The bundle now carries locally owned public keys
and validates a supplied peer bundle against its authenticated handshake key.

`apple-authenticated-route-binding.json` is generated by compiling the unchanged
production Swift Codable payload, with the production enum's dictionary tag; it
does not execute Apple's application lifecycle. Reproduce it with
`scripts/export_authenticated_route_contract.py --apple-root PATH --output PATH`.
The remaining live file receipts, clipboard effects, keyboard effects, bilateral
media sessions, revocation and final-head CI results still require qualification.
Implementation presence is not a claim that those acceptance checks passed.

## Desktop screenshot independence

The capture executable draws GTK widgets for each state. Only the comparator
receives the directory of Mac reference images. Before comparing the full
manifest, `scripts/test_ui_capture_independence.py` renders the same GTK window
twice and injects a colored reference in the second process. Both native outputs
must contain the same nontrivial interface. Earlier reports made by showing the
reference in a GTK Picture are invalid as evidence of visual parity. Retain
genuine failed comparisons alongside the normal-window observations.

## Desktop appearance and live weather

Test the installed native program on a Linux desktop through its regular launcher.
Capture the dashboard with the sidebar expanded and collapsed. Visit all seven pages,
the account and quick-action menus, the notifications list and the theme picker.
Exercise a theme, the glass and animation preferences, and a restart. In Settings,
turn real-time weather off, then enable it from the dashboard. Record the city,
source, observation time, refresh result and units. A visibility-derived air-quality
estimate must retain its estimate label. Location permission denial and missing
desktop portal service must be observable without inventing a local measurement.

The native `live_provider_codes_match_the_mac_at_rest_and_in_motion` test passes
provider codes through the dashboard render parameters and the Linux renderer. It
compares both the initial frame and an animated frame of clear, cloud, rain, snow,
fog, haze and thunder to the 14 Mac reference PNGs. Its error budget is an RGB
mean absolute difference of 2/255 for each frame. Record the weather actually
observed on the desktop separately from these repeatable scene tests.

The Linux transfer view accepts a local selection or drop before a connection
exists. Opening a folder scopes the subsequent file picker. Nothing is submitted
until the user selects an authenticated recipient and presses Send. The batch
retains that registration and advances only on the preceding file’s verified
receipt. A failed file retains the unsent selection and its original registration.
Exercise the chooser and history tab on the regular window. The two batch
regressions also cover a reused signaling ID and a missing receipt.

## Next beta qualification with a Linux endpoint

Use the supported beta candidate on Linux and its signed partner on macOS. Record
the actual installed executables and the Q-Periapt runtime, the authenticated peer
fingerprints, and the first result for each action. Issue a WebRTC code on each
endpoint. For a fresh pairing reject unequal six-digit numbers and verify that
neither trust store changed. Then accept matching numbers on both endpoints,
remember the devices and cold-restart both. Each issuer must reconnect to the
original fingerprint with zero repeat prompts. Transfer a file in both directions
for each issuer. Match its transfer ID, original peer, source bytes and SHA-256,
recipient readback, and verified sender receipt. Retain both endpoint records.
A campus P2P result additionally requires an actually routable peer-to-peer LAN.
Record a network isolation or untested case independently of WebRTC results.

For each candidate, exercise “Disconnect device” on Linux and explicit disconnect
on macOS in separate authenticated sessions. Read the status on both endpoints
immediately and again after the 23-second router teardown deadline. The departing
peer must disappear from the file picker, the local endpoint must report an ended
or idle session, and the other endpoint must report an orderly departure. Also
quit Linux normally while connected and check its process exit code and the Mac
connection status. A Mac operator snapshot exposes both `readiness` and
`connection_status`. Check both and `failure_class`, since readiness can return to
idle while the window still reports a failure. Submitting an expired Linux
selection must leave the current authenticated peer connected. Record deliberate
unannounced transport loss separately and preserve the failure indication.

On a validation profile with multiple admitted suites, compare automatic WebRTC
selection with a single eligible PQC suite in Advanced settings. Record the
negotiated suite for each issuer and restore the original selection. The
selection is an additional restriction on the identity and the locally admitted
runtime. A portable preferences document must preserve it and the local grants.
