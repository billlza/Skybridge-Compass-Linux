# SkyBridge Compass Ubuntu

Start with the [compatibility baseline and current contract entrypoints](docs/mac-baseline/README.md). Build and native-device acceptance are recorded separately.

An Ubuntu client that implements selected SkyBridge discovery, authenticated transport,
single-file transfer, and remote-session primitives. Full macOS, iOS, and Android
interoperability remains gated on coordinated protocol work and physical-device evidence.

## Choose a compatible build

Ubuntu 20.04 and 21 can use the compatibility package and X25519 with Ed25519 when both peers permit it. Ubuntu 22.04 adds ML-KEM support. Ubuntu 26 and later prefer X-Wing when available. Q-Periapt is optional from Ubuntu 22.04 and still requires a verified native provider and matching peer policy. A saved Q-only selection stays in effect if the provider is unavailable. Choose a compatible handshake mode explicitly before reconnecting.

## Features

- **SkyBridge service discovery** via the canonical mDNS/Bonjour labels
- **Secure P2P connections** with post-quantum cryptography support
- **Explicit Q-Periapt ABI2 beta** through the shared Apple suite, policy root,
  application-context binding, signed SKR-1 KEM refresh on the existing TCP
  control endpoint, and a digest-pinned Linux native runtime
- **Bounded inbound single-file transfer** with authenticated metadata, atomic landing, and hash verification
- **Remote-session transport primitives** with explicit approval and bounded media handling
- **Opus realtime audio** over the shared SBMA v2 authenticated datagram format, with a
  key schedule and packet layout verified byte-for-byte against the Apple implementation
- **Supabase-backed authentication** with explicit local identity persistence

### Desktop performance and diagnostics

Under **Settings → Advanced**, choose a background target of 60, 30 or 15 FPS. This controls wallpaper and weather drawing. The display refresh rate and available rendering time also limit the delivered frame rate. System reduced motion and the app's animation switch take priority. Remote desktop video keeps its own negotiated rate.

**Detailed logging** selects Debug immediately. Disable it to restore the selected log level. The saved level and this override stay local when desktop preferences are exported. New profiles start at Info.

### Audio reception

Choose an output and enable reception before starting a stream from an approved
device. System PCM uses the selected PipeWire sink. Direct playback uses an
explicit ALSA device. In either mode the sender must present its current,
authenticated account identity and obtain playback approval for each stream.

When file transfers and direct playback are enabled, WAVE and the installed
lossless decoders can receive an original file. The desktop uses private
temporary storage for this operation. A paired Apple USB return does not
require a LAN file listener. Transfer verification, device progress and the
final playback receipt are separate. A busy device, unknown channel layout
or unsupported native precision stops playback. A high-aligned 20-bit M4A retains
its 20-bit declaration in the 24-bit container. Direct output refuses
formats whose valid-bit count cannot be represented exactly by the ALSA path.

The [audio packaging recipe](native/audio/README.md) builds private FLAC
and ALAC libraries. A source checkout without those libraries still supports
WAVE and PCM. The signed FFmpeg archive and the Xiph archive can be supplied
offline by setting `SKYBRIDGE_AUDIO_SOURCE_DIR` to the source kit's inputs folder.

### Nearby media receivers

Open **Settings → Devices → AirPlay** and start a search. Enable network discovery first. Automatic searching on page entry is opt-in. HomePod and other receiver filters apply to the current results. Moving away from the page cancels the search. A result is a local DNS-SD name, which can be advertised by more than one service or device. These names never grant pairing, access to a screen or media playback.

### Video and pointer settings

In **Settings → Remote Desktop**, choose the frame rate, key frame interval and low-latency mode before connecting. The viewer requests a refresh period in frames, a jitter buffer of one frame in low-latency mode or two otherwise, and the corresponding recovery policy. The Apple Silicon option is a request to a compatible host. The host still determines the encoder, performance budget and actual delivery rate.

Pointer and scroll sensitivity range from 0.1 to 5.0. Acceleration depends on movement in frame pixels. You can turn off right-click menus or wheel and trackpad scrolling while retaining normal pointer motion. These choices apply in the built-in LAN, WebRTC and VNC viewers. For a paired LAN session the client also sends the double-click count, with an interval of 200–1,000 ms. The system RDP client uses its own input settings.

### Desktop connections

Choose the display locally before sharing. When X11 reports several monitors, review the selection in the LAN or WebRTC permission dialog. This requires confirmation even if you usually allow screen sharing automatically. Changes to the selected output or its bounds stop capture. A Wayland share stays bound to the output authorized through the desktop portal.

For **LAN desktop**, sign in, pair the host on the Nearby page and verify the same code on both devices. Choose the host’s dedicated desktop address, then request its screen. The host decides whether to allow viewing or control. Clipboard sharing is off unless requested for this session and a controller grant is active. Only newly copied text and images can be shared. If two sessions are eligible, clipboard forwarding pauses. Stop the session with **End LAN session**. An observer never receives keyboard or pointer control.

This viewer uses a separate authenticated connection to the selected desktop service. It accepts H.264 with versioned input grants. A host that acknowledges session termination can distinguish stopping, withdrawing permission and losing its capture device. Peers that omit this optional acknowledgement can still stream video. LAN and WebRTC both support desktop sound when the build includes audio, UDP is enabled and the host explicitly approves system sound. You can withdraw sound permission from Remote Desktop settings.

On the sharing device, **Manage viewers** lets you invite a second paired LAN viewer. Each invitation requires separate approval. A second viewer starts with view-only access. To transfer control, select a viewer approved for control. The previous device releases held keys and mouse buttons before the next one receives a fresh grant. Reclaim control, stop one selected viewer, or stop all sharing from the host. Closing the controller never promotes another viewer automatically.

After both peers approve a WebRTC session, an unexpected loss of the signaling
socket can leave the authenticated data channel running. The app reports the
interruption and keeps the same peer, keys and heartbeat deadline. Twelve seconds
without authenticated traffic ends the connection. An explicit leave, server
close, protocol error or interrupted pairing still ends the session.

For WebRTC, a single service grant may advertise multiple TURN addresses. The client
keeps the distinct TLS, UDP and TCP choices and lists TLS first. A secure address
always uses the system trust store and the server name from that address. A local
override replaces the list. A different server needs its own complete account.
Relay-only connections fail when there is no usable relay. On a restricted network,
use a relay the service or your administrator has authorized.

Choose **Remote Desktop → New connection** to enter a target. Device discovery remains available in the same form.

| Protocol | How it connects |
| --- | --- |
| RDP | Uses the distribution’s FreeRDP 3 or 2 X11 client with NLA and certificate rejection. Install `freerdp3-x11` or `freerdp2-x11` for this option. The password travels over a private pipe. Check sign-in in the FreeRDP window. |
| SSH | Opens an interactive terminal. Verify the SHA-256 host fingerprint with the operator before approving it. Saved host pins require an unlocked Secret Service. Changed keys stop the connection. |
| VNC | Uses a separate RFB viewer with keyboard, pointer and scroll input. Classic VNC is unencrypted. Only connect over a trusted network after confirming the notice. |
| Camera | One read-only H.264 stream over interleaved TCP. Enter a private IPv4 or unique-local IPv6 address in the RTSP or RTSPS URI. Keep credentials in the separate fields. Plain RTSP requires fresh consent. Basic authentication requires RTSPS. |

In a VNC or camera window, choose **Stats** to see the frame size, picture payload rate and mean frame interval. Camera sessions also show decode and pixel conversion time. These readings require two frames. They disappear after three seconds without a new picture. **Copy session information** includes only current readings.

On the **Nearby** and **QR** tabs, choose **Connect to this device** to display a LAN code for your phone. The current MAIN listener uses IPv4. Choose an active address in Connection details, refresh after changing networks, or copy the same route for the phone's direct connection form. The sheet checks the active address and signer again before copying. It cannot start a listener or authorize pairing. If the handshake policy changes, restart the client before sharing.

For first-time **desktop pairing** with a PIB v3 peer, check that both devices show the same six digits. Confirm on the initiating device first. The receiver displays a read-only number until the signed confirmation arrives. Closing the number grants no access. Approve the matching request on the receiver to save the pairing. A new signed KEM refresh on the control channel binds the current suite to that identity before the file channel becomes available.

For a **USB** session, first pair the phone or tablet and open its SkyBridge app. Choose the physical device in USB Management and select its saved signing identity. Apple USB requires a working local usbmuxd service. Android requires USB accessory access and explicit permission to switch modes. No driver or USB access policy is changed by this client. The verified state requires an admitted post-quantum suite. Only peers advertising an authenticated file channel can receive files over that cable.

**Classic transfer resume** requires the authenticated recipient’s resume capability, a retained matching checkpoint and the original source. Re-select that signed peer after a disconnect. The receiver confirms the exact accepted offset before data resumes. Enable classic reception explicitly in transfer settings. WebRTC keeps its separate approval and delivery-receipt protocol. A failed or missing final receipt remains unconfirmed.

These manual protocols are independent of the SkyBridge control session. VNC is never chosen automatically. Physical peer interoperability and complete cross-platform directory, clipboard and input coverage require separate qualification.

## Send to an authenticated file recipient

Run these commands from the same desktop session as the open GTK app.
Choose the `device_ref` for the connection you intend to use.

```sh
skybridge-compass crossnet file recipients --json
skybridge-compass crossnet file send ./report.pdf --to '<device_ref>' --approval device --timeout-seconds 600 --json
```

The client addresses the running window through the session bus. It checks the
application owner and binds the file request to that exact owner, connection,
device and signing identity. Only the receiver can approve the file. Network
and USB recipients must support authenticated file approval. A WebRTC recipient
must have a current approved pairing. Refresh the list after a reconnect.

The command shares transfer capacity with the window and leaves its draft
untouched. Select one regular local file. A successful result includes the
verified transfer ID, size and SHA-256. The client compares the receipt with
the source it selected. If delivery is unconfirmed, check the receiver before
resending. The deadline accepts 1 through 3600 seconds.

## Receive audio from a phone

Sign in, register both devices on the same account, and open **Devices → Nearby → Audio reception**. Choose a local output and enable reception. Connect the phone, compare the pairing code when prompted and approve the particular playback request. Verify the device ID, signer, format and output. Closing the output chooser leaves reception enabled. Use **Stop reception** to stop playback and withdraw the capability.

- **System PCM** uses the chosen PipeWire sink. It accepts interleaved Float32 mono or stereo at the offered sample rate and channel order. Other audio can be mixed by the system. One second is buffered before playback. A shorter recording plays only after its end and digest are verified.
- **Exclusive PCM** requires a matching ALSA hardware output. Busy devices, unverified layouts and unsupported formats stop the request. Changing the device or mode requires stopping reception and making a new request.

Reception uses the existing authenticated MAIN connection on LAN or a verified USB carrier. Pairing alone never authorizes playback. Account checks last up to one hour and are renewed for the same live stream with up to three bounded attempts. Reconnecting does not extend an existing grant. Signing out, removing the peer, losing the output or replacing the key epoch retires that playback.

A completion receipt requires the exact verified extent, native drain and output shutdown. These checks cover the renderer boundary. Physical sound quality, real mobile devices and USB driver combinations require separate tests. This PCM receiver has no original-file or Bluetooth role.

## Architecture

```
SkyBridge Compass Ubuntu/
├── skybridge-core/       # Core library
│   ├── auth/            # Authentication & NebulaID generation
│   ├── crypto/          # Cryptographic providers (Ed25519, ML-DSA-65, X25519, ML-KEM, AES-GCM)
│   ├── discovery/       # mDNS device discovery
│   ├── p2p/             # P2P connection & handshake protocol
│   ├── transfer/        # File transfer engine
│   ├── media/           # SBMA v2 remote audio and MAIN capture playback
│   └── remote/          # Session-owned capture, media, input, and compatibility servers
├── skybridge-ui/        # GTK4/Adwaita UI components
└── skybridge-app/       # Main application
```

## Download and run

The compact and compatibility packages both include the [desktop USB and remote adapter notices](packaging/linux/DesktopConnections.txt) under `share/licenses/skybridge-compass/`.

Choose the archive for your architecture. Extract it, verify `sha256sum --check SHA256SUMS` inside the extracted directory and start `./launch.sh`. The compact archive uses the system GTK runtime. The Ubuntu compatibility archive includes a private loader and desktop libraries. It leaves the system libraries and the host version unchanged.

| Ubuntu host | Archive | Ordinary handshake | Optional Q-Periapt |
| --- | --- | --- | --- |
| 20.04–21 | `SkyBridge-Ubuntu-compat-*.tar.gz` | X25519 and Ed25519 when permitted | Unavailable |
| 22.04–23 | `SkyBridge-Ubuntu-compat-*.tar.gz` | ML-KEM-768 and ML-DSA-65 | Requires runtime admission |
| 24.04–25 | `SkyBridge-Linux-*.tar.gz` | ML-KEM-768 and ML-DSA-65 | Requires runtime admission |
| 26+ | `SkyBridge-Linux-*.tar.gz` | X-Wing or ML-KEM under the selected policy | Requires runtime admission |

The desktop needs a working display and desktop services. Camera, audio, capture and network access depend on the host. A strict PQC or Q-only connection fails when no permitted suite is available. A failed policy or identity check never triggers a weaker retry. The compatibility jobs check 20.04 and 22.04 userspaces on a newer kernel. In the 20.04 container the distro keyring daemon cannot start under default Docker permissions. That check runs a separate Ubuntu 24.04 GNOME Secret Service inside the container and verifies actual credential writes and reads. The 22.04 check uses the distro daemon. Neither service is bundled. The stock 20.04 keyring and physical desktops require independent verification.

In **Settings → Security → Secure handshake**, a single algorithm applies to LAN, verified USB and WebRTC. Automatic PQC requires a mutually supported post-quantum suite. Compatibility mode permits classic handshakes only under both peers’ policy. Changing the desktop mode explicitly replaces a WebRTC-only selection. Restart the app to refresh discovery, identity and provider state. No connection can substitute a different wire suite for a strictly selected algorithm.

If Ubuntu is too old for Q or the optional library is absent, a saved Q-only preference keeps Settings accessible and blocks new handshakes. The owner can explicitly choose a supported option and restart. A profile already in ordinary mode can retain a previously enrolled Q key without publishing or using it. Restoring the provider requires full native validation of the original key. An explicit Q launch request still requires admission at startup. Identity, policy and library validation failures remain errors.

## Source build requirements

- Ubuntu 24.04+ or a Linux distribution providing GTK 4.14 and libadwaita 1.5
- Rust 1.99.1 (pinned by `rust-toolchain.toml`)
- GTK4 4.14+
- libadwaita 1.5+

### System Dependencies

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install -y \
  build-essential cmake pkg-config curl git \
  clang libclang-dev \
  libgtk-4-dev libegl-dev libgles-dev libcairo2-dev libadwaita-1-dev libpipewire-0.3-dev libssl-dev \
  libasound2-dev \
  libavutil-dev libavcodec-dev libavformat-dev libswscale-dev

# Fedora
sudo dnf install gcc gcc-c++ make cmake pkgconf-pkg-config git curl \
  gtk4-devel libglvnd-devel cairo-devel libadwaita-devel openssl-devel alsa-lib-devel

# Arch Linux
sudo pacman -S base-devel cmake pkgconf git curl gtk4 libadwaita openssl alsa-lib
```

## Building

The GTK clipboard regression runs in its own X server and D-Bus session. Ubuntu test machines also need `xvfb`, `xauth` and `dbus-x11`.

```bash
# Clone and build
cd "SkyBridge Compass Ubuntu"
cargo build --release

# Run
cargo run --release -p skybridge-app
```

For Ubuntu `--all-features` checks or the optional Linux HEVC remote-desktop path,
install the extra FFmpeg and Clang development packages:

```bash
sudo apt install -y \
  libavutil-dev libavcodec-dev libavformat-dev libswscale-dev \
  clang libclang-dev
```

`libasound2-dev` is required by the default `audio` feature. `libopus` itself is not
a system requirement: the `opus` crate builds a vendored copy with CMake, which the
workspace already needs for liboqs.

### Native Ubuntu Server Build

If you have an Ubuntu server available, native Linux builds are the recommended path.
Cross-compiling this workspace from macOS requires an extra Linux toolchain, Linux `pkg-config`
sysroot, and target C compiler because dependencies such as `ring`, `oqs-sys`
(which builds liboqs), `glib-sys`, `gtk4`, and `libadwaita` compile
target-specific native code.

```bash
sudo apt update
sudo apt install -y \
  build-essential cmake pkg-config curl git \
  clang libclang-dev \
  libgtk-4-dev libegl-dev libgles-dev libcairo2-dev libadwaita-1-dev libpipewire-0.3-dev libssl-dev \
  libasound2-dev \
  libavutil-dev libavcodec-dev libavformat-dev libswscale-dev

curl https://sh.rustup.rs -sSf | sh -s -- -y
source "$HOME/.cargo/env"
rustup toolchain install 1.99.1 --profile minimal --component clippy,rustfmt

git clone git@github.com:billlza/Skybridge-Compass-Linux.git skybridge-compass-ubuntu
cd skybridge-compass-ubuntu

cargo check --workspace --all-features --locked
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --release --workspace --all-features --locked
```

The repository also provides a pinned-base Ubuntu 24.04 validation image. It
mounts the source tree read-only and places Cargo downloads and build output in
separate volumes:

```bash
docker build -f packaging/Dockerfile.native-validation \
  -t skybridge-ubuntu-native-validation:local .
docker run --rm \
  -v "$PWD:/workspace:ro" \
  -v skybridge-validation-cargo-registry:/usr/local/cargo/registry \
  -v skybridge-validation-cargo-git:/usr/local/cargo/git \
  -v skybridge-validation-target:/target \
  -e CARGO_TARGET_DIR=/target \
  skybridge-ubuntu-native-validation:local
```

The base images, Rust toolchain, and Q-Periapt release bytes are pinned, while
Ubuntu packages resolve at image-build time. Record the final image digest with
any evidence. This command checks formatting, Clippy with warnings denied, the
native Q-Periapt signed-policy/KEM probe, and tests; it does not launch a GUI or
establish physical-device product evidence.

### Headless Server Caveat

- A headless Ubuntu server can build the project and run static checks just fine.
- The desktop application, screen capture, remote input, tray integration, and visual parity work
  require a graphical session (`X11` or `Wayland` + `xdg-desktop-portal`).
- For CI or artifact builds, a server is enough.
- For end-to-end discovery, file transfer, and remote desktop validation, use a real Ubuntu desktop
  machine or a VM with a desktop environment.

### Cloud terminal profile

For hardened GPU-backed Wayland terminals, use the dedicated user-service and
bootstrap flow documented in [docs/cloud-terminal/README.md](docs/cloud-terminal/README.md).
That guide now covers bootstrap, post-bootstrap runtime validation, GNOME power
hardening, the golden AMI version manifest, and the relay-only production
deployment profile. The example service unit lives at
`packaging/linux/systemd/user/skybridge-compass.service`, and the example
runtime config lives at `packaging/linux/production.toml.example`.

## Cryptographic Suites

The application supports multiple cryptographic suites for secure communication:

| Suite | KEM | AEAD | Signature | Type |
|-------|-----|------|-----------|------|
| X-Wing + AES-256-GCM + ML-DSA-65 | X25519 + ML-KEM-768 | AES-256-GCM | ML-DSA-65 | Hybrid PQC |
| Q-Periapt ABI2 PolicyBound + AES-256-GCM + ML-DSA-65 | Context-bound ML-KEM-768 + X25519 | AES-256-GCM | ML-DSA-65 | Explicit beta; no fallback |
| ML-KEM-768 + AES-256-GCM + ML-DSA-65 | ML-KEM-768 | AES-256-GCM | ML-DSA-65 | Pure PQC |
| X25519 + AES-256-GCM + Ed25519 | X25519 | AES-256-GCM | Ed25519 | Classic |

ChaCha20-Poly1305 exists as a low-level cryptographic primitive in the core library, but it is
not a negotiated SkyBridge wire suite in this application.

Q-Periapt setup, exact release digests, native validation, threat boundaries,
and the remaining coordinated Apple admission gate are documented in
[docs/mac-baseline/qperiapt-abi2-contract.md](docs/mac-baseline/qperiapt-abi2-contract.md).

## NebulaID Format

Device and user IDs use a Snowflake-based distributed ID system:

```
NEBULA-{year}-{base36_id}
Example: NEBULA-2025-A1B2C3D4E5F6
```

Bit structure (64-bit):
- Timestamp: 41 bits (69 years from epoch)
- Datacenter ID: 5 bits (32 datacenters)
- Worker ID: 5 bits (32 workers)
- Sequence: 12 bits (4096 IDs/ms)

## Protocol Compatibility

The Rust core implements the shared SkyBridge wire formats, canonical Bonjour labels, and the
configured classical/post-quantum primitives. Unit tests and native Linux build gates validate
those code-level contracts. This does not by itself prove Ubuntu desktop runtime behavior or
physical Ubuntu-to-Apple/Android interoperability; those remain separate device test gates.

Canonical discovery uses `_skybridge._tcp`, `_skybridge-xfer._tcp`, and `_skybridge-rd._tcp`.
The former overlength dedicated labels are accepted only as legacy discovery input.
The `_skybridge._udp` QUIC route is kept separate from TCP control, including when
the two transports advertise different ports. Scoped IPv6 endpoints retain their
interface index, and both discovery surfaces use the same device-row component.

See [the Apple discovery contract and evidence boundary](docs/mac-baseline/discovery-contract.md)
for the source reference, 24 cross-platform wire vectors, lifecycle regressions,
and a browse-only diagnostic that reports missing platform advertisements explicitly.

## License

MIT License - See LICENSE file for details.

## Platform repository

This checkout publishes to [Linux](https://github.com/billlza/Skybridge-Compass-Linux). The Apple client remains in
[Skybridge-Compass](https://github.com/billlza/Skybridge-Compass); its repository is
a read-only protocol/reference source for this platform, never this checkout's push target.
Native runtime and device acceptance remain separate from source upload. Local credentials,
build output and device recordings are excluded. Required vendored runtime files and their
licenses remain part of the source snapshot.
