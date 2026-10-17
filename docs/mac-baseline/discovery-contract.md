# Discovery alignment with the Apple implementation

Reference date: 2026-09-01. The read-only Apple reference is
`release/macos-1.0.2` at `fa07a56798fdddaffe0701c113dfee0e8f8a527a`.
The referenced source files were unchanged in that checkout:

- `Sources/SkyBridgeProtocolCore/Discovery/BonjourInteropProtocolContract.swift`
- `Sources/SkyBridgeProtocolCore/Discovery/SelfDeviceIdentityPolicy.swift`
- `Sources/SkyBridgeCore/P2P/P2PDiscoveryBonjourPolicy.swift`
- `Sources/SkyBridgeCore/P2P/P2PDiscoveryService.swift`

Android's `AppleBonjourInterop.kt` uses the same identity aliases and canonical
dedicated-service labels. The Windows reference's Core discovery parser and
WinUI browser were inspected as consumers, not as evidence that a physical
Windows device is publishing an advertisement.

## One discovery contract

| DNS-SD type | Route ownership |
|---|---|
| `_skybridge._tcp.local.` | TCP control |
| `_skybridge._udp.local.` | Legacy QUIC control; never a TCP port |
| `_skybridge-xfer._tcp.local.` | Dedicated file transfer |
| `_skybridge-rd._tcp.local.` | Dedicated remote control |
| `_skybridge-transfer._tcp.local.` | Legacy input alias for file transfer |
| `_skybridge-remote._tcp.local.` | Legacy input alias for remote control |

The existing `discovery::mdns` implementation handles every platform; there is
no platform-specific second scanner or alternate announcement format.
Canonical publishers emit only `version=2`, `deviceId`, `pubKeyFP`, `platform`,
and, for control, `hs_soa=1`. The TXT wire budget is 200 bytes. Ubuntu advertises
the canonical `linux` platform token. Keys use the same raw-byte sorting as the
Apple publisher. The service instance carries the display name, not identity;
invalid or over-63-byte instance names fail before registration.

Device identity aliases retain the Apple precedence:
`deviceId`, `id`, `deviceID`, `device_id`, `uuid`, `uniqueId`, `unique_id`.
Fingerprint aliases include `pubKeyFP`, `pubKeyFp`, `pub_key_fp`,
`identityFingerprint`, and `publicKeyFingerprint`. Existing short legacy IDs
and legacy presentation fields remain input-only compatibility; they do not
relax v2 or authorize a connection. The old `discovery_txt_aliases.json` is a
legacy fixture, including an intentionally non-authoritative fingerprint.

All dial ports come from resolved SRV records. TCP and QUIC address collections
are separate, and the existing permitted TCP-to-QUIC retry now requires an
actually advertised QUIC endpoint. Discovery fingerprints are passed to the
existing handshake as expected-key hints; the trust store and authenticated
protocol still decide trust. No new cryptographic mechanism is introduced.

## Registry and presentation behavior

- The existing fullname index serializes record changes and callback delivery.
  Device snapshots are rebuilt from currently indexed records, not accumulated
  stale addresses. The device-map lock is released before callbacks.
- DNS names are ASCII case-insensitive; device IDs remain protocol identities.
  Reassigned fullnames withdraw their previous identity. Invalid refreshes
  withdraw previous routes instead of leaving a stale connectable row.
- A dedicated service disappearing updates the remaining device row. The last
  service disappearing removes it. Removing a conflicting claim restores the
  surviving current record without waiting for a new DNS resolution.
- TCP control and v2 records have deterministic projection precedence.
  Dedicated service capability hints disappear with their corresponding routes.
- Local stable IDs, protocol fingerprints and loopback routes implement the
  available signals from the shared Apple self-identity policy. Display names
  and platform names never cause a peer to be hidden as self.
- IPv6 endpoints preserve the resolver's interface scope. An unscoped link-local
  endpoint, zero SRV port, unspecified address or multicast destination is not
  promoted to a dial route.
- The dashboard and discovery page reuse the existing `DeviceRow`. Discovery
  alone is not labelled trusted or cross-network-ready; a service without a
  control route remains visible with its action disabled.
- The existing 256-device / 8-services-per-device capacity bounds remain in
  place, with at most 64 resolved addresses per service before copying into the
  registry. Cancellation is rechecked after a queued event obtains the index lock.

The network-boundary threat is an unauthenticated LAN sender supplying identity
claims, incorrect transport routes or excessive records. Existing handshake
authentication still enforces trust; input validation and bounded caches limit
misrouting, self-dialing and resource use. These are scoped boundary/reliability
controls, not a new signing, encryption or audit subsystem.

## Contract and regression verification

`protocol-samples/discovery_v2_contract.json` contains 24 vectors: macOS, iOS,
iPadOS, Android, Windows and Linux, each with four service types. The actual
Apple Swift source produces the TXT bytes; Rust tests validate parsing,
per-transport endpoint mapping and byte-identical canonical publication.

To compile the fixture export against a selected Apple checkout:

```sh
xcrun swiftc -warnings-as-errors \
  "$APPLE_REFERENCE/Sources/SkyBridgeProtocolCore/Discovery/BonjourInteropProtocolContract.swift" \
  scripts/export_discovery_contract.swift \
  -o "$DISCOVERY_VALIDATION_DIR/export-discovery-contract"
"$DISCOVERY_VALIDATION_DIR/export-discovery-contract" \
  fa07a56798fdddaffe0701c113dfee0e8f8a527a
```

`APPLE_REFERENCE` and `DISCOVERY_VALIDATION_DIR` are explicitly selected paths;
the exporter writes JSON to stdout and does not modify the Apple checkout.
Use Xcode's matching compiler/SDK pair: the unrelated PATH Swift 6.0.3 toolchain
crashed against the newer installed SDK, while `xcrun swiftc` 6.3.3 succeeded.

The full host suite also exposed five existing authentication-response fixtures
that inherited the macOS system proxy and received a 502 instead of their local
server's crafted response. Only that test client's transport was made explicitly
proxy-free, with an assertion that the socket peer is the owned loopback server.
Production authentication and host proxy settings were not changed. The
no-audio test build's unused import was corrected by giving it the same feature
condition as its sole consumer, without suppressing warnings.
Strict rustdoc also found a public theme comment linking to a private constant;
the comment now describes the observable behavior without exposing that constant
or weakening documentation checks.

Eight added regressions failed on the original implementation before correction:
TCP/QUIC route mixing, instance-name presentation, missing identity aliases,
withdrawal callbacks, fullname reassignment, invalid refresh withdrawal,
case-insensitive removal and recovery after conflict withdrawal. Additional
tests cover scoped IPv6, local identity, concurrent updates, cancellation,
decoded TXT bounds, all-platform merging and UI action availability.

## Final host validation

The final source was checked on `aarch64-apple-darwin` with Rust 1.97.1.
All commands below completed with exit code 0 and no compiler, Clippy or
rustdoc warnings. `--quiet` after `--` only shortens successful test output;
assertions, failing-test output and compiler diagnostics remain enabled.

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | Passed; 0 warnings |
| `cargo check --workspace --all-targets --all-features --locked` | Passed; 0 warnings |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | Passed; 0 warnings |
| `cargo clippy --workspace --all-targets --no-default-features --locked -- -D warnings` | Passed; 0 warnings |
| `cargo test --workspace --all-features --locked -- --quiet` | 792 passed; 0 failed; 0 ignored; 0 warnings |
| `cargo test --workspace --no-default-features --locked -- --quiet` | 548 passed; 0 failed; 0 ignored; 0 warnings |
| `cargo build --workspace --all-features --locked` | Passed; 0 warnings |
| `RUSTDOCFLAGS='-D warnings' cargo doc --workspace --all-features --no-deps --locked` | Passed; 0 warnings |

The compiled Swift export also compared byte-for-byte equal to the saved
24-vector fixture. Later Q-Periapt work added its native-boundary dependencies
to `Cargo.toml` and `Cargo.lock`; it did not add another discovery dependency or
scanner. The referenced Apple source files remained read-only.

## Runtime observation and remaining gates

The browse-only example invokes the production browser and never registers a
service, persists identity, pairs, or opens a product connection:

```sh
cargo run -p skybridge-core --example discovery_scan --locked -- 12
cargo run -p skybridge-core --example discovery_scan --locked -- \
  12 macos,ios,android,windows
```

The optional platform list is exact (`ipados` is separate from `ios`). Missing
required advertisements produce JSON evidence and a nonzero exit; an empty
observation is not represented as interoperability success.

The 2026-09-01 host observation returned zero devices and all four requested
platforms missing. `dns-sd -B _skybridge._tcp local.` also observed no service.
This is evidence about the observed host network only. Physical Ubuntu-to-
macOS/Android/iOS/Windows discovery still requires running compatible publishers
on reachable devices and an Ubuntu desktop on the relevant network. In the
Windows reference, the reviewed runtime code exposes browsing/parsing; no
`DnsServiceRegister` implementation was found in its native/client sources.

The current host is macOS. Docker's daemon was unavailable at
`/var/run/docker.sock`, so this run does not close native Linux build, desktop,
multicast-interface or UI runtime gates. No device, proxy or daemon settings
were changed to make the observation pass.

There is also a raw-wire boundary limitation: `mdns-sd` 0.21 normalizes TXT
records through `decode_txt_unique` before exposing `TxtProperties`. Duplicate
keys or malformed raw chunks already discarded there cannot be rejected by
the application afterward. The tests prove canonical writes and validation of
the exposed projection, not full parity with Apple's raw-TXT rejection policy.
Closing that gate requires an upstream raw-record/strict-decoding API, not a
parallel Ubuntu mDNS parser. Bonjour remains unauthenticated discovery evidence.
