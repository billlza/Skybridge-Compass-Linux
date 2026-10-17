# Q-Periapt ABI2 alignment with the Apple implementation

Reference date: 2026-09-01. Ubuntu uses the existing SkyBridge handshake,
identity, pairing, trust, and settings boundaries. It does not carry a second
Q-Periapt protocol or a compatibility implementation of legacy suite `0x0011`.

The implementation is aligned to these mature Apple contracts:

- suite `0x0012`, `Q-Periapt-ABI2-PolicyBound`;
- one Q-Periapt suite per handshake attempt, with no PQC or classic fallback;
- ML-DSA-65 protocol identity and AES-256-GCM;
- provider wire type `Q-Periapt-ContextBound`;
- the exact signed-policy auth-profile identity;
- the same production trust-root record and monotonic trusted-state transition;
- the same MessageA application-context field order and big-endian length
  framing;
- application-context-bound KEM calls only. Context-free calls fail explicitly.

The Ubuntu implementation keeps native code behind the existing crypto-provider
boundary. It loads the selected Q-Periapt C ABI2 `0.1.5` library rather than
copying the Q-Periapt Rust implementation into this repository. The ABI version,
runtime version, suite identifier, symbol set, fixed sizes, signed policy,
verification-key pin, policy digest, policy decision, and native KEM round trip
must all pass before suite `0x0012` can be advertised or selected.

## Linux runtime admission

The verified public release is `abi2-platforms-v0.1.5-r4`, retaining product
version `0.1.5` and C ABI2. Public readback is complete. The ARM64 Ubuntu
installation and native admission/KEM probe passed on 2026-09-09; x86-64 package
inspection is separate from runtime execution. The two supported Linux
architectures have independent binary pins:

| Architecture | Archive SHA-256 | Library SHA-256 |
|---|---|---|
| `x86_64-unknown-linux-gnu` | `ba49aec9acaa49df8b5730c8b5806260e26f1483ef215d64df8d4b5a76afcc99` | `0274e5d698f1ce557a4fa3adb9640f2c0187614c0e407faa96ba18a9be191847` |
| `aarch64-unknown-linux-gnu` | `b081e490a516f2d428fc0ede37a32782444d298b60d26e12a699b54bb9e50cd9` | `ec055a355b1b30d09fd819b90d691a3549c9780f300a2bdb01d438b67a5667ee` |

The strictly verified package manifests identify ELF64 x86-64 and AArch64
libraries with SONAME `libq_periapt_ffi.so.2`. Both reference at most glibc 2.34,
within the package policy maximum of 2.35. Their exact `DT_NEEDED` sets are
`libc.so.6`, `libgcc_s.so.1`, and the respective loader: `ld-linux-x86-64.so.2`
or `ld-linux-aarch64.so.1`. The manifests record immediate binding, GNU RELRO,
a non-executable stack, and no RPATH/RUNPATH, text relocations, or debug sections.
The product keeps its Ubuntu 24.04 baseline (glibc 2.39); portable package
verification does not replace the target-host admission and KEM probe below.

After the exact public R4 assets pass readback, install into a staging or product
prefix:

```sh
sudo ./scripts/install_qperiapt_runtime.sh --prefix /usr/local
```

For an upgrade from an existing installation, first install into a new prefix
and validate that exact library with `SKYBRIDGE_QPERIAPT_LIBRARY`. The installer
refuses to overwrite a different runtime, so the existing library remains
available until the verified product installation is deliberately switched.

For an executable installed at `/usr/local/bin/skybridge-compass`, the default
runtime path is
`/usr/local/lib/skybridge-compass/qperiapt/libq_periapt_ffi.so.2`.
`SKYBRIDGE_QPERIAPT_LIBRARY` may name an absolute regular file for development
or validation, but it does not bypass owner, mode, link-count, digest, ABI, or
policy checks.

Enable the explicit beta only with a valid strict settings combination:

```json
{
  "security": {
    "enable_pqc": true,
    "prefer_hybrid": true,
    "prefer_qperiapt_beta": true,
    "allow_classic_only": false,
    "require_verification": true,
    "block_unknown": true
  }
}
```

The environment request `SB_ENABLE_QPERIAPT=1` is also recognized, but an
explicit request makes startup fail if runtime admission cannot complete. A
failed signature, policy transition, library check, ABI check, native probe, or
identity-key reconciliation is never represented as an empty capability or a
successful downgrade.

Run the native admission and KEM probe on the target Ubuntu host:

```sh
python3 -m unittest discover -s scripts -p 'test_qperiapt_runtime_distribution.py'
SB_ENABLE_QPERIAPT=1 \
  SKYBRIDGE_QPERIAPT_LIBRARY=/usr/local/lib/skybridge-compass/qperiapt/libq_periapt_ffi.so.2 \
  cargo run -p skybridge-core --example qperiapt_runtime_probe --locked
```

## Pre-handshake KEM bootstrap (SKR-1)

Suite `0x0012` needs the responder's current Q-Periapt public key before the
initiator can construct MessageA. Ubuntu follows the Apple SKR-1 path on the
existing length-prefixed TCP control endpoint; it does not add another port,
scanner, trust database, or classic fallback:

1. A Q-only outbound connection first reuses an already admitted `0x0012` key
   from the existing peer trust record when one is present.
2. If that key is missing, the initiator sends Apple `kemRefreshRequest` as the
   first frame on a short TCP bootstrap connection. The request is strict-PQC,
   LAN-scoped, fresh, nonce-bound, and names the target's previously pinned
   ML-DSA-65 protocol-identity fingerprint.
3. The responder serves a request only when the requester's exact protocol
   identity is already pinned. Endpoint aliases (`host:`, `peer:`, `bonjour:`
   and literal IP addresses) are never treated as identity authorities.
4. The responder returns `signedKEMRefresh` with public KEM material only,
   signed by the exact pinned protocol authority and bound to the request hash,
   nonce, policy, route, expiry, generation and key identifier. It then closes
   the bootstrap connection.
5. The initiator verifies every binding and atomically merges only the requested
   suite into the existing trust record. It rejects authority changes,
   generation rollback, same-generation key collisions, unrequested suites and
   malformed key lengths before starting the normal Q-only handshake.

Replay entries and completed responses use the same Apple bounds: 300-second
TTL, 10 requests per requester per 60 seconds, and 10,000 retained request
entries. Bootstrap messages are rejected on established TCP and WebRTC
application channels. Diagnostic failures contain stable reason codes but are
never treated as trust-bearing evidence.

SKR-1 cannot enroll an unknown peer. A peer must first have an approved
protocol-identity pin through the existing pairing/trust workflow; enabling the
Q-only beta does not silently fall back to a classic first connection. This is
the same trust boundary as Apple and avoids the bootstrap deadlock without
creating a second Ubuntu-only protocol.

## Security and persistence boundary

The library SHA-256 check defends the concrete native-loading boundary: it
detects an incorrect, accidentally corrupted, or substituted release binary.
The file must be a regular, non-symlink, single-link file owned by root or the
current user and not writable by group or world. The loader hashes the opened
inode and loads that same descriptor through `/proc/self/fd` so a path rename
cannot switch the verified object. This does not claim protection from a
hostile root process, injected code, or a fully compromised same-user process.

The production policy record is embedded byte-for-byte. Its ML-DSA-65
verification key has an independently compiled SHA-256 pin; the exact policy
bytes use the ABI's SHA3-256 policy identity (the shared record retains its
historical `policy_digest_sha256_hex` field name). Trusted state is an
append-only, 64-transition chain under a mode-0700 user directory, with
mode-0600 regular files, no symlinks or hard links, a shared persistence lock,
atomic publication, monotonic policy version checks, and cycle detection.

Long-lived Q-Periapt KEM private material follows the existing Ubuntu identity
store and its mode-0600 atomic persistence contract. It is not silently moved
to a parallel keystore. A same-account compromise remains able to access that
store; changing this boundary requires a coordinated migration of all Ubuntu
identity keys rather than a Q-only compatibility layer.

## Recorded ARM64 validation on 2026-09-09

The original installer fetched the anonymous public R4 distribution. The
installed library SHA-256 was
`ec055a355b1b30d09fd819b90d691a3549c9780f300a2bdb01d438b67a5667ee`.
The native process executed the existing production loader, authenticated policy
admission and KEM probe with the exact selected path:

~~~sh
SB_ENABLE_QPERIAPT=1 SKYBRIDGE_QPERIAPT_LIBRARY=/usr/local/lib/skybridge-compass/qperiapt/libq_periapt_ffi.so.2 cargo run -p skybridge-core --example qperiapt_runtime_probe --locked --offline
~~~

The original full workspace format, Clippy and test gates then passed with zero
errors or warnings: 820 tests, zero failures, ignored or filtered cases. This
includes the App decoder ownership repair: cached FFmpeg scaling state remains
on its native worker thread, while the async router retains bounded queues,
current viewing authorization, shutdown cancellation and the existing liveness
deadline. No unsafe Send implementation or cache removal was used.

Native probe evidence:
`/Users/bill/Desktop/pqt_hybrid_suite/target/release-015-readiness-20260908-oy1hpz2z/evidence/ubuntu-r4-native-host-target-3up9_bfd/runtime-probe.result.json`.
Full workspace evidence:
`/Users/bill/Desktop/pqt_hybrid_suite/target/release-015-readiness-20260908-oy1hpz2z/evidence/ubuntu-r4-native-workspace-2hktdxsm/quality-result.json`.

This establishes ARM64 native loading and local runtime behavior. It does not
establish a graphical App session, x86-64 runtime execution or physical peer
interoperability. Historical image-build man-page warnings and their separate
Dockerfile repair retain their own validation records.

## Evidence boundary and coordinated Apple change

Source tests cover the Apple MessageA golden digest, capability-member identity,
wire sizes, strict platform parsing, settings, pairing admission, one-suite
policy, production-root bytes, trusted-state behavior, the Apple/Android SKR-1
canonical hashes, real ML-DSA response verification, tamper/rollback rejection,
atomic KEM-key merging, the actual TCP bootstrap responder, and expiry
semantics: expiry restores the previously paired key while retaining the
highest generation for rollback protection. These controls do not prove a
native Ubuntu process loaded the `.so`, completed a physical cross-device
handshake, or transferred application data.

The Apple peer-admission policy inspected on the reference date accepts macOS
26+, iOS 26+, and Android 16 / API 36+, but does not yet admit Ubuntu. Ubuntu
therefore cannot truthfully claim two-way Q-Periapt interoperability until the
shared Apple policy is extended to exact Ubuntu 24.04+ metadata and both sides
pass captured physical-device tests. The Ubuntu implementation already emits
`Ubuntu <VERSION_ID>` and rejects ambiguous platform strings, so that change
can be coordinated without changing suite `0x0012` or introducing a fork.
