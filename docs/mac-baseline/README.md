# SkyBridge Mac Baseline

This directory retains the explicitly dated Ubuntu compatibility baseline. Its snapshots are historical inputs, not a continuously refreshed view of Mac mainline.

## Baseline metadata

- Baseline platform: SkyBridge Mac mainline (latest available at sync time)
- Ubuntu sync date: 2026-03-04
- Purpose: lock Ubuntu↔Mac wire compatibility and UI behavior parity in one delivery track

## Layout

- `protocol-samples/`: normalized protocol payload samples used for Ubuntu↔Mac wire-compat checks.
- `ui-baseline/`: UI capture checklist and visual parity notes used by screenshot diff gates.
- `swift-to-gtk-parity-map.md`: source-level mapping from mac SwiftUI/AppKit references to Ubuntu GTK builders.
- `mac-ui-standard.md`: Ubuntu visual standard derived from the mac shell, typography, surfaces, and rows.
- `behavior-checklist.md`: end-to-end behavior matrix for discovery, handshake, transfer, and remote desktop.

## Baseline update policy

1. Refresh whenever Mac mainline protocol/UI changes.
2. Record update date and source commit/release tag.
3. Keep previous snapshots in Git history; do not overwrite evidence without changelog entries.
4. If Mac introduces new aliases/fields, add them to protocol samples and update parser compatibility tests.

## Verification usage

- Protocol compatibility tests load payloads from `protocol-samples/`.
- UI parity checks compare fixed-size screenshots against the checklist in `ui-baseline/`.
- Quality issue closure state is tracked in `/docs/quality-issue-ledger.md`.

## Current contract entrypoints and retired plans

Current source and accepted contracts take precedence over the March baseline. Use [discovery](discovery-contract.md), [Q-Periapt ABI2](qperiapt-abi2-contract.md), [behavior acceptance](behavior-checklist.md), and the [quality issue ledger](../quality-issue-ledger.md). The common account lifecycle is owned by the Apple checkout's [contract](<../../../SkyBridge Compass Pro release/Docs/account-device-lifecycle.md>).

The January discovery, PQC handshake and WebRTC transport plans have been retired after preserving their originals in the cleanup recovery package. Their lasting requirements are retained here:

- Discovery metadata is an identity hint; pairing and authenticated identity establish trust. Key material and fingerprints follow the current protocol contract.
- Suite and provider selection follow the accepted policy and ABI2 contract; a timeout, missing trusted key, or parser failure cannot silently select a weaker protocol. Old pqcrypto/bincode code examples and suite tables do not define the present wire.
- ICE/DataChannel transport readiness, authenticated handshake, application authorization, received bytes/hash and actual remote control are separate acceptance gates. A blanket claim that Apple is connected does not prove Linux interoperability.
- Existing transport adapters carry the shared messages and encrypted session behavior. The former libdatachannel/QUIC proposals do not replace the configured Rust WebRTC implementation.
- Host builds and fixture tests do not prove native Linux permissions, discovery, presentation, input or real-device interoperability. Preserve raw captures and unresolved gates until those checks actually pass.
