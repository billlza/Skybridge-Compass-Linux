# Ubuntu ↔ Mac Behavior Checklist

This checklist separates source controls from interoperability evidence. “Source-tested” means
the Ubuntu implementation has a local regression test; it does not mean an Apple peer, deployed
service, desktop integration, or physical device has passed the scenario.

| Area | Scenario | Expected | Status |
|---|---|---|---|
| Discovery | Canonical TCP, QUIC, transfer and remote service families | One device row; transport-specific SRV ports; scoped IPv6; precise withdrawal updates | Source-tested against 24 compiled Apple vectors; physical four-platform evidence open |
| Discovery | Alias TXT keys (`device_id`, `fn`, `os`) | Parsed into canonical fields | Source-tested; cross-device evidence open |
| Discovery | Self identity, same-name peers, concurrent refresh and cancellation | Stable identity filters self; names do not hide remote peers; no ghost routes | Source-tested; Ubuntu runtime evidence open |
| Discovery | Raw duplicate/malformed TXT rejection | No normalization bypass of strict v2 input validation | Open upstream API boundary: mdns-sd normalizes raw records before the application sees them |
| Handshake | PQC/hybrid suite negotiation | Same suite selected or an explicitly permitted policy result | Source-tested; frozen Apple/Ubuntu vectors and device evidence open |
| Handshake | Identity key decode compatibility | Strictly parse the admitted wire encoding | Source-tested; cross-language vectors open |
| Handshake | Wire strictness for key shares | Reject invalid or misordered key-share material | Source-tested; cross-language vectors open |
| Handshake | Signature verification | Verify the algorithm and authority bound to the admitted wire transaction | Source-tested; Apple PIB-1 v3 migration remains cross-repository work |
| Handshake | Classic-suite cooldown | Reject an immediate retry when the configured policy requires cooldown | Source-tested; deployment policy evidence open |
| Handshake | Q-Periapt ABI2 PolicyBound | Exact `0x0012` policy identity and MessageA context; one suite; no fallback | Ubuntu source-tested; native Linux and physical-device evidence open; Apple peer policy does not yet admit Ubuntu |
| Handshake | Q-Periapt pre-handshake KEM bootstrap | Apple SKR-1 on the existing TCP endpoint; pinned requester/target authorities; signed request binding; atomic key merge | Canonical vectors, real signature/tamper tests and TCP endpoint integration source-tested; physical Apple/Ubuntu bootstrap open |
| Transfer | Small inbound file (<1 MB) | Atomically land exact authenticated bytes and verify the declared hash | Ubuntu source path present; physical Mac transfer evidence open |
| Transfer | Large file + resume | Resume from an agreed missing-chunk state and verify the final bytes | Gap: resume/missing-chunk contract and full outbound parity are incomplete |
| Remote Desktop | Connect + first frame | An approved session renders a non-zero decoded frame | Ubuntu source path present; physical first-frame evidence open |
| Remote Desktop | Apple remote transport | Use a mutually implemented authenticated protocol with exact session/authority ownership | Gap: Apple SBQ/2 and stream-configuration parity remain cross-repository work; no automatic VNC fallback |
| Remote Desktop | RDP | Negotiate and own an authenticated RDP session | Gap: RDP is not implemented or advertised |
| Remote Input | Pointer input | Apply an approved pointer event to the intended desktop session | Ubuntu source path present; observable physical-device effect open |
| Remote Input | Canonical keyboard control | Negotiate and apply the shared versioned keyboard mapping | Gap: not advertised until the canonical mapping is implemented |
| Remote Input | Clipboard | Negotiate approved portal-native clipboard read/write with ACK/error | Gap: not advertised; unsupported authenticated messages are rejected |
| Recovery | Peer disconnect during active stream | Session transitions to disconnected and owned resources are cleaned up | Source-tested; OS kill/power-loss and desktop soak evidence open |
