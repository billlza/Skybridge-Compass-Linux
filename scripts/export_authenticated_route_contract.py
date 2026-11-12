#!/usr/bin/env python3
"""Compile Apple's unchanged Codable route payload and record a public fixture."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apple-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    relative = "Sources/SkyBridgeCore/P2P/AppMessage.swift"
    source = args.apple_root / relative
    original = source.read_bytes()
    text = original.decode()
    start = text.index("    public struct AuthenticatedRouteBindingPayload:")
    end = text.index("\n    private enum CodingKeys:", start)
    declaration = text[start:end]
    main = '''
import Foundation
DECLARATION
let payload = AuthenticatedRouteBindingPayload(
 kind: "fileTransfer", serviceType: "_skybridge-xfer._tcp",
 instanceName: "Fixture Mac._skybridge-xfer._tcp.local", hostName: "fixture-mac.local",
 port: 44445, endpointProvenance: "resolved-dns-sd-endpoint",
 localDeviceId: "remote-device", remoteDeviceId: "local-device",
 routeAuthorityProtocolPublicKeyFingerprint: String(repeating: "a", count: 64),
 remoteProtocolPublicKeyFingerprint: String(repeating: "b", count: 64),
 sessionHashHex: "0102030405060708", transcriptPrefixHex: "1112131415161718",
 sentAt: Date(timeIntervalSinceReferenceDate: 800000000),
 expiresAt: Date(timeIntervalSinceReferenceDate: 800000120),
 nonce: Data(0..<16))
let encoder = JSONEncoder()
encoder.outputFormatting = [.sortedKeys]
FileHandle.standardOutput.write(try encoder.encode(["authenticatedRouteBinding": payload]))
'''.replace("DECLARATION", declaration)
    with tempfile.TemporaryDirectory(prefix="skybridge-route-wire-") as temporary:
        script = Path(temporary) / "main.swift"
        script.write_text(main)
        encoded = subprocess.check_output(["swift", str(script)], timeout=60)
    if original != source.read_bytes():
        raise RuntimeError("Apple source changed during fixture generation")
    fixture = {
        "source": relative + "::AuthenticatedRouteBindingPayload",
        "source_sha256": hashlib.sha256(original).hexdigest(),
        "payload_declaration_sha256": hashlib.sha256(declaration.encode()).hexdigest(),
        "provenance": "Production Codable payload compiled unchanged; dictionary key is the production AppMessage encode tag.",
        "wire": json.loads(encoded),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(fixture, indent=2) + "\n")


if __name__ == "__main__":
    main()
