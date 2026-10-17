import Foundation

private struct DiscoveryVector: Encodable {
    let platform: String
    let service_type: String
    let instance_name: String
    let device_id: String
    let public_key_fingerprint: String
    let address: String
    let port: UInt16
    let txt_wire_hex: String
}

private struct DiscoveryContractFixture: Encodable {
    let schema_version = 1
    let source_revision: String
    let source_contract = "Sources/SkyBridgeProtocolCore/Discovery/BonjourInteropProtocolContract.swift"
    let vectors: [DiscoveryVector]
}

private enum ExportError: Error {
    case invalidSourceRevision
}

/// Compile together with the unchanged Apple contract source. The fixture
/// therefore exercises the shared publisher rather than a second TXT encoder.
@main
private enum ExportDiscoveryContract {
    static func main() throws {
        let arguments = CommandLine.arguments
        guard arguments.count == 2,
              arguments[1].utf8.count == 40,
              arguments[1].utf8.allSatisfy({ (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }) else {
            throw ExportError.invalidSourceRevision
        }
        typealias Contract = BonjourInteropProtocolContract
        let platforms: [(Contract.AdvertisementPlatform, String)] = [
            (.macOS, "Office Mac"),
            (.iOS, "iPhone"),
            (.iPadOS, "iPad"),
            (.android, "Android Phone"),
            (.windows, "Windows PC"),
            (.linux, "Ubuntu PC")
        ]
        let services: [(String, Contract.AdvertisementRole)] = [
            (Contract.controlServiceType, .control),
            (Contract.legacyQuicPrimaryServiceType, .control),
            (Contract.fileTransferServiceType, .dedicatedService),
            (Contract.remoteControlServiceType, .dedicatedService)
        ]
        var vectors: [DiscoveryVector] = []
        for (platformIndex, entry) in platforms.enumerated() {
            let (platform, name) = entry
            let deviceId = "12345678-1234-1234-1234-00000000000\(platformIndex)"
            let fingerprint = String(repeating: String(platformIndex), count: 64)
            for (serviceIndex, service) in services.enumerated() {
                let (serviceType, role) = service
                let wire = try Contract.canonicalAdvertisementWireData(
                    deviceId: deviceId,
                    pubKeyFingerprint: fingerprint,
                    platform: platform,
                    role: role
                )
                let decoded = try Contract.decodeAdvertisement(wire, role: role).discoveryProjection
                precondition(decoded.deviceId == deviceId && decoded.platform == platform)
                vectors.append(DiscoveryVector(
                    platform: platform.rawValue,
                    service_type: "\(serviceType).local.",
                    instance_name: name,
                    device_id: deviceId,
                    public_key_fingerprint: fingerprint,
                    address: "192.0.2.\(platformIndex + 10)",
                    port: UInt16(7_000 + platformIndex * 100 + serviceIndex),
                    txt_wire_hex: wire.map { String(format: "%02x", $0) }.joined()
                ))
            }
        }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let fixture = DiscoveryContractFixture(source_revision: arguments[1], vectors: vectors)
        let data = try encoder.encode(fixture)
        try FileHandle.standardOutput.write(contentsOf: data)
        try FileHandle.standardOutput.write(contentsOf: Data([0x0a]))
    }
}
