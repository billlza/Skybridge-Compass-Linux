import Foundation
// Standalone exporter supplies only the error type referenced by the unmodified codec.
enum RemoteControlError: Error { case invalidMessageLength(Int) }
let cases: [(String, String, Data, UInt64?)] = [
    ("v1-h264-idr", "h264", Data([0, 0, 0, 1, 0x65, 0x88, 0x84]), nil),
    ("v2-bgra", "bgra", Data((0..<24).map(UInt8.init)), 42),
    ("v2-hevc-irap", "hevc", Data([0, 0, 0, 1, 0x26, 1, 2, 3]), UInt64.max),
    ("v1-jpeg", "jpeg", Data([0xff, 0xd8, 0xff, 0xd9]), nil)
]
var out: [[String: Any]] = []
for (name, format, bytes, sequence) in cases {
 let packet = RemoteDesktopScreenFrameWire.encode(width: 3, height: 2, imageData: bytes, timestamp: 1700000000.125, format: format, isSyncFrame: true, sequenceNumber: sequence)
 guard let decoded = RemoteDesktopScreenFrameWire.decodeIfPresent(packet) else { fatalError("codec rejected its packet") }
 var row: [String: Any] = ["name": name, "hex": packet.map { String(format: "%02x", $0) }.joined(), "width": decoded.width, "height": decoded.height, "timestamp": decoded.timestamp, "format": decoded.format!, "is_sync_frame": decoded.isSyncFrame!, "payload_hex": bytes.map { String(format: "%02x", $0) }.joined()]
 if let sequence { row["sequence_number"] = String(sequence) }
 out.append(row)
}
let data = try JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys])
print(String(data: data, encoding: .utf8)!)
