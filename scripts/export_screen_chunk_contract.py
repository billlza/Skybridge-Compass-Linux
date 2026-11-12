#!/usr/bin/env python3
"""Compile verbatim Apple SBC2 encoder methods with a minimal transport-free shell."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def method(source: str, marker: str) -> str:
    start = source.index(marker)
    opening = source.index("{", start)
    depth = 1
    end = opening + 1
    while depth:
        if end >= len(source):
            raise ValueError("unterminated Swift encoder method")
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apple-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    relative = "Sources/SkyBridgeCore/RemoteConnection/WebRTC/WebRTCSession.swift"
    path = args.apple_root / relative
    original = path.read_bytes()
    source = original.decode()
    methods = [
        method(source, "public nonisolated static func encodeScreenChunkEnvelope("),
        method(source, "private nonisolated static func appendBigEndian<T:"),
    ]
    constants = [line.strip() for line in source.splitlines()
                 if line.strip().startswith("public nonisolated static let screenChunkHeaderByteCount =")]
    if len(constants) != 1:
        raise ValueError("ambiguous Apple header constant")
    extracted = "\n".join(constants + methods)
    program = "import Foundation\n@MainActor enum SourceBoundEncoder {\n"
    program += "enum WebRTCError: Error { case framedPayloadTooLarge(Int) }\n" + extracted + "\n}\n"
    program += r'''
func hex(_ value: Data) -> String { value.map { String(format: "%02x", $0) }.joined() }
let payload = Data("Swift source-bound screen payload".utf8)
let offsets = [0, 9, 23, payload.count]
var chunks: [String] = []
for index in 0..<3 {
    chunks.append(hex(try SourceBoundEncoder.encodeScreenChunkEnvelope(
        frameId: 0x0102030405060708, chunkIndex: index, chunkCount: 3,
        totalBytes: payload.count, chunkOffset: offsets[index],
        payload: payload.subdata(in: offsets[index]..<offsets[index+1]))))
}
let binary = Data([0, 255, 83, 66, 67, 50, 128])
let single = try SourceBoundEncoder.encodeScreenChunkEnvelope(
    frameId: UInt64.max, chunkIndex: 0, chunkCount: 1,
    totalBytes: binary.count, chunkOffset: 0, payload: binary)
let cases: [[String: Any]] = [
    ["name": "nonuniform-three-chunk-frame", "payload_hex": hex(payload), "chunks_hex": chunks],
    ["name": "single-binary-frame", "payload_hex": hex(binary), "chunks_hex": [hex(single)]]
]
let result = try JSONSerialization.data(withJSONObject: cases, options: [.sortedKeys])
FileHandle.standardOutput.write(result)
'''
    with tempfile.TemporaryDirectory(prefix="skybridge-screen-chunks-") as directory:
        directory = Path(directory)
        swift = directory / "main.swift"
        swift.write_text(program)
        executable = directory / "export"
        subprocess.run(["swiftc", "-warnings-as-errors", str(swift), "-o", str(executable)], check=True)
        cases = json.loads(subprocess.check_output([str(executable)], text=True))
    if path.read_bytes() != original:
        raise RuntimeError("Apple source changed during export")
    result = {
        "source": relative,
        "source_sha256": hashlib.sha256(original).hexdigest(),
        "methods_sha256": hashlib.sha256(extracted.encode()).hexdigest(),
        "method": "Verbatim static encoder methods and header constant, minimal enclosing enum/error type; no WebRTC transport execution",
        "swift": subprocess.check_output(["swift", "--version"], text=True).strip(),
        "frames": cases,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
