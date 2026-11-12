#!/usr/bin/env python3
"""Compile the actual Apple codec and record its source-bound binary vectors."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apple-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    relative = "Sources/SkyBridgeCore/RemoteControl/RemoteDesktopScreenFrameWire.swift"
    source = args.apple_root / relative
    source_hash = hashlib.sha256(source.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="skybridge-screen-wire-") as temporary:
        directory = Path(temporary)
        shutil.copyfile(Path(__file__).with_suffix(".swift"), directory / "main.swift")
        executable = directory / "export"
        subprocess.run(["swiftc", str(source), str(directory / "main.swift"), "-o", str(executable)], check=True)
        frames = json.loads(subprocess.check_output([str(executable)], text=True))
    if source_hash != hashlib.sha256(source.read_bytes()).hexdigest():
        raise RuntimeError("Apple source changed during vector generation")
    result = {
        "source": relative,
        "source_sha256": source_hash,
        "swift": subprocess.check_output(["swift", "--version"], text=True).strip(),
        "frames": frames,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
