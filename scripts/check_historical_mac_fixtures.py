#!/usr/bin/env python3
"""Render the archived scenarios with SwiftUI and compare them to the frozen Mac PNGs."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from capture_ui_baseline import load_manifest


MAC_REVISION = "6576e954a5bb7b9c42a367ba43f086d383e5f495"
SOURCE = Path("Sources/MacUIBaselineCapture/main.swift")
SOURCE_SHA256 = "5d1fdd843a2385fcbf8ffc2087ba5d3531573773956e5f58f7350ad03d9a2157"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mac-checkout", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory outside the frozen references")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("SwiftUI capture requires a Mac")
    docs = Path(__file__).resolve().parents[1] / "docs/mac-baseline/ui-baseline"
    manifest = docs / "capture-manifest.json"
    patch = docs / "historical-mac-scenes.patch"
    out = args.out.resolve()
    if out == docs or docs in out.parents:
        parser.error("choose an output directory outside the baseline archive")
    original = subprocess.check_output(["git", "-C", args.mac_checkout, "show", f"{MAC_REVISION}:{SOURCE}"])
    if hashlib.sha256(original).hexdigest() != SOURCE_SHA256:
        raise ValueError("unexpected Mac producer source")
    out.mkdir(parents=True)
    logical = out / "logical"
    logical.mkdir()
    with TemporaryDirectory(prefix="skybridge-mac-scene-control-") as temporary:
        root = Path(temporary)
        src = root / SOURCE
        src.parent.mkdir(parents=True)
        src.write_bytes(original)
        subprocess.run(["git", "apply", patch], cwd=root, check=True)
        provenance = {
            "baseRevision": MAC_REVISION,
            "baseSourceSHA256": SOURCE_SHA256,
            "scenePatchSHA256": hashlib.sha256(patch.read_bytes()).hexdigest(),
            "renderedSourceSHA256": hashlib.sha256(src.read_bytes()).hexdigest(),
        }
        (out / "producer.json").write_text(json.dumps(provenance, indent=2) + "\n")
        exe = root / "render"
        subprocess.run(["xcrun", "swiftc", "-parse-as-library", "-O", src, "-o", exe], check=True)
        subprocess.run([exe, "--manifest", manifest, "--out-dir", out / "backing"], check=True)
    for scene in load_manifest(manifest):
        image = scene["id"] + ".png"
        subprocess.run(["sips", "-z", "800", "1200", out / "backing" / image, "--out", logical / image], check=True)
    return subprocess.run([
        sys.executable, docs / "compare_screenshots.py", "--manifest", manifest,
        "--ubuntu-dir", logical, "--mac-dir", docs / "screenshots/mac", "--out-dir", out / "comparison",
    ]).returncode


if __name__ == "__main__":
    raise SystemExit(main())
