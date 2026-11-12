#!/usr/bin/env python3
"""Check that the retained ksni source matches the recorded upstream snapshot."""
import hashlib
import json
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1] / "vendor" / "ksni"
    provenance = json.loads((root / "UPSTREAM.json").read_text())
    for name, expected in provenance["files"].items():
        path = root / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"missing or nonregular upstream file: {name}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f"upstream source changed: {name}")
    print(f"Verified {len(provenance['files'])} upstream files at {provenance['revision']}")


if __name__ == "__main__":
    main()
