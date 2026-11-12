#!/usr/bin/env python3
"""Verify upstream sources and the explicitly recorded local test-only patch."""
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


def main() -> None:
    root = Path(__file__).resolve().parents[1] / "vendor" / "ksni"
    provenance = json.loads((root / "UPSTREAM.json").read_text())
    changes = provenance.get("local_changes", {})
    patch = root / "test-helpers.patch"
    if hashlib.sha256(patch.read_bytes()).hexdigest() != provenance["local_patch_sha256"]:
        raise ValueError("local vendor patch changed")
    for name, expected in provenance["files"].items():
        expected = changes.get(name, {}).get("sha256", expected)
        path = root / name
        if not path.is_file() or path.is_symlink():
            raise ValueError(f"missing or nonregular upstream file: {name}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f"upstream source changed: {name}")
    # The local files must reverse to the recorded upstream bytes, not merely
    # match two independent hashes with an unverified provenance claim.
    with tempfile.TemporaryDirectory(prefix="ksni-provenance-") as directory:
        temporary = Path(directory)
        for name in changes:
            destination = temporary / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, destination)
        subprocess.run(
            ["patch", "--reverse", "--batch", "--fuzz=0", "-p1", "-d", directory,
             "-i", str(patch.resolve())],
            check=True, capture_output=True,
        )
        for name in changes:
            if hashlib.sha256((temporary / name).read_bytes()).hexdigest() != provenance["files"][name]:
                raise ValueError(f"local patch does not recover upstream source: {name}")
    print(f"Verified {len(provenance['files'])} files at {provenance['revision']}, including {len(changes)} documented test-only changes")


if __name__ == "__main__":
    main()
