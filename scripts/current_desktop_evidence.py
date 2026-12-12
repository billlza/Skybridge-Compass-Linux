#!/usr/bin/env python3
"""Bind actual Durham product observations to the build inputs and signed Mac measurements."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile

from check_current_desktop import (
    ROOT,
    SCENES,
    VIEWPORTS,
    compare,
    scale_errors,
    digest,
    read,
    require,
)

REFERENCE = ROOT / "docs/current-desktop/mac-reference.json"
RECEIPT = ROOT / "docs/current-desktop/durham.json"
SHA256 = re.compile(r"[0-9a-f]{64}")


def input_names(revision=None):
    args = (
        ["git", "ls-tree", "-rz", "--name-only", revision]
        if revision
        else ["git", "ls-files", "-z"]
    )
    names = subprocess.check_output(args, cwd=ROOT).decode().rstrip("\0").split("\0")
    explicit = {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "scripts/package_linux.sh",
        "scripts/build_audio_decoders.py",
        "scripts/install_qperiapt_runtime.sh",
    }
    return sorted(
        n
        for n in names
        if n in explicit
        or n.startswith(("packaging/", "native/audio/", "vendor/", ".cargo/"))
        or (
            n.split("/")[0] in {"skybridge-app", "skybridge-core", "skybridge-ui"}
            and n.split("/")[1] not in {"tests", "examples", "benches"}
        )
    )


def inputs_digest(names, load):
    aggregate = hashlib.sha256()
    for name in names:
        value = hashlib.sha256(load(name)).digest()
        aggregate.update(name.encode() + b"\0" + value)
    return aggregate.hexdigest()


def check(doc, current_digest):
    require(
        doc["schema"] == 1 and doc["platform"] == "Durham NCC x86_64",
        "Unknown product capture",
    )
    require(
        doc["sourceInputsSha256"] == current_digest,
        "Durham package evidence belongs to other build inputs",
    )
    require(
        doc["macReferenceSha256"] == digest(REFERENCE),
        "Durham capture refers to another Mac reference",
    )
    require(
        all(
            isinstance(doc[k], str) and SHA256.fullmatch(doc[k])
            for k in ("archiveSha256", "executableSha256", "sourceArchiveSha256")
        ),
        "Invalid package provenance",
    )
    require(
        doc["buildJob"].isdigit() and doc["displayJob"].isdigit(),
        "Missing campus job provenance",
    )
    ref = read(REFERENCE)
    expected = {f"{s}-{w}" for s in SCENES for w, _ in VIEWPORTS}
    obs = doc["measurements"]
    require(set(obs) == expected, "Incomplete Durham capture")
    for scene in SCENES:
        require(
            not scale_errors(obs[scene + "-1280"], obs[scene + "-1024"]),
            f"{scene}: unequal component scaling in Durham captures",
        )
        for width, _ in VIEWPORTS:
            k = f"{scene}-{width}"
            frame = obs[k]
            require(
                isinstance(frame["font"], str)
                and frame["font"].strip()
                and SHA256.fullmatch(frame["imageSha256"]),
                f"{k}: missing screenshot or desktop font",
            )
            errors = compare(scene, frame, ref["scenes"][scene])
            require(not errors, f"{k}: measured controls differ from the Mac: {errors}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(required=True, dest="op")
    sub.add_parser("verify")
    new = sub.add_parser(
        "record",
        help="Record operator-observed data after checking the original campus source archive",
    )
    for name in ["report", "source-archive", "output"]:
        new.add_argument("--" + name, required=True, type=Path)
    for name in [
        "tested-tree",
        "build-job",
        "display-job",
        "executable-sha256",
        "archive-sha256",
    ]:
        new.add_argument("--" + name, required=True)
    args = p.parse_args()
    names = input_names()
    current = inputs_digest(names, lambda n: (ROOT / n).read_bytes())
    if args.op == "verify":
        check(read(RECEIPT), current)
        print("Verified 30 source-bound authenticated Durham product captures")
        return
    require(re.fullmatch("[0-9a-f]{40}", args.tested_tree), "Incorrect git tree")
    require(
        names == input_names(args.tested_tree),
        "Candidate and campus build inventories differ",
    )
    with tarfile.open(args.source_archive, "r:gz") as archive:

        def load(name):
            entry = archive.getmember(name)
            require(entry.isfile(), f"Unexpected archived file type for {name}")
            return archive.extractfile(entry).read()

        actual = inputs_digest(names, load)
    require(
        actual == current, "Campus source archive differs from current product sources"
    )
    report = read(args.report)
    require(not report["failures"], "A Durham scene failed")
    doc = dict(
        schema=1,
        platform="Durham NCC x86_64",
        sourceInputsSha256=actual,
        sourceArchiveSha256=digest(args.source_archive),
        macReferenceSha256=digest(REFERENCE),
        buildJob=args.build_job,
        displayJob=args.display_job,
        archiveSha256=args.archive_sha256,
        executableSha256=args.executable_sha256,
        measurements=report["measurements"],
    )
    check(doc, current)
    args.output.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
