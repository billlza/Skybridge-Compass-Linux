#!/usr/bin/env python3
"""Build a second, process-local Ubuntu runtime around the tested release."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def dependencies(program):
    # Only run ldd on the release we just built. Copy only distro-owned files.
    output = subprocess.check_output(
        ["ldd", str(program)], text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    )
    for line in output.splitlines():
        parts = line.split()
        if not parts or parts[0].startswith("linux-vdso."):
            continue
        if parts[0].startswith("/"):
            name, path = "loader", parts[0]
        elif len(parts) >= 3 and parts[1] == "=>" and parts[2].startswith("/"):
            name, path = parts[0], parts[2]
        else:
            raise ValueError(f"Unresolved runtime dependency {line}")
        if not re.fullmatch(r"[A-Za-z0-9_+.-]+", name) or name in {".", ".."}:
            raise ValueError("Invalid runtime library name")
        source = Path(path).resolve(strict=True)
        if not source.is_relative_to("/usr/lib") or not source.is_file():
            raise ValueError(f"Unexpected library location {source}")
        yield name, source


def build(product, output):
    subprocess.run(["sha256sum", "--quiet", "--check", "SHA256SUMS"], cwd=product, check=True)
    files = dict(dependencies(product / "bin/skybridge-compass"))
    if not {"loader", "libc.so.6", "libgtk-4.so.1", "libadwaita-1.so.0"} <= files.keys():
        raise ValueError("Missing desktop runtime")
    # Since glibc 2.34 the loader can start the client without listing these
    # former dependencies in ldd. Older desktop modules still load them by
    # SONAME. Their private glibc interfaces must match this exact libc.
    libc_dir = files["libc.so.6"].parent
    compatibility = (
        "libpthread.so.0", "libdl.so.2", "librt.so.1", "libutil.so.1",
        "libanl.so.1", "libresolv.so.2",
    )
    for soname in compatibility:
        library = (libc_dir / soname).resolve(strict=True)
        if library.parent != libc_dir or files.get(soname, library) != library:
            raise ValueError(f"Mixed glibc runtime for {soname}")
        files[soname] = library
    owners = {}
    wanted = {str(path) for path in files.values()}
    for manifest in Path("/var/lib/dpkg/info").glob("*.list"):
        for entry in manifest.read_text(errors="surrogateescape").splitlines():
            candidate = "/usr" + entry if entry.startswith("/lib/") else entry
            if candidate in wanted:
                owners[candidate] = manifest.stem
    libc_owner = owners[str(files["libc.so.6"])]
    if any(owners[str(files[name])] != libc_owner for name in ("loader", *compatibility)):
        raise ValueError("The loader and libc compatibility libraries must have one package owner")
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        bundle = Path(work) / product.name
        shutil.copytree(product, bundle)
        runtime = bundle / "runtime"
        runtime.mkdir()
        packages = set()
        for name, source in sorted(files.items()):
            package = owners[str(source)]
            packages.add(package)
            shutil.copyfile(source, runtime / name)
        (runtime / "loader").chmod(0o755)
        notices = bundle / "share/licenses/ubuntu"
        notices.mkdir(parents=True)
        for package in sorted(packages):
            name = package.split(":")[0]
            shutil.copyfile(Path("/usr/share/doc") / name / "copyright", notices / name)
        shutil.copytree("/usr/share/common-licenses", notices / "common-licenses")
        inventory = subprocess.check_output(
            ["dpkg-query", "-W", "-f=${binary:Package} ${Version} ${source:Package} ${source:Version}\\n", *sorted(packages)]
        )
        (notices / "packages.txt").write_bytes(inventory)
        with (bundle / "SHA256SUMS").open("w") as sums:
            for path in sorted(bundle.rglob("*")):
                if path.is_file() and path != bundle / "SHA256SUMS":
                    with path.open("rb") as stream:
                        digest = hashlib.file_digest(stream, "sha256").hexdigest()
                    sums.write(f"{digest}  {path.relative_to(bundle)}\n")
        subprocess.run(["sha256sum", "--quiet", "--check", "SHA256SUMS"], cwd=bundle, check=True)
        archive = Path(work) / "runtime.tar.gz"
        subprocess.run(
            ["tar", "--owner=0", "--group=0", "--numeric-owner", "-C", work, "-czf", archive, product.name],
            check=True,
        )
        os.link(archive, output)
        print(f"Packaged {len(files)} libraries from {len(packages)} Ubuntu packages")


if __name__ == "__main__":
    if sys.argv[1] == "--test-libraries":
        test_libs = Path(sys.argv[3])
        test_libs.mkdir()
        for soname, source in dependencies(Path(sys.argv[2]).resolve(strict=True)):
            if soname != "loader":
                shutil.copyfile(source, test_libs / soname)
    else:
        build(Path(sys.argv[1]).resolve(strict=True), Path(sys.argv[2]).absolute())
