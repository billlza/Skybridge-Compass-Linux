#!/usr/bin/env python3
"""Build the two private desktop decoders from locked sources, including an offline rebuild kit."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
from urllib.parse import urlsplit
from urllib.request import urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "native/audio"
LOCK = json.loads((NATIVE / "source-lock.json").read_bytes())
LIMIT = 64 * 1024 * 1024


def sha(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def check(path, digest):
    if path.is_symlink() or not path.is_file() or sha(path) != digest:
        raise ValueError(f"Invalid source or output digest for {path.name}")


def run(*command, directory, seconds=240, capture=False):
    return subprocess.run(
        command, check=True, cwd=directory, timeout=seconds, text=True,
        stdout=subprocess.PIPE if capture else None,
    ).stdout


def download(work, inputs, url, digest):
    name = Path(urlsplit(url).path).name
    destination = work / name
    if inputs:
        check(inputs / name, digest)
        shutil.copyfile(inputs / name, destination)
    else:
        with urlopen(url, timeout=60) as src, destination.open("xb") as out:
            total = 0
            while block := src.read(1024 * 1024):
                total += len(block)
                if total > LIMIT:
                    raise ValueError("Audio source exceeds maximum download size")
                out.write(block)
    check(destination, digest)
    return destination


def extract(work, archive, prefix):
    with tarfile.open(archive, mode="r:xz") as source:
        seen = set()
        total = 0
        for item in source:
            parts = Path(item.name).parts
            total += item.size
            if (not parts or parts[0] != prefix or ".." in parts or parts in seen
                    or len(seen) >= 20000 or not (item.isdir() or item.isfile())
                    or item.size > 20_000_000 or total > 384 * 1024 * 1024
                    or item.mode & 0o7000):
                raise ValueError("Unexpected entry in audio source archive")
            seen.add(parts)
        source.extractall(work, filter="data")
    return work / prefix


def apply(source, patch):
    path = NATIVE / patch["path"]
    check(path, patch["sha256"])
    for item in patch["files"]:
        check(source / item["path"], item["originalSha256"])
    run("patch", "--batch", "--fuzz=0", "-p1", "-i", path, directory=source)
    for item in patch["files"]:
        check(source / item["path"], item["patchedSha256"])


def build_flac(work, archive):
    lock = LOCK["flac"]
    source = extract(work, archive, "flac-" + lock["version"])
    check(source / "COPYING.Xiph", LOCK["files"]["COPYING.Xiph"])
    apply(source, lock["patch"])
    build = work / "flac-objects"
    run("cmake", "-S", source, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
        "-DBUILD_SHARED_LIBS=OFF", "-DBUILD_CXXLIBS=OFF", "-DBUILD_PROGRAMS=OFF",
        "-DBUILD_DOCS=OFF", "-DBUILD_EXAMPLES=OFF", "-DINSTALL_MANPAGES=OFF",
        "-DBUILD_TESTING=ON", "-DWITH_OGG=OFF", "-DENABLE_WERROR=ON",
        "-DWITH_FORTIFY_SOURCE=ON", "-DWITH_STACK_PROTECTOR=ON",
        "-DCMAKE_POSITION_INDEPENDENT_CODE=ON", directory=work)
    run("cmake", "--build", build, "--target", "test_libFLAC", "--parallel", "3",
        directory=work, seconds=600)
    test, = (file for file in build.rglob("test_libFLAC") if file.is_file())
    run(test, directory=build, seconds=180)
    lib, = build.rglob("libFLAC.a")
    return source / "include", [lib]


def build_alac(work, archive, signature, key):
    lock = LOCK["alac"]
    home = work / "gpg"
    home.mkdir(mode=0o700)
    keyring = home / "trusted.gpg"
    run("gpg", "--no-options", "--homedir", home, "--batch", "--dearmor",
        "--output", keyring, key, directory=work)
    status = run("gpgv", "--homedir", home, "--keyring", keyring, "--status-fd", "1",
                 signature, archive, directory=work, capture=True)
    if re.findall(r"^\[GNUPG:\] VALIDSIG ([A-F0-9]+) ", status, re.M) != [lock["signingKeyFingerprint"]]:
        raise ValueError("FFmpeg archive signature does not match the pinned signer")
    source = extract(work, archive, "ffmpeg-" + lock["version"])
    for name, digest in lock["licenses"].items():
        check(source / name, digest)
    apply(source, lock["buildPatch"])
    apply(source, lock["patch"])
    objects = work / "alac-objects"
    objects.mkdir()
    install = work / "alac-provider"
    run("sh", source / "configure", f"--prefix={install}", "--cc=clang", "--host-cc=clang",
        "--disable-everything", "--disable-autodetect", "--disable-programs", "--disable-doc",
        "--disable-avformat", "--disable-avdevice", "--disable-avfilter", "--disable-swscale",
        "--disable-swresample", "--disable-network", "--disable-gpl", "--disable-nonfree",
        "--disable-version3", "--enable-decoder=alac", "--enable-static", "--disable-shared",
        "--disable-asm", "--enable-pic", "--disable-debug", "--optflags=-O2",
        "--host-cflags=-Werror", "--host-ldflags=-Wl,--fatal-warnings",
        f"--extra-cflags=-Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -ffile-prefix-map={work}=skybridge-audio",
        "--extra-ldflags=-Wl,--fatal-warnings", directory=objects, seconds=360)
    config = (objects / "config.h").read_text() + (objects / "config_components.h").read_text()
    components = re.findall(r"^#define (CONFIG_\w+_(?:DECODER|ENCODER|DEMUXER|MUXER|PROTOCOL|FILTER|PARSER|BSF|INDEV|OUTDEV|HWACCEL)) 1$", config, re.M)
    if components != ["CONFIG_ALAC_DECODER"]:
        raise ValueError("Unqualified FFmpeg components")
    for name in ["NETWORK", "GPL", "NONFREE", "VERSION3", "AVFORMAT", "AVDEVICE", "AVFILTER", "SWRESAMPLE", "SWSCALE"]:
        if not re.search(rf"^#define CONFIG_{name} 0$", config, re.M):
            raise ValueError(f"Unconfirmed disabled FFmpeg component {name}")
    run("make", "-j3", directory=objects, seconds=600)
    run("make", "-j1", "install", directory=objects)
    libraries = sorted((install / "lib").glob("*.a"))
    if [x.name for x in libraries] != ["libavcodec.a", "libavutil.a"]:
        raise ValueError("Unexpected FFmpeg output")
    check(install / "include/libavcodec/avcodec.h", sha(source / "libavcodec/avcodec.h"))
    return install / "include", libraries


def link(work, name, include, libraries):
    prefix = "sb" + name + "_"
    suffixes = ["decoder_create", "decoder_destroy", "linked_version", "bridge_abi_version",
                "source_description_size", "result_size"]
    if name == "alac":
        suffixes += ["decoder_decode", "decoder_finish", "provider_contract_version", "control_size"]
    else:
        suffixes += ["decoder_next", "read_access_size"]
    symbols = sorted(prefix + suffix for suffix in suffixes)
    script = work / (name + ".map")
    script.write_text("{ global: " + "; ".join(symbols) + "; local: *; };\n")
    lib = work / f"libskybridge_{name}.so"
    run("clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fstack-protector-strong",
        "-fPIC", "-D_FORTIFY_SOURCE=2", "-DFLAC__NO_DLL", "-I", NATIVE / "include", "-I", include,
        "-shared", "-Wl,--no-undefined,--fatal-warnings,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--exclude-libs,ALL", f"-Wl,--version-script={script}", f"-Wl,-soname,{lib.name}",
        NATIVE / f"SkyBridge{name.upper()}Decoder.c", NATIVE / f"SkyBridge{name.upper()}ABI.c",
        *libraries, "-lm", "-pthread", "-o", lib, directory=work)
    public = run("nm", "-D", "--defined-only", "--format=posix", lib, directory=work, capture=True)
    if sorted(line.split()[0] for line in public.splitlines()) != symbols:
        raise ValueError(f"Unexpected {name} ABI exports")
    dynamic = run("readelf", "-d", lib, directory=work, capture=True)
    needed = set(re.findall(r"\(NEEDED\).*\[([^\]]+)\]", dynamic))
    # The glibc runtime and TLS relocations can name their architecture's
    # dynamic loader directly. It is already the interpreter of this process.
    loader = {"aarch64": "ld-linux-aarch64.so.1", "x86_64": "ld-linux-x86-64.so.2"}[platform.machine()]
    if "libc.so.6" not in needed or needed - {"libc.so.6", "libm.so.6", "libgcc_s.so.1", loader}:
        raise ValueError(f"Unexpected {name} runtime dependencies {sorted(needed)}")
    return lib


def build(prefix, inputs):
    if platform.system() != "Linux" or platform.machine() not in ("aarch64", "x86_64"):
        raise ValueError("Build on the target Linux desktop architecture")
    for name, digest in LOCK["files"].items():
        check(NATIVE / name, digest)
    lib = prefix / "lib/skybridge-compass/audio"
    notices = prefix / "share/licenses/skybridge-compass/audio"
    if lib.exists() or notices.exists():
        raise FileExistsError("Use a fresh prefix for private audio components")
    with tempfile.TemporaryDirectory(prefix="skybridge-audio-") as temp:
        work = Path(temp)
        if any(c.isspace() for c in temp):
            raise ValueError("FFmpeg requires a build directory without spaces")
        for key in ("CFLAGS", "CPPFLAGS", "LDFLAGS", "CXXFLAGS", "CMAKE_PREFIX_PATH", "PKG_CONFIG_PATH",
                    "MAKEFLAGS", "CC", "CXX", "LD", "AR", "C_INCLUDE_PATH", "CPATH", "LIBRARY_PATH"):
            os.environ.pop(key, None)
        os.environ["LC_ALL"] = "C"
        lock = LOCK["alac"]
        sources = [download(work, inputs, lock[key], lock[key + "Sha256"])
                   for key in ("archive", "signature", "signingKey")]
        flac = download(work, inputs, LOCK["flac"]["url"], LOCK["flac"]["sha256"])
        libraries = [link(work, "flac", *build_flac(work, flac)),
                     link(work, "alac", *build_alac(work, *sources))]
        lib.mkdir(parents=True)
        notices.mkdir(parents=True)
        for file in libraries:
            shutil.copyfile(file, lib / file.name)
            print(file.name, sha(file))
        for name in ("COPYING.Xiph", "COPYING.LGPLv2.1", "LICENSE.SkyBridge", "LICENSE.md", "source-lock.json"):
            shutil.copyfile(NATIVE / name, notices / name)
        with zipfile.ZipFile(notices / "sources.zip", "x") as bundle:
            for item in [*sources, flac]:
                bundle.write(item, "inputs/" + item.name)
            for name in [*LOCK["files"], "source-lock.json", "README.md"]:
                bundle.write(NATIVE / name, "native/audio/" + name)
            bundle.write(Path(__file__), "scripts/build_audio_decoders.py")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, required=True)
    parser.add_argument("--inputs", type=Path, default=os.environ.get("SKYBRIDGE_AUDIO_SOURCE_DIR"))
    args = parser.parse_args()
    build(args.prefix.resolve(), args.inputs)
