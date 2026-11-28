#!/usr/bin/env python3
"""Exercise the GTK binary directly. Its pixels must not depend on the expected image."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from PIL import Image, ImageChops


def capture(binary: Path, output: Path, reference: Path | None) -> Image.Image:
    env = {
        **os.environ,
        "GSK_RENDERER": "cairo",
        "GSETTINGS_BACKEND": "memory",
        "SKYBRIDGE_UI_CAPTURE_ID": "UI-CAP-001",
        "SKYBRIDGE_UI_CAPTURE_OUT": str(output),
        "SKYBRIDGE_UI_CAPTURE_REFERENCE_MODE": "render",
        "SKYBRIDGE_UI_CAPTURE_THEME": "light",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
    }
    env.pop("SKYBRIDGE_UI_CAPTURE_REFERENCE_DIR", None)
    if reference is not None:
        env["SKYBRIDGE_UI_CAPTURE_REFERENCE_DIR"] = str(reference)
    subprocess.run([binary], env=env, check=True, timeout=45)
    with Image.open(output) as image:
        return image.convert("RGBA")


def main() -> None:
    binary = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory(prefix="skybridge-ui-independence-") as tmp:
        root = Path(tmp)
        genuine = capture(binary, root / "first.png", None)
        reference = root / "comparison-input"
        reference.mkdir()
        Image.new("RGB", genuine.size, "#f000ad").save(reference / "UI-CAP-001.png")
        with_reference = capture(binary, root / "second.png", reference)
        if len(genuine.resize((60, 40)).getcolors(2400)) < 12:
            raise AssertionError("GTK capture did not contain a populated window")
        if genuine.size != with_reference.size:
            raise AssertionError("External reference image changed the window size")
        # Compare every channel, including alpha; RGBA getbbox alone ignores RGB
        # changes behind an unchanged alpha channel on some Pillow versions.
        if any(channel.getbbox() for channel in ImageChops.difference(genuine, with_reference).split()):
            raise AssertionError("External reference image changed the GTK capture")
        print("GTK capture independence passed")


if __name__ == "__main__":
    main()
