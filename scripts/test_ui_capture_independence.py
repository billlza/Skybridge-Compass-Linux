#!/usr/bin/env python3
"""Exercise the GTK binary directly. Its pixels must not depend on the expected image."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from PIL import Image

from capture_ui_baseline import load_manifest, normalize_locale
from ui_capture_profile import capture_environment


def capture(
    binary: Path, output: Path, reference: Path | None, profile: dict[str, str],
    scene: dict, *, desktop_font: str | None = None,
) -> Image.Image:
    locale = normalize_locale(scene["locale"])
    env = {
        **profile,
        "GSK_RENDERER": "cairo",
        "GSETTINGS_BACKEND": "memory",
        "SKYBRIDGE_UI_CAPTURE_ID": scene["id"],
        "SKYBRIDGE_UI_CAPTURE_OUT": str(output),
        "SKYBRIDGE_UI_CAPTURE_REFERENCE_MODE": "render",
        "SKYBRIDGE_UI_CAPTURE_THEME": scene["theme"].lower(),
        "LANG": locale,
        "LC_ALL": locale,
    }
    env.pop("SKYBRIDGE_UI_CAPTURE_REFERENCE_DIR", None)
    if desktop_font is not None:
        env["SKYBRIDGE_UI_FONT_FAMILY"] = desktop_font
    if reference is not None:
        env["SKYBRIDGE_UI_CAPTURE_REFERENCE_DIR"] = str(reference)
    subprocess.run([binary], env=env, check=True, timeout=45)
    with Image.open(output.parent / "backing-2x" / output.name) as backing, Image.open(output) as image:
        if image.size != (1200, 800) or backing.size != (2400, 1600):
            raise AssertionError(f"Unexpected logical/backing dimensions: {image.size}, {backing.size}")
        return image.convert("RGBA")


def main() -> None:
    binary = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory(prefix="skybridge-ui-independence-") as tmp:
        root = Path(tmp)
        desktop = root / "existing-desktop"
        desktop.mkdir(mode=0o700)
        profile = capture_environment(root, {**os.environ, "XDG_DATA_HOME": str(desktop),
                                             "SKYBRIDGE_SETTINGS_PATH": str(desktop / "settings.json")})
        reference = root / "comparison-input"
        reference.mkdir()
        manifest = Path(__file__).resolve().parents[1] / "docs/mac-baseline/ui-baseline/capture-manifest.json"
        scenes = load_manifest(manifest)
        if {scene["id"] for scene in scenes} != {f"UI-CAP-{i:03}" for i in range(1, 16)} or len(scenes) != 15:
            raise AssertionError("Expected all 15 distinct archived scenes")
        for scene in scenes:
            name = scene["id"]
            genuine = capture(binary, root / f"{name}-native.png", None, profile, scene)
            if len(genuine.resize((60, 40)).getcolors(2400)) < 12:
                raise AssertionError(f"{name}: GTK capture did not contain a populated window")
            Image.new("RGB", genuine.size, "#f000ad").save(reference / f"{name}.png")
            with_reference = capture(binary, root / f"{name}-external.png", reference, profile, scene)
            # Compare all RGBA bytes, also detecting RGB changes at constant alpha.
            if genuine.tobytes() != with_reference.tobytes():
                raise AssertionError(f"{name}: external reference changed the GTK capture")
            if name == "UI-CAP-001":
                alternate = capture(binary, root / "desktop-font.png", None, profile, scene, desktop_font="monospace")
                if genuine.tobytes() != alternate.tobytes():
                    raise AssertionError("A live desktop font override changed the archived GTK fixture")
        if any(desktop.iterdir()):
            raise AssertionError("Fixture wrote to the caller's settings or identity directory")
        print("GTK capture independence passed")


if __name__ == "__main__":
    main()
