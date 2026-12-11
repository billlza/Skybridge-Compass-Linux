#!/usr/bin/env python3
"""Capture an already authenticated packaged application's own X11 window on a private display."""

import argparse
import ast
import json
import os
import re
import time
import subprocess
import struct
from pathlib import Path

from PIL import Image
from check_window_proportions import actions, command, inspect_size, original_allocation

PAGES = ("dashboard", "devices", "usb", "transfers", "remote", "monitoring", "settings")
CATEGORIES = (
    "general",
    "network",
    "device",
    "transfers",
    "remote",
    "monitoring",
    "security",
    "advanced",
)


def controls():
    actions("Activate", "inspect-current-layout", "[]", "{}")
    state = actions("Describe", "inspect-current-layout")
    match = re.search(r"\[<('.*')>\]", state)
    if not match:
        raise ValueError("No native control measurement from the packaged application")
    data = json.loads(ast.literal_eval(match.group(1)))
    if "unavailable" in data or not data.get("selected"):
        raise ValueError("Authenticated main window unavailable")
    return data


def active_category(data):
    chosen = [k for k in data["selected"] if k.startswith("category-")]
    if len(chosen) != 1:
        raise ValueError("Cannot identify the selected settings category")
    return chosen[0].removeprefix("category-")


def select(window, page, category=None):
    if page not in PAGES or (category and category not in CATEGORIES):
        raise ValueError("Invalid page")
    actions("Activate", "navigate", "[<'" + page + "'>]", "{}")
    deadline = time.monotonic() + 7
    clicked = False
    stable = None
    stable_since = None
    while time.monotonic() < deadline:
        data = controls()
        if data["page"] == page and "nav-" + page in data["selected"]:
            if category and "category-" + category not in data["selected"]:
                if not clicked:
                    boxes = data["landmarks"].get("category-" + category, [])
                    if len(boxes) == 1:
                        x, y, w, h = boxes[0]
                        command(
                            "xdotool",
                            "mousemove",
                            "--window",
                            window,
                            round(x + w / 2),
                            round(y + h / 2),
                            "click",
                            "1",
                        )
                        command("xdotool", "mousemove", "--window", window, "1", "1")
                        clicked = True
                stable = stable_since = None
            elif stable != data:
                stable, stable_since = data, time.monotonic()
            elif stable_since is not None and time.monotonic() - stable_since >= 0.45:
                # The selected row can update before GTK lays out its controls.
                # Require a continuous quiet interval before checking both sides
                # of the capture. A change during capture still fails the run.
                return data
        else:
            stable = stable_since = None
        time.sleep(0.15)
    raise ValueError(f"Selection did not settle for {page}/{category}")


def capture_pixels(window, width, height):
    """Read the owned X11 drawable, independent of obscuring windows and screen coordinates."""
    data = subprocess.check_output(["xwd", "-silent", "-id", window], timeout=12)
    header = struct.unpack_from(">25I", data)
    length, version, format_code, _, w, h = header[:6]
    if (
        version != 7
        or format_code != 2
        or (w, h) != (width, height)
        or header[7] != 0
        or header[11] not in (24, 32)
        or tuple(header[14:17]) != (0xFF0000, 0xFF00, 0xFF)
    ):
        raise ValueError("Unsupported or mismatched X11 window image")
    pixel_bytes = header[11] // 8
    stride = header[12]
    offset = length + 12 * header[19]
    if offset < 100 or stride < w * pixel_bytes or offset + stride * h != len(data):
        raise ValueError("Invalid or truncated X11 window image")
    return Image.frombytes(
        "RGB",
        (w, h),
        data[offset:],
        "raw",
        "BGRX" if pixel_bytes == 4 else "BGR",
        stride,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", required=True, type=int)
    parser.add_argument("--window", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if os.environ.get("SKYBRIDGE_ISOLATED_DISPLAY") != "1":
        parser.error("Use an isolated product display")
    if int(command("xdotool", "getwindowpid", args.window)) != args.pid:
        raise ValueError("Unexpected X11 owner")
    owner = command(
        "gdbus",
        "call",
        "--session",
        "--dest",
        "org.freedesktop.DBus",
        "--object-path",
        "/org/freedesktop/DBus",
        "--method",
        "org.freedesktop.DBus.GetConnectionUnixProcessID",
        "com.skybridge.compass.ubuntu",
    )
    if owner != f"(uint32 {args.pid},)":
        raise ValueError("Unexpected GTK action owner")
    os.umask(0o077)
    args.out.mkdir(mode=0o700)
    original_size = original_allocation(args.window)["surface"]
    original_page = controls()["page"]
    previous_category = None
    try:
        previous_category = active_category(select(args.window, "settings"))
        for width, height in [(1280, 772), (1024, 680)]:
            inspect_size(args.window, width, height)
            for page, category, scene in [
                (p, "general" if p == "settings" else None, p) for p in PAGES
            ] + [("settings", c, "settings-" + c) for c in CATEGORIES]:
                data = select(args.window, page, category)
                pos = dict(
                    line.split("=", 1)
                    for line in command(
                        "xdotool", "getwindowgeometry", "--shell", args.window
                    ).splitlines()
                )
                if [int(pos["WIDTH"]), int(pos["HEIGHT"])] != [width, height] or data[
                    "viewport"
                ] != [width, height]:
                    raise ValueError("X11 and GTK allocations differ")
                stem = args.out / f"{scene}-{width}"
                capture_pixels(args.window, width, height).save(
                    stem.with_suffix(".png")
                )
                after = controls()
                if after != data:
                    changed = sorted(key for key in data.keys() | after.keys() if data.get(key) != after.get(key))
                    raise ValueError(f"Window changed during capture of {scene}: {changed}")
                stem.with_suffix(".json").write_text(json.dumps(data, allow_nan=False))
    finally:
        if previous_category is not None:
            select(args.window, "settings", previous_category)
        select(args.window, original_page)
        inspect_size(args.window, *original_size)
    print("Captured 30 authenticated product scenes and restored the window")


if __name__ == "__main__":
    main()
