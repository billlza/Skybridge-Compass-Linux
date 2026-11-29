#!/usr/bin/env python3
"""Exercise the running GTK application and its native X11 surface."""
import argparse
import ast
import json
import os
import re
import subprocess
import time


def command(*args):
    return subprocess.check_output(list(map(str, args)), text=True, timeout=6).strip()


def actions(method, *args):
    return command("gdbus", "call", "--session", "--dest", "com.skybridge.compass.ubuntu",
                   "--object-path", "/com/skybridge/compass/ubuntu",
                   "--method", "org.gtk.Actions." + method, *args)


def geometry():
    actions("Activate", "inspect-window-layout", "[]", "{}")
    state = actions("Describe", "inspect-window-layout")
    found = re.search(r"\[<('.*')>\]", state)
    if not found:
        raise ValueError("Installed application did not expose its window geometry")
    return json.loads(ast.literal_eval(found.group(1)))


def resize(window, width, height):
    command("xdotool", "windowsize", window, width, height)


def original_allocation(window):
    """Wait for the first X11 configure and GTK allocation before saving the restore size."""
    until = time.monotonic() + 5
    while time.monotonic() < until:
        native = dict(line.split("=", 1) for line in command("xdotool", "getwindowgeometry", "--shell", window).splitlines())
        size = [int(native["WIDTH"]), int(native["HEIGHT"])]
        box = geometry()
        if (min(size) > 1 and box.get("mapped") and box.get("surface") == size
                and (not box.get("shellMapped") or box.get("sidebar", 0) > 0)):
            return box
        time.sleep(.09)
    raise ValueError(f"Initial X11 and GTK allocations did not agree: X11 {size}, GTK {box}")


def inspect_size(window, width, height):
    resize(window, width, height)
    expected = min(2., max(.75, min(width / 1280., height / 720.)))
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        box = geometry()
        if (box.get("surface") == [width, height] and abs(box["scale"] - expected) < .01
                and (not box.get("shellMapped") or box["shell"] <= box["window"][0] + 1)):
            return box
        time.sleep(.09)
    raise ValueError(f"GTK failed to fit a {width} × {height} native surface; measured {box}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", required=True, type=int)
    parser.add_argument("--window", required=True)
    args = parser.parse_args()
    if os.environ.get("SKYBRIDGE_ISOLATED_DISPLAY") != "1":
        parser.error("This test requires the project's private X11 display")
    if int(command("xdotool", "getwindowpid", args.window)) != args.pid:
        raise ValueError("The captured X11 window no longer belongs to the tested executable")
    bus_pid = command("gdbus", "call", "--session", "--dest", "org.freedesktop.DBus",
                      "--object-path", "/org/freedesktop/DBus", "--method",
                      "org.freedesktop.DBus.GetConnectionUnixProcessID", "com.skybridge.compass.ubuntu")
    if not re.fullmatch(rf"\(uint32 {args.pid},\)", bus_pid):
        raise ValueError("The GTK action owner differs from the tested executable")
    original = original_allocation(args.window)["surface"]
    try:
        measurements = [inspect_size(args.window, width, height) for width, height in
                        ((1280, 772), (1024, 680), (1280, 772))]
        large, small, restored = measurements
        if all(row.get("shellMapped") for row in measurements):
            if (abs(small["sidebar"] - large["sidebar"] * 0.8) > 1
                    or abs(restored["sidebar"] - large["sidebar"]) > 1):
                raise ValueError(f"The visible sidebar did not scale in proportion: {measurements}")
    finally:
        inspect_size(args.window, *original)
    print("Verified native window scaling at 1280 × 772 and 1024 × 680")


if __name__ == "__main__":
    main()
