#!/usr/bin/env python3
"""Verify that the gate saw actual rendered negative controls and the expected failures."""

import argparse
from pathlib import Path
from PIL import Image, ImageChops
from check_current_desktop import read, require


def verify(out):
    positive = read(out / "current.json")
    negative = read(out / "negative.json")
    require(not positive["failures"], "A positive window failed")
    expected = {"settings-security-1280", "settings-security-1024"}
    require(
        set(negative["measurements"]) == set(negative["failures"]) == expected,
        "Unexpected negative results",
    )
    for scene in sorted(expected):
        failures = {row[0] for row in negative["failures"][scene]}
        require(
            "permission-refresh.rightInset" in failures,
            f"{scene}: moved button escaped detection",
        )
        if scene.endswith("-1024"):
            require(
                "settings-gear.width" in failures,
                "Nonuniform compact icon scale escaped detection",
            )
        for mode in ("positive", "negative"):
            output = out / mode
            with Image.open(output / (scene + ".png")) as img:
                rendered = img.convert("RGB")
            layout = read(output / (scene + ".json"))
            if mode == "positive":
                before, original = rendered, layout
                continue
            delta = ImageChops.difference(before, rendered)
            for target in (
                ["permission-refresh", "settings-gear"]
                if scene.endswith("-1024")
                else ["permission-refresh"]
            ):
                x, y, w, h = original["landmarks"][target][0]
                patch = delta.crop((int(x), int(y), int(x + w), int(y + h)))
                r, g, b = patch.split()
                peak = ImageChops.lighter(r, ImageChops.lighter(g, b))
                changed = sum(peak.histogram()[13:])
                require(
                    changed >= w * h * 0.08,
                    f"{scene}: pixels of {target} did not change",
                )
    print(
        "Both displaced refresh buttons and the stretched compact gear were rejected in native pixels and geometry"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    verify(parser.parse_args().output)
