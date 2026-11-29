#!/usr/bin/env python3
"""Check the current desktop's native controls in logical points against the signed Mac window."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import sys

from PIL import Image
from current_desktop_images import discovery_symbol, silhouette_distance, symbol_pixels

ROOT = Path(__file__).resolve().parents[1]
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
SCENES = (*PAGES, *("settings-" + name for name in CATEGORIES))
VIEWPORTS = ((1280, 772), (1024, 680))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), f"{path.name}: duplicate key")
        return result

    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def feature_values(scene, landmarks, viewport):
    """Use parent-local relationships for dynamic content and window anchors for fixed chrome."""
    page = scene.split("-")[0]
    width, height = viewport
    values = {}

    def rect(name, i=0):
        rows = landmarks.get(name, [])
        require(i < len(rows), f"{scene}: missing visible {name}[{i}]")
        x, y, w, h = rows[i]
        require(
            all(type(v) in (int, float) and math.isfinite(v) for v in (x, y, w, h))
            and w > 0
            and h > 0,
            f"{scene}: invalid allocation for {name}",
        )
        require(
            x + w > 0 and x < width and y + h > 0 and y < height,
            f"{scene}: offscreen {name}",
        )
        return x, y, w, h

    def center(name, i=0):
        x, y, w, h = rect(name, i)
        return x + w / 2, y + h / 2

    def add(key, value, tolerance):
        values[key] = (value, tolerance)

    def button(name, *, size=False, top=False, left=False, right=False):
        x, y, w, h = rect(name)
        add(name + ".height", h, 3)
        if size:
            add(name + ".width", w, 4)
        if top:
            add(name + ".centerY", y + h / 2, 6)
        if left:
            add(name + ".left", x, 8)
        if right:
            add(name + ".rightInset", width - x - w, 8)

    def pitch(name, keys):
        centers = [center(k, i)[0] for k, i in keys]
        for i, (a, b) in enumerate(zip(centers, centers[1:])):
            add(name + f".pitch{i + 1}", b - a, 7)

    nav = "nav-" + page
    button(nav, size=True, top=True, left=True)
    add("sidebar.width", rect("sidebar")[2], 4)
    if page == "dashboard":
        button("weather-refresh", size=True, right=True)
        pitch(
            "metrics",
            [
                (v, 0)
                for v in (
                    "card-devices",
                    "card-sessions",
                    "card-transfers",
                    "card-status",
                )
            ],
        )
    elif page == "devices":
        keys = ["discovery-" + v for v in ("account", "nearby", "qr", "cloud", "code")]
        for k in keys:
            button(k, top=True)
        pitch("discovery", [(k, 0) for k in keys])
        add("discovery.left", rect(keys[0])[0], 8)
    elif page == "usb":
        button("usb-refresh", top=True, right=True)
        pitch("usb-metric", [("usb-metric-icon", i) for i in range(4)])
    elif page == "transfers":
        for tab in ("transfer-tab", "history-tab"):
            button(tab, size=True, top=True)
        a, b = rect("transfer-tab"), rect("history-tab")
        add("transfer-tabs.gap", b[0] - a[0] - a[2], 3)
        add("transfer-tabs.rightInset", width - b[0] - b[2], 8)
        button("choose-file", top=True)
        button("choose-folder", top=True)
        x, _, w, _ = rect("choose-file")
        add("choices.gap", rect("choose-folder")[0] - x - w, 3)
        add(
            "choices.centerX",
            (x + rect("choose-folder")[0] + rect("choose-folder")[2]) / 2,
            8,
        )
        add(
            "shortcuts.pitch",
            center("folder-shortcut")[1] - center("file-shortcut")[1],
            4,
        )
        add("drop-symbol.height", rect("file-drop-icon")[3], 4)
        add("drop-symbol.centerX", center("file-drop-icon")[0], 8)
    elif page == "remote":
        button("remote-discovery", left=True)
        button("remote-new", size=True, left=True)
        x, y, w, h = rect("remote-new")
        add("remote-new.bottomInset", height - y - h, 8)
        add("preview-symbol.height", rect("remote-preview-icon")[3], 4)
        add("preview-symbol.centerX", center("remote-preview-icon")[0], 8)
    elif page == "monitoring":
        button("monitor-sampling", size=True, top=True, right=True)
        icon = "monitor-metric-icon"
        require(len(landmarks.get(icon, ())) == 6, "Expected six visible monitor metrics")
        add("monitor-metrics.firstX", center(icon)[0], 8)
        add("monitor-metrics.firstY", center(icon)[1], 6)
        for row in range(2):
            pitch(f"monitor-metrics.row{row + 1}", [(icon, 3 * row + col) for col in range(3)])
        for col in range(3):
            x0, y0 = center(icon, col)
            x1, y1 = center(icon, col + 3)
            add(f"monitor-metrics.column{col + 1}.alignment", x1 - x0, 5)
            add(f"monitor-metrics.column{col + 1}.pitch", y1 - y0, 7)
    else:
        for n in CATEGORIES:
            button("category-" + n, top=True)
        # AXRow includes the outline's native selection padding. Its center and row pitch
        # are shared geometry across the two toolkits.
        add("category-column.centerX", center("category-general")[0], 5)
        gear = "settings-gear"
        button(gear, size=True, top=True, left=True)
        actions = [
            "icon-win." + a + "-interface" for a in ("export", "import", "reset")
        ]
        pitch("settings-actions", [(k, 0) for k in actions])
        add("settings-actions.rightCenter", width - center(actions[-1])[0], 6)
        add("settings-actions.centerY", center(actions[0])[1], 6)
        cat = scene.removeprefix("settings-") if "-" in scene else "general"
        if cat in ("general", "device", "network", "security", "transfers"):
            key = {
                "general": "account-devices",
                "device": "bluetooth-scan",
                "network": "wifi-refresh",
                "security": "permission-refresh",
                "transfers": "receive-folder",
            }[cat]
            button(
                key,
                top=True,
                left=cat in ("general", "device"),
                right=cat not in ("general", "device"),
            )
        if cat == "remote":
            for i in range(4):
                button("resolution-" + str(i))
            for i, j in [(0, 1), (2, 3)]:
                a, b = rect(f"resolution-{i}"), rect(f"resolution-{j}")
                add(f"resolution.gap{i}", b[0] - a[0] - a[2], 3)
                add(
                    f"resolution.row{i}",
                    center(f"resolution-{j}")[1] - center(f"resolution-{i}")[1],
                    2,
                )
            add("resolution.left", rect("resolution-0")[0], 8)
            add(
                "resolution.rowPitch",
                center("resolution-2")[1] - center("resolution-0")[1],
                4,
            )
        if cat in ("advanced", "monitoring"):
            add("toggles.left", rect("preference-toggle")[0], 8)
            add("toggles.height", rect("preference-toggle")[3], 4)
            # The first two common switches keep the system's row rhythm even when
            # OS-specific settings change what precedes the group.
            add(
                "toggles.pitch",
                center("preference-toggle", 1)[1] - center("preference-toggle")[1],
                4,
            )
        if cat == "security":
            for i in range(5):
                add(f"permissions.iconX{i}", center("permission-icon", i)[0], 5)
            add(
                "permissions.pitch",
                (center("permission-icon", 4)[1] - center("permission-icon", 0)[1]) / 4,
                3,
            )
    return values


def sample(scene, directory, width, expected_height):
    stem = directory / f"{scene}-{width}"
    doc = read(stem.with_suffix(".json"))
    image_path = stem.with_suffix(".png")
    require(
        doc["viewport"] == [width, expected_height], f"{scene}: unexpected viewport"
    )
    factor = min(width / 1280, expected_height / 720)
    require(
        isinstance(doc["scale"], (float, int)) and abs(doc["scale"] - factor) < 0.001,
        f"{scene}: invalid scale factor",
    )
    page = scene.split("-")[0]
    require(
        doc["page"] == page and "nav-" + page in doc["selected"],
        f"{scene}: wrong active page",
    )
    if scene == "settings":
        require(
            "category-general" in doc["selected"], f"{scene}: expected general settings"
        )
    if scene.startswith("settings-"):
        require(
            "category-" + scene.split("-", 1)[1] in doc["selected"],
            f"{scene}: wrong active category",
        )
    require(
        isinstance(doc["desktopFont"], str) and doc["desktopFont"].strip(),
        f"{scene}: desktop font not recorded",
    )
    raw = doc["landmarks"]
    controls = {
        name: [[v / factor for v in box] for box in boxes]
        for name, boxes in raw.items()
    }
    if page == "monitoring":
        # The signed SwiftUI grid separates its reading surfaces by 12 logical points.
        tiles = controls.get("monitor-metric-tile", [])
        require(len(tiles) == 6, "Expected six distinct painted metric cards")
        for i, (x, y, w, h) in enumerate(tiles):
            if i % 3 < 2:
                require(abs(tiles[i + 1][0] - x - w - 12) <= 2, "Incorrect monitor column gutter")
            if i < 3:
                require(abs(tiles[i + 3][1] - y - h - 12) <= 2, "Incorrect monitor row gutter")
    values = feature_values(scene, controls, (width / factor, expected_height / factor))
    with Image.open(image_path) as im:
        require(
            im.size == (width, expected_height),
            f"{scene}: screenshot size does not match its native surface",
        )
        glyph = symbol_pixels(im, raw["nav-" + page][0], factor)
        discovery = (
            {
                key: discovery_symbol(im, raw["discovery-" + key][0], factor)
                for key in ("account", "nearby", "qr", "cloud", "code")
            }
            if page == "devices"
            else {}
        )
    return {
        "discoveryGlyphs": discovery,
        "features": {k: round(v[0], 3) for k, v in values.items()},
        "glyph": glyph,
        "imageSha256": digest(image_path),
        "font": doc["desktopFont"],
    }


def compare(scene, actual, reference):
    expected = feature_values(scene, reference["landmarks"], reference["viewport"])
    metrics = actual["features"]
    require(metrics.keys() == expected.keys(), f"{scene}: incomplete feature inventory")
    problems = []
    for k, (target, limit) in expected.items():
        measured = metrics[k]
        require(
            type(measured) in (int, float) and math.isfinite(measured),
            f"{scene}: invalid {k}",
        )
        if abs(measured - target) > limit:
            problems.append((k, round(measured, 2), round(target, 2), limit))
    for k, limit in [("width", 3.5), ("height", 3.5), ("centerY", 3)]:
        a = actual["glyph"][k]
        b = reference["glyph"][k]
        if abs(a - b) > limit:
            problems.append(("navigation-symbol." + k, a, b, limit))
    shape = silhouette_distance(actual["glyph"]["mask"], reference["glyph"]["mask"])
    if shape > 2.0:
        problems.append(("navigation-symbol.contour", round(shape, 3), 0, 2.0))
    if scene == "devices":
        for key in ("account", "nearby", "qr", "cloud", "code"):
            actual_icon = actual["discoveryGlyphs"][key]
            expected_icon = reference["discoveryGlyphs"][key]
            for metric, tol in (("width", 3), ("height", 3), ("centerY", 4)):
                observed = actual_icon[metric]
                target = expected_icon[metric]
                if abs(observed - target) > tol:
                    problems.append(
                        ("discovery-" + key + "." + metric, observed, target, tol)
                    )
            dist = silhouette_distance(actual_icon["mask"], expected_icon["mask"])
            if dist > 2.0:
                problems.append(
                    ("discovery-" + key + ".contour", round(dist, 3), 0, 2.0)
                )
    return problems


def scale_errors(large, compact):
    """Normalized dimensions can round by one physical pixel on either surface."""
    errors = []
    for k, v in large["features"].items():
        if k.endswith((".width", ".height", ".pitch", ".gap")):
            measured = compact["features"][k]
            if abs(v - measured) > 2.25:
                errors.append(("scale." + k, measured, v, 2.25))
    return errors


def run(directory, report, reference, scenes=SCENES):
    require(
        set(reference["scenes"]) == set(SCENES), "incomplete signed Mac scene inventory"
    )
    result = {}
    failures = {}
    for width, height in VIEWPORTS:
        for scene in scenes:
            key = f"{scene}-{width}"
            try:
                observation = sample(scene, directory, width, height)
                result[key] = observation
                problems = compare(scene, observation, reference["scenes"][scene])
                if problems:
                    failures[key] = problems
            except (KeyError, ValueError, TypeError, OSError, IndexError) as exc:
                failures[key] = [("capture", str(exc))]
    for scene in scenes:
        a, b = scene + "-1280", scene + "-1024"
        if a in result and b in result:
            issues = scale_errors(result[a], result[b])
            if issues:
                failures.setdefault(b, []).extend(issues)
    report.write_text(
        json.dumps(
            {"measurements": result, "failures": failures}, indent=2, sort_keys=True
        )
        + "\n"
    )
    for key, errors in failures.items():
        print(f"{key}: " + ", ".join(str(e) for e in errors[:5]), file=sys.stderr)
    print(
        f"Current desktop {len(result)} native measurements, {len(failures)} failed scene/size pairs"
    )
    return not failures


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument(
        "--reference",
        type=Path,
        default=ROOT / "docs/current-desktop/mac-reference.json",
    )
    parser.add_argument(
        "--negative-scene",
        action="store_true",
        help="evaluate only the two isolated negative-control windows",
    )
    args = parser.parse_args()
    sys.exit(
        0
        if run(
            args.directory,
            args.report,
            read(args.reference),
            ("settings-security",) if args.negative_scene else SCENES,
        )
        else 1
    )
