#!/usr/bin/env python3
"""Export allowed geometry and glyphs from a locally retained, signed Chinese Mac main-window capture."""

import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import subprocess as sp

from PIL import Image
from check_current_desktop import require, SCENES
from current_desktop_images import discovery_symbol, symbol_pixels


def export(base, app, output):
    inventory = json.loads((base / "inventory.json").read_bytes())
    require(
        len(inventory) == len(SCENES)
        and {item["id"] for item in inventory} == set(SCENES),
        "Incomplete signed Mac inventory",
    )
    sp.run(["codesign", "--verify", "--deep", "--strict", app], check=True)
    signed = sp.run(
        ["codesign", "-dvvv", app], capture_output=True, text=True, check=True
    ).stderr
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    require(
        info["CFBundleIdentifier"] == "com.skybridge.compass.pro", "Unexpected bundle"
    )
    result = {
        "schema": 1,
        "bundle": info["CFBundleIdentifier"],
        "cdhash": next(v[7:] for v in signed.splitlines() if v.startswith("CDHash=")),
        "build": info["CFBundleVersion"],
        "scenes": {},
    }
    pages = {
        "dashboard": "主控制台",
        "devices": "设备发现",
        "usb": "USB管理",
        "transfers": "文件传输",
        "remote": "远程桌面",
        "monitoring": "系统监控",
        "settings": "设置",
    }
    categories = {
        "general": "通用",
        "network": "网络",
        "device": "设备",
        "transfers": "文件传输",
        "remote": "远程桌面",
        "monitoring": "系统监控",
        "security": "权限",
        "advanced": "高级",
    }
    for item in inventory:
        key = item["id"]
        page = key.split("-")[0]
        nodes = json.loads((base / (key + ".json")).read_bytes())["nodes"]
        out = {}

        def label(v):
            return "".join((v["name"] or v["desc"] or v["text"]).split())

        def match(role=None, title=None, where=lambda a: True):
            return [
                v["rect"]
                for v in nodes
                if (not role or v["role"] == role)
                and (not title or label(v).startswith(title))
                and "rect" in v
                and v["rect"][2] > 2
                and v["rect"][3] > 2
                and where(v["rect"])
            ]

        def one(name, ls):
            if len(ls) != 1:
                raise ValueError((key, name, len(ls)))
            out[name] = ls

        def body(a):
            return a[0] > 310 and 123 < a[1] < 720

        def btn(n, t, f=body):
            one(n, match("AXButton", t, f))

        one(
            "sidebar",
            match(
                "AXGroup", None, lambda a: a[0] < 16 and 250 < a[2] < 300 and a[3] > 600
            ),
        )
        btn(
            "nav-" + page,
            pages[page],
            lambda a: a[0] < 32 and a[2] > 230 and 120 < a[1] < 510,
        )
        path = base / (key + ".png")
        require(
            hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"],
            f"Screenshot hash mismatch for {key}",
        )
        im = Image.open(path)
        require(
            item["window"] == [1280, 772] and im.height * 1280 == im.width * 772,
            "Expected complete Mac main window",
        )
        density = im.width / 1280
        nav = out["nav-" + page][0]
        glyph = symbol_pixels(im, [i * density for i in nav], density)
        if page == "dashboard":
            btn("weather-refresh", "刷新", lambda a: a[0] > 1000 and 230 < a[1] < 470)
            top = match("AXImage", None, lambda a: a[0] > 315 and 140 < a[1] < 209)
            require(len(top) == 4, "Expected four metric icons")
            for name, box in zip(
                ["card-devices", "card-sessions", "card-transfers", "card-status"],
                sorted(top),
            ):
                out[name] = [box]
        if page == "devices":
            for name, t in [
                ("account", "账号设备"),
                ("nearby", "近距扫描"),
                ("qr", "扫码连接"),
                ("cloud", "iCloud"),
                ("code", "智能连接码"),
            ]:
                btn("discovery-" + name, t, lambda a: a[0] > 300 and 124 < a[1] < 230)
        if page == "usb":
            btn("usb-refresh", "刷新", lambda a: a[0] > 1000 and 130 < a[1] < 225)
            tiles = match("AXImage", None, lambda a: a[0] > 340 and 240 < a[1] < 300)
            require(len(tiles) == 4, "Expected four USB tiles")
            out["usb-metric-icon"] = sorted(tiles)
        if page == "transfers":
            btn("transfer-tab", "传输", lambda a: a[0] > 540 and 125 < a[1] < 210)
            btn("history-tab", "历史", lambda a: a[0] > 540 and 125 < a[1] < 210)
            for name, t in [
                ("choose-file", "选择文件"),
                ("choose-folder", "从文件夹选择文件"),
            ]:
                btn(name, t, lambda a: a[0] > 600 and 250 < a[1] < 670)
            one("file-drop-icon", match("AXImage", "plus.circle", body))
            btn("file-shortcut", "选择文件", lambda a: 306 < a[0] < 550 and a[1] > 200)
            btn(
                "folder-shortcut",
                "从文件夹选择文件",
                lambda a: 306 < a[0] < 550 and a[1] > 200,
            )
        if page == "remote":
            btn("remote-new", "新建连接")
            btn(
                "remote-discovery",
                "从设备发现连接",
                lambda a: a[0] > 550 and 130 < a[1] < 340,
            )
            one(
                "remote-preview-icon",
                match(
                    "AXImage", "Mac", lambda a: a[0] > 550 and a[1] > 290 and a[2] > 50
                ),
            )
        if page == "monitoring":
            btn(
                "monitor-sampling",
                "停止监控",
                lambda a: a[0] > 900 and 130 < a[1] < 290,
            )
            names = ("cpu", "memorychip", "internaldrive", "network", "cpu", "thermometer")
            icons = [
                (node.get("id"), node["rect"]) for node in nodes
                if node["role"] == "AXImage" and node.get("id") in names
                and "rect" in node and body(node["rect"])
            ]
            require(tuple(name for name, _ in icons) == names, "Expected six ordered monitor metrics")
            out["monitor-metric-icon"] = [box for _, box in icons]
        if page == "settings":
            for i, n in enumerate(categories):
                a = sorted(
                    match(
                        "AXRow", None, lambda a: 300 < a[0] < 370 and 150 < a[1] < 650
                    ),
                    key=lambda x: x[1],
                )
                require(len(a) == 8, "Expected eight category rows")
                out["category-" + n] = [a[i]]
            for id, label_ in [
                ("export", "共享"),
                ("import", "下载"),
                ("reset", "刷新"),
            ]:
                btn(
                    "icon-win." + id + "-interface",
                    label_,
                    lambda a: a[0] > 1100 and 140 < a[1] < 190,
                )
            one(
                "settings-gear",
                match(
                    "AXImage",
                    "gearshape",
                    lambda a: 310 < a[0] < 390 and 130 < a[1] < 195,
                ),
            )
            cat = key.split("-", 1)[1] if "-" in key else "general"
            if cat == "general":
                btn(
                    "account-devices",
                    "我的设备",
                    lambda a: 550 < a[0] < 780 and a[1] > 230,
                )
            if cat == "network":
                btn("wifi-refresh", "刷新", lambda a: a[0] > 900 and 230 < a[1] < 400)
            if cat == "device":
                btn(
                    "bluetooth-scan",
                    "开始扫描",
                    lambda a: 550 < a[0] < 830 and 230 < a[1] < 430,
                )
            if cat == "transfers":
                btn("receive-folder", "选择", lambda a: a[0] > 900 and 230 < a[1] < 410)
            if cat == "remote":
                for idx, prefix in enumerate(["1080P", "2K", "4K", "5K"]):
                    btn(
                        "resolution-" + str(idx),
                        prefix,
                        lambda a: a[0] > 550 and a[1] > 230,
                    )
            if cat == "security":
                btn("permission-refresh", "刷新状态")
                out["permission-icon"] = sorted(
                    match(
                        "AXImage", None, lambda a: 600 < a[0] < 670 and 330 < a[1] < 650
                    ),
                    key=lambda v: v[1],
                )
                require(
                    len(out["permission-icon"]) == 5, "Expected five permission icons"
                )
            if cat in ("advanced", "monitoring"):
                out["preference-toggle"] = sorted(
                    match(
                        "AXCheckBox", None, lambda a: a[0] > 550 and 225 < a[1] < 640
                    ),
                    key=lambda v: v[1],
                )[:3]
                require(
                    len(out["preference-toggle"]) == 3,
                    "Expected three preference controls",
                )
        result["scenes"][key] = {
            "viewport": item["window"],
            "page": page,
            "imageSha256": item["sha256"],
            "glyph": glyph,
            "landmarks": out,
        }
        if page == "devices":
            result["scenes"][key]["discoveryGlyphs"] = {
                k: discovery_symbol(
                    im, [v * density for v in out["discovery-" + k][0]], density
                )
                for k in ("account", "nearby", "qr", "cloud", "code")
            }
    output.write_text(
        json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("capture", "app", "output"):
        cli.add_argument("--" + field, type=Path, required=True)
    args = cli.parse_args()
    export(args.capture, args.app, args.output)
