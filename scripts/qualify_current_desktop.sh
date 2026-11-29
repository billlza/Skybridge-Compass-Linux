#!/usr/bin/env bash
set -euo pipefail
binary=$(realpath "${1:?native renderer required}")
out=${2:?output directory required}
here=$(cd "$(dirname "$0")" && pwd)
mkdir -m 700 "$out"
out=$(realpath "$out")
export SKYBRIDGE_ISOLATED_DISPLAY=1 GDK_BACKEND=x11 GSK_RENDERER=cairo GSETTINGS_BACKEND=memory
export LANG=zh_CN.UTF-8 LANGUAGE=zh_CN
run_window() (
    local mode=$1
    local profile="$out/profile-$mode"
    mkdir -m 700 -p "$profile/runtime" "$profile/config" "$profile/cache" "$profile/data"
    export XDG_CONFIG_HOME="$profile/config" XDG_CACHE_HOME="$profile/cache" XDG_DATA_HOME="$profile/data" XDG_RUNTIME_DIR="$profile/runtime"
    xvfb-run -a -s '-screen 0 1400x1000x24 -nolisten tcp' dbus-run-session -- "$binary" "$out/$mode" "$mode"
)
run_window positive
/usr/bin/python3 "$here/check_current_desktop.py" "$out/positive" --report "$out/current.json"
run_window negative
if /usr/bin/python3 "$here/check_current_desktop.py" "$out/negative" --negative-scene --report "$out/negative.json"; then
    echo 'The displaced button escaped the current desktop gate' >&2
    exit 1
fi
/usr/bin/python3 "$here/check_desktop_controls.py" "$out"
/usr/bin/python3 "$here/current_desktop_evidence.py" verify
