#!/usr/bin/env bash
# Real native boundaries in a private display, D-Bus session and credential store.
set -euo pipefail
profile=${SKYBRIDGE_RUNTIME_PROFILE:-debug}
case "$profile" in debug|release) ;; *) printf 'Invalid runtime profile\n' >&2; exit 2 ;; esac

# Qualify the installed product directly under the kernel. A debugger is useful
# for diagnosis, but its run must not replace a native cold-start result.
while read -r name value _; do
    if [[ $name == TracerPid: && $value != 0 ]]; then
        echo "Native release checks must run outside the display helper or debugger" >&2
        exit 65
    fi
done < "/proc/$$/status"

if [[ ${1:-} != --session && ${1:-} != --cold-session && ${1:-} != --policy-session ]]; then
    : "${CARGO_TARGET_DIR:=$PWD/target}"
    export CARGO_TARGET_DIR
    suite_dir=$(mktemp -d)
    trap 'rm -rf -- "$suite_dir"' EXIT
    export SKYBRIDGE_ISOLATED_DISPLAY=1 XDG_SESSION_TYPE=x11 GSK_RENDERER=cairo
    unset WAYLAND_DISPLAY
    phases=(cold-session session)
    if [[ -n ${SKYBRIDGE_QPERIAPT_LIBRARY:-} ]] && (
        source /etc/os-release
        [[ $ID == ubuntu && ${VERSION_ID%%.*} =~ ^[0-9]+$ ]] && (( ${VERSION_ID%%.*} >= 22 ))
    ); then
        phases+=(policy-session)
    fi
    for phase in "${phases[@]}"; do
        probe_dir="$suite_dir/$phase"
        export XDG_RUNTIME_DIR="$probe_dir/runtime" XDG_CONFIG_HOME="$probe_dir/config"
        export XDG_DATA_HOME="$probe_dir/data" XDG_CACHE_HOME="$probe_dir/cache"
        (umask 077; mkdir -p "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME")
        status=0
        xvfb-run -a -e "$probe_dir/xvfb.log" -s '-screen 0 1280x800x24 -nolisten tcp' \
            dbus-run-session -- bash "$0" "--$phase" || status=$?
        if [[ -s "$probe_dir/xvfb.log" ]]; then cat "$probe_dir/xvfb.log" >&2; fi
        if ((status != 0)); then exit "$status"; fi
    done
    exit 0
fi

keyring_pid=
app_pid=
cleanup() {
    if [[ -n "$app_pid" ]] && kill -0 "$app_pid" 2>/dev/null; then
        kill "$app_pid"
        wait "$app_pid" || true
    fi
    if [[ -n "$keyring_pid" ]] && kill -0 "$keyring_pid" 2>/dev/null; then
        kill "$keyring_pid"
        wait "$keyring_pid" || true
    fi
}
trap cleanup EXIT

# Follow a desktop login's two phases in a disposable session. Supply the
# temporary login password before starting the Secret Service component.
keyring=(gnome-keyring-daemon)
if [[ -n ${SKYBRIDGE_TEST_KEYRING_LOADER:-} ]]; then
    keyring=("$SKYBRIDGE_TEST_KEYRING_LOADER" --inhibit-cache --library-path /opt/test-secret-service
             /opt/test-secret-service/gnome-keyring-daemon)
    unset SKYBRIDGE_TEST_KEYRING_LOADER
fi
export GNOME_KEYRING_CONTROL="$XDG_RUNTIME_DIR/keyring"
mkdir -m 700 -p "$GNOME_KEYRING_CONTROL"
printf '%s' 'skybridge-disposable-validation' | \
    "${keyring[@]}" --foreground --login --control-directory="$GNOME_KEYRING_CONTROL" \
    > "$XDG_RUNTIME_DIR/keyring.log" 2>&1 &
keyring_pid=$!
for ((attempt = 0; attempt < 100; attempt++)); do
    if [[ -S "$GNOME_KEYRING_CONTROL/control" ]]; then break; fi
    if ! kill -0 "$keyring_pid" 2>/dev/null; then break; fi
    sleep 0.05
done
if [[ ! -S "$GNOME_KEYRING_CONTROL/control" ]]; then
    echo "Desktop keyring control socket was not created" >&2
    tail -n 10 "$XDG_RUNTIME_DIR/keyring.log" >&2
    exit 1
fi
timeout 15 "${keyring[@]}" --start --components=secrets --control-directory="$GNOME_KEYRING_CONTROL" >/dev/null
if ! gdbus wait --session --timeout 15 org.freedesktop.secrets; then
    echo "Secret Service did not acquire its session bus name" >&2
    tail -n 10 "$XDG_RUNTIME_DIR/keyring.log" >&2
    exit 1
fi
# A registered bus name does not guarantee an unlocked collection. Check a
# disposable entry independently of the application's own credential store.
printf '%s' 'skybridge-disposable-session-check' | timeout 10 secret-tool store \
    --label='skybridge-compat' service skybridge-compat username temporary
test "$(timeout 10 secret-tool lookup service skybridge-compat username temporary)" = skybridge-disposable-session-check
timeout 10 secret-tool clear service skybridge-compat username temporary
echo 'Disposable Secret Service write and read verified'
if [[ $1 == --session ]]; then
    export SKYBRIDGE_CREDENTIAL_PROBE_SERVICE="skybridge-validation-$$"
    printf '%s' 'existing-test-secret' | secret-tool store --label='SkyBridge validation' \
        service "$SKYBRIDGE_CREDENTIAL_PROBE_SERVICE" username migration
    printf '%s' 'preserved-test-secret' | secret-tool store --label='SkyBridge validation' \
        service "$SKYBRIDGE_CREDENTIAL_PROBE_SERVICE" username untouched
    "$CARGO_TARGET_DIR/$profile/examples/credential_store_probe"
    "$CARGO_TARGET_DIR/$profile/examples/desktop_runtime_probe"
    # GTK can otherwise log a rejected widget insertion while the probe exits successfully.
    env -u SKYBRIDGE_UI_FONT_FAMILY G_DEBUG="fatal-criticals${G_DEBUG:+:$G_DEBUG}" "$CARGO_TARGET_DIR/$profile/examples/native_ui_probe"
    env -u SKYBRIDGE_UI_FONT_FAMILY G_DEBUG="fatal-criticals${G_DEBUG:+:$G_DEBUG}" "$CARGO_TARGET_DIR/$profile/examples/desktop_connections"
fi

# Launch the normal application, observe its actual X11 window, and request the
# same graceful quit action available to desktop users (Ctrl+Q).
exercise_desktop() {
    "$@" > "$XDG_RUNTIME_DIR/application.log" 2>&1 &
    app_pid=$!
    if ! timeout 30 xdotool search --sync --onlyvisible --pid "$app_pid" > "$XDG_RUNTIME_DIR/windows"; then
        cat "$XDG_RUNTIME_DIR/application.log" >&2
        exit 1
    fi
    IFS= read -r app_window < "$XDG_RUNTIME_DIR/windows"
    python3 scripts/check_window_proportions.py --pid "$app_pid" --window "$app_window"
    gapplication action com.skybridge.compass.ubuntu quit
    if ! timeout 40 tail --pid="$app_pid" -f /dev/null; then
        cat "$XDG_RUNTIME_DIR/application.log" >&2
        exit 1
    fi
    if ! wait "$app_pid"; then
        cat "$XDG_RUNTIME_DIR/application.log" >&2
        exit 1
    fi
    app_pid=
}
binary=${SKYBRIDGE_RUNTIME_APP:-"$CARGO_TARGET_DIR/$profile/skybridge-compass"}
if [[ $1 == --policy-session ]]; then
    exercise_desktop env SB_ENABLE_QPERIAPT=1 "$binary"
    identity="$XDG_DATA_HOME/compass/p2p_identity.json"
    python3 - "$identity" <<'PYIDENTITY'
import json, sys
from pathlib import Path
identity = json.loads(Path(sys.argv[1]).read_bytes())["identity"]
suite = "QPeriaptABI2PolicyBound_AES256GCM_MlDsa65"
assert identity["supported_suites"].count(suite) == 1
assert all(sum(key == suite for key, _ in identity[field]) == 1 for field in ("kem_private_keys", "kem_public_keys"))
PYIDENTITY
    sha256sum "$identity" > "$XDG_RUNTIME_DIR/identity.sha256"
    exercise_desktop env -u SB_ENABLE_QPERIAPT -u SKYBRIDGE_PQC_PREFERRED_SUITE "$binary"
    sha256sum --check --status "$XDG_RUNTIME_DIR/identity.sha256"
    echo 'QPERIAPT_COLD_REOPEN_VERIFIED: original mode, same complete identity'
    exit 0
fi
exercise_desktop "$binary"
if [[ $1 == --cold-session ]]; then
    echo 'COLD_FIRST_START_VERIFIED: isolated profile, application window, geometry and normal exit'
    exit 0
fi
printf '%s\n' 'NATIVE_RUNTIME_CHECK_COMPLETED: credentials, X11 pixels, H.264 decode, GUI startup and graceful shutdown'
