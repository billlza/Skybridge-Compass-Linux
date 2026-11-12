#!/usr/bin/env bash
# Real native boundaries in a private display, D-Bus session and credential store.
set -euo pipefail
profile=${SKYBRIDGE_RUNTIME_PROFILE:-debug}
case "$profile" in debug|release) ;; *) printf 'Invalid runtime profile\n' >&2; exit 2 ;; esac

if [[ ${1:-} != --session ]]; then
    : "${CARGO_TARGET_DIR:=$PWD/target}"
    export CARGO_TARGET_DIR
    probe_dir=$(mktemp -d)
    trap 'rm -rf -- "$probe_dir"' EXIT
    export XDG_RUNTIME_DIR="$probe_dir/runtime"
    export XDG_CONFIG_HOME="$probe_dir/config"
    export XDG_DATA_HOME="$probe_dir/data"
    export XDG_CACHE_HOME="$probe_dir/cache"
    (umask 077; mkdir -p "$XDG_RUNTIME_DIR" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_CACHE_HOME")
    export SKYBRIDGE_ISOLATED_DISPLAY=1
    export XDG_SESSION_TYPE=x11
    export GSK_RENDERER=cairo
    unset WAYLAND_DISPLAY
    status=0
    xvfb-run -a -e "$probe_dir/xvfb.log" -s '-screen 0 1280x800x24 -nolisten tcp' \
        dbus-run-session -- bash "$0" --session || status=$?
    if [[ -s "$probe_dir/xvfb.log" ]]; then
        cat "$probe_dir/xvfb.log" >&2
    fi
    exit "$status"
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

# This password protects only the newly created disposable test keyring.
printf '%s' 'skybridge-disposable-validation' | \
    gnome-keyring-daemon --foreground --unlock --components=secrets > "$XDG_RUNTIME_DIR/keyring.log" 2>&1 &
keyring_pid=$!
gdbus wait --session --timeout 15 org.freedesktop.secrets
export SKYBRIDGE_CREDENTIAL_PROBE_SERVICE="skybridge-validation-$$"
printf '%s' 'existing-test-secret' | secret-tool store --label='SkyBridge validation' \
    service "$SKYBRIDGE_CREDENTIAL_PROBE_SERVICE" username migration
printf '%s' 'preserved-test-secret' | secret-tool store --label='SkyBridge validation' \
    service "$SKYBRIDGE_CREDENTIAL_PROBE_SERVICE" username untouched
"$CARGO_TARGET_DIR/$profile/examples/credential_store_probe"
"$CARGO_TARGET_DIR/$profile/examples/desktop_runtime_probe"
"$CARGO_TARGET_DIR/$profile/examples/native_ui_probe"

# Launch the normal application, observe its actual X11 window, and request the
# same graceful quit action available to desktop users (Ctrl+Q).
"$CARGO_TARGET_DIR/$profile/skybridge-compass" > "$XDG_RUNTIME_DIR/application.log" 2>&1 &
app_pid=$!
if ! timeout 30 xdotool search --sync --onlyvisible --pid "$app_pid" > "$XDG_RUNTIME_DIR/windows"; then
    cat "$XDG_RUNTIME_DIR/application.log" >&2
    exit 1
fi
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
printf '%s\n' 'NATIVE_RUNTIME_CHECK_COMPLETED: credentials, X11 pixels, H.264 decode, GUI startup and graceful shutdown'
