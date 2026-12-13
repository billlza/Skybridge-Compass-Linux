#!/usr/bin/env bash
set -euo pipefail

base=$(cd -- "$(dirname -- "$0")" && pwd)
case "$base" in *:*) echo "Extract to a path without a colon for XDG data lookup." >&2; exit 2 ;; esac
export XDG_DATA_DIRS="$base/share:${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"
export SKYBRIDGE_QPERIAPT_LIBRARY="$base/lib/skybridge-compass/qperiapt/libq_periapt_ffi.so.2"
export GSETTINGS_SCHEMA_DIR="$base/share/glib-2.0/schemas"
# The application admits Q only when requested and supported by the host.
# A non-Q launch does not load a substitute KEM from the system.
test -r "$GSETTINGS_SCHEMA_DIR/gschemas.compiled"
if [[ -d "$base/runtime" ]]; then
    # Keep the loader private to this process. Helpers use their own system
    # libraries and the application still reads the host's /etc/os-release.
    case "$base" in *';'*) echo "Extract to a path without a semicolon for the private loader." >&2; exit 2 ;; esac
    exec "$base/runtime/loader" --inhibit-cache --library-path "$base/runtime" "$base/bin/skybridge-compass" "$@"
fi
exec "$base/bin/skybridge-compass" "$@"
