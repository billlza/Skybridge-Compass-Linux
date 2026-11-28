#!/usr/bin/env bash
set -euo pipefail

base=$(cd -- "$(dirname -- "$0")" && pwd)
export SKYBRIDGE_QPERIAPT_LIBRARY="$base/lib/skybridge-compass/qperiapt/libq_periapt_ffi.so.2"
export GSETTINGS_SCHEMA_DIR="$base/share/glib-2.0/schemas"
test -r "$SKYBRIDGE_QPERIAPT_LIBRARY"
test -r "$GSETTINGS_SCHEMA_DIR/gschemas.compiled"
exec "$base/bin/skybridge-compass" "$@"
