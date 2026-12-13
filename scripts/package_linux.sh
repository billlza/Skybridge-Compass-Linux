#!/usr/bin/env bash
# Assemble a relocatable product from the native release binary and the admitted runtime.
set -euo pipefail

if (( $# < 2 || $# > 3 )) || [[ ! -f $1 || ! -x $1 ]]; then
  echo 'Usage: package_linux.sh RELEASE_EXECUTABLE OUTPUT_DIRECTORY [Q_PERIAPT_ARCHIVE]' >&2
  exit 2
fi
export LC_ALL=C
case "$(uname -sm)" in
  'Linux x86_64') arch=x86_64; elf_machine='Advanced Micro Devices X86-64' ;;
  'Linux aarch64') arch=aarch64; elf_machine='AArch64' ;;
  *) echo 'Packaging requires a supported native Linux host.' >&2; exit 1 ;;
esac
binary=$(realpath -- "$1")
actual_machine=$(readelf -h "$binary" | sed -n 's/^ *Machine: *//p')
if [[ $actual_machine != "$elf_machine" ]]; then
  echo "Release executable does not match the packaging host ($arch)." >&2
  exit 1
fi
project=$(cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p -- "$2"
output=$(cd -- "$2" && pwd)
stage=$(mktemp -d "$output/.skybridge-package.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
name="skybridge-linux-$arch"
bundle="$stage/$name"
install -D -m 0755 -- "$binary" "$bundle/bin/skybridge-compass"
install -m 0755 -- "$project/packaging/linux/launch.sh" "$bundle/launch.sh"
for size in 16x16 22x22 24x24 32x32 48x48 64x64 128x128 256x256 512x512 scalable; do
  if [[ $size == scalable ]]; then extension=svg; else extension=png; fi
  icon="hicolor/$size/apps/com.skybridge.compass.ubuntu.$extension"
  install -D -m 0644 -- "$project/packaging/linux/$icon" "$bundle/share/icons/$icon"
done
install -D -m 0644 -- "$project/packaging/linux/DesktopConnections.txt" \
  "$bundle/share/licenses/skybridge-compass/DesktopConnections.txt"
runtime_args=(--prefix "$bundle")
if (($# == 3)); then runtime_args+=(--archive "$3"); fi
"$project/scripts/install_qperiapt_runtime.sh" "${runtime_args[@]}"
python3 "$project/scripts/build_audio_decoders.py" --prefix "$bundle"

schemas="$bundle/share/glib-2.0/schemas"
schema_source=${SKYBRIDGE_SCHEMA_SOURCE_DIR:-/usr/share/glib-2.0/schemas}
install -d -m 0755 "$schemas"
for schema in org.gtk.gtk4.Settings.{ColorChooser,Debug,EmojiChooser,FileChooser} org.gnome.crypto.{cache,pgp}; do
  install -m 0644 "$schema_source/$schema.gschema.xml" "$schemas/"
done
glib-compile-schemas --strict "$schemas"
readelf -d "$binary" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p' > "$bundle/system-libraries.txt"
test -s "$bundle/system-libraries.txt"
(
  cd -- "$bundle"
  find . -type f ! -path './SHA256SUMS' -printf '%P\0' | sort -z | xargs -0 sha256sum -- > SHA256SUMS
  sha256sum --check --quiet SHA256SUMS
)
archive="SkyBridge-Linux-$arch.tar.gz"
tar --owner=0 --group=0 --numeric-owner -C "$stage" -czf "$stage/$archive" "$name"
# Publish only a complete archive, without replacing an existing result.
ln -- "$stage/$archive" "$output/$archive"
sha256sum -- "$output/$archive"
