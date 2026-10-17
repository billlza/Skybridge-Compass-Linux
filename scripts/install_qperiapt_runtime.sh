#!/usr/bin/env bash
set -euo pipefail

readonly release_version="0.1.5"
readonly release_tag="abi2-platforms-v0.1.5-r4"
readonly release_base_url="https://github.com/billlza/q-periapt/releases/download/${release_tag}"

usage() {
  printf 'Usage: %s --prefix ABSOLUTE_INSTALL_PREFIX\n' "$0" >&2
}

sha256_file() {
  local file_path=$1
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file_path" | awk '{print $1}'
  else
    printf 'A SHA-256 utility (sha256sum or shasum) is required.\n' >&2
    return 1
  fi
}

install_prefix=""
while (($# > 0)); do
  case "$1" in
    --prefix)
      (($# == 2)) || {
        usage
        exit 2
      }
      install_prefix=$2
      shift 2
      ;;
    *)
      usage
      exit 2
      ;;
  esac
done

if [[ -z "$install_prefix" || "$install_prefix" != /* || "$install_prefix" == "/" ]]; then
  printf '%s\n' '--prefix must be an absolute, non-root installation prefix.' >&2
  exit 2
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  printf 'The Q-Periapt runtime installer is supported only on Linux.\n' >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64 | amd64)
    target="x86_64-unknown-linux-gnu"
    archive_sha256="ba49aec9acaa49df8b5730c8b5806260e26f1483ef215d64df8d4b5a76afcc99"
    library_sha256="0274e5d698f1ce557a4fa3adb9640f2c0187614c0e407faa96ba18a9be191847"
    ;;
  aarch64 | arm64)
    target="aarch64-unknown-linux-gnu"
    archive_sha256="b081e490a516f2d428fc0ede37a32782444d298b60d26e12a699b54bb9e50cd9"
    library_sha256="ec055a355b1b30d09fd819b90d691a3549c9780f300a2bdb01d438b67a5667ee"
    ;;
  *)
    printf 'Q-Periapt ABI2 has no admitted Linux binary for architecture %s.\n' "$(uname -m)" >&2
    exit 1
    ;;
esac

archive_name="q-periapt-c-abi2-${release_version}-${target}.tar.gz"
archive_url="${release_base_url}/${archive_name}"
temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/skybridge-qperiapt-install.XXXXXXXX")
trap 'rm -rf -- "$temporary_root"' EXIT
archive_path="${temporary_root}/${archive_name}"

curl --fail --location --proto '=https' --tlsv1.2 --output "$archive_path" "$archive_url"
actual_archive_sha256=$(sha256_file "$archive_path")
if [[ "$actual_archive_sha256" != "$archive_sha256" ]]; then
  printf 'Q-Periapt archive digest mismatch: expected %s, got %s.\n' \
    "$archive_sha256" "$actual_archive_sha256" >&2
  exit 1
fi

tar --extract --gzip --file "$archive_path" --directory "$temporary_root" \
  --no-same-owner --no-same-permissions
distribution_root="${temporary_root}/q-periapt-c-abi2-${release_version}-${target}"
source_library="${distribution_root}/lib/libq_periapt_ffi.so.2"
if [[ ! -f "$source_library" || -L "$source_library" ]]; then
  printf 'The verified archive does not contain the expected regular ABI2 library.\n' >&2
  exit 1
fi
actual_library_sha256=$(sha256_file "$source_library")
if [[ "$actual_library_sha256" != "$library_sha256" ]]; then
  printf 'Q-Periapt library digest mismatch: expected %s, got %s.\n' \
    "$library_sha256" "$actual_library_sha256" >&2
  exit 1
fi
for required_file in LICENSE README.md MANIFEST.json SHA256SUMS; do
  if [[ ! -f "${distribution_root}/${required_file}" || -L "${distribution_root}/${required_file}" ]]; then
    printf 'The verified archive is missing regular metadata file %s.\n' "$required_file" >&2
    exit 1
  fi
done
for required_directory in LICENSES THIRD_PARTY; do
  if [[ ! -d "${distribution_root}/${required_directory}" || -L "${distribution_root}/${required_directory}" ]]; then
    printf 'The verified archive is missing real metadata directory %s.\n' "$required_directory" >&2
    exit 1
  fi
done

library_directory="${install_prefix}/lib/skybridge-compass/qperiapt"
installed_library="${library_directory}/libq_periapt_ffi.so.2"
install -d -m 0755 "$library_directory"
if [[ -e "$installed_library" || -L "$installed_library" ]]; then
  if [[ ! -f "$installed_library" || -L "$installed_library" ]]; then
    printf 'Refusing to replace a non-regular runtime path: %s\n' "$installed_library" >&2
    exit 1
  fi
  installed_sha256=$(sha256_file "$installed_library")
  if [[ "$installed_sha256" != "$library_sha256" ]]; then
    printf 'Refusing to overwrite a different Q-Periapt runtime at %s.\n' "$installed_library" >&2
    exit 1
  fi
else
  install -m 0444 "$source_library" "$installed_library"
fi

installed_link_count=$(stat -c '%h' -- "$installed_library")
installed_owner_uid=$(stat -c '%u' -- "$installed_library")
installed_mode=$(stat -c '%a' -- "$installed_library")
if [[ "$installed_link_count" != "1" ]]; then
  printf 'Installed Q-Periapt runtime must have exactly one hard link: %s\n' \
    "$installed_library" >&2
  exit 1
fi
if [[ "$installed_owner_uid" != "0" && "$installed_owner_uid" != "$EUID" ]]; then
  printf 'Installed Q-Periapt runtime has an unsafe owner: %s\n' "$installed_library" >&2
  exit 1
fi
if (( (8#$installed_mode & 0022) != 0 )); then
  printf 'Installed Q-Periapt runtime must not be group- or world-writable: %s\n' \
    "$installed_library" >&2
  exit 1
fi

license_directory="${install_prefix}/share/licenses/skybridge-compass/qperiapt-${release_tag#abi2-platforms-v}"
if [[ -e "$license_directory" || -L "$license_directory" ]]; then
  if [[ ! -d "$license_directory" || -L "$license_directory" ]]; then
    printf 'Refusing a non-directory Q-Periapt metadata path: %s\n' "$license_directory" >&2
    exit 1
  fi
else
  if ! install -d -m 0755 "$license_directory" || ! install -m 0444 \
    "${distribution_root}/LICENSE" \
    "${distribution_root}/README.md" \
    "${distribution_root}/MANIFEST.json" \
    "${distribution_root}/SHA256SUMS" \
    "$license_directory" || ! cp -R \
    "${distribution_root}/LICENSES" "${distribution_root}/THIRD_PARTY" "$license_directory"; then
    printf 'Q-Periapt metadata installation failed at %s; partial installation retained.\n' \
      "$license_directory" >&2
    exit 1
  fi
fi
for installed_file in LICENSE README.md MANIFEST.json SHA256SUMS; do
  if [[ ! -f "${license_directory}/${installed_file}" || -L "${license_directory}/${installed_file}" ]]; then
    printf 'Installed Q-Periapt metadata is incomplete at %s.\n' "$license_directory" >&2
    exit 1
  fi
  if ! cmp -- "${distribution_root}/${installed_file}" "${license_directory}/${installed_file}"; then
    printf 'Installed Q-Periapt metadata differs from the selected release at %s/%s.\n' \
      "$license_directory" "$installed_file" >&2
    exit 1
  fi
done
for installed_directory in LICENSES THIRD_PARTY; do
  if [[ ! -d "${license_directory}/${installed_directory}" || -L "${license_directory}/${installed_directory}" ]]; then
    printf 'Installed Q-Periapt metadata is incomplete at %s.\n' "$license_directory" >&2
    exit 1
  fi
  if ! diff --brief --recursive --no-dereference -- \
    "${distribution_root}/${installed_directory}" "${license_directory}/${installed_directory}"; then
    printf 'Installed Q-Periapt metadata tree differs from the selected release at %s/%s.\n' \
      "$license_directory" "$installed_directory" >&2
    exit 1
  fi
done
unexpected_metadata=$(find "$license_directory" -mindepth 1 -maxdepth 1 \
  ! -name LICENSE ! -name README.md ! -name MANIFEST.json ! -name SHA256SUMS \
  ! -name LICENSES ! -name THIRD_PARTY -print -quit)
if [[ -n "$unexpected_metadata" ]]; then
  printf 'Installed Q-Periapt metadata contains an unexpected entry: %s\n' "$unexpected_metadata" >&2
  exit 1
fi

printf 'Installed verified Q-Periapt ABI2 runtime: %s\n' "$installed_library"
printf 'SHA-256: %s\n' "$library_sha256"
printf 'Release: %s\nMetadata: %s\n' "$release_tag" "$license_directory"
