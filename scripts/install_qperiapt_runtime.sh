#!/usr/bin/env bash
set -euo pipefail

readonly release_version="0.2.0"
readonly release_tag="abi2-platforms-v0.2.0"
readonly release_base_url="https://github.com/billlza/q-periapt/releases/download/${release_tag}"

usage() {
  printf 'Usage: %s --prefix ABSOLUTE_INSTALL_PREFIX [--archive RELEASE_ARCHIVE]\n' "$0" >&2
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
local_archive=""
while (($# > 0)); do
  if (($# < 2)) || [[ -z $2 ]]; then
    usage
    exit 2
  fi
  case "$1" in
    --prefix)  [[ -z $install_prefix ]] || { usage; exit 2; }; install_prefix=$2 ;;
    --archive) [[ -z $local_archive ]] || { usage; exit 2; }; local_archive=$2 ;;
    *) usage; exit 2 ;;
  esac
  shift 2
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
    archive_sha256="6fecb40b4f3390be5759c4f026865b25db19587102ef1a1c72cea5be4da8edb6"
    library_sha256="234a25bfca17d66fc108124dd23f62c189213408b08ff0a040d8a78e680e13e6"
    ;;
  aarch64 | arm64)
    target="aarch64-unknown-linux-gnu"
    archive_sha256="a89484c0c1007657111845b91a10dcef569ad7675f7043ad135c6e7a1a410381"
    library_sha256="94caeef8b679992bf7933dc7400e28660db0c07822c36faba86868779e13c32e"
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

if [[ -n $local_archive ]]; then
  if [[ ! -f $local_archive || -L $local_archive ]]; then
    echo 'The supplied archive must be a regular, non-symlink file.' >&2
    exit 1
  fi
  # Verify and extract the same private copy even if the caller changes its input.
  cp -- "$local_archive" "$archive_path"
else
  curl --fail --location --proto '=https' --tlsv1.2 --output "$archive_path" "$archive_url"
fi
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
if [[ -e $library_directory || -L $library_directory ]]; then
  if [[ ! -d $library_directory || -L $library_directory ]]; then
    echo "The runtime directory must be a real directory: $library_directory" >&2
    exit 1
  fi
  directory_owner=$(stat -c '%u' -- "$library_directory")
  directory_mode=$(stat -c '%a' -- "$library_directory")
  if [[ $directory_owner != 0 && $directory_owner != "$EUID" ]] || (( (8#$directory_mode & 0022) != 0 )); then
    echo "The existing runtime directory has an unsafe owner or write permissions: $library_directory" >&2
    exit 1
  fi
else
  install -d -m 0755 "$library_directory"
fi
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
