#!/usr/bin/env bash
# Run in a clean, disposable userspace with no build-system libraries mounted.
set -euo pipefail
source /etc/os-release
test "$ID" = ubuntu
test "$VERSION_ID" = "$1"
if (( EUID == 0 )); then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends dbus-x11 xauth xvfb xdotool x11-xkb-utils xkb-data \
      gnome-keyring libsecret-tools libglib2.0-bin python3 fonts-dejavu-core adwaita-icon-theme \
      ca-certificates gsettings-desktop-schemas > /tmp/desktop-packages.log
    # Give this disposable container a normal desktop login, home and bus identity.
    dbus-uuidgen --ensure
    # Minimal containers do not run the boot-time X11 directory setup.
    if [[ ! -e /tmp/.X11-unix ]]; then install -d -m 1777 /tmp/.X11-unix; fi
    useradd --create-home --shell /bin/bash desktop
    exec runuser -u desktop -- bash "$0" "$@"
fi
echo "Verifying Ubuntu $VERSION_ID desktop as $(id -un)"
tar -C "$HOME" -xzf /tmp/compat.tar.gz
product="$HOME/skybridge-linux-$(uname -m)"
(cd "$product" && sha256sum -c --quiet SHA256SUMS)
# Verify late-loaded POSIX libraries against the packaged loader, independently
# of the Rust test runner's additional shared objects.
for library in libpthread.so.0 libdl.so.2 librt.so.1; do
    "$product/runtime/loader" --inhibit-cache --library-path "$product/runtime" \
        --list "$product/runtime/$library"
done
export SKYBRIDGE_ISOLATED_DISPLAY=1 XDG_SESSION_TYPE=x11 GSK_RENDERER=cairo
export SKYBRIDGE_RUNTIME_APP="$product/launch.sh"
export SKYBRIDGE_QPERIAPT_LIBRARY="$product/lib/skybridge-compass/qperiapt/libq_periapt_ffi.so.2"
export XDG_RUNTIME_DIR=/tmp/xdg-runtime XDG_DATA_HOME=/tmp/data XDG_CONFIG_HOME=/tmp/config XDG_CACHE_HOME=/tmp/cache
(umask 077; mkdir "$XDG_RUNTIME_DIR" "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME")
run_test() {
    local name="p2p::driver::tests::$1"
    "$product/runtime/loader" --inhibit-cache --library-path "$product/runtime:/tmp/test-libraries" /tmp/handshake-tests \
        --exact "$name" | tee /tmp/test-result
    grep -Fq "test $name ... ok" /tmp/test-result
}
# Test the codecs shipped with the private loader. The same executable
# exercises both codec passes and actual per-file consent over encrypted MAIN.
(
    export SKYBRIDGE_TEST_AUDIO_FIXTURES=/work/audio-fixtures
    export SKYBRIDGE_TEST_AUDIO_PROFILE=both
    "$product/runtime/loader" --inhibit-cache --library-path "$product/runtime:/tmp/test-libraries" /tmp/handshake-tests \
        --nocapture media::playback::lossless::tests p2p::tcp_control::audio_tests | tee /tmp/audio-result
    grep -Fq 'Installed audio profile both, verified 32 FLAC and 24 ALAC PCM pairs, 4 invalid inputs denied' /tmp/audio-result
    grep -Fq 'overlapping_receivers_do_not_alias_a_later_decoder_file ... ok' /tmp/audio-result
    grep -Fq 'compressed_files_use_real_approval_and_receipts_but_never_substitute_for_output ... ok' /tmp/audio-result
    grep -Fq 'encrypted_mobile_capture_must_pass_roster_and_one_stream_consent ... ok' /tmp/audio-result
    grep -Fq 'original_wave_has_a_private_receipt_and_never_claims_missing_hardware_playback ... ok' /tmp/audio-result
    # One live stream, one WAVE and three compressed inputs per suite.
    test "$(grep -Fc 'Audio MAIN negotiated X25519Aes256GcmEd25519 with Ed25519' /tmp/audio-result)" -eq 5
    if [[ "$VERSION_ID" == 22.04 ]]; then
        test "$(grep -Fc 'Audio MAIN negotiated MlKem768Aes256GcmMlDsa65 with MlDsa65' /tmp/audio-result)" -eq 5
        test "$(grep -Fc 'Audio MAIN negotiated ' /tmp/audio-result)" -eq 10
    else
        test "$(grep -Fc 'Audio MAIN negotiated ' /tmp/audio-result)" -eq 5
    fi
)
run_test test_handshake_classic
case "$VERSION_ID" in
    20.04)
        # The ordinary client must also launch when the optional ABI is absent.
        mv "$SKYBRIDGE_QPERIAPT_LIBRARY" /tmp/unused-abi2.so
        # Keep the container unprivileged. Only the isolated credential
        # service receives this dependency path, never the application.
        export SKYBRIDGE_TEST_KEYRING_LOADER="$product/runtime/loader"
        echo 'Ubuntu 20.04 app with the Ubuntu 24.04 test Secret Service'
        phase=--cold-session ;;
    22.04)
        run_test test_handshake_v2_fs_pqc
        SB_ENABLE_QPERIAPT=1 SKYBRIDGE_TEST_RETAINED_ABI2=1 run_test responder_capabilities_follow_the_frozen_session_after_identity_restore
        phase=--policy-session ;;
    *) exit 2 ;;
esac
echo "Starting Ubuntu $VERSION_ID private display and session bus"
# xvfb-run opens the error path itself. A desktop user cannot reopen the
# root-owned pipe that Docker supplied as stderr to the container entrypoint.
exercise_profile() {
    local status=0
    xvfb-run -a -e "$XDG_RUNTIME_DIR/xvfb.log" -s '-screen 0 1280x800x24 -nolisten tcp' \
        dbus-run-session -- bash scripts/native-runtime-check.sh "$1" || status=$?
    if [[ -s "$XDG_RUNTIME_DIR/xvfb.log" ]]; then cat "$XDG_RUNTIME_DIR/xvfb.log" >&2; fi
    return "$status"
}
exercise_profile "$phase"
if [[ "$VERSION_ID" = 22.04 ]]; then
    # Use the same enrolled profile in three independent app launches.
    # Only the extracted test copy in this container is changed.
    identity="$XDG_DATA_HOME/compass/p2p_identity.json"
    sha256sum "$identity" > "$XDG_DATA_HOME/enrolled.sha256"
    mv "$SKYBRIDGE_QPERIAPT_LIBRARY" "$XDG_DATA_HOME/unused-abi2.so"
    export XDG_RUNTIME_DIR=/tmp/xdg-no-provider
    mkdir -m 700 "$XDG_RUNTIME_DIR"
    run_test test_handshake_v2_fs_pqc
    exercise_profile --cold-session
    sha256sum --check --status "$XDG_DATA_HOME/enrolled.sha256"
    mv "$XDG_DATA_HOME/unused-abi2.so" "$SKYBRIDGE_QPERIAPT_LIBRARY"
    (cd "$product" && sha256sum -c --quiet SHA256SUMS)
    export XDG_RUNTIME_DIR=/tmp/xdg-restored
    mkdir -m 700 "$XDG_RUNTIME_DIR"
    exercise_profile --policy-session
    sha256sum --check --status "$XDG_DATA_HOME/enrolled.sha256"
    echo 'QPERIAPT_INACTIVE_REOPEN_VERIFIED: provider absent, ordinary reopen, original identity revalidated'
fi
