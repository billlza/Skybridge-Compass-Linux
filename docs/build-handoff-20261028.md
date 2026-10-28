# Fresh-checkout audit, 2026-10-28

The first hosted validation of `71f11ccfebce1907b29c84468aa4045391f8d179`
failed because `skybridge-core/src/audio_streaming/mod.rs` declared `mod tests`
but no `tests.rs` was in the repository. The missing test module has now been
implemented against the already tracked Android/Apple wire fixtures; no test
declaration or validation gate was removed.

Ten tests cover all 31 original-format and 21 Opus captures, their recorded
digests and typed values, exact encoded bytes, every truncated capture, malformed
headers, format precision/layout, counter/size limits and the USB/Bluetooth
extensions. The two previously unformatted audio source files were formatted
with rustfmt without changing their protocol behavior. `cargo fmt --all --
--check` passes.

On the Mac audit host, the exact production audio module and its new tests passed
in an isolated Rust crate using the dependency versions from this repository's
Cargo.lock. This verifies the platform-neutral contract, not GTK, ALSA or native
Linux playback. The full Linux validation remains the existing
`.github/workflows/linux-native-validation.yml` Docker job; its new run must be
assessed separately.

All 11 literal Rust `include_str!`/`include_bytes!` resource references were present
in Git. The Q-Periapt runtime is an explicit external dependency, installed by
`scripts/install_qperiapt_runtime.sh` from the pinned R4 0.1.5 asset with archive
and library digest checks. The prior hosted job successfully built the native
validation image, including that installation, before hitting the missing test
module. This audit does not upgrade Q-Periapt or enable an unqualified audio
receiver. See the main README for native system dependencies and installation.
