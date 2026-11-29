# Current desktop appearance

The Mac measurements cover the seven pages of the signed main window and all eight settings categories. The reference records the installed build and code signature, the screenshot SHA-256, native Accessibility bounds, and glyph outlines measured in the screenshot. Full captures from signed-in devices stay with the operator. The signed Chinese main-window captures can be independently projected with `scripts/export_current_mac_desktop.py --capture PRIVATE_CAPTURE --app SIGNED_APP --output NEW_REFERENCE`. The exporter checks the expected controls, signature, scene inventory, screenshot size and checksums.

The Linux desktop uses its system font. The current comparison measures the allocated controls in logical points and inspects the painted navigation and discovery glyphs in independently rendered screenshots. Both 1280 × 772 and 1024 × 680 windows must pass. Each control's size, position, spacing, or anchor has its own limit in `scripts/check_current_desktop.py`. This contract covers the sampled controls on each page. System font glyph pixels, live account text and live weather values vary.

## Capture the Durham package

Build and install the release archive on the campus host. Verify its packaged checksums and compare the running executable at `/proc/PID/exe` with the archive member. The capture requires xdotool and xwd. With an SSH-forwarded display, the X server may be on the operator machine. In that setup, read the verified drawable using xwd at the server and read the controls from the authenticated GTK process on Durham. Check the X11 PID and the D-Bus owner against the same running executable. From a shared private X11 display and session bus, run the capture as the signed-in user. The script checks both process owners, uses the ordinary application navigation and settings buttons, takes window captures, then restores the original category, page and size.

```sh
SKYBRIDGE_ISOLATED_DISPLAY=1 python3 scripts/capture_live_desktop.py --pid "$product_pid" --window "$owned_window" --out "$private_run/screens"
python3 scripts/check_current_desktop.py "$private_run/screens" --report "$private_run/current.json"
python3 scripts/current_desktop_evidence.py record --report "$private_run/current.json" \
  --source-archive "$private_run/source.tgz" --tested-tree "$source_tree" \
  --build-job "$build_job" --display-job "$display_job" --archive-sha256 "$archive_sha256" \
  --executable-sha256 "$verified_running_sha256" --output docs/current-desktop/durham.json
```

The receipt includes only measurements and digests. Changes to packaged sources, resources, dependencies or the Mac reference require fresh Durham evidence. Each native CI runner also measures both full-width transfer tabs and all six visible monitor tiles against the signed product. It clicks the padding of each transfer tab and checks the displayed page at both window sizes. Its negative controls displace the security refresh button and stretch the small-window gear. Missing captures or the wrong negative result fail the job.

## Archived comparison

The historical workflow uses the original fifteen Mac pictures, the original comparator and its 0.5% threshold. It consumes the tested archives of the specified current-product CI run and reports each archived scene independently. Release-branch dispatch supports the historical track of the Linux native workflow with the current-product run ID.
