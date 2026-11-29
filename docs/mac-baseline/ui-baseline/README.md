# UI Baseline Checklist (Pixel Parity)

Use fixed capture conditions:

- Window size: `1200x800`
- Theme: Light and Dark
- Locale: `en-US` (secondary pass: `zh-CN`)
- Scale factor: 100%
- Archived scenes use Liberation Sans, Droid Sans Fallback for CJK, and Liberation Mono for code values. The regular desktop honors its configured system font.
- Capture order: Login → Dashboard → Devices → Transfers → Settings → Tray/Notifications

Pages to capture:

1. Login
2. Dashboard
3. Devices
4. Transfers
5. Settings
6. Tray / notifications entry states

For each page, verify:

- Typography hierarchy (title/body/caption)
- Spacing/padding grid
- Corner radius and borders
- Interactive states (hover/pressed/disabled)
- Status colors and icon alignment

The 15 archived scenes have fixed sample data. The normal desktop uses the
current account and services. Compare its windows separately against the current
Mac product, including the visible controls at equivalent logical sizes.

The archived inputs predate the current settings window. The March 12 Mac
fixture at `6576e954a5bb7b9c42a367ba43f086d383e5f495` passes 12 of the
15 comparisons with no pixels exceeding the channel tolerance. Its Security,
Remote and Monitor scenes (010, 014 and 015) differ. For example, that
source includes an Account panel in
Security, while the archived PNG shows only Preferences and Security. The
current signed desktop has an interactive Permissions category with a
permission summary, details and help. Use the archived inputs for their
named scenarios and compare the ordinary desktop with a signed Mac main
window at the same logical scale. A failed pixel count identifies neither
a missing control nor the cause of the difference on its own.

The original March 9 producer revision is unknown. The reconstructed SwiftUI
scenes omit the later Account group in Security, use three compact session
cards and a centered preview in Remote, and put the four metric cards above
the snapshot panel in Monitor. To check all 15 on a Mac with Pillow, run
`python3 scripts/check_historical_mac_fixtures.py --mac-checkout /path/to/SkyBridge --out /tmp/skybridge-mac-control`.
The command reads the pinned source from Git, applies the documented scene
changes in a temporary directory, renders at native backing resolution, and
invokes the existing comparator. The Linux renderer does not consume those
outputs.

The historical `reports/latest` result needs a provenance check. All 15
retained `screenshots/ubuntu` images decode to the same visible RGB pixels as
their Mac counterparts. In imported revision `c209105`, the default capture
command supplied the Mac directory to the GTK application; the application
then displayed that scene's PNG instead of building its controls. The current
capture command passes no reference directory to the renderer. CI also
supplies an unrelated image to each scene in an isolated test and requires
that its native output stay byte-identical.

The archived PNGs have 1200×800 samples and record a 2400×1600 original backing
surface. GTK saves its own two-pixels-per-point render in `backing-2x/` beside
the logical PNGs. The exporter aligns the outer pixel centers when resolving the
backing surface, independently of the Mac images. Only the comparator reads the
expected pixels.

## Diff gate recommendation

- Default threshold: pixel mismatch ratio `<= 0.5%` per screenshot
- Hard fail threshold: pixel mismatch ratio `> 1.0%`
- Any mismatch in critical areas (primary buttons, status pills, error banners) is blocking even if global ratio passes

## Required artifact bundle

- Ubuntu screenshot set (light + dark)
- Mac baseline screenshot set (light + dark)
- Diff outputs and summary JSON
- Reviewer sign-off attached to release note / PR

## Capture naming + automated diff

- Capture manifest: `docs/mac-baseline/ui-baseline/capture-manifest.json`
- Screenshot naming: `<capture-id>.png` (for example `UI-CAP-001.png`)
- Directory layout (recommended):
  - `docs/mac-baseline/ui-baseline/screenshots/ubuntu/`
  - `docs/mac-baseline/ui-baseline/screenshots/mac/`
  - `docs/mac-baseline/ui-baseline/reports/<run-id>/`

Run automated diff:

```bash
python3 docs/mac-baseline/ui-baseline/compare_screenshots.py \
  --ubuntu-dir docs/mac-baseline/ui-baseline/screenshots/ubuntu \
  --mac-dir docs/mac-baseline/ui-baseline/screenshots/mac \
  --out-dir docs/mac-baseline/ui-baseline/reports/latest
```

Outputs:

- `summary.json`: machine-readable gate result
- `summary.md`: reviewer-friendly table
- `diff/*.png`: per-capture highlighted difference overlays

## Deterministic Ubuntu capture flow

The Ubuntu build now exposes a fixture-based capture mode for every matrix row, including:

- `UI-CAP-013`: USB inventory
- `UI-CAP-014`: Remote desktop sessions
- `UI-CAP-015`: Monitor snapshot

Generate the full Ubuntu screenshot set and diff it in one command:

```bash
python3 scripts/capture_ui_baseline.py --ubuntu-dir /tmp/skybridge-ui/screens --out-dir /tmp/skybridge-ui/comparison
```

Useful flags:

- `--capture-id UI-CAP-014` to run a single fixture
- `--skip-compare` to only emit Ubuntu PNGs
- `--skip-build` to reuse the last binary
- `--profile release` to test release rendering

Headless Linux runners are supported when `xvfb-run` is available; the script enables it automatically when `DISPLAY` is absent.
