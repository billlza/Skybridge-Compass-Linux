# macOS vs Ubuntu UI Gap Analysis (Flattened)

Date: 2026-03-10

This note complements the raw pixel-diff gate. The existing comparison report
counts alpha-channel differences, which overstates mismatch for translucent
macOS captures. The ratios below were recalculated after compositing both image
sets onto a white background before diffing.

## Summary

- Pixel-level 1:1 closure has **not** been reached yet.
- The Ubuntu login page is the closest match, but it is still materially off.
- The rest of the app is still in a **layout-system parity** phase rather than a
  final polish phase.

## Flattened mismatch ratios

| Capture | Page | State | Flattened mismatch |
|---|---|---|---:|
| UI-CAP-001 | Login | Idle | 36.864% |
| UI-CAP-002 | Login | Error | 39.764% |
| UI-CAP-011 | Tray / Notifications | Incoming transfer prompt | 93.931% |
| UI-CAP-003 | Dashboard | Discovering | 98.095% |
| UI-CAP-015 | Monitor | Live system snapshot | 98.350% |
| UI-CAP-009 | Settings | Default | 99.570% |
| UI-CAP-013 | USB | Attached device inventory | 99.662% |
| UI-CAP-007 | Transfers | Empty | 99.786% |
| UI-CAP-005 | Devices | Empty | 99.850% |
| UI-CAP-012 | Tray / Notifications | Remote control prompt | 99.941% |
| UI-CAP-004 | Dashboard | Connected + streaming | 99.972% |
| UI-CAP-014 | Remote | Trusted active sessions | 99.990% |
| UI-CAP-006 | Devices | Populated | 99.997% |
| UI-CAP-008 | Transfers | In-progress + completed | 99.997% |
| UI-CAP-010 | Settings | Security section | 99.999% |

Average flattened mismatch: **91.051%**

## What the numbers mean

These results indicate the remaining work is not limited to spacing, color, or
corner-radius tuning. The biggest deltas are:

1. **Application shell**
   - macOS uses a translucent glass shell with a distinct top bar and sidebar.
   - Ubuntu uses a flatter Adwaita shell with different section boundaries.
2. **Page information architecture**
   - Ubuntu pages expose different sections, controls, and content density.
   - Settings, dashboard, transfers, and remote views are especially different.
3. **Component language**
   - macOS uses capsule/chip-heavy controls and liquid-glass cards.
   - Ubuntu uses Adwaita rows, list boxes, and standard panel styling.
4. **Iconography and chrome**
   - Sidebar, top-bar controls, tray prompts, and state chips differ across most screens.

## Closure recommendation

Treat the remaining work in three phases:

1. **Shell parity**
   - Match sidebar width, header composition, top-bar chips, and material treatment.
2. **Page parity**
   - Align dashboard, settings, devices, transfers, remote, USB, and monitor page structure with macOS.
3. **Pixel polish**
   - Only after shell and page parity, tune spacing, typography, borders, radii, and colors to meet the 0.5% gate.
