# Mac-Derived Ubuntu UI Standard

This document defines the Ubuntu visual standard derived from the mac SwiftUI/AppKit implementation and the synthetic mac baseline captures.

Rule:

- mac Swift and baseline screenshots are the visual source of truth.
- Ubuntu runtime and capture must implement the same component semantics through shared GTK builders.
- Platform-native defaults are allowed only when they do not change the shell, panel, row, or typography language.

## Standard Layers

### Shell

- Outer shell frame:
  - margin: `26`
  - radius: `28`
- Content inset:
  - inset: `34`
  - shell frame and content inset are overlay siblings, not nested additive padding
- Sidebar:
  - width: `246`
  - inner padding: `18`
  - brand copy width and nav copy width are separate metrics
- Top bar:
  - height: `56`
  - radius: `18`
  - horizontal padding: `20`
- Page content:
  - stack gap: `16`
  - horizontal gutter: `24`
  - bottom gutter: `24`

### Typography

- The normal Linux window follows its GTK desktop font and responds to a font change
  while the window is open. Preserve the Mac hierarchy, line breaks, and proportional
  control geometry across the available typefaces. Code values retain their monospace role.
- The 15 archived fixtures use their own fixed family and sample data. Validate the
  current signed Mac and normal Linux main windows separately at equivalent logical sizes.
- Title and value text must not rely on arbitrary intermediate Linux font weights alone.
- Capture typography should prefer:
  - semantic classes per role
  - single-line labels where the mac baseline is single-line
  - controlled ellipsis instead of uncontrolled wrapping

### Material Ladder

- Shell frame:
  - milky outer shell with soft stroke
- Top bar:
  - freestanding rounded glass strip
- Panel:
  - outer glass shell plus softer inner face
- Row:
  - darker inner subcard with subtle highlight

### Row Semantics

- Settings rows:
  - title left
  - value or accessory right
  - single-line in capture unless the mac baseline clearly wraps
- Account summary:
  - avatar
  - title/subtitle stack
  - CTA capsule
- USB and list rows:
  - title/subtitle stack
  - trailing badge
  - subtitle single-line in capture

## Code Ownership

- Shell metrics and shell structure:
  - [`skybridge-ui/src/components/shell.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/shell.rs)
- Panel and prompt surfaces:
  - [`skybridge-ui/src/components/surface.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/surface.rs)
- Rows and list semantics:
  - [`skybridge-ui/src/components/row.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/row.rs)
- Tokens, typography, and material styling:
  - [`skybridge-ui/src/utils/style.css`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/utils/style.css)
- GTK rendering preferences and CSS bootstrap:
  - [`skybridge-ui/src/utils/mod.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/utils/mod.rs)

## Enforcement

- Before changing Ubuntu UI, check:
  - [`docs/mac-baseline/swift-to-gtk-parity-map.md`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/docs/mac-baseline/swift-to-gtk-parity-map.md)
  - this file
- Prefer shared builders over page-local widget trees.
- Runtime and capture should converge through the same primitives first, then tune visual details.
