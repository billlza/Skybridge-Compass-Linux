# Swift-to-GTK Parity Map

This document is the source-of-truth bridge between the mac SwiftUI/AppKit UI and the Ubuntu GTK/libadwaita implementation.

Rule:

- Only Ubuntu code changes are allowed.
- mac source remains read-only reference input.
- Runtime GTK UI and capture fixtures must prefer shared Ubuntu builders before page-local widget trees.

## Reference Sources

Primary mac reference sources:

- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/SkyBridgeCompassApp.swift`
- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/ThemeConfiguration.swift`
- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/GlassSidebar.swift`
- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/Dashboard/TopBar/TopNavigationBarView.swift`
- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/Dashboard/DashboardView.swift`
- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/Dashboard/Sections/DashboardContentView.swift`
- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/Dashboard/Sections/DeviceDiscoveryPanelView.swift`
- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/Dashboard/Sections/RemoteSessionsPanelView.swift`
- `/Users/bill/Desktop/SkyBridge Compass Pro release/Sources/SkyBridgeCompassApp/Views/LiquidGlassUserArea.swift`

## Shared Ubuntu Primitives

Ubuntu shared primitives introduced for parity:

- Shell builders: [`skybridge-ui/src/components/shell.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/shell.rs)
- Surface builders: [`skybridge-ui/src/components/surface.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/surface.rs)
- Row builders: [`skybridge-ui/src/components/row.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/row.rs)
- Appearance persistence and helpers: [`skybridge-ui/src/settings/state.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/settings/state.rs), [`skybridge-ui/src/utils/mod.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/utils/mod.rs)

## Mapping

### Application shell

- mac reference:
  - `SkyBridgeCompassApp.swift`
  - `DashboardView.swift`
- Ubuntu implementation:
  - [`skybridge-app/src/main.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-app/src/main.rs)
  - [`skybridge-ui/src/components/shell.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/shell.rs)
- Shared behavior:
  - Fixed sidebar on the left
  - Custom top bar instead of default desktop chrome
  - Rounded outer shell with translucent panel language
- mac-only behavior not copied literally:
  - `WindowGroup`
  - hidden title bar APIs
  - `NSWindow` toolbar/title-bar integration

### Theme and appearance

- mac reference:
  - `ThemeConfiguration.swift`
- Ubuntu implementation:
  - [`skybridge-ui/src/settings/state.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/settings/state.rs)
  - [`skybridge-ui/src/utils/mod.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/utils/mod.rs)
  - [`skybridge-ui/src/utils/style.css`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/utils/style.css)
- Shared behavior:
  - Persistent appearance mode
  - Shared shell/card/border/accent semantic tokens
- mac-only behavior not copied literally:
  - `Material` and `glassEffect`
  - AppKit vibrancy internals

### Sidebar

- mac reference:
  - `GlassSidebar.swift`
  - `LiquidGlassUserArea.swift`
- Ubuntu implementation:
  - [`skybridge-ui/src/components/shell.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/shell.rs)
  - [`skybridge-app/src/main.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-app/src/main.rs)
  - [`skybridge-app/src/ui_capture.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-app/src/ui_capture.rs)
- Shared behavior:
  - Brand block
  - Device subtitle block
  - Accent-colored selected nav state
  - Footer user card
- mac-only behavior not copied literally:
  - `matchedGeometryEffect`
  - AppKit hover/window behaviors

### Top bar

- mac reference:
  - `TopNavigationBarView.swift`
- Ubuntu implementation:
  - [`skybridge-ui/src/components/shell.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/shell.rs)
  - Runtime pages under [`skybridge-ui/src/pages`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/pages)
  - Capture shell in [`skybridge-app/src/ui_capture.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-app/src/ui_capture.rs)
- Shared behavior:
  - Title at left
  - Status capsule
  - Auxiliary chips and icon actions at right

### Panels and cards

- mac reference:
  - `DashboardContentView.swift`
  - `DeviceDiscoveryPanelView.swift`
  - `RemoteSessionsPanelView.swift`
- Ubuntu implementation:
  - [`skybridge-ui/src/components/surface.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/surface.rs)
  - [`skybridge-ui/src/pages/dashboard.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/pages/dashboard.rs)
  - [`skybridge-ui/src/pages/remote.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/pages/remote.rs)
  - [`skybridge-ui/src/pages/monitor.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/pages/monitor.rs)
- Shared behavior:
  - Rounded translucent surfaces
  - Secondary summary label in panel header
  - Dense but consistent spacing rhythm

### Rows

- mac reference:
  - `DeviceDiscoveryPanelView.swift`
  - `RemoteSessionsPanelView.swift`
- Ubuntu implementation:
  - [`skybridge-ui/src/components/row.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/row.rs)
  - [`skybridge-ui/src/pages/devices.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/pages/devices.rs)
  - [`skybridge-ui/src/pages/transfers.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/pages/transfers.rs)
  - [`skybridge-ui/src/pages/usb.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/pages/usb.rs)
- Shared behavior:
  - Title/subtitle stack
  - Trailing chip or status
  - Tighter glass row appearance than stock Adwaita rows

### Prompt and modal layer

- mac reference:
  - visual semantics derived from the desktop shell and prompt hierarchy
- Ubuntu implementation:
  - [`skybridge-ui/src/components/surface.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-ui/src/components/surface.rs)
  - [`skybridge-app/src/main.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-app/src/main.rs)
  - [`skybridge-app/src/ui_capture.rs`](/Users/bill/Desktop/SkyBridge%20Compass%20Ubuntu/skybridge-app/src/ui_capture.rs)
- Shared behavior:
  - Custom scrim and prompt card
  - Incoming transfer and remote-control review cards rendered inside the app shell
- mac-only behavior not copied literally:
  - system-native AppKit sheets or popovers

## Validation

- Build gate:
  - `cargo check --bin skybridge-compass --all-features`
- Visual gate:
  - `python3 scripts/capture_ui_baseline.py`
- If mac Swift structure changes, update this document before changing GTK builders.
