//! The main window's presentation, shared by the authenticated application and native UI qualification.
use crate::{
    AppSettings, DashboardPage, DevicesPage, MonitorPage, NavItemModel, RemotePage, SettingsPage,
    ShellVariant, SidebarFooterModel, SidebarModel, SidebarParts, TransfersPage, UsbPage,
    build_sidebar, shell_layout_metrics,
};
use gtk::prelude::*;
use gtk4 as gtk;
use libadwaita as adw;
use std::rc::Rc;

pub struct DesktopWindow {
    pub main_paned: gtk::Box,
    pub sidebar: Rc<SidebarParts>,
    pub view_stack: adw::ViewStack,
    pub dashboard_page: Rc<DashboardPage>,
    pub devices_page: Rc<DevicesPage>,
    pub transfers_page: Rc<TransfersPage>,
    pub usb_page: Rc<UsbPage>,
    pub remote_page: Rc<RemotePage>,
    pub monitoring_page: Rc<MonitorPage>,
    pub settings_page: Rc<SettingsPage>,
}

impl DesktopWindow {
    pub fn new(window: &adw::ApplicationWindow, settings: &AppSettings) -> Result<Self, String> {
        let shell_metrics = shell_layout_metrics(ShellVariant::Runtime);

        // Main horizontal split
        let main_paned = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(0)
            .hexpand(true)
            .vexpand(true)
            .margin_start(shell_metrics.content_inset)
            .margin_end(shell_metrics.content_inset)
            .margin_top(shell_metrics.content_inset)
            .margin_bottom(shell_metrics.content_inset)
            .build();
        main_paned.set_halign(gtk::Align::Fill);
        main_paned.set_valign(gtk::Align::Fill);
        main_paned.set_overflow(gtk::Overflow::Hidden);

        // Sidebar
        let sidebar = Rc::new(create_sidebar());
        landmark(&sidebar.widget, "sidebar");
        for (id, button) in &sidebar.nav_buttons {
            landmark(button, &format!("nav-{id}"));
        }
        main_paned.append(&sidebar.widget);

        // Content area with view stack
        let view_stack = adw::ViewStack::builder().build();
        view_stack.add_css_class("content-stack");
        view_stack.set_hexpand(true);
        view_stack.set_vexpand(true);

        // Add pages
        let dashboard_page = Rc::new(DashboardPage::new());
        dashboard_page.apply_top_bar_settings(&settings.appearance);
        view_stack.add_titled(&dashboard_page.widget, Some("dashboard"), "Main Console");

        let devices_page = Rc::new(DevicesPage::new());
        devices_page.set_local_device_name(&settings.device.name);
        devices_page.apply_device_presentation(&settings.appearance);
        devices_page.set_memory_optimization(settings.monitoring.optimize_memory);
        view_stack.add_titled(&devices_page.widget, Some("devices"), "Device Discovery");

        let transfers_page = Rc::new(TransfersPage::new());
        view_stack.add_titled(&transfers_page.widget, Some("transfers"), "File Transfer");
        let usb_page = Rc::new(UsbPage::new());
        view_stack.add_titled(&usb_page.widget, Some("usb"), "USB Management");

        let remote_page = Rc::new(RemotePage::new());
        view_stack.add_titled(&remote_page.widget, Some("remote"), "Remote Desktop");

        let monitoring_page = Rc::new(MonitorPage::new());
        monitoring_page.apply_settings(&settings.monitoring);
        view_stack.add_titled(
            &monitoring_page.widget,
            Some("monitoring"),
            "System Monitor",
        );

        let settings_page = Rc::new(
            SettingsPage::new(settings)
                .map_err(|error| format!("failed to construct settings page: {error}"))?,
        );
        view_stack.add_titled(&settings_page.widget, Some("settings"), "Settings");

        // The weather, network indicators and appearance menu belong to the window,
        // so navigating must neither restart the scene nor remove its controls.
        let page_headers = gtk::Stack::builder().hexpand(true).build();
        let empty = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        empty.set_height_request(44);
        page_headers.add_named(&empty, Some("dashboard"));
        for (name, root, header) in [
            ("devices", &devices_page.widget, &devices_page.header),
            ("usb", &usb_page.widget, &usb_page.header),
            ("transfers", &transfers_page.widget, &transfers_page.header),
            ("remote", &remote_page.widget, &remote_page.header),
            (
                "monitoring",
                &monitoring_page.widget,
                &monitoring_page.header,
            ),
        ] {
            root.remove(header);
            header.add_css_class("page-context-bar");
            page_headers.add_named(header, Some(name));
        }
        // The settings heading belongs to its detail view, below the common status bar.
        page_headers.add_named(
            &gtk::Box::new(gtk::Orientation::Horizontal, 0),
            Some("settings"),
        );
        settings_page.header.add_css_class("settings-editor-header");
        view_stack
            .bind_property("visible-child-name", &page_headers, "visible-child-name")
            .sync_create()
            .build();
        let titlebar = crate::components::desktop_titlebar(window, &page_headers);
        let detail = gtk::Box::new(gtk::Orientation::Vertical, 0);
        detail.set_hexpand(true);
        detail.append(&titlebar);
        dashboard_page.widget.remove(&dashboard_page.shell_bar);
        dashboard_page.shell_bar.add_css_class("shared-status-bar");
        detail.append(&dashboard_page.shell_bar);
        landmark(&view_stack, "body");
        landmark(&dashboard_page.shell_bar, "status-bar");
        detail.append(&view_stack);
        main_paned.append(&detail);
        Ok(Self {
            main_paned,
            sidebar,
            view_stack,
            dashboard_page,
            devices_page,
            transfers_page,
            usb_page,
            remote_page,
            monitoring_page,
            settings_page,
        })
    }
}

/// Create sidebar navigation
fn create_sidebar() -> SidebarParts {
    let shell_metrics = shell_layout_metrics(ShellVariant::Runtime);
    let model = SidebarModel {
        title: crate::utils::app_name(),
        subtitle: crate::utils::text("Next-Gen Cross-Platform Connection Experience"),
        device_label: format!(
            "{} · Linux",
            hostname::get()
                .map(|h| h.to_string_lossy().to_string())
                .unwrap_or_else(|_| "Linux device".to_string())
        ),
        items: vec![
            NavItemModel {
                id: "dashboard",
                icon_name: "go-home-symbolic",
                label: crate::utils::text("Main Console"),
                selected: true,
            },
            NavItemModel {
                id: "devices",
                icon_name: "system-search-symbolic",
                label: crate::utils::text("Device Discovery"),
                selected: false,
            },
            NavItemModel {
                id: "usb",
                icon_name: "usb-symbolic",
                label: crate::utils::text("USB Management"),
                selected: false,
            },
            NavItemModel {
                id: "transfers",
                icon_name: "folder-symbolic",
                label: crate::utils::text("File Transfer (Post-Quantum Security)"),
                selected: false,
            },
            NavItemModel {
                id: "remote",
                icon_name: "video-display-symbolic",
                label: crate::utils::text("Remote Desktop (Post-Quantum Security)"),
                selected: false,
            },
            NavItemModel {
                id: "monitoring",
                icon_name: "utilities-system-monitor-symbolic",
                label: crate::utils::text("System Monitor"),
                selected: false,
            },
            NavItemModel {
                id: "settings",
                icon_name: "preferences-system-symbolic",
                label: crate::utils::text("Settings"),
                selected: false,
            },
        ],
        footer: SidebarFooterModel {
            avatar_text: "U".to_string(),
            display_name: "Not signed in".to_string(),
            secondary_text: "ID: -".to_string(),
            show_settings_button: true,
        },
        width_request: shell_metrics.sidebar_width,
    };
    build_sidebar(ShellVariant::Runtime, &model)
}

/// Stable widget names for assistive inspection and the native visual contract.
/// Only identifiers explicitly assigned here or in the page builders are exported.
pub fn landmark(widget: &impl IsA<gtk::Widget>, id: &str) {
    widget.set_widget_name(&format!("sb-ui-{id}"));
}

pub fn find_landmark(root: &gtk::Widget, id: &str) -> Option<gtk::Widget> {
    let name = format!("sb-ui-{id}");
    fn find(widget: &gtk::Widget, name: &str) -> Option<gtk::Widget> {
        if widget.widget_name().as_str() == name {
            return Some(widget.clone());
        }
        let mut child = widget.first_child();
        while let Some(w) = child {
            child = w.next_sibling();
            if let Some(hit) = find(&w, name) {
                return Some(hit);
            }
        }
        None
    }
    find(root, &name)
}

/// Observe only the allocated, mapped desktop. Labels, inputs and account data
/// are intentionally outside the geometry format.
pub fn window_geometry(
    window: &adw::ApplicationWindow,
    root: &gtk::Box,
    pages: &adw::ViewStack,
) -> Result<serde_json::Value, &'static str> {
    let surface = window.surface().ok_or("window surface unavailable")?;
    let width = surface.width();
    let height = surface.height();
    if !root.is_mapped() || width <= 1 || height <= 1 || root.width() <= 1 {
        return Err("desktop layout has not been allocated");
    }
    let mut bounds = std::collections::BTreeMap::<String, Vec<[f32; 4]>>::new();
    let mut selected = Vec::new();
    fn visit(
        widget: &gtk::Widget,
        window: &adw::ApplicationWindow,
        bounds: &mut std::collections::BTreeMap<String, Vec<[f32; 4]>>,
        selected: &mut Vec<String>,
    ) {
        if !widget.is_mapped() {
            return;
        }
        if let Some(id) = widget.widget_name().strip_prefix("sb-ui-")
            && let Some(rect) = widget.compute_bounds(window)
            && rect.width() > 0.
            && rect.height() > 0.
        {
            bounds.entry(id.to_owned()).or_default().push([
                rect.x(),
                rect.y(),
                rect.width(),
                rect.height(),
            ]);
            if widget.has_css_class("selected")
                || widget
                    .downcast_ref::<gtk::ToggleButton>()
                    .is_some_and(|w| w.is_active())
            {
                selected.push(id.to_owned());
            }
        }
        let mut child = widget.first_child();
        while let Some(w) = child {
            child = w.next_sibling();
            visit(&w, window, bounds, selected);
        }
    }
    visit(root.upcast_ref(), window, &mut bounds, &mut selected);
    let (tx, ty) = window.surface_transform();
    for boxes in bounds.values_mut() {
        for rect in boxes {
            rect[0] += tx as f32;
            rect[1] += ty as f32;
        }
    }
    Ok(serde_json::json!({
        "surfaceTransform":[tx,ty], "viewport": [width, height], "scale": crate::theme::rendered_scale(window),
        "page": pages.visible_child_name().ok_or("no visible page")?.as_str(),
        "landmarks": bounds, "selected": selected,
        "desktopFont": window.settings().gtk_font_name().as_deref(),
    }))
}
