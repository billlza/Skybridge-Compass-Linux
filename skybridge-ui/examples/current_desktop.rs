//! Render the shared production window in a disposable, service-free desktop profile.
use adw::prelude::AdwApplicationWindowExt;
use gtk::gdk::prelude::*;
use gtk::prelude::*;
use gtk4 as gtk;
use libadwaita as adw;
use skybridge_ui::desktop::{DesktopWindow, find_landmark, window_geometry};
use std::{
    error::Error,
    fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn frames(duration: Duration) {
    let context = gtk::glib::MainContext::default();
    let until = Instant::now() + duration;
    while Instant::now() < until {
        context.iteration(false);
        std::thread::sleep(Duration::from_millis(3));
    }
}

fn resize(window: &adw::ApplicationWindow, id: &str, width: i32, height: i32) -> Result<()> {
    if !Command::new("xdotool")
        .args(["windowsize", id, &width.to_string(), &height.to_string()])
        .status()?
        .success()
    {
        return Err("native window resize failed".into());
    }
    let until = Instant::now() + Duration::from_secs(6);
    let surface = window.surface().ok_or("missing X11 surface")?;
    while Instant::now() < until {
        frames(Duration::from_millis(40));
        if surface.width() == width
            && surface.height() == height
            && skybridge_ui::theme::rendered_scale(window).is_some_and(|scale| {
                (scale - skybridge_ui::theme::factor_for(width, height)).abs() < 0.001
            })
        {
            return Ok(());
        }
    }
    Err(format!("window failed to reach {width} x {height}").into())
}

fn exercise_transfer_tabs(
    window: &adw::ApplicationWindow,
    ui: &DesktopWindow,
    id: &str,
) -> Result<()> {
    let root = ui.transfers_page.widget.upcast_ref();
    let files = find_landmark(root, "file-drop").ok_or("missing file selection")?;
    for (name, expects_files) in [("history-tab", false), ("transfer-tab", true)] {
        let button = find_landmark(root, name)
            .and_downcast::<gtk::ToggleButton>()
            .ok_or("missing native transfer toggle")?;
        let bounds = button
            .compute_bounds(window)
            .ok_or("missing transfer bounds")?;
        let (tx, ty) = window.surface_transform();
        let x = (bounds.x() + tx as f32 + 10.).round() as i32;
        let y = (bounds.y() + bounds.height() * 0.5 + ty as f32).round() as i32;
        if !Command::new("xdotool")
            .args([
                "mousemove",
                "--window",
                id,
                &x.to_string(),
                &y.to_string(),
                "click",
                "1",
            ])
            .status()?
            .success()
        {
            return Err("native tab click failed".into());
        }
        frames(Duration::from_millis(340));
        if !button.is_active() || files.is_mapped() != expects_files {
            return Err(format!("{name} did not switch its page from a padding click").into());
        }
    }
    Ok(())
}

fn capture(
    window: &adw::ApplicationWindow,
    ui: &DesktopWindow,
    scene: &str,
    out: &Path,
) -> Result<()> {
    let page = scene.split_once('/').map_or(scene, |v| v.0);
    ui.view_stack.set_visible_child_name(page);
    ui.sidebar.set_selected(page);
    if page == "settings" {
        let category = scene.split_once('/').map_or("general", |v| v.1);
        let id = format!("category-{category}");
        let widget = find_landmark(ui.settings_page.widget.upcast_ref(), &id)
            .ok_or("missing settings category")?;
        widget
            .downcast::<gtk::ToggleButton>()
            .map_err(|_| "wrong settings role")?
            .set_active(true);
    }
    frames(Duration::from_millis(340));
    let geometry = window_geometry(window, &ui.main_paned, &ui.view_stack)?;
    let surface = window.surface().ok_or("no native surface")?;
    let width = surface.width();
    let height = surface.height();
    let path = out.join(format!("{}-{width}", scene.replace('/', "-")));
    let snapshot = gtk::Snapshot::new();
    gtk::WidgetPaintable::new(Some(window)).snapshot(
        &snapshot,
        f64::from(width),
        f64::from(height),
    );
    let node = snapshot.to_node().ok_or("no native render node")?;
    let renderer = window.renderer().ok_or("no native renderer")?;
    let image = renderer.render_texture(
        &node,
        Some(&gtk::graphene::Rect::new(
            0.,
            0.,
            width as f32,
            height as f32,
        )),
    );
    image.save_to_png(path.with_extension("png"))?;
    fs::write(path.with_extension("json"), serde_json::to_vec(&geometry)?)?;
    Ok(())
}

fn main() -> Result<()> {
    if std::env::var("SKYBRIDGE_ISOLATED_DISPLAY").as_deref() != Ok("1") {
        return Err("use the qualification launcher and its private display".into());
    }
    let mode = std::env::args().nth(2);
    let out = std::path::PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or("output directory required")?,
    );
    fs::create_dir(&out)?;
    adw::init()?;
    let app = adw::Application::builder()
        .application_id("com.skybridge.compass.visualcheck")
        .build();
    app.register(gtk::gio::Cancellable::NONE)?;
    skybridge_ui::utils::init_css()?;
    adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark);
    let window = adw::ApplicationWindow::builder()
        .application(&app)
        .title("SkyBridge current window qualification")
        .default_width(1280)
        .default_height(772)
        .width_request(960)
        .height_request(600)
        .build();
    window.add_css_class("main-window");
    skybridge_ui::utils::bind_content_contrast(&window);
    skybridge_ui::theme::track_window(&window, skybridge_ui::utils::STYLE_CSS);
    let ui = DesktopWindow::new(&window, &skybridge_ui::AppSettings::default())?;
    ui.devices_page
        .add_connection_codes(ui.dashboard_page.connection_code_controls());
    let _files = ui.transfers_page.add_file_selection();
    ui.dashboard_page.show_weather_panel(true);
    let backdrop = skybridge_ui::weather::scene::WeatherScene::new(&ui.main_paned);
    window.set_content(Some(&backdrop.widget));
    window.present();
    frames(Duration::from_millis(400));
    let ids = Command::new("xdotool")
        .args([
            "search",
            "--onlyvisible",
            "--pid",
            &std::process::id().to_string(),
            "--name",
            "^SkyBridge current window qualification$",
        ])
        .output()?;
    let id = std::str::from_utf8(&ids.stdout)?.trim();
    if !ids.status.success() || id.lines().count() != 1 {
        return Err("could not identify the native qualification window".into());
    }
    for (width, height) in [(1280, 772), (1024, 680)] {
        resize(&window, id, width, height)?;
        if mode.as_deref() == Some("negative") {
            let reserve = find_landmark(ui.settings_page.widget.upcast_ref(), "permission-refresh")
                .ok_or("missing permission refresh for negative control")?;
            reserve.set_margin_end(
                (40. * skybridge_ui::theme::factor_for(width, height)).round() as i32,
            );
            if width == 1024 {
                let provider = gtk::CssProvider::new();
                provider.load_from_string("#sb-ui-settings-gear { transform: scale(2, 1); }");
                gtk::style_context_add_provider_for_display(
                    &gtk::prelude::WidgetExt::display(&window),
                    &provider,
                    gtk::STYLE_PROVIDER_PRIORITY_USER,
                );
            }
        }
        let scenes: &[&str] = if mode.as_deref() == Some("negative") {
            &["settings/security"]
        } else {
            &[
                "dashboard",
                "devices",
                "usb",
                "transfers",
                "remote",
                "monitoring",
                "settings",
                "settings/general",
                "settings/network",
                "settings/device",
                "settings/transfers",
                "settings/remote",
                "settings/monitoring",
                "settings/security",
                "settings/advanced",
            ]
        };
        for scene in scenes {
            capture(&window, &ui, scene, &out)?;
            if *scene == "transfers" {
                exercise_transfer_tabs(&window, &ui, id)?;
            }
        }
    }
    window.close();
    Ok(())
}
