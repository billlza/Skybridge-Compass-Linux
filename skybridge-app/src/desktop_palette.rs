//! Dashboard appearance controls use the same persisted preferences as Settings.
use crate::RuntimeSettings;
use gtk4::{self as gtk, gio, glib, prelude::*};
use skybridge_ui::{
    AppearanceMode, AppearanceSettings, SettingsChange, SettingsPage, WallpaperTheme,
    utils::localized_text as tr,
};
use std::rc::{Rc, Weak};

pub struct Palette {
    theme: gio::SimpleAction,
    mode: gio::SimpleAction,
    animations: gio::SimpleAction,
    glass: gio::SimpleAction,
}

fn mode_key(mode: AppearanceMode) -> &'static str {
    match mode {
        AppearanceMode::System => "system",
        AppearanceMode::Light => "light",
        AppearanceMode::Dark => "dark",
    }
}
fn choice(menu: &gio::Menu, label: &str, action: &str, key: &str) {
    let item = gio::MenuItem::new(Some(label), None);
    item.set_action_and_target_value(Some(action), Some(&key.to_variant()));
    menu.append_item(&item);
}
fn commit(page: &Weak<SettingsPage>, parent: &gtk::Window, change: SettingsChange) {
    if let Some(page) = page.upgrade()
        && let Err(reason) = page.apply_change(change)
    {
        show_error(parent, &reason);
    }
}
pub(super) fn apply_accent(provider: &gtk::CssProvider, requested: Option<[u8; 3]>) {
    let css=requested.map_or_else(String::new, |[r,g,b]| {
        let linear=|v:u8| {let v=f64::from(v)/255.; if v<=0.04045 {v/12.92} else {((v+0.055)/1.055).powf(2.4)}};
        let light=0.2126*linear(r)+0.7152*linear(g)+0.0722*linear(b);
        let fg=if light>0.179 {"black"} else {"white"};
        format!(".main-window .settings-categories .settings-category:checked, .main-window .suggested-action, .main-window checkbutton check:checked {{ background-color: #{r:02x}{g:02x}{b:02x}; color: {fg}; }} \
                 .main-window progressbar progress {{ background-color: #{r:02x}{g:02x}{b:02x}; }}")
    });
    provider.load_from_string(&css);
}

pub fn show_error(window: &gtk::Window, reason: &str) {
    super::sidebar_menu::message(
        window,
        tr(
            "无法应用外观",
            "Could not apply appearance",
            "外観を適用できません",
        ),
        reason,
    );
}
fn choose(parent: &gtk::Window, page: Weak<SettingsPage>) {
    let filter = gtk::FileFilter::new();
    filter.set_name(Some(tr("背景图片", "Background images", "背景画像")));
    for mime in ["image/png", "image/jpeg", "image/webp"] {
        filter.add_mime_type(mime);
    }
    let filters = gio::ListStore::new::<gtk::FileFilter>();
    filters.append(&filter);
    let dialog = gtk::FileDialog::builder()
        .title(tr(
            "选择背景图片",
            "Choose a background image",
            "背景画像を選択",
        ))
        .modal(true)
        .filters(&filters)
        .default_filter(&filter)
        .build();
    let window = parent.downgrade();
    dialog.open(Some(parent), gio::Cancellable::NONE, move |result| {
        let Some(parent) = window.upgrade() else {
            return;
        };
        match result {
            Ok(file) => match file.path() {
                Some(path) => commit(&page, &parent, SettingsChange::BackgroundImage(path)),
                None => show_error(
                    &parent,
                    tr(
                        "请选择本地图片",
                        "Choose a local image",
                        "ローカル画像を選択してください",
                    ),
                ),
            },
            Err(error) if error.matches(gtk::DialogError::Dismissed) => {}
            Err(error) => show_error(&parent, &error.to_string()),
        }
    });
}
impl Palette {
    pub fn install(
        button: &gtk::MenuButton,
        parent: &gtk::Window,
        settings: &Rc<SettingsPage>,
        current: RuntimeSettings,
        initial: &AppearanceSettings,
    ) -> Self {
        let menu = gio::Menu::new();
        let themes = gio::Menu::new();
        for theme in WallpaperTheme::ALL {
            choice(&themes, theme.label(), "palette.wallpaper", theme.key());
        }
        themes.append(
            Some(tr(
                "选择背景图片…",
                "Choose background image…",
                "背景画像を選択…",
            )),
            Some("palette.image"),
        );
        menu.append_section(Some(tr("主题", "Theme", "テーマ")), &themes);
        let modes = gio::Menu::new();
        for (key, label) in [
            ("system", tr("跟随系统", "System", "システム")),
            ("light", tr("浅色", "Light", "ライト")),
            ("dark", tr("深色", "Dark", "ダーク")),
        ] {
            choice(&modes, label, "palette.mode", key);
        }
        menu.append_section(
            Some(tr("显示模式", "Appearance mode", "表示モード")),
            &modes,
        );
        let effects = gio::Menu::new();
        effects.append(
            Some(tr("动态效果", "Animations", "アニメーション")),
            Some("palette.animations"),
        );
        effects.append(
            Some(tr("玻璃效果", "Glass effects", "ガラス効果")),
            Some("palette.glass"),
        );
        menu.append_section(None, &effects);
        let group = gio::SimpleActionGroup::new();
        let theme = gio::SimpleAction::new_stateful(
            "wallpaper",
            Some(glib::VariantTy::STRING),
            &initial.wallpaper.key().to_variant(),
        );
        let window = parent.downgrade();
        let page = Rc::downgrade(settings);
        theme.connect_activate(move |_, target| {
            let Some(w) = window.upgrade() else { return };
            let Some(t) = target
                .and_then(glib::Variant::str)
                .and_then(|key| WallpaperTheme::ALL.into_iter().find(|v| v.key() == key))
            else {
                return;
            };
            if t == WallpaperTheme::Custom {
                match current.require_current() {
                    Ok(s) if s.appearance.background_image.is_none() => {
                        choose(&w, page.clone());
                        return;
                    }
                    Err(e) => {
                        show_error(&w, &e);
                        return;
                    }
                    _ => {}
                }
            }
            commit(&page, &w, SettingsChange::Wallpaper(t));
        });
        group.add_action(&theme);
        let mode = gio::SimpleAction::new_stateful(
            "mode",
            Some(glib::VariantTy::STRING),
            &mode_key(initial.mode).to_variant(),
        );
        let window = parent.downgrade();
        let page = Rc::downgrade(settings);
        mode.connect_activate(move |_, target| {
            if let Some(w) = window.upgrade() {
                let mode = match target.and_then(glib::Variant::str) {
                    Some("system") => AppearanceMode::System,
                    Some("light") => AppearanceMode::Light,
                    Some("dark") => AppearanceMode::Dark,
                    _ => return,
                };
                commit(&page, &w, SettingsChange::Appearance(mode));
            }
        });
        group.add_action(&mode);
        let toggle = |name, enabled: bool, change: fn(bool) -> SettingsChange| {
            let action = gio::SimpleAction::new_stateful(name, None, &enabled.to_variant());
            let window = parent.downgrade();
            let page = Rc::downgrade(settings);
            action.connect_activate(move |action, _| {
                if let (Some(w), Some(value)) = (
                    window.upgrade(),
                    action.state().and_then(|v| v.get::<bool>()),
                ) {
                    commit(&page, &w, change(!value));
                }
            });
            group.add_action(&action);
            action
        };
        let animations = toggle("animations", initial.animations, SettingsChange::Animations);
        let glass = toggle("glass", initial.glass, SettingsChange::Glass);
        let image = gio::SimpleAction::new("image", None);
        let window = parent.downgrade();
        let page = Rc::downgrade(settings);
        image.connect_activate(move |_, _| {
            if let Some(w) = window.upgrade() {
                choose(&w, page.clone());
            }
        });
        group.add_action(&image);
        button.insert_action_group("palette", Some(&group));
        button.set_menu_model(Some(&menu));
        Self {
            theme,
            mode,
            animations,
            glass,
        }
    }
    pub fn sync(&self, appearance: &AppearanceSettings) {
        self.theme
            .set_state(&appearance.wallpaper.key().to_variant());
        self.mode.set_state(&mode_key(appearance.mode).to_variant());
        self.animations
            .set_state(&appearance.animations.to_variant());
        self.glass.set_state(&appearance.glass.to_variant());
    }
}
