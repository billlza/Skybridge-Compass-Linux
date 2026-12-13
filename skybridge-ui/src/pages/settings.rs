//! Settings page and shared page-content builder.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use gtk4::prelude::*;
use gtk4::{self as gtk, gio};
use skybridge_core::auth::AuthSession;
use skybridge_core::media::{AudioMode, AudioProfile};

use crate::components::{
    AccountOverviewModel, SettingsRowModel, ShellVariant,
    build_account_overview_panel_with_variant, build_settings_rows_panel_with_variant,
    build_shell_header,
};
use crate::settings::AppSettings;
use crate::utils;
type AccountSessionObserver = Rc<dyn Fn(Option<AuthSession>)>;

pub struct SettingsContentModel<'a> {
    pub summary_state: Option<&'a str>,
    pub preferences_rows: &'a [SettingsRowModel<'a>],
    pub account: Option<AccountOverviewModel<'a>>,
    pub security_rows: Option<&'a [SettingsRowModel<'a>]>,
}

pub struct SettingsContentParts {
    pub account_panel: Option<gtk::Box>,
    pub security_panel: Option<gtk::Box>,
    pub widget: gtk::Box,
    pub summary_label: gtk::Label,
    pub account_title_label: Option<gtk::Label>,
    pub account_subtitle_label: Option<gtk::Label>,
    pub account_avatar_label: Option<gtk::Label>,
    pub account_avatar_picture: Option<gtk::Picture>,
    pub account_action_button: Option<gtk::Button>,
    pub sync_value_label: Option<gtk::Label>,
}

struct RuntimeSettingsContentParts {
    account_panel: gtk::Box,
    security_panel: gtk::Box,
    widget: gtk::Box,
    account_title_label: gtk::Label,
    account_subtitle_label: gtk::Label,
    account_avatar_label: gtk::Label,
    account_avatar_picture: gtk::Picture,
    account_action_button: gtk::Button,
    sync_value_label: gtk::Label,
}

impl TryFrom<SettingsContentParts> for RuntimeSettingsContentParts {
    type Error = &'static str;

    fn try_from(parts: SettingsContentParts) -> Result<Self, Self::Error> {
        Ok(Self {
            account_panel: parts.account_panel.ok_or("runtime account panel missing")?,
            security_panel: parts
                .security_panel
                .ok_or("runtime security panel missing")?,
            widget: parts.widget,
            account_title_label: parts
                .account_title_label
                .ok_or("runtime settings content is missing the account title")?,
            account_subtitle_label: parts
                .account_subtitle_label
                .ok_or("runtime settings content is missing the account subtitle")?,
            account_avatar_label: parts
                .account_avatar_label
                .ok_or("runtime settings content is missing the account avatar")?,
            account_avatar_picture: parts
                .account_avatar_picture
                .ok_or("runtime settings content is missing the profile image")?,
            account_action_button: parts
                .account_action_button
                .ok_or("runtime settings content is missing the account action")?,
            sync_value_label: parts
                .sync_value_label
                .ok_or("runtime settings content is missing the sync status")?,
        })
    }
}

pub fn build_settings_content_with_variant(
    variant: ShellVariant,
    model: &SettingsContentModel<'_>,
) -> SettingsContentParts {
    let overview_classes: &[&str] = if matches!(variant, ShellVariant::Runtime) {
        &["settings-panel", "settings-overview-panel"]
    } else {
        &[]
    };
    let security_classes: &[&str] = if matches!(variant, ShellVariant::Runtime) {
        &["settings-panel", "settings-security-panel"]
    } else {
        &[]
    };

    let root = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(16)
        .build();
    if matches!(variant, ShellVariant::Runtime) {
        root.add_css_class("settings-page");
    }

    let preferences_panel = build_settings_rows_panel_with_variant(
        variant,
        "Preferences",
        model.summary_state,
        model.preferences_rows,
        overview_classes,
    );
    let summary_label = preferences_panel.summary_label.clone();
    root.append(&preferences_panel.widget);

    let mut retained_account_panel = None;
    let mut retained_security_panel = None;
    let mut account_title_label = None;
    let mut account_subtitle_label = None;
    let mut account_avatar_label = None;
    let mut account_avatar_picture = None;
    let mut account_action_button = None;
    let mut sync_value_label = None;

    if let Some(account_model) = &model.account {
        let account_panel = build_account_overview_panel_with_variant(
            variant,
            "Account",
            None,
            account_model,
            overview_classes,
        );
        retained_account_panel = Some(account_panel.widget.clone());
        account_title_label = Some(account_panel.account_row.title_label.clone());
        account_subtitle_label = Some(account_panel.account_row.subtitle_label.clone());
        account_avatar_label = Some(account_panel.account_row.avatar_label.clone());
        account_avatar_picture = Some(account_panel.account_row.avatar_picture.clone());
        account_action_button = Some(account_panel.account_row.action_button.clone());
        sync_value_label = Some(account_panel.sync_row.value_label.clone());
        root.append(&account_panel.widget);
    }

    if let Some(security_rows) = model.security_rows {
        let security_panel = build_settings_rows_panel_with_variant(
            variant,
            "Security",
            None,
            security_rows,
            security_classes,
        );
        retained_security_panel = Some(security_panel.widget.clone());
        root.append(&security_panel.widget);
    }

    SettingsContentParts {
        account_panel: retained_account_panel,
        security_panel: retained_security_panel,
        widget: root,
        summary_label,
        account_title_label,
        account_subtitle_label,
        account_avatar_label,
        account_avatar_picture,
        account_action_button,
        sync_value_label,
    }
}

struct AccountSnapshot {
    session: Option<AuthSession>,
    avatar_text: String,
    title: String,
    subtitle: String,
    action_label: String,
    action_destructive: bool,
}

fn account_snapshot(session: Option<AuthSession>) -> AccountSnapshot {
    match &session {
        Some(session) => {
            let email = session
                .user
                .email
                .clone()
                .unwrap_or_else(|| session.user.user_id.clone());
            let name = session
                .user
                .display_name
                .clone()
                .unwrap_or_else(|| email.clone());
            AccountSnapshot {
                session: Some(session.clone()),
                avatar_text: account_monogram(&name),
                title: "Signed In".to_string(),
                subtitle: email,
                action_label: "Sign Out".to_string(),
                action_destructive: true,
            }
        }
        None => AccountSnapshot {
            session: None,
            avatar_text: "G".to_string(),
            title: "Not Signed In".to_string(),
            subtitle: "Sign in from the Login page to sync settings and profile".to_string(),
            action_label: "Sign In".to_string(),
            action_destructive: false,
        },
    }
}

fn account_monogram(value: &str) -> String {
    value
        .chars()
        .find(|ch| ch.is_alphanumeric())
        .map(|ch| ch.to_uppercase().collect::<String>())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "G".to_string())
}

pub struct SettingsPage {
    editor: RefCell<super::settings_editor::Editor>,
    account_panel: gtk::Box,
    security_panel: gtk::Box,
    pub widget: gtk::Box,
    pub header: gtk::Box,
    account_session: Rc<RefCell<Option<AuthSession>>>,
    account_title: gtk::Label,
    account_subtitle: gtk::Label,
    account_avatar: gtk::Label,
    account_avatar_picture: gtk::Picture,
    account_action_btn: gtk::Button,
    profile_button: gtk::Button,
    sync_value: gtk::Label,
    sync_busy: Cell<bool>,
    pub account_devices: Rc<super::account_devices::AccountDevicesPanel>,
    account_changed: RefCell<Option<AccountSessionObserver>>,
    settings_changed: super::settings_editor::ChangeHandler,
}

/// Describes the negotiated audio profile for the settings list.
///
/// Audio is reported as off unless it has been explicitly enabled, so the row
/// never implies that a microphone is live when it is not.
fn session_audio_label(settings: &AppSettings) -> String {
    if !settings.remote_desktop.allows_desktop_audio() {
        return "Off".to_string();
    }
    let profile = AudioProfile::for_mode(settings.remote_desktop.audio_mode);
    let mode = match settings.remote_desktop.audio_mode {
        AudioMode::LowLatency => "low latency",
        AudioMode::HighFidelity => "high fidelity",
    };
    format!("Opus · {mode} · {} kbit/s", profile.target_bitrate / 1_000)
}

impl SettingsPage {
    pub fn new(settings: &AppSettings) -> Result<Self, &'static str> {
        let appearance_label = utils::appearance_mode_label(settings.appearance.mode).to_string();
        let transport_title = if settings.network.enable_webrtc {
            "WebRTC preferred"
        } else {
            "LAN transport"
        };
        let session_audio_label = session_audio_label(settings);
        let post_quantum_policy = if settings.security.prefer_qperiapt_beta {
            "Require Q-Periapt ABI2 beta; no fallback"
        } else if let Some(suite) = settings.security.required_pqc_suite {
            match suite {
                crate::WebRtcPqcSuite::XWing => "X-Wing only",
                crate::WebRtcPqcSuite::MlKem768 => "ML-KEM-768 only",
                crate::WebRtcPqcSuite::QPeriaptAbi2 => "Q-Periapt ABI2 only",
            }
        } else if !settings.security.enable_pqc {
            "Classic only"
        } else if settings.security.allow_classic_only {
            "PQC preferred; classic allowed when session authority permits"
        } else {
            "Require PQC"
        };
        let preferences_rows = [
            SettingsRowModel {
                title: "Appearance",
                value: &appearance_label,
                accessory_icon_name: None,
                accessory_tooltip: None,
            },
            SettingsRowModel {
                title: "Cross-network transport",
                value: transport_title,
                accessory_icon_name: None,
                accessory_tooltip: None,
            },
            SettingsRowModel {
                title: "Clipboard policy",
                value: match settings.deployment.clipboard_policy {
                    crate::settings::ClipboardPolicy::Enabled => utils::localized_text(
                        "经授权后可用",
                        "Requires permission",
                        "許可が必要です",
                    ),
                    crate::settings::ClipboardPolicy::Disabled => {
                        utils::localized_text("已停用", "Disabled", "無効")
                    }
                },
                accessory_icon_name: None,
                accessory_tooltip: None,
            },
            SettingsRowModel {
                title: "Session audio",
                value: &session_audio_label,
                accessory_icon_name: None,
                accessory_tooltip: None,
            },
        ];
        let security_rows = [
            SettingsRowModel {
                title: "Post-quantum policy",
                value: post_quantum_policy,
                accessory_icon_name: None,
                accessory_tooltip: None,
            },
            SettingsRowModel {
                title: "Trusted KEM cache",
                value: "Authority-bound approved peers",
                accessory_icon_name: None,
                accessory_tooltip: None,
            },
            SettingsRowModel {
                title: "Fallback cooldown",
                value: "Enabled",
                accessory_icon_name: None,
                accessory_tooltip: None,
            },
        ];

        let account_snapshot = account_snapshot(None);
        let account_model = AccountOverviewModel {
            avatar_text: &account_snapshot.avatar_text,
            title: &account_snapshot.title,
            subtitle: &account_snapshot.subtitle,
            action_label: &account_snapshot.action_label,
            action_destructive: account_snapshot.action_destructive,
            capture_action_class: "baseline-primary-badge",
            sync_title: "Sync Status",
            sync_value: if account_snapshot.session.is_some() {
                utils::text("Account profile synchronized")
            } else {
                "Not signed in"
            },
            sync_accessory_icon_name: None,
            sync_accessory_tooltip: None,
        };
        let content_parts =
            RuntimeSettingsContentParts::try_from(build_settings_content_with_variant(
                ShellVariant::Runtime,
                &SettingsContentModel {
                    summary_state: Some("Default"),
                    preferences_rows: &preferences_rows,
                    account: Some(account_model),
                    security_rows: Some(&security_rows),
                },
            ))?;

        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string(), "settings-root".to_string()])
            .build();

        let header = build_shell_header("Settings", "Local preferences", "status-discovering");
        header.header.add_css_class("settings-header");
        if let Some(brand) = header.header.first_child() {
            header.header.remove(&brand);
        }
        let gear = crate::components::settings_gear(18, true);
        crate::desktop::landmark(&gear, "settings-gear");
        header.header.prepend(&gear);
        header.header.remove(&header.actions_box);
        use super::settings_symbols::{Symbol, icon};
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        for (symbol, action, label) in [
            (
                Symbol::Export,
                "win.export-interface",
                crate::utils::localized_text("导出设置", "Export settings", "設定を書き出す"),
            ),
            (
                Symbol::Import,
                "win.import-interface",
                crate::utils::localized_text("导入设置", "Import settings", "設定を読み込む"),
            ),
            (
                Symbol::Reset,
                "win.reset-interface",
                crate::utils::localized_text("还原设置", "Reset settings", "設定を元に戻す"),
            ),
        ] {
            let button = gtk::Button::builder()
                .child(&icon(symbol, 16))
                .action_name(action)
                .tooltip_text(label)
                .has_frame(false)
                .build();
            crate::desktop::landmark(&button, action);
            if let Some(glyph) = button.child() {
                crate::desktop::landmark(&glyph, &format!("icon-{action}"));
            }
            button.add_css_class("settings-header-action");
            button.update_property(&[gtk::accessible::Property::Label(label)]);
            actions.append(&button);
        }
        header.header.append(&actions);
        root.append(&header.header);

        let settings_changed: super::settings_editor::ChangeHandler = Rc::new(RefCell::new(None));
        let account_devices = Rc::new(super::account_devices::AccountDevicesPanel::new());
        let profile_button = gtk::Button::builder()
            .label(utils::localized_text(
                "编辑资料",
                "Edit profile",
                "プロフィールを編集",
            ))
            .action_name("app.edit-profile")
            .halign(gtk::Align::End)
            .visible(false)
            .build();
        content_parts.account_panel.append(&profile_button);
        content_parts.widget.remove(&content_parts.account_panel);
        content_parts.widget.remove(&content_parts.security_panel);
        let editor = super::settings_editor::build(
            settings,
            &content_parts.account_panel,
            &content_parts.security_panel,
            &account_devices.widget,
            &settings_changed,
            "general",
        );
        root.append(&editor.widget);

        let account_action_btn = content_parts.account_action_button.clone();
        let account_session = Rc::new(RefCell::new(account_snapshot.session));
        let account_session_for_action = account_session.clone();
        account_action_btn.connect_clicked(move |_| {
            let Some(app) = gio::Application::default() else {
                return;
            };
            if account_session_for_action.borrow().is_some() {
                app.activate_action("sign-out", None);
            } else {
                app.activate_action("show-login", None);
            }
        });

        Ok(Self {
            editor: RefCell::new(editor),
            account_panel: content_parts.account_panel,
            security_panel: content_parts.security_panel,
            widget: root,
            header: header.header,
            account_session,
            account_title: content_parts.account_title_label,
            account_subtitle: content_parts.account_subtitle_label,
            account_avatar: content_parts.account_avatar_label,
            account_avatar_picture: content_parts.account_avatar_picture,
            account_action_btn,
            profile_button,
            sync_value: content_parts.sync_value_label,
            sync_busy: Cell::new(false),
            account_devices,
            account_changed: RefCell::new(None),
            settings_changed,
        })
    }

    /// The application validates and persists edits against its current settings.
    pub fn enable_realtime_weather(&self) -> bool {
        let weather = self.editor.borrow().weather.clone();
        weather.set_active(true);
        weather.is_active()
    }

    /// Rebuild display controls after an atomic import while retaining the mounted
    /// account and security models and the user's selected category.
    pub fn reload_editor(&self, settings: &AppSettings) -> Result<(), String> {
        let editor = self.editor.borrow();
        let selected = editor
            .stack
            .visible_child_name()
            .ok_or("missing settings category")?;
        let retained = [
            &self.account_panel,
            &self.security_panel,
            &self.account_devices.widget,
        ];
        let parents: Vec<_> = retained
            .iter()
            .map(|w| {
                w.parent()
                    .and_downcast::<gtk::Box>()
                    .ok_or("settings section is detached")
            })
            .collect::<Result<_, _>>()?;
        for (parent, child) in parents.iter().zip(retained) {
            parent.remove(child);
        }
        self.widget.remove(&editor.widget);
        drop(editor);
        let next = super::settings_editor::build(
            settings,
            &self.account_panel,
            &self.security_panel,
            &self.account_devices.widget,
            &self.settings_changed,
            selected.as_str(),
        );
        self.widget.append(&next.widget);
        *self.editor.borrow_mut() = next;
        Ok(())
    }

    pub fn apply_change(&self, change: super::SettingsChange) -> Result<(), String> {
        let handler = self.settings_changed.borrow();
        let apply = handler
            .as_ref()
            .ok_or_else(|| "Settings are unavailable".to_string())?;
        apply(change)
    }
    pub fn connect_settings_changed(
        &self,
        apply: impl Fn(super::SettingsChange) -> Result<(), String> + 'static,
    ) {
        *self.settings_changed.borrow_mut() = Some(Box::new(apply));
    }

    pub fn set_sync_busy(&self, busy: bool) {
        self.sync_busy.set(busy);
        self.account_action_btn.set_sensitive(!busy);
        self.profile_button.set_sensitive(!busy);
        if busy {
            self.sync_value.set_text("Syncing…");
        }
    }

    pub fn set_sync_status(&self, status: &str) {
        self.sync_value.set_text(status);
    }

    pub fn set_account_session(&self, session: Option<AuthSession>) {
        let snapshot = account_snapshot(session.filter(|session| session.is_valid()));
        let is_signed_in = snapshot.session.is_some();
        let changed_session = snapshot.session.clone();
        self.profile_button.set_visible(is_signed_in);
        *self.account_session.borrow_mut() = snapshot.session;

        self.account_title.set_text(utils::text(&snapshot.title));
        self.account_subtitle.set_text(&snapshot.subtitle);
        self.account_avatar.set_text(&snapshot.avatar_text);
        self.account_action_btn
            .set_label(utils::text(&snapshot.action_label));
        self.account_action_btn
            .set_css_classes(&[if snapshot.action_destructive {
                "destructive-action"
            } else {
                "suggested-action"
            }]);
        self.account_action_btn.set_sensitive(!self.sync_busy.get());

        if !self.sync_busy.get() {
            self.sync_value.set_text(if is_signed_in {
                utils::text("Account profile synchronized")
            } else {
                "Not signed in"
            });
        }
        if let Some(changed) = self.account_changed.borrow().as_ref() {
            changed(changed_session);
        }
    }

    pub fn connect_account_changed(&self, callback: impl Fn(Option<AuthSession>) + 'static) {
        let callback: AccountSessionObserver = Rc::new(callback);
        callback(self.account_session.borrow().clone());
        *self.account_changed.borrow_mut() = Some(callback);
    }

    /// Native profile-image widgets; application code owns asynchronous I/O and account scope.
    pub fn avatar_widgets(&self) -> (gtk::Picture, gtk::Label) {
        (
            self.account_avatar_picture.clone(),
            self.account_avatar.clone(),
        )
    }

    pub fn is_signed_in(&self) -> bool {
        self.account_session
            .borrow()
            .as_ref()
            .is_some_and(|session| session.is_valid())
    }

    pub fn has_account_session(&self) -> bool {
        self.account_session.borrow().is_some()
    }
}
