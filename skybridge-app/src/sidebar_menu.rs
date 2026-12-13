//! Actions behind the account area's quick menu.
use gtk4::{self as gtk, gio, glib, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_ui::utils::localized_text as tr;
use std::{sync::Arc, time::Duration};

pub(super) fn message(parent: &gtk::Window, title: &str, content: &str) {
    let dialog = adw::AlertDialog::builder()
        .heading(title)
        .body(content)
        .build();
    dialog.add_response("close", tr("关闭", "Close", "閉じる"));
    dialog.present(Some(parent));
}
async fn release_tag() -> Result<Option<String>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(7))
        .user_agent("SkyBridge-Compass")
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "HTTP client unavailable")?;
    let mut response = client
        .get("https://api.github.com/repos/billlza/Skybridge-Compass-Linux/releases/latest")
        .send()
        .await
        .map_err(|_| "The release service is unavailable")?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    let mut data = Vec::new();
    while let Some(bytes) = response
        .chunk()
        .await
        .map_err(|_| "Release information was interrupted")?
    {
        if bytes.len() > 256 * 1024 - data.len() {
            return Err("Release information is too large".into());
        }
        data.extend_from_slice(&bytes);
    }
    #[derive(serde::Deserialize)]
    struct Release {
        tag_name: String,
    }
    let tag = serde_json::from_slice::<Release>(&data)
        .map_err(|_| "Invalid release information")?
        .tag_name;
    if tag.is_empty() || tag.len() > 96 || tag.chars().any(char::is_control) {
        return Err("Invalid release tag".into());
    }
    Ok(Some(tag))
}
pub fn install(button: &gtk::Button, parent: &gtk::Window, runtime: Arc<tokio::runtime::Runtime>) {
    let menu = gio::Menu::new();
    menu.append(
        Some(tr(
            "关于云桥司南",
            "About SkyBridge Compass",
            "SkyBridge Compass について",
        )),
        Some("quick.about"),
    );
    menu.append(
        Some(tr("检查更新", "Check for updates", "アップデートを確認")),
        Some("quick.updates"),
    );
    let system = gio::Menu::new();
    system.append(
        Some(tr("系统信息", "System information", "システム情報")),
        Some("quick.system"),
    );
    let diagnostics = gio::MenuItem::new(Some(tr("诊断工具", "Diagnostics", "診断")), None);
    diagnostics.set_action_and_target_value(Some("app.navigate"), Some(&"monitoring".to_variant()));
    system.append_item(&diagnostics);
    let preferences = gio::MenuItem::new(Some(tr("设置", "Settings", "設定")), None);
    preferences.set_action_and_target_value(Some("app.navigate"), Some(&"settings".to_variant()));
    system.append_item(&preferences);
    menu.append_section(None, &system);
    let links = gio::Menu::new();
    links.append(
        Some(tr("反馈问题", "Send feedback", "フィードバック")),
        Some("quick.feedback"),
    );
    links.append(
        Some(tr("访问官网", "Website", "ウェブサイト")),
        Some("quick.website"),
    );
    menu.append_section(None, &links);
    let account = gio::Menu::new();
    account.append(
        Some(tr("编辑资料", "Edit profile", "プロフィールを編集")),
        Some("app.edit-profile"),
    );
    account.append(
        Some(tr("退出登录", "Sign out", "サインアウト")),
        Some("app.sign-out"),
    );
    menu.append_section(None, &account);
    let actions = gio::SimpleActionGroup::new();
    let about = gio::SimpleAction::new("about", None);
    let window = parent.downgrade();
    about.connect_activate(move |_, _| {
        if let Some(w) = window.upgrade() {
            adw::AboutDialog::builder()
                .application_name(skybridge_ui::utils::app_name())
                .version(env!("CARGO_PKG_VERSION"))
                .developer_name("SkyBridge")
                .website("https://skybridge-compass.vercel.app")
                .build()
                .present(Some(&w));
        }
    });
    actions.add_action(&about);
    let info = gio::SimpleAction::new("system", None);
    let window = parent.downgrade();
    info.connect_activate(move |_, _| {
        if let Some(w) = window.upgrade() {
            let os = std::fs::read_to_string("/etc/os-release")
                .ok()
                .and_then(|s| {
                    s.lines().find_map(|line| {
                        line.strip_prefix("PRETTY_NAME=")
                            .map(|s| s.trim_matches('"').to_owned())
                    })
                })
                .unwrap_or_else(|| "Linux".into());
            message(
                &w,
                tr("系统信息", "System information", "システム情報"),
                &format!(
                    "{os}\n{}\nSkyBridge {}",
                    std::env::consts::ARCH,
                    env!("CARGO_PKG_VERSION")
                ),
            );
        }
    });
    actions.add_action(&info);
    for (key, url) in [
        ("website", "https://skybridge-compass.vercel.app"),
        (
            "feedback",
            "https://github.com/billlza/Skybridge-Compass-Linux/issues/new",
        ),
    ] {
        let action = gio::SimpleAction::new(key, None);
        let window = parent.downgrade();
        action.connect_activate(move |_, _| {
            if let Some(w) = window.upgrade() {
                let window = w.downgrade();
                gtk::UriLauncher::new(url).launch(
                    Some(&w),
                    gio::Cancellable::NONE,
                    move |result| {
                        if let Err(error) = result
                            && let Some(w) = window.upgrade()
                        {
                            message(
                                &w,
                                tr("打开链接失败", "Could not open link", "リンクを開けません"),
                                &error.to_string(),
                            );
                        }
                    },
                );
            }
        });
        actions.add_action(&action);
    }
    let updates = gio::SimpleAction::new("updates", None);
    let window = parent.downgrade();
    updates.connect_activate(move |action, _| {
        action.set_enabled(false);
        let handle = runtime.spawn(release_tag());
        let window = window.clone();
        let action = action.clone();
        glib::MainContext::default().spawn_local(async move {
            let result = handle.await;
            action.set_enabled(true);
            if let Some(w) = window.upgrade() {
                let body = match result {
                    Ok(Ok(Some(tag))) => format!(
                        "{} {}\n{} {tag}",
                        tr("本机版本", "Installed version", "現在のバージョン"),
                        env!("CARGO_PKG_VERSION"),
                        tr(
                            "Linux 最新公开版",
                            "Latest public Linux release",
                            "最新の Linux リリース"
                        )
                    ),
                    Ok(Ok(None)) => tr(
                        "Linux 暂无公开发行版",
                        "There is no published Linux release yet",
                        "Linux 版はまだ公開されていません",
                    )
                    .into(),
                    Ok(Err(reason)) => format!(
                        "{} · {reason}",
                        tr(
                            "无法检查更新",
                            "Could not check for updates",
                            "更新情報を取得できません"
                        )
                    ),
                    Err(e) => format!(
                        "{} · {e}",
                        tr(
                            "检查未完成",
                            "Update check interrupted",
                            "更新確認が中断されました"
                        )
                    ),
                };
                message(
                    &w,
                    tr("检查更新", "Check for updates", "アップデートを確認"),
                    &body,
                );
            }
        });
    });
    actions.add_action(&updates);
    button.insert_action_group("quick", Some(&actions));
    button.set_tooltip_text(Some(tr("快速操作", "Quick actions", "クイック操作")));
    let pop = gtk::PopoverMenu::from_model(Some(&menu));
    let closing = pop.clone();
    button.connect_unrealize(move |_| {
        if closing.parent().is_some() {
            closing.unparent();
        }
    });
    button.connect_clicked(move |anchor| {
        if pop.parent().is_none() {
            pop.set_parent(anchor);
        }
        pop.popup();
    });
}
