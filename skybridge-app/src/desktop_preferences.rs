//! The native settings header shares the ordinary preference validation and writer.
use super::RuntimeSettings;
use gtk4::{self as gtk, gio, glib, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_ui::{
    AppSettings, PortablePreferences, SettingsChange, SettingsPage, utils::localized_text as tr,
};
use std::rc::Rc;

#[derive(Clone, Copy)]
enum Operation {
    Export,
    Import,
    Reset,
}
impl Operation {
    fn title(self) -> &'static str {
        match self {
            Self::Export => tr("导出设置", "Export settings", "設定を書き出す"),
            Self::Import => tr("导入设置", "Import settings", "設定を読み込む"),
            Self::Reset => tr("还原设置", "Reset settings", "設定を元に戻す"),
        }
    }
}

async fn read_preferences(file: &gio::File) -> Result<PortablePreferences, String> {
    const LIMIT: usize = 8192;
    let invalid = tr(
        "请选择小于 8 KiB 的设置 JSON 文件",
        "Choose a settings JSON file under 8 KiB",
        "8 KiB 未満の設定 JSON を選択してください",
    );
    let p = glib::Priority::DEFAULT;
    let meta = file
        .query_info_future(
            "standard::type,standard::size",
            gio::FileQueryInfoFlags::NONE,
            p,
        )
        .await
        .map_err(|e| e.to_string())?;
    if meta.file_type() != gio::FileType::Regular
        || meta.size() < 0
        || meta.size() as u64 >= LIMIT as u64
    {
        return Err(invalid.into());
    }
    let stream = file.read_future(p).await.map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    loop {
        let chunk = stream
            .read_bytes_future(LIMIT - bytes.len(), p)
            .await
            .map_err(|e| e.to_string())?;
        if chunk.is_empty() {
            break;
        }
        bytes.extend_from_slice(&chunk);
        if bytes.len() >= LIMIT {
            return Err(invalid.into());
        }
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        tr(
            "设置文件格式或版本无效",
            "Invalid settings file format or version",
            "設定形式またはバージョンが無効です",
        )
        .into()
    })
}

async fn write_preferences(file: &gio::File, prefs: &impl serde::Serialize) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
    if data.len() >= 8192 {
        return Err(tr(
            "导出的设置超过 8 KiB",
            "Export exceeds the 8 KiB document limit",
            "設定が8 KiBの上限を超えています",
        )
        .into());
    }
    file.replace_contents_future(
        data,
        None,
        false,
        gio::FileCreateFlags::PRIVATE | gio::FileCreateFlags::REPLACE_DESTINATION,
    )
    .await
    .map_err(|(_, e)| e.to_string())?;
    Ok(())
}

async fn choose(parent: &gtk::Window, op: Operation) -> Result<Option<gio::File>, String> {
    let filter = gtk::FileFilter::new();
    filter.add_pattern("*.json");
    filter.set_name(Some("JSON"));
    let filters = gio::ListStore::new::<gtk::FileFilter>();
    filters.append(&filter);
    let dialog = gtk::FileDialog::builder()
        .modal(true)
        .title(op.title())
        .filters(&filters)
        .build();
    let result = match op {
        Operation::Export => {
            dialog.set_initial_name(Some("SkyBridge-settings.json"));
            dialog.save_future(Some(parent)).await
        }
        Operation::Import => dialog.open_future(Some(parent)).await,
        Operation::Reset => return Ok(None),
    };
    match result {
        Ok(file) if file.is_native() => Ok(Some(file)),
        Ok(_) => Err(tr(
            "请选择本地文件",
            "Choose a local file",
            "ローカルファイルを選択してください",
        )
        .into()),
        Err(e)
            if e.matches(gtk::DialogError::Dismissed) || e.matches(gio::IOErrorEnum::Cancelled) =>
        {
            Ok(None)
        }
        Err(e) => Err(e.to_string()),
    }
}

async fn execute(
    parent: &gtk::Window,
    page: &SettingsPage,
    current: &RuntimeSettings,
    op: Operation,
) -> Result<(), String> {
    let title = op.title();
    let prefs = match op {
        Operation::Export => {
            let Some(file) = choose(parent, op).await? else {
                return Ok(());
            };
            write_preferences(
                &file,
                &PortablePreferences::capture(&current.require_current()?),
            )
            .await?;
            return Ok(());
        }
        Operation::Import => {
            let Some(file) = choose(parent, op).await? else {
                return Ok(());
            };
            read_preferences(&file).await?
        }
        Operation::Reset => PortablePreferences::capture(&AppSettings::default()),
    };
    let message = tr(
        "应用此文档包含的外观、发现、文件传输、远程显示和监控偏好。身份、授权、扫描策略、凭据及文件夹沿用本机配置。",
        "Apply the appearance, discovery, transfer, remote display and monitoring preferences included in this document. This device keeps its identity, access permissions, scanning policy, credentials and folders.",
        "ファイルに含まれる外観・検出・転送・リモート表示・監視の設定を適用します。ID・権限・スキャン方針・認証情報・フォルダーはこの端末のものを使用します。",
    );
    let confirm = adw::AlertDialog::new(Some(title), Some(message));
    confirm.add_response("cancel", tr("取消", "Cancel", "キャンセル"));
    confirm.add_response("apply", tr("应用", "Apply", "適用"));
    confirm.set_close_response("cancel");
    confirm.set_default_response(Some("cancel"));
    if confirm.choose_future(Some(parent)).await.as_str() == "apply" {
        page.apply_change(SettingsChange::Portable(prefs))?;
        page.reload_editor(&current.require_current()?)?;
    }
    Ok(())
}

pub(super) fn install(
    window: &adw::ApplicationWindow,
    page: &Rc<SettingsPage>,
    current: &RuntimeSettings,
) {
    let profile = gio::SimpleAction::new("apply-video-profile", Some(glib::VariantTy::STRING));
    profile.connect_activate({
        let page = Rc::downgrade(page);
        let current = current.clone();
        let parent = window.downgrade();
        move |_, arg| {
            let (Some(page), Some(parent), Some(id)) =
                (page.upgrade(), parent.upgrade(), arg.and_then(|v| v.str()))
            else {
                return;
            };
            let update = page
                .apply_change(SettingsChange::VideoProfile(id.to_owned()))
                .and_then(|()| page.reload_editor(&current.require_current()?));
            if let Err(error) = update {
                super::sidebar_menu::message(
                    parent.upcast_ref(),
                    tr("视频预设", "Video profile", "映像プリセット"),
                    &error,
                );
            }
        }
    });
    window.add_action(&profile);
    for (name, title, change) in [
        (
            "reset-network-preferences",
            tr(
                "重置网络设置",
                "Reset network preferences",
                "ネットワーク設定をリセット",
            ),
            SettingsChange::ResetNetworkPreferences,
        ),
        (
            "reset-remote-preferences",
            tr(
                "恢复远程桌面默认设置",
                "Reset remote desktop preferences",
                "リモートデスクトップ設定をリセット",
            ),
            SettingsChange::ResetRemotePreferences,
        ),
    ] {
        let action = gio::SimpleAction::new(name, None);
        let weak = window.downgrade();
        let page = Rc::downgrade(page);
        let current = current.clone();
        action.connect_activate(move |action,_|{
            let(Some(parent),Some(page))=(weak.upgrade(),page.upgrade())else{return;};
            action.set_enabled(false);let action=action.clone();let current=current.clone();let change=change.clone();
            glib::MainContext::default().spawn_local(async move{
                let dialog=adw::AlertDialog::new(Some(title),Some(tr("恢复此类别的偏好。设备身份、授权与登录凭据会保留。","Restore this category's preferences and keep device identity, permissions and credentials.","このカテゴリの設定を戻し、デバイスID・権限・認証情報は保持します。")));
                dialog.add_response("cancel",tr("取消","Cancel","キャンセル"));dialog.add_response("reset",tr("恢复默认","Reset","リセット"));
                dialog.set_close_response("cancel");dialog.set_default_response(Some("cancel"));
                if dialog.choose_future(Some(&parent)).await.as_str()=="reset" {
                    let applied=page.apply_change(change).and_then(|()|page.reload_editor(&current.require_current()?));
                    if let Err(reason)=applied{super::sidebar_menu::message(parent.upcast_ref(),title,&reason);}
                }
                action.set_enabled(true);
            });
        });
        window.add_action(&action);
    }

    for (name, clear) in [("weather-cache-size", false), ("clear-weather-cache", true)] {
        let action = gio::SimpleAction::new(name, None);
        let parent = window.downgrade();
        action.connect_activate(move |action, _| {
            let Some(parent) = parent.upgrade() else {
                return;
            };
            let title = tr("天气缓存", "Weather cache", "天気キャッシュ");
            let action = action.clone();
            action.set_enabled(false);
            glib::MainContext::default().spawn_local(async move {
                let approved = if clear {
                    let confirm = adw::AlertDialog::builder()
                        .heading(title)
                        .body(tr(
                            "清理此设备保存的天气缓存？",
                            "Clear the weather cache on this device?",
                            "このデバイスの天気キャッシュを消去しますか？",
                        ))
                        .build();
                    confirm.add_response("cancel", tr("取消", "Cancel", "キャンセル"));
                    confirm.add_response("clear", tr("清理", "Clear", "消去"));
                    confirm.set_close_response("cancel");
                    confirm.set_default_response(Some("cancel"));
                    confirm.choose_future(Some(&parent)).await.as_str() == "clear"
                } else {
                    true
                };
                if approved {
                    let result = gio::spawn_blocking(move || {
                        super::desktop_weather::managed_cache_bytes(clear)
                    })
                    .await;
                    let message = match result {
                        Ok(Ok(bytes)) => format!(
                            "{} · {bytes} B",
                            if clear {
                                tr("已清理", "Cleared", "消去しました")
                            } else {
                                tr("缓存占用", "Cache size", "キャッシュサイズ")
                            }
                        ),
                        Ok(Err(error)) => error.to_string(),
                        Err(_) => tr(
                            "缓存操作未完成",
                            "Cache operation did not complete",
                            "キャッシュ操作が完了しませんでした",
                        )
                        .to_owned(),
                    };
                    super::sidebar_menu::message(parent.upcast_ref(), title, &message);
                }
                action.set_enabled(true);
            });
        });
        window.add_action(&action);
    }
    for (name, op) in [
        ("export-interface", Operation::Export),
        ("import-interface", Operation::Import),
        ("reset-interface", Operation::Reset),
    ] {
        let action = gio::SimpleAction::new(name, None);
        let parent = window.downgrade();
        let page = Rc::downgrade(page);
        let current = current.clone();
        action.connect_activate(move |action, _| {
            let (Some(parent), Some(page)) = (parent.upgrade(), page.upgrade()) else {
                return;
            };
            action.set_enabled(false);
            let action = action.clone();
            let current = current.clone();
            glib::MainContext::default().spawn_local(async move {
                if let Err(error) = execute(parent.upcast_ref(), &page, &current, op).await {
                    super::sidebar_menu::message(parent.upcast_ref(), op.title(), &error);
                }
                action.set_enabled(true);
            });
        });
        window.add_action(&action);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_picker_data_path_roundtrips_and_rejects_oversized_and_unrecognized_preferences() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let file = gio::File::for_path(&path);
        let expected = skybridge_ui::InterfacePreferences::from_appearance(
            &skybridge_ui::AppearanceSettings::default(),
        );
        glib::MainContext::new().block_on(async {
            write_preferences(&file, &expected).await.unwrap();
            assert_eq!(
                read_preferences(&file).await.unwrap(),
                PortablePreferences::from(expected)
            );
            std::fs::write(&path, vec![b' '; 8192]).unwrap();
            assert!(read_preferences(&file).await.is_err());
            std::fs::write(
                &path,
                br#"{"format":"skybridge-interface-v1","security":{"require_pqc":false}}"#,
            )
            .unwrap();
            assert!(read_preferences(&file).await.is_err());
            assert!(
                read_preferences(&gio::File::for_path(dir.path()))
                    .await
                    .is_err()
            );
        });
    }
}
