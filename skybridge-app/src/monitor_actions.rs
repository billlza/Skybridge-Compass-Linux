//! Actions on the monitor's real, bounded history, shared by its settings page.
use super::RuntimeSettings;
use gtk4::{self as gtk, gio, glib, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_ui::{MonitorPage, SettingsChange, SettingsPage, utils::localized_text as tr};
use std::rc::Rc;

#[derive(Clone, Copy)]
enum Action {
    Export,
    Clear,
    Reset,
}

impl Action {
    fn title(self) -> &'static str {
        match self {
            Self::Export => tr("导出监控数据", "Export measurements", "測定値を書き出す"),
            Self::Clear => tr("清空监控历史", "Clear monitoring history", "監視履歴を消去"),
            Self::Reset => tr("还原监控设置", "Reset monitor settings", "監視設定を初期化"),
        }
    }
}

async fn execute(
    action: Action,
    window: &adw::ApplicationWindow,
    monitor: &MonitorPage,
    page: &SettingsPage,
    settings: &RuntimeSettings,
) -> Result<(), String> {
    if matches!(action, Action::Export) {
        let picker = gtk::FileDialog::builder()
            .title(action.title())
            .modal(true)
            .initial_name("SkyBridge-monitor.csv")
            .build();
        let file = match picker.save_future(Some(window)).await {
            Ok(file) if file.is_native() => file,
            Ok(_) => {
                return Err(tr(
                    "请选择本地文件",
                    "Choose a local file",
                    "ローカルファイルを選択してください",
                )
                .into());
            }
            Err(err)
                if err.matches(gtk::DialogError::Dismissed)
                    || err.matches(gio::IOErrorEnum::Cancelled) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err.to_string()),
        };
        file.replace_contents_future(
            monitor.history_csv().into_bytes(),
            None,
            false,
            gio::FileCreateFlags::PRIVATE | gio::FileCreateFlags::REPLACE_DESTINATION,
        )
        .await
        .map_err(|(_, err)| err.to_string())?;
        return Ok(());
    }
    let message = match action {
        Action::Clear => tr(
            "清除本次运行采集的监控样本？",
            "Clear the samples collected during this run?",
            "今回収集した測定値を消去しますか？",
        ),
        Action::Reset => tr(
            "将监控选项恢复为默认值？",
            "Restore default monitoring preferences?",
            "監視設定を既定値に戻しますか？",
        ),
        Action::Export => unreachable!(),
    };
    let confirm = adw::AlertDialog::builder()
        .heading(action.title())
        .body(message)
        .build();
    confirm.add_response("cancel", tr("取消", "Cancel", "キャンセル"));
    confirm.add_response("apply", action.title());
    confirm.set_close_response("cancel");
    confirm.set_default_response(Some("cancel"));
    if confirm.choose_future(Some(window)).await.as_str() != "apply" {
        return Ok(());
    }
    match action {
        Action::Clear => monitor.clear_history(),
        Action::Reset => {
            page.apply_change(SettingsChange::ResetMonitoring)?;
            page.reload_editor(&settings.require_current()?)?;
        }
        Action::Export => unreachable!(),
    }
    Ok(())
}

pub(super) fn install(
    window: &adw::ApplicationWindow,
    monitor: &Rc<MonitorPage>,
    page: &Rc<SettingsPage>,
    current: &RuntimeSettings,
) {
    let sampling = gio::SimpleAction::new("toggle-monitor-sampling", None);
    let preferences = Rc::downgrade(page);
    let settings = current.clone();
    let parent = window.downgrade();
    sampling.connect_activate(move |_, _| {
        let (Some(page), Some(window)) = (preferences.upgrade(), parent.upgrade()) else {
            return;
        };
        let update = || -> Result<(), String> {
            let enabled = settings.require_current()?.monitoring.realtime;
            page.apply_change(SettingsChange::MonitorRealtime(!enabled))?;
            page.reload_editor(&settings.require_current()?)
        };
        if let Err(reason) = update() {
            super::sidebar_menu::message(
                window.upcast_ref(),
                tr("系统监控", "System Monitor", "システム監視"),
                &reason,
            );
        }
    });
    window.add_action(&sampling);
    for (name, op) in [
        ("export-monitor", Action::Export),
        ("clear-monitor", Action::Clear),
        ("reset-monitor", Action::Reset),
    ] {
        let action = gio::SimpleAction::new(name, None);
        let parent = window.downgrade();
        let monitor = Rc::downgrade(monitor);
        let page = Rc::downgrade(page);
        let current = current.clone();
        action.connect_activate(move |action, _| {
            let (Some(window), Some(monitor), Some(page)) =
                (parent.upgrade(), monitor.upgrade(), page.upgrade())
            else {
                return;
            };
            action.set_enabled(false);
            let action = action.clone();
            let current = current.clone();
            glib::MainContext::default().spawn_local(async move {
                if let Err(error) = execute(op, &window, &monitor, &page, &current).await {
                    super::sidebar_menu::message(window.upcast_ref(), op.title(), &error);
                }
                action.set_enabled(true);
            });
        });
        window.add_action(&action);
    }
}
