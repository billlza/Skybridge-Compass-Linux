use gtk4::{self as gtk, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_core::account_devices::{AccountDeviceList, AccountDeviceRecord};
use std::{cell::RefCell, rc::Rc};

type RemovalCallback = Rc<dyn Fn(AccountDeviceRecord, u64)>;
type CountCallback = Rc<dyn Fn(Option<usize>)>;

/// Native account-device list shared by the Settings account section.
pub struct AccountDevicesPanel {
    /// Panel root.
    pub widget: gtk::Box,
    /// Explicit user refresh control.
    pub refresh: gtk::Button,
    status: gtk::Label,
    rows: gtk::Box,
    removal: Rc<RefCell<Option<RemovalCallback>>>,
    count_changed: RefCell<Option<CountCallback>>,
    registered: RefCell<Vec<String>>,
    compact: bool,
    manage: bool,
}
impl Default for AccountDevicesPanel {
    fn default() -> Self {
        Self::new()
    }
}
impl AccountDevicesPanel {
    /// Construct a native list without performing I/O.
    pub fn new() -> Self {
        Self::build(false, true)
    }

    /// A read-only dashboard projection of the same controller state.
    pub fn summary() -> Self {
        Self::build(true, false)
    }

    /// A complete discovery list; account removal stays in account settings.
    pub fn discovery() -> Self {
        Self::build(false, false)
    }

    fn build(compact: bool, manage: bool) -> Self {
        let widget = gtk::Box::new(gtk::Orientation::Vertical, 10);
        widget.add_css_class(if compact { "panel" } else { "settings-panel" });
        widget.add_css_class("account-devices-panel");
        let header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let title = gtk::Label::new(Some(text(
            "账号设备",
            "Account devices",
            "アカウントのデバイス",
        )));
        title.set_hexpand(!compact);
        title.set_xalign(0.0);
        let status = gtk::Label::new(Some(text(
            "请先登录",
            "Sign in to manage devices",
            "ログインしてデバイスを管理",
        )));
        status.set_wrap(true);
        status.set_xalign(0.0);
        let refresh = gtk::Button::with_label(text("刷新", "Refresh", "更新"));
        title.add_css_class("panel-title");
        header.append(&title);
        if compact {
            status.set_hexpand(true);
            status.add_css_class("caption");
            header.append(&status);
        }
        header.append(&refresh);
        if compact {
            let all = gtk::Button::with_label(text("查看全部", "View all", "すべて表示"));
            all.set_action_name(Some("app.show-account-devices"));
            header.append(&all);
        }
        if !compact && !manage {
            let manage_button =
                gtk::Button::with_label(text("管理设备", "Manage devices", "デバイス管理"));
            manage_button.set_action_name(Some("app.navigate"));
            manage_button.set_action_target_value(Some(&"settings".to_variant()));
            header.append(&manage_button);
        }
        widget.append(&header);
        if !compact {
            widget.append(&status);
        }
        let rows = gtk::Box::new(gtk::Orientation::Vertical, if compact { 6 } else { 10 });
        widget.append(&rows);
        refresh.set_sensitive(false);
        Self {
            widget,
            refresh,
            status,
            rows,
            removal: Rc::new(RefCell::new(None)),
            count_changed: RefCell::new(None),
            registered: RefCell::default(),
            compact,
            manage,
        }
    }

    /// Bind the application-owned operation, not a separate account implementation.
    pub fn connect_remove(&self, callback: impl Fn(AccountDeviceRecord, u64) + 'static) {
        *self.removal.borrow_mut() = Some(Rc::new(callback));
    }

    /// Bind a summary to this exact account snapshot, including unavailable state.
    pub fn connect_online_count(&self, callback: impl Fn(Option<usize>) + 'static) {
        *self.count_changed.borrow_mut() = Some(Rc::new(callback));
    }

    pub(super) fn registered_ids(&self) -> std::cell::Ref<'_, Vec<String>> {
        self.registered.borrow()
    }

    /// Show only real snapshots; errors remain explicit and never create a successful empty list.
    pub fn render(
        &self,
        snapshot: Option<&AccountDeviceList>,
        status: &str,
        generation: u64,
        busy: bool,
        can_refresh: bool,
    ) {
        self.status.set_label(status);
        *self.registered.borrow_mut() = snapshot
            .into_iter()
            .flat_map(|list| list.devices.iter().map(|row| row.device_id.clone()))
            .collect();
        if let Some(callback) = self.count_changed.borrow().as_ref() {
            callback(snapshot.map(|snapshot| {
                snapshot
                    .devices
                    .iter()
                    .filter(|device| device.online)
                    .count()
            }));
        }
        self.refresh.set_sensitive(!busy && can_refresh);
        while let Some(child) = self.rows.first_child() {
            self.rows.remove(&child);
        }
        let Some(snapshot) = snapshot else { return };
        let can_remove = snapshot
            .devices
            .iter()
            .any(|row| row.is_caller && row.status == "active");
        let mut ordered: Vec<_> = snapshot.devices.iter().collect();
        ordered.sort_by_key(|row| (!row.is_caller, !row.online, row.device_name.clone()));
        for record in ordered
            .into_iter()
            .take(if self.compact { 4 } else { usize::MAX })
        {
            let row = gtk::Box::new(
                if self.compact {
                    gtk::Orientation::Horizontal
                } else {
                    gtk::Orientation::Vertical
                },
                if self.compact { 12 } else { 4 },
            );
            row.add_css_class("account-device-row");
            let text_column = if self.compact {
                row.add_css_class("compact");
                let platform = record.platform.as_deref().map(str::to_ascii_lowercase);
                let icon = crate::utils::image_from_icon_name(match platform.as_deref() {
                    Some("ios" | "ipados" | "android") => "phone-symbolic",
                    _ => "computer-symbolic",
                });
                crate::theme::set_icon_size(&icon, 24);
                icon.add_css_class("status-good");
                row.append(&icon);
                let column = gtk::Box::new(gtk::Orientation::Vertical, 2);
                column.set_hexpand(true);
                column.set_valign(gtk::Align::Center);
                row.append(&column);
                column
            } else {
                row.clone()
            };
            let name = record
                .device_name
                .as_deref()
                .filter(|name| !name.is_empty())
                .unwrap_or(&record.device_id);
            let title = gtk::Label::new(Some(name));
            title.set_xalign(0.0);
            title.set_wrap(!self.compact);
            if self.compact {
                title.set_ellipsize(gtk::pango::EllipsizeMode::End);
                title.set_max_width_chars(44);
                title.set_tooltip_text(Some(name));
            }
            title.add_css_class("heading");
            text_column.append(&title);
            let detail = format!(
                "{} · {} · {}",
                record.device_model.as_deref().unwrap_or(text(
                    "未上报型号",
                    "Model not reported",
                    "機種情報なし"
                )),
                record.os_version.as_deref().unwrap_or(""),
                record.app_version.as_deref().unwrap_or("")
            );
            let detail_label = gtk::Label::new(Some(&detail));
            detail_label.set_xalign(0.0);
            detail_label.set_wrap(!self.compact);
            if self.compact {
                detail_label.set_ellipsize(gtk::pango::EllipsizeMode::End);
                detail_label.set_max_width_chars(60);
                detail_label.add_css_class("caption");
                detail_label.set_tooltip_text(Some(&detail));
            }
            detail_label.add_css_class("dim-label");
            text_column.append(&detail_label);
            let state = format!(
                "{}{}{}",
                if record.is_caller {
                    text("本机 · ", "This device · ", "このデバイス · ")
                } else {
                    ""
                },
                if record.online {
                    text("在线", "Online", "オンライン")
                } else {
                    text("离线", "Offline", "オフライン")
                },
                if record.status == "active" {
                    String::new()
                } else {
                    format!(" · {}", record.status)
                }
            );
            let state_label = gtk::Label::new(Some(&state));
            state_label.set_xalign(if self.compact { 1.0 } else { 0.0 });
            if self.compact {
                state_label.set_valign(gtk::Align::Center);
                state_label.add_css_class("caption");
                state_label.add_css_class(if record.online {
                    "status-connected"
                } else {
                    "dim-label"
                });
            }
            row.append(&state_label);
            if !self.manage {
                self.rows.append(&row);
                continue;
            }
            let remove = gtk::Button::with_label(text(
                "从账号移除",
                "Remove from account",
                "アカウントから削除",
            ));
            remove.add_css_class("destructive-action");
            remove.set_halign(gtk::Align::Start);
            remove.set_sensitive(can_remove && !busy);
            let selected = record.clone();
            let callback = self.removal.clone();
            let parent = self.widget.clone();
            remove.connect_clicked(move |_| {
                let name = selected.device_name.as_deref().unwrap_or(&selected.device_id);
                let message = format!("{} “{}”? {}", text("从账号移除", "Remove from account", "アカウントから削除"), name,
                    text("该设备将无法继续使用账号设备服务。本地文件和已保存的配对不会被删除。",
                         "This device will lose access to account device services. Local files and saved pairings are retained.",
                         "このデバイスはアカウントのデバイスサービスを利用できなくなります。ローカルファイルと保存済みのペアリングは保持されます。"));
                let dialog = adw::AlertDialog::new(Some(text("移除账号设备", "Remove account device", "アカウントのデバイスを削除")), Some(&message));
                dialog.add_response("cancel", text("取消", "Cancel", "キャンセル")); dialog.add_response("remove", text("移除", "Remove", "削除"));
                dialog.set_default_response(Some("cancel")); dialog.set_close_response("cancel");
                dialog.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
                let selected = selected.clone(); let callback = callback.clone();
                dialog.connect_response(Some("remove"), move |_, _| {
                    if let Some(action) = callback.borrow().as_ref() { action(selected.clone(), generation); }
                });
                dialog.present(Some(&parent));
            });
            row.append(&remove);
            self.rows.append(&row);
        }
    }
}

pub use crate::utils::localized_text as text;
