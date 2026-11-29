use super::settings_symbols::Symbol;
use super::{settings_editor::preference_section, settings_symbols};
use crate::utils::localized_text as tr;
use gtk4::{self as gtk, gio, glib, prelude::*};
use std::{collections::HashMap, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Availability {
    Available,
    Enabled,
    Disabled,
    Ask,
    Denied,
    NotProvided,
    Unknown,
}
impl Availability {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Available => tr("可用", "Available", "利用可能"),
            Self::Enabled => tr("已启用", "Enabled", "有効"),
            Self::Disabled => tr("已关闭", "Off", "無効"),
            Self::Ask => tr("需要系统授权", "Requires approval", "システムの許可が必要"),
            Self::Denied => tr("访问被拒绝", "Access denied", "アクセス拒否"),
            Self::NotProvided => tr("此会话未提供", "Not provided", "この環境では未提供"),
            Self::Unknown => tr("无法核实", "Could not verify", "確認できません"),
        }
    }
    fn usable(self) -> bool {
        matches!(self, Self::Available | Self::Enabled)
    }
    fn show(self, label: &gtk::Label) {
        let emphasis = match self {
            Self::Available | Self::Enabled => "success",
            Self::Ask => "warning",
            Self::Denied => "error",
            Self::Disabled | Self::NotProvided | Self::Unknown => "dim-label",
        };
        label.set_css_classes(&["permission-value", emphasis]);
        label.set_text(self.label());
    }
    fn from_permission(value: Option<&str>) -> Self {
        match value {
            Some("yes") => Self::Available,
            Some("auth") => Self::Ask,
            Some("no") => Self::Denied,
            _ => Self::Unknown,
        }
    }
    pub(super) fn bus_error(e: &glib::Error) -> Self {
        if e.matches(gio::DBusError::AccessDenied) || e.matches(gio::DBusError::AuthFailed) {
            Self::Denied
        } else if e.matches(gio::DBusError::ServiceUnknown)
            || e.matches(gio::DBusError::NameHasNoOwner)
            || e.matches(gio::DBusError::UnknownInterface)
            || e.matches(gio::DBusError::UnknownProperty)
        {
            Self::NotProvided
        } else {
            Self::Unknown
        }
    }
}

pub(super) const NETWORK: &str = "org.freedesktop.NetworkManager";
pub(super) async fn call(
    bus: &gio::DBusConnection,
    service: &str,
    path: &str,
    interface: &str,
    method: &str,
    args: Option<&glib::Variant>,
) -> Result<glib::Variant, Availability> {
    bus.call_future(
        Some(service),
        path,
        interface,
        method,
        args,
        None,
        gio::DBusCallFlags::NO_AUTO_START,
        900,
    )
    .await
    .map_err(|err| Availability::bus_error(&err))
}
pub(super) async fn property(
    bus: &gio::DBusConnection,
    service: &str,
    path: &str,
    interface: &str,
    name: &str,
) -> Result<glib::Variant, Availability> {
    let ret = call(
        bus,
        service,
        path,
        "org.freedesktop.DBus.Properties",
        "Get",
        Some(&(interface, name).to_variant()),
    )
    .await?;
    ret.get::<(glib::Variant,)>()
        .map(|(v,)| v)
        .ok_or(Availability::Unknown)
}
pub(super) type BluezObjects =
    HashMap<glib::variant::ObjectPath, HashMap<String, HashMap<String, glib::Variant>>>;

fn bluetooth_state(objects: &BluezObjects) -> Availability {
    let mut found = false;
    let mut unknown = false;
    for adapter in objects
        .values()
        .filter_map(|interfaces| interfaces.get("org.bluez.Adapter1"))
    {
        found = true;
        match adapter.get("Powered").and_then(glib::Variant::get::<bool>) {
            Some(true) => return Availability::Enabled,
            Some(false) => {}
            None => unknown = true,
        }
    }
    if unknown {
        Availability::Unknown
    } else if found {
        Availability::Disabled
    } else {
        Availability::NotProvided
    }
}

async fn current_wifi() -> Result<String, Availability> {
    let bus = gio::bus_get_future(gio::BusType::System)
        .await
        .map_err(|err| Availability::bus_error(&err))?;
    let reply = call(
        &bus,
        NETWORK,
        "/org/freedesktop/NetworkManager",
        NETWORK,
        "GetDevices",
        None,
    )
    .await?;
    let (devices,) = reply
        .get::<(Vec<glib::variant::ObjectPath>,)>()
        .ok_or(Availability::Unknown)?;
    let mut wireless = false;
    let mut names = Vec::new();
    for path in devices {
        let kind = property(
            &bus,
            NETWORK,
            &path,
            "org.freedesktop.NetworkManager.Device",
            "DeviceType",
        )
        .await?
        .get::<u32>()
        .ok_or(Availability::Unknown)?;
        if kind != 2 {
            continue;
        }
        wireless = true;
        let ap = property(
            &bus,
            NETWORK,
            &path,
            "org.freedesktop.NetworkManager.Device.Wireless",
            "ActiveAccessPoint",
        )
        .await?
        .get::<glib::variant::ObjectPath>()
        .ok_or(Availability::Unknown)?;
        if ap.as_str() == "/" {
            continue;
        }
        let ssid = property(
            &bus,
            NETWORK,
            &ap,
            "org.freedesktop.NetworkManager.AccessPoint",
            "Ssid",
        )
        .await?
        .get::<Vec<u8>>()
        .ok_or(Availability::Unknown)?;
        if ssid.len() > 32 {
            return Err(Availability::Unknown);
        }
        let name: String = String::from_utf8_lossy(&ssid)
            .chars()
            .map(|c| if c.is_control() { '�' } else { c })
            .collect();
        names.push(if name.is_empty() {
            tr("隐藏的网络", "Hidden network", "非表示ネットワーク").to_owned()
        } else {
            name
        });
    }
    if !wireless {
        return Err(Availability::NotProvided);
    }
    if names.is_empty() {
        return Ok(tr("未连接", "Not connected", "未接続").into());
    }
    names.sort();
    names.dedup();
    Ok(names.join(" · "))
}

pub(super) fn wifi_section(
    page: &gtk::Box,
    settings: &crate::NetworkSettings,
    handler: &super::settings_editor::ChangeHandler,
    status: &gtk::Label,
) {
    let section = preference_section(
        page,
        tr("Wi-Fi 配置", "Wi-Fi configuration", "Wi-Fi 設定"),
        true,
    );
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let current = gtk::Label::builder()
        .hexpand(true)
        .xalign(0.)
        .wrap(true)
        .build();
    let refresh = gtk::Button::with_label(tr("刷新", "Refresh", "更新"));
    crate::desktop::landmark(&refresh, "wifi-refresh");
    refresh.add_css_class("settings-small-button");
    refresh.set_valign(gtk::Align::Center);
    line.append(&current);
    line.append(&refresh);
    section.append(&line);
    super::settings_wifi::controls(&section, settings, handler, status);
    refresh.connect_clicked(move |refresh| {
        if !refresh.is_sensitive() {
            return;
        }
        refresh.set_sensitive(false);
        current.set_text(tr(
            "正在读取当前 Wi-Fi…",
            "Reading current Wi-Fi…",
            "Wi-Fi を読み込み中…",
        ));
        let current = current.downgrade();
        let refresh = refresh.downgrade();
        glib::MainContext::default().spawn_local(async move {
            let result = glib::future_with_timeout(Duration::from_secs(6), current_wifi()).await;
            let (Some(current), Some(refresh)) = (current.upgrade(), refresh.upgrade()) else {
                return;
            };
            let caption = match result {
                Ok(Ok(name)) => name,
                Ok(Err(Availability::NotProvided)) => tr(
                    "未提供无线适配器或 NetworkManager 服务",
                    "No wireless adapter or NetworkManager service",
                    "無線アダプターまたは NetworkManager がありません",
                )
                .to_owned(),
                Ok(Err(state)) => state.label().to_owned(),
                Err(_) => {
                    tr("查询超时", "Query timed out", "照会がタイムアウトしました").to_owned()
                }
            };
            current.set_text(&format!(
                "{} · {caption}",
                tr("当前 Wi-Fi", "Current Wi-Fi", "現在の Wi-Fi")
            ));
            refresh.set_sensitive(true);
        });
    });
    let refresh = refresh.downgrade();
    page.connect_map(move |_| {
        if let Some(button) = refresh.upgrade() {
            button.emit_clicked();
        }
    });
}

fn observed(outcome: Result<Availability, Availability>) -> Availability {
    outcome.unwrap_or_else(|state| state)
}

async fn snapshot(has_settings: bool) -> [Availability; 5] {
    let mut states = [Availability::Unknown; 5];
    states[4] = if has_settings {
        Availability::Available
    } else {
        Availability::NotProvided
    };
    if let Ok(bus) = gio::bus_get_future(gio::BusType::System).await {
        states[0] = observed(
            property(
                &bus,
                NETWORK,
                "/org/freedesktop/NetworkManager",
                NETWORK,
                "WirelessEnabled",
            )
            .await
            .map(|v| match v.get::<bool>() {
                Some(true) => Availability::Enabled,
                Some(false) => Availability::Disabled,
                None => Availability::Unknown,
            }),
        );
        states[1] = observed(
            call(
                &bus,
                "org.bluez",
                "/",
                "org.freedesktop.DBus.ObjectManager",
                "GetManagedObjects",
                None,
            )
            .await
            .map(|reply| {
                reply
                    .get::<(BluezObjects,)>()
                    .map_or(Availability::Unknown, |(objects,)| {
                        bluetooth_state(&objects)
                    })
            }),
        );
        states[3] = observed(
            call(
                &bus,
                NETWORK,
                "/org/freedesktop/NetworkManager",
                NETWORK,
                "GetPermissions",
                None,
            )
            .await
            .map(|v| {
                v.get::<(HashMap<String, String>,)>()
                    .map_or(Availability::Unknown, |(values,)| {
                        Availability::from_permission(
                            values
                                .get("org.freedesktop.NetworkManager.settings.modify.system")
                                .map(String::as_str),
                        )
                    })
            }),
        );
    }
    if let Ok(bus) = gio::bus_get_future(gio::BusType::Session).await {
        states[2] = observed(
            property(
                &bus,
                "org.freedesktop.portal.Desktop",
                "/org/freedesktop/portal/desktop",
                "org.freedesktop.portal.Location",
                "version",
            )
            .await
            .map(|v| match v.get::<u32>() {
                Some(n) if n > 0 => Availability::Ask,
                _ => Availability::Unknown,
            }),
        );
    }
    states
}

pub(super) fn build(page: &gtk::Box) {
    let status_card = preference_section(
        page,
        tr("权限状态", "Permission status", "権限の状態"),
        true,
    );
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let status = gtk::Label::builder()
        .xalign(0.)
        .wrap(true)
        .hexpand(true)
        .build();
    let refresh = gtk::Button::with_label(tr("刷新状态", "Refresh status", "状態を更新"));
    refresh.add_css_class("settings-small-button");
    refresh.set_valign(gtk::Align::Center);
    line.append(&status);
    line.append(&refresh);
    crate::desktop::landmark(&refresh, "permission-refresh");
    status_card.append(&line);
    let detail = preference_section(
        page,
        tr("详细权限", "Permission details", "権限の詳細"),
        true,
    );
    let installed = gio::AppInfo::all();
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let mut ids = vec![
        "gnome-privacy-panel.desktop",
        "org.gnome.Settings.desktop",
        "systemsettings.desktop",
        "systemsettings5.desktop",
        "xfce-settings-manager.desktop",
    ];
    if desktop.split(':').any(|d| d.eq_ignore_ascii_case("KDE")) {
        ids.rotate_left(2);
    } else if desktop.split(':').any(|d| d.eq_ignore_ascii_case("XFCE")) {
        ids.rotate_right(1);
    }
    let manager = ids.into_iter().find_map(|id| {
        installed
            .iter()
            .find(|app| app.id().as_deref() == Some(id))
            .cloned()
    });
    let mut values = Vec::new();
    for (symbol, title, subtitle, panel_id) in [
        (
            Some(Symbol::WiFi),
            tr("Wi-Fi 网络访问", "Wi-Fi networking", "Wi-Fiネットワーク"),
            tr(
                "系统无线网络开关",
                "Wireless networking setting",
                "無線ネットワークの設定",
            ),
            "gnome-wifi-panel.desktop",
        ),
        (
            Some(Symbol::Bluetooth),
            tr("蓝牙服务", "Bluetooth service", "Bluetoothサービス"),
            tr(
                "桌面会话中蓝牙适配器的实际电源状态",
                "Power state of the Bluetooth adapter in this session",
                "セッションの Bluetooth アダプターの電源状態",
            ),
            "gnome-bluetooth-panel.desktop",
        ),
        (
            Some(Symbol::Location),
            tr("位置服务", "Location services", "位置情報"),
            tr(
                "位置访问由桌面门户单独授权",
                "Location requests are authorized by the desktop portal",
                "位置情報へのアクセスは個別に許可",
            ),
            "gnome-location-panel.desktop",
        ),
        (
            Some(Symbol::Network),
            tr("网络配置", "Network configuration", "ネットワーク設定"),
            tr(
                "修改系统网络连接的权限",
                "Permission to change system network connections",
                "システム接続の変更権限",
            ),
            "gnome-network-panel.desktop",
        ),
        (
            None,
            tr("系统设置", "System settings", "システム設定"),
            tr(
                "此桌面提供的设置应用",
                "Settings application provided by this desktop",
                "デスクトップの設定アプリ",
            ),
            "",
        ),
    ] {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        row.add_css_class("permission-row");
        let icon = symbol.map_or_else(
            || crate::components::settings_gear(16, true),
            |item| settings_symbols::icon(item, 16),
        );
        icon.add_css_class("permission-icon");
        let slot = gtk::CenterBox::new();
        crate::desktop::landmark(&icon, "permission-icon");
        slot.set_center_widget(Some(&icon));
        crate::theme::register_scaled_size(&slot, Some(20), None);
        row.append(&slot);
        let copy = gtk::Box::new(gtk::Orientation::Vertical, 2);
        copy.set_hexpand(true);
        let label = gtk::Label::builder().label(title).xalign(0.).build();
        label.add_css_class("permission-name");
        copy.append(&label);
        let label = gtk::Label::builder()
            .label(subtitle)
            .xalign(0.)
            .wrap(true)
            .build();
        label.add_css_class("permission-caption");
        copy.append(&label);
        row.append(&copy);
        let trailing = gtk::Box::new(gtk::Orientation::Vertical, 2);
        trailing.set_valign(gtk::Align::Center);
        let value = gtk::Label::new(None);
        value.set_halign(gtk::Align::End);
        value.add_css_class("permission-value");
        trailing.append(&value);
        values.push(value);
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        actions.set_halign(gtk::Align::End);
        if panel_id == "gnome-location-panel.desktop" {
            let request = gtk::Button::with_label(tr("请求授权", "Request access", "許可を求める"));
            request.add_css_class("settings-small-button");
            request.set_valign(gtk::Align::Center);
            request.set_action_name(Some("app.request-city-access"));
            actions.append(&request);
        }
        if let Some(target) = installed
            .iter()
            .find(|item| item.id().as_deref() == Some(panel_id))
            .cloned()
        {
            let open = gtk::Button::with_label(tr("管理", "Manage", "管理"));
            open.set_valign(gtk::Align::Center);
            open.add_css_class("settings-small-button");
            let result = status.downgrade();
            open.connect_clicked(move |_| {
                if let Err(error) = target.launch(&[], None::<&gio::AppLaunchContext>)
                    && let Some(label) = result.upgrade()
                {
                    label.set_text(&error.to_string());
                }
            });
            actions.append(&open);
        }
        if actions.first_child().is_some() {
            trailing.append(&actions);
        }
        row.append(&trailing);
        detail.append(&row);
    }
    let help = preference_section(
        page,
        tr("权限帮助", "Permission help", "権限のヘルプ"),
        true,
    );
    let hint = gtk::Label::builder()
        .label(tr(
            "网络配置和位置访问由当前 Linux 桌面授权。",
            "Your Linux desktop manages network and location permissions.",
            "ネットワークと位置情報の権限はデスクトップで管理します。",
        ))
        .xalign(0.)
        .wrap(true)
        .build();
    help.append(&hint);
    let open = gtk::Button::with_label(tr(
        "打开系统设置",
        "Open system settings",
        "システム設定を開く",
    ));
    open.add_css_class("settings-small-button");
    open.set_halign(gtk::Align::Start);
    open.set_sensitive(manager.is_some());
    help.append(&open);
    let has_settings = manager.is_some();
    if let Some(desktop) = manager {
        let message = status.clone();
        open.connect_clicked(move |_| {
            if let Err(err) = desktop.launch(&[], gio::AppLaunchContext::NONE) {
                message.set_text(&err.to_string());
            }
        });
    }
    let status_for_click = status.clone();
    refresh.connect_clicked(move |button| {
        if !button.is_sensitive() {
            return;
        }
        button.set_sensitive(false);
        status_for_click.set_text(tr("正在核对…", "Checking…", "確認中…"));
        let button = button.downgrade();
        let status = status_for_click.downgrade();
        let labels = values.clone();
        glib::MainContext::default().spawn_local(async move {
            let result =
                glib::future_with_timeout(Duration::from_secs(6), snapshot(has_settings)).await;
            let (Some(button), Some(status)) = (button.upgrade(), status.upgrade()) else {
                return;
            };
            match result {
                Ok(states) => {
                    let available = states.iter().filter(|s| s.usable()).count();
                    status.set_text(&format!(
                        "{}  {available}/5  {}",
                        tr("权限摘要", "Permission summary", "権限の概要"),
                        tr("项可用", "available", "項目が利用可能")
                    ));
                    for (label, state) in labels.iter().zip(states) {
                        state.show(label);
                    }
                }
                Err(_) => {
                    status.set_text(tr(
                        "状态查询超时",
                        "Status check timed out",
                        "状態確認がタイムアウトしました",
                    ));
                    for label in labels {
                        Availability::Unknown.show(&label);
                    }
                }
            }
            button.set_sensitive(true);
        });
    });
    let refresh = refresh.downgrade();
    page.connect_map(move |_| {
        if let Some(button) = refresh.upgrade() {
            button.emit_clicked()
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bluetooth_requires_a_real_powered_adapter() {
        let path = glib::variant::ObjectPath::try_from("/org/bluez/hci0").unwrap();
        let mut objects = BluezObjects::new();
        assert_eq!(bluetooth_state(&objects), Availability::NotProvided);
        objects.insert(
            path.clone(),
            HashMap::from([("org.bluez.Adapter1".into(), HashMap::new())]),
        );
        assert_eq!(bluetooth_state(&objects), Availability::Unknown);
        let property = |v: bool| {
            HashMap::from([(
                "org.bluez.Adapter1".into(),
                HashMap::from([("Powered".to_owned(), v.to_variant())]),
            )])
        };
        objects.insert(path.clone(), property(false));
        assert_eq!(bluetooth_state(&objects), Availability::Disabled);
        objects.insert(path, property(true));
        assert_eq!(bluetooth_state(&objects), Availability::Enabled);
    }
    #[test]
    fn network_permission_distinguishes_authorization_denial_and_unknown() {
        for (v, expected) in [
            (Some("yes"), Availability::Available),
            (Some("auth"), Availability::Ask),
            (Some("no"), Availability::Denied),
            (None, Availability::Unknown),
            (Some("other"), Availability::Unknown),
        ] {
            assert_eq!(Availability::from_permission(v), expected);
        }
        assert!(!Availability::Ask.usable() && !Availability::Unknown.usable());
    }
}
