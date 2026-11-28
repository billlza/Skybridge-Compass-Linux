//! NetworkManager scan results are displayed locally. The desktop remains responsible for association.
use super::settings_editor::{ChangeHandler, check};
use super::settings_permissions::{Availability, NETWORK, call, property};
use crate::{NetworkSettings, SettingsChange, utils::localized_text as tr};
use gtk4::{self as gtk, gio, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    rc::Rc,
    time::Duration,
};
const WIRELESS: &str = "org.freedesktop.NetworkManager.Device.Wireless";

#[derive(Debug, PartialEq, Eq)]
struct AccessPoint {
    ssid: String,
    mhz: u32,
    strength: u8,
}
fn labels(aps: &[AccessPoint], hidden: bool, prefer_fast: bool) -> Vec<String> {
    let mut rows = aps
        .iter()
        .filter(|ap| hidden || !ap.ssid.is_empty())
        .collect::<Vec<_>>();
    rows.sort_by_key(|ap| {
        (
            std::cmp::Reverse(prefer_fast && ap.mhz >= 4900),
            std::cmp::Reverse(ap.strength),
            &ap.ssid,
            ap.mhz,
        )
    });
    rows.into_iter()
        .take(24)
        .map(|ap| {
            format!(
                "{}  ·  {:.1} GHz  ·  {}%",
                if ap.ssid.is_empty() {
                    tr("隐藏网络", "Hidden network", "非表示ネットワーク")
                } else {
                    &ap.ssid
                },
                f64::from(ap.mhz) / 1000.,
                ap.strength
            )
        })
        .collect()
}
async fn list() -> Result<Vec<AccessPoint>, Availability> {
    let bus = gio::bus_get_future(gio::BusType::System)
        .await
        .map_err(|e| Availability::bus_error(&e))?;
    let devices = call(
        &bus,
        NETWORK,
        "/org/freedesktop/NetworkManager",
        NETWORK,
        "GetDevices",
        None,
    )
    .await?
    .get::<(Vec<glib::variant::ObjectPath>,)>()
    .ok_or(Availability::Unknown)?
    .0;
    let mut access_points = Vec::new();
    let mut wireless = false;
    for device in devices {
        let kind = property(
            &bus,
            NETWORK,
            &device,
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
        let last_scan = || property(&bus, NETWORK, &device, WIRELESS, "LastScan");
        let previous = last_scan()
            .await?
            .get::<i64>()
            .ok_or(Availability::Unknown)?;
        let options = HashMap::<String, glib::Variant>::new();
        call(
            &bus,
            NETWORK,
            &device,
            WIRELESS,
            "RequestScan",
            Some(&(options,).to_variant()),
        )
        .await?;
        loop {
            let current = last_scan()
                .await?
                .get::<i64>()
                .ok_or(Availability::Unknown)?;
            if current > previous {
                break;
            }
            glib::timeout_future(Duration::from_millis(300)).await;
        }
        let aps = call(&bus, NETWORK, &device, WIRELESS, "GetAllAccessPoints", None)
            .await?
            .get::<(Vec<glib::variant::ObjectPath>,)>()
            .ok_or(Availability::Unknown)?
            .0;
        for ap in aps.into_iter().take(256) {
            let data = call(
                &bus,
                NETWORK,
                &ap,
                "org.freedesktop.DBus.Properties",
                "GetAll",
                Some(&("org.freedesktop.NetworkManager.AccessPoint",).to_variant()),
            )
            .await?
            .get::<(HashMap<String, glib::Variant>,)>()
            .ok_or(Availability::Unknown)?
            .0;
            let ssid = data
                .get("Ssid")
                .and_then(glib::Variant::get::<Vec<u8>>)
                .filter(|s| s.len() <= 32)
                .ok_or(Availability::Unknown)?;
            let mhz = data
                .get("Frequency")
                .and_then(glib::Variant::get::<u32>)
                .ok_or(Availability::Unknown)?;
            let strength = data
                .get("Strength")
                .and_then(glib::Variant::get::<u8>)
                .filter(|x| *x <= 100)
                .ok_or(Availability::Unknown)?;
            let ssid = String::from_utf8_lossy(&ssid)
                .chars()
                .map(|c| if c.is_control() { '�' } else { c })
                .collect();
            access_points.push(AccessPoint {
                ssid,
                mhz,
                strength,
            });
        }
    }
    if wireless {
        Ok(access_points)
    } else {
        Err(Availability::NotProvided)
    }
}

pub(super) fn controls(
    panel: &gtk::Box,
    settings: &NetworkSettings,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let hidden = check(
        panel,
        tr(
            "显示隐藏网络",
            "Show hidden networks",
            "非表示のネットワークを表示",
        ),
        settings.show_hidden_wifi,
        SettingsChange::HiddenWifi,
        handler,
        status,
    );
    let fast = check(
        panel,
        tr(
            "优先显示 5 GHz 和 6 GHz 网络",
            "List 5 GHz and 6 GHz first",
            "5 GHz・6 GHz を優先表示",
        ),
        settings.prefer_fast_wifi,
        SettingsChange::FastWifi,
        handler,
        status,
    );
    let line = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let caption = gtk::Label::builder()
        .label(tr(
            "Wi-Fi 扫描超时（秒）",
            "Wi-Fi scan timeout (seconds)",
            "Wi-Fi スキャンのタイムアウト（秒）",
        ))
        .xalign(0.)
        .hexpand(true)
        .build();
    let timeout = gtk::SpinButton::with_range(1., 120., 1.);
    timeout.set_value(f64::from(settings.wifi_scan_timeout_secs));
    timeout.update_property(&[gtk::accessible::Property::Label(caption.text().as_str())]);
    let saved = Cell::new(settings.wifi_scan_timeout_secs);
    let writer = handler.clone();
    let feedback = status.clone();
    timeout.connect_value_changed(move |spin| {
        let value = spin.value_as_int() as u32;
        if value == saved.get() {
            return;
        }
        let result = writer
            .borrow()
            .as_ref()
            .ok_or_else(|| "settings writer unavailable".to_owned())
            .and_then(|cb| cb(SettingsChange::WifiTimeout(value)));
        match result {
            Ok(()) => saved.set(value),
            Err(err) => {
                feedback.set_text(&err);
                spin.set_value(f64::from(saved.get()));
            }
        }
    });
    line.append(&caption);
    line.append(&timeout);
    panel.append(&line);
    let start = gtk::Button::with_label(tr(
        "扫描 Wi-Fi 网络",
        "Scan Wi-Fi networks",
        "Wi-Fi をスキャン",
    ));
    start.add_css_class("settings-small-button");
    start.set_halign(gtk::Align::Start);
    panel.append(&start);
    let output = gtk::Label::builder().xalign(0.).wrap(true).build();
    output.set_visible(false);
    panel.append(&output);
    let results = Rc::new(RefCell::new(None::<Vec<AccessPoint>>));
    let render = Rc::new({
        let results = results.clone();
        let text = output.downgrade();
        let hidden = hidden.downgrade();
        let fast = fast.downgrade();
        move || {
            if let (Some(text), Some(hidden), Some(fast)) =
                (text.upgrade(), hidden.upgrade(), fast.upgrade())
                && let Some(aps) = results.borrow().as_ref()
            {
                let items = labels(aps, hidden.is_active(), fast.is_active());
                text.set_visible(true);
                if items.is_empty() {
                    text.set_text(tr(
                        "未找到符合条件的网络",
                        "No matching networks",
                        "該当するネットワークがありません",
                    ))
                } else {
                    text.set_text(&items.join("\n"));
                }
            }
        }
    });
    for check in [hidden, fast] {
        let apply = render.clone();
        check.connect_toggled(move |_| apply());
    }
    start.connect_clicked(move |b| {
        if !b.is_sensitive() {
            return;
        }
        b.set_sensitive(false);
        let b = b.downgrade();
        let text = output.downgrade();
        let render = render.clone();
        let results = results.clone();
        let budget = Duration::from_secs(timeout.value_as_int() as u64);
        results.borrow_mut().take();
        output.set_visible(true);
        output.set_text(tr("正在扫描…", "Scanning…", "スキャン中…"));
        glib::MainContext::default().spawn_local(async move {
            let scanned = glib::future_with_timeout(budget, list()).await;
            let (Some(text), Some(b)) = (text.upgrade(), b.upgrade()) else {
                return;
            };
            match scanned {
                Ok(Ok(aps)) => {
                    *results.borrow_mut() = Some(aps);
                    render();
                }
                Ok(Err(reason)) => text.set_text(reason.label()),
                Err(_) => text.set_text(tr(
                    "扫描超时",
                    "Scan timed out",
                    "スキャンがタイムアウトしました",
                )),
            }
            b.set_sensitive(true);
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hidden_and_high_band_filters_use_observed_network_attributes() {
        let aps = [
            AccessPoint {
                ssid: "known".into(),
                mhz: 2412,
                strength: 90,
            },
            AccessPoint {
                ssid: String::new(),
                mhz: 5985,
                strength: 40,
            },
        ];
        assert_eq!(labels(&aps, false, true), ["known  ·  2.4 GHz  ·  90%"]);
        assert!(labels(&aps, true, true)[0].contains("6.0 GHz"));
        assert!(labels(&aps, true, false)[0].starts_with("known"));
    }
}
