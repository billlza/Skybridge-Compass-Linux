//! BlueZ discovery belongs to a private D-Bus connection. Its lifetime is limited to this scan.
use super::settings_editor::{ChangeHandler, check, choice, preference_section};
use super::settings_permissions::{Availability, BluezObjects, call};
use crate::{AppearanceSettings, SettingsChange, utils::localized_text as tr};
use gtk4::{self as gtk, gio, glib, prelude::*};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

const BLUEZ: &str = "org.bluez";
const ADAPTER: &str = "org.bluez.Adapter1";
const DEVICE: &str = "org.bluez.Device1";

#[derive(Clone)]
struct Seen {
    name: String,
    rssi: Option<i16>,
}

fn listed(peers: &[Seen], prefs: &AppearanceSettings) -> Vec<String> {
    let mut displayed: Vec<_> = peers
        .iter()
        .filter(|peer| {
            prefs
                .minimum_bluetooth_rssi
                .is_none_or(|cut| peer.rssi.is_some_and(|v| v >= cut))
        })
        .collect();
    displayed.sort_by(|a, b| {
        let signal = if prefs.sort_bluetooth_by_signal {
            b.rssi.cmp(&a.rssi)
        } else {
            std::cmp::Ordering::Equal
        };
        signal.then_with(|| a.name.cmp(&b.name))
    });
    displayed
        .into_iter()
        .take(30)
        .map(
            |peer| match peer.rssi.filter(|_| prefs.show_bluetooth_rssi) {
                Some(value) => format!("{}  ·  {value} dBm", peer.name),
                None => peer.name.clone(),
            },
        )
        .collect()
}

async fn objects(bus: &gio::DBusConnection) -> Result<BluezObjects, Availability> {
    call(
        bus,
        BLUEZ,
        "/",
        "org.freedesktop.DBus.ObjectManager",
        "GetManagedObjects",
        None,
    )
    .await?
    .get::<(BluezObjects,)>()
    .map(|(v,)| v)
    .ok_or(Availability::Unknown)
}

fn update_signal(previous: Option<f64>, sample: i16, weight: u8) -> f64 {
    let current = f64::from(sample);
    let alpha = f64::from(weight) / 100.;
    previous.map_or(current, |old| old + (current - old) * alpha)
}

async fn scan(
    weight: u8,
    cancel: Rc<Cell<bool>>,
    button: &gtk::Button,
    update: impl Fn(Vec<Seen>),
) -> Result<usize, Availability> {
    let address = gio::dbus_address_get_for_bus_sync(gio::BusType::System, gio::Cancellable::NONE)
        .map_err(|e| Availability::bus_error(&e))?;
    let bus = gio::DBusConnection::for_address_future(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
    )
    .await
    .map_err(|e| Availability::bus_error(&e))?;
    bus.set_exit_on_close(false);
    let result = async {
        let initial = objects(&bus).await?;
        let mut adapters = initial
            .iter()
            .filter_map(|(path, ifaces)| ifaces.get(ADAPTER).map(|props| (path, props)))
            .collect::<Vec<_>>();
        adapters.sort_by_key(|(path, _)| path.as_str());
        if adapters.is_empty() {
            return Err(Availability::NotProvided);
        }
        let path = adapters
            .into_iter()
            .find(|(_, p)| p.get("Powered").and_then(glib::Variant::get::<bool>) == Some(true))
            .map(|(path, _)| path)
            .ok_or(Availability::Disabled)?;
        if cancel.get() {
            return Ok(0);
        }
        call(&bus, BLUEZ, path, ADAPTER, "StartDiscovery", None).await?;
        let work = async {
            button.set_label(tr("停止扫描", "Stop scanning", "スキャンを停止"));
            let until = Instant::now() + Duration::from_secs(12);
            let mut count = 0;
            let mut signals = std::collections::BTreeMap::<String, f64>::new();
            while !cancel.get() && Instant::now() < until {
                let devices = objects(&bus).await?;
                let mut next_signals = std::collections::BTreeMap::new();
                let peers = devices
                    .iter()
                    .filter_map(|(id, interfaces)| {
                        interfaces.get(DEVICE).map(|props| (id.as_str(), props))
                    })
                    .filter(|(_, p)| {
                        p.get("Adapter")
                            .and_then(glib::Variant::get::<glib::variant::ObjectPath>)
                            .as_ref()
                            == Some(path)
                    })
                    .filter_map(|(id, p)| {
                        let name = p.get("Alias").or_else(|| p.get("Name"))?.get::<String>()?;
                        let name = name
                            .chars()
                            .filter(|ch| !ch.is_control())
                            .take(100)
                            .collect::<String>();
                        if name.is_empty() {
                            return None;
                        }
                        Some(Seen {
                            name,
                            rssi: p
                                .get("RSSI")
                                .and_then(glib::Variant::get::<i16>)
                                .map(|sample| {
                                    let filtered =
                                        update_signal(signals.get(id).copied(), sample, weight);
                                    next_signals.insert(id.to_owned(), filtered);
                                    filtered.round() as i16
                                }),
                        })
                    })
                    .collect::<Vec<_>>();
                signals = next_signals;
                count = peers.len();
                update(peers);
                glib::timeout_future(Duration::from_millis(600)).await;
            }
            Ok(count)
        }
        .await;
        call(&bus, BLUEZ, path, ADAPTER, "StopDiscovery", None).await?;
        work
    }
    .await;
    bus.close_future()
        .await
        .map_err(|e| Availability::bus_error(&e))?;
    result
}

pub(super) fn build(
    page: &gtk::Box,
    settings: &AppearanceSettings,
    weight: Rc<Cell<u8>>,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let panel = preference_section(
        page,
        tr("蓝牙设置", "Bluetooth settings", "Bluetooth設定"),
        true,
    );
    let message = gtk::Label::builder()
        .xalign(0.)
        .hexpand(true)
        .wrap(true)
        .label(tr("蓝牙设备", "Bluetooth devices", "Bluetoothデバイス"))
        .build();
    let button = gtk::Button::with_label(tr("开始扫描", "Start scanning", "スキャンを開始"));
    crate::desktop::landmark(&button, "bluetooth-scan");
    button.add_css_class("settings-small-button");
    button.set_halign(gtk::Align::Start);
    panel.append(&message);
    panel.append(&button);
    let results = gtk::Label::builder().xalign(0.).wrap(true).build();
    results.set_visible(false);
    panel.append(&results);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let prefs = Rc::new(RefCell::new(settings.clone()));
    let render = Rc::new({
        let seen = seen.clone();
        let prefs = prefs.clone();
        let text = results.downgrade();
        move || {
            if let Some(text) = text.upgrade() {
                let rows = listed(&seen.borrow(), &prefs.borrow());
                text.set_visible(!rows.is_empty());
                text.set_text(&rows.join("\n"));
            }
        }
    });
    // Chain the same validated writer used by the other settings. Refilter only after a successful save.
    let callback = handler.clone();
    let filter: ChangeHandler = Rc::new(RefCell::new(Some(Box::new({
        let render = render.clone();
        move |change: SettingsChange| {
            let write = callback.borrow();
            let apply = write.as_ref().ok_or("settings writer unavailable")?;
            apply(change.clone())?;
            let mut values = prefs.borrow_mut();
            match change {
                SettingsChange::ShowBluetoothRssi(v) => values.show_bluetooth_rssi = v,
                SettingsChange::SortBluetoothRssi(v) => values.sort_bluetooth_by_signal = v,
                SettingsChange::MinimumBluetoothRssi(v) => values.minimum_bluetooth_rssi = v,
                _ => return Err("unexpected Bluetooth presentation change".into()),
            }
            drop(values);
            render();
            Ok(())
        }
    }))));
    check(
        &panel,
        tr("显示设备 RSSI", "Show device RSSI", "デバイスのRSSIを表示"),
        settings.show_bluetooth_rssi,
        SettingsChange::ShowBluetoothRssi,
        &filter,
        status,
    );
    check(
        &panel,
        tr("按信号强度排序", "Sort by signal strength", "電波強度順"),
        settings.sort_bluetooth_by_signal,
        SettingsChange::SortBluetoothRssi,
        &filter,
        status,
    );
    let mut thresholds: Vec<_> = std::iter::once((
        None,
        tr("所有信号", "All signals", "すべての信号").to_owned(),
    ))
    .chain(
        (-100..=-30)
            .step_by(10)
            .map(|db| (Some(db), format!("{db} dBm"))),
    )
    .collect();
    if let Some(v) = settings.minimum_bluetooth_rssi
        && !thresholds.iter().any(|(n, _)| *n == Some(v))
    {
        thresholds.push((Some(v), format!("{v} dBm")));
    }
    choice(
        &panel,
        tr("最低信号强度", "Minimum signal strength", "最小電波強度"),
        settings.minimum_bluetooth_rssi,
        thresholds,
        SettingsChange::MinimumBluetoothRssi,
        &filter,
        status,
    );
    let active = Rc::new(RefCell::new(None::<Rc<Cell<bool>>>));
    let current = active.clone();
    panel.connect_unmap(move |_| {
        if let Some(cancel) = current.borrow().as_ref() {
            cancel.set(true)
        }
    });
    button.connect_clicked(move |button| {
        if let Some(cancel) = active.borrow().as_ref() {
            cancel.set(true);
            button.set_sensitive(false);
            return;
        }
        let cancel = Rc::new(Cell::new(false));
        *active.borrow_mut() = Some(cancel.clone());
        let active = active.clone();
        let seen = seen.clone();
        let render = render.clone();
        let button = button.clone();
        let message = message.clone();
        seen.borrow_mut().clear();
        render();
        message.set_text(tr(
            "正在查询蓝牙适配器…",
            "Checking Bluetooth adapters…",
            "アダプターを確認中…",
        ));
        let weight = weight.get();
        glib::MainContext::default().spawn_local(async move {
            let result = scan(weight, cancel.clone(), &button, move |peers| {
                *seen.borrow_mut() = peers;
                render();
            })
            .await;
            let summary = match result {
                Ok(_) if cancel.get() => {
                    tr("扫描已停止", "Scan stopped", "スキャンを停止しました").to_owned()
                }
                Ok(n) => format!(
                    "{} · {n}",
                    tr("已发现", "Discovered devices", "検出したデバイス")
                ),
                Err(reason) => reason.label().to_owned(),
            };
            message.set_text(&summary);
            button.set_label(tr("开始扫描", "Start scanning", "スキャンを開始"));
            button.set_sensitive(true);
            active.borrow_mut().take();
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn smoothing_resets_for_a_new_device_and_respects_the_requested_weight() {
        assert_eq!(update_signal(None, -60, 25), -60.);
        assert_eq!(update_signal(Some(-60.), -80, 25), -65.);
        assert_eq!(update_signal(Some(-60.), -80, 100), -80.);
    }
    #[test]
    fn filter_and_sort_only_reported_bluetooth_rssi() {
        let peers = vec![
            Seen {
                name: "A".into(),
                rssi: None,
            },
            Seen {
                name: "B".into(),
                rssi: Some(-41),
            },
            Seen {
                name: "C".into(),
                rssi: Some(-80),
            },
        ];
        let mut settings = AppearanceSettings {
            sort_bluetooth_by_signal: true,
            ..Default::default()
        };
        assert_eq!(
            listed(&peers, &settings),
            ["B  ·  -41 dBm", "C  ·  -80 dBm", "A"]
        );
        settings.minimum_bluetooth_rssi = Some(-65);
        settings.show_bluetooth_rssi = false;
        assert_eq!(listed(&peers, &settings), ["B"]);
    }
}
