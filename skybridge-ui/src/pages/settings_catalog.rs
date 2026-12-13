//! Display-only Bonjour services. These lists cannot initiate a SkyBridge session.
use super::settings_editor::{ChangeHandler, check, preference_section, submit};
use crate::{NetworkSettings, SettingsChange, utils::localized_text as tr};
use gtk4::{self as gtk, gio, glib, prelude::*};
use skybridge_core::discovery::{
    CatalogService, ReceiverKind, scan_airplay, scan_catalog, service_type,
};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(PartialEq, Eq, Clone)]
enum Query {
    Service(String),
    Receivers,
}
type Selection = Rc<dyn Fn() -> Option<Query>>;
type Filter = Rc<dyn Fn(&CatalogService) -> bool>;
struct Scan {
    cancel: RefCell<Option<Arc<AtomicBool>>>,
    results: RefCell<Option<Vec<CatalogService>>>,
    text: gtk::Label,
    button: gtk::Button,
    filter: Filter,
}
impl Scan {
    fn render(&self) {
        let current = self.results.borrow();
        if let Some(rows) = current.as_ref() {
            let visible: Vec<_> = rows
                .iter()
                .filter(|e| (self.filter)(e))
                .map(|e| {
                    e.model
                        .as_ref()
                        .filter(|s| !s.is_empty())
                        .map_or_else(|| e.name.clone(), |m| format!("{}  ·  {m}", e.name))
                })
                .collect();
            if visible.is_empty() {
                self.text.set_text(tr(
                    "未发现符合条件的设备",
                    "No matching devices found",
                    "該当するデバイスは見つかりません",
                ));
            } else {
                let title = tr("符合条件的名称", "Matching names", "一致する名前");
                self.text.set_text(&format!(
                    "{title} · {}\n{}",
                    visible.len(),
                    visible.join("\n")
                ));
            }
            self.text.set_visible(true);
        }
    }
    fn cancel(&self) {
        if let Some(cancel) = self.cancel.borrow().as_ref() {
            cancel.store(true, Ordering::Release);
        }
    }
}
fn browser(parent: &gtk::Box, selected: Selection, filter: Filter, seconds: u32) -> Rc<Scan> {
    let button = gtk::Button::with_label(tr("开始扫描", "Start scanning", "スキャンを開始"));
    button.set_halign(gtk::Align::Start);
    button.add_css_class("settings-small-button");
    parent.append(&button);
    let text = gtk::Label::builder().xalign(0.).wrap(true).build();
    text.set_visible(false);
    parent.append(&text);
    let state = Rc::new(Scan {
        cancel: RefCell::new(None),
        results: RefCell::new(None),
        text,
        button: button.clone(),
        filter,
    });
    let weak = Rc::downgrade(&state);
    button.connect_clicked(move |button| {
        let Some(state) = weak.upgrade() else {
            return;
        };
        if state.cancel.borrow().is_some() {
            state.cancel();
            button.set_sensitive(false);
            return;
        }
        let Some(kind) = selected() else {
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        *state.cancel.borrow_mut() = Some(cancel.clone());
        state.results.borrow_mut().take();
        state
            .text
            .set_text(tr("正在扫描…", "Scanning…", "スキャン中…"));
        state.text.set_visible(true);
        button.set_label(tr("停止扫描", "Stop scanning", "スキャンを停止"));
        let selected = selected.clone();
        glib::MainContext::default().spawn_local(async move {
            let request = kind.clone();
            let stop = cancel.clone();
            let outcome = gio::spawn_blocking(move || {
                let budget = Duration::from_secs(u64::from(seconds));
                match request {
                    Query::Service(kind) => scan_catalog(&kind, budget, &stop),
                    Query::Receivers => scan_airplay(budget, &stop),
                }
            })
            .await;
            state.cancel.borrow_mut().take();
            state
                .button
                .set_label(tr("开始扫描", "Start scanning", "スキャンを開始"));
            state.button.set_sensitive(selected().is_some());
            if cancel.load(Ordering::Acquire) || selected().as_ref() != Some(&kind) {
                state
                    .text
                    .set_text(tr("扫描已停止", "Scan stopped", "スキャンを停止しました"));
                return;
            }
            match outcome {
                Ok(Ok(rows)) => {
                    *state.results.borrow_mut() = Some(rows);
                    state.render();
                }
                Ok(Err(reason)) => state.text.set_text(&reason),
                Err(_) => state.text.set_text(tr(
                    "扫描任务异常结束",
                    "The discovery worker stopped unexpectedly",
                    "スキャンが異常終了しました",
                )),
            }
        });
    });
    let owner = state.clone();
    parent.connect_unmap(move |_| owner.cancel());
    state
}
pub(super) fn custom(
    page: &gtk::Box,
    values: &NetworkSettings,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let panel = preference_section(
        page,
        tr(
            "自定义 Bonjour 服务",
            "Custom Bonjour services",
            "カスタムBonjourサービス",
        ),
        true,
    );
    let model = gtk::StringList::new(&[]);
    for value in &values.custom_services {
        model.append(value);
    }
    let picker = gtk::DropDown::new(Some(model.clone()), None::<gtk::Expression>);
    picker.update_property(&[gtk::accessible::Property::Label(tr(
        "服务类型",
        "Service type",
        "サービスの種類",
    ))]);
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    picker.set_hexpand(true);
    row.append(&picker);
    let del = gtk::Button::with_label(tr("删除", "Remove", "削除"));
    row.append(&del);
    panel.append(&row);
    let addrow = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let edit = gtk::Entry::builder()
        .hexpand(true)
        .placeholder_text("_example._tcp")
        .build();
    edit.update_property(&[gtk::accessible::Property::Label(tr(
        "新服务类型",
        "New service type",
        "新しいサービスの種類",
    ))]);
    let add = gtk::Button::with_label(tr("添加", "Add", "追加"));
    addrow.append(&edit);
    addrow.append(&add);
    panel.append(&addrow);
    let picker_weak = picker.downgrade();
    let selected: Selection = Rc::new(move || {
        picker_weak
            .upgrade()?
            .selected_item()?
            .downcast::<gtk::StringObject>()
            .ok()
            .map(|v| Query::Service(v.string().to_string()))
    });
    let scan = browser(
        &panel,
        selected.clone(),
        Rc::new(|_| true),
        values.discovery_timeout_secs,
    );
    scan.button.set_sensitive(selected().is_some());
    del.set_sensitive(selected().is_some());
    picker.connect_selected_notify({
        let state = scan.clone();
        let del = del.downgrade();
        let selected = selected.clone();
        move |_| {
            state.cancel();
            state.results.borrow_mut().take();
            state.text.set_visible(false);
            let valid = selected().is_some();
            if let Some(b) = del.upgrade() {
                b.set_sensitive(valid);
            }
            if state.cancel.borrow().is_none() {
                state.button.set_sensitive(valid);
            }
        }
    });
    del.connect_clicked({
        let model = model.clone();
        let picker = picker.clone();
        let handler = handler.clone();
        let feedback = status.clone();
        move |_| {
            if let Some(Query::Service(kind)) = selected()
                && submit(&handler, &feedback, SettingsChange::RemoveService(kind))
            {
                model.remove(picker.selected());
            }
        }
    });
    add.connect_clicked({
        let handler = handler.clone();
        let feedback = status.clone();
        move |_| {
            let kind = match service_type(&edit.text()) {
                Ok(s) => s,
                Err(e) => {
                    feedback.set_text(&e);
                    feedback.set_visible(true);
                    return;
                }
            };
            if submit(
                &handler,
                &feedback,
                SettingsChange::AddService(kind.clone()),
            ) {
                model.append(&kind);
                picker.set_selected(model.n_items() - 1);
                edit.set_text("");
            }
        }
    });
}
pub(super) fn airplay(
    page: &gtk::Box,
    mdns: &libadwaita::SwitchRow,
    values: &NetworkSettings,
    handler: &ChangeHandler,
    status: &gtk::Label,
) {
    let panel = preference_section(
        page,
        tr("AirPlay 设备", "AirPlay devices", "AirPlayデバイス"),
        true,
    );
    let detail = gtk::Label::builder()
        .label(tr(
            "仅显示本地网络公告的名称。不会建立连接或开始播放。",
            "Shows advertised local names without connecting or starting playback.",
            "ネットワーク上の公開名を表示します。接続や再生は開始しません。",
        ))
        .wrap(true)
        .xalign(0.)
        .build();
    detail.add_css_class("dim-label");
    panel.append(&detail);
    let auto = check(
        &panel,
        tr(
            "自动发现 Apple TV",
            "Discover Apple TV when opening this page",
            "このページでApple TVを自動検出",
        ),
        values.discover_apple_tv,
        SettingsChange::AutoAppleTv,
        handler,
        status,
    );
    let speakers = check(
        &panel,
        tr("显示 HomePod 设备", "Show HomePod devices", "HomePodを表示"),
        values.show_homepod,
        SettingsChange::ShowHomePod,
        handler,
        status,
    );
    let others = check(
        &panel,
        tr(
            "显示第三方 AirPlay 设备",
            "Show other AirPlay devices",
            "他社製AirPlayデバイスを表示",
        ),
        values.show_third_party_airplay,
        SettingsChange::ThirdPartyAirplay,
        handler,
        status,
    );
    let filter: Filter = Rc::new({
        let speakers = speakers.downgrade();
        let others = others.downgrade();
        move |entry| match entry.receiver_kind() {
            ReceiverKind::AppleTv => true,
            ReceiverKind::HomePod => speakers.upgrade().is_some_and(|v| v.is_active()),
            ReceiverKind::Other => others.upgrade().is_some_and(|v| v.is_active()),
        }
    });
    let allowed = mdns.downgrade();
    let scan = browser(
        &panel,
        Rc::new(move || {
            allowed
                .upgrade()
                .filter(|row| row.is_active())
                .map(|_| Query::Receivers)
        }),
        filter,
        values.discovery_timeout_secs,
    );
    for toggle in [speakers, others] {
        let state = scan.clone();
        toggle.connect_toggled(move |_| state.render());
    }
    scan.button.set_widget_name("airplay-search");
    scan.button.set_sensitive(mdns.is_active());
    let disabled = gtk::Label::builder()
        .label(tr(
            "请在网络设置中开启同一网络设备发现。",
            "Enable local discovery in Network settings.",
            "ネットワーク設定でローカル検出を有効にしてください。",
        ))
        .wrap(true)
        .xalign(0.)
        .visible(!mdns.is_active())
        .build();
    panel.append(&disabled);
    mdns.connect_active_notify({
        let scan = Rc::downgrade(&scan);
        let disabled = disabled.downgrade();
        move |row| {
            if let Some(note) = disabled.upgrade() {
                note.set_visible(!row.is_active());
            }
            if let Some(scan) = scan.upgrade() {
                if !row.is_active() {
                    scan.cancel();
                    scan.results.borrow_mut().take();
                    scan.text.set_visible(false);
                }
                scan.button
                    .set_sensitive(row.is_active() && scan.cancel.borrow().is_none());
            }
        }
    });
    auto.connect_toggled({
        let scan = Rc::downgrade(&scan);
        move |toggle| {
            if toggle.is_active()
                && toggle.is_mapped()
                && let Some(scan) = scan.upgrade()
                && scan.button.is_sensitive()
                && scan.cancel.borrow().is_none()
            {
                scan.button.emit_clicked();
            }
        }
    });
    panel.connect_map(move |_| {
        if auto.is_active() && scan.button.is_sensitive() && scan.cancel.borrow().is_none() {
            scan.button.emit_clicked();
        }
    });
}
