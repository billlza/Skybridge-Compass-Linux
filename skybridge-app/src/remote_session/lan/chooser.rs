use super::*;
use gtk4::{self as gtk, glib, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_ui::{RemotePage, pages::SettingsPage, utils::localized_text as tr};
use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
};

#[cfg(target_os = "linux")]
mod share;
mod workspace;
#[cfg(all(test, target_os = "linux"))]
pub(super) use share::check_consent_dialog;
use workspace::Workspace;

#[derive(Clone)]
pub(crate) struct Controller(Rc<Ui>);
struct Ui {
    parent: glib::WeakRef<adw::ApplicationWindow>,
    settings: Weak<SettingsPage>,
    page: Weak<RemotePage>,
    backend: Arc<Backend>,
    identity: RefCell<Option<RemoteControlSecurityIdentityWire>>,
    generation: Cell<Uuid>,
    choosing: Cell<bool>,
    active: RefCell<Workspace>,
    #[cfg(target_os = "linux")]
    hosts: RefCell<Vec<share::Viewer>>,
}

pub(crate) fn install(
    parent: &adw::ApplicationWindow,
    settings: &Rc<SettingsPage>,
    page: &Rc<RemotePage>,
    backend: Backend,
) -> Controller {
    let controller = Controller(Rc::new(Ui {
        parent: parent.downgrade(),
        settings: Rc::downgrade(settings),
        page: Rc::downgrade(page),
        backend: Arc::new(backend),
        identity: RefCell::new(None),
        generation: Cell::new(Uuid::new_v4()),
        choosing: Cell::new(false),
        active: RefCell::default(),
        #[cfg(target_os = "linux")]
        hosts: RefCell::default(),
    }));
    controller.install_hosts(page);
    let clicked = controller.clone();
    page.paired_desktop.connect_clicked(move |_| {
        if clicked.0.choosing.replace(true) {
            return;
        }
        let open = clicked.clone();
        glib::MainContext::default().spawn_local(async move {
            let result = open.choose().await;
            open.0.choosing.set(false);
            if let Err(error) = result {
                open.error(&error);
            }
        });
    });
    let update = controller.clone();
    let mut devices = controller.0.backend.devices.clone();
    glib::timeout_add_local(Duration::from_millis(250), move || {
        let Some(page) = update.0.page.upgrade() else {
            update.stop();
            return glib::ControlFlow::Break;
        };
        if update.0.backend.registry.stopped.load(Ordering::Acquire) {
            update.stop();
            return glib::ControlFlow::Break;
        }
        let active = !update.0.active.borrow().empty();
        let capacity = update.0.active.borrow().has_capacity();
        page.paired_desktop
            .set_sensitive(!update.0.choosing.get() && capacity);
        page.paired_desktop
            .set_tooltip_text((!capacity).then_some(tr(
                "最多同时连接两台主机",
                "Two LAN hosts are already connected",
                "LAN ホストは同時に 2 台までです",
            )));
        #[cfg(target_os = "linux")]
        let sharing = !update.0.hosts.borrow().is_empty();
        #[cfg(not(target_os = "linux"))]
        let sharing = false;
        if (active || sharing) && (!update.signed_in() || update.0.identity.borrow().is_none()) {
            update.stop();
        }
        if devices.has_changed().unwrap_or(true) || active || !page.paired_desktop.is_visible() {
            let available = devices.borrow_and_update().iter().any(has_route);
            page.paired_desktop.set_visible(active || available);
        }
        glib::ControlFlow::Continue
    });
    controller
}

fn has_route(device: &DiscoveredDevice) -> bool {
    device.is_online
        && !device.remote_addresses.is_empty()
        && device
            .capabilities
            .contains(&DeviceCapability::RemoteDesktopView)
}

fn same_choice(
    candidate: &DiscoveredDevice,
    selected: &DiscoveredDevice,
    address: SocketAddr,
) -> bool {
    has_route(candidate)
        && candidate.device_id == selected.device_id
        && candidate
            .public_key_fingerprint
            .eq_ignore_ascii_case(&selected.public_key_fingerprint)
        && candidate.remote_addresses.contains(&address)
}

fn label(device: &DiscoveredDevice) -> String {
    device
        .name
        .chars()
        .filter(|ch| !ch.is_control())
        .take(48)
        .collect()
}

impl Controller {
    fn signed_in(&self) -> bool {
        self.0
            .settings
            .upgrade()
            .is_some_and(|settings| settings.is_signed_in())
    }

    pub(crate) fn account(&self, session: Option<&crate::AuthSession>, changed: bool) {
        if changed || session.is_none() {
            self.stop();
        }
        let device_id = self.0.backend.local_id.clone();
        let identity =
            session
                .filter(|s| s.is_valid())
                .map(|s| RemoteControlSecurityIdentityWire {
                    account_display_name: s.user.display_name.clone(),
                    nebula_id: s.user.nebula_id.as_ref().map(|id| id.formatted.clone()),
                    device_id: Some(device_id),
                    device_name: None,
                });
        self.0.identity.replace(identity);
    }

    pub(crate) fn stop(&self) {
        self.0.generation.set(Uuid::new_v4());
        #[cfg(target_os = "linux")]
        for host in self.0.hosts.borrow().iter() {
            host.entry.closed.store(true, Ordering::Release);
            host.entry.local_departure.send_replace(true);
        }
        self.0.active.borrow().stop();
    }

    fn error(&self, detail: &str) {
        if let Some(parent) = self.0.parent.upgrade() {
            let dialog = adw::AlertDialog::builder()
                .heading(tr(
                    "无法查看局域网桌面",
                    "LAN desktop unavailable",
                    "LAN デスクトップを表示できません",
                ))
                .body(detail)
                .body_use_markup(false)
                .build();
            dialog.add_response("close", tr("关闭", "Close", "閉じる"));
            dialog.present(Some(&parent));
        }
    }

    async fn choose(&self) -> Result<(), String> {
        let ui = &self.0;
        let Some(parent) = ui.parent.upgrade() else {
            return Ok(());
        };
        let backend = &ui.backend;
        let generation = ui.generation.get();
        if !self.signed_in() {
            return Err(tr(
                "请先登录，再请求查看屏幕。",
                "Sign in before requesting a screen.",
                "画面を要求するにはサインインしてください。",
            )
            .into());
        }
        let settings = backend.settings.require_current()?;
        if !settings
            .device
            .capabilities
            .contains(&DeviceCapability::RemoteDesktopView)
        {
            return Err(tr(
                "请在设置中启用远程查看。",
                "Enable remote viewing in Settings.",
                "設定でリモート表示を有効にしてください。",
            )
            .into());
        }
        let targets: Vec<_> = backend
            .devices
            .borrow()
            .iter()
            .filter(|d| has_route(d))
            .flat_map(|device| {
                device
                    .remote_addresses
                    .iter()
                    .map(move |address| (device.clone(), *address))
            })
            .take(64)
            .collect();
        if targets.is_empty() {
            return Err(tr(
                "附近暂无远程桌面。",
                "No nearby desktops are available.",
                "近くにデスクトップがありません。",
            )
            .into());
        }
        let names = gtk::StringList::new(&[]);
        for (peer, address) in &targets {
            names.append(&format!("{} · {address}", label(peer)));
        }
        let select = gtk::DropDown::new(Some(names), None::<gtk::Expression>);
        select.set_hexpand(true);
        select.set_enable_search(true);
        let clipboard = gtk::CheckButton::with_label(tr(
            "控制期间双向共享新复制的文字和图片",
            "Share new text and images while in control",
            "操作中に新しいテキストと画像を双方向で共有",
        ));
        clipboard.set_sensitive(clipboard_allowed(&settings));
        let fields = gtk::Box::new(gtk::Orientation::Vertical, 12);
        fields.append(&select);
        fields.append(&clipboard);
        let sound = gtk::CheckButton::with_label(tr(
            "请求对方的系统声音",
            "Request system audio from the host",
            "相手のシステム音声を要求",
        ));
        sound.set_sensitive(Sound::available(&settings));
        if !Sound::available(&settings) {
            sound.set_tooltip_text(Some(tr(
                "请先在远程桌面设置中启用音频重定向",
                "Enable audio redirection in remote desktop settings first",
                "先に設定で音声転送を有効にしてください",
            )));
        }
        fields.append(&sound);
        select.connect_selected_notify({
            let clipboard = clipboard.clone();
            let sound = sound.clone();
            move |_| {
                clipboard.set_active(false);
                sound.set_active(false);
            }
        });
        let dialog=adw::AlertDialog::builder()
            .heading(tr("查看已配对设备","View a paired desktop","ペアリング済みの画面を表示"))
            .body(tr("仅可连接已核验的设备。对方会看到你的账号和设备名称，并决定是否允许查看或控制。",
                "The paired host will see your account and device name and can allow viewing or control.",
                "ペアリング済みの相手にアカウントと端末名を表示し、閲覧または操作の許可を求めます。"))
            .extra_child(&fields).build();
        dialog.add_response("cancel", tr("取消", "Cancel", "キャンセル"));
        dialog.add_response("view", tr("请求查看", "Request screen", "画面を要求"));
        dialog.set_close_response("cancel");
        dialog.set_default_response(Some("cancel"));
        if dialog.choose_future(Some(&parent)).await.as_str() != "view" {
            return Ok(());
        }
        if ui.generation.get() != generation || !self.signed_in() {
            return Err(tr(
                "账号已改变，请重新选择。",
                "Account changed. Select a device again.",
                "アカウントが変わりました。端末を選び直してください。",
            )
            .into());
        }
        let (device, address) = targets
            .get(select.selected() as usize)
            .ok_or("no desktop selected")?;
        if backend
            .devices
            .borrow()
            .iter()
            .filter(|peer| same_choice(peer, device, *address))
            .count()
            != 1
        {
            return Err(tr(
                "设备地址或身份已改变，请重新选择。",
                "The device changed. Select it again.",
                "接続先が変わりました。選び直してください。",
            )
            .into());
        }
        let prior = ui.active.borrow().check(device)?;
        if let Some(id) = prior {
            return self.focus(Some(id), generation).await;
        }
        self.focus(None, generation).await?;
        self.require_owner(generation)?;
        if backend
            .devices
            .borrow()
            .iter()
            .filter(|candidate| same_choice(candidate, device, *address))
            .count()
            != 1
        {
            return Err(tr(
                "设备地址或身份已改变，请重新选择。",
                "The device changed. Select it again.",
                "接続先が変わりました。選び直してください。",
            )
            .into());
        }
        let mut identity = ui.identity.borrow().clone().ok_or("account unavailable")?;
        identity.device_name = Some(backend.settings.require_current()?.device.name);
        self.connect(Selection {
            device: device.clone(),
            address: *address,
            identity,
            clipboard: clipboard.is_active(),
            sound: sound.is_active(),
        })
    }

    fn connect(&self, chosen: Selection) -> Result<(), String> {
        let backend = self.0.backend.clone();
        let name = format!("LAN · {} · {}", label(&chosen.device), chosen.address);
        let (entry, commands) = Entry::new(
            &name,
            Arc::new(AtomicBool::new(false)),
            true,
            tr(
                "正在验证已配对设备",
                "Verifying paired device",
                "ペアリングした端末を確認中",
            ),
        );
        self.0
            .active
            .borrow_mut()
            .reserve(&chosen.device, entry.clone())?;
        if let Some(page) = self.0.page.upgrade() {
            page.paired_desktop
                .set_label(tr("添加主机", "Add host", "ホストを追加"));
        }
        let generation = self.0.generation.get();
        let task = backend
            .runtime
            .spawn(backend.clone().run(entry.clone(), chosen, commands));
        let controller = self.clone();
        glib::MainContext::default().spawn_local(async move {
            let result = task
                .await
                .map_err(|e| format!("desktop worker stopped ({e})"))
                .and_then(|v| v);
            entry.closed.store(true, Ordering::Release);
            let ui = &controller.0;
            if !ui.active.borrow_mut().retire(entry.token) {
                return;
            }
            if let Some(page) = ui.page.upgrade() {
                if ui.active.borrow().empty() {
                    page.paired_desktop.set_label(tr(
                        "局域网桌面",
                        "LAN desktop",
                        "LAN デスクトップ",
                    ));
                    page.paired_desktop
                        .set_visible(ui.backend.devices.borrow().iter().any(has_route));
                }
                page.clear_preview(&entry.session);
                if let Err(reason) = result
                    && ui.generation.get() == generation
                {
                    controller.error(&reason);
                }
            }
        });
        Ok(())
    }
}
