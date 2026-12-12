//! Cable selection and lifecycle on the product USB page. No routing by IP.
use super::ControlRegistration;
use gtk4::{self as gtk, glib, prelude::*};
use libadwaita as adw;
use skybridge_core::{
    crypto::SignatureAlgorithm,
    p2p::{TcpControlService, TrustStore, UsbSelection},
    transfer::TransferKeyStore,
};
use skybridge_ui::{
    pages::{SettingsPage, UsbDeviceSummary, UsbPage},
    utils::localized_text as tr,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    rc::{Rc, Weak},
    sync::Arc,
    time::Duration,
};
use tokio::{
    runtime::Runtime,
    sync::{mpsc, oneshot},
    time::{Instant, timeout},
};

pub(super) struct Backend {
    pub runtime: Arc<Runtime>,
    pub service: Arc<TcpControlService>,
    pub keys: Arc<TransferKeyStore>,
    pub registration: ControlRegistration,
}

#[derive(Clone)]
pub(super) struct Controller(Rc<Inner>);
struct Inner {
    page: Weak<UsbPage>,
    settings: Weak<SettingsPage>,
    window: glib::WeakRef<adw::ApplicationWindow>,
    backend: Backend,
    chooser: RefCell<glib::WeakRef<gtk::Window>>,
    active: RefCell<HashMap<String, Option<oneshot::Sender<()>>>>,
}

impl Controller {
    pub fn install(
        page: &Rc<UsbPage>,
        window: &adw::ApplicationWindow,
        settings: &Rc<SettingsPage>,
        backend: Backend,
    ) -> Self {
        let controller = Self(Rc::new(Inner {
            page: Rc::downgrade(page),
            settings: Rc::downgrade(settings),
            window: window.downgrade(),
            backend,
            chooser: Default::default(),
            active: RefCell::default(),
        }));
        let open = controller.clone();
        page.on_connect(move |row| open.choose(row));
        controller
    }
    pub fn stop(&self) {
        if let Some(popup) = self.0.chooser.borrow().upgrade() {
            popup.close();
        }
        // Dropping the sender also interrupts attachment and in-flight bootstrap.
        // Keep the port reserved until its task has closed all owned streams.
        for cancel in self.0.active.borrow_mut().values_mut() {
            cancel.take();
        }
    }
    fn show(&self, text: &str) {
        if let Some(page) = self.0.page.upgrade() {
            page.connection_bar.set_visible(true);
            page.status.set_visible(!text.is_empty());
            page.status.set_text(text);
        }
    }
    fn signed_in(&self) -> bool {
        let ok = self.0.settings.upgrade().is_some_and(|s| s.is_signed_in());
        if !ok {
            self.show(tr(
                "请先登录，再连接已配对设备。",
                "Sign in to connect a paired device.",
                "ログインしてからペアリング済みのデバイスを接続してください。",
            ));
        }
        ok
    }
    fn choose(&self, row: UsbDeviceSummary) {
        if !row.supports_connection() || !self.signed_in() {
            return;
        }
        let Some(window) = self.0.window.upgrade() else {
            return;
        };
        if let Some(popup) = self.0.chooser.borrow().upgrade() {
            popup.present();
            return;
        }
        if self.0.active.borrow().contains_key(&row.port) {
            self.show(tr(
                "此接口正在使用。",
                "This USB port is already in use.",
                "この USB ポートは使用中です。",
            ));
            return;
        }
        let store = match TrustStore::load() {
            Ok(v) => v,
            Err(e) => {
                self.show(&e.to_string());
                return;
            }
        };
        let peers: Vec<_> = store
            .list_peers()
            .into_iter()
            .filter_map(|peer| {
                let fp = store.peer_pinned_fingerprint_for_algorithm(
                    &peer.device_id,
                    SignatureAlgorithm::MlDsa65,
                )?;
                Some((peer.device_id, fp))
            })
            .collect();
        if peers.is_empty() {
            self.show(tr(
                "请先与手机或平板完成身份配对。",
                "Pair your phone or tablet first.",
                "先にスマートフォンまたはタブレットをペアリングしてください。",
            ));
            return;
        }
        let android = row.vendor_id != 0x05ac;
        let title = tr("验证 USB 连接", "Verify USB connection", "USB 接続の確認");
        let dialog = gtk::Window::builder()
            .title(title)
            .transient_for(&window)
            .modal(true)
            .destroy_with_parent(true)
            .default_width(490)
            .build();
        let body = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(14)
            .margin_start(22)
            .margin_end(22)
            .margin_top(22)
            .margin_bottom(22)
            .build();
        let info = if android {
            tr(
                "将切换到 Android 配件模式，当前 USB 功能可能中断。请在手机上确认并打开 SkyBridge。",
                "Switching to Android accessory mode may interrupt other USB functions. Confirm on the phone and open SkyBridge.",
                "Android アクセサリモードに切り替えると他の USB 機能が停止する場合があります。端末で確認して SkyBridge を開いてください。",
            )
        } else {
            tr(
                "请解锁手机或平板并打开 SkyBridge。仅连接与下方已配对身份一致的设备。",
                "Unlock the phone or tablet and open SkyBridge. The signed identity must match the selected pairing.",
                "端末のロックを解除し SkyBridge を開いてください。署名済みの ID とペアリングを照合します。",
            )
        };
        body.append(
            &gtk::Label::builder()
                .label(format!("{} · USB {}\n{}", row.name, row.port, info))
                .xalign(0.0)
                .wrap(true)
                .max_width_chars(55)
                .build(),
        );
        let names: Vec<_> = peers
            .iter()
            .map(|(id, pin)| format!("{} · {}", id, pin.chars().take(12).collect::<String>()))
            .collect();
        let select =
            gtk::DropDown::from_strings(&names.iter().map(String::as_str).collect::<Vec<_>>());
        select.set_widget_name("usb-paired-identity");
        // A stored peer count never asserts the identity of the attached device.
        select.set_selected(gtk::INVALID_LIST_POSITION);
        select.set_sensitive(android);
        body.append(&select);
        let actions = gtk::Box::builder()
            .spacing(8)
            .halign(gtk::Align::End)
            .build();
        let cancel = gtk::Button::with_label(tr("取消", "Cancel", "キャンセル"));
        let confirm = gtk::Button::with_label(title);
        confirm.add_css_class("suggested-action");
        confirm.set_sensitive(false);
        let ok = confirm.downgrade();
        select.connect_selected_notify(move |d| {
            if let Some(ok) = ok.upgrade() {
                ok.set_sensitive(d.selected() != gtk::INVALID_LIST_POSITION);
            }
        });
        if !android {
            let message = gtk::Label::builder()
                .label(tr(
                    "正在核对已配对身份…",
                    "Matching the signed device identity…",
                    "ペアリングを確認しています…",
                ))
                .wrap(true)
                .max_width_chars(54)
                .xalign(0.0)
                .build();
            body.append(&message);
            let location = row.port.clone();
            let product = row.product_id;
            let known = peers.clone();
            let inspect = self
                .0
                .backend
                .runtime
                .spawn(async move { UsbSelection::inspect_apple(&location, product).await });
            let abort = inspect.abort_handle();
            dialog.connect_close_request(move |_| {
                abort.abort();
                glib::Propagation::Proceed
            });
            let weak = select.downgrade();
            glib::spawn_future_local(async move {
                let ad = inspect.await;
                let Some(select) = weak.upgrade() else {
                    return;
                };
                match ad {
                    Ok(Ok(choice)) => match known.iter().position(|p| p == &choice) {
                        Some(index) => {
                            select.set_selected(index as u32);
                            message.set_visible(false);
                        }
                        None => message.set_text(tr(
                            "配对已改变，请刷新。",
                            "Pairing changed. Refresh the device list.",
                            "ペアリングが変わりました。一覧を更新してください。",
                        )),
                    },
                    Ok(Err(e)) => message.set_text(&e.to_string()),
                    Err(e) if e.is_cancelled() => {}
                    Err(e) => message.set_text(&e.to_string()),
                }
            });
        }
        actions.append(&cancel);
        actions.append(&confirm);
        body.append(&actions);
        dialog.set_child(Some(&body));
        let popup = dialog.downgrade();
        cancel.connect_clicked(move |_| {
            if let Some(w) = popup.upgrade() {
                w.close();
            }
        });
        let popup = dialog.downgrade();
        let owner = self.clone();
        confirm.connect_clicked(move |_| {
            let Some((peer_id, fingerprint)) = peers.get(select.selected() as usize) else {
                return;
            };
            if let Some(w) = popup.upgrade() {
                w.close();
            }
            if !owner.signed_in() {
                return;
            }
            owner.start(
                UsbSelection {
                    location: row.port.clone(),
                    vendor: row.vendor_id,
                    product: row.product_id,
                    android,
                    peer_id: peer_id.clone(),
                    fingerprint: fingerprint.clone(),
                },
                row.name.clone(),
            );
        });
        self.0.chooser.replace(dialog.downgrade());
        dialog.present();
    }
    fn start(&self, target: UsbSelection, name: String) {
        let Some(page) = self.0.page.upgrade() else {
            return;
        };
        let port = target.location.clone();
        let (cancel, rx) = oneshot::channel();
        if self.0.active.borrow().contains_key(&port) {
            self.show(tr(
                "此接口正在使用。",
                "This USB port is already in use.",
                "この USB ポートは使用中です。",
            ));
            return;
        }
        self.0
            .active
            .borrow_mut()
            .insert(port.clone(), Some(cancel));
        self.show("");
        let bar = gtk::Box::builder().spacing(10).build();
        let label = gtk::Label::builder()
            .label(format!(
                "USB {port} · {}",
                tr(
                    "正在验证线缆与已配对身份…",
                    "Verifying the cable and paired identity…",
                    "ケーブルとペアリングを確認中…"
                )
            ))
            .wrap(true)
            .hexpand(true)
            .xalign(0.0)
            .selectable(true)
            .build();
        let stop = gtk::Button::with_label(tr("取消", "Cancel", "キャンセル"));
        stop.set_widget_name("usb-disconnect");
        let owner = self.clone();
        let location = port.clone();
        stop.connect_clicked(move |button| {
            button.set_sensitive(false);
            if let Some(cancel) = owner.0.active.borrow_mut().get_mut(&location) {
                cancel.take();
            }
        });
        bar.append(&label);
        bar.append(&stop);
        page.connection_bar.append(&bar);
        let (status, mut changes) = mpsc::channel(4);
        let backend = &self.0.backend;
        let task = backend.runtime.spawn(run(
            backend.service.clone(),
            backend.registration.clone(),
            backend.keys.clone(),
            target,
            name,
            rx,
            status,
        ));
        let owner = self.clone();
        glib::spawn_future_local(async move {
            while let Some((peer, fp, suite)) = changes.recv().await {
                stop.set_label(tr("断开", "Disconnect", "切断"));
                label.set_text(&format!(
                    "{} · {port} · {} · {} · {}",
                    tr("USB 已验证", "USB verified", "USB 確認済み"),
                    peer,
                    fp,
                    suite
                ));
            }

            let message = match task.await {
                Ok(Ok(())) => {
                    tr("USB 已断开", "USB disconnected", "USB を切断しました").to_string()
                }
                Ok(Err(reason)) => reason,
                Err(e) => format!("USB task: {e}"),
            };
            owner.0.active.borrow_mut().remove(&port);
            page.connection_bar.remove(&bar);
            owner.show(&format!("USB {port} · {message}"));
        });
    }
}

async fn run(
    service: Arc<TcpControlService>,
    registration: ControlRegistration,
    keys: Arc<TransferKeyStore>,
    target: UsbSelection,
    name: String,
    mut cancel: oneshot::Receiver<()>,
    status: mpsc::Sender<(String, String, String)>,
) -> Result<(), String> {
    let prepared = tokio::select! {
        biased;
        _=&mut cancel=>return Ok(()),
        result=timeout(Duration::from_secs(85),service.prepare_usb(&target))=>result.map_err(|_|"USB bootstrap timed out")?.map_err(|e|e.to_string())?,
    };
    let handle = registration.activate(prepared, target.peer_id.clone(), name)?;
    let mut published = None;
    let mut last_verified = Instant::now();
    let mut revision = TrustStore::revision();
    let result: Result<(), String> = async {
        loop {
            tokio::select! {
                biased;
                _=&mut cancel=>break Ok(()),
                _=tokio::time::sleep(Duration::from_millis(250))=>{}
            }
            if handle.is_finished() {
                break if published.is_some() {
                    Ok(())
                } else {
                    Err("USB MAIN closed before identity verification".into())
                };
            }
            let current = TrustStore::revision();
            if current != revision {
                revision = current;
                if !TrustStore::load()
                    .map_err(|e| e.to_string())?
                    .peer_pinned_fingerprint_for_algorithm(
                        &target.peer_id,
                        SignatureAlgorithm::MlDsa65,
                    )
                    .is_some_and(|pin| pin.eq_ignore_ascii_case(&target.fingerprint))
                {
                    break Err("USB pairing is no longer trusted".into());
                }
            }
            if let Some((fp, suite)) =
                keys.verified_usb_session(&target.peer_id, &handle.connection_id)
            {
                if !fp.eq_ignore_ascii_case(&target.fingerprint) {
                    break Err("USB peer changed".into());
                }
                last_verified = Instant::now();
                if published != Some(suite) {
                    let suite_name = match suite.wire_id() {
                        0x0012 => "Q-Periapt".to_string(),
                        0x0101 => "ML-KEM-768".into(),
                        0x0102 => "ML-KEM-768-FS".into(),
                        _ => format!("{suite:?}"),
                    };
                    status
                        .try_send((
                            target.peer_id.clone(),
                            fp.chars().take(12).collect(),
                            suite_name,
                        ))
                        .map_err(|e| format!("USB status: {e}"))?;
                    published = Some(suite);
                }
            } else if last_verified.elapsed() > Duration::from_secs(30) {
                break Err("USB authenticated identity exchange timed out".into());
            }
        }
    }
    .await;
    match handle.close().await {
        Ok(()) => result,
        Err(e) => Err(format!(
            "{}USB close: {e}",
            result.err().map_or_else(String::new, |s| format!("{s}. "))
        )),
    }
}
