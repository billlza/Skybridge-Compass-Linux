//! Manual sessions are distinct from discovery. No caller-supplied endpoint
//! inherits SkyBridge pairing rights, device metadata or clipboard permissions.
mod form;
mod rdp;
mod viewer;
use gtk4::{self as gtk, glib, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_core::auth::credential_entry;
use skybridge_desktop_remote::{
    Event, Protocol, Request, Session, State, host_key_id, normalize_host,
};
use skybridge_ui::{
    pages::{RemotePage, RemoteSessionSummary, SettingsPage},
    utils::localized_text as tr,
};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    rc::{Rc, Weak},
    sync::Arc,
    time::Duration,
};
use tokio::runtime::Runtime;
use viewer::Viewer;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Rdp,
    Vnc,
    Ssh,
    Camera,
}
struct Target {
    mode: Mode,
    address: String,
    port: u16,
    username: String,
    password: Zeroizing<String>,
    name: String,
    plaintext: bool,
}
type PointerReader = Rc<dyn Fn() -> Result<crate::desktop_pointer::PointerSettings, String>>;

#[derive(Clone)]
pub(super) struct Controller(Rc<Owners>);
struct Owners {
    parent: glib::WeakRef<adw::ApplicationWindow>,
    page: Weak<RemotePage>,
    settings: Weak<SettingsPage>,
    pointer_settings: PointerReader,
    runtime: Arc<Runtime>,
    form: RefCell<glib::WeakRef<gtk::Window>>,
    sessions: RefCell<BTreeMap<String, Active>>,
}
struct Active {
    viewer: Rc<Viewer>,
    row: gtk::Box,
    summary: Option<RemoteSessionSummary>,
    copy: gtk::Button,
}
impl Controller {
    pub fn install(
        parent: &adw::ApplicationWindow,
        page: &Rc<RemotePage>,
        settings: &Rc<SettingsPage>,
        pointer_settings: PointerReader,
        runtime: Arc<Runtime>,
    ) -> Self {
        let controller = Self(Rc::new(Owners {
            parent: parent.downgrade(),
            page: Rc::downgrade(page),
            settings: Rc::downgrade(settings),
            pointer_settings,
            runtime,
            form: Default::default(),
            sessions: Default::default(),
        }));
        let owner = controller.clone();
        page.new_connection.connect_clicked(move |_| {
            let Some(parent) = owner.0.parent.upgrade() else {
                return;
            };
            if let Some(window) = owner.0.form.borrow().upgrade().filter(|w| w.is_visible()) {
                window.present();
                return;
            }
            let open = owner.clone();
            let window = form::show(&parent, move |target| {
                if let Err(error) = open.start(target) {
                    open.problem(&error);
                }
            });
            owner.0.form.replace(window.downgrade());
        });
        controller
    }
    pub fn stop(&self) {
        if let Some(form) = self.0.form.borrow().upgrade() {
            form.close();
        }
        // Revoke summaries before the asynchronous native close callbacks run.
        let viewers: Vec<_> = self
            .0
            .sessions
            .borrow_mut()
            .values_mut()
            .map(|active| {
                active.summary = None;
                active.row.set_visible(false);
                active.copy.set_sensitive(false);
                active.viewer.clone()
            })
            .collect();
        if let Some(page) = self.0.page.upgrade() {
            page.clear_manual_history();
        }
        for view in viewers {
            view.cancel();
            view.window.close();
        }
        self.refresh();
    }
    fn require_account(&self) -> Result<(), String> {
        if self.0.settings.upgrade().is_some_and(|s| s.is_signed_in()) {
            Ok(())
        } else {
            Err(tr(
                "请先登录。",
                "Sign in to start a remote session.",
                "ログインしてから接続してください。",
            )
            .to_string())
        }
    }
    fn problem(&self, error: &str) {
        if let Some(parent) = self.0.parent.upgrade() {
            let error = adw::AlertDialog::builder()
                .heading(tr(
                    "远程连接已停止",
                    "Remote connection stopped",
                    "リモート接続を停止しました",
                ))
                .body(error)
                .build();
            error.add_response("close", tr("关闭", "Close", "閉じる"));
            error.present(Some(&parent));
        }
    }
    fn refresh(&self) {
        if let Some(page) = self.0.page.upgrade() {
            let sessions = self.0.sessions.borrow();
            page.manual_controls.set_visible(!sessions.is_empty());
            page.update_manual_sessions(
                sessions
                    .values()
                    .filter_map(|record| record.summary.clone())
                    .collect(),
            );
        }
    }
    fn start(&self, mut target: Target) -> Result<(), String> {
        self.require_account()?;
        let Some((page, parent)) = self.0.page.upgrade().zip(self.0.parent.upgrade()) else {
            return Err("Remote workspace closed".into());
        };
        if target.name.chars().any(char::is_control) {
            return Err("Invalid display name".into());
        }
        let (key, title) = if target.mode == Mode::Camera {
            (
                "camera".to_string(),
                if target.name.trim().is_empty() {
                    tr("网络摄像头", "Network camera", "ネットワークカメラ").to_string()
                } else {
                    target.name.trim().to_string()
                },
            )
        } else {
            target.address = normalize_host(&target.address).map_err(|e| e.to_string())?;
            let name = match target.mode {
                Mode::Rdp => "RDP",
                Mode::Vnc => "VNC",
                Mode::Ssh => "SSH",
                Mode::Camera => return Err("Invalid camera target".into()),
            };
            (
                format!("{name}:{}:{}", target.address, target.port),
                format!("{name} · {}", target.address),
            )
        };
        if let Some(active) = self.0.sessions.borrow().get(&key) {
            active.viewer.window.present();
            return Err(tr(
                "请先断开已有连接。",
                "Disconnect the existing session first.",
                "現在の接続を先に切断してください。",
            )
            .into());
        }
        if self.0.sessions.borrow().len() >= 8 {
            return Err(tr(
                "请先关闭一个远程窗口。",
                "Close a remote window first.",
                "リモートウィンドウを先に閉じてください。",
            )
            .into());
        }
        let viewer = Viewer::new(
            &parent,
            &title,
            target.mode,
            self.0.pointer_settings.clone(),
        );
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let focus = gtk::Button::builder()
            .hexpand(true)
            .child(
                &gtk::Label::builder()
                    .label(&title)
                    .ellipsize(gtk::pango::EllipsizeMode::End)
                    .max_width_chars(36)
                    .build(),
            )
            .build();
        let stop = gtk::Button::with_label(tr("断开", "Disconnect", "切断"));
        let window = viewer.window.downgrade();
        focus.connect_clicked(move |_| {
            if let Some(window) = window.upgrade() {
                window.present();
            }
        });
        let window = viewer.window.downgrade();
        stop.connect_clicked(move |_| {
            if let Some(window) = window.upgrade() {
                window.close();
            }
        });
        let copy = gtk::Button::from_icon_name("edit-copy-symbolic");
        copy.set_widget_name("advanced-copy-info");
        let label = tr(
            "复制会话信息",
            "Copy session info",
            "セッション情報をコピー",
        );
        copy.set_tooltip_text(Some(label));
        copy.update_property(&[gtk::accessible::Property::Label(label)]);
        copy.set_sensitive(false);
        copy.set_visible(target.mode != Mode::Rdp);
        let owner = Rc::downgrade(&self.0);
        let selected = key.clone();
        copy.connect_clicked(move |button| {
            let Some(owner) = owner.upgrade() else { return };
            if !owner
                .settings
                .upgrade()
                .is_some_and(|settings| settings.is_signed_in())
            {
                return;
            }
            let text = owner
                .sessions
                .borrow()
                .get(&selected)
                .filter(|row| row.copy == *button && !row.viewer.stopping())
                .and_then(|row| {
                    let summary = row.summary.as_ref()?;
                    let mut text = format!("{} · {}", summary.title, summary.subtitle);
                    if let Some(reading) = row.viewer.statistics_text() {
                        text.push('\n');
                        text.push_str(&reading);
                    }
                    Some(text)
                });
            if let Some(text) = text {
                button.clipboard().set_text(&text);
            }
        });
        row.append(&focus);
        row.append(&copy);
        row.append(&stop);
        page.manual_controls.append(&row);
        self.0.sessions.borrow_mut().insert(
            key.clone(),
            Active {
                viewer: viewer.clone(),
                row,
                summary: None,
                copy,
            },
        );
        self.refresh();
        viewer.window.present();
        let owner = self.clone();
        glib::spawn_future_local(async move {
            let result = if target.mode == Mode::Rdp {
                owner.system_desktop(target, &viewer).await
            } else {
                owner.interactive(target, &key, title, &viewer).await
            };
            let closed = owner.0.sessions.borrow_mut().remove(&key);
            if let Some(record) = closed {
                page.manual_controls.remove(&record.row);
                if let Some(summary) = record.summary
                    && owner
                        .0
                        .settings
                        .upgrade()
                        .is_some_and(|settings| settings.is_signed_in())
                    && let Err(error) = page.record_manual_close(&summary.title, &summary.subtitle)
                {
                    owner.problem(&error.to_string());
                }
            }
            let cancelled = viewer.stopping();
            viewer.window.close();
            owner.refresh();
            if let Some(error) = viewer.failure() {
                owner.problem(&error);
            } else if let Err(reason) = result
                && !cancelled
            {
                owner.problem(&reason);
            }
        });
        Ok(())
    }
    async fn system_desktop(&self, target: Target, view: &Rc<Viewer>) -> Result<(), String> {
        let (open, ready) = tokio::sync::oneshot::channel();
        let job = self
            .0
            .runtime
            .spawn(rdp::launch(target, view.stop.subscribe(), open));
        if ready.await.is_ok() {
            view.status.set_text(tr(
                "已打开 FreeRDP，请在其窗口中确认登录状态。",
                "FreeRDP opened. Check the sign-in result in its window.",
                "FreeRDP のウィンドウでログイン結果を確認してください。",
            ));
        }
        job.await.map_err(|e| e.to_string())?
    }
    async fn interactive(
        &self,
        mut target: Target,
        key: &str,
        title: String,
        view: &Rc<Viewer>,
    ) -> Result<(), String> {
        let protocol = match target.mode {
            Mode::Ssh => Protocol::Ssh,
            Mode::Vnc => Protocol::Vnc,
            Mode::Camera => Protocol::Camera,
            _ => return Err("Unexpected RDP target".into()),
        };
        let authority = if protocol == Protocol::Ssh {
            Some(host_key_id(&target.address, target.port).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let mut pin = if let Some(id) = authority.clone() {
            self.0
                .runtime
                .spawn_blocking(move || read_pin(&id))
                .await
                .map_err(|e| e.to_string())??
        } else {
            None
        };
        if view.stopping() {
            return Ok(());
        }
        self.require_account()?;
        let request = Request {
            protocol,
            address: target.address.clone(),
            port: target.port,
            username: target.username,
            password: std::mem::take(&mut *target.password),
            allow_plaintext: target.plaintext,
            ssh_pin: pin.clone(),
        };
        let mut session = {
            let _entered = self.0.runtime.enter();
            Session::start(request).map_err(|e| e.to_string())?
        };
        let control = session.control();
        let mut cancelled = view.stop.subscribe();
        let mut stopped = view.stopping();
        if stopped {
            control.stop();
        }
        loop {
            let update = tokio::select! {
                biased;
                _=cancelled.changed(),if !stopped=>{stopped=true;control.stop();continue;}
                next=session.next_event()=>next.ok_or_else(||"Remote session stopped without a terminal state".to_string())?,
            };
            match update {
                Event::State(State::Ended { error }) => return error.map_or(Ok(()), Err),
                _ if stopped || view.stopping() => continue,
                Event::State(State::Starting) => {}
                Event::State(State::VerifyHost { fingerprint }) => {
                    let Some(id) = authority.clone().filter(|_| pin.is_none()) else {
                        return Err("Unexpected host identity change".into());
                    };
                    let dialog=adw::AlertDialog::builder().heading(tr("核对 SSH 主机指纹","Verify the SSH host key","SSH ホスト鍵の確認"))
                        .body(format!("{} · {}\n\n{}\n\n{}",target.address,target.port,fingerprint,
                            tr("请通过可信渠道核对服务器指纹。只有完全一致时才能信任。","Compare with a trusted copy from the server owner. Continue only if both fingerprints match exactly.","信頼できる経路で管理者から受け取った指紋と完全に一致する場合のみ続けてください。"))).build();
                    dialog.add_response("reject", tr("取消", "Cancel", "キャンセル"));
                    dialog.add_response(
                        "trust",
                        tr(
                            "一致，保存并连接",
                            "Matches, save and connect",
                            "一致を確認して保存・接続",
                        ),
                    );
                    dialog.set_default_response(Some("reject"));
                    dialog.set_close_response("reject");
                    let decision = tokio::select! {
                        biased;
                        _=cancelled.changed()=>false,
                        _=glib::timeout_future(Duration::from_secs(55))=>false,
                        response=dialog.clone().choose_future(Some(&view.window))=>response.as_str()=="trust",
                    };
                    if !decision {
                        dialog.force_close();
                        view.cancel();
                        control.stop();
                        continue;
                    }
                    self.require_account()?;
                    let confirmed = fingerprint.clone();
                    self.0
                        .runtime
                        .spawn_blocking(move || remember_pin(&id, &confirmed))
                        .await
                        .map_err(|e| e.to_string())??;
                    if view.stopping() {
                        control.stop();
                        continue;
                    }
                    self.require_account()?;
                    control
                        .send(skybridge_desktop_remote::Input::Trust {
                            fingerprint: fingerprint.clone(),
                        })
                        .map_err(|e| e.to_string())?;
                    pin = Some(fingerprint);
                }
                Event::State(State::Active) => {
                    self.require_account()?;
                    view.connect(control.clone());
                    let subtitle = match protocol {
                        Protocol::Camera if target.plaintext => "RTSP · H.264",
                        Protocol::Camera => "RTSPS · H.264",
                        Protocol::Vnc => "VNC · RFB",
                        Protocol::Ssh => "SSH · PTY",
                    };
                    if let Some(active) = self.0.sessions.borrow_mut().get_mut(key) {
                        active.copy.set_sensitive(true);
                        active.summary = Some(RemoteSessionSummary {
                            connection_id: key.into(),
                            title: title.clone(),
                            subtitle: subtitle.into(),
                            state: tr("已连接", "Connected", "接続済み").into(),
                        });
                    }
                    self.refresh();
                }
                Event::Display(update) => view.present(update),
            }
        }
    }
}

const SERVICE: &str = "org.skybridge.compass.ssh-hosts";
fn read_pin(id: &str) -> Result<Option<String>, String> {
    let entry = credential_entry(SERVICE, id).map_err(|e| format!("SSH host keyring: {e}"))?;
    match entry.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(format!("SSH host keyring: {e}")),
    }
}
fn remember_pin(id: &str, pin: &str) -> Result<(), String> {
    if let Some(prior) = read_pin(id)? {
        if prior == pin {
            return Ok(());
        }
        return Err("Saved SSH host fingerprint changed".into());
    }
    let entry = credential_entry(SERVICE, id).map_err(|e| e.to_string())?;
    entry.set_password(pin).map_err(|e| e.to_string())?;
    if read_pin(id)?.as_deref() != Some(pin) {
        return Err("SSH host pin was not persisted".into());
    }
    Ok(())
}
