//! Read-only iCloud list shared by an explicitly consenting, remembered Mac.
use super::{PairingTrustStatus, WebRtcSessionState, exact_trusted_webrtc_peer};
use gtk4::{self as gtk, glib, prelude::*};
use parking_lot::Mutex;
use serde::Deserialize;
use skybridge_core::webrtc::{AppSecurePacketType, WebRtcCrossNetworkHandle};
use skybridge_ui::utils::localized_text as tr;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    rc::Rc,
    sync::{Arc, Weak, atomic::Ordering},
    time::Duration,
};
use tokio::sync::oneshot;
use uuid::Uuid;

pub(super) const CAPABILITY: &str = "skybridge.icloud-directory.v1";
const KIND: &str = "skybridge.icloud-directory.response.v1";
const DEADLINE: Duration = Duration::from_secs(90);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Reply {
    kind: String,
    request_id: Uuid,
    status: Status,
    devices: Vec<Device>,
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Shared,
    Declined,
    Unavailable,
    Busy,
}
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Device {
    name: String,
    model: String,
    online: bool,
    last_seen_ms: i64,
}
impl Reply {
    fn checked(self) -> Result<Vec<Device>, String> {
        if self.kind != KIND || self.devices.len() > 128 {
            return Err("Invalid iCloud directory response".into());
        }
        if !matches!(self.status, Status::Shared) && !self.devices.is_empty() {
            return Err("Unexpected data in an unapproved iCloud response".into());
        }
        let result = match self.status {
            Status::Shared => self.devices,
            Status::Declined => {
                return Err(tr(
                    "Mac 已拒绝共享",
                    "The Mac declined to share",
                    "Macが共有を拒否しました",
                )
                .into());
            }
            Status::Unavailable => {
                return Err(tr(
                    "Mac 当前无法读取 iCloud 设备清单。请在 Mac 检查 Apple 账户和 iCloud 云盘。",
                    "iCloud is unavailable on the Mac",
                    "MacでiCloudを読み取れません",
                )
                .into());
            }
            Status::Busy => {
                return Err(tr(
                    "Mac 正在处理另一个共享请求",
                    "The Mac is reviewing another request",
                    "Macが別の要求を確認中です",
                )
                .into());
            }
        };
        let now = time::Timestamp::now().as_milliseconds();
        for d in &result {
            for text in [&d.name, &d.model] {
                if text.trim().is_empty() || text.len() > 256 || text.chars().any(char::is_control)
                {
                    return Err("Invalid iCloud device description".into());
                }
            }
            if d.last_seen_ms < 0 || d.last_seen_ms > now.saturating_add(300_000) {
                return Err("Invalid iCloud device timestamp".into());
            }
        }
        Ok(result)
    }
}
struct Pending {
    id: Uuid,
    reply: oneshot::Sender<Reply>,
}
pub(super) struct Peer {
    pub token: Uuid,
    name: String,
    handle: Arc<WebRtcCrossNetworkHandle>,
    state: WebRtcSessionState,
    fingerprint: String,
    transcript: Vec<u8>,
    pending: Mutex<Option<Pending>>,
}
impl Peer {
    pub async fn new(
        handle: Arc<WebRtcCrossNetworkHandle>,
        state: WebRtcSessionState,
        name: String,
    ) -> Result<Arc<Self>, String> {
        let (identity, transcript) = handle
            .current_pairing_owner()
            .await
            .ok_or("iCloud peer is offline")?;
        let peer = Arc::new(Self {
            token: Uuid::new_v4(),
            name,
            handle,
            state,
            fingerprint: identity.public_key_fingerprint,
            transcript: transcript.to_vec(),
            pending: Mutex::new(None),
        });
        peer.check().await?;
        Ok(peer)
    }
    async fn check(&self) -> Result<(), String> {
        let identity = exact_trusted_webrtc_peer(&self.handle, &self.state).await?;
        let (owner, transcript) = self
            .handle
            .current_pairing_owner()
            .await
            .ok_or("Mac disconnected")?;
        if identity.device_id != owner.device_id
            || identity.signing_algorithm != owner.signing_algorithm
            || identity.public_key_fingerprint != owner.public_key_fingerprint
            || identity.public_key_fingerprint != self.fingerprint
            || transcript.as_slice() != self.transcript.as_slice()
            || !matches!(
                *self.state.pairing_trust.lock().await,
                PairingTrustStatus::Trusted(_, true, _)
            )
            || !self
                .handle
                .negotiated_suite()
                .await
                .is_some_and(|s| s.is_pqc())
        {
            return Err(tr(
                "请先通过六位数核对并记住这台 Mac",
                "First compare the six digits and remember this Mac",
                "最初に6桁を確認してMacを記憶してください",
            )
            .into());
        }
        Ok(())
    }
    async fn request(&self) -> Result<Vec<Device>, String> {
        self.check().await?;
        let id = Uuid::new_v4();
        let (tx, rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock();
            if pending.is_some() {
                return Err("An iCloud request is already pending".into());
            }
            *pending = Some(Pending { id, reply: tx });
        }
        let mut shutdown = self.state.shutdown.subscribe();
        let work = async {
            self.check().await?;
            let bytes = serde_json::to_vec(
                &serde_json::json!({"kind":"skybridge.icloud-directory.request.v1","requestId":id}),
            )
            .map_err(|_| "Could not encode iCloud request")?;
            self.handle
                .send_app_payload_and_wait(bytes, AppSecurePacketType::AppControl)
                .await
                .map_err(|_| "Could not send iCloud request")?;
            let reply = rx.await.map_err(|_| "Mac disconnected during approval")?;
            self.check().await?;
            reply.checked()
        };
        let result = tokio::select! {_ = shutdown.changed()=>Err("Mac disconnected during approval".into()),v=tokio::time::timeout(DEADLINE,work)=>v.unwrap_or_else(|_|Err(tr("等待 Mac 授权超时","Mac approval timed out","Macの承認がタイムアウトしました").into()))};
        let mut pending = self.pending.lock();
        if pending.as_ref().is_some_and(|p| p.id == id) {
            pending.take();
        }
        result
    }
    pub async fn accept(&self, data: &[u8]) -> Result<bool, String> {
        if data.len() > 80 * 1024 {
            return Ok(false);
        }
        #[derive(Deserialize)]
        struct Tag<'a> {
            kind: &'a str,
        }
        if !serde_json::from_slice::<Tag<'_>>(data).is_ok_and(|msg| msg.kind == KIND) {
            return Ok(false);
        }
        self.check().await?;
        let reply: Reply =
            serde_json::from_slice(data).map_err(|_| "Malformed iCloud directory response")?;
        let mut p = self.pending.lock();
        if p.as_ref().is_some_and(|v| v.id == reply.request_id)
            && let Some(p) = p.take()
        {
            let _ = p.reply.send(reply);
        }
        Ok(true)
    }
}
#[derive(Default)]
pub(super) struct Registry(Mutex<BTreeMap<Uuid, Weak<Peer>>>);
impl Registry {
    pub fn add(&self, p: &Arc<Peer>) {
        let mut entries = self.0.lock();
        entries.retain(|_, p| p.strong_count() > 0);
        entries.insert(p.token, Arc::downgrade(p));
    }
    fn active(&self) -> Vec<(Uuid, String)> {
        self.0
            .lock()
            .iter()
            .filter_map(|(id, p)| {
                p.upgrade()
                    .filter(|p| !p.state.closed.load(Ordering::Acquire) && !p.handle.is_closed())
                    .map(|p| (*id, p.name.clone()))
            })
            .collect()
    }
}
pub(super) fn install(
    panel: &gtk::Box,
    registry: Arc<Registry>,
    runtime: Arc<tokio::runtime::Runtime>,
) {
    let heading = gtk::Label::builder()
        .label(tr("iCloud 设备链", "iCloud devices", "iCloudデバイス"))
        .xalign(0.)
        .build();
    heading.add_css_class("title-3");
    panel.append(&heading);
    let help = gtk::Label::builder()
        .label(tr(
            "选择已配对的 Mac。对方批准后会共享此刻的 SkyBridge iCloud 清单。",
            "Choose a paired Mac and ask it to share its current SkyBridge iCloud devices.",
            "ペアリング済みのMacを選択し、iCloudの端末リストの共有を依頼します。",
        ))
        .wrap(true)
        .xalign(0.)
        .build();
    panel.append(&help);
    let bar = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let placeholder = tr(
        "选择已配对的 Mac",
        "Choose a paired Mac",
        "ペアリング済みのMacを選択",
    );
    let picker = gtk::DropDown::from_strings(&[placeholder]);
    picker.set_hexpand(true);
    let sync = gtk::Button::with_label(tr("请求同步", "Request sync", "同期を依頼"));
    sync.set_sensitive(false);
    bar.append(&picker);
    bar.append(&sync);
    panel.append(&bar);
    let status = gtk::Label::builder().xalign(0.).wrap(true).build();
    panel.append(&status);
    let rows = gtk::Box::new(gtk::Orientation::Vertical, 8);
    panel.append(&rows);
    let targets = Rc::new(RefCell::new(Vec::<(Uuid, String)>::new()));
    let busy = Rc::new(Cell::new(false));
    let result_owner = Rc::new(Cell::new(None::<Uuid>));
    let update_selection = {
        let button = sync.downgrade();
        let label = status.downgrade();
        let grid = rows.downgrade();
        let displayed = result_owner.clone();
        let peers = targets.clone();
        let working = busy.clone();
        Rc::new(move |picker: &gtk::DropDown| {
            let (Some(button), Some(label), Some(rows)) =
                (button.upgrade(), label.upgrade(), grid.upgrade())
            else {
                return;
            };
            let peers = peers.borrow();
            let current = (picker.selected() as usize)
                .checked_sub(1)
                .and_then(|i| peers.get(i).map(|p| p.0));
            if displayed.get().is_some() && current != displayed.get() {
                while let Some(row) = rows.first_child() {
                    rows.remove(&row);
                }
                label.set_text("");
                displayed.set(None);
            }
            picker.set_sensitive(!working.get() && !peers.is_empty());
            button.set_sensitive(current.is_some() && !working.get());
        })
    };
    let selected = update_selection.clone();
    picker.connect_selected_notify(move |picker| selected(picker));
    let reg = registry.clone();
    let list = targets.clone();
    let weak = panel.downgrade();
    let drop_down = picker.downgrade();
    let refresh = update_selection.clone();
    glib::timeout_add_seconds_local(1, move || {
        let (Some(view), Some(picker)) = (weak.upgrade(), drop_down.upgrade()) else {
            return glib::ControlFlow::Break;
        };
        if !view.is_mapped() {
            return glib::ControlFlow::Continue;
        }
        let next = reg.active();
        if next != *list.borrow() {
            let prior = (picker.selected() as usize)
                .checked_sub(1)
                .and_then(|i| list.borrow().get(i).map(|p| p.0));
            let selected = prior
                .and_then(|id| next.iter().position(|p| p.0 == id))
                .map_or(0, |i| i as u32 + 1);
            let names = std::iter::once(placeholder)
                .chain(next.iter().map(|p| p.1.as_str()))
                .collect::<Vec<_>>();
            let model = gtk::StringList::new(&names);
            *list.borrow_mut() = next;
            let _notifications = picker.freeze_notify();
            picker.set_model(Some(&model));
            picker.set_selected(selected);
        }
        refresh(&picker);
        glib::ControlFlow::Continue
    });
    sync.connect_clicked(move |button| {
        let Some(index) = (picker.selected() as usize).checked_sub(1) else {
            return;
        };
        let Some((id, name)) = targets.borrow().get(index).cloned() else {
            return;
        };
        let Some(peer) = registry.0.lock().get(&id).and_then(Weak::upgrade) else {
            return;
        };
        if busy.replace(true) {
            return;
        }
        picker.set_sensitive(false);
        button.set_sensitive(false);
        while let Some(row) = rows.first_child() {
            rows.remove(&row);
        }
        result_owner.set(Some(id));
        status.set_text(tr(
            "等待 Mac 批准…",
            "Waiting for Mac approval…",
            "Macの承認待ち…",
        ));
        let task = runtime.spawn(async move { peer.request().await });
        let grid = rows.downgrade();
        let label = status.downgrade();
        let busy = busy.clone();
        let registry = registry.clone();
        let shown = result_owner.clone();
        glib::MainContext::default().spawn_local(async move {
            let res = task.await;
            busy.set(false);
            let (Some(rows), Some(status)) = (grid.upgrade(), label.upgrade()) else {
                return;
            };
            if shown.get() != Some(id) || !registry.active().iter().any(|t| t.0 == id) {
                status.set_text(tr(
                    "原 Mac 已断开",
                    "Original Mac disconnected",
                    "元のMacとの接続が切れました",
                ));
                return;
            }
            match res {
                Ok(Ok(devices)) => {
                    let synced_at =
                        match glib::DateTime::now_local().and_then(|t| t.format("%H:%M")) {
                            Ok(t) => t,
                            Err(e) => {
                                status.set_text(&format!("Cannot display local sync time: {e}"));
                                return;
                            }
                        };
                    status.set_text(&format!(
                        "{} · {} · {} · {}",
                        name,
                        synced_at,
                        devices.len(),
                        tr("台设备", "devices", "台")
                    ));
                    for d in devices {
                        let last_seen =
                            match glib::DateTime::from_unix_local(d.last_seen_ms.div_euclid(1000))
                                .and_then(|t| t.format("%Y-%m-%d %H:%M"))
                            {
                                Ok(t) => t,
                                Err(e) => {
                                    status.set_text(&format!("Cannot display device time: {e}"));
                                    return;
                                }
                            };
                        let text = format!(
                            "{}  ·  {}  ·  {}  ·  {}",
                            d.name,
                            d.model,
                            if d.online {
                                tr("在线", "Online", "オンライン")
                            } else {
                                tr("离线", "Offline", "オフライン")
                            },
                            last_seen
                        );
                        let row = gtk::Label::new(Some(&text));
                        row.set_xalign(0.0);
                        row.add_css_class("directory-device");
                        rows.append(&row);
                    }
                }
                Ok(Err(e)) => status.set_text(&e),
                Err(_) => status.set_text("Directory sync interrupted"),
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn row() -> Value {
        json!({"name":"Tablet","model":"iPad","online":true,"lastSeenMs":1_700_000_000_000_i64})
    }
    fn response(status: &str, devices: Vec<Value>) -> Value {
        json!({"kind":KIND,"requestId":"B1A76880-37DB-4304-BFA4-0E57E84E4697","status":status,"devices":devices})
    }
    #[test]
    fn accepts_only_the_read_only_mac_projection() {
        let reply: Reply = serde_json::from_value(response("shared", vec![row()])).unwrap();
        let devices = reply.checked().unwrap();
        assert_eq!(devices[0].name, "Tablet");
        assert!(devices[0].online);
        let mut unexpected = row();
        unexpected["endpoint"] = json!("example.test");
        assert!(serde_json::from_value::<Reply>(response("shared", vec![unexpected])).is_err());
        let mut wrong = response("shared", vec![]);
        wrong["kind"] = json!("another.reply");
        assert!(
            serde_json::from_value::<Reply>(wrong)
                .unwrap()
                .checked()
                .is_err()
        );
    }
    #[test]
    fn rejects_declined_payload_excess_entries_and_invalid_times() {
        assert!(
            serde_json::from_value::<Reply>(response("declined", vec![row()]))
                .unwrap()
                .checked()
                .is_err()
        );
        assert!(
            serde_json::from_value::<Reply>(response("shared", vec![row(); 129]))
                .unwrap()
                .checked()
                .is_err()
        );
        let mut bad = row();
        bad["lastSeenMs"] = json!(-1);
        assert!(
            serde_json::from_value::<Reply>(response("shared", vec![bad]))
                .unwrap()
                .checked()
                .is_err()
        );
    }
}
