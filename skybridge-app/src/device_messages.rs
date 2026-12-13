//! Text conversations are addressed by an approved device and its protocol signer.
use gtk4::{self as gtk, glib, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_core::p2p::TrustAction;
use skybridge_core::p2p::device_text::{
    Conversation, Delivery, DeviceConnection, DeviceMessages, Error, FollowMode, Mailbox, Peer,
};
use skybridge_ui::utils::localized_text as tr;
use std::{cell::Cell, rc::Rc, sync::Arc};
use tokio::runtime::Runtime;

fn title() -> &'static str {
    tr("设备消息", "Device messages", "デバイスメッセージ")
}
fn problem(error: Error) -> &'static str {
    match error {
        Error::Invalid => tr(
            "请输入 1 到 8,000 个字符，UTF-8 编码不超过 64 KiB。",
            "Enter 1 to 8,000 characters, up to 64 KiB in UTF-8.",
            "1～8,000 文字、UTF-8 で 64 KiB 以内にしてください。",
        ),
        Error::NotCurrent => tr(
            "账号或设备授权已变更。请重新打开设备消息。",
            "Account or device approval changed. Reopen device messages.",
            "アカウントまたはデバイスの許可が変わりました。開き直してください。",
        ),
        Error::Disconnect => tr(
            "未能确认这次直连已断开。请重新打开设备菜单，核对当前连接。",
            "Could not confirm disconnection. Reopen the device menu and check the current connection.",
            "切断を確認できませんでした。デバイスメニューを開き直し、現在の接続を確認してください。",
        ),
        Error::Full => tr(
            "消息队列已满。请先连接对方设备，完成待发消息。",
            "Queue full. Connect to the peer to finish pending deliveries.",
            "送信待ちキューが満杯です。接続して未送信のメッセージを送ってください。",
        ),
        Error::Keyring => tr(
            "无法访问系统密钥环。请解锁后重试。",
            "Unlock your keyring before opening message history.",
            "キーリングを解除して再試行してください。",
        ),
        Error::Conflict => tr(
            "消息或回执与当前会话不匹配。",
            "The message or receipt did not match this conversation.",
            "メッセージまたは受領確認が一致しませんでした。",
        ),
        Error::Storage => tr(
            "无法读写消息记录，请检查存储权限和可用空间。",
            "Could not access message history. Check storage access and free space.",
            "履歴を読み書きできません。保存権限と空き容量を確認してください。",
        ),
    }
}
fn caption(state: Delivery, sent_at: i64) -> Result<String, Error> {
    let instant = glib::DateTime::from_unix_local(sent_at).map_err(|_| Error::Invalid)?;
    let time = instant.format("%H:%M").map_err(|_| Error::Storage)?;
    Ok(format!("{} · {time}", label(state)))
}

fn label(state: Delivery) -> &'static str {
    match state {
        Delivery::Received => tr("已接收", "Received", "受信済み"),
        Delivery::Queued => tr("待发送", "Queued", "送信待ち"),
        Delivery::AwaitingReceipt => tr("等待对方确认", "Awaiting receipt", "受領確認待ち"),
        Delivery::Delivered => tr("已送达", "Delivered", "配信済み"),
        Delivery::Expired => tr("已到期", "Expired", "期限切れ"),
        Delivery::Failed => tr(
            "未获确认，已停止重试",
            "No receipt. Retries stopped.",
            "受領確認がなく再試行を停止しました",
        ),
    }
}

struct WindowState {
    runtime: Arc<Runtime>,
    mailbox: Mailbox,
    peers: Vec<Peer>,
    selector: gtk::DropDown,
    manage: gtk::MenuButton,
    follow: gtk::DropDown,
    projecting: Cell<bool>,
    signer: gtk::Label,
    history: gtk::Box,
    input: gtk::TextView,
    send: gtk::Button,
    status: gtk::Label,
    revision: Cell<Option<i64>>,
    loading: Cell<bool>,
    sending: Cell<bool>,
    blocked: Cell<bool>,
    closed: Cell<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeviceAction {
    Disconnect,
    Trust(TrustAction),
}

const MANAGEMENT: [DeviceAction; 3] = [
    DeviceAction::Disconnect,
    DeviceAction::Trust(TrustAction::Repair),
    DeviceAction::Trust(TrustAction::Forget),
];

fn maintenance_title(action: DeviceAction) -> &'static str {
    match action {
        DeviceAction::Disconnect => tr(
            "断开当前直连",
            "Disconnect direct session",
            "現在の直接接続を切る",
        ),
        DeviceAction::Trust(TrustAction::Repair) => {
            tr("修复 P2P 信任", "Repair P2P trust", "P2P の信頼を修復")
        }
        DeviceAction::Trust(TrustAction::Forget) => tr(
            "彻底忘记设备",
            "Forget device completely",
            "デバイスを完全に削除",
        ),
    }
}

fn maintenance_dialog(id: &str, fingerprint: &str, action: DeviceAction) -> adw::AlertDialog {
    let detail = match action {
        DeviceAction::Disconnect => tr(
            "断开与这台设备的当前直连，可能中断正在进行的传输。配对和随航设置会保留。若已开启自动连接，设备可能重新连上。",
            "End the current direct connection to this device. This may interrupt transfers. Pairing and automatic connection settings will stay in place. The device may reconnect automatically.",
            "このデバイスとの直接接続を切ると、転送が中断する場合があります。ペアリングと自動接続の設定は保持されます。自動接続が有効な場合は再接続されることがあります。",
        ),
        DeviceAction::Trust(TrustAction::Repair) => tr(
            "保留已核对的签名身份和权限，清除缓存的密钥交换材料。下次连接需重新验证密钥。",
            "Keep the verified signing identity and permissions. Clear cached key exchange material and verify fresh keys on the next connection.",
            "確認済みの署名と権限を維持し、鍵交換キャッシュのみ消去します。次回の接続で鍵を再検証します。",
        ),
        DeviceAction::Trust(TrustAction::Forget) => tr(
            "移除本机配对及 WebRTC 核对记录，停止与这台设备的连接。重新配对后，旧的随航授权和待发消息不会恢复。已保存的文件不受影响。",
            "Remove this local pairing and its WebRTC verification, and disconnect this device. Pairing again will not restore automatic connections, clipboard access or queued messages. Saved files stay on disk.",
            "この端末のペアリングと WebRTC の照合記録を削除し、接続を切ります。再ペアリングしても自動接続、クリップボード共有、送信待ちのメッセージは復元されません。保存したファイルは残ります。",
        ),
    };
    let dialog = adw::AlertDialog::builder()
        .heading(maintenance_title(action))
        .body(format!("{detail}\n\n{id}\n{fingerprint}"))
        .body_use_markup(false)
        .build();
    dialog.add_response("cancel", tr("取消", "Cancel", "キャンセル"));
    dialog.add_response("apply", maintenance_title(action));
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    if action == DeviceAction::Trust(TrustAction::Forget) {
        dialog.set_response_appearance("apply", adw::ResponseAppearance::Destructive);
    }
    dialog
}

impl WindowState {
    fn maintain(self: &Rc<Self>, window: gtk::Window, action: DeviceAction) {
        if self.closed.get() || self.sending.get() || self.input.buffer().char_count() != 0 {
            return;
        }
        let selection = self.selector.selected();
        let Some(peer) = self.peers.get(selection as usize).cloned() else {
            self.error(Error::NotCurrent);
            return;
        };
        if !self.mailbox.is_current() {
            self.error(Error::NotCurrent);
            return;
        }
        // Do not look the connection up again after confirmation. The user
        // might have reconnected to the same peer in another window.
        enum Pending {
            Disconnect(DeviceConnection),
            Trust(TrustAction),
        }
        let pending = match action {
            DeviceAction::Disconnect => {
                let Some(link) = self.mailbox.connection(&peer) else {
                    crate::sidebar_menu::message(
                        &window,
                        maintenance_title(action),
                        problem(Error::Disconnect),
                    );
                    return;
                };
                Pending::Disconnect(link)
            }
            DeviceAction::Trust(choice) => Pending::Trust(choice),
        };
        self.sending.set(true);
        self.update();
        let state = self.clone();
        glib::spawn_future_local(async move {
            let dialog = maintenance_dialog(peer.device_id(), peer.fingerprint(), action);
            let confirm = dialog.choose_future(Some(&window)).await;
            if state.closed.get()
                || !window.is_visible()
                || state.selector.selected() != selection
                || !state.mailbox.is_current()
                || state.input.buffer().char_count() != 0
            {
                state.sending.set(false);
                state.error(Error::NotCurrent);
                return;
            }
            if confirm.as_str() != "apply" {
                state.sending.set(false);
                state.update();
                return;
            }
            let owner = state.mailbox.clone();
            let result = match pending {
                Pending::Disconnect(link) => state.runtime.spawn(link.disconnect()).await,
                Pending::Trust(choice) => {
                    state
                        .runtime
                        .spawn_blocking(move || owner.maintain_pairing(&peer, choice))
                        .await
                }
            };
            state.sending.set(false);
            state.update();
            if state.closed.get() || !window.is_visible() {
                return;
            }
            if !state.mailbox.is_current() {
                state.error(Error::NotCurrent);
                return;
            }
            match result {
                Ok(Ok(())) if action == DeviceAction::Trust(TrustAction::Forget) => {
                    let parent = window.transient_for();
                    window.close();
                    if let Some(parent) = parent {
                        crate::sidebar_menu::message(
                            &parent,
                            maintenance_title(action),
                            tr(
                                "已移除本机配对。再次连接需要重新核对身份。",
                                "Pairing removed. Verify the device again before reconnecting.",
                                "ペアリングを削除しました。次回は再照合してください。",
                            ),
                        );
                    }
                }
                Ok(Ok(())) if action == DeviceAction::Disconnect => crate::sidebar_menu::message(
                    &window,
                    maintenance_title(action),
                    tr(
                        "已断开这次直连，配对已保留。",
                        "The direct session ended. Pairing was kept.",
                        "直接接続を切りました。ペアリングは保持されています。",
                    ),
                ),
                Ok(Ok(())) => crate::sidebar_menu::message(
                    &window,
                    maintenance_title(action),
                    tr(
                        "已清除密钥缓存。下次连接时将重新验证。",
                        "Key cache cleared. Keys will be verified on the next connection.",
                        "鍵キャッシュを消去しました。次回接続時に再検証します。",
                    ),
                ),
                Ok(Err(Error::NotCurrent)) => state.error(Error::NotCurrent),
                Ok(Err(_)) | Err(_) if action == DeviceAction::Disconnect => {
                    crate::sidebar_menu::message(
                        &window,
                        maintenance_title(action),
                        problem(Error::Disconnect),
                    )
                }
                Ok(Err(_)) | Err(_) => crate::sidebar_menu::message(
                    &window,
                    maintenance_title(action),
                    tr(
                        "未能确认信任记录已更新。请重新打开并核对设备。",
                        "Could not confirm the trust update. Reopen the device list and check its status.",
                        "信頼情報の更新を確認できません。デバイス一覧を開き直してください。",
                    ),
                ),
            }
        });
    }

    fn draft(&self) -> glib::GString {
        let buffer = self.input.buffer();
        buffer.text(&buffer.start_iter(), &buffer.end_iter(), false)
    }
    fn update(&self) {
        let writable = !self.sending.get() && !self.closed.get() && self.mailbox.is_current();
        let dirty = self.input.buffer().char_count() != 0;
        self.manage
            .set_sensitive(writable && !dirty && !self.peers.is_empty());
        self.selector
            .set_sensitive(writable && !dirty && self.peers.len() > 1);
        self.follow
            .set_sensitive(writable && self.revision.get().is_some() && !self.blocked.get());
        self.input.set_editable(writable && !self.blocked.get());
        self.send
            .set_sensitive(writable && dirty && !self.blocked.get());
    }
    fn clear(&self) {
        while let Some(row) = self.history.first_child() {
            self.history.remove(&row);
        }
    }
    fn error(&self, failure: Error) {
        if failure != Error::Invalid && failure != Error::Full {
            self.clear();
            self.blocked.set(true);
            if failure == Error::NotCurrent {
                self.input.buffer().set_text("");
            }
        }
        self.status.set_text(problem(failure));
        self.update();
    }
    fn render(&self, data: Conversation) {
        self.revision.set(Some(data.revision));
        self.projecting.set(true);
        self.follow.set_selected(data.follow as u32);
        self.projecting.set(false);
        self.clear();
        let mut last = None;
        for row in data.items {
            let item = gtk::Box::new(gtk::Orientation::Vertical, 3);
            let incoming = row.state == Delivery::Received;
            item.set_halign(if incoming {
                gtk::Align::Start
            } else {
                gtk::Align::End
            });
            let body = gtk::Label::builder()
                .label(row.text)
                .selectable(true)
                .wrap(true)
                .wrap_mode(gtk::pango::WrapMode::WordChar)
                .max_width_chars(40)
                .xalign(0.0)
                .build();
            body.add_css_class("device-text");
            if !incoming {
                body.add_css_class("outgoing");
            }
            let Ok(caption) = caption(row.state, row.sent_at) else {
                self.error(Error::Storage);
                return;
            };
            let delivery = gtk::Label::builder()
                .label(caption)
                .xalign(if incoming { 0.0 } else { 1.0 })
                .build();
            delivery.add_css_class("caption");
            delivery.add_css_class("dim-label");
            item.append(&body);
            item.append(&delivery);
            self.history.append(&item);
            last = Some(item);
        }
        if let Some(item) = last {
            item.add_tick_callback(|widget, _| {
                if let Some(scroll) = widget
                    .ancestor(gtk::ScrolledWindow::static_type())
                    .and_downcast::<gtk::ScrolledWindow>()
                {
                    let a = scroll.vadjustment();
                    a.set_value(a.upper() - a.page_size());
                }
                glib::ControlFlow::Break
            });
        }
        self.status.set_text(tr(
            "离线时保留 24 小时。再次建立已认证的直连后自动投递。",
            "Messages wait up to 24 hours for an authenticated direct connection.",
            "認証済みの直接接続を最大 24 時間待ち、再接続すると自動送信します。",
        ));
    }
    fn refresh(self: &Rc<Self>) {
        if self.closed.get()
            || self.sending.get()
            || self.blocked.get()
            || self.loading.replace(true)
        {
            return;
        }
        let selection = self.selector.selected();
        let Some(peer) = self.peers.get(selection as usize).cloned() else {
            self.loading.set(false);
            self.error(Error::NotCurrent);
            return;
        };
        let mailbox = self.mailbox.clone();
        let revision = self.revision.get();
        let worker = self
            .runtime
            .spawn_blocking(move || mailbox.read(&peer, revision));
        let state = self.clone();
        glib::spawn_future_local(async move {
            let result = worker.await;
            state.loading.set(false);
            if state.closed.get() {
                return;
            }
            if !state.mailbox.is_current() {
                state.error(Error::NotCurrent);
                return;
            }
            if state.selector.selected() != selection || state.revision.get() != revision {
                state.refresh();
                return;
            }
            match result {
                Ok(Ok(Some(rows))) => state.render(rows),
                Ok(Ok(None)) => {}
                Ok(Err(error)) => state.error(error),
                Err(_) => state.error(Error::Storage),
            }
            state.update();
        });
    }
    fn select(self: &Rc<Self>) {
        self.clear();
        self.revision.set(None);
        self.blocked.set(false);
        let Some(peer) = self.peers.get(self.selector.selected() as usize) else {
            self.error(Error::NotCurrent);
            return;
        };
        self.signer.set_text(peer.fingerprint());
        self.status.set_text(tr(
            "读取记录…",
            "Reading history…",
            "履歴を読み込んでいます…",
        ));
        self.refresh();
        self.update();
    }
    fn change_follow(self: &Rc<Self>) {
        if self.projecting.get()
            || self.sending.get()
            || self.closed.get()
            || self.blocked.get()
            || self.revision.get().is_none()
        {
            return;
        }
        let mode = match self.follow.selected() {
            0 => FollowMode::Manual,
            1 => FollowMode::Connect,
            2 => FollowMode::ConnectWithClipboard,
            _ => {
                self.error(Error::Storage);
                return;
            }
        };
        let Some(peer) = self.peers.get(self.selector.selected() as usize).cloned() else {
            self.error(Error::NotCurrent);
            return;
        };
        self.sending.set(true);
        self.revision.set(None);
        self.update();
        let mailbox = self.mailbox.clone();
        let worker = self
            .runtime
            .spawn_blocking(move || mailbox.set_follow(&peer, mode));
        let state = self.clone();
        glib::spawn_future_local(async move {
            let result = worker.await;
            state.sending.set(false);
            if state.closed.get() {
                return;
            }
            if !state.mailbox.is_current() {
                state.error(Error::NotCurrent);
                return;
            }
            match result {
                Ok(Ok(())) => state.refresh(),
                Ok(Err(e)) => state.error(e),
                Err(_) => state.error(Error::Storage),
            }
            state.update();
        });
    }

    fn submit(self: &Rc<Self>) {
        if self.closed.get() || self.sending.get() || self.blocked.get() {
            return;
        }
        let Some(peer) = self.peers.get(self.selector.selected() as usize).cloned() else {
            self.error(Error::NotCurrent);
            return;
        };
        let text = self.draft().to_string();
        let mailbox = self.mailbox.clone();
        self.sending.set(true);
        self.update();
        let worker = self
            .runtime
            .spawn_blocking(move || mailbox.enqueue(&peer, &text));
        let state = self.clone();
        glib::spawn_future_local(async move {
            let outcome = worker.await;
            state.sending.set(false);
            if state.closed.get() {
                return;
            }
            if !state.mailbox.is_current() {
                state.error(Error::NotCurrent);
                return;
            }
            match outcome {
                Ok(Ok(_)) => {
                    state.input.buffer().set_text("");
                    state.refresh();
                }
                Ok(Err(error)) => state.error(error),
                Err(_) => state.error(Error::Storage),
            }
            state.update();
        });
    }
}

fn show(parent: &gtk::Window, runtime: Arc<Runtime>, mailbox: Mailbox, peers: Vec<Peer>) {
    let window = gtk::Window::builder()
        .title(title())
        .transient_for(parent)
        .modal(true)
        .destroy_with_parent(true)
        .default_width(464)
        .default_height(610)
        .build();
    let box_ = gtk::Box::new(gtk::Orientation::Vertical, 12);
    box_.set_margin_start(18);
    box_.set_margin_end(18);
    box_.set_margin_top(18);
    box_.set_margin_bottom(18);
    let choices: Vec<_> = peers
        .iter()
        .map(|p| format!("{} · {}", p.device_id(), &p.fingerprint()[..12]))
        .collect();
    let selector =
        gtk::DropDown::from_strings(&choices.iter().map(String::as_str).collect::<Vec<_>>());
    selector.update_property(&[gtk::accessible::Property::Label(tr(
        "已配对设备",
        "Paired device",
        "ペアリング済みデバイス",
    ))]);
    let signer = gtk::Label::builder()
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::Char)
        .selectable(true)
        .xalign(0.0)
        .build();
    signer.add_css_class("dim-label");
    let follow = gtk::DropDown::from_strings(&[
        tr("仅手动连接", "Connect manually", "手動で接続"),
        tr("自动连接此设备", "Connect automatically", "自動で接続"),
        tr(
            "自动连接并共享剪贴板",
            "Auto-connect and share clipboard",
            "自動接続してクリップボードを共有",
        ),
    ]);
    follow.update_property(&[gtk::accessible::Property::Label(tr(
        "随航自动连接",
        "Follow-along connection",
        "フォロー自動接続",
    ))]);
    let hint = gtk::Label::builder().label(tr(
        "仅在设备可发现时连接，不打开远程桌面。共享会同步新复制的文字和图片。设备和剪贴板总开关仍然有效。",
        "Only discovered devices connect. Sharing syncs new text and images in both directions. Device and clipboard settings still apply.",
        "検出中の機器のみに接続します。共有すると新しくコピーしたテキストと画像を双方向で同期します。全体設定も適用されます。",
    )).xalign(0.0).wrap(true).max_width_chars(52).build();
    hint.add_css_class("caption");
    hint.add_css_class("dim-label");
    let history = gtk::Box::new(gtk::Orientation::Vertical, 12);
    let scroll = gtk::ScrolledWindow::builder()
        .child(&history)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .build();
    let status = gtk::Label::builder().wrap(true).xalign(0.0).build();
    status.add_css_class("dim-label");
    let input = gtk::TextView::builder()
        .wrap_mode(gtk::WrapMode::WordChar)
        .accepts_tab(false)
        .top_margin(6)
        .bottom_margin(6)
        .left_margin(8)
        .right_margin(8)
        .build();
    input.update_property(&[gtk::accessible::Property::Label(tr(
        "输入消息",
        "Write a message",
        "メッセージを入力",
    ))]);
    let entry = gtk::ScrolledWindow::builder()
        .child(&input)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .min_content_height(56)
        .max_content_height(116)
        .propagate_natural_height(true)
        .build();
    let send = gtk::Button::with_label(tr("发送", "Send", "送信"));
    send.set_halign(gtk::Align::End);
    send.add_css_class("suggested-action");
    let chooser = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    selector.set_hexpand(true);
    chooser.append(&selector);
    let menu = gtk::Box::new(gtk::Orientation::Vertical, 4);
    let popup = gtk::Popover::builder().child(&menu).build();
    let manage = gtk::MenuButton::builder()
        .label(tr("管理", "Manage", "管理"))
        .popover(&popup)
        .build();
    chooser.append(&manage);
    box_.append(&chooser);
    box_.append(&signer);
    box_.append(&follow);
    box_.append(&hint);
    box_.append(&scroll);
    box_.append(&status);
    box_.append(&entry);
    box_.append(&send);
    window.set_child(Some(&box_));
    let view = Rc::new(WindowState {
        runtime,
        mailbox,
        peers,
        selector,
        manage,
        follow,
        projecting: Cell::new(false),
        signer,
        history,
        input,
        send,
        status,
        revision: Cell::new(None),
        loading: Cell::new(false),
        sending: Cell::new(false),
        blocked: Cell::new(false),
        closed: Cell::new(false),
    });
    for action in MANAGEMENT {
        let button = gtk::Button::with_label(maintenance_title(action));
        if action == DeviceAction::Disconnect {
            let weak = Rc::downgrade(&view);
            let target = button.clone();
            popup.connect_show(move |_| {
                target.set_sensitive(weak.upgrade().is_some_and(|view| {
                    view.peers
                        .get(view.selector.selected() as usize)
                        .is_some_and(|peer| view.mailbox.connection(peer).is_some())
                }));
            });
        }
        button.add_css_class("flat");
        let weak = Rc::downgrade(&view);
        let parent = window.downgrade();
        button.connect_clicked(move |_| {
            if let (Some(view), Some(parent)) = (weak.upgrade(), parent.upgrade()) {
                view.manage.popdown();
                view.maintain(parent, action);
            }
        });
        menu.append(&button);
    }
    let weak = Rc::downgrade(&view);
    view.follow.connect_selected_notify(move |_| {
        if let Some(view) = weak.upgrade() {
            view.change_follow();
        }
    });
    let weak = Rc::downgrade(&view);
    view.selector.connect_selected_notify(move |_| {
        if let Some(view) = weak.upgrade() {
            view.select();
        }
    });
    let weak = Rc::downgrade(&view);
    view.input.buffer().connect_changed(move |_| {
        if let Some(view) = weak.upgrade() {
            view.update();
        }
    });
    let weak = Rc::downgrade(&view);
    view.send.connect_clicked(move |_| {
        if let Some(view) = weak.upgrade() {
            view.submit();
        }
    });
    let weak = Rc::downgrade(&view);
    glib::timeout_add_seconds_local(2, move || {
        let Some(view) = weak.upgrade() else {
            return glib::ControlFlow::Break;
        };
        if view.closed.get() {
            return glib::ControlFlow::Break;
        }
        if !view.mailbox.is_current() {
            view.error(Error::NotCurrent);
            return glib::ControlFlow::Break;
        }
        view.refresh();
        glib::ControlFlow::Continue
    });
    view.select();
    window.connect_close_request(move |_| {
        if view.sending.get() {
            return glib::Propagation::Stop;
        }
        view.closed.set(true);
        view.clear();
        view.input.buffer().set_text("");
        glib::Propagation::Proceed
    });
    window.present();
}

pub(super) fn install(
    parent: &gtk::Window,
    button: &gtk::Button,
    runtime: Arc<Runtime>,
    service: DeviceMessages,
) {
    let window = parent.downgrade();
    button.connect_clicked(move |button| {
        let Some(parent) = window.upgrade() else {
            return;
        };
        button.set_sensitive(false);
        let action = button.downgrade();
        let runtime = runtime.clone();
        let mailbox = service.mailbox();
        glib::spawn_future_local(async move {
            let peers = runtime.spawn_blocking(Peer::approved).await;
            let Some(button) = action.upgrade() else {
                return;
            };
            button.set_sensitive(true);
            if !parent.is_visible() {
                return;
            }
            if !mailbox.is_current() {
                crate::sidebar_menu::message(&parent, title(), problem(Error::NotCurrent));
                return;
            }
            match peers {
                Ok(Ok(peers)) if peers.is_empty() => crate::sidebar_menu::message(
                    &parent,
                    title(),
                    tr(
                        "请先完成 P2P 身份配对。",
                        "Complete P2P pairing first.",
                        "先に P2P ペアリングを完了してください。",
                    ),
                ),
                Ok(Ok(peers)) => show(&parent, runtime, mailbox, peers),
                Ok(Err(error)) => crate::sidebar_menu::message(&parent, title(), problem(error)),
                Err(_) => crate::sidebar_menu::message(&parent, title(), problem(Error::Storage)),
            }
        });
    });
}

#[cfg(all(test, feature = "webrtc"))]
mod tests {
    use super::*;
    use skybridge_core::p2p::device_text::Row;

    #[test]
    fn cancelled_owner_clears_text_and_disables_submission() {
        const MARKER: &str = "Device conversation privacy and visible receipt states verified";
        let Some(_root) = crate::private_gtk::session("SKYBRIDGE_DEVICE_TEXT_UI", MARKER) else {
            return;
        };
        for action in MANAGEMENT {
            let prompt = maintenance_dialog("<selected>", &"f".repeat(64), action);
            assert_eq!(prompt.default_response().as_deref(), Some("cancel"));
            assert_eq!(prompt.close_response(), "cancel");
            assert!(
                prompt.body().contains("<selected>") && prompt.body().contains(&"f".repeat(64))
            );
            assert_eq!(
                prompt.response_appearance("apply") == adw::ResponseAppearance::Destructive,
                action == DeviceAction::Trust(TrustAction::Forget)
            );
        }
        let owner = DeviceMessages::new("sample");
        let view = WindowState {
            runtime: Arc::new(
                tokio::runtime::Builder::new_current_thread()
                    .build()
                    .unwrap(),
            ),
            mailbox: owner.mailbox(),
            peers: vec![],
            selector: gtk::DropDown::from_strings(&[]),
            manage: gtk::MenuButton::new(),
            follow: gtk::DropDown::from_strings(&["manual", "connect", "clipboard"]),
            projecting: Cell::new(false),
            signer: gtk::Label::new(None),
            history: gtk::Box::new(gtk::Orientation::Vertical, 4),
            input: gtk::TextView::new(),
            send: gtk::Button::new(),
            status: gtk::Label::new(None),
            revision: Cell::new(None),
            loading: Cell::new(false),
            sending: Cell::new(false),
            blocked: Cell::new(false),
            closed: Cell::new(false),
        };
        let window = gtk::Window::builder().child(&view.history).build();
        window.present();
        view.render(Conversation {
            revision: 5,
            follow: FollowMode::Connect,
            items: vec![
                Row {
                    text: "signed inbound".to_owned(),
                    sent_at: 1_750_000_000,
                    state: Delivery::Received,
                },
                Row {
                    text: "waiting".to_owned(),
                    sent_at: 1_750_000_000,
                    state: Delivery::AwaitingReceipt,
                },
                Row {
                    text: "confirmed".to_owned(),
                    sent_at: 1_750_000_000,
                    state: Delivery::Delivered,
                },
            ],
        });
        for (i, status) in [
            Delivery::Received,
            Delivery::AwaitingReceipt,
            Delivery::Delivered,
        ]
        .into_iter()
        .enumerate()
        {
            let group = view
                .history
                .observe_children()
                .item(i as u32)
                .unwrap()
                .downcast::<gtk::Box>()
                .unwrap();
            assert_eq!(
                group
                    .last_child()
                    .unwrap()
                    .downcast::<gtk::Label>()
                    .unwrap()
                    .text(),
                caption(status, 1_750_000_000).unwrap()
            );
        }
        assert_eq!(view.follow.selected(), 1);
        view.input.buffer().set_text("pending draft");
        owner.close();
        view.error(Error::NotCurrent);
        assert!(
            !view.send.is_sensitive()
                && !view.follow.is_sensitive()
                && !view.input.is_editable()
                && view.draft().is_empty()
                && view.history.first_child().is_none()
        );
        window.close();
        println!("{MARKER}");
    }
}
