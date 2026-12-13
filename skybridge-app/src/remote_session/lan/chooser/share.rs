use super::super::sharing::{Decision, Invite, Prompt};
use super::*;
use skybridge_core::p2p::LanDirectPublication;

#[derive(Clone)]
pub(super) struct Viewer {
    pub(super) entry: Arc<Entry>,
    id: String,
    fingerprint: String,
}

impl Controller {
    pub(crate) fn bind_sharing(&self, listener: Option<Arc<LanDirectPublication>>) {
        let (Some(page), Some(listener)) = (self.0.page.upgrade(), listener) else {
            return;
        };
        let manage =
            gtk::Button::with_label(tr("管理观看设备", "Manage viewers", "閲覧端末を管理"));
        manage.set_visible(false);
        page.session_controls.append(&manage);
        let controller = self.clone();
        let invitations = listener.clone();
        manage.connect_clicked(move |_| {
            if controller.0.choosing.replace(true) {
                return;
            }
            let ui = controller.clone();
            let invitations = invitations.clone();
            glib::MainContext::default().spawn_local(async move {
                let result = ui.manage(invitations).await;
                ui.0.choosing.set(false);
                if let Err(e) = result {
                    ui.share_error(&e);
                }
            });
        });
        let controller = self.clone();
        page.share_desktop.connect_clicked(move |_| {
            if !controller.0.hosts.borrow().is_empty() {
                controller.0.generation.set(Uuid::new_v4());
                for active in controller.0.hosts.borrow().iter() {
                    active.entry.local_departure.send_replace(true);
                }
                return;
            }
            if controller.0.choosing.replace(true) {
                return;
            }
            let viewer = controller.clone();
            let owner = listener.clone();
            glib::MainContext::default().spawn_local(async move {
                let result = viewer.choose_viewer(owner).await;
                viewer.0.choosing.set(false);
                if let Err(reason) = result {
                    viewer.share_error(&reason);
                }
            });
        });
        let controller = self.clone();
        glib::timeout_add_local(Duration::from_millis(350), move || {
            let Some(page) = controller.0.page.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let ui = &controller.0;
            if ui.backend.registry.stopped.load(Ordering::Acquire) {
                return glib::ControlFlow::Break;
            }
            let active = !ui.hosts.borrow().is_empty();
            manage.set_visible(active);
            manage.set_sensitive(!ui.choosing.get());
            let available = ui
                .backend
                .settings
                .inspect_current(|s| s.remote_desktop.allow_screen_sharing)
                .unwrap_or_else(|error| {
                    tracing::warn!(%error,"desktop sharing unavailable");
                    false
                });
            page.share_desktop.set_visible(active || available);
            glib::ControlFlow::Continue
        });
    }

    async fn manage(&self, listener: Arc<LanDirectPublication>) -> Result<(), String> {
        let ui = &self.0;
        let parent = ui.parent.upgrade().ok_or("window closed")?;
        let generation = ui.generation.get();
        if !self.current_account(generation) {
            return Err("the local account changed".into());
        }
        let choices: Vec<_> = ui
            .hosts
            .borrow()
            .iter()
            .map(|view| {
                (
                    view.clone(),
                    ui.backend.registry.hosts.intent(view.entry.token),
                )
            })
            .collect();
        if choices.is_empty() {
            return Ok(());
        }
        let labels = gtk::StringList::new(&[]);
        for (view, _) in &choices {
            labels.append(&view.entry.session);
        }
        let select = gtk::DropDown::new(Some(labels), None::<gtk::Expression>);
        select.update_property(&[gtk::accessible::Property::Label(tr(
            "观看设备",
            "Viewer",
            "閲覧端末",
        ))]);
        select.set_hexpand(true);
        let identity = gtk::Label::new(None);
        identity.set_wrap(true);
        identity.set_wrap_mode(gtk::pango::WrapMode::Char);
        identity.set_xalign(0.);
        let fields = gtk::Box::new(gtk::Orientation::Vertical, 12);
        fields.append(&select);
        fields.append(&identity);
        let dialog=adw::AlertDialog::builder()
            .heading(tr("管理观看设备","Manage viewers","閲覧端末を管理"))
            .body(tr(
                "最多两台设备可同时观看。移交控制会先让原控制端退回仅查看。停止共享只断开所选设备。",
                "Up to two devices can watch. Transferring control returns the previous controller to view only. Stop sharing disconnects the selected viewer.",
                "同時に閲覧できるのは 2 台までです。操作権を移すと、元の端末は閲覧のみに戻ります。共有の停止は選択した端末にのみ適用されます。"))
            .extra_child(&fields).build();
        dialog.add_response("close", tr("关闭", "Close", "閉じる"));
        if choices.len() < host_access::LIMIT && ui.backend.registry.hosts.can_invite() {
            dialog.add_response(
                "invite",
                tr("再邀请一台", "Invite another", "別の端末を招待"),
            );
        }
        dialog.add_response("change", tr("移交控制", "Transfer control", "操作権を移す"));
        dialog.add_response("stop", tr("停止共享", "Stop sharing", "共有を停止"));
        dialog.set_response_appearance("change", adw::ResponseAppearance::Destructive);
        dialog.set_response_appearance("stop", adw::ResponseAppearance::Destructive);
        dialog.set_close_response("close");
        dialog.set_default_response(Some("close"));
        let update = {
            let weak_dialog = dialog.downgrade();
            let choices = choices.clone();
            move |select: &gtk::DropDown| {
                let Some(dialog) = weak_dialog.upgrade() else {
                    return;
                };
                let Some((view, intent)) = choices.get(select.selected() as usize) else {
                    dialog.set_response_enabled("change", false);
                    dialog.set_response_enabled("stop", false);
                    return;
                };
                let change = match intent {
                    Some(plan) if !plan.grant => tr("收回控制", "Reclaim control", "操作権を戻す"),
                    Some(plan) if plan.clipboard => tr(
                        "移交控制和剪贴板",
                        "Transfer control and clipboard",
                        "操作権とクリップボードを移す",
                    ),
                    _ => tr("移交控制", "Transfer control", "操作権を移す"),
                };
                dialog.set_response_label("change", change);
                dialog.set_response_enabled("change", intent.is_some());
                dialog.set_response_enabled("stop", true);
                let status = view.entry.snapshot.lock().status.clone();
                identity.set_text(&format!("{status}\n{}\n{}", view.id, view.fingerprint));
            }
        };
        update(&select);
        select.connect_selected_notify(update);
        let choice = dialog.choose_future(Some(&parent)).await;
        if choice == "close" {
            return Ok(());
        }
        if !self.current_account(generation) {
            return Err("the local account changed".into());
        }
        if choice == "invite" {
            return self.choose_viewer(listener).await;
        }
        let (view, selection) = choices
            .get(select.selected() as usize)
            .ok_or("the selected viewer has gone")?;
        if !ui
            .hosts
            .borrow()
            .iter()
            .any(|v| v.entry.token == view.entry.token)
        {
            return Err("the selected viewer has gone".into());
        }
        match choice.as_str() {
            "stop" => {
                view.entry.local_departure.send_replace(true);
                Ok(())
            }
            "change" => {
                let plan = selection.ok_or("the selected device was not approved for control")?;
                let pool = ui.backend.registry.hosts.clone();
                ui.backend
                    .runtime
                    .spawn(async move { pool.transfer(plan).await })
                    .await
                    .map_err(|e| format!("the desktop handoff worker ended: {e}"))?
            }
            _ => Err("unrecognized viewer action".into()),
        }
    }

    fn share_error(&self, reason: &str) {
        if let Some(parent) = self.0.parent.upgrade() {
            let dialog = adw::AlertDialog::builder()
                .heading(tr(
                    "本机屏幕共享不可用",
                    "Could not share this screen",
                    "画面を共有できません",
                ))
                .body(reason)
                .body_use_markup(false)
                .build();
            dialog.add_response("close", tr("关闭", "Close", "閉じる"));
            dialog.present(Some(&parent));
        }
    }

    fn current_account(&self, generation: Uuid) -> bool {
        self.0.generation.get() == generation
            && self.signed_in()
            && self.0.identity.borrow().is_some()
            && !self.0.backend.registry.stopped.load(Ordering::Acquire)
    }

    async fn choose_viewer(&self, listener: Arc<LanDirectPublication>) -> Result<(), String> {
        let ui = &self.0;
        let generation = ui.generation.get();
        if !self.current_account(generation) {
            return Err(tr(
                "请先登录，再共享屏幕。",
                "Sign in before sharing your screen.",
                "画面共有にはサインインしてください。",
            )
            .into());
        }
        let parent = ui.parent.upgrade().ok_or("window closed")?;
        if ui.hosts.borrow().len() >= host_access::LIMIT || !ui.backend.registry.hosts.can_invite()
        {
            return Err(tr(
                "请等待当前邀请结束或先断开一名观看者。",
                "Finish the pending invitation or disconnect a viewer first.",
                "招待が完了するまで待つか、閲覧端末を切断してください。",
            )
            .into());
        }
        let settings = ui.backend.settings.require_current()?;
        if !settings.remote_desktop.allow_screen_sharing || !settings.network.enable_mdns {
            return Err(tr(
                "请在设置中启用屏幕共享和局域网发现。",
                "Enable screen sharing and LAN discovery in Settings.",
                "設定で画面共有と LAN 検出を有効にしてください。",
            )
            .into());
        }
        let name = crate::effective_device_name(&settings);
        let routes = listener.options(&name).map_err(|e| e.to_string())?;
        let candidates = ui.backend.devices.borrow().clone();
        let service = ui.backend.service.clone();
        let mut viewers = ui
            .backend
            .runtime
            .spawn_blocking(move || service.paired_desktop_viewers(candidates))
            .await
            .map_err(|e| format!("Could not read paired devices: {e}"))?
            .map_err(|e| e.to_string())?;
        if !self.current_account(generation) {
            return Err("the local account changed".into());
        }
        viewers.retain(|peer| !ui.backend.registry.hosts.has_peer(&peer.device_id));
        if viewers.is_empty() {
            return Err(tr(
                "请先在附近设备中配对并核对验证码。",
                "Pair the nearby device and compare the codes first.",
                "まず近くの端末とペアリングし、コードを照合してください。",
            )
            .into());
        }
        let names = gtk::StringList::new(&[]);
        for peer in &viewers {
            names.append(&format!(
                "{} · {}",
                label(peer),
                peer.public_key_fingerprint
                    .chars()
                    .take(12)
                    .collect::<String>()
            ));
        }
        let devices = gtk::DropDown::new(Some(names), None::<gtk::Expression>);
        let addresses = gtk::StringList::new(&[]);
        for route in &routes {
            addresses.append(&route.address().to_string());
        }
        let local = gtk::DropDown::new(Some(addresses), None::<gtk::Expression>);
        let fields = gtk::Box::new(gtk::Orientation::Vertical, 8);
        for (title, control) in [
            (
                tr(
                    "允许请求查看的设备",
                    "Device allowed to request viewing",
                    "閲覧を要求できる端末",
                ),
                &devices,
            ),
            (
                tr(
                    "本机局域网地址",
                    "Local network address",
                    "この端末の LAN アドレス",
                ),
                &local,
            ),
        ] {
            let label = gtk::Label::new(Some(title));
            label.set_xalign(0.);
            control.update_property(&[gtk::accessible::Property::Label(title)]);
            fields.append(&label);
            fields.append(control);
        }
        let dialog=adw::AlertDialog::builder()
            .heading(tr("邀请已配对设备","Invite a paired device","ペアリングした端末を招待"))
            .body(tr(
                "仅在所选网络上开放 90 秒。让对方从远程桌面请求查看。你在本机确认后才会开始采集。",
                "The invitation lasts 90 seconds on this network. Ask the other device to request your screen. Capture starts only after you confirm here.",
                "選択したネットワークで 90 秒間待機します。相手に画面を要求してもらい、ここで承認するとキャプチャが始まります。"))
            .extra_child(&fields).build();
        dialog.add_response("cancel", tr("取消", "Cancel", "キャンセル"));
        dialog.add_response("invite", tr("等待请求", "Wait for request", "要求を待つ"));
        dialog.set_close_response("cancel");
        dialog.set_default_response(Some("cancel"));
        if dialog.choose_future(Some(&parent)).await.as_str() != "invite" {
            return Ok(());
        }
        let selected = viewers
            .get(devices.selected() as usize)
            .ok_or("select a viewer")?
            .clone();
        let route = routes
            .get(local.selected() as usize)
            .ok_or("select a LAN address")?
            .clone();
        if !self.current_account(generation) {
            return Err("the local account changed".into());
        }
        let viewer = {
            let snapshot = ui.backend.devices.borrow();
            let mut matching = snapshot.iter().filter(|candidate| {
                candidate.is_online
                    && candidate.device_id == selected.device_id
                    && candidate
                        .public_key_fingerprint
                        .eq_ignore_ascii_case(&selected.public_key_fingerprint)
                    && candidate.addresses == selected.addresses
            });
            let viewer = matching
                .next()
                .ok_or("the selected viewer or its address changed")?;
            if matching.next().is_some() {
                return Err("ambiguous viewer identity".into());
            }
            viewer.clone()
        };
        let service = ui.backend.service.clone();
        let (viewer, fp) = ui
            .backend
            .runtime
            .spawn_blocking(move || {
                service
                    .verified_desktop_viewer(&viewer)
                    .map(|fp| (viewer, fp))
            })
            .await
            .map_err(|e| format!("Could not recheck the selected device: {e}"))?
            .map_err(|e| e.to_string())?;
        listener
            .current_text(&route, &name)
            .map_err(|e| e.to_string())?;
        if !self.current_account(generation) {
            return Err("the local account changed".into());
        }
        if !ui.backend.registry.hosts.can_invite()
            || ui.backend.registry.hosts.has_peer(&viewer.device_id)
            || ui.hosts.borrow().len() >= host_access::LIMIT
        {
            return Err("the selected viewer or desktop availability changed".into());
        }
        self.begin_share(
            Invite {
                listener,
                route,
                name,
                viewer,
            },
            fp,
        );
        Ok(())
    }

    fn begin_share(&self, invite: Invite, fp: String) {
        let ui = &self.0;
        let generation = ui.generation.get();
        let peer = label(&invite.viewer);
        let id = invite.viewer.device_id.clone();
        let display = format!(
            "{} · {} · {}",
            tr("本机共享", "Sharing", "共有中"),
            peer,
            fp.chars().take(12).collect::<String>()
        );
        let (entry, commands) = Entry::new(
            &display,
            Arc::new(AtomicBool::new(false)),
            true,
            tr(
                "正在启动临时共享",
                "Starting a temporary invitation",
                "一時的な招待を開始中",
            ),
        );
        ui.hosts.borrow_mut().push(Viewer {
            entry: entry.clone(),
            id: id.clone(),
            fingerprint: fp.clone(),
        });
        if let Some(page) = ui.page.upgrade() {
            page.share_desktop.add_css_class("destructive-action");
            page.share_desktop.set_label(tr(
                "停止全部共享",
                "Stop all sharing",
                "すべての共有を停止",
            ));
        }
        let (tx, rx) = oneshot::channel();
        let task = ui.backend.runtime.spawn(ui.backend.clone().share(
            entry.clone(),
            invite,
            tx,
            commands,
        ));
        let controller = self.clone();
        glib::MainContext::default().spawn_local(async move {
            if let Ok(prompt) = rx.await
                && controller.current_account(generation)
                && !entry.closed.load(Ordering::Acquire)
            {
                controller
                    .decide(&entry, prompt, &peer, &id, &fp, generation)
                    .await;
            }
            let result = task
                .await
                .map_err(|e| format!("desktop worker stopped: {e}"))
                .and_then(|out| out);
            entry.closed.store(true, Ordering::Release);
            controller
                .0
                .hosts
                .borrow_mut()
                .retain(|v| v.entry.token != entry.token);
            if controller.0.hosts.borrow().is_empty()
                && let Some(page) = controller.0.page.upgrade()
            {
                page.share_desktop.remove_css_class("destructive-action");
                page.share_desktop.set_label(tr(
                    "共享本机屏幕",
                    "Share this screen",
                    "この画面を共有",
                ));
            }
            if let Err(reason) = result
                && controller.current_account(generation)
            {
                controller.share_error(&reason);
            }
        });
    }

    async fn decide(
        &self,
        entry: &Entry,
        mut prompt: Prompt,
        peer: &str,
        id: &str,
        fp: &str,
        generation: Uuid,
    ) {
        let Some(parent) = self.0.parent.upgrade() else {
            return;
        };
        let picker = prompt
            .display
            .take()
            .map(crate::sharing_display::Picker::new);
        let (dialog, sound) = consent_dialog(&prompt, peer, id, fp, picker.as_ref());
        let result = dialog.clone().choose_future(Some(&parent));
        tokio::pin!(result);
        loop {
            tokio::select! {
                response=&mut result=>{
                    if !self.current_account(generation) || entry.closed.load(Ordering::Acquire) || *entry.local_departure.borrow(){return;}
                    let mut decision=share_decision(&prompt, sound.as_ref(), response.as_str());
                    if decision!=Decision::Deny && !picker.is_none_or(crate::sharing_display::Picker::confirm) {
                        decision=Decision::Deny;
                    }
                    if prompt.reply.send(decision).is_err(){
                        entry.snapshot.lock().status=tr("请求已过期","Request expired","要求が期限切れになりました").into();
                    }
                    return;
                },
                _=glib::timeout_future(Duration::from_millis(120))=>{
                    if prompt.reply.is_closed()||!self.current_account(generation)||entry.closed.load(Ordering::Acquire)||*entry.local_departure.borrow(){
                        dialog.force_close();
                        return;
                    }
                }
            }
        }
    }
}

fn share_decision(prompt: &Prompt, sound: Option<&gtk::CheckButton>, choice: &str) -> Decision {
    if prompt.sound && !sound.is_some_and(gtk::CheckButton::is_active) {
        return Decision::Deny;
    }
    match (choice, prompt.sound) {
        ("view", false) => Decision::View,
        ("view", true) => Decision::ViewWithSound,
        ("control", false) if prompt.allow_input => Decision::Control,
        ("control", true) if prompt.allow_input => Decision::ControlWithSound,
        _ => Decision::Deny,
    }
}

fn consent_dialog(
    prompt: &Prompt,
    peer: &str,
    id: &str,
    fp: &str,
    picker: Option<&crate::sharing_display::Picker>,
) -> (adw::AlertDialog, Option<gtk::CheckButton>) {
    let note = tr(
        "该设备已通过身份验证。共享所选屏幕会显示其他应用和通知。",
        "This device has been verified. Sharing the selected screen also shows other apps and notifications.",
        "この端末の本人確認が完了しました。選択した画面のアプリや通知も共有されます。",
    );
    let policy = tr(
        "第二台设备先以仅查看方式连接。只有你批准过控制的设备，才能在「管理观看设备」中接收控制权。",
        "A second viewer starts in view-only mode. Only devices you approved for control can receive it later in Manage viewers.",
        "2 台目は閲覧のみで開始します。「閲覧端末を管理」で操作権を移せるのは、操作を許可した端末のみです。",
    );
    let text = format!("{note}\n{policy}\n\n{peer}\n{id}\n{fp}");
    let dialog = adw::AlertDialog::builder()
        .heading(tr(
            "允许查看本机屏幕？",
            "Share this screen?",
            "この画面を共有しますか？",
        ))
        .body(&text)
        .body_use_markup(false)
        .build();
    dialog.add_response("deny", tr("拒绝", "Decline", "拒否"));
    dialog.add_response("view", tr("仅查看", "View only", "閲覧のみ"));
    if prompt.allow_input {
        let allow = if prompt.clipboard {
            tr(
                "允许控制并共享剪贴板",
                "Allow control and clipboard",
                "操作とクリップボードを許可",
            )
        } else {
            tr(
                "允许键鼠控制",
                "Allow keyboard and mouse",
                "キーとマウスを許可",
            )
        };
        dialog.add_response("control", allow);
        dialog.set_response_appearance("control", adw::ResponseAppearance::Destructive);
    }
    let controls = gtk::Box::new(gtk::Orientation::Vertical, 10);
    if let Some(picker) = picker {
        controls.append(&picker.row);
    }
    let sound = if prompt.sound {
        // No default selection. The same explicit choice is required for
        // viewing and for controlling. Decline remains available throughout.
        let audio = gtk::CheckButton::with_label(tr(
            "同时共享系统声音（不含麦克风）",
            "Also share system audio (excludes microphone)",
            "システム音声も共有する（マイクを除く）",
        ));
        controls.append(&audio);
        dialog.set_response_enabled("view", false);
        if prompt.allow_input {
            dialog.set_response_enabled("control", false);
        }
        let weak = dialog.downgrade();
        audio.connect_toggled(move |item| {
            if let Some(dialog) = weak.upgrade() {
                dialog.set_response_enabled("view", item.is_active());
                if dialog.has_response("control") {
                    dialog.set_response_enabled("control", item.is_active());
                }
            }
        });
        Some(audio)
    } else {
        None
    };
    if picker.is_some() || sound.is_some() {
        dialog.set_extra_child(Some(&controls));
    }
    dialog.set_close_response("deny");
    dialog.set_default_response(Some("deny"));
    (dialog, sound)
}

#[cfg(test)]
pub(in crate::remote_session::lan) fn check_consent_dialog() {
    crate::sharing_display::check_picker();
    for allow_input in [false, true] {
        let (reply, _rx) = oneshot::channel();
        let prompt = Prompt {
            sound: true,
            clipboard: false,
            allow_input,
            display: None,
            reply,
        };
        let (dialog, sound) = consent_dialog(&prompt, "Guest", "paired-id", &"a".repeat(64), None);
        let sound = sound.unwrap();
        assert!(sound.is_ancestor(&dialog.extra_child().unwrap()));
        assert!(!sound.is_active() && !dialog.is_response_enabled("view"));
        assert!(share_decision(&prompt, Some(&sound), "view") == Decision::Deny);
        assert!(share_decision(&prompt, Some(&sound), "control") == Decision::Deny);
        sound.set_active(true);
        assert!(dialog.is_response_enabled("view"));
        assert!(share_decision(&prompt, Some(&sound), "view") == Decision::ViewWithSound);
        assert!(
            share_decision(&prompt, Some(&sound), "control")
                == if allow_input {
                    Decision::ControlWithSound
                } else {
                    Decision::Deny
                }
        );
        sound.set_active(false);
        assert!(!dialog.is_response_enabled("view") && dialog.is_response_enabled("deny"));
        assert!(share_decision(&prompt, Some(&sound), "view") == Decision::Deny);
    }
    for (clipboard, allow_input) in [(false, false), (false, true), (true, false), (true, true)] {
        let (reply, _rx) = oneshot::channel();
        let prompt = Prompt {
            sound: false,
            clipboard,
            allow_input,
            display: None,
            reply,
        };
        let fp = "d".repeat(64);
        let (dialog, sound) = consent_dialog(&prompt, "<b>Guest</b>", "paired-id", &fp, None);
        assert!(sound.is_none() && dialog.extra_child().is_none());
        assert!(!dialog.is_body_use_markup());
        assert!(dialog.body().contains("<b>Guest</b>"));
        assert!(dialog.body().contains(fp.as_str()));
        assert!(dialog.body().contains("paired-id"));
        assert_eq!(dialog.default_response().as_deref(), Some("deny"));
        assert_eq!(dialog.close_response().as_str(), "deny");
        assert!(dialog.has_response("deny") && dialog.has_response("view"));
        assert_eq!(dialog.has_response("control"), allow_input);
        if allow_input {
            assert_eq!(
                dialog.response_appearance("control"),
                adw::ResponseAppearance::Destructive
            );
        }
    }
}
