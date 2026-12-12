use super::super::sharing::{Decision, Invite, Prompt};
use super::*;
use skybridge_core::p2p::LanDirectPublication;

impl Controller {
    pub(crate) fn bind_sharing(&self, listener: Option<Arc<LanDirectPublication>>) {
        let (Some(page), Some(listener)) = (self.0.page.upgrade(), listener) else {
            return;
        };
        let controller = self.clone();
        page.share_desktop.connect_clicked(move |_| {
            if let Some(active) = controller.0.host.borrow().as_ref() {
                active.local_departure.send_replace(true);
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
            let active = ui.host.borrow().is_some();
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
        let viewers = ui
            .backend
            .runtime
            .spawn_blocking(move || service.paired_desktop_viewers(candidates))
            .await
            .map_err(|e| format!("Could not read paired devices: {e}"))?
            .map_err(|e| e.to_string())?;
        if !self.current_account(generation) {
            return Err("the local account changed".into());
        }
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
        ui.host.replace(Some(entry.clone()));
        if let Some(page) = ui.page.upgrade() {
            page.share_desktop.add_css_class("destructive-action");
            page.share_desktop
                .set_label(tr("停止共享", "Stop sharing", "共有を停止"));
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
            if controller
                .0
                .host
                .borrow()
                .as_ref()
                .is_none_or(|e| e.token != entry.token)
            {
                return;
            }
            controller.0.host.take();
            if let Some(page) = controller.0.page.upgrade() {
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
        prompt: Prompt,
        peer: &str,
        id: &str,
        fp: &str,
        generation: Uuid,
    ) {
        let Some(parent) = self.0.parent.upgrade() else {
            return;
        };
        let dialog = consent_dialog(&prompt, peer, id, fp);
        let result = dialog.clone().choose_future(Some(&parent));
        tokio::pin!(result);
        loop {
            tokio::select! {
                response=&mut result=>{
                    if !self.current_account(generation) || entry.closed.load(Ordering::Acquire) || *entry.local_departure.borrow(){return;}
                    let decision=match response.as_str(){
                        "view"=>Decision::View,
                        "control" if prompt.allow_input=>Decision::Control,
                        _=>Decision::Deny,
                    };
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

fn consent_dialog(prompt: &Prompt, peer: &str, id: &str, fp: &str) -> adw::AlertDialog {
    let note = tr(
        "该设备已通过身份验证。共享主屏幕会显示其他应用和通知。",
        "This device has been verified. Sharing the primary screen also shows other apps and notifications.",
        "この端末の本人確認が完了しました。メイン画面のアプリや通知も共有されます。",
    );
    let text = format!("{note}\n\n{peer}\n{id}\n{fp}");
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
    dialog.set_close_response("deny");
    dialog.set_default_response(Some("deny"));
    dialog
}

#[cfg(test)]
pub(in crate::remote_session::lan) fn check_consent_dialog() {
    for (clipboard, allow_input) in [(false, false), (false, true), (true, false), (true, true)] {
        let (reply, _rx) = oneshot::channel();
        let prompt = Prompt {
            clipboard,
            allow_input,
            reply,
        };
        let fp = "d".repeat(64);
        let dialog = consent_dialog(&prompt, "<b>Guest</b>", "paired-id", &fp);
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
