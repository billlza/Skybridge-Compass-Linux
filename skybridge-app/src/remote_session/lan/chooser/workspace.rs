use super::*;

pub(super) const LIMIT: usize = 2;

pub(super) struct Host {
    pub(super) entry: Arc<Entry>,
    id: String,
    signer: String,
}

impl Host {
    fn live(&self) -> bool {
        !self.entry.closed.load(Ordering::Acquire) && !*self.entry.local_departure.borrow()
    }
}

#[derive(Default)]
pub(super) struct Workspace {
    hosts: Vec<Host>,
    focused: Option<Uuid>,
}

impl Workspace {
    pub(super) fn empty(&self) -> bool {
        self.hosts.is_empty()
    }
    pub(super) fn has_capacity(&self) -> bool {
        self.hosts.len() < LIMIT
    }
    pub(super) fn selected(&self) -> Option<Arc<Entry>> {
        self.focused.and_then(|id| self.get(id))
    }
    pub(super) fn get(&self, id: Uuid) -> Option<Arc<Entry>> {
        self.hosts
            .iter()
            .find(|h| h.entry.token == id && h.live())
            .map(|h| h.entry.clone())
    }
    pub(super) fn fallback(&self) -> Option<Uuid> {
        if self.focused.is_some() {
            return None;
        }
        self.hosts.iter().find(|h| h.live()).map(|h| h.entry.token)
    }

    // Discovery is only a hint for finding an existing session. An address or
    // display name must never select a different enrollment.
    pub(super) fn check(&self, device: &DiscoveredDevice) -> Result<Option<Uuid>, String> {
        for host in &self.hosts {
            let same_id = host.id.eq_ignore_ascii_case(&device.device_id);
            let signer = !host.signer.is_empty()
                && host
                    .signer
                    .eq_ignore_ascii_case(&device.public_key_fingerprint);
            if same_id || signer {
                if same_id && signer && host.live() {
                    return Ok(Some(host.entry.token));
                }
                return Err(tr(
                    "设备身份已变化，请重新选择",
                    "Device identity changed. Choose again.",
                    "端末情報が変わりました。選び直してください。",
                )
                .into());
            }
        }
        if !self.has_capacity() {
            return Err(tr(
                "最多连接两台主机，请先断开一台",
                "Disconnect a desktop before adding a third host.",
                "接続は 2 台までです。1 台を切断してください。",
            )
            .into());
        }
        Ok(None)
    }

    pub(super) fn reserve(
        &mut self,
        device: &DiscoveredDevice,
        entry: Arc<Entry>,
    ) -> Result<(), String> {
        if self.check(device)?.is_some() || self.focused.is_some() {
            return Err("finish switching desktops before adding a host".into());
        }
        self.focused = Some(entry.token);
        self.hosts.insert(
            0,
            Host {
                entry,
                id: device.device_id.clone(),
                signer: device.public_key_fingerprint.clone(),
            },
        );
        Ok(())
    }

    pub(super) fn change(&mut self, token: Uuid, foreground: bool) -> Result<(), String> {
        let index = self
            .hosts
            .iter()
            .position(|h| h.entry.token == token && h.live())
            .ok_or("the selected desktop is no longer connected")?;
        if foreground && self.focused.is_none() {
            self.focused = Some(token);
            self.hosts.swap(0, index);
        } else if !foreground && self.focused == Some(token) {
            self.focused = None;
        } else {
            return Err("desktop selection changed while switching".into());
        }
        Ok(())
    }

    pub(super) fn retire(&mut self, token: Uuid) -> bool {
        let Some(index) = self.hosts.iter().position(|h| h.entry.token == token) else {
            return false;
        };
        self.hosts.remove(index);
        if self.focused == Some(token) {
            self.focused = None;
        }
        true
    }

    pub(super) fn stop(&self) {
        for host in &self.hosts {
            host.entry.closed.store(true, Ordering::Release);
            host.entry.local_departure.send_replace(true);
        }
    }

    pub(super) fn rows(&self) -> Vec<(Uuid, String, bool)> {
        self.hosts
            .iter()
            .filter(|h| h.live())
            .map(|h| {
                (
                    h.entry.token,
                    h.entry.session.clone(),
                    self.focused == Some(h.entry.token),
                )
            })
            .collect()
    }
}

impl Controller {
    pub(super) async fn focus(&self, next: Option<Uuid>, generation: Uuid) -> Result<(), String> {
        let ui = &self.0;
        if next.is_some_and(|id| ui.active.borrow().get(id).is_none()) {
            return Err("the selected desktop ended".into());
        }
        let old = ui.active.borrow().selected();
        if let Some(old) = old {
            if Some(old.token) == next {
                return Ok(());
            }
            if !old.snapshot.lock().viewing {
                return Err(tr(
                    "请等待当前连接就绪",
                    "Wait for the current desktop to connect.",
                    "現在の接続が完了するまでお待ちください。",
                )
                .into());
            }
            self.set_host_focus(&old, false, generation).await?;
            if let Some(page) = ui.page.upgrade() {
                page.clear_preview(&old.session);
            }
        }
        if let Some(id) = next {
            let entry = ui
                .active
                .borrow()
                .get(id)
                .ok_or("the selected desktop ended")?;
            self.set_host_focus(&entry, true, generation).await?;
        }
        Ok(())
    }

    async fn set_host_focus(
        &self,
        entry: &Arc<Entry>,
        foreground: bool,
        generation: Uuid,
    ) -> Result<(), String> {
        let ui = &self.0;
        self.require_owner(generation)?;
        let (reply, applied) = oneshot::channel();
        entry.send(Command::Focus { foreground, reply })?;
        let result = ui
            .backend
            .runtime
            .spawn(async move {
                tokio::time::timeout(Duration::from_secs(32), applied)
                    .await
                    .map_err(|_| "desktop focus acknowledgement timed out".to_string())?
                    .map_err(|_| "desktop ended before the focus change completed".to_string())?
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|v| v)
            .and_then(|()| self.require_owner(generation))
            .and_then(|()| ui.active.borrow_mut().change(entry.token, foreground));
        if result.is_err() {
            // Never let a late operation change which host may receive input.
            entry.local_departure.send_replace(true);
        }
        result
    }

    pub(super) fn require_owner(&self, generation: Uuid) -> Result<(), String> {
        if self.0.generation.get() != generation
            || !self.signed_in()
            || self.0.identity.borrow().is_none()
            || self.0.backend.registry.stopped.load(Ordering::Acquire)
        {
            return Err(tr(
                "账号已改变，请重新选择。",
                "Account changed. Select a device again.",
                "アカウントが変わりました。端末を選び直してください。",
            )
            .into());
        }
        Ok(())
    }

    pub(super) fn request_focus(&self, id: Uuid) {
        if self.0.choosing.replace(true) {
            return;
        }
        let generation = self.0.generation.get();
        let controller = self.clone();
        glib::MainContext::default().spawn_local(async move {
            let result = controller.focus(Some(id), generation).await;
            controller.0.choosing.set(false);
            if let Err(error) = result
                && controller.0.generation.get() == generation
            {
                controller.error(&error);
            }
        });
    }

    pub(super) fn install_hosts(&self, page: &RemotePage) {
        let bar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        bar.set_homogeneous(true);
        bar.set_visible(false);
        page.session_controls.append(&bar);
        let weak = Rc::downgrade(&self.0);
        let mut previous = Vec::new();
        glib::timeout_add_local(Duration::from_millis(150), move || {
            let Some(ui) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if ui.backend.registry.stopped.load(Ordering::Acquire) || ui.page.upgrade().is_none() {
                return glib::ControlFlow::Break;
            }
            let controller = Controller(ui.clone());
            let next = ui.active.borrow().rows();
            let busy = ui.choosing.get();
            if !busy
                && let Some(id) = ui.active.borrow().fallback()
                && controller.signed_in()
                && ui.identity.borrow().is_some()
            {
                controller.request_focus(id);
            }
            bar.set_sensitive(!ui.choosing.get());
            if previous != next {
                previous = next;
                while let Some(child) = bar.first_child() {
                    bar.remove(&child);
                }
                bar.set_visible(!previous.is_empty());
                for (id, description, focused) in &previous {
                    let token = *id;
                    let row = gtk::Box::new(gtk::Orientation::Horizontal, 4);
                    let switch = gtk::Button::new();
                    switch.set_hexpand(true);
                    let name = gtk::Label::new(Some(description));
                    name.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
                    name.set_width_chars(8);
                    switch.set_child(Some(&name));
                    switch.set_tooltip_text(Some(description));
                    if *focused {
                        switch.add_css_class("suggested-action");
                    }
                    switch.set_sensitive(!focused);
                    let choose = weak.clone();
                    switch.connect_clicked(move |_| {
                        if let Some(ui) = choose.upgrade()
                            && ui.active.borrow().get(token).is_some()
                        {
                            Controller(ui).request_focus(token);
                        }
                    });
                    let close = gtk::Button::from_icon_name("window-close-symbolic");
                    close.set_tooltip_text(Some(tr(
                        "断开此主机",
                        "Disconnect this host",
                        "このホストを切断",
                    )));
                    let end = weak.clone();
                    close.connect_clicked(move |_| {
                        if let Some(ui) = end.upgrade()
                            && !ui.choosing.get()
                            && let Some(entry) = ui.active.borrow().get(token)
                        {
                            entry.local_departure.send_replace(true);
                        }
                    });
                    row.append(&switch);
                    row.append(&close);
                    bar.append(&row);
                }
            }
            glib::ControlFlow::Continue
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skybridge_core::discovery::Platform;
    fn candidate(n: u8) -> DiscoveredDevice {
        DiscoveredDevice::new(
            format!("device{n}"),
            "Study".into(),
            format!("{n:02x}").repeat(32),
            Platform::Windows,
        )
    }
    fn host(name: &str) -> Arc<Entry> {
        Entry::new(name, Arc::new(AtomicBool::new(false)), true, "test").0
    }

    #[test]
    fn two_hosts_are_reserved_before_connection_and_stale_selections_cannot_replace_them() {
        let first = host("first");
        let second = host("second");
        let mut workspace = Workspace::default();
        workspace.reserve(&candidate(1), first.clone()).unwrap();
        assert!(workspace.reserve(&candidate(2), second.clone()).is_err());
        workspace.change(first.token, false).unwrap();
        workspace.reserve(&candidate(2), second.clone()).unwrap();
        assert_eq!(workspace.check(&candidate(1)).unwrap(), Some(first.token));
        assert!(workspace.check(&candidate(3)).is_err());
        let mut changed = candidate(1);
        changed.public_key_fingerprint = "ff".repeat(32);
        assert!(workspace.check(&changed).is_err());
        assert!(workspace.change(first.token, true).is_err());
        assert_eq!(workspace.selected().unwrap().token, second.token);
        assert!(workspace.retire(first.token));
        assert!(!workspace.retire(first.token));
        assert!(workspace.change(first.token, true).is_err());
        assert_eq!(workspace.selected().unwrap().token, second.token);
        workspace.change(second.token, false).unwrap();
        let fresh = host("replacement");
        workspace.reserve(&candidate(1), fresh.clone()).unwrap();
        assert!(workspace.retire(fresh.token));
        assert_eq!(workspace.fallback(), Some(second.token));
        workspace.change(second.token, true).unwrap();
        workspace.stop();
        assert!(workspace.selected().is_none());
        assert!(*second.local_departure.borrow());
    }
}
