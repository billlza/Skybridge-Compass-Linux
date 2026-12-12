use gtk4::{glib, prelude::*};
use skybridge_core::webrtc::{
    ProtocolIdentityBinding, SignalingControlClient, SignalingControlError,
};
use skybridge_core::{
    account_devices::{AccountDeviceList, AccountDeviceRecord, AccountDeviceTarget},
    auth::AuthSession,
};
use skybridge_ui::pages::account_devices::{AccountDevicesPanel, text};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, Instant},
};

pub(crate) struct Request {
    #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
    pub playback: Option<skybridge_core::media::playback::Observation>,
    pub client: SignalingControlClient,
    pub binding: ProtocolIdentityBinding,
    pub subject: String,
    pub metadata: serde_json::Value,
}
impl Request {
    async fn list(&self) -> Result<AccountDeviceList, SignalingControlError> {
        let result = self.client.list_account_devices(&self.binding).await;
        #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
        if let Some(observer) = &self.playback {
            observer.listed(&result);
        }
        result
    }
}

type Prepare = Box<dyn Fn(&AuthSession) -> Result<Request, String>>;

pub(crate) struct Controller {
    panels: Vec<Rc<AccountDevicesPanel>>,
    runtime: std::sync::Arc<tokio::runtime::Runtime>,
    prepare: Prepare,
    session: RefCell<Option<AuthSession>>,
    scope: RefCell<Option<String>>,
    generation: Cell<u64>,
    snapshot: RefCell<Option<AccountDeviceList>>,
    snapshot_at: Cell<Option<Instant>>,
    next: Cell<Instant>,
    busy: Cell<bool>,
    revoked: Cell<bool>,
    failures: Cell<u32>,
    attempts: Cell<u32>,
    blocked: Cell<bool>,
    registered: Cell<bool>,
    identity: RefCell<Option<AccountDeviceTarget>>,
    task: RefCell<Option<tokio::task::AbortHandle>>,
    timer: RefCell<Option<glib::SourceId>>,
    status: RefCell<String>,
}
impl Controller {
    pub(crate) fn new(
        panels: Vec<Rc<AccountDevicesPanel>>,
        runtime: std::sync::Arc<tokio::runtime::Runtime>,
        prepare: Prepare,
    ) -> Rc<Self> {
        let this = Rc::new(Self {
            panels,
            runtime,
            prepare,
            session: RefCell::new(None),
            scope: RefCell::new(None),
            generation: Cell::new(0),
            snapshot: RefCell::new(None),
            snapshot_at: Cell::new(None),
            next: Cell::new(Instant::now()),
            busy: Cell::new(false),
            revoked: Cell::new(false),
            failures: Cell::new(0),
            attempts: Cell::new(0),
            blocked: Cell::new(false),
            registered: Cell::new(false),
            identity: RefCell::new(None),
            task: RefCell::new(None),
            timer: RefCell::new(None),
            status: RefCell::new(String::new()),
        });
        for panel in &this.panels {
            let weak = Rc::downgrade(&this);
            panel.refresh.connect_clicked(move |_| {
                if let Some(this) = weak.upgrade() {
                    this.blocked.set(false);
                    this.attempts.set(0);
                    this.next.set(Instant::now());
                    this.refresh();
                }
            });
            let weak = Rc::downgrade(&this);
            panel.connect_remove(move |row, generation| {
                if let Some(this) = weak.upgrade() {
                    this.remove(row, generation);
                }
            });
        }
        let weak = Rc::downgrade(&this);
        *this.timer.borrow_mut() = Some(glib::timeout_add_seconds_local(1, move || {
            let Some(this) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            this.expire();
            if Instant::now() >= this.next.get() {
                this.refresh();
            }
            glib::ControlFlow::Continue
        }));
        this
    }
    pub(crate) fn set_session(self: &Rc<Self>, session: Option<AuthSession>) {
        let scope = session
            .as_ref()
            .map(|session| {
                skybridge_core::account_devices::account_request_tenant(session)
                    .map(|tenant| format!("{tenant}/{}", session.user.user_id))
            })
            .transpose();
        let scope = match scope {
            Ok(value) => value,
            Err(_) => {
                self.reset();
                *self.session.borrow_mut() = None;
                *self.scope.borrow_mut() = None;
                *self.status.borrow_mut() = text(
                    "账号身份无法验证",
                    "Account identity is unavailable",
                    "アカウントの本人確認ができません",
                )
                .into();
                self.render();
                return;
            }
        };
        if *self.scope.borrow() != scope {
            self.reset();
            *self.scope.borrow_mut() = scope;
        }
        *self.session.borrow_mut() = session;
        self.next.set(Instant::now());
        *self.status.borrow_mut() = text(
            "正在同步账号设备…",
            "Syncing account devices…",
            "デバイスを同期中…",
        )
        .into();
        if self.session.borrow().is_none() {
            *self.status.borrow_mut() = text(
                "请先登录",
                "Sign in to manage devices",
                "ログインしてデバイスを管理",
            )
            .into();
        }
        self.render();
        self.refresh();
    }
    fn reset(&self) {
        self.generation.set(self.generation.get().wrapping_add(1));
        if let Some(task) = self.task.borrow_mut().take() {
            task.abort();
        }
        self.busy.set(false);
        self.revoked.set(false);
        self.failures.set(0);
        self.attempts.set(0);
        self.blocked.set(false);
        self.registered.set(false);
        *self.snapshot.borrow_mut() = None;
        *self.identity.borrow_mut() = None;
        self.snapshot_at.set(None);
    }
    fn render(&self) {
        for panel in &self.panels {
            panel.render(
                self.snapshot.borrow().as_ref(),
                &self.status.borrow(),
                self.generation.get(),
                self.busy.get(),
                self.session.borrow().is_some() && !self.revoked.get(),
            );
        }
    }
    fn expire(&self) {
        if self
            .snapshot_at
            .get()
            .is_some_and(|time| time.elapsed() >= Duration::from_secs(90))
        {
            // Expiry invalidates presence evidence; it does not prove every device offline.
            self.snapshot.borrow_mut().take();
            self.snapshot_at.set(None);
            *self.status.borrow_mut() = text(
                "列表已过期，在线状态需重新确认。",
                "List expired; online state needs refreshing.",
                "情報が古いためオンライン状態を再確認してください。",
            )
            .into();
            self.render();
        }
    }
    fn refresh(self: &Rc<Self>) {
        if self.busy.get() || self.revoked.get() {
            return;
        }
        let Some(session) = self.session.borrow().clone() else {
            return;
        };
        let request = match (self.prepare)(&session) {
            Ok(value) => value,
            Err(_) => {
                *self.status.borrow_mut() = text(
                    "账号设备请求无法准备，请检查账号与本机身份。",
                    "Account request could not be prepared; check the account and local identity.",
                    "アカウントとローカルの本人確認情報を確認してください。",
                )
                .into();
                self.next.set(Instant::now() + Duration::from_secs(30));
                self.render();
                return;
            }
        };
        let identity = request.binding.account_target();
        if self.identity.borrow().as_ref() != Some(&identity) {
            *self.identity.borrow_mut() = Some(identity);
            self.attempts.set(0);
            self.blocked.set(false);
            self.registered.set(false);
        }
        let allow_register =
            !self.blocked.get() && self.attempts.get() < 3 && !self.registered.get();
        let generation = self.generation.get();
        self.busy.set(true);
        self.render();
        let task = self
            .runtime
            .spawn(async move { refresh_request(request, allow_register).await });
        *self.task.borrow_mut() = Some(task.abort_handle());
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let outcome=task.await;
            let Some(this)=weak.upgrade().filter(|this| this.generation.get()==generation) else { return; };
            this.task.borrow_mut().take(); this.busy.set(false);
            match outcome {
                Ok(outcome)=> {
                    if outcome.attempted { this.attempts.set(this.attempts.get()+1); }
                    if outcome.confirmed { this.registered.set(true); }
                    if outcome.blocked { this.blocked.set(true); }
                    match outcome.result {
                        Ok(snapshot)=> {
                            let active=snapshot.devices.iter().any(|row| row.is_caller && row.status=="active");
                            *this.status.borrow_mut()=if active {
                                format!("{} · {} / {}",text("账号设备已同步", "Account devices synchronized", "同期しました"),snapshot.devices.iter().filter(|row|row.online).count(),snapshot.devices.len())
                            } else { text("本机尚未完成账号登记，不能管理账号设备。", "This device is not active in the account; device management is unavailable.", "このデバイスはアカウントに登録されていません。").into() };
                            *this.snapshot.borrow_mut()=Some(snapshot); this.snapshot_at.set(Some(Instant::now())); this.failures.set(0); this.next.set(Instant::now()+Duration::from_secs(30));
                        }
                        Err(error)=>this.failed(&error),
                    }
                }
                Err(error)=> { tracing::warn!(error_class=if error.is_cancelled(){"cancelled"}else{"task_failed"},"Account device refresh unconfirmed"); this.failed("account_task_failed"); }
            }
            this.render();
        });
    }
    fn failed(&self, error: &str) {
        tracing::warn!(cause = error, "Account device request unconfirmed");
        self.failures.set((self.failures.get() + 1).min(5));
        self.next.set(
            Instant::now() + Duration::from_secs((30u64 << (self.failures.get() - 1)).min(300)),
        );
        *self.status.borrow_mut()=text("设备同步失败，保留最近列表；在线状态需重新确认。", "Device synchronization failed. The last list is retained; online state needs refreshing.", "同期に失敗しました。最後の一覧を保持しています。").into();
    }
    fn remove(self: &Rc<Self>, row: AccountDeviceRecord, generation: u64) {
        if self.busy.get() || generation != self.generation.get() || self.revoked.get() {
            return;
        }
        let selected = self.snapshot.borrow().as_ref().and_then(|snapshot| {
            if snapshot
                .devices
                .iter()
                .any(|row| row.is_caller && row.status == "active")
            {
                snapshot
                    .devices
                    .iter()
                    .find(|current| {
                        AccountDeviceTarget::from(*current) == AccountDeviceTarget::from(&row)
                    })
                    .cloned()
            } else {
                None
            }
        });
        let Some(row) = selected else {
            self.removal_failed();
            return;
        };
        let Some(session) = self.session.borrow().clone() else {
            return;
        };
        let request = match (self.prepare)(&session) {
            Ok(value) => value,
            Err(_) => {
                self.removal_failed();
                return;
            }
        };
        let target = AccountDeviceTarget::from(&row);
        let removed_caller = target == request.binding.account_target();
        self.busy.set(true);
        self.render();
        let task = self.runtime.spawn(async move {
            let result = request
                .client
                .remove_account_device(&request.binding, &target)
                .await;
            #[cfg(all(target_os = "linux", feature = "audio", feature = "webrtc"))]
            if result.is_ok()
                && let Some(observer) = &request.playback
            {
                observer.removed(&target);
            }
            result
        });
        *self.task.borrow_mut() = Some(task.abort_handle());
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let result = task.await;
            let Some(this) = weak
                .upgrade()
                .filter(|this| this.generation.get() == generation)
            else {
                return;
            };
            this.task.borrow_mut().take();
            this.busy.set(false);
            match result {
                Ok(Ok(())) => {
                    if removed_caller {
                        this.revoked.set(true);
                        this.snapshot_at.set(None);
                        *this.snapshot.borrow_mut() = None;
                        *this.status.borrow_mut() = text(
                            "本机已从账号移除，账号设备同步已停止。",
                            "This device was removed. Account device synchronization has stopped.",
                            "このデバイスは削除されました。同期を停止しました。",
                        )
                        .into();
                    } else {
                        if let Some(snapshot) = this.snapshot.borrow_mut().as_mut() {
                            snapshot.devices.retain(|device| {
                                AccountDeviceTarget::from(device) != AccountDeviceTarget::from(&row)
                            });
                        }
                        *this.status.borrow_mut() = text(
                            "设备已从账号移除。",
                            "Device removed from account.",
                            "アカウントからデバイスを削除しました。",
                        )
                        .into();
                        this.next.set(Instant::now());
                    }
                }
                Ok(Err(error)) => {
                    tracing::warn!(cause=%error,"Account device removal unconfirmed");
                    this.removal_failed();
                }
                Err(error) => {
                    tracing::warn!(
                        error_class = if error.is_cancelled() {
                            "cancelled"
                        } else {
                            "task_failed"
                        },
                        "Account device removal task unconfirmed"
                    );
                    this.removal_failed();
                }
            }
            this.render();
        });
    }
    fn removal_failed(&self) {
        *self.status.borrow_mut() = text(
            "移除未获确认。请刷新并检查设备状态后重试。",
            "Removal was not confirmed. Refresh and check the device before retrying.",
            "削除を確認できませんでした。更新して状態を確認してください。",
        )
        .into();
        self.render();
    }
}
impl Drop for Controller {
    fn drop(&mut self) {
        if let Some(task) = self.task.get_mut().take() {
            task.abort();
        }
        if let Some(timer) = self.timer.get_mut().take() {
            timer.remove();
        }
    }
}
struct RefreshOutcome {
    result: Result<AccountDeviceList, String>,
    attempted: bool,
    confirmed: bool,
    blocked: bool,
}
async fn refresh_request(request: Request, allow_register: bool) -> RefreshOutcome {
    let mut outcome = RefreshOutcome {
        result: Err("not_started".into()),
        attempted: false,
        confirmed: false,
        blocked: false,
    };
    outcome.result = async {
        let heartbeat = request
            .client
            .publish_account_presence(&request.binding, request.metadata.clone())
            .await;
        let first = request.list().await;
        let needs_register = match &first {
            Ok(snapshot) => {
                !snapshot.truncated
                    && !snapshot.devices.iter().any(|row| {
                        row.device_id == request.binding.account_target().device_id
                            && !row.is_caller
                    })
                    && (snapshot
                        .devices
                        .iter()
                        .find(|row| row.is_caller)
                        .is_none_or(|row| row.status == "pending"))
            }
            Err(SignalingControlError::ServerRejected {
                class: "device_not_registered" | "device_not_active",
                ..
            }) => true,
            Err(_) => false,
        };
        if needs_register && allow_register {
            outcome.attempted = true;
            let name = request.metadata["deviceName"].as_str().ok_or(
                SignalingControlError::MalformedResponse {
                    class: "missing_device_name",
                },
            )?;
            if let Err(error) = request
                .client
                .register_account_device(&request.binding, name, &request.subject)
                .await
            {
                outcome.blocked = !matches!(
                    error,
                    SignalingControlError::RequestTimedOut
                        | SignalingControlError::ConnectTimedOut
                        | SignalingControlError::TransportFailed { .. }
                ) && !matches!(
                    error,
                    SignalingControlError::ServerRejected {
                        status: 429 | 500..=599,
                        ..
                    }
                );
                return Err(error);
            }
            outcome.confirmed = true;
            request
                .client
                .publish_account_presence(&request.binding, request.metadata.clone())
                .await?;
            request.list().await
        } else {
            // Strict presence admission may reject a missing caller before registration.
            // A readable roster alone must not hide any remaining heartbeat failure.
            heartbeat?;
            first
        }
    }
    .await
    .map_err(|error: SignalingControlError| error.to_string());
    outcome
}
