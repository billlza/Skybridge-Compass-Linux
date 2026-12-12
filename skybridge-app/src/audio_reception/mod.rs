//! Nearby playback uses a non-modal output chooser. A separate modal
//! permission sheet is required for every live stream, including reconnects.
use gtk4::{self as gtk, glib, prelude::*};
use skybridge_core::media::playback::{ControlError, Endpoint, Mode, PlaybackHost, Prompt, Status};
use skybridge_ui::{desktop::landmark, utils::localized_text as tr};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
    time::Duration,
};
use tokio::runtime::Runtime;

fn line(value: &str) -> gtk::Label {
    gtk::Label::builder()
        .label(value)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .xalign(0.)
        .max_width_chars(52)
        .build()
}

fn stack() -> gtk::Box {
    gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(18)
        .margin_bottom(18)
        .margin_start(20)
        .margin_end(20)
        .build()
}
fn title() -> &'static str {
    tr("音频接收", "Audio reception", "オーディオ受信")
}

pub(super) fn install(
    parent: &gtk::Window,
    button: &gtk::Button,
    runtime: Arc<Runtime>,
) -> PlaybackHost {
    let (host, mut prompts) = PlaybackHost::new();
    let root = parent.downgrade();
    let window = Rc::new(glib::WeakRef::<gtk::Window>::new());
    let controls = window.clone();
    let active = host.clone();
    button.set_visible(true);
    button.connect_clicked(move |_| {
        if let Some(panel) = controls.upgrade() {
            panel.present();
        } else if let Some(parent) = root.upgrade() {
            let panel = Panel::open(&parent, active.clone(), runtime.clone());
            controls.set(Some(&panel));
        }
    });
    let parent = parent.downgrade();
    glib::MainContext::default().spawn_local(async move {
        while let Some(prompt) = prompts.recv().await {
            let Some(root) = parent.upgrade() else { break };
            if prompt.current() {
                approval(window.upgrade().as_ref().unwrap_or(&root), prompt);
            }
        }
    });
    host
}

fn detail(mode: Mode) -> &'static str {
    match mode {
        Mode::System => tr(
            "系统 PCM。其他应用的声音可能混入。采样率或声道顺序不匹配时停止播放。",
            "System PCM. Other apps may be mixed in. Playback stops on a rate or channel mismatch.",
            "システム PCM。他の音もミックスされます。レートやチャンネル順が異なる場合は停止します。",
        ),
        Mode::Direct => tr(
            "独占 PCM 和 WAVE，安装对应解码器后还可接收 FLAC 和 ALAC。开启文件传输后，需逐次批准临时播放。设备忙或不支持原格式时停止。",
            "Exclusive PCM and WAVE, plus FLAC and ALAC with the respective decoders. Enable file transfers and approve each file. A busy device or format mismatch stops playback.",
            "排他 PCM と WAVE に対応し、デコーダーがある場合は FLAC と ALAC も受信できます。ファイル転送を有効にして毎回承認します。デバイスが使用中か形式が非対応なら停止します。",
        ),
    }
}

fn approval(parent: &gtk::Window, prompt: Prompt) {
    let window = gtk::Window::builder()
        .title(tr(
            "允许本次播放？",
            "Allow this playback?",
            "今回の再生を許可しますか？",
        ))
        .transient_for(parent)
        .destroy_with_parent(true)
        .modal(true)
        .default_width(460)
        .build();
    let body = stack();
    let sender = prompt.sender();
    let identity = line(&format!(
        "{}\n{} · {}",
        sender.device_id, sender.protocol_signing_algorithm, sender.protocol_public_key_fingerprint
    ));
    identity.set_selectable(true);
    let output = line(&format!(
        "{}\n{}",
        prompt.endpoint().label(),
        prompt.description()
    ));
    output.add_css_class("heading");
    body.append(&identity);
    body.append(&output);
    if prompt.original_file().is_some() {
        body.append(&line(tr(
            "仅允许接收这一份原始音频。校验后临时播放，不保存到下载目录。",
            "Receive this audio file for one verified playback. It will not be saved to Downloads.",
            "この音声ファイルのみを検証して一度再生します。ダウンロードには保存しません。",
        )));
    }
    body.append(&line(detail(prompt.endpoint().mode())));
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    row.set_homogeneous(true);
    let decline = gtk::Button::with_label(tr("拒绝", "Decline", "拒否"));
    let allow = gtk::Button::with_label(tr("仅允许这次", "Allow once", "今回のみ許可"));
    landmark(&decline, "audio-decline");
    landmark(&allow, "audio-allow");
    row.append(&decline);
    row.append(&allow);
    body.append(&row);
    window.set_child(Some(&body));
    window.set_default_widget(Some(&decline));
    let prompt = Rc::new(RefCell::new(Some(prompt)));
    for (button, accepted) in [(decline.clone(), false), (allow, true)] {
        let pending = prompt.clone();
        let sheet = window.downgrade();
        button.connect_clicked(move |_| {
            if let Some(decision) = pending.borrow_mut().take()
                && !decision.decide(accepted)
            {
                tracing::info!("Discarded late audio approval");
            }
            if let Some(dialog) = sheet.upgrade() {
                dialog.close();
            }
        });
    }
    let window_ref = window.downgrade();
    glib::timeout_add_local(Duration::from_millis(200), move || {
        if let Some(window) = window_ref.upgrade()
            && window.is_visible()
        {
            if prompt.borrow().as_ref().is_some_and(Prompt::current) {
                return glib::ControlFlow::Continue;
            }
            window.close();
        }
        if let Some(pending) = prompt.borrow_mut().take()
            && pending.current()
        {
            pending.decide(false);
        }
        glib::ControlFlow::Break
    });
    window.present();
    decline.grab_focus();
}

fn status(value: Status) -> &'static str {
    match value {
        Status::Disabled => tr(
            "选择输出设备并启用接收。",
            "Choose an output and enable reception.",
            "出力先を選び、受信を有効にしてください。",
        ),
        Status::Waiting => tr(
            "等待已配对设备。每次播放都需批准。",
            "Waiting for a paired device. Approve each request separately.",
            "ペアリング済みの端末を待っています。再生ごとに許可が必要です。",
        ),
        Status::Checking => tr(
            "正在核验账号设备…",
            "Verifying account devices…",
            "アカウントのデバイスを確認中…",
        ),
        Status::Approval => tr(
            "等待本次播放授权。",
            "Waiting for playback approval.",
            "再生の許可を待っています。",
        ),
        Status::Preparing => tr(
            "正在准备输出和缓冲音频…",
            "Preparing output and buffering audio…",
            "出力の準備とバッファリング中…",
        ),
        Status::Playing => tr(
            "正在播放设备音频",
            "Playing device audio",
            "デバイスの音声を再生中",
        ),
        Status::RenewalPending => tr(
            "暂时无法核验账号。授权到期时将停止播放。",
            "Verification unavailable. Playback will stop when the current grant expires.",
            "現在確認できません。許可の期限が切れると停止します。",
        ),
        Status::Completed => tr(
            "已校验音频，播放完成。",
            "Audio verified and playback finished.",
            "音声を確認し、再生が完了しました。",
        ),
        Status::Stopped => tr(
            "上一次请求已结束。",
            "The previous request ended.",
            "前のリクエストが終了しました。",
        ),
        Status::AuthorizationEnded => tr(
            "无法核实本机和发送端的账号授权。",
            "Account authorization could not be verified for both devices.",
            "両方のデバイスの許可を確認できません。",
        ),
        Status::OutputFailed => tr(
            "无法按原格式播放，请检查输出设备。",
            "Check that the selected output is available and supports the exact format.",
            "出力デバイスと対応形式を確認してください。",
        ),
        Status::InvalidSource => tr(
            "音频不完整或格式无效，已停止播放。",
            "Playback stopped because audio was incomplete or invalid.",
            "音声が不完全または無効なため停止しました。",
        ),
        Status::TimedOut => tr(
            "播放请求超时。",
            "Playback request timed out.",
            "再生がタイムアウトしました。",
        ),
        Status::ReleaseUnconfirmed => tr(
            "无法确认输出已释放。请退出应用后重新打开。",
            "Output release could not be confirmed. Quit and reopen the app.",
            "出力の解放を確認できません。アプリを終了して開き直してください。",
        ),
    }
}

struct Panel {
    host: PlaybackHost,
    runtime: Arc<Runtime>,
    choices: RefCell<Vec<Endpoint>>,
    busy: Cell<bool>,
    picker: gtk::DropDown,
    note: gtk::Label,
    result: gtk::Label,
    hint: gtk::Label,
    refresh: gtk::Button,
    toggle: gtk::Button,
}
impl Panel {
    fn open(parent: &gtk::Window, host: PlaybackHost, runtime: Arc<Runtime>) -> gtk::Window {
        let window = gtk::Window::builder()
            .title(title())
            .transient_for(parent)
            .destroy_with_parent(true)
            .default_width(476)
            .build();
        let body = stack();
        body.append(&line(tr(
            "从同一账号的已配对设备接收音频。可先在这里启用，再从手机连接本机。关闭此窗口不会停止接收。",
            "Receive audio from a paired device on this account. Enable reception, then connect from your phone. Closing this window keeps reception enabled.",
            "同じアカウントのペアリング済み端末から音声を受信します。有効にしてから端末で接続してください。この画面を閉じても受信は続きます。")));
        let picker = gtk::DropDown::from_strings(&[]);
        let label = line(tr("播放输出", "Playback output", "再生出力"));
        label.set_mnemonic_widget(Some(&picker));
        body.append(&label);
        body.append(&picker);
        let hint = line("");
        let note = line("");
        let result = line("");
        body.append(&hint);
        body.append(&note);
        body.append(&result);
        let refresh = gtk::Button::with_label(tr("刷新设备", "Refresh outputs", "出力を更新"));
        let toggle = gtk::Button::new();
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        row.set_homogeneous(true);
        row.append(&refresh);
        row.append(&toggle);
        body.append(&row);
        landmark(&picker, "audio-output-picker");
        landmark(&toggle, "audio-reception-toggle");
        landmark(&refresh, "audio-refresh");
        landmark(&result, "audio-reception-status");
        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(540)
            .child(&body)
            .build();
        window.set_child(Some(&scroll));
        let panel = Rc::new(Self {
            host,
            runtime,
            choices: RefCell::new(Vec::new()),
            busy: Cell::new(false),
            picker,
            note,
            result,
            hint,
            refresh,
            toggle,
        });
        let weak = Rc::downgrade(&panel);
        panel.refresh.connect_clicked(move |_| {
            if let Some(panel) = weak.upgrade() {
                panel.refresh()
            }
        });
        let weak = Rc::downgrade(&panel);
        panel.picker.connect_selected_notify(move |_| {
            if let Some(panel) = weak.upgrade()
                && !panel.busy.get()
            {
                panel.render()
            }
        });
        let weak = Rc::downgrade(&panel);
        panel.toggle.connect_clicked(move |_| {
            if let Some(panel) = weak.upgrade() {
                if panel.host.snapshot().1.is_some() {
                    panel.host.disable();
                    panel.refresh();
                } else if let Some(device) = panel.selected() {
                    if let Err(failure) = panel.host.enable(device) {
                        tracing::warn!(%failure,"Playback could not be enabled");
                        panel.note.set_text(match failure {
                            ControlError::Decoder=>tr(
                                "音频解码器与当前应用不兼容，请重新安装完整应用包。",
                                "An audio decoder is incompatible. Reinstall the complete application package.",
                                "音声デコーダーが非対応です。完全なパッケージを再インストールしてください。",
                            ),
                            _=>tr(
                                "无法启用接收，请检查账号和输出。",
                                "Check your account and output before enabling reception.",
                                "アカウントと出力先を確認してください。",
                            )
                        });
                    }
                    panel.render();
                }
            }
        });
        panel.refresh();
        window.present();
        let weak = window.downgrade();
        glib::timeout_add_local(Duration::from_millis(350), move || {
            if weak.upgrade().is_none_or(|panel| !panel.is_visible()) {
                return glib::ControlFlow::Break;
            }
            panel.render();
            glib::ControlFlow::Continue
        });
        window
    }
    fn selected(&self) -> Option<Endpoint> {
        self.choices
            .borrow()
            .get(self.picker.selected() as usize)
            .cloned()
    }
    fn refresh(self: &Rc<Self>) {
        if self.busy.replace(true) {
            return;
        }
        let (signed_in, current, _, _) = self.host.snapshot();
        if !signed_in {
            self.show(Vec::new(), "");
            return;
        }
        if let Some(active) = current {
            self.show(vec![active], "");
            return;
        }
        self.note.set_text(tr(
            "正在查找输出设备…",
            "Finding playback devices…",
            "再生デバイスを検索中…",
        ));
        self.render();
        let task = self.runtime.spawn_blocking(|| {
            (
                Endpoint::enumerate(Mode::System),
                Endpoint::enumerate(Mode::Direct),
            )
        });
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            let result = task.await;
            let Some(panel) = weak.upgrade() else {
                return;
            };
            let mut outputs = Vec::new();
            let mut issues = Vec::new();
            if let Ok((system, direct)) = result {
                match system {
                    Ok(items) => outputs.extend(items),
                    Err(_) => issues.push(tr(
                        "无法连接到 PipeWire。",
                        "PipeWire is unavailable.",
                        "PipeWire に接続できません。",
                    )),
                }
                match direct {
                    Ok(items) => outputs.extend(items),
                    Err(_) => issues.push(tr(
                        "无法读取 ALSA 声卡。",
                        "Cannot read the ALSA card list.",
                        "ALSA デバイス一覧を読み取れません。",
                    )),
                }
            } else {
                issues.push(tr(
                    "检查输出设备时发生错误。",
                    "Output enumeration failed.",
                    "出力デバイスの取得に失敗しました。",
                ));
            }
            if outputs.is_empty() && issues.is_empty() {
                issues.push(tr(
                    "找不到可用的播放设备。",
                    "No playback devices were found.",
                    "再生デバイスが見つかりません。",
                ));
            }
            panel.show(outputs, &issues.join("\n"));
        });
    }
    fn show(&self, outputs: Vec<Endpoint>, issue: &str) {
        let items = gtk::StringList::new(&[]);
        for device in &outputs {
            let mode = match device.mode() {
                Mode::System => tr("系统 PCM", "System PCM", "システム PCM"),
                Mode::Direct => tr("独占 PCM", "Exclusive PCM", "排他 PCM"),
            };
            items.append(&format!("{mode} · {}", device.label()));
        }
        *self.choices.borrow_mut() = outputs;
        self.picker.set_model(Some(&items));
        self.picker
            .set_selected(if self.host.snapshot().1.is_some() {
                0
            } else {
                gtk::INVALID_LIST_POSITION
            });
        self.note.set_text(issue);
        self.busy.set(false);
        self.render();
    }
    fn render(&self) {
        let (signed_in, output, state, occupied) = self.host.snapshot();
        let enabled = output.is_some();
        let can_select =
            !self.busy.get() && !enabled && !occupied && state != Status::ReleaseUnconfirmed;
        let target = output.or_else(|| self.selected());
        self.picker
            .set_sensitive(can_select && !self.choices.borrow().is_empty());
        self.hint
            .set_text(target.as_ref().map_or("", |e| detail(e.mode())));
        self.refresh.set_sensitive(can_select);
        self.toggle
            .set_sensitive(enabled || (signed_in && can_select && target.is_some()));
        let (label, class) = if enabled {
            (
                tr("停止接收", "Stop reception", "受信を停止"),
                "destructive-action",
            )
        } else {
            (
                tr("启用接收", "Enable reception", "受信を有効にする"),
                "suggested-action",
            )
        };
        if self.toggle.label().as_deref() != Some(label) {
            self.toggle.set_label(label);
            self.toggle.set_css_classes(&[class]);
        }
        self.result.set_text(if !enabled && occupied {
            tr(
                "正在关闭播放设备…",
                "Releasing playback output…",
                "再生デバイスを解放中…",
            )
        } else if !signed_in && state != Status::ReleaseUnconfirmed {
            tr(
                "请先登录并完成设备登记。",
                "Sign in and register your device first.",
                "ログインしてデバイス登録を完了してください。",
            )
        } else {
            status(state)
        });
    }
}
