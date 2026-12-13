use super::*;
use gtk4::{self as gtk, gdk, gio, glib, prelude::*};
use sha2::{Digest, Sha256};
use skybridge_core::webrtc::MAX_CLIPBOARD_BYTES;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

type ClipboardOwner = Rc<RefCell<Option<(Arc<Entry>, u64)>>>;
fn digest(payload: &RemoteClipboardWire) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(payload.canonical_mime().as_bytes());
    hash.update([0]);
    hash.update(&payload.data);
    hash.finalize().into()
}
fn validate_image(payload: &RemoteClipboardWire) -> Result<(), String> {
    if payload.mime_type.starts_with("text/") {
        return Ok(());
    }
    let format = match payload.mime_type.as_str() {
        "image/png" => image::ImageFormat::Png,
        "image/jpeg" => image::ImageFormat::Jpeg,
        "image/tiff" => image::ImageFormat::Tiff,
        _ => return Err("unsupported clipboard image".into()),
    };
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(&payload.data), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(64 * 1024 * 1024);
    reader.limits(limits);
    reader
        .decode()
        .map_err(|_| "clipboard image is invalid or exceeds its decoded memory budget")?;
    Ok(())
}

pub(super) async fn run_clipboard_bridge(
    registry: Arc<Registry>,
    mut requests: mpsc::Receiver<ClipboardWrite>,
) {
    let Some(display) = gdk::Display::default() else {
        while let Some(request) = requests.recv().await {
            let _ = request
                .reply
                .send(Err("desktop clipboard is unavailable".into()));
        }
        return;
    };
    let clipboard = display.clipboard();
    let owner: ClipboardOwner = Rc::new(RefCell::new(None));
    let last_digest = Rc::new(RefCell::new(None));
    let serial = Rc::new(Cell::new(0_u64));
    let signal = clipboard.connect_changed({
        let owner = owner.clone();
        let registry = registry.clone();
        let last_digest = last_digest.clone();
        let serial = serial.clone();
        move |clipboard| {
            let Some((entry, generation)) = owner.borrow().clone() else {
                return;
            };
            if !registry.owns_clipboard(&entry, generation) {
                return;
            }
            let next = serial.get().wrapping_add(1);
            serial.set(next);
            let clipboard = clipboard.clone();
            let registry = registry.clone();
            let serial = serial.clone();
            let last_digest = last_digest.clone();
            glib::MainContext::default().spawn_local(async move {
                glib::timeout_future(Duration::from_millis(100)).await;
                if serial.get() != next || !registry.owns_clipboard(&entry, generation) {
                    return;
                }
                let formats = clipboard.formats();
                let supported = [
                    "text/plain;charset=utf-8",
                    "text/plain",
                    "text/uri-list",
                    "image/png",
                    "image/jpeg",
                    "image/tiff",
                ];
                let accepted: Vec<&str> = supported
                    .into_iter()
                    .filter(|mime| formats.contain_mime_type(mime))
                    .collect();
                if accepted.is_empty() {
                    return;
                } // A clipboard without an implemented format is not a transport failure.
                let read = async {
                    let (stream, mime) = clipboard
                        .read_future(&accepted, glib::Priority::DEFAULT)
                        .await
                        .map_err(|e| e.to_string())?;
                    let content = async {
                        let mut data = Vec::new();
                        loop {
                            let next = stream
                                .read_bytes_future(
                                    (MAX_CLIPBOARD_BYTES + 1 - data.len()).min(64 * 1024),
                                    glib::Priority::DEFAULT,
                                )
                                .await
                                .map_err(|e| e.to_string())?;
                            if next.is_empty() {
                                break;
                            }
                            data.extend_from_slice(&next);
                            if data.len() > MAX_CLIPBOARD_BYTES {
                                return Err("剪贴板内容超过 8 MB".to_string());
                            }
                        }
                        let payload = RemoteClipboardWire {
                            mime_type: mime.to_string(),
                            data,
                            sent_at: now()?,
                        };
                        payload.validate().map_err(str::to_string)?;
                        validate_image(&payload)?;
                        Ok::<_, String>(payload)
                    }
                    .await;
                    let cleanup = stream
                        .close_future(glib::Priority::DEFAULT)
                        .await
                        .map_err(|e| e.to_string());
                    match (content, cleanup) {
                        (Ok(payload), Ok(())) => Ok(payload),
                        (Err(reason), Ok(())) | (Ok(_), Err(reason)) => Err(reason),
                        (Err(reason), Err(cleanup)) => {
                            Err(format!("{reason}; clipboard cleanup failed: {cleanup}"))
                        }
                    }
                };
                let result = glib::future_with_timeout(Duration::from_secs(3), read).await;
                if serial.get() != next || !registry.owns_clipboard(&entry, generation) {
                    return;
                }
                match result {
                    Ok(Ok(payload)) => {
                        let hash = digest(&payload);
                        if last_digest.borrow().as_ref() == Some(&hash) {
                            return;
                        }
                        match entry.send_for(generation, Command::Clipboard(payload)) {
                            Ok(()) => *last_digest.borrow_mut() = Some(hash),
                            Err(reason) => entry.snapshot.lock().status = reason,
                        }
                    }
                    Ok(Err(reason)) => {
                        entry.snapshot.lock().status = format!("剪贴板读取失败：{reason}")
                    }
                    Err(_) => entry.snapshot.lock().status = "剪贴板读取超时".into(),
                }
            });
        }
    });
    let mut tick = glib::interval_stream(Duration::from_millis(100)).fuse();
    use futures::StreamExt;
    loop {
        if registry.stopped.load(Ordering::Acquire) {
            break;
        }
        let request = futures::select_biased! {
            request = futures::FutureExt::fuse(requests.recv()) => match request { Some(request) => Some(request), None => break },
            _ = tick.next() => None,
        };
        let next_owner = registry.only_clipboard_owner();
        let changed = owner.borrow().as_ref().map(|(e, g)| (e.token, *g))
            != next_owner.as_ref().map(|(e, g)| (e.token, *g));
        if changed {
            *owner.borrow_mut() = next_owner;
            *last_digest.borrow_mut() = None;
            serial.set(serial.get().wrapping_add(1));
        }
        let Some(request) = request else {
            continue;
        };
        let exact_owner = owner.borrow().as_ref().is_some_and(|(entry, generation)| {
            entry.token == request.entry.token && *generation == request.generation
        });
        let result = (|| {
            if request.reply.is_closed()
                || !exact_owner
                || !request.entry.clipboard_owner(request.generation)
            {
                return Err("clipboard owner was revoked or is ambiguous".to_string());
            }
            request.payload.validate().map_err(str::to_string)?;
            validate_image(&request.payload)?;
            // "text/plain" alone lets GDK assume the locale's legacy encoding.
            // A typed string gives GTK and other X11/Wayland clients an explicit
            // UTF-8 representation. URI lists remain inert plain text.
            let content = if request.payload.mime_type.starts_with("text/") {
                let text = std::str::from_utf8(&request.payload.data)
                    .map_err(|_| "clipboard text is not UTF-8")?;
                gdk::ContentProvider::for_value(&text.to_value())
            } else {
                gdk::ContentProvider::for_bytes(
                    &request.payload.mime_type,
                    &glib::Bytes::from_owned(request.payload.data.clone()),
                )
            };
            let hash = digest(&request.payload);
            if request.reply.is_closed()
                || !registry.owns_clipboard(&request.entry, request.generation)
            {
                return Err("clipboard owner changed during decoding".into());
            }
            clipboard
                .set_content(Some(&content))
                .map_err(|e| e.to_string())?;
            *last_digest.borrow_mut() = Some(hash);
            Ok(())
        })();
        let _ = request.reply.send(result);
    }
    clipboard.disconnect(signal);
}

fn request_view(
    entry: &Entry,
    selected: Option<uuid::Uuid>,
    clipboard: bool,
    audio: Option<AudioChoice>,
) -> Result<(), String> {
    if entry.paired_lan {
        return Err(skybridge_ui::utils::localized_text(
            "请在局域网桌面列表中重新选择设备",
            "Select the device in the LAN desktop list",
            "LAN デスクトップ一覧で再選択してください",
        )
        .into());
    }
    if (clipboard || audio.is_some()) && selected != Some(entry.token) {
        return Err(skybridge_ui::utils::localized_text(
            "设备已变更，请重新选择共享内容",
            "The device changed. Select what to share again.",
            "デバイスが変更されました。共有内容を再選択してください。",
        )
        .into());
    }
    if let Some((_, permission)) = &audio
        && !matches!(permission.has_changed(), Ok(false))
    {
        return Err(session_text(
            "声音权限已变更，请重新选择系统声音",
            "The audio permission changed. Select system audio again.",
            "音声の許可が変更されました。システム音声を再選択してください。",
        )
        .into());
    }
    entry.send(Command::Start { clipboard, audio })
}

pub(crate) fn install_ui(
    registry: Arc<Registry>,
    app: &libadwaita::Application,
    page: &skybridge_ui::RemotePage,
    settings: crate::RuntimeSettings,
) {
    use skybridge_ui::utils::localized_text as tr;
    app.connect_shutdown({
        let registry = registry.clone();
        move |_| registry.stopped.store(true, Ordering::Release)
    });
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let choices = gtk::StringList::new(&[]);
    let dropdown = gtk::DropDown::new(Some(choices.clone()), None::<gtk::Expression>);
    dropdown.set_hexpand(true);
    row.append(&dropdown);
    let start = gtk::Button::with_label(tr("查看屏幕", "View screen", "画面を表示"));
    let stop = gtk::Button::with_label(tr("停止", "Stop", "停止"));
    row.append(&start);
    row.append(&stop);
    let leave = gtk::Button::with_label(skybridge_ui::utils::localized_text(
        "断开此设备",
        "Disconnect device",
        "デバイスを切断",
    ));
    row.append(&leave);
    page.session_controls.append(&row);
    let clipboard = gtk::CheckButton::with_label(tr(
        "同步此会话的剪贴板（文字与图片）",
        "Share text and images on this clipboard",
        "このセッションでテキストと画像を同期",
    ));
    let audio = gtk::CheckButton::with_label(tr(
        "播放对端系统声音",
        "Play remote system audio",
        "相手のシステム音声を再生",
    ));
    page.session_controls.append(&clipboard);
    page.session_controls.append(&audio);
    let status = gtk::Label::new(Some(tr(
        "连接并核验设备后，可在此请求远程屏幕",
        "Connect and verify a device to view its screen",
        "デバイスに接続して認証すると、画面を要求できます",
    )));
    status.set_wrap(true);
    status.set_xalign(0.0);
    page.session_controls.append(&status);
    let controls = page.session_controls.clone();
    controls.set_visible(false);
    let status_action =
        gio::SimpleAction::new_stateful("remote-session-status", None, &"idle".to_variant());
    status_action.set_enabled(false);
    app.add_action(&status_action);
    // The button and local CLI address the exact authenticated registration, even after a room is reused.
    let disconnect = gio::SimpleAction::new_stateful(
        "disconnect-webrtc",
        Some(glib::VariantTy::STRING),
        &"".to_variant(),
    );
    disconnect.set_enabled(false);
    disconnect.connect_activate({
        let registry = registry.clone();
        let status = status.clone();
        move |_, parameter| {
            let applied = parameter
                .and_then(|p| p.str())
                .and_then(|s| uuid::Uuid::parse_str(s).ok())
                .is_some_and(|token| registry.request_departure(token));
            if !applied {
                status.set_text(skybridge_ui::utils::localized_text(
                    "所选会话已结束",
                    "The selected session has ended",
                    "選択したセッションは終了しました",
                ));
            }
        }
    });
    app.add_action(&disconnect);
    leave.set_action_target_value(Some(&"".to_variant()));
    leave.set_action_name(Some("app.disconnect-webrtc"));
    let selected = {
        let registry = registry.clone();
        let dropdown = dropdown.clone();
        move || {
            dropdown
                .selected_item()
                .and_downcast::<gtk::StringObject>()
                .and_then(|item| registry.get(&item.string()))
        }
    };
    let selected_owner = Rc::new(Cell::new(None));
    let choice: Rc<RefCell<Option<AudioChoice>>> = Rc::default();
    audio.connect_toggled({
        let choice = choice.clone();
        let settings = settings.clone();
        let status = status.clone();
        move |button| {
            choice.borrow_mut().take();
            if button.is_active() {
                match settings.desktop_audio_permission() {
                    Ok(audio) => *choice.borrow_mut() = Some(audio),
                    Err(error) => {
                        button.set_active(false);
                        status.set_text(&error);
                    }
                }
            }
        }
    });
    dropdown.connect_selected_notify({
        let selected_owner = selected_owner.clone();
        let clipboard = clipboard.clone();
        let audio = audio.clone();
        let selected = selected.clone();
        move |_| {
            selected_owner.set(selected().map(|entry| entry.token));
            clipboard.set_active(false);
            audio.set_active(false);
        }
    });
    // An external action has no permission to inherit the visible picker.
    let start_action = gio::SimpleAction::new("request-screen", Some(glib::VariantTy::STRING));
    start_action.connect_activate({
        let registry = registry.clone();
        let status = status.clone();
        move |_, parameter| {
            let result = parameter
                .and_then(|value| value.str())
                .and_then(|id| registry.get(id))
                .ok_or_else(|| {
                    tr(
                        "所选会话已结束",
                        "The selected session ended",
                        "選択したセッションは終了しました",
                    )
                    .to_owned()
                })
                .and_then(|entry| request_view(&entry, None, false, None));
            if let Err(error) = result {
                status.set_text(&error);
            }
        }
    });
    app.add_action(&start_action);
    start.connect_clicked({
        let selected = selected.clone();
        let selected_owner = selected_owner.clone();
        let status = status.clone();
        let clipboard = clipboard.clone();
        let audio = audio.clone();
        let choice = choice.clone();
        move |_| {
            if let Some(entry) = selected() {
                let sound = choice.borrow_mut().take();
                let share = clipboard.is_active();
                clipboard.set_active(false);
                audio.set_active(false);
                if let Err(error) = request_view(&entry, selected_owner.get(), share, sound) {
                    status.set_text(&error);
                }
            }
        }
    });
    stop.connect_clicked({
        let selected = selected.clone();
        let status = status.clone();
        move |_| {
            if let Some(entry) = selected()
                && let Err(error) = entry.send(Command::Stop)
            {
                status.set_text(&error);
            }
        }
    });
    glib::timeout_add_local(Duration::from_millis(250), move || {
        if registry.stopped.load(Ordering::Acquire) {
            return glib::ControlFlow::Break;
        }
        let current: Vec<String> = (0..choices.n_items())
            .filter_map(|i| choices.string(i).map(|s| s.to_string()))
            .collect();
        let targets = registry.targets();
        controls.set_visible(!targets.is_empty());
        if current != targets {
            let old = selected().map(|entry| entry.session.clone());
            choices.splice(
                0,
                choices.n_items(),
                &targets.iter().map(String::as_str).collect::<Vec<_>>(),
            );
            if let Some(index) = old.and_then(|id| targets.iter().position(|target| target == &id))
            {
                dropdown.set_selected(index as u32);
            }
        }
        let entry = selected();
        let next = entry.as_ref().map(|e| e.token);
        if selected_owner.replace(next) != next {
            clipboard.set_active(false);
            audio.set_active(false);
        }
        let ref_value = entry
            .as_ref()
            .map(|e| e.token.to_string())
            .unwrap_or_default()
            .to_variant();
        if disconnect.state().as_ref() != Some(&ref_value) {
            leave.set_action_target_value(Some(&ref_value));
            disconnect.set_state(&ref_value);
        }
        disconnect.set_enabled(entry.is_some());
        let paired = entry.as_ref().is_some_and(|e| e.paired_lan);
        start.set_sensitive(entry.is_some() && !paired);
        clipboard.set_visible(!paired);
        audio.set_visible(!paired);
        let (permit_clipboard, permit_audio) = match settings.inspect_current(|s| {
            (
                clipboard_allowed(s),
                cfg!(feature = "audio") && s.remote_desktop.allows_desktop_audio(),
            )
        }) {
            Ok(flags) => flags,
            Err(reason) => {
                if let Some(entry) = &entry {
                    entry.snapshot.lock().status = reason;
                }
                (false, false)
            }
        };
        if !permit_clipboard {
            clipboard.set_active(false);
        }
        let withdrawn = choice
            .borrow()
            .as_ref()
            .is_some_and(|(_, grant)| !matches!(grant.has_changed(), Ok(false)));
        if !permit_audio || withdrawn {
            audio.set_active(false);
        }
        clipboard.set_sensitive(permit_clipboard);
        audio.set_sensitive(permit_audio);
        audio.set_tooltip_text((!permit_audio).then_some(tr(
            "请先在设置中启用远程声音和 UDP",
            "Enable remote audio and UDP in Settings first",
            "先に設定でリモート音声と UDP を有効にしてください",
        )));
        stop.set_sensitive(entry.is_some());
        if let Some(entry) = entry {
            let snapshot = entry.snapshot.lock().clone();
            if let Some(receiving) = snapshot.receiving_audio.filter(|_| snapshot.viewing) {
                let sound = if receiving {
                    tr(
                        "正在接收系统声音",
                        "Receiving system audio",
                        "システム音声を受信中",
                    )
                } else {
                    tr(
                        "等待对方的系统声音",
                        "Waiting for system audio",
                        "システム音声を待機中",
                    )
                };
                status.set_text(&format!("{} · {sound}", snapshot.status));
            } else {
                status.set_text(&snapshot.status);
            }
            status_action.set_state(
                &(if snapshot.viewing {
                    "viewing"
                } else {
                    "connected"
                })
                .to_variant(),
            );
        } else {
            status_action.set_state(&"idle".to_variant());
        }
        glib::ControlFlow::Continue
    });
}

pub(crate) fn install_input(
    picture: &gtk::Picture,
    registry: Arc<Registry>,
    source: Rc<dyn Fn() -> Option<String>>,
) {
    picture.set_focusable(true);
    picture.set_tooltip_text(Some("点击画面控制远端；Ctrl+Alt+Esc 停止控制"));
    let target: Rc<dyn Fn() -> Option<Arc<Entry>>> =
        Rc::new(move || source().and_then(|id| registry.get(&id)));
    let key = gtk::EventControllerKey::new();
    key.connect_key_pressed({
        let target = target.clone();
        move |_, key, hardware, modifiers| {
            let Some(entry) = target().filter(|entry| entry.snapshot.lock().keyboard) else {
                return glib::Propagation::Proceed;
            };
            let command = if key == gdk::Key::Escape
                && modifiers.contains(gdk::ModifierType::CONTROL_MASK | gdk::ModifierType::ALT_MASK)
            {
                Command::Stop
            } else {
                Command::Key {
                    hardware,
                    down: true,
                }
            };
            if let Err(error) = entry.send(command) {
                entry.snapshot.lock().status = error;
            }
            glib::Propagation::Stop
        }
    });
    key.connect_key_released({
        let target = target.clone();
        move |_, _, hardware, _| {
            if let Some(entry) = target().filter(|entry| entry.snapshot.lock().keyboard)
                && let Err(error) = entry.send(Command::Key {
                    hardware,
                    down: false,
                })
            {
                entry.snapshot.lock().status = error;
            }
        }
    });
    picture.add_controller(key);
    let position = Rc::new(Cell::new(None));
    let focus = gtk::EventControllerFocus::new();
    focus.connect_leave({
        let position = position.clone();
        let target = target.clone();
        move |_| {
            position.set(None);
            release(&target);
        }
    });
    picture.add_controller(focus);
    picture.connect_unmap({
        let position = position.clone();
        let target = target.clone();
        move |_| {
            position.set(None);
            release(&target);
        }
    });
    let motion = gtk::EventControllerMotion::new();
    motion.connect_motion({
        let picture = picture.downgrade();
        let target = target.clone();
        let position = position.clone();
        let last = Cell::new(std::time::Instant::now());
        move |_, x, y| {
            let Some(picture) = picture.upgrade().filter(|picture| picture.has_focus()) else {
                return;
            };
            let Some(point) = normalized_point(&picture, x, y, target()) else {
                return;
            };
            position.set(Some(point));
            if last.get().elapsed() < Duration::from_millis(16) {
                return;
            }
            last.set(std::time::Instant::now());
            pointer(&target, MouseEventTypeWire::MouseMoved, point);
        }
    });
    picture.add_controller(motion);
    let click = gtk::GestureClick::new();
    click.set_button(0);
    click.connect_pressed({
        let picture = picture.downgrade();
        let target = target.clone();
        let position = position.clone();
        move |gesture, _, x, y| {
            let Some(picture) = picture.upgrade() else {
                return;
            };
            let Some(point) = normalized_point(&picture, x, y, target()) else {
                return;
            };
            picture.grab_focus();
            position.set(Some(point));
            match gesture.current_button() {
                1 => pointer(&target, MouseEventTypeWire::LeftMouseDown, point),
                3 => pointer(&target, MouseEventTypeWire::RightMouseDown, point),
                _ => {}
            }
        }
    });
    click.connect_released({
        let target = target.clone();
        let position = position.clone();
        move |gesture, _, _, _| {
            let Some(point) = position.get() else {
                return;
            };
            match gesture.current_button() {
                1 => pointer(&target, MouseEventTypeWire::LeftMouseUp, point),
                3 => pointer(&target, MouseEventTypeWire::RightMouseUp, point),
                _ => {}
            }
        }
    });
    picture.add_controller(click);
    let scroll = gtk::EventControllerScroll::new(
        gtk::EventControllerScrollFlags::VERTICAL | gtk::EventControllerScrollFlags::DISCRETE,
    );
    scroll.connect_scroll(move |_, _, dy| {
        if !target().is_some_and(|entry| entry.snapshot.lock().keyboard) {
            return glib::Propagation::Proceed;
        }
        let ticks = crate::desktop_pointer::notches(dy);
        if ticks != 0
            && let Some(point) = position.get()
        {
            pointer_from(
                &target,
                if ticks < 0 {
                    MouseEventTypeWire::ScrollUp
                } else {
                    MouseEventTypeWire::ScrollDown
                },
                point,
                ticks.unsigned_abs() as u8,
            );
        }
        glib::Propagation::Stop
    });
    picture.add_controller(scroll);
}
fn release(target: &Rc<dyn Fn() -> Option<Arc<Entry>>>) {
    if let Some(entry) = target()
        && let Err(error) = entry.send(Command::ReleaseInput)
    {
        entry.snapshot.lock().status = error;
    }
}
#[derive(Clone, Copy)]
struct PointerSample {
    owner: uuid::Uuid,
    generation: u64,
    position: (f64, f64),
    frame: (u32, u32),
}
fn pointer(
    target: &Rc<dyn Fn() -> Option<Arc<Entry>>>,
    kind: MouseEventTypeWire,
    point: PointerSample,
) {
    pointer_from(target, kind, point, 1);
}
fn pointer_from(
    target: &Rc<dyn Fn() -> Option<Arc<Entry>>>,
    kind: MouseEventTypeWire,
    point: PointerSample,
    ticks: u8,
) {
    if let Some(entry) = target().filter(|entry| {
        let current = entry.snapshot.lock();
        entry.token == point.owner && current.generation == point.generation && current.keyboard
    }) {
        let result = now().and_then(|timestamp| {
            entry.send_for(
                point.generation,
                Command::Mouse {
                    event: MouseEventWire {
                        event_type: kind,
                        x: point.position.0,
                        y: point.position.1,
                        timestamp,
                    },
                    frame: point.frame,
                    ticks,
                },
            )
        });
        if let Err(error) = result {
            entry.snapshot.lock().status = error;
        }
    }
}
fn normalized_point(
    picture: &gtk::Picture,
    x: f64,
    y: f64,
    entry: Option<Arc<Entry>>,
) -> Option<PointerSample> {
    let entry = entry?;
    let generation = {
        let status = entry.snapshot.lock();
        if !status.keyboard {
            return None;
        }
        status.generation
    };
    let paint = picture.paintable()?;
    let (width, height) = (
        f64::from(paint.intrinsic_width()),
        f64::from(paint.intrinsic_height()),
    );
    if width < 2.0 || height < 2.0 {
        return None;
    }
    let scale = (f64::from(picture.width()) / width).min(f64::from(picture.height()) / height);
    if scale <= 0.0 {
        return None;
    }
    let (draw_width, draw_height) = (width * scale, height * scale);
    let point = (
        (x - (f64::from(picture.width()) - draw_width) / 2.0) / draw_width,
        (y - (f64::from(picture.height()) - draw_height) / 2.0) / draw_height,
    );
    ((0.0..=1.0).contains(&point.0) && (0.0..=1.0).contains(&point.1)).then_some(PointerSample {
        owner: entry.token,
        generation,
        position: point,
        frame: (width as u32, height as u32),
    })
}

#[cfg(test)]
mod request_tests {
    use super::*;

    #[test]
    fn cached_pointer_samples_never_move_to_a_replaced_owner_or_grant() {
        let (entry, mut events) = Entry::new("same", Arc::new(AtomicBool::new(false)), true, "");
        entry.snapshot.lock().keyboard = true;
        let (other, _) = Entry::new("same", Arc::new(AtomicBool::new(false)), true, "");
        let target: Rc<dyn Fn() -> Option<Arc<Entry>>> = Rc::new({
            let entry = entry.clone();
            move || Some(entry.clone())
        });
        let mut sample = PointerSample {
            owner: other.token,
            generation: 0,
            position: (0.5, 0.5),
            frame: (320, 192),
        };
        pointer(&target, MouseEventTypeWire::LeftMouseUp, sample);
        sample.owner = entry.token;
        entry.snapshot.lock().generation = 1;
        pointer(&target, MouseEventTypeWire::ScrollDown, sample);
        assert!(matches!(
            events.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        sample.generation = 1;
        pointer(&target, MouseEventTypeWire::ScrollDown, sample);
        assert!(matches!(
            events.try_recv(),
            Ok((1, Command::Mouse { ticks: 1, .. }))
        ));
    }

    #[test]
    fn screen_choices_are_scoped_to_the_selected_owner_and_the_live_audio_permission() {
        let (entry, mut commands) =
            Entry::new("same room", Arc::new(AtomicBool::new(false)), false, "");
        let (replacement, _) = Entry::new("same room", Arc::new(AtomicBool::new(false)), false, "");
        let (close, permission) = tokio::sync::watch::channel(());
        let sound = (skybridge_core::media::AudioMode::HighFidelity, permission);
        assert!(request_view(&entry, Some(replacement.token), true, Some(sound.clone())).is_err());
        assert!(request_view(&entry, None, true, None).is_err());
        assert!(commands.try_recv().is_err());
        request_view(&entry, Some(entry.token), true, Some(sound.clone())).unwrap();
        assert!(matches!(
            commands.try_recv().unwrap().1,
            Command::Start {
                clipboard: true,
                audio: Some(_)
            }
        ));
        close.send_replace(());
        assert!(request_view(&entry, Some(entry.token), false, Some(sound)).is_err());
        request_view(&entry, None, false, None).unwrap();
        assert!(matches!(
            commands.try_recv().unwrap().1,
            Command::Start {
                clipboard: false,
                audio: None
            }
        ));
    }
}
