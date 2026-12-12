use super::{Mode, Target};
use gtk4::{self as gtk, glib, prelude::*};
use libadwaita::{self as adw, prelude::*};
use skybridge_ui::utils::localized_text as tr;
use std::rc::Rc;
use zeroize::Zeroizing;

struct Form {
    mode: gtk::DropDown,
    host: gtk::Entry,
    port: gtk::Entry,
    user: gtk::Entry,
    password: gtk::PasswordEntry,
    name: gtk::Entry,
    ack: gtk::CheckButton,
    hint: gtk::Label,
    submit: gtk::Button,
}
impl Form {
    fn mode(&self) -> Mode {
        match self.mode.selected() {
            0 => Mode::Rdp,
            1 => Mode::Vnc,
            2 => Mode::Ssh,
            _ => Mode::Camera,
        }
    }
    fn refresh(&self) {
        let mode = self.mode();
        let address = self.host.text();
        let host = address.trim();
        let plain = host.to_ascii_lowercase().starts_with("rtsp://");
        let requires = mode == Mode::Vnc || (mode == Mode::Camera && plain);
        self.ack.set_visible(requires);
        let complete = if mode == Mode::Camera {
            (plain || host.to_ascii_lowercase().starts_with("rtsps://"))
                && self.user.text().is_empty() == (self.password.text().is_empty())
        } else {
            self.port.text().parse::<u16>().is_ok_and(|p| p != 0)
                && (mode == Mode::Vnc || !self.user.text().trim().is_empty())
        };
        self.submit
            .set_sensitive(!host.is_empty() && complete && (!requires || self.ack.is_active()));
    }
    fn configure(&self) {
        let mode = self.mode();
        self.ack.set_active(false);
        self.host.set_text("");
        self.name.set_text("");
        self.user.set_text("");
        self.password.set_text("");
        self.port.set_text(match mode {
            Mode::Rdp => "3389",
            Mode::Vnc => "5900",
            Mode::Ssh => "22",
            Mode::Camera => "",
        });
        self.port.set_visible(mode != Mode::Camera);
        self.user.set_visible(mode != Mode::Vnc);
        self.name.set_visible(mode == Mode::Camera);
        self.host
            .set_placeholder_text(Some(if mode == Mode::Camera {
                "rtsps://192.168.1.20/live"
            } else {
                tr(
                    "主机名或 IP 地址",
                    "Host name or IP address",
                    "ホスト名または IP アドレス",
                )
            }));
        self.hint.set_text(match mode{
            Mode::Rdp=>tr("使用系统 FreeRDP，要求网络级别身份验证和受信任的服务器证书。","FreeRDP requires network level authentication and a trusted server certificate.","FreeRDP はネットワーク レベル認証と信頼されたサーバー証明書を要求します。"),
            Mode::Vnc=>tr("经典 VNC 密码最多 8 字节。仅在无需密码时留空。","Classic VNC accepts up to eight password bytes. Leave blank only if the server requires no password.","VNC のパスワードは最大 8 バイトです。認証が不要な場合のみ空欄にします。"),
            Mode::Ssh=>tr("首次连接需核对 SSH 主机指纹。仅保存已核对的公钥指纹。","Verify the SSH server’s fingerprint on first use. Only the confirmed host fingerprint is saved.","初回接続時に SSH ホスト鍵の指紋を確認します。確認済みの指紋のみ保存します。"),
            Mode::Camera=>tr("仅限私网 IP 的单路 H.264 视频。用户名与密码请同时填写或同时留空。建议使用 RTSPS。","One read-only H.264 stream at a private IP address. Enter both credentials or leave both blank. Prefer RTSPS.","プライベート IP の H.264 映像を 1 本だけ表示します。認証情報は両方入力するか両方空欄にします。RTSPS を推奨します。"),
        });
        self.ack.set_label(Some(if mode == Mode::Camera {
            tr(
                "同意明文传输 RTSP 视频",
                "I accept unencrypted RTSP video",
                "暗号化されていない RTSP 映像を許可",
            )
        } else {
            tr(
                "信任此网络并同意明文传输 VNC 画面和输入",
                "I trust this network and accept unencrypted VNC",
                "このネットワークを信頼し、非暗号化 VNC を許可",
            )
        }));
        self.refresh();
    }
}

pub(super) fn show(
    parent: &adw::ApplicationWindow,
    start: impl Fn(Target) + 'static,
) -> gtk::Window {
    let window = gtk::Window::builder()
        .title(tr("新建连接", "New connection", "新規接続"))
        .default_width(476)
        .transient_for(parent)
        .modal(true)
        .destroy_with_parent(true)
        .build();
    let panel = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_start(22)
        .margin_end(22)
        .margin_top(18)
        .margin_bottom(18)
        .build();
    let discovery = gtk::Button::with_label(tr(
        "从设备发现连接（推荐）",
        "Choose a discovered device (recommended)",
        "検出されたデバイスを選択（推奨）",
    ));
    discovery.set_widget_name("advanced-discovery");
    panel.append(&discovery);
    let popup = window.downgrade();
    let home = parent.downgrade();
    discovery.connect_clicked(move |_| {
        if let Some(win) = popup.upgrade() {
            win.close();
        }
        if let Some(home) = home.upgrade()
            && let Err(error) = gtk::prelude::WidgetExt::activate_action(
                &home,
                "app.navigate",
                Some(&"devices".to_variant()),
            )
        {
            let notice = adw::AlertDialog::builder()
                .heading(tr(
                    "无法打开设备列表",
                    "Device discovery unavailable",
                    "デバイスを表示できません",
                ))
                .body(error.to_string())
                .build();
            notice.add_response("close", tr("关闭", "Close", "閉じる"));
            notice.present(Some(&home));
        }
    });
    let heading = gtk::Label::builder()
        .label(tr("高级连接", "Advanced connection", "詳細接続"))
        .xalign(0.0)
        .css_classes(["heading"])
        .build();
    panel.append(&heading);
    let mode = gtk::DropDown::from_strings(&[
        "RDP",
        "VNC",
        "SSH",
        tr("网络摄像头", "Network camera", "ネットワークカメラ"),
    ]);
    mode.set_widget_name("advanced-protocol");
    let host = gtk::Entry::builder().hexpand(true).max_length(2048).build();
    host.set_widget_name("advanced-host");
    let port = gtk::Entry::builder()
        .width_chars(6)
        .max_width_chars(6)
        .max_length(5)
        .input_purpose(gtk::InputPurpose::Digits)
        .placeholder_text(tr("端口", "Port", "ポート"))
        .build();
    port.set_widget_name("advanced-port");
    let user = gtk::Entry::builder()
        .placeholder_text(tr("用户名", "Username", "ユーザー名"))
        .max_length(255)
        .build();
    user.set_widget_name("advanced-user");
    let password = gtk::PasswordEntry::builder()
        .placeholder_text(tr("密码", "Password", "パスワード"))
        .show_peek_icon(true)
        .build();
    password.set_widget_name("advanced-password");
    let name = gtk::Entry::builder()
        .placeholder_text(tr(
            "显示名称（可选）",
            "Display name (optional)",
            "表示名（任意）",
        ))
        .max_length(80)
        .build();
    let ack = gtk::CheckButton::new();
    ack.set_widget_name("advanced-consent");
    let hint = gtk::Label::builder()
        .wrap(true)
        .max_width_chars(48)
        .xalign(0.0)
        .css_classes(["dim-label"])
        .build();
    let submit = gtk::Button::with_label(tr("连接", "Connect", "接続"));
    submit.set_widget_name("advanced-connect");
    submit.add_css_class("suggested-action");
    let cancel = gtk::Button::with_label(tr("取消", "Cancel", "キャンセル"));
    let target = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    target.append(&host);
    target.append(&port);
    let actions = gtk::Box::builder()
        .spacing(8)
        .halign(gtk::Align::End)
        .build();
    actions.append(&cancel);
    actions.append(&submit);
    panel.append(&mode);
    panel.append(&target);
    panel.append(&name);
    panel.append(&user);
    panel.append(&password);
    panel.append(&ack);
    panel.append(&hint);
    panel.append(&actions);
    let scroll = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .propagate_natural_height(true)
        .max_content_height(540)
        .child(&panel)
        .build();
    window.set_child(Some(&scroll));
    let form = Rc::new(Form {
        mode,
        host,
        port,
        user,
        password,
        name,
        ack,
        hint,
        submit,
    });
    let owner = Rc::downgrade(&form);
    form.mode.connect_selected_notify(move |_| {
        if let Some(f) = owner.upgrade() {
            f.configure();
        }
    });
    for field in [&form.host, &form.port, &form.user] {
        let owner = Rc::downgrade(&form);
        field.connect_changed(move |_| {
            if let Some(f) = owner.upgrade() {
                f.ack.set_active(false);
                f.refresh();
            }
        });
    }
    let owner = Rc::downgrade(&form);
    form.password.connect_changed(move |_| {
        if let Some(f) = owner.upgrade() {
            f.refresh();
        }
    });
    let owner = Rc::downgrade(&form);
    form.ack.connect_toggled(move |_| {
        if let Some(f) = owner.upgrade() {
            f.refresh();
        }
    });
    let popup = window.downgrade();
    cancel.connect_clicked(move |_| {
        if let Some(win) = popup.upgrade() {
            win.close();
        }
    });
    let popup = window.downgrade();
    let owner = Rc::downgrade(&form);
    form.submit.connect_clicked(move |_| {
        let (Some(win), Some(f)) = (popup.upgrade(), owner.upgrade()) else {
            return;
        };
        if !f.submit.is_sensitive() {
            return;
        }
        let mode = f.mode();
        let port = if mode == Mode::Camera {
            0
        } else {
            let Ok(port) = f.port.text().parse() else {
                return;
            };
            port
        };
        let target = Target {
            mode,
            address: f.host.text().trim().to_string(),
            port,
            name: f.name.text().trim().to_string(),
            username: f.user.text().to_string(),
            password: Zeroizing::new(f.password.text().to_string()),
            plaintext: f.ack.is_visible() && f.ack.is_active(),
        };
        f.password.set_text("");
        win.close();
        start(target);
    });
    form.configure();
    window.connect_close_request(move |_| {
        form.password.set_text("");
        form.host.set_text("");
        glib::Propagation::Proceed
    });
    window.present();
    window
}
