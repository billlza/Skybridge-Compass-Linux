//! Native sign-in controls, sharing the desktop wallpaper and logical viewport.

use crate::utils::{self, localized_text as tr};
use gtk4::{self as gtk, accessible::Property, prelude::*};

pub struct LoginPage {
    pub widget: gtk::Box,
    card: gtk::Box,
    email_entry: gtk::Entry,
    password_entry: gtk::PasswordEntry,
    confirm_entry: gtk::PasswordEntry,
    registration_mode: gtk::ToggleButton,
    login_button: gtk::Button,
    register_button: gtk::Button,
    phone_entry: gtk::Entry,
    phone_code_entry: gtk::Entry,
    send_code_button: gtk::Button,
    phone_login_button: gtk::Button,
    apple_button: gtk::Button,
    status_label: gtk::Label,
}

fn symbol(name: &str, size: i32) -> gtk::Image {
    let image = utils::image_from_icon_name(name);
    image.set_pixel_size(size);
    image
}

fn brand_header() -> gtk::Box {
    let header = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .valign(gtk::Align::Center)
        .halign(gtk::Align::Center)
        .spacing(8)
        .margin_top(16)
        .build();
    header.add_css_class("auth-hero");
    let tagline = gtk::Label::new(Some(tr(
        "跨网无感，安全即达。",
        "Seamless across networks, secure by default.",
        "ネットワークを越えて、自然に安全へ。",
    )));
    tagline.add_css_class("auth-tagline");
    header.append(&tagline);
    let benefits = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    benefits.set_halign(gtk::Align::Center);
    for (icon, text) in [
        (
            "network-workgroup-symbolic",
            tr("跨网直达", "Cross-network reach", "クロスネット直結"),
        ),
        (
            "security-high-symbolic",
            tr("端到端可信", "End-to-end trust", "エンドツーエンド信頼"),
        ),
        (
            "weather-storm-symbolic",
            tr("零配置协作", "Zero-setup collaboration", "設定不要の協働"),
        ),
    ] {
        let badge = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        badge.add_css_class("auth-benefit");
        badge.append(&symbol(icon, 14));
        badge.append(&gtk::Label::new(Some(text)));
        benefits.append(&badge);
    }
    header.append(&benefits);
    let logo = utils::brand_logo_image(40);
    logo.set_halign(gtk::Align::Center);
    logo.add_css_class("login-brand-icon");
    header.append(&logo);
    let title = gtk::Label::new(Some("SkyBridge Compass"));
    title.add_css_class("login-title");
    header.append(&title);
    header
}

fn method(
    id: &'static str,
    icon: &str,
    title: &str,
    deck: &gtk::Stack,
    status: &gtk::Label,
    group: Option<&gtk::ToggleButton>,
) -> gtk::ToggleButton {
    let button = gtk::ToggleButton::new();
    button.set_group(group);
    button.add_css_class("auth-method");
    button.add_css_class(&format!("auth-{id}"));
    button.update_property(&[Property::Label(title)]);

    let overlay = gtk::Overlay::new();
    let label = gtk::Box::new(gtk::Orientation::Vertical, 6);
    label.set_valign(gtk::Align::Center);
    label.append(&symbol(icon, 20));
    label.append(&gtk::Label::new(Some(title)));
    overlay.set_child(Some(&label));
    let check = symbol("object-select-symbolic", 16);
    check.add_css_class("auth-check");
    check.set_halign(gtk::Align::End);
    check.set_valign(gtk::Align::Start);
    check.set_visible(false);
    overlay.add_overlay(&check);
    button.set_child(Some(&overlay));

    // A method is selectable only when it has a real form and a connected flow.
    if deck.child_by_name(id).is_none() {
        button.set_sensitive(false);
        return button;
    }
    let deck = deck.downgrade();
    let status = status.downgrade();
    button.connect_toggled(move |button| {
        check.set_visible(button.is_active());
        if button.is_active()
            && let Some(deck) = deck.upgrade()
        {
            deck.set_visible_child_name(id);
            if let Some(status) = status.upgrade() {
                status.set_visible(false);
                status.set_text("");
            }
        }
    });
    button
}

fn field(widget: &impl IsA<gtk::Widget>, icon: &str, title: &str) -> gtk::Box {
    let widget: &gtk::Widget = widget.as_ref();
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    row.add_css_class("auth-input");
    row.append(&symbol(icon, 18));
    widget.set_hexpand(true);
    widget.update_property(&[Property::Label(title)]);
    row.append(widget);
    row
}

fn action(text: &str, class: &str) -> gtk::Button {
    let button = gtk::Button::with_label(text);
    button.add_css_class("auth-action");
    button.add_css_class(class);
    button
}

fn guest_notice() -> gtk::Box {
    // The desktop services require an authenticated identity on Linux.
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    row.set_sensitive(false);
    row.add_css_class("auth-guest");
    row.append(&symbol("avatar-default-symbolic", 18));
    let title = gtk::Label::new(Some(tr(
        "游客模式体验",
        "Try guest mode",
        "ゲストモードを体験",
    )));
    title.set_hexpand(true);
    title.set_xalign(0.0);
    row.append(&title);
    row.append(&gtk::Label::new(Some(tr(
        "Linux 版暂不可用",
        "Unavailable on Linux",
        "Linux 版では未対応",
    ))));
    row.append(&symbol("changes-prevent-symbolic", 15));
    row
}

impl LoginPage {
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .hexpand(true)
            .vexpand(true)
            .build();
        root.add_css_class("login-root");
        // Seven and thirteen equal rows preserve the Mac 35/65 split on resize.
        let split = gtk::Grid::builder()
            .row_homogeneous(true)
            .hexpand(true)
            .vexpand(true)
            .build();
        split.attach(&brand_header(), 0, 0, 1, 7);
        let card = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .hexpand(true)
            .vexpand(true)
            .margin_start(40)
            .margin_end(40)
            .build();
        card.add_css_class("login-box");
        split.attach(&card, 0, 7, 1, 13);
        root.append(&split);

        let title = gtk::Label::new(Some(tr(
            "选择登录方式",
            "Choose a sign-in method",
            "サインイン方法を選択",
        )));
        title.add_css_class("login-subtitle");
        card.append(&title);
        let tabs = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        tabs.set_homogeneous(true);
        tabs.add_css_class("auth-methods");
        card.append(&tabs);
        let deck = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .transition_duration(150)
            .vhomogeneous(false)
            .build();
        deck.add_css_class("auth-forms");
        let status_label = gtk::Label::builder()
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .justify(gtk::Justification::Center)
            .max_width_chars(78)
            .visible(false)
            .build();
        status_label.add_css_class("login-status");
        // Keep feedback visible even when the form scrolls at the minimum window size.
        card.append(&status_label);

        let apple_form = gtk::Box::new(gtk::Orientation::Vertical, 20);
        let apple_button = action(
            tr(
                "继续使用 Apple 登录",
                "Continue with Apple",
                "Appleで続ける",
            ),
            "auth-submit-apple",
        );
        apple_form.append(&apple_button);
        let tip = gtk::Label::new(Some(tr(
            "将在浏览器中打开 Apple 安全登录页面，授权后自动返回应用。",
            "Sign in securely with Apple in your browser. You’ll return to the app after authorization.",
            "ブラウザで Apple にサインインすると、認証後に自動でアプリに戻ります。",
        )));
        tip.set_wrap(true);
        tip.set_justify(gtk::Justification::Center);
        tip.add_css_class("auth-tip");
        apple_form.append(&tip);
        deck.add_named(&apple_form, Some("apple"));

        let phone_form = gtk::Box::new(gtk::Orientation::Vertical, 16);
        let number = tr(
            "手机号码（含国家区号）",
            "Phone number with country code",
            "電話番号（国番号を含む）",
        );
        let phone_entry = gtk::Entry::builder()
            .placeholder_text(number)
            .input_purpose(gtk::InputPurpose::Phone)
            .build();
        phone_form.append(&field(&phone_entry, "phone-symbolic", number));
        let code = tr("验证码", "Verification code", "確認コード");
        let phone_code_entry = gtk::Entry::builder()
            .placeholder_text(code)
            .input_purpose(gtk::InputPurpose::Digits)
            .build();
        let code_field = field(&phone_code_entry, "dialog-password-symbolic", code);
        let send_code_button = gtk::Button::with_label(tr(
            "发送登录验证码",
            "Send sign-in code",
            "ログインコードを送信",
        ));
        send_code_button.add_css_class("auth-link");
        code_field.append(&send_code_button);
        phone_form.append(&code_field);
        let phone_login_button = action(
            tr("验证登录", "Verify Sign In", "ログインを確認"),
            "auth-submit-phone",
        );
        phone_form.append(&phone_login_button);
        deck.add_named(&phone_form, Some("phone"));

        let email_form = gtk::Box::new(gtk::Orientation::Vertical, 14);
        let sign_up = tr(
            "没有账号？点击注册",
            "No account? Sign up",
            "アカウントなし？ 登録",
        );
        let sign_in = tr(
            "已有账号？点击登录",
            "Have an account? Sign in",
            "アカウントあり？ ログイン",
        );
        let mode = gtk::ToggleButton::with_label(sign_up);
        mode.set_halign(gtk::Align::Start);
        mode.add_css_class("auth-sign-up");
        mode.add_css_class("auth-link");
        email_form.append(&mode);

        let email = tr("邮箱地址", "Email address", "メールアドレス");
        let email_entry = gtk::Entry::builder()
            .placeholder_text(email)
            .input_purpose(gtk::InputPurpose::Email)
            .build();
        email_form.append(&field(&email_entry, "mail-unread-symbolic", email));
        let password = tr("密码", "Password", "パスワード");
        let password_entry = gtk::PasswordEntry::builder()
            .placeholder_text(password)
            .show_peek_icon(true)
            .build();
        email_form.append(&field(
            &password_entry,
            "changes-prevent-symbolic",
            password,
        ));
        let confirm = tr("确认密码", "Confirm password", "パスワードを確認");
        let confirm_entry = gtk::PasswordEntry::builder()
            .placeholder_text(confirm)
            .show_peek_icon(true)
            .build();
        let confirm_row = field(&confirm_entry, "changes-prevent-symbolic", confirm);
        confirm_row.set_visible(false);
        email_form.append(&confirm_row);
        let login_button = action(
            tr("邮箱登录", "Sign in with Email", "メールでログイン"),
            "auth-submit-email",
        );
        email_form.append(&login_button);
        let register_button = action(tr("注册账号", "Register", "登録"), "auth-register");
        register_button.set_visible(false);
        email_form.append(&register_button);
        deck.add_named(&email_form, Some("email"));

        let apple = method(
            "apple",
            "web-browser-symbolic",
            "Apple ID",
            &deck,
            &status_label,
            None,
        );
        let nebula = method(
            "nebula",
            "weather-overcast-symbolic",
            tr(
                "星云账号 · 暂不可用",
                "Nebula · Unavailable",
                "Nebula · 未対応",
            ),
            &deck,
            &status_label,
            Some(&apple),
        );
        nebula.set_tooltip_text(Some(tr(
            "Linux 版尚未提供星云账号的浏览器授权",
            "Nebula browser sign-in is not available on Linux yet.",
            "Linux 版は Nebula のブラウザ認証に未対応です。",
        )));
        let phone = method(
            "phone",
            "phone-symbolic",
            tr("手机号码", "Phone", "電話番号"),
            &deck,
            &status_label,
            Some(&apple),
        );
        let mail = method(
            "email",
            "mail-unread-symbolic",
            tr("电子邮箱", "Email", "メール"),
            &deck,
            &status_label,
            Some(&apple),
        );
        for tab in [&apple, &nebula, &phone, &mail] {
            tabs.append(tab);
        }
        apple.set_active(true);

        let content = gtk::Box::new(gtk::Orientation::Vertical, 24);
        content.add_css_class("auth-content");
        content.append(&deck);
        content.append(&guest_notice());
        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&content)
            .build();
        card.append(&scroll);

        let login = login_button.downgrade();
        let register = register_button.downgrade();
        let confirmation = confirm_entry.downgrade();
        let status = status_label.downgrade();
        mode.connect_toggled(move |b| {
            let registering = b.is_active();
            b.set_label(if registering { sign_in } else { sign_up });
            confirm_row.set_visible(registering);
            if let Some(confirm) = confirmation.upgrade() {
                confirm.set_text("");
            }
            if let Some(login) = login.upgrade() {
                login.set_visible(!registering);
            }
            if let Some(register) = register.upgrade() {
                register.set_visible(registering);
            }
            if let Some(status) = status.upgrade() {
                status.set_text("");
                status.set_visible(false);
            }
        });

        let focus = password_entry.downgrade();
        email_entry.connect_activate(move |_| {
            if let Some(p) = focus.upgrade() {
                p.grab_focus();
            }
        });
        let login = login_button.downgrade();
        let confirmation = confirm_entry.downgrade();
        password_entry.connect_activate(move |_| {
            if let Some(login) = login.upgrade()
                && login.is_sensitive()
            {
                if login.get_visible() {
                    login.emit_clicked();
                } else if let Some(confirm) = confirmation.upgrade() {
                    confirm.grab_focus();
                }
            }
        });
        let register = register_button.downgrade();
        confirm_entry.connect_activate(move |_| {
            if let Some(button) = register.upgrade()
                && button.is_sensitive()
                && button.get_visible()
            {
                button.emit_clicked();
            }
        });
        let verify = phone_login_button.downgrade();
        phone_code_entry.connect_activate(move |_| {
            if let Some(button) = verify.upgrade()
                && button.is_sensitive()
            {
                button.emit_clicked();
            }
        });

        Self {
            widget: root,
            card,
            email_entry,
            password_entry,
            confirm_entry,
            registration_mode: mode,
            login_button,
            register_button,
            phone_entry,
            phone_code_entry,
            send_code_button,
            phone_login_button,
            apple_button,
            status_label,
        }
    }

    pub fn connect_login<F: Fn(String, String) + 'static>(&self, callback: F) {
        let email = self.email_entry.clone();
        let password = self.password_entry.clone();
        self.login_button.connect_clicked(move |_| {
            callback(email.text().trim().to_string(), password.text().to_string());
        });
    }

    pub fn connect_register<F: Fn(String, String) + 'static>(&self, callback: F) {
        let email = self.email_entry.clone();
        let password = self.password_entry.clone();
        let confirm = self.confirm_entry.clone();
        let status = self.status_label.clone();
        self.register_button.connect_clicked(move |_| {
            if !matches_confirmation(&password.text(), &confirm.text()) {
                status.remove_css_class("info");
                status.set_text(tr(
                    "请输入一致的密码和确认密码。",
                    "Enter the same password in both fields.",
                    "同じパスワードを 2 回入力してください。",
                ));
                status.set_visible(true);
                confirm.grab_focus();
                return;
            }
            callback(email.text().trim().to_string(), password.text().to_string());
        });
    }

    pub fn connect_send_phone_code<F: Fn(String) + 'static>(&self, callback: F) {
        let phone = self.phone_entry.clone();
        self.send_code_button
            .connect_clicked(move |_| callback(phone.text().trim().to_string()));
    }

    pub fn connect_phone_login<F: Fn(String, String) + 'static>(&self, callback: F) {
        let phone = self.phone_entry.clone();
        let code = self.phone_code_entry.clone();
        self.phone_login_button.connect_clicked(move |_| {
            callback(
                phone.text().trim().to_string(),
                code.text().trim().to_string(),
            )
        });
    }

    pub fn connect_apple_login<F: Fn() + 'static>(&self, callback: F) {
        self.apple_button.connect_clicked(move |_| callback());
    }

    pub fn set_loading(&self, loading: bool) {
        // Parent sensitivity preserves disabled methods and the selected form.
        self.card.set_sensitive(!loading);
        if loading {
            self.show_info(tr("正在处理…", "Working…", "処理中…"));
        } else {
            self.clear_status();
        }
    }

    pub fn clear_private_fields(&self) {
        self.password_entry.set_text("");
        self.confirm_entry.set_text("");
        self.phone_code_entry.set_text("");
        self.registration_mode.set_active(false);
    }

    pub fn show_info(&self, message: &str) {
        self.status_label.add_css_class("info");
        self.status_label.set_text(message);
        self.status_label.set_visible(true);
    }

    pub fn show_error(&self, message: &str) {
        self.status_label.remove_css_class("info");
        self.status_label.set_text(message);
        self.status_label.set_visible(true);
    }

    pub fn clear_status(&self) {
        self.status_label.set_text("");
        self.status_label.set_visible(false);
    }
}

fn matches_confirmation(password: &str, confirm: &str) -> bool {
    !password.is_empty() && password == confirm
}

impl Default for LoginPage {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::matches_confirmation;
    #[test]
    fn confirmation_requires_nonempty_exact_values() {
        assert!(!matches_confirmation("", ""));
        assert!(!matches_confirmation("example", ""));
        assert!(!matches_confirmation("example", "example "));
        assert!(matches_confirmation("example ", "example "));
    }
}
