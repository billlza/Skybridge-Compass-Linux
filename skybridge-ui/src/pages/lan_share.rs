//! Display a public LAN v1 route from the current listener. The sheet never
//! creates a listener, signs a device in, or approves a new peer.
use super::discovery_qr::texture_for_size;
use crate::utils::localized_text as tr;
use gtk4::{self as gtk, glib, prelude::*};
use skybridge_core::p2p::{LanDirectError, LanDirectOption, LanDirectPublication};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::Arc,
    time::Duration,
};

type Name = Rc<dyn Fn() -> Option<String>>;

pub(super) fn bind(
    parent: &gtk::Window,
    buttons: &[gtk::Button],
    source: Option<Arc<LanDirectPublication>>,
    name: Name,
) {
    for button in buttons {
        let parent = parent.downgrade();
        let source = source.clone();
        let name = Rc::clone(&name);
        button.set_sensitive(true);
        button.connect_clicked(move |_| {
            if let Some(parent) = parent.upgrade() {
                Sheet::show(&parent, source.clone(), Rc::clone(&name));
            }
        });
    }
}

struct Sheet {
    source: Option<Arc<LanDirectPublication>>,
    name: Name,
    choices: RefCell<Vec<LanDirectOption>>,
    updating: Cell<bool>,
    address: gtk::DropDown,
    code: gtk::Picture,
    details: gtk::Label,
    status: gtk::Label,
    copy: gtk::Button,
}

fn message(error: LanDirectError) -> &'static str {
    match error {
        LanDirectError::Changed => tr(
            "连接信息已变化，请刷新。更改握手方式后请重启应用。",
            "Connection details changed. Refresh, or restart the app after changing handshake mode.",
            "接続情報が変わりました。更新してください。方式を変更した後は再起動してください。",
        ),
        LanDirectError::NoAddress => tr(
            "找不到可用的局域网地址。",
            "No local network address is available.",
            "利用可能なローカルアドレスがありません。",
        ),
        LanDirectError::InvalidFields => tr(
            "当前设备身份或名称无法生成连接码。",
            "This identity or device name cannot be used for a LAN code.",
            "この端末の識別情報または名前ではコードを生成できません。",
        ),
        LanDirectError::Interfaces(error) => {
            tracing::warn!(%error,"LAN interface enumeration failed");
            tr(
                "无法读取网络接口。",
                "Could not read network interfaces.",
                "ネットワークを確認できません。",
            )
        }
    }
}

fn label(text: &str) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .wrap(true)
        .wrap_mode(gtk::pango::WrapMode::WordChar)
        .max_width_chars(48)
        .xalign(0.)
        .build()
}

impl Sheet {
    fn show(parent: &gtk::Window, source: Option<Arc<LanDirectPublication>>, name: Name) {
        let title = tr(
            "连接到这台电脑",
            "Connect to this computer",
            "このコンピュータに接続",
        );
        let window = gtk::Window::builder()
            .title(title)
            .transient_for(parent)
            .modal(true)
            .destroy_with_parent(true)
            .default_width(430)
            .build();
        let scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .propagate_natural_height(true)
            .max_content_height(540)
            .build();
        let body = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .margin_start(20)
            .margin_end(20)
            .margin_top(18)
            .margin_bottom(18)
            .build();
        body.append(&label(tr(
          "在手机 SkyBridge 中选择扫码连接，然后在两端核对设备身份。两台设备需在能互访的局域网内。",
          "Scan with SkyBridge on your phone, then verify the identity on both devices. Both devices must be reachable on the LAN.",
          "スマートフォンの SkyBridge で読み取り、両端末の識別情報を確認してください。同じ LAN 内で通信できる必要があります。"
        )));
        let address = gtk::DropDown::from_strings(&[]);
        let code = gtk::Picture::builder()
            .can_shrink(false)
            .visible(false)
            .halign(gtk::Align::Center)
            .build();
        code.update_property(&[gtk::accessible::Property::Label(tr(
            "连接本机二维码",
            "QR code for this computer",
            "接続用 QR コード",
        ))]);
        let details = label("");
        let status = label("");
        let copy = gtk::Button::with_label(tr(
            "复制连接信息",
            "Copy connection info",
            "接続情報をコピー",
        ));
        let refresh = gtk::Button::with_label(tr("刷新", "Refresh", "更新"));
        let close = gtk::Button::with_label(tr("关闭", "Close", "閉じる"));
        let expander =
            gtk::Expander::new(Some(tr("高级连接信息", "Connection details", "接続情報")));
        let network = label(tr("网络地址", "Network address", "ネットワークアドレス"));
        network.set_mnemonic_widget(Some(&address));
        let fields = gtk::Box::new(gtk::Orientation::Vertical, 6);
        fields.append(&network);
        fields.append(&address);
        // Copy is a separate action. Text selection must not bypass the
        // current-interface and current-key checks.
        fields.append(&details);
        expander.set_child(Some(&fields));
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        copy.add_css_class("suggested-action");
        copy.set_hexpand(true);
        buttons.append(&copy);
        buttons.append(&refresh);
        buttons.append(&close);
        body.append(&code);
        body.append(&expander);
        body.append(&status);
        body.append(&buttons);
        scroll.set_child(Some(&body));
        window.set_child(Some(&scroll));
        crate::desktop::landmark(&code, "lan-share-code");
        crate::desktop::landmark(&address, "lan-share-address");
        crate::desktop::landmark(&copy, "lan-share-copy");
        crate::desktop::landmark(&refresh, "lan-share-refresh");
        let sheet = Rc::new(Self {
            source,
            name,
            choices: RefCell::default(),
            updating: Cell::new(false),
            address,
            code,
            details,
            status,
            copy,
        });
        let weak = Rc::downgrade(&sheet);
        sheet.address.connect_selected_notify(move |_| {
            if let Some(sheet) = weak.upgrade()
                && !sheet.updating.get()
            {
                sheet.render();
            }
        });
        let weak = Rc::downgrade(&sheet);
        sheet.copy.connect_clicked(move |_| {
            if let Some(sheet) = weak.upgrade() {
                sheet.copy();
            }
        });
        let weak = Rc::downgrade(&sheet);
        refresh.connect_clicked(move |_| {
            if let Some(sheet) = weak.upgrade() {
                sheet.reload();
            }
        });
        let dialog = window.downgrade();
        close.connect_clicked(move |_| {
            if let Some(window) = dialog.upgrade() {
                window.close();
            }
        });
        let weak = Rc::downgrade(&sheet);
        let timer = glib::timeout_add_local(Duration::from_secs(2), move || {
            let Some(sheet) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            if sheet.code.is_visible()
                && let Err(error) = sheet.current()
            {
                sheet.clear(error);
            }
            glib::ControlFlow::Continue
        });
        sheet.reload();
        let timer = Cell::new(Some(timer));
        window.connect_hide(move |_| {
            if let Some(timer) = timer.take() {
                timer.remove();
            }
            sheet.clear("");
        });
        window.present();
    }

    fn clear(&self, message: &str) {
        self.copy.set_sensitive(false);
        self.code.set_visible(false);
        self.code.set_paintable(gtk::gdk::Paintable::NONE);
        self.details.set_text("");
        self.status.set_text(message);
        self.status.set_visible(!message.is_empty());
    }

    fn route(&self) -> Result<(&LanDirectPublication, String), &'static str> {
        let source = self.source.as_deref().ok_or_else(|| {
            tr(
                "本机连接服务或所选握手方式不可用，请检查设置后重启。",
                "The listener or selected handshake is unavailable. Check settings and restart.",
                "接続サービスまたは選択した方式が利用できません。設定を確認し再起動してください。",
            )
        })?;
        let name = (self.name)().ok_or_else(|| {
            tr(
                "设备设置不可用。",
                "Device settings are unavailable.",
                "端末の設定が利用できません。",
            )
        })?;
        Ok((source, name))
    }

    fn current(&self) -> Result<String, &'static str> {
        let (source, name) = self.route()?;
        let choices = self.choices.borrow();
        let option = choices
            .get(self.address.selected() as usize)
            .ok_or_else(|| message(LanDirectError::Changed))?;
        source
            .current_text(option, &name)
            .map(str::to_owned)
            .map_err(message)
    }

    fn reload(&self) {
        self.clear("");
        let prev = self
            .choices
            .borrow()
            .get(self.address.selected() as usize)
            .map(LanDirectOption::address);
        let entries = self
            .route()
            .and_then(|(source, name)| source.options(&name).map_err(message));
        self.updating.set(true);
        self.choices.borrow_mut().clear();
        self.address.set_model(gtk::gio::ListModel::NONE);
        self.address.set_sensitive(false);
        match entries {
            Ok(choices) => {
                let list = gtk::StringList::new(&[]);
                for entry in &choices {
                    list.append(&entry.address().to_string());
                }
                let index = choices
                    .iter()
                    .position(|entry| Some(entry.address()) == prev)
                    .unwrap_or(0);
                self.choices.replace(choices);
                self.address.set_model(Some(&list));
                self.address.set_selected(index as u32);
                self.address.set_sensitive(true);
                self.updating.set(false);
                self.render();
            }
            Err(error) => {
                self.updating.set(false);
                self.clear(error);
            }
        }
    }

    fn render(&self) {
        self.clear("");
        let text = match self.current() {
            Ok(text) => text,
            Err(error) => return self.clear(error),
        };
        let image = match texture_for_size(&text, Some(280)) {
            Ok(image) => image,
            Err(error) => {
                tracing::warn!(%error,"could not render LAN QR");
                return self.clear(tr(
                    "无法生成二维码，请刷新后再试。",
                    "Cannot create the QR code. Refresh to retry.",
                    "QR コードを生成できません。更新して再試行してください。",
                ));
            }
        };
        match self.current() {
            Ok(current) if text == current => {
                self.details.set_text(&text);
                self.code.set_paintable(Some(&image));
                self.code.set_visible(true);
                self.copy.set_sensitive(true);
            }
            Err(error) => self.clear(error),
            _ => self.clear(message(LanDirectError::Changed)),
        }
    }

    fn copy(&self) {
        match self.current() {
            Ok(text) if text == self.details.text() => {
                let provider = gtk::gdk::ContentProvider::for_value(&text.to_value());
                let feedback = match self.copy.clipboard().set_content(Some(&provider)) {
                    Ok(()) => tr(
                        "已复制连接信息。",
                        "Connection info copied.",
                        "接続情報をコピーしました。",
                    ),
                    Err(error) => {
                        tracing::warn!(%error,"LAN clipboard write failed");
                        tr(
                            "无法写入剪贴板。",
                            "Could not write to the clipboard.",
                            "クリップボードに書き込めません。",
                        )
                    }
                };
                self.status.set_text(feedback);
                self.status.set_visible(true);
            }
            Err(error) => self.clear(error),
            _ => self.clear(message(LanDirectError::Changed)),
        }
    }
}
