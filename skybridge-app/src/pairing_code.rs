//! A read-only PIB comparison. This layer never owns a decision channel.
use crate::{BoundedUiSender, UiEvent};
use gtk4::{self as gtk, glib, prelude::*};
use skybridge_core::p2p::PairingCodePreview;
use skybridge_ui::utils::localized_text as tr;
use std::{cell::RefCell, rc::Rc, sync::Arc};
use tokio::sync::oneshot;

pub(super) struct Presentation {
    preview: Arc<PairingCodePreview>,
    retired: oneshot::Receiver<()>,
}

pub(super) async fn present(preview: PairingCodePreview, ui: BoundedUiSender<UiEvent>) {
    if !preview.wait_until_visible().await {
        return;
    }
    let preview = Arc::new(preview);
    let (mut owner, retired) = oneshot::channel();
    if ui
        .try_send(UiEvent::PairingCode(Presentation {
            preview: preview.clone(),
            retired,
        }))
        .is_err()
    {
        tracing::warn!("Could not display the current LAN comparison");
        return;
    }
    // Dropping the sender retires this exact widget even when the UI queue
    // is full. Closing or discarding the widget also drains this task.
    tokio::select! {
        _ = owner.closed() => {}
        _ = preview.wait_until_retired() => {}
    }
}

struct Active {
    preview: Arc<PairingCodePreview>,
    _visible: oneshot::Sender<()>,
}

pub(super) struct Banner {
    panel: gtk::Box,
    digits: gtk::Label,
    peer: gtk::Label,
    hint: gtk::Label,
    current: RefCell<Option<Active>>,
}

impl Banner {
    pub(super) fn install(overlay: &gtk::Overlay) -> Rc<Self> {
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .valign(gtk::Align::Start)
            .halign(gtk::Align::Center)
            .margin_top(12)
            .visible(false)
            .css_classes(["card"])
            .build();
        let body = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(18)
            .margin_end(18)
            .build();
        let dismiss = gtk::Button::builder()
            .icon_name("window-close-symbolic")
            .tooltip_text(tr(
                "关闭配对码",
                "Close pairing code",
                "ペアリングコードを閉じる",
            ))
            .css_classes(["flat", "circular"])
            .build();
        let header = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        let title = gtk::Label::new(Some(tr("配对码", "Pairing code", "ペアリングコード")));
        title.add_css_class("heading");
        title.set_xalign(0.0);
        title.set_hexpand(true);
        header.append(&title);
        header.append(&dismiss);
        body.append(&header);
        let digits = gtk::Label::builder()
            .css_classes(["title-1", "monospace"])
            .build();
        let peer = gtk::Label::builder()
            .max_width_chars(44)
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .css_classes(["dim-label"])
            .build();
        let hint = gtk::Label::builder()
            .max_width_chars(44)
            .wrap(true)
            .wrap_mode(gtk::pango::WrapMode::WordChar)
            .build();
        body.append(&digits);
        body.append(&peer);
        body.append(&hint);
        panel.append(&body);
        overlay.add_overlay(&panel);
        let banner = Rc::new(Self {
            panel,
            digits,
            peer,
            hint,
            current: RefCell::new(None),
        });
        let weak = Rc::downgrade(&banner);
        dismiss.connect_clicked(move |_| {
            if let Some(banner) = weak.upgrade() {
                banner.clear();
            }
        });
        banner
    }

    fn clear(&self) {
        self.panel.set_visible(false);
        self.digits.set_text("");
        self.peer.set_text("");
        self.current.borrow_mut().take();
    }

    pub(super) fn clear_retired(&self) {
        let retired = self
            .current
            .borrow()
            .as_ref()
            .is_some_and(|current| current.preview.visible().is_none());
        if retired {
            self.clear();
        }
    }

    pub(super) fn show(self: &Rc<Self>, presentation: Presentation) -> bool {
        let Presentation {
            preview,
            mut retired,
        } = presentation;
        let Some((device, digits)) = preview.visible() else {
            return false;
        };
        if !matches!(retired.try_recv(), Err(oneshot::error::TryRecvError::Empty))
            || self
                .current
                .borrow()
                .as_ref()
                .is_some_and(|c| c.preview.visible().is_some())
        {
            return false;
        }
        self.digits.set_text(digits);
        self.peer.set_text(device);
        self.hint.set_text(tr(
            "请先在另一台设备上核对并确认号码。此电脑会在保存配对前征求你的同意。",
            "Compare the codes and confirm on the other device first. You’ll be asked before this computer saves the pairing.",
            "まず相手のデバイスでコードの一致を確認してください。このコンピュータにペアリングを保存する前に承認を求めます。",
        ));
        let (visible, closed) = oneshot::channel();
        self.current.replace(Some(Active {
            preview: preview.clone(),
            _visible: visible,
        }));
        self.panel.set_visible(true);
        let weak = Rc::downgrade(self);
        glib::MainContext::default().spawn_local(async move {
            // Both explicit retirement and loss of the runtime end visibility.
            tokio::select! {
                _ = retired => {}
                _ = closed => return,
            }
            let Some(banner) = weak.upgrade() else { return };
            let owns = banner
                .current
                .borrow()
                .as_ref()
                .is_some_and(|owner| Arc::ptr_eq(&preview, &owner.preview));
            if owns {
                banner.clear();
            }
        });
        true
    }
}

#[cfg(all(test, feature = "webrtc"))]
mod tests;
