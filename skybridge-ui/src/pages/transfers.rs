//! Transfers Page

use crate::utils;
use gtk4::prelude::*;
use gtk4::{self as gtk};

use crate::components::{TransferRow, build_shell_header};
use skybridge_core::transfer::{
    FileTransfer, IncomingTransferCompleted, IncomingTransferSource, TransferState,
};
use std::cell::RefCell;
use std::collections::VecDeque;

/// Transfers page
pub struct TransfersPage {
    /// Root widget
    pub widget: gtk::Box,
    pub header: gtk::Box,
    /// Native outbound controls installed by the authenticated session controller.
    pub outgoing_controls: gtk::Box,
    pub choose_shortcut: gtk::Button,
    pub folder_shortcut: gtk::Button,
    pub discovery_shortcut: gtk::Button,
    recent_files: gtk::Box,
    /// Transfer list
    transfer_list: gtk::ListBox,
    /// Stack for empty/list states
    stack: gtk::Stack,
    /// Summary badge
    summary_label: gtk::Label,
    /// Header status label
    top_status_label: gtk::Label,
    receipt_list: gtk::Box,
    pub saved_history: gtk::Label,
    pub clear_history: gtk::Button,
    receipts: RefCell<VecDeque<IncomingTransferCompleted>>,
    rows: RefCell<Vec<(String, TransferRow)>>,
}

fn shortcut(icon_name: &str, title: &str) -> gtk::Button {
    let button = gtk::Button::builder().has_frame(false).build();
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 9);
    let icon = gtk::Image::from_icon_name(icon_name);
    crate::theme::set_icon_size(&icon, 16);
    row.append(&icon);
    let label = gtk::Label::builder()
        .label(title)
        .xalign(0.)
        .ellipsize(gtk::pango::EllipsizeMode::End)
        .hexpand(true)
        .build();
    row.append(&label);
    row.append(&gtk::Image::from_icon_name("go-next-symbolic"));
    button.set_child(Some(&row));
    button.update_property(&[gtk::accessible::Property::Label(title)]);
    button.add_css_class("transfer-shortcut");
    button
}

/// Widgets shared by the file selection view and its authenticated transfer controller.
pub struct FileSelectionControls {
    pub local_files: gtk::Box,
    pub files_label: gtk::Label,
    pub selection_rows: gtk::Box,
    pub choose: gtk::Button,
    pub folder: gtk::Button,
    pub picker: gtk::DropDown,
    pub send: gtk::Button,
    pub cancel: gtk::Button,
    pub pause: gtk::Button,
    pub status: gtk::Label,
}

impl TransfersPage {
    pub fn add_file_selection(&self) -> FileSelectionControls {
        let local_files = gtk::Box::new(gtk::Orientation::Vertical, 12);
        local_files.add_css_class("file-selection");
        let icon = gtk::DrawingArea::new();
        crate::theme::register_scaled_size(&icon, Some(64), Some(64));
        icon.set_halign(gtk::Align::Center);
        icon.add_css_class("file-drop-symbol");
        icon.set_draw_func(|area, cr, width, height| {
            let side = f64::from(width.min(height));
            let color = area.color();
            cr.translate(f64::from(width) / 2., f64::from(height) / 2.);
            cr.scale(side / 64., side / 64.);
            cr.set_source_rgba(
                color.red().into(),
                color.green().into(),
                color.blue().into(),
                color.alpha().into(),
            );
            cr.set_line_width(3.5);
            cr.set_line_cap(gtk::cairo::LineCap::Round);
            cr.set_dash(&[6., 5.5], 0.);
            cr.arc(0., 0., 29.5, 0., std::f64::consts::TAU);
            let _ = cr.stroke();
            cr.set_dash(&[], 0.);
            cr.move_to(-10., 0.);
            cr.line_to(10., 0.);
            cr.move_to(0., -10.);
            cr.line_to(0., 10.);
            let _ = cr.stroke();
        });
        let files_label = gtk::Label::builder()
            .wrap(true)
            .ellipsize(gtk::pango::EllipsizeMode::Middle)
            .build();
        files_label.set_label(utils::localized_text(
            "拖拽文件到此处",
            "Drag files here",
            "ここにファイルをドラッグ",
        ));
        files_label.add_css_class("file-drop-title");
        let caption = gtk::Box::new(gtk::Orientation::Vertical, 8);
        caption.append(&files_label);
        let subtitle = gtk::Label::new(Some(utils::localized_text(
            "支持音频、视频、文档等多种格式",
            "Supports audio, video, documents, and more",
            "音声・動画・文書などに対応",
        )));
        subtitle.add_css_class("dim-label");
        caption.append(&subtitle);
        let choices = gtk::Box::new(gtk::Orientation::Horizontal, 16);
        choices.set_halign(gtk::Align::Center);
        let choose = gtk::Button::with_label(utils::localized_text(
            "选择文件",
            "Choose files",
            "ファイルを選択",
        ));
        let folder = gtk::Button::with_label(utils::localized_text(
            "从文件夹选择文件",
            "Choose from a folder",
            "フォルダーから選択",
        ));
        crate::desktop::landmark(&choose, "choose-file");
        crate::desktop::landmark(&folder, "choose-folder");
        crate::desktop::landmark(&icon, "file-drop-icon");
        crate::desktop::landmark(&local_files, "file-drop");
        choices.append(&choose);
        choices.append(&folder);
        let content = gtk::Box::new(gtk::Orientation::Vertical, 20);
        content.set_valign(gtk::Align::Center);
        content.set_vexpand(true);
        content.append(&icon);
        content.append(&caption);
        content.append(&choices);
        local_files.append(&content);
        self.outgoing_controls.append(&local_files);
        let selection_rows = gtk::Box::new(gtk::Orientation::Vertical, 4);
        selection_rows.set_visible(false);
        self.outgoing_controls.append(&selection_rows);
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let picker = gtk::DropDown::from_strings(&[utils::localized_text(
            "等待已配对的设备",
            "Waiting for a paired device",
            "ペアリング済みデバイスを待機中",
        )]);
        picker.set_hexpand(true);
        let send = gtk::Button::with_label(utils::text("Send file"));
        send.add_css_class("suggested-action");
        let cancel = gtk::Button::with_label(utils::text("Cancel"));
        cancel.set_sensitive(false);
        row.append(&picker);
        row.append(&send);
        let pause = gtk::Button::with_label(utils::localized_text("暂停", "Pause", "一時停止"));
        pause.set_visible(false);
        row.append(&pause);
        row.append(&cancel);
        let status = gtk::Label::builder()
            .label(utils::text("Connect and approve a device to send files"))
            .xalign(0.0)
            .wrap(true)
            .build();
        self.outgoing_controls.append(&row);
        self.outgoing_controls.append(&status);
        self.outgoing_controls.set_visible(true);
        FileSelectionControls {
            local_files,
            files_label,
            selection_rows,
            choose,
            folder,
            picker,
            send,
            pause,
            cancel,
            status,
        }
    }

    /// Create a new transfers page
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string()])
            .build();

        // Header
        let header =
            build_shell_header("File Transfer", "Transfer queue idle", "status-discovering");
        let top_status_label = header.status_label.clone();
        root.append(&header.header);

        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .margin_start(20)
            .margin_end(20)
            .margin_top(20)
            .margin_bottom(24)
            .build();
        let panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .css_classes(vec![
                "panel".to_string(),
                "ultra-thin-material".to_string(),
                "feature-panel".to_string(),
                "transfers-surface-panel".to_string(),
            ])
            .build();
        let panel_header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let panel_title = gtk::Label::builder()
            .label(utils::text("Transfer Queue"))
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        let summary_label = gtk::Label::builder()
            .label(utils::text("No tasks"))
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .build();
        panel_header.append(&panel_title);
        panel_header.append(&summary_label);
        panel.append(&panel_header);
        let outgoing_controls = gtk::Box::new(gtk::Orientation::Vertical, 8);
        outgoing_controls.set_visible(false);
        panel.append(&outgoing_controls);

        // Stack for empty/list states
        let stack = gtk::Stack::builder().vexpand(true).build();
        let list_frame = gtk::Frame::builder()
            .css_classes(vec![
                "panel-content".to_string(),
                "transfers-panel-content".to_string(),
            ])
            .build();
        list_frame.set_height_request(292);

        // Empty state
        let empty_state = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .valign(gtk::Align::Center)
            .halign(gtk::Align::Center)
            .vexpand(true)
            .build();
        let empty_icon_widget = gtk::Image::from_icon_name("folder-download-symbolic");
        crate::theme::set_icon_size(&empty_icon_widget, 64);
        empty_icon_widget.add_css_class("dim-label");
        let empty_title = gtk::Label::builder()
            .label(utils::text("No Transfers"))
            .css_classes(vec!["title-3".to_string()])
            .build();
        let empty_desc = gtk::Label::builder()
            .label(utils::text("Completed and in-progress jobs appear here"))
            .css_classes(vec!["dim-label".to_string()])
            .build();
        empty_state.append(&empty_icon_widget);
        empty_state.append(&empty_title);
        empty_state.append(&empty_desc);
        empty_state.set_height_request(292);
        stack.add_named(&empty_state, Some("empty"));

        // Transfer list
        let scrolled = gtk::ScrolledWindow::builder().vexpand(true).build();

        let transfer_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(vec!["page-list".to_string(), "transfer-list".to_string()])
            .build();

        scrolled.set_child(Some(&transfer_list));
        list_frame.set_child(Some(&scrolled));
        stack.add_named(&list_frame, Some("list"));

        stack.set_visible_child_name("empty");
        panel.append(&stack);

        let receipt_panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .css_classes(["panel", "ultra-thin-material"])
            .build();
        let history_header = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let history_title = gtk::Label::builder()
            .label(utils::localized_text(
                "传输历史",
                "Transfer history",
                "転送履歴",
            ))
            .xalign(0.)
            .hexpand(true)
            .css_classes(["panel-title"])
            .build();
        let clear_history = gtk::Button::with_label(utils::localized_text(
            "清除历史",
            "Clear history",
            "履歴を消去",
        ));
        clear_history.set_sensitive(false);
        crate::desktop::landmark(&clear_history, "clear-transfer-history");
        history_header.append(&history_title);
        history_header.append(&clear_history);
        receipt_panel.append(&history_header);
        let receipt_list = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(10)
            .build();
        receipt_list.append(
            &gtk::Label::builder()
                .label(utils::text("No received files in this session"))
                .xalign(0.0)
                .css_classes(["dim-label"])
                .build(),
        );
        receipt_panel.append(&receipt_list);
        let saved_history = gtk::Label::builder()
            .xalign(0.)
            .selectable(true)
            .wrap(true)
            .build();
        saved_history.set_visible(false);
        receipt_panel.append(&saved_history);
        let section = gtk::Stack::builder().vexpand(true).build();
        section.add_titled(
            &panel,
            Some("transfer"),
            utils::localized_text("传输", "Transfer", "転送"),
        );
        section.add_titled(
            &receipt_panel,
            Some("history"),
            utils::localized_text("历史", "History", "履歴"),
        );
        section.set_visible_child_name("transfer");
        section.set_vhomogeneous(false);
        let tabs = gtk::StackSwitcher::builder()
            .stack(&section)
            .halign(gtk::Align::Fill)
            .build();
        tabs.add_css_class("transfer-tabs");
        tabs.set_hexpand(true);
        tabs.set_overflow(gtk::Overflow::Hidden);
        for (index, (key, icon, title)) in [
            (
                "transfer-tab",
                "network-transmit-receive-symbolic",
                utils::localized_text("传输", "Transfer", "転送"),
            ),
            (
                "history-tab",
                "document-open-recent-symbolic",
                utils::localized_text("历史", "History", "履歴"),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(button) = tabs
                .observe_children()
                .item(index as u32)
                .and_downcast::<gtk::Button>()
            {
                let label = gtk::Box::new(gtk::Orientation::Vertical, 3);
                label.set_valign(gtk::Align::Center);
                let glyph = utils::image_from_icon_name(icon);
                crate::theme::set_icon_size(&glyph, 16);
                label.append(&glyph);
                label.append(&gtk::Label::new(Some(title)));
                button.set_child(Some(&label));
                button.set_hexpand(true);
                button.update_property(&[gtk::accessible::Property::Label(title)]);
                crate::desktop::landmark(&button, key);
            }
        }
        let rail = gtk::Box::new(gtk::Orientation::Vertical, 12);
        rail.add_css_class("transfer-side-panel");
        let heading = |text: &str| {
            let title = gtk::Label::builder().label(text).xalign(0.).build();
            title.add_css_class("heading");
            title
        };
        rail.append(&heading(utils::localized_text(
            "传输状态",
            "Transfer status",
            "転送状態",
        )));
        let current = gtk::Label::builder().xalign(0.).build();
        top_status_label
            .bind_property("label", &current, "label")
            .sync_create()
            .build();
        rail.append(&current);
        rail.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        rail.append(&heading(utils::localized_text(
            "快速操作",
            "Quick actions",
            "クイック操作",
        )));
        let choose_shortcut = shortcut(
            "document-new-symbolic",
            utils::localized_text("选择文件", "Choose files", "ファイルを選択"),
        );
        let folder_shortcut = shortcut(
            "folder-open-symbolic",
            utils::localized_text(
                "从文件夹选择文件",
                "Choose from a folder",
                "フォルダーから選択",
            ),
        );
        let discovery_shortcut = shortcut(
            "camera-photo-symbolic",
            utils::localized_text(
                "扫码或使用连接码",
                "Scan or use a connection code",
                "スキャンまたは接続コードを使用",
            ),
        );
        crate::desktop::landmark(&rail, "transfers-rail");
        crate::desktop::landmark(&choose_shortcut, "file-shortcut");
        crate::desktop::landmark(&folder_shortcut, "folder-shortcut");
        for button in [&choose_shortcut, &folder_shortcut] {
            button.set_sensitive(false);
            rail.append(button);
        }
        rail.append(&discovery_shortcut);
        rail.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        rail.append(&heading(utils::localized_text(
            "最近传输",
            "Recent transfers",
            "最近の転送",
        )));
        let recent_files = gtk::Box::new(gtk::Orientation::Vertical, 8);
        rail.append(&recent_files);
        let side = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::External)
            .min_content_width(240)
            .max_content_width(240)
            .child(&rail)
            .build();
        side.add_css_class("file-quick-rail");
        side.set_hexpand(false);
        crate::theme::register_scaled_size(&side, Some(240), None);
        let body = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        body.add_css_class("transfer-layout");
        body.set_vexpand(true);
        body.append(&side);
        content.set_margin_start(0);
        content.set_margin_end(0);
        content.set_margin_top(0);
        content.set_margin_bottom(0);
        content.append(&tabs);
        content.append(&section);
        let root_scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();
        root_scrolled.set_child(Some(&content));
        body.append(&root_scrolled);
        root.append(&body);

        Self {
            widget: root,
            header: header.header,
            outgoing_controls,
            choose_shortcut,
            folder_shortcut,
            discovery_shortcut,
            recent_files,
            transfer_list,
            stack,
            summary_label,
            top_status_label,
            receipt_list,
            saved_history,
            clear_history,
            receipts: RefCell::new(VecDeque::new()),
            rows: RefCell::new(Vec::new()),
        }
    }

    /// Update transfer list
    pub fn update_transfers(&self, transfers: &[FileTransfer], total: usize) {
        let mut rows = self.rows.borrow_mut();
        let same_order = rows.len() == transfers.len()
            && rows
                .iter()
                .zip(transfers)
                .all(|((id, _), transfer)| id == &transfer.id);
        if same_order {
            for ((_, row), transfer) in rows.iter().zip(transfers) {
                row.update(transfer);
            }
        } else {
            while let Some(child) = self.transfer_list.first_child() {
                self.transfer_list.remove(&child);
            }
            rows.clear();
            for transfer in transfers {
                let row = TransferRow::new(transfer);
                self.transfer_list.append(&row.widget);
                rows.push((transfer.id.clone(), row));
            }
        }

        if transfers.is_empty() {
            self.stack.set_visible_child_name("empty");
            self.summary_label.set_text(utils::text("No tasks"));
            self.top_status_label
                .set_text(utils::text("Transfer queue idle"));
        } else {
            self.stack.set_visible_child_name("list");
            self.summary_label
                .set_text(&format!("{} / {total}", transfers.len()));
            let active = transfers.iter().any(|t| {
                matches!(
                    t.state,
                    TransferState::Pending | TransferState::InProgress | TransferState::Paused
                )
            });
            self.top_status_label.set_text(utils::text(if active {
                "Transfers active"
            } else {
                "Transfer queue idle"
            }));
        }
    }
    pub fn set_unavailable(&self) {
        self.top_status_label
            .set_text(utils::text("Transfer status unavailable"));
    }

    pub fn has_receipts(&self) -> bool {
        !self.receipts.borrow().is_empty()
    }

    pub fn shows_receipt(
        &self,
        source: IncomingTransferSource,
        id: &str,
        peer: Option<&str>,
    ) -> bool {
        self.receipts.borrow().iter().any(|r| {
            r.source == source && r.transfer_id == id && r.sender_device_id.as_deref() == peer
        })
    }

    pub fn set_recent_files<'a>(&self, rows: impl IntoIterator<Item = (&'a str, bool)>) {
        while let Some(child) = self.recent_files.first_child() {
            self.recent_files.remove(&child);
        }
        for (name, success) in rows.into_iter().take(3) {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let icon = gtk::Image::from_icon_name(if success {
                "emblem-ok-symbolic"
            } else {
                "dialog-error-symbolic"
            });
            icon.add_css_class(if success { "success" } else { "error" });
            row.append(&icon);
            let name = gtk::Label::builder()
                .label(name)
                .ellipsize(gtk::pango::EllipsizeMode::Middle)
                .max_width_chars(22)
                .xalign(0.)
                .build();
            row.append(&name);
            self.recent_files.append(&row);
        }
    }

    pub fn clear_session_history(&self) {
        self.receipts.borrow_mut().clear();
        for container in [&self.receipt_list, &self.recent_files] {
            while let Some(child) = container.first_child() {
                container.remove(&child);
            }
        }
        self.receipt_list.append(
            &gtk::Label::builder()
                .label(utils::text("No received files in this session"))
                .xalign(0.0)
                .css_classes(["dim-label"])
                .build(),
        );
        self.clear_history.set_sensitive(false);
    }

    /// Real terminal events are independent of desktop notification preferences.
    /// Keep only this process's most recent 64 receipts; no synthetic progress or persisted history.
    pub fn record_completion(&self, completion: &IncomingTransferCompleted) {
        let mut receipts = self.receipts.borrow_mut();
        receipts.retain(|r| {
            !(r.source == completion.source
                && r.transfer_id == completion.transfer_id
                && r.sender_device_id == completion.sender_device_id)
        });
        receipts.push_front(completion.clone());
        receipts.truncate(64);
        self.clear_history.set_sensitive(true);
        self.set_recent_files(
            receipts
                .iter()
                .map(|receipt| (receipt.file_name.as_str(), receipt.success)),
        );
        while let Some(child) = self.receipt_list.first_child() {
            self.receipt_list.remove(&child);
        }
        for receipt in receipts.iter() {
            let row = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(4)
                .build();
            let heading = gtk::Box::builder().spacing(10).build();
            let title = gtk::Label::builder()
                .label(&receipt.file_name)
                .xalign(0.0)
                .hexpand(true)
                .ellipsize(gtk::pango::EllipsizeMode::Middle)
                .build();
            let status = if receipt.success {
                "Completed"
            } else if receipt.error.as_deref() == Some("declined") {
                "Declined"
            } else {
                "Failed"
            };
            heading.append(&title);
            heading.append(&gtk::Label::new(Some(utils::text(status))));
            row.append(&heading);
            let detail = gtk::Label::builder()
                .xalign(0.0)
                .wrap(true)
                .css_classes(["dim-label"])
                .build();
            if receipt.success {
                detail.set_text(&format!(
                    "{} · {} B",
                    utils::text("Received"),
                    receipt.received_bytes
                ));
            } else {
                detail.set_text(&format!(
                    "{} · {} B · {}",
                    utils::text("Received"),
                    receipt.received_bytes,
                    receipt
                        .error
                        .as_deref()
                        .map(utils::text)
                        .unwrap_or(utils::text("Transfer failed"))
                ));
            }
            row.append(&detail);
            if receipt.success
                && let Some(path) = receipt.save_path.as_ref()
            {
                let open = gtk::Button::with_label(utils::text("Open containing folder"));
                open.set_halign(gtk::Align::Start);
                let launcher = gtk::FileLauncher::new(Some(&gtk::gio::File::for_path(path)));
                open.connect_clicked(move |button| {
                    let launcher = launcher.clone();
                    let detail = detail.clone();
                    let parent = button.root().and_downcast::<gtk::Window>();
                    gtk::glib::MainContext::default().spawn_local(async move {
                        if let Err(error) = launcher
                            .open_containing_folder_future(parent.as_ref())
                            .await
                        {
                            detail.set_text(&format!(
                                "{} · {error}",
                                utils::text("Could not open folder")
                            ));
                        }
                    });
                });
                row.append(&open);
            }
            self.receipt_list.append(&row);
        }
    }
}

impl Default for TransfersPage {
    fn default() -> Self {
        Self::new()
    }
}
