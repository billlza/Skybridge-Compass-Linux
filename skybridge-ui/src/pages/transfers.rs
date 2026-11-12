//! Transfers Page

use crate::utils;
use gtk4::prelude::*;
use gtk4::{self as gtk};

use crate::components::{TransferRow, build_shell_header};
use skybridge_core::transfer::{FileTransfer, IncomingTransferCompleted, TransferState};
use std::cell::RefCell;
use std::collections::VecDeque;

/// Transfers page
pub struct TransfersPage {
    /// Root widget
    pub widget: gtk::Box,
    /// Native outbound controls installed by the authenticated session controller.
    pub outgoing_controls: gtk::Box,
    /// Transfer list
    transfer_list: gtk::ListBox,
    /// Stack for empty/list states
    stack: gtk::Stack,
    /// Summary badge
    summary_label: gtk::Label,
    /// Header status label
    top_status_label: gtk::Label,
    receipt_list: gtk::Box,
    receipts: RefCell<VecDeque<IncomingTransferCompleted>>,
    rows: RefCell<Vec<(String, TransferRow)>>,
}

impl TransfersPage {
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
        empty_icon_widget.set_pixel_size(64);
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
        content.append(&panel);
        let receipt_panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .css_classes(["panel", "ultra-thin-material"])
            .build();
        receipt_panel.append(
            &gtk::Label::builder()
                .label(utils::text("Recently received files"))
                .xalign(0.0)
                .css_classes(["panel-title"])
                .build(),
        );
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
        content.append(&receipt_panel);
        let root_scrolled = gtk::ScrolledWindow::builder().vexpand(true).build();
        root_scrolled.set_child(Some(&content));
        root.append(&root_scrolled);

        Self {
            widget: root,
            outgoing_controls,
            transfer_list,
            stack,
            summary_label,
            top_status_label,
            receipt_list,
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
                && let Some(folder) = receipt.save_path.as_ref().and_then(|path| path.parent())
            {
                let open = gtk::Button::with_label(utils::text("Open containing folder"));
                open.set_halign(gtk::Align::Start);
                let uri = gtk::gio::File::for_path(folder).uri();
                open.connect_clicked(move |_| {
                    if let Err(error) = gtk::gio::AppInfo::launch_default_for_uri(
                        &uri,
                        None::<&gtk::gio::AppLaunchContext>,
                    ) {
                        detail.set_text(&format!(
                            "{}: {error}",
                            utils::text("Could not open folder")
                        ));
                    }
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
