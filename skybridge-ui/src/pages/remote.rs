//! Remote Desktop Page

use gtk4::prelude::*;
use gtk4::{self as gtk};

use crate::components::build_shell_header;
use crate::utils;

/// Row model for active remote sessions.
#[derive(Debug, Clone)]
pub struct RemoteSessionSummary {
    pub connection_id: String,
    pub title: String,
    pub subtitle: String,
    pub state: String,
}

/// Remote desktop page skeleton.
pub struct RemotePage {
    /// Root widget.
    pub widget: gtk::Box,
    pub open_preview: gtk::Button,
    top_status_label: gtk::Label,
    sessions_summary: gtk::Label,
    primary_session_value: gtk::Label,
    primary_session_note: gtk::Label,
    preview_title: gtk::Label,
    preview_body: gtk::Label,
    pub preview_picture: gtk::Picture,
    pub session_controls: gtk::Box,
    preview_placeholder: gtk::Box,
    preview_connection: std::cell::RefCell<Option<String>>,
    session_list: gtk::Box,
}

impl RemotePage {
    /// Create a new remote desktop page.
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string()])
            .build();

        let header =
            build_shell_header("Remote Desktop", "No active session", "status-discovering");
        let top_status_label = header.status_label.clone();
        let action = utils::button_from_icon_name("video-display-symbolic");
        action.set_tooltip_text(Some(utils::text("Choose a device")));
        action.set_action_name(Some("app.navigate"));
        action.set_action_target_value(Some(&"devices".to_variant()));
        action.add_css_class("page-header-action");
        header.actions_box.prepend(&action);
        let open_preview = gtk::Button::with_label(utils::text("Open preview"));
        open_preview.set_sensitive(false);
        header.actions_box.prepend(&open_preview);
        root.append(&header.header);

        let scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();

        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(18)
            .margin_start(20)
            .margin_end(20)
            .margin_top(20)
            .margin_bottom(24)
            .build();

        let sessions_panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(14)
            .css_classes(vec![
                "panel".to_string(),
                "ultra-thin-material".to_string(),
                "feature-panel".to_string(),
                "remote-surface-panel".to_string(),
            ])
            .build();
        let sessions_header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let sessions_title = gtk::Label::builder()
            .label(utils::text("Remote Sessions"))
            .css_classes(vec!["panel-title".to_string()])
            .hexpand(true)
            .xalign(0.0)
            .build();
        let sessions_summary = gtk::Label::builder()
            .label(utils::text("No active session"))
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .build();
        sessions_header.append(&sessions_title);
        sessions_header.append(&sessions_summary);
        sessions_panel.append(&sessions_header);

        let cards = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(14)
            .homogeneous(true)
            .build();
        let (primary_card, primary_session_value, primary_session_note) = Self::create_summary_tile(
            "Primary Session",
            "No active session",
            "Trusted peers will surface here once a verified remote session is established.",
        );
        let (transport_card, _, _) =
            Self::create_summary_tile("Transport", "—", "Transport details appear when measured.");
        let (latency_card, _, _) =
            Self::create_summary_tile("Latency", "—", "No latency measurement available");
        cards.append(&primary_card);
        cards.append(&transport_card);
        cards.append(&latency_card);
        sessions_panel.append(&cards);
        let session_list = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .build();
        sessions_panel.append(&session_list);
        let session_controls = gtk::Box::new(gtk::Orientation::Vertical, 8);
        session_controls.set_visible(false);
        sessions_panel.append(&session_controls);
        content.append(&sessions_panel);

        let preview_panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(14)
            .css_classes(vec![
                "panel".to_string(),
                "ultra-thin-material".to_string(),
                "feature-panel".to_string(),
                "remote-preview-panel".to_string(),
            ])
            .build();
        let preview_header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let preview_header_title = gtk::Label::builder()
            .label(utils::text("Preview"))
            .css_classes(vec!["panel-title".to_string()])
            .xalign(0.0)
            .hexpand(true)
            .build();
        preview_header.append(&preview_header_title);
        preview_panel.append(&preview_header);

        let preview = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .vexpand(true)
            .valign(gtk::Align::Fill)
            .css_classes(vec!["remote-preview".to_string()])
            .build();
        let preview_icon = utils::image_from_icon_name("video-display-symbolic");
        preview_icon.set_pixel_size(56);
        preview.append(&preview_icon);
        let preview_title = gtk::Label::builder()
            .label(utils::text("Waiting for a remote screen"))
            .css_classes(vec![
                "panel-title".to_string(),
                "remote-preview-title".to_string(),
            ])
            .wrap(true)
            .justify(gtk::Justification::Center)
            .build();
        preview.append(&preview_title);
        let preview_body = gtk::Label::builder()
            .label(utils::text(
                "Choose a device and approve the session to view its screen.",
            ))
            .css_classes(vec![
                "dim-label".to_string(),
                "remote-preview-body".to_string(),
            ])
            .max_width_chars(52)
            .wrap(true)
            .justify(gtk::Justification::Center)
            .build();
        preview.append(&preview_body);
        preview_panel.append(&preview);
        let preview_picture = gtk::Picture::builder()
            .can_shrink(true)
            .content_fit(gtk::ContentFit::Contain)
            .height_request(250)
            .visible(false)
            .build();
        preview_panel.append(&preview_picture);
        content.append(&preview_panel);

        scrolled.set_child(Some(&content));
        root.append(&scrolled);

        Self {
            widget: root,
            open_preview,
            top_status_label,
            sessions_summary,
            primary_session_value,
            primary_session_note,
            preview_title,
            preview_body,
            preview_picture,
            session_controls,
            preview_placeholder: preview,
            preview_connection: std::cell::RefCell::new(None),
            session_list,
        }
    }

    /// Exact owner of the frame currently shown in the inline preview.
    pub fn preview_connection_id(&self) -> Option<String> {
        self.preview_connection.borrow().clone()
    }

    fn create_summary_tile(
        title: &str,
        value: &str,
        note: &str,
    ) -> (gtk::Box, gtk::Label, gtk::Label) {
        let card = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .css_classes(vec![
                "ultra-thin-material".to_string(),
                "card".to_string(),
                "remote-summary-card".to_string(),
            ])
            .build();

        let title_label = gtk::Label::builder()
            .label(utils::text(title))
            .css_classes(vec!["card-title".to_string()])
            .xalign(0.0)
            .build();
        let value_label = gtk::Label::builder()
            .label(utils::text(value))
            .css_classes(vec![
                "card-value".to_string(),
                "remote-summary-value".to_string(),
            ])
            .xalign(0.0)
            .wrap(true)
            .build();
        let note_label = gtk::Label::builder()
            .label(utils::text(note))
            .css_classes(vec![
                "dim-label".to_string(),
                "remote-summary-note".to_string(),
            ])
            .xalign(0.0)
            .wrap(true)
            .build();

        card.append(&title_label);
        card.append(&value_label);
        card.append(&note_label);

        (card, value_label, note_label)
    }

    /// Update the projection of actual media owners; a paired peer alone is not a stream.
    pub fn update_sessions(&self, sessions: &[RemoteSessionSummary]) {
        while let Some(child) = self.session_list.first_child() {
            self.session_list.remove(&child);
        }
        for session in sessions {
            let row = gtk::Label::builder()
                .label(format!("{} · {}", session.title, session.state))
                .xalign(0.0)
                .wrap(true)
                .build();
            row.set_tooltip_text(Some(&session.subtitle));
            self.session_list.append(&row);
        }
        if let Some(primary) = sessions.first() {
            self.primary_session_value.set_text(&primary.title);
            self.primary_session_note.set_text(&primary.state);
            self.top_status_label.set_text(utils::text("Session ready"));
            self.sessions_summary.set_text(&sessions.len().to_string());
        } else {
            self.primary_session_value
                .set_text(utils::text("No active session"));
            self.primary_session_note
                .set_text(utils::text("Choose a device to start a session"));
            self.top_status_label
                .set_text(utils::text("No active session"));
            self.sessions_summary
                .set_text(utils::text("No active session"));
        }
        if self
            .preview_connection
            .borrow()
            .as_ref()
            .is_some_and(|id| !sessions.iter().any(|session| &session.connection_id == id))
        {
            self.preview_picture
                .set_paintable(None::<&gtk::gdk::Texture>);
            self.preview_picture.set_visible(false);
            self.open_preview.set_sensitive(false);
            self.preview_placeholder.set_visible(true);
            self.preview_connection.borrow_mut().take();
            self.set_preview_status(
                utils::text("Session ended"),
                utils::text("Choose a device to start a session"),
            );
        }
    }

    pub fn set_preview_frame(&self, connection_id: &str, texture: &gtk::gdk::MemoryTexture) {
        self.preview_picture.set_paintable(Some(texture));
        self.preview_picture.set_visible(true);
        self.open_preview.set_sensitive(true);
        self.preview_placeholder.set_visible(false);
        *self.preview_connection.borrow_mut() = Some(connection_id.to_owned());
    }

    /// Clear only the retired stream's visible pixels and input target.
    pub fn clear_preview(&self, connection_id: &str) {
        if self.preview_connection.borrow().as_deref() != Some(connection_id) {
            return;
        }
        self.preview_picture
            .set_paintable(None::<&gtk::gdk::Texture>);
        self.preview_picture.set_visible(false);
        self.open_preview.set_sensitive(false);
        self.preview_placeholder.set_visible(true);
        self.preview_connection.borrow_mut().take();
        self.set_preview_status(
            utils::text("Session ended"),
            utils::text("Choose a device to start a session"),
        );
    }

    /// Update preview text block.
    pub fn set_preview_status(&self, title: &str, body: &str) {
        self.preview_title.set_text(title);
        self.preview_body.set_text(body);
    }
}

impl Default for RemotePage {
    fn default() -> Self {
        Self::new()
    }
}
