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

/// Local and cross-network desktop sessions with one search and selection surface.
pub struct RemotePage {
    /// Root widget.
    pub widget: gtk::Box,
    pub header: gtk::Box,
    pub open_preview: gtk::Button,
    pub new_connection: gtk::Button,
    /// Visible only when a nearby desktop service has been resolved.
    pub paired_desktop: gtk::Button,
    /// Start or end a locally approved invitation to this screen.
    pub share_desktop: gtk::Button,
    pub manual_controls: gtk::Box,
    peer_sessions: std::cell::RefCell<Vec<RemoteSessionSummary>>,
    manual_sessions: std::cell::RefCell<Vec<RemoteSessionSummary>>,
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
    session_search: gtk::SearchEntry,
    recent_heading: gtk::Label,
    recent_sessions: gtk::Box,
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

        let primary_session_value = gtk::Label::builder()
            .label(utils::text("No active session"))
            .xalign(0.)
            .build();
        let primary_session_note = gtk::Label::builder()
            .label(utils::text("Choose a device to start a session"))
            .xalign(0.)
            .wrap(true)
            .build();
        primary_session_note.add_css_class("dim-label");
        sessions_panel.append(&primary_session_value);
        sessions_panel.append(&primary_session_note);
        let discovery_label = utils::localized_text(
            "从设备发现连接",
            "Connect from Device Discovery",
            "デバイス検出から接続",
        );
        let connect_now = Self::discovery_button(discovery_label);
        connect_now.set_halign(gtk::Align::Start);
        crate::desktop::landmark(&connect_now, "remote-discovery");
        sessions_panel.append(&connect_now);
        let session_list = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .build();
        let rail = gtk::Box::new(gtk::Orientation::Vertical, 12);
        rail.add_css_class("remote-side-panel");
        let session_search = gtk::SearchEntry::builder()
            .placeholder_text(utils::localized_text(
                "搜索会话",
                "Search sessions",
                "セッションを検索",
            ))
            .build();
        rail.append(&session_search);
        let roster_title = gtk::Label::builder()
            .label(utils::text("Remote Sessions"))
            .xalign(0.)
            .build();
        roster_title.add_css_class("heading");
        rail.append(&roster_title);
        rail.append(&session_list);
        session_search.set_widget_name("remote-session-search");
        let recent_heading = gtk::Label::builder()
            .label(utils::localized_text(
                "最近连接",
                "Recent connections",
                "最近の接続",
            ))
            .xalign(0.)
            .visible(false)
            .build();
        recent_heading.add_css_class("heading");
        let recent_sessions = gtk::Box::new(gtk::Orientation::Vertical, 12);
        recent_sessions.set_widget_name("remote-recent-list");
        recent_sessions.set_visible(false);
        rail.append(&recent_heading);
        rail.append(&recent_sessions);
        let recent = recent_sessions.downgrade();
        let roster = session_list.downgrade();
        session_search.connect_search_changed(move |entry| {
            if let Some(list) = roster.upgrade() {
                Self::filter_session_rows(&list, &entry.text());
            }
            if let Some(list) = recent.upgrade() {
                Self::filter_session_rows(&list, &entry.text());
            }
        });
        let spacer = gtk::Box::new(gtk::Orientation::Vertical, 0);
        spacer.set_vexpand(true);
        rail.append(&spacer);
        let connect = gtk::Button::with_label(utils::localized_text(
            "新建连接",
            "New connection",
            "新しい接続",
        ));
        connect.add_css_class("settings-small-button");
        crate::desktop::landmark(&connect, "remote-new");
        connect.set_halign(gtk::Align::Start);
        crate::desktop::landmark(&rail, "remote-rail");
        let paired_desktop = gtk::Button::with_label(utils::localized_text(
            "局域网桌面",
            "LAN desktop",
            "LAN デスクトップ",
        ));
        paired_desktop.add_css_class("settings-small-button");
        paired_desktop.set_halign(gtk::Align::Start);
        paired_desktop.set_visible(false);
        rail.append(&paired_desktop);
        let share_desktop = gtk::Button::with_label(utils::localized_text(
            "共享本机屏幕",
            "Share this screen",
            "この画面を共有",
        ));
        share_desktop.add_css_class("settings-small-button");
        share_desktop.set_halign(gtk::Align::Start);
        share_desktop.set_visible(false);
        rail.append(&share_desktop);
        rail.append(&connect);

        let manual_controls = gtk::Box::new(gtk::Orientation::Vertical, 8);
        manual_controls.set_visible(false);
        sessions_panel.append(&manual_controls);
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
        crate::theme::set_icon_size(&preview_icon, 64);
        preview_icon.set_halign(gtk::Align::Center);
        crate::desktop::landmark(&preview_icon, "remote-preview-icon");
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
        let choose = Self::discovery_button(discovery_label);
        choose.set_halign(gtk::Align::Center);
        preview.append(&choose);
        preview_panel.append(&preview);
        let preview_picture = gtk::Picture::builder()
            .can_shrink(true)
            .content_fit(gtk::ContentFit::Contain)
            .height_request(250)
            .visible(false)
            .build();
        preview_panel.append(&preview_picture);
        content.append(&preview_panel);

        content.set_margin_start(20);
        content.set_margin_end(0);
        content.set_margin_top(0);
        content.set_margin_bottom(0);
        scrolled.set_hexpand(true);
        scrolled.set_child(Some(&content));
        let rail_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::External)
            .min_content_width(272)
            .max_content_width(272)
            .hexpand(false)
            .child(&rail)
            .build();
        rail_scroll.add_css_class("remote-session-rail");
        // The Mac session list is 240 points wide with 16 points of padding per side.
        crate::theme::register_scaled_size(&rail_scroll, Some(272), None);
        let columns = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        columns.set_vexpand(true);
        columns.add_css_class("remote-layout");
        columns.append(&rail_scroll);
        columns.append(&scrolled);
        root.append(&columns);

        Self {
            widget: root,
            header: header.header,
            open_preview,
            new_connection: connect,
            paired_desktop,
            share_desktop,
            manual_controls,
            peer_sessions: Default::default(),
            manual_sessions: Default::default(),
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
            session_search,
            recent_heading,
            recent_sessions,
        }
    }

    /// Exact owner of the frame currently shown in the inline preview.
    pub fn preview_connection_id(&self) -> Option<String> {
        self.preview_connection.borrow().clone()
    }

    fn discovery_button(label: &str) -> gtk::Button {
        let button = gtk::Button::with_label(label);
        button.add_css_class("settings-small-button");
        button.set_action_name(Some("app.navigate"));
        button.set_action_target_value(Some(&"devices".to_variant()));
        button
    }

    fn filter_session_rows(list: &gtk::Box, search: &str) {
        let query = search.trim().to_lowercase();
        let mut child = list.first_child();
        while let Some(widget) = child {
            child = widget.next_sibling();
            let matches = query.is_empty()
                || widget
                    .downcast_ref::<gtk::Label>()
                    .is_some_and(|label| label.text().to_lowercase().contains(&query))
                || widget
                    .tooltip_text()
                    .is_some_and(|s| s.to_lowercase().contains(&query));
            widget.set_visible(matches);
        }
    }

    /// Retain display text only for confirmed manual sessions in this sign-in.
    /// Reopening the form grants no reuse of a destination or its credentials.
    pub fn record_manual_close(
        &self,
        title: &str,
        protocol: &str,
    ) -> Result<(), gtk::glib::BoolError> {
        let closed = gtk::glib::DateTime::now_local()?.format("%x %H:%M")?;
        let row = gtk::Box::new(gtk::Orientation::Vertical, 4);
        row.set_widget_name("remote-recent-row");
        row.set_tooltip_text(Some(&format!("{title} · {protocol} · {closed}")));
        for value in [title, &format!("{protocol} · {closed}")] {
            let label = gtk::Label::builder()
                .label(value)
                .xalign(0.)
                .ellipsize(gtk::pango::EllipsizeMode::End)
                .max_width_chars(20)
                .build();
            row.append(&label);
        }
        let actions = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let reconnect =
            gtk::Button::with_label(utils::localized_text("重新连接", "Reconnect", "再接続"));
        reconnect.set_widget_name("remote-recent-open");
        let open = self.new_connection.downgrade();
        let selected = row.downgrade();
        reconnect.connect_clicked(move |_| {
            if let Some(button) = open.upgrade()
                && selected.upgrade().is_some_and(|row| row.parent().is_some())
            {
                button.emit_clicked();
            }
        });
        let remove = gtk::Button::from_icon_name("edit-delete-symbolic");
        remove.set_widget_name("remote-recent-remove");
        let label = utils::localized_text(
            "从最近连接移除",
            "Remove from recent connections",
            "履歴から削除",
        );
        remove.set_tooltip_text(Some(label));
        remove.update_property(&[gtk::accessible::Property::Label(label)]);
        let list = self.recent_sessions.downgrade();
        let selected = row.downgrade();
        let heading = self.recent_heading.downgrade();
        remove.connect_clicked(move |_| {
            if let (Some(list), Some(row), Some(title)) =
                (list.upgrade(), selected.upgrade(), heading.upgrade())
                && row.parent().is_some()
            {
                list.remove(&row);
                let any = list.first_child().is_some();
                title.set_visible(any);
                list.set_visible(any);
            }
        });
        actions.append(&reconnect);
        actions.append(&remove);
        row.append(&actions);
        self.recent_sessions.prepend(&row);
        // Bound both UI objects and target names retained in memory.
        if self.recent_sessions.observe_children().n_items() > 32
            && let Some(oldest) = self.recent_sessions.last_child()
        {
            self.recent_sessions.remove(&oldest);
        }
        self.recent_heading.set_visible(true);
        self.recent_sessions.set_visible(true);
        Self::filter_session_rows(&self.recent_sessions, &self.session_search.text());
        Ok(())
    }

    pub fn clear_manual_history(&self) {
        while let Some(child) = self.recent_sessions.first_child() {
            self.recent_sessions.remove(&child);
        }
        self.recent_heading.set_visible(false);
        self.recent_sessions.set_visible(false);
    }

    /// Update the projection of actual media owners; a paired peer alone is not a stream.
    pub fn update_sessions(&self, sessions: &[RemoteSessionSummary]) {
        self.peer_sessions.replace(sessions.to_vec());
        self.render_sessions();
    }
    /// Preserve the projection of concurrent authenticated P2P sessions.
    pub fn update_manual_sessions(&self, sessions: Vec<RemoteSessionSummary>) {
        self.manual_sessions.replace(sessions);
        self.render_sessions();
    }
    fn render_sessions(&self) {
        let mut sessions = self.peer_sessions.borrow().clone();
        sessions.extend_from_slice(&self.manual_sessions.borrow());
        while let Some(child) = self.session_list.first_child() {
            self.session_list.remove(&child);
        }
        for session in &sessions {
            let row = gtk::Label::builder()
                .label(format!("{} · {}", session.title, session.state))
                .xalign(0.0)
                .wrap(true)
                .wrap_mode(gtk::pango::WrapMode::WordChar)
                .max_width_chars(24)
                .build();
            row.set_tooltip_text(Some(&session.subtitle));
            self.session_list.append(&row);
        }
        Self::filter_session_rows(&self.session_list, &self.session_search.text());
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
