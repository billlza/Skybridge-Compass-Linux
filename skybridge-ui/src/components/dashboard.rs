use gtk4::prelude::*;
use gtk4::{self as gtk};

use super::shell::ShellVariant;

pub struct DashboardScaffoldParts {
    pub widget: gtk::Box,
    pub stats_row: gtk::Box,
    pub hero_slot: gtk::Box,
    pub panel_grid: gtk::Grid,
    pub top_left_slot: gtk::Box,
    pub top_right_slot: gtk::Box,
    pub bottom_left_slot: gtk::Box,
    pub bottom_right_slot: gtk::Box,
}

pub fn build_dashboard_scaffold(variant: ShellVariant) -> DashboardScaffoldParts {
    let (section_spacing, card_spacing) = match variant {
        ShellVariant::Runtime => (24, 20),
        ShellVariant::Capture => (16, 16),
    };

    let widget = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(section_spacing)
        .css_classes(vec!["dashboard-scaffold".to_string()])
        .build();

    let stats_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(card_spacing)
        .homogeneous(true)
        .css_classes(vec!["dashboard-stats-row".to_string()])
        .build();
    widget.append(&stats_row);

    let hero_slot = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .css_classes(vec!["dashboard-hero-slot".to_string()])
        .build();
    widget.append(&hero_slot);

    let panel_grid = gtk::Grid::builder()
        .column_spacing(card_spacing)
        .row_spacing(card_spacing)
        .vexpand(true)
        .column_homogeneous(true)
        .css_classes(vec!["dashboard-panel-grid".to_string()])
        .build();

    let top_left_slot = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .hexpand(true)
        .vexpand(true)
        .css_classes(vec![
            "dashboard-grid-slot".to_string(),
            "dashboard-grid-slot-tl".to_string(),
        ])
        .build();

    let top_right_slot = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .hexpand(true)
        .vexpand(true)
        .css_classes(vec![
            "dashboard-grid-slot".to_string(),
            "dashboard-grid-slot-tr".to_string(),
        ])
        .build();

    let bottom_left_slot = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .hexpand(true)
        .vexpand(true)
        .css_classes(vec![
            "dashboard-grid-slot".to_string(),
            "dashboard-grid-slot-bl".to_string(),
        ])
        .build();

    let bottom_right_slot = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(0)
        .hexpand(true)
        .vexpand(true)
        .css_classes(vec![
            "dashboard-grid-slot".to_string(),
            "dashboard-grid-slot-br".to_string(),
        ])
        .build();

    if matches!(variant, ShellVariant::Capture) {
        panel_grid.set_column_homogeneous(false);
        top_right_slot.set_hexpand(false);
        top_right_slot.set_width_request(400);
    }

    panel_grid.attach(&top_left_slot, 0, 0, 1, 1);
    panel_grid.attach(&top_right_slot, 1, 0, 1, 1);
    panel_grid.attach(&bottom_left_slot, 0, 1, 1, 1);
    panel_grid.attach(&bottom_right_slot, 1, 1, 1, 1);
    widget.append(&panel_grid);

    DashboardScaffoldParts {
        widget,
        stats_row,
        hero_slot,
        panel_grid,
        top_left_slot,
        top_right_slot,
        bottom_left_slot,
        bottom_right_slot,
    }
}
