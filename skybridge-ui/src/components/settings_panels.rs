use gtk4::prelude::*;
use gtk4::{self as gtk};

use super::{
    AccountSummaryRowModel, AccountSummaryRowParts, GlassPanelParts, SettingsRowModel,
    SettingsValueRowParts, ShellVariant, build_account_summary_row_with_variant, build_glass_panel,
    build_settings_row_with_variant, build_settings_value_row_with_variant,
};

#[derive(Debug, Clone)]
pub struct AccountOverviewModel<'a> {
    pub avatar_text: &'a str,
    pub title: &'a str,
    pub subtitle: &'a str,
    pub action_label: &'a str,
    pub action_destructive: bool,
    pub capture_action_class: &'a str,
    pub sync_title: &'a str,
    pub sync_value: &'a str,
    pub sync_accessory_icon_name: Option<&'a str>,
    pub sync_accessory_tooltip: Option<&'a str>,
}

pub struct AccountOverviewPanelParts {
    pub widget: gtk::Box,
    pub summary_label: gtk::Label,
    pub account_row: AccountSummaryRowParts,
    pub sync_row: SettingsValueRowParts,
}

pub fn build_settings_rows_panel_with_variant(
    variant: ShellVariant,
    title: &str,
    summary: Option<&str>,
    rows: &[SettingsRowModel<'_>],
    extra_classes: &[&str],
) -> GlassPanelParts {
    let panel = build_glass_panel(variant, title, summary, extra_classes);
    for model in rows {
        let row = build_settings_row_with_variant(variant, model);
        if matches!(variant, ShellVariant::Runtime) {
            row.add_css_class("settings-summary-row");
        }
        panel.content.append(&row);
    }
    panel
}

pub fn build_account_overview_panel_with_variant(
    variant: ShellVariant,
    title: &str,
    summary: Option<&str>,
    model: &AccountOverviewModel<'_>,
    extra_classes: &[&str],
) -> AccountOverviewPanelParts {
    let panel = build_glass_panel(variant, title, summary, extra_classes);

    let account_row = build_account_summary_row_with_variant(
        variant,
        &AccountSummaryRowModel {
            avatar_text: model.avatar_text,
            title: model.title,
            subtitle: model.subtitle,
            action_label: model.action_label,
            action_destructive: model.action_destructive,
            capture_action_class: model.capture_action_class,
        },
    );
    panel.content.append(&account_row.widget);

    let sync_row = build_settings_value_row_with_variant(
        variant,
        &SettingsRowModel {
            title: model.sync_title,
            value: model.sync_value,
            accessory_icon_name: model.sync_accessory_icon_name,
            accessory_tooltip: model.sync_accessory_tooltip,
        },
    );
    if matches!(variant, ShellVariant::Runtime) {
        sync_row.widget.add_css_class("settings-summary-row");
    }
    panel.content.append(&sync_row.widget);

    AccountOverviewPanelParts {
        widget: panel.widget,
        summary_label: panel.summary_label,
        account_row,
        sync_row,
    }
}
