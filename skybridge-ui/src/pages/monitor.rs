//! System Monitor Page

use gtk4::prelude::*;
use gtk4::{self as gtk};

use super::monitor_history::History;
use crate::components::build_shell_header;
use crate::settings::MonitorSettings;
use crate::utils;
use std::rc::Rc;
use std::{
    cell::{Cell, RefCell},
    time::Instant,
};

/// Snapshot used by the monitor page.
#[derive(Debug, Clone)]
pub struct MonitorSnapshot {
    /// CPU utilization percent.
    pub cpu_percent: Option<f64>,
    /// Highest busy percentage reported by a readable DRM device.
    pub gpu_percent: Option<f64>,
    /// Memory utilization percent.
    pub memory_percent: Option<f64>,
    /// Network throughput in Mbps.
    pub network_mbps: Option<f64>,
    pub network_rates: Option<(f64, f64)>,
    /// Hottest exposed hardware sensor in Celsius; absent when no reading is available.
    pub thermal_c: Option<f64>,
    pub thermal_throttled: Option<bool>,
    /// Used space of the root filesystem, as a percent of its reported total.
    pub disk_percent: Option<f64>,
    /// Highest speed reported by an exposed Linux hwmon fan.
    pub fan_rpm: Option<f64>,
    /// Headline mode label.
    pub mode_label: String,
    /// Free-form alert lines.
    pub alerts: Vec<String>,
}

impl Default for MonitorSnapshot {
    fn default() -> Self {
        Self {
            cpu_percent: None,
            gpu_percent: None,
            memory_percent: None,
            network_mbps: None,
            network_rates: None,
            thermal_c: None,
            thermal_throttled: None,
            disk_percent: None,
            fan_rpm: None,
            mode_label: utils::text("Waiting for measurements").to_string(),
            alerts: Vec::new(),
        }
    }
}

/// System monitor page skeleton.
pub struct MonitorPage {
    /// Root widget.
    pub widget: gtk::Box,
    pub header: gtk::Box,
    top_status_label: gtk::Label,
    sampling_button: gtk::Button,
    sampling_details: gtk::Label,
    cpu_value: gtk::Label,
    memory_value: gtk::Label,
    gpu_value: gtk::Label,
    network_value: gtk::Label,
    thermal_value: gtk::Label,
    disk_value: gtk::Label,
    fan_value: gtk::Label,
    summary_label: gtk::Label,
    bars: [gtk::ProgressBar; 3],
    lines: [gtk::Label; 3],
    cards: [gtk::Box; 6],
    alert_label: gtk::Label,
    settings: Rc<RefCell<MonitorSettings>>,
    graph: gtk::Box,
    plot: gtk::DrawingArea,
    history: Rc<RefCell<History>>,
    last_update: Cell<Option<Instant>>,
    active_alerts: Cell<u8>,
    last_snapshot: RefCell<MonitorSnapshot>,
}

impl MonitorPage {
    /// Create a new monitor page.
    pub fn new() -> Self {
        let root = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(0)
            .css_classes(vec!["page-root".to_string()])
            .build();

        let header = build_shell_header(
            "System Monitor",
            utils::text("Waiting for measurements"),
            "status-discovering",
        );
        let pulse = utils::image_from_icon_name("activity-symbolic");
        pulse.add_css_class("page-header-decor");
        header.actions_box.prepend(&pulse);
        root.append(&header.header);
        let top_status_label = header.status_label.clone();

        let scrolled = gtk::ScrolledWindow::builder()
            .vexpand(true)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .build();

        let content = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(16)
            .margin_start(20)
            .margin_end(20)
            .margin_top(20)
            .margin_bottom(24)
            .build();

        let cards = gtk::FlowBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .homogeneous(true)
            .min_children_per_line(1)
            .max_children_per_line(12)
            .build();
        cards.add_css_class("monitor-metrics");
        let (cpu_card, cpu_value) = Self::create_stat_card(
            "CPU",
            utils::localized_text(
                "采样区间使用率",
                "Usage over the sample interval",
                "測定間隔の使用率",
            ),
            "cpu-symbolic",
            "monitor-card monitor-cpu",
        );
        let (memory_card, memory_value) = Self::create_stat_card(
            "Memory",
            utils::localized_text("系统物理内存", "System memory", "システムメモリ"),
            "memory-symbolic",
            "monitor-card monitor-memory",
        );
        let (network_card, network_value) = Self::create_stat_card(
            "Bandwidth",
            utils::localized_text("接收与发送合计", "Received and transmitted", "送受信の合計"),
            "network-workgroup-symbolic",
            "monitor-card monitor-bandwidth",
        );
        let (thermal_card, thermal_value) = Self::create_stat_card(
            "Hottest sensor",
            utils::localized_text(
                "最高传感器温度",
                "Highest sensor reading",
                "最高センサー温度",
            ),
            "emblem-system-symbolic",
            "monitor-card monitor-thermal",
        );
        let (disk_card, disk_value) = Self::create_stat_card(
            utils::localized_text("磁盘使用率", "Disk usage", "ディスク使用率"),
            utils::localized_text("挂载点 /", "Mount point /", "マウント先 /"),
            "drive-harddisk-symbolic",
            "monitor-card monitor-disk",
        );
        let (fan_card, fan_value) = Self::create_stat_card(
            utils::localized_text("风扇转速", "Fan speed", "ファン回転数"),
            "hwmon",
            "preferences-system-symbolic",
            "monitor-card monitor-fan",
        );
        let (gpu_card, gpu_value) = Self::create_stat_card(
            "GPU",
            utils::localized_text(
                "驱动报告的使用率",
                "Driver-reported usage",
                "ドライバーの使用率",
            ),
            "cpu-symbolic",
            "monitor-card monitor-gpu",
        );
        gpu_card.set_tooltip_text(Some(utils::localized_text(
            "驱动报告的最高 GPU 使用率",
            "Highest GPU utilization reported by the driver",
            "ドライバーが報告した最大 GPU 使用率",
        )));
        for card in [
            &cpu_card,
            &memory_card,
            &disk_card,
            &network_card,
            &gpu_card,
            &thermal_card,
        ] {
            cards.insert(card, -1);
        }
        let overview = gtk::Box::new(gtk::Orientation::Vertical, 14);
        overview.add_css_class("monitor-overview");
        let heading = gtk::Label::builder()
            .label(utils::localized_text(
                "实时概览",
                "Live Snapshot",
                "ライブ概要",
            ))
            .xalign(0.)
            .build();
        heading.add_css_class("title-3");
        let toolbar = gtk::Box::new(gtk::Orientation::Horizontal, 10);
        heading.set_hexpand(true);
        toolbar.append(&heading);
        let sampling_button = gtk::Button::new();
        sampling_button.add_css_class("flat");
        sampling_button.set_valign(gtk::Align::Center);
        sampling_button.set_action_name(Some("win.toggle-monitor-sampling"));
        crate::desktop::landmark(&sampling_button, "monitor-sampling");
        crate::desktop::landmark(&overview, "monitor-overview");
        toolbar.append(&sampling_button);
        overview.append(&toolbar);
        let policy = gtk::Box::new(gtk::Orientation::Horizontal, 12);
        policy.add_css_class("monitor-sampling-policy");
        let sampling_details = gtk::Label::builder().hexpand(true).xalign(0.).build();
        let export = gtk::Button::with_label(utils::localized_text(
            "导出采样记录",
            "Export samples",
            "測定履歴を書き出す",
        ));
        export.set_action_name(Some("win.export-monitor"));
        policy.append(&sampling_details);
        policy.append(&export);
        overview.append(&policy);
        overview.append(&cards);
        content.append(&overview);

        let snapshot_panel = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(14)
            .css_classes(vec![
                "panel".to_string(),
                "ultra-thin-material".to_string(),
                "feature-panel".to_string(),
                "monitor-surface-panel".to_string(),
            ])
            .build();
        let panel_header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let panel_title = gtk::Label::builder()
            .label(utils::text("Live Snapshot"))
            .css_classes(vec!["panel-title".to_string()])
            .xalign(0.0)
            .hexpand(true)
            .build();
        let summary_label = gtk::Label::builder()
            .label("Active monitoring")
            .css_classes(vec!["caption".to_string(), "page-status".to_string()])
            .build();
        panel_header.append(&panel_title);
        panel_header.append(&summary_label);
        snapshot_panel.append(&panel_header);

        let mut bars: Vec<gtk::ProgressBar> = Vec::new();
        let mut lines: Vec<gtk::Label> = Vec::new();
        for (text, css_class) in [
            ("CPU utilization", "monitor-progress-good"),
            ("Memory utilization", "monitor-progress-accent"),
            ("Network throughput", "monitor-progress-warn"),
        ] {
            let line = gtk::Label::builder()
                .label(text)
                .xalign(0.0)
                .css_classes(vec!["monitor-line".to_string()])
                .build();
            snapshot_panel.append(&line);
            let bar = gtk::ProgressBar::builder().show_text(false).build();
            bar.add_css_class("monitor-progress");
            bar.add_css_class(css_class);
            snapshot_panel.append(&bar);
            bars.push(bar);
            lines.push(line);
        }

        let alert_label = gtk::Label::builder().xalign(0.0).wrap(true).build();
        alert_label.add_css_class("warning");
        snapshot_panel.append(&alert_label);
        content.append(&snapshot_panel);
        content.append(&fan_card);
        let history = Rc::new(RefCell::new(History::default()));
        let settings = Rc::new(RefCell::new(MonitorSettings::default()));
        let graph = gtk::Box::new(gtk::Orientation::Vertical, 6);
        graph.add_css_class("feature-panel");
        let legend = gtk::Label::new(Some(utils::localized_text(
            "CPU（蓝） · 内存（紫）",
            "CPU (blue) · memory (purple)",
            "CPU（青） · メモリ（紫）",
        )));
        legend.set_xalign(0.);
        graph.append(&legend);
        let plot = gtk::DrawingArea::builder()
            .content_height(96)
            .hexpand(true)
            .build();
        plot.update_property(&[gtk::accessible::Property::Label(utils::localized_text(
            "CPU 与内存历史趋势",
            "CPU and memory history",
            "CPU とメモリの履歴",
        ))]);
        let data = history.clone();
        let rendering = settings.clone();
        plot.set_draw_func(move |_, cr, w, h| {
            if let Err(error) = data.borrow().draw(cr, w, h, &rendering.borrow()) {
                tracing::warn!(%error,"Could not draw the host monitoring history");
            }
        });
        graph.append(&plot);
        content.append(&graph);
        scrolled.set_child(Some(&content));
        root.append(&scrolled);

        let page = Self {
            widget: root,
            header: header.header,
            top_status_label,
            sampling_button,
            sampling_details,
            cpu_value,
            memory_value,
            gpu_value,
            network_value,
            thermal_value,
            disk_value,
            fan_value,
            summary_label,
            bars: [bars.remove(0), bars.remove(0), bars.remove(0)],
            lines: [lines.remove(0), lines.remove(0), lines.remove(0)],
            cards: [
                cpu_card,
                memory_card,
                network_card,
                thermal_card,
                disk_card,
                fan_card,
            ],
            alert_label,
            settings,
            graph,
            plot,
            history,
            last_update: Cell::new(None),
            active_alerts: Cell::new(0),
            last_snapshot: RefCell::new(MonitorSnapshot::default()),
        };
        page.render(&MonitorSnapshot::default());
        page
    }

    fn create_stat_card(
        title: &str,
        subtitle: &str,
        icon_name: &str,
        extra_class: &str,
    ) -> (gtk::Box, gtk::Label) {
        let card = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .css_classes(["ultra-thin-material", "card"])
            .build();
        for class in extra_class.split_ascii_whitespace() {
            card.add_css_class(class);
        }
        let icon = utils::image_from_icon_name(icon_name);
        crate::theme::set_icon_size(&icon, 16);
        icon.add_css_class("card-icon");
        icon.set_halign(gtk::Align::Start);
        if !card.has_css_class("monitor-fan") {
            crate::desktop::landmark(&card, "monitor-metric-tile");
            crate::desktop::landmark(&icon, "monitor-metric-icon");
        }
        card.append(&icon);

        let title_label = gtk::Label::builder()
            .label(utils::text(title))
            .css_classes(vec!["card-title".to_string()])
            .xalign(0.0)
            .build();
        card.append(&title_label);

        let value_label = gtk::Label::builder()
            .label("—")
            .css_classes(vec!["card-value".to_string()])
            .xalign(0.0)
            .build();
        card.append(&value_label);
        let detail = gtk::Label::builder()
            .label(subtitle)
            .xalign(0.)
            .css_classes(["monitor-card-source"])
            .build();
        card.append(&detail);
        (card, value_label)
    }

    /// Update the shown snapshot.
    pub fn update_snapshot(&self, snapshot: &MonitorSnapshot) -> bool {
        let now = Instant::now();
        if self
            .settings
            .borrow()
            .refresh_due(self.last_update.get().map(|at| now.duration_since(at)))
        {
            self.last_update.set(Some(now));
            self.history
                .borrow_mut()
                .push(now, snapshot, &self.settings.borrow());
            if self.graph.is_visible() {
                self.plot.queue_draw();
            }
            self.last_snapshot.replace(snapshot.clone());
            let mask = self.render(snapshot);
            return mask & !self.active_alerts.replace(mask) != 0;
        }
        false
    }

    pub fn sample_due(&self, at: Instant) -> bool {
        self.settings.borrow().refresh_due(
            self.last_update
                .get()
                .map(|last| at.saturating_duration_since(last)),
        )
    }

    pub fn alert_message(&self) -> String {
        self.alert_label.text().to_string()
    }

    pub fn apply_settings(&self, settings: &MonitorSettings) {
        let previous = self.settings.replace(settings.clone());
        let interval = settings.sample_interval().as_secs_f64();
        let days = settings.history_days;
        self.sampling_details.set_text(&format!(
            "{}  {interval} s     ·     {}  {days} {}",
            utils::localized_text("采样间隔", "Sample interval", "測定間隔"),
            utils::localized_text("保留记录", "History", "履歴"),
            utils::localized_text("天", "days", "日"),
        ));
        self.history.borrow_mut().prune(Instant::now(), settings);
        self.graph
            .set_visible(settings.show_trends && (settings.show_cpu || settings.show_memory));
        self.plot.queue_draw();
        if previous.realtime != settings.realtime
            || previous.interval_seconds != settings.interval_seconds
            || previous.precision != settings.precision
        {
            self.last_update.set(None);
        }
        let visible = [
            settings.show_cpu,
            settings.show_memory,
            settings.show_network,
            settings.show_temperature,
            settings.show_disk,
            settings.show_fan,
        ];
        for (card, visible) in self.cards.iter().zip(visible) {
            if let Some(cell) = card.parent().and_downcast::<gtk::FlowBoxChild>() {
                cell.set_visible(visible);
            } else {
                card.set_visible(visible);
            }
        }
        for (i, visible) in visible.into_iter().take(3).enumerate() {
            self.lines[i].set_visible(visible);
            self.bars[i].set_visible(visible);
        }
        let mask = self.render(&self.last_snapshot.borrow());
        self.active_alerts.set(self.active_alerts.get() & mask);
    }

    pub fn history_csv(&self) -> String {
        let mut history = self.history.borrow_mut();
        history.prune(Instant::now(), &self.settings.borrow());
        history.csv()
    }
    pub fn clear_history(&self) {
        self.history.borrow_mut().clear();
        self.plot.queue_draw();
    }

    fn render(&self, snapshot: &MonitorSnapshot) -> u8 {
        let number = |value: Option<f64>, unit: &str| {
            value
                .map(|v| format!("{v:.1}{unit}"))
                .unwrap_or_else(|| "—".into())
        };
        self.cpu_value.set_text(&number(snapshot.cpu_percent, "%"));
        self.gpu_value.set_text(&number(snapshot.gpu_percent, "%"));
        self.memory_value
            .set_text(&number(snapshot.memory_percent, "%"));
        self.network_value
            .set_text(&number(snapshot.network_mbps, " Mb/s"));
        self.thermal_value
            .set_text(&number(snapshot.thermal_c, "°C"));
        self.disk_value
            .set_text(&number(snapshot.disk_percent, "%"));
        self.fan_value.set_text(
            &snapshot
                .fan_rpm
                .map_or_else(|| "—".into(), |v| format!("{v:.0} RPM")),
        );
        self.summary_label
            .set_text(utils::text("Host measurements"));
        let settings = self.settings.borrow();
        self.sampling_button.set_label(if settings.realtime {
            utils::localized_text("停止监控", "Stop monitoring", "監視を停止")
        } else {
            utils::localized_text("开始监控", "Start monitoring", "監視を開始")
        });
        self.top_status_label.set_text(if settings.realtime {
            &snapshot.mode_label
        } else {
            utils::localized_text("监控已暂停", "Monitoring paused", "監視を一時停止中")
        });
        let mut alerts = Vec::new();
        let mut active = 0u8;
        if settings.realtime && settings.alerts {
            if settings.throttle_alerts && snapshot.thermal_throttled == Some(true) {
                active |= 1 << 5;
                alerts.push(
                    utils::localized_text(
                        "CPU 发生热节流",
                        "CPU thermal throttling detected",
                        "CPUのサーマルスロットリングを検出",
                    )
                    .into(),
                );
            }
            for (index, (value, threshold, name, unit)) in [
                (snapshot.cpu_percent, settings.cpu_threshold, "CPU", "%"),
                (
                    snapshot.memory_percent,
                    settings.memory_threshold,
                    utils::text("Memory"),
                    "%",
                ),
                (
                    snapshot.thermal_c.filter(|_| settings.temperature_alerts),
                    settings.temperature_threshold,
                    utils::text("Thermal"),
                    "°C",
                ),
                (
                    snapshot.disk_percent,
                    settings.disk_threshold,
                    utils::localized_text("磁盘", "Disk", "ディスク"),
                    "%",
                ),
                (
                    snapshot.fan_rpm.filter(|_| settings.fan_alerts),
                    settings.fan_threshold,
                    utils::localized_text("风扇", "Fan", "ファン"),
                    " RPM",
                ),
            ]
            .into_iter()
            .enumerate()
            {
                if let Some(value) = value.filter(|v| v.is_finite() && *v >= f64::from(threshold)) {
                    active |= 1 << index;
                    alerts.push(format!("{name} {value:.1}{unit} ≥ {threshold}{unit}"));
                }
            }
        }
        self.alert_label.set_visible(!alerts.is_empty());
        self.alert_label.set_text(&alerts.join(" · "));
        for (bar, value) in self.bars.iter().zip([
            snapshot.cpu_percent.map(|v| v / 100.0),
            snapshot.memory_percent.map(|v| v / 100.0),
            None,
        ]) {
            bar.set_visible(value.is_some());
            if let Some(value) = value {
                bar.set_fraction(value.clamp(0.0, 1.0));
            }
        }
        for (index, line) in self.lines.iter().enumerate() {
            line.set_text(snapshot.alerts.get(index).map(String::as_str).unwrap_or(""));
        }
        active
    }
}

impl Default for MonitorPage {
    fn default() -> Self {
        Self::new()
    }
}
