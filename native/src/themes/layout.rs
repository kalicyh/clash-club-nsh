use super::{Plot, Plugin, valid_label};
use crate::engine::{
    events::Page,
    probe::{ServiceId, Target, registry::MAX_CUSTOM_SERVICES},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Responsive<T> {
    pub wide: T,
    pub compact: T,
}

impl<T> Responsive<T> {
    pub fn at(&self, compact: bool) -> &T {
        if compact { &self.compact } else { &self.wide }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WindowBackdrop {
    #[default]
    None,
    Window,
    Sidebar,
    Popover,
    Hud,
}

impl WindowBackdrop {
    pub fn to_desktop(self) -> nsh_core::desktop::Backdrop {
        use nsh_core::desktop::Backdrop;
        match self {
            Self::None => Backdrop::None,
            Self::Window => Backdrop::Window,
            Self::Sidebar => Backdrop::Sidebar,
            Self::Popover => Backdrop::Popover,
            Self::Hud => Backdrop::Hud,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BackdropMaterial {
    Titlebar,
    Selection,
    Menu,
    Popover,
    Sidebar,
    HeaderView,
    Sheet,
    WindowBackground,
    HudWindow,
    #[serde(rename = "fullScreenUI")]
    FullScreenUI,
    ToolTip,
    ContentBackground,
    UnderWindowBackground,
    UnderPageBackground,
}

impl BackdropMaterial {
    pub fn to_macos(self) -> nsh_core::MacOsBackdropMaterial {
        use nsh_core::MacOsBackdropMaterial as M;
        match self {
            Self::Titlebar => M::Titlebar,
            Self::Selection => M::Selection,
            Self::Menu => M::Menu,
            Self::Popover => M::Popover,
            Self::Sidebar => M::Sidebar,
            Self::HeaderView => M::HeaderView,
            Self::Sheet => M::Sheet,
            Self::WindowBackground => M::WindowBackground,
            Self::HudWindow => M::HudWindow,
            Self::FullScreenUI => M::FullScreenUI,
            Self::ToolTip => M::ToolTip,
            Self::ContentBackground => M::ContentBackground,
            Self::UnderWindowBackground => M::UnderWindowBackground,
            Self::UnderPageBackground => M::UnderPageBackground,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BackdropBlending {
    WithinWindow,
    #[default]
    BehindWindow,
}

impl BackdropBlending {
    pub fn to_macos(self) -> nsh_core::MacOsBackdropBlending {
        match self {
            Self::WithinWindow => nsh_core::MacOsBackdropBlending::WithinWindow,
            Self::BehindWindow => nsh_core::MacOsBackdropBlending::BehindWindow,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GlassStyle {
    Regular,
    Clear,
    RegularInteractive,
}

impl GlassStyle {
    pub fn to_nsh(self) -> nsh_core::Glass {
        match self {
            Self::Regular => nsh_core::GlassEffect::Regular.into(),
            Self::Clear => nsh_core::GlassEffect::Clear.into(),
            Self::RegularInteractive => nsh_core::GlassEffect::Regular.interactive(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Frame {
    #[serde(default)]
    pub top: Vec<Widget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidebar: Option<Widget>,
    #[serde(
        default,
        rename = "topBackdrop",
        skip_serializing_if = "Option::is_none"
    )]
    pub top_backdrop: Option<BackdropMaterial>,
    #[serde(default, rename = "topGlass", skip_serializing_if = "Option::is_none")]
    pub top_glass: Option<GlassStyle>,
    #[serde(
        default,
        rename = "topBgAlpha",
        skip_serializing_if = "Option::is_none"
    )]
    pub top_bg_alpha: Option<f32>,
    #[serde(default, rename = "topBorder", skip_serializing_if = "Option::is_none")]
    pub top_border: Option<bool>,
    #[serde(default, rename = "topBar", skip_serializing_if = "Option::is_none")]
    pub top_bar: Option<bool>,
    pub body: Widget,
    #[serde(default)]
    pub pages: BTreeMap<Page, Widget>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NodeField {
    State,
    Name,
    Protocol,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRow {
    pub columns: u8,
    pub fields: [NodeField; 3],
    #[serde(default)]
    pub solid: bool,
}

impl NodeRow {
    pub(super) fn validate(self) -> Result<()> {
        ensure!((1..=5).contains(&self.columns), "节点列数范围 1–5");
        let [a, b, c] = self.fields;
        ensure!(
            a != b && a != c && b != c,
            "节点行需要 state、name、protocol 各一个"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Tone {
    Ink,
    Muted,
    Accent,
    Download,
    Upload,
    Canvas,
    Surface,
    Inset,
    Tint,
    Primary,
    OnPrimary,
    Rail,
    OnRail,
    RailMuted,
    RailAccent,
    Border,
    Ring,
    Good,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reading {
    Download,
    Upload,
    Connections,
    Memory,
    Status,
    Mode,
    Profile,
    Core,
    DownloadTotal,
    UploadTotal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Condition {
    Running,
    Configured,
    Dark,
    SystemProxy,
    Tun,
    Setting(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Destination {
    Builtin(Page),
    Custom(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SettingsItem {
    Appearance,
    LaunchAtLogin,
    AutoStartCore,
    TraySpeed,
    TrafficLogger,
    AutoCloseConnection,
    UserAgents,
    Updates,
    Mcp,
    Backup,
    About,
    #[serde(untagged)]
    Link(Destination),
}

pub const DEFAULT_SETTINGS: &[SettingsItem] = {
    use SettingsItem::*;
    &[
        Appearance,
        Link(Destination::Builtin(Page::Themes)),
        LaunchAtLogin,
        AutoStartCore,
        TraySpeed,
        TrafficLogger,
        AutoCloseConnection,
        Link(Destination::Builtin(Page::Mitm)),
        Link(Destination::Builtin(Page::Tailscale)),
        Link(Destination::Builtin(Page::Plugins)),
        UserAgents,
        Updates,
        Mcp,
        Backup,
        About,
    ]
};

impl Destination {
    pub(crate) fn resolve(&self, theme: &Plugin) -> Option<Page> {
        match self {
            Self::Builtin(Page::Custom(_)) => None,
            Self::Builtin(page) => Some(*page),
            Self::Custom(key) => {
                let id = key.strip_prefix("custom:")?;
                let index = theme.pages.keys().position(|k| k == id)?;
                Some(Page::Custom(index as u8))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PageIcon {
    #[default]
    Grid,
    Sliders,
    Bookmark,
    Layers,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomPage {
    pub title: String,
    #[serde(default)]
    pub icon: PageIcon,
    pub layouts: Responsive<Vec<Widget>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub label: String,
    pub default: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Preview {
    Rules,
    Dns,
    Overrides,
    Proxy,
    Tun,
    Core,
    Sniffer,
    Mitm,
    Tailscale,
    Navigation,
    Portrait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Slot {
    Brand,
    Modes,
    Power,
    Subscription,
    Switches,
    Status,
    Title,
    Commands,
    Pin,
    Sidebar,
    Profile,
    Traffic,
    Controls,
    Check,
    Restart,
    Reload,
    Engine,
    Segments,
    Network,
    CurrentRoute,
    Routes,
    Node,
    Exit,
    Services,
    Quota,
    Themes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Artwork {
    Sunset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Counter {
    Download,
    Upload,
    Connections,
    DownloadCard,
    UploadCard,
    ConnectionsInline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Nav {
    Tab,
    Pill,
    Icon,
    Tile,
    Button,
    Sidebar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NavRing {
    None,
    Hover,
    Always,
    Selected,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct NavOptions {
    pub ring: Option<NavRing>,
    pub ring_width: Option<f32>,
    pub radius: Option<u8>,
    pub ring_color: Option<Tone>,
    pub hover_ring_color: Option<Tone>,
    pub hover_bg: Option<Tone>,
    pub transition_ms: Option<u16>,
}

impl NavOptions {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.ring_width.is_none_or(|n| (0.5..=6.).contains(&n)),
            "导航描边宽度范围 0.5–6 px"
        );
        ensure!(self.radius.is_none_or(|n| n <= 64), "导航圆角最多 64 px");
        ensure!(
            self.transition_ms.is_none_or(|n| n <= 1000),
            "导航过渡时间最多 1000 ms"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Align {
    Start,
    Center,
    End,
    Stretch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Justify {
    Start,
    Center,
    End,
    Between,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BoxStyle {
    pub bg: Option<Tone>,
    #[serde(rename = "bgAlpha", skip_serializing_if = "Option::is_none")]
    pub bg_alpha: Option<f32>,
    pub border: Option<Tone>,
    pub radius: Option<u8>,
    pub padding: Option<u8>,
    pub gap: Option<u8>,
    pub width: Option<u16>,
    #[serde(rename = "widthPercent")]
    pub width_percent: Option<u8>,
    pub height: Option<u16>,
    pub grow: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scroll: bool,
    pub align: Option<Align>,
    pub justify: Option<Justify>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backdrop: Option<BackdropMaterial>,
    #[serde(rename = "backdropBlending", skip_serializing_if = "Option::is_none")]
    pub backdrop_blending: Option<BackdropBlending>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub glass: Option<GlassStyle>,
    #[serde(rename = "glassTint", skip_serializing_if = "Option::is_none")]
    pub glass_tint: Option<Tone>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct CounterOptions {
    pub label: Option<String>,
    pub tone: Option<Tone>,
    pub bg: Option<Tone>,
    pub bg_alpha: Option<f32>,
    pub border: Option<Tone>,
    pub radius: Option<u8>,
    pub padding: Option<u8>,
    pub glass: Option<GlassStyle>,
    pub hover_alpha: Option<f32>,
    pub show_icon: Option<bool>,
    pub show_total: Option<bool>,
    pub show_chart: Option<bool>,
    pub chart_style: Option<Plot>,
    pub chart_height: Option<u16>,
}

impl CounterOptions {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.label.as_deref().is_none_or(|s| valid_label(s, 32)),
            "计数器标题限 1–32 字"
        );
        ensure!(
            self.bg_alpha
                .is_none_or(|a| a.is_finite() && (0.0..=1.0).contains(&a)),
            "计数器背景透明度范围 0–1"
        );
        ensure!(
            self.hover_alpha
                .is_none_or(|a| a.is_finite() && (0.0..=1.0).contains(&a)),
            "悬停透明度范围 0–1"
        );
        ensure!(
            self.radius.is_none_or(|n| n <= 32) && self.padding.is_none_or(|n| n <= 32),
            "计数器圆角与内边距最多 32"
        );
        ensure!(
            self.chart_height.is_none_or(|h| (20..=160).contains(&h)),
            "计数器图表高度范围 20–160"
        );
        if let Some(chart) = &self.chart_style {
            chart.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceLayout {
    pub items: Vec<ServiceId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<u8>,
    pub columns: u8,
    pub show_ip: bool,
    pub show_region: bool,
    pub show_icon: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub show_header: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub show_status: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub gap: Option<u8>,
    pub icon_size: Option<u8>,
    pub font_size: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_bg: Option<Tone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_bg_alpha: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_border: Option<Tone>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_radius: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_padding: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub card_glass: Option<GlassStyle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hover_alpha: Option<f32>,
}

impl Default for ServiceLayout {
    fn default() -> Self {
        Self {
            items: Target::SERVICES[..4]
                .iter()
                .copied()
                .map(ServiceId::Builtin)
                .collect(),
            limit: None,
            columns: 2,
            show_ip: true,
            show_region: true,
            show_icon: true,
            show_header: None,
            show_status: None,
            title: None,
            gap: None,
            icon_size: None,
            font_size: None,
            card_bg: None,
            card_bg_alpha: None,
            card_border: None,
            card_radius: None,
            card_padding: None,
            card_glass: None,
            hover_alpha: None,
        }
    }
}

impl ServiceLayout {
    pub(crate) fn visible_count(&self) -> usize {
        self.limit.map_or(self.items.len(), usize::from)
    }

    pub(crate) fn complete_order(items: &[ServiceId]) -> Vec<ServiceId> {
        let mut order = Vec::with_capacity(items.len().max(Target::SERVICES.len()));
        let mut custom_count = 0usize;
        for id in items.iter().cloned() {
            let valid = match &id {
                ServiceId::Builtin(Target::Exit) => false,
                ServiceId::Builtin(_) => true,
                ServiceId::Custom(slug) => {
                    custom_count < MAX_CUSTOM_SERVICES && ServiceId::is_valid_custom_slug(slug)
                }
            };
            if valid && !order.contains(&id) {
                if id.is_custom() {
                    custom_count += 1;
                }
                order.push(id);
            }
        }
        for builtin in ServiceId::builtin_services() {
            if !order.contains(&builtin) {
                order.push(builtin);
            }
        }
        order
    }

    fn validate(&self) -> Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        ensure!(
            !self.items.is_empty()
                && self
                    .items
                    .iter()
                    .all(|id| id.as_builtin_service().is_some() && seen.insert(id)),
            "服务列表需要 1–{} 个不同的内置服务",
            Target::SERVICES.len()
        );
        ensure!(
            (1..=self.items.len()).contains(&self.visible_count()),
            "概览展示数量需要在 1 到服务列表长度之间"
        );
        ensure!((1..=4).contains(&self.columns), "服务卡片列数范围 1–4");
        ensure!(self.gap.is_none_or(|n| n <= 64), "服务卡片间距最多 64");
        ensure!(
            self.icon_size.is_none_or(|n| (12..=40).contains(&n)),
            "服务图标大小范围 12–40"
        );
        ensure!(
            self.font_size.is_none_or(|n| (10..=24).contains(&n)),
            "服务字号范围 10–24"
        );
        ensure!(
            self.title.as_deref().is_none_or(|s| valid_label(s, 40)),
            "服务标题限 1–40 字"
        );
        ensure!(
            self.card_bg_alpha
                .is_none_or(|a| a.is_finite() && (0.0..=1.0).contains(&a))
                && self
                    .hover_alpha
                    .is_none_or(|a| a.is_finite() && (0.0..=1.0).contains(&a)),
            "服务卡片透明度范围 0–1"
        );
        ensure!(
            self.card_radius.is_none_or(|n| n <= 32) && self.card_padding.is_none_or(|n| n <= 32),
            "服务卡片圆角与内边距最多 32"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum Widget {
    Row {
        style: BoxStyle,
        children: Vec<Widget>,
    },
    Stack {
        style: BoxStyle,
        children: Vec<Widget>,
    },
    Section {
        title: String,
        #[serde(default)]
        expanded: bool,
        children: Vec<Widget>,
    },
    Card {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<Destination>,
        style: BoxStyle,
        children: Vec<Widget>,
    },
    Banner {
        artwork: Artwork,
        content: Box<Widget>,
    },
    Text {
        text: String,
        tone: Tone,
        size: u8,
        bold: bool,
    },
    Value {
        key: Reading,
        tone: Tone,
        size: u8,
        bold: bool,
    },
    Metric {
        key: Reading,
    },
    Counter {
        key: Counter,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        options: Option<Box<CounterOptions>>,
    },
    Chart {
        style: Option<Plot>,
        height: u16,
        #[serde(default)]
        stretch: bool,
    },
    Link {
        page: Destination,
        style: Nav,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        options: Option<NavOptions>,
    },
    Preview {
        kind: Preview,
    },
    NavOrder,
    Setting {
        key: String,
    },
    Slot {
        name: Slot,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        options: Option<Box<ServiceLayout>>,
    },
    When {
        condition: Condition,
        yes: Box<Widget>,
        no: Box<Widget>,
    },
    Spacer,
    Page,
}

impl Widget {
    fn any(&self, test: fn(&Widget) -> bool) -> bool {
        test(self)
            || match self {
                Self::Row { children, .. }
                | Self::Stack { children, .. }
                | Self::Card { children, .. }
                | Self::Section { children, .. } => children.iter().any(|w| w.any(test)),
                Self::Banner { content, .. } => content.any(test),
                Self::When { yes, no, .. } => yes.any(test) || no.any(test),
                _ => false,
            }
    }

    pub(crate) fn needs_routes(&self) -> bool {
        self.any(|w| {
            matches!(
                w,
                Self::Slot {
                    name: Slot::Routes
                        | Slot::CurrentRoute
                        | Slot::Node
                        | Slot::Exit
                        | Slot::Services,
                    ..
                }
            )
        })
    }

    fn needs_summary(&self) -> bool {
        self.any(|w| match w {
            Self::Metric { key } | Self::Value { key, .. } => matches!(
                key,
                Reading::Connections
                    | Reading::Memory
                    | Reading::DownloadTotal
                    | Reading::UploadTotal
            ),
            Self::Counter {
                key:
                    Counter::Connections
                    | Counter::ConnectionsInline
                    | Counter::DownloadCard
                    | Counter::UploadCard,
                ..
            }
            | Self::Slot {
                name: Slot::Traffic | Slot::Status,
                ..
            } => true,
            _ => false,
        })
    }
}

impl Plugin {
    pub(crate) fn needs_summary(&self, index: u8) -> bool {
        let Some(page) = self.page(index) else {
            return false;
        };
        [false, true].into_iter().any(|compact| {
            page.layouts.at(compact).iter().any(Widget::needs_summary)
                || self.shell.as_ref().is_some_and(|shell| {
                    let frame = shell.at(compact);
                    frame.body.needs_summary() || frame.top.iter().any(Widget::needs_summary)
                })
        })
    }
}

#[derive(Default)]
struct Check {
    dashboard: bool,
    custom: bool,
    linked: bool,
    order: bool,
    settings: HashSet<String>,
    banner: bool,
    nodes: usize,
    charts: usize,
    pages: usize,
    slots: HashSet<Slot>,
}

impl Check {
    fn widget(&mut self, theme: &Plugin, widget: &Widget, depth: usize) -> Result<()> {
        self.nodes += 1;
        ensure!(depth <= 8 && self.nodes <= 96, "布局最多 8 层、96 个组件");
        if self.linked {
            ensure!(
                !matches!(
                    widget,
                    Widget::Link { .. }
                        | Widget::Card { to: Some(_), .. }
                        | Widget::Counter { .. }
                        | Widget::Slot { .. }
                        | Widget::Page
                        | Widget::Banner { .. }
                        | Widget::Setting { .. }
                        | Widget::NavOrder
                ),
                "跳转卡片内只能放置展示组件"
            );
        }
        if let Widget::Card {
            to: Some(target), ..
        }
        | Widget::Link { page: target, .. } = widget
        {
            ensure!(
                target.resolve(theme).is_some(),
                "页面目标不存在，请检查内置页名或 custom:页面ID"
            );
        }
        match widget {
            Widget::Banner { content, .. } => {
                ensure!(self.dashboard && !self.banner, "仅概览可使用一个横幅");
                self.banner = true;
                self.widget(theme, content, depth + 1)?;
            }
            Widget::Section {
                title, children, ..
            } => {
                ensure!(valid_label(title, 40), "分组标题限 1–40 字");
                ensure!(
                    !children.is_empty() && children.len() <= 16,
                    "每个分组需要 1–16 个子项"
                );
                for child in children {
                    self.widget(theme, child, depth + 1)?;
                }
            }
            Widget::Row { children, style }
            | Widget::Stack { children, style }
            | Widget::Card {
                children, style, ..
            } => {
                ensure!(
                    !children.is_empty() && children.len() <= 24,
                    "每个容器需要 1–24 个子组件"
                );
                ensure!(
                    style
                        .width_percent
                        .is_none_or(|n| (1..=100).contains(&n) && style.width.is_none()),
                    "相对宽度范围 1–100，不能同时设置固定宽度"
                );
                ensure!(
                    style.padding.unwrap_or_default() <= 64
                        && style.gap.unwrap_or_default() <= 64
                        && style.radius.unwrap_or_default() <= 64
                        && style.width.is_none_or(|n| (1..=640).contains(&n))
                        && style.height.is_none_or(|n| (1..=480).contains(&n)),
                    "间距与圆角最多 64，固定宽度 1–640，高度 1–480"
                );
                ensure!(
                    style
                        .bg_alpha
                        .is_none_or(|a| a.is_finite() && (0.0..=1.0).contains(&a)),
                    "背景透明度范围 0–1"
                );
                let parent_linked = self.linked;
                self.linked |= matches!(widget, Widget::Card { to: Some(_), .. });
                for child in children {
                    self.widget(theme, child, depth + 1)?;
                }
                self.linked = parent_linked;
            }
            Widget::Text { text, size, .. } => ensure!(
                valid_label(text, 120) && (10..=96).contains(size),
                "文字限 1–120 字，字号 10–96"
            ),
            Widget::Value { size, .. } => ensure!((10..=96).contains(size), "字号范围 10–96"),
            Widget::Counter {
                key: Counter::DownloadCard | Counter::UploadCard,
                options,
            } => {
                if let Some(opts) = options {
                    opts.validate()?;
                }
                self.charts += 1;
                ensure!(self.charts <= 3, "每个布局最多 3 个图表");
            }
            Widget::Counter { options, .. } => {
                if let Some(opts) = options {
                    opts.validate()?;
                }
            }
            Widget::Chart { height, style, .. } => {
                if let Some(style) = style {
                    style.validate()?;
                }
                self.charts += 1;
                ensure!(
                    self.charts <= 3 && (32..=360).contains(height),
                    "每个布局最多 3 个图表，高度 32–360"
                );
            }
            Widget::Link {
                options: Some(options),
                ..
            } => options.validate()?,
            Widget::Slot { name, options } => {
                if let Some(layout) = options {
                    ensure!(*name == Slot::Services, "只有服务状态插槽支持布局参数");
                    layout.validate()?;
                }
                ensure!(
                    self.dashboard
                        || !matches!(
                            name,
                            Slot::CurrentRoute
                                | Slot::Routes
                                | Slot::Node
                                | Slot::Exit
                                | Slot::Services
                        ),
                    "线路、出口和服务状态只能放在概览中"
                );
                ensure!(self.slots.insert(*name), "同一布局内不能重复放置原生区域")
            }
            Widget::NavOrder => {
                ensure!(
                    self.custom && !self.order,
                    "自定义页面中只能放置一个顶部栏排序控件"
                );
                self.order = true;
                ensure!(
                    theme.navigation().len() >= 2,
                    "排序需要至少两个顶部栏导航项"
                );
                if let Some(shell) = &theme.shell {
                    for frame in [&shell.wide, &shell.compact] {
                        let mut seen = HashSet::new();
                        ensure!(
                            frame.links().all(|k| seen.insert(k)),
                            "排序时顶部栏导航项不能重复"
                        );
                    }
                }
            }
            Widget::Setting { key } => {
                ensure!(
                    self.custom && theme.settings.contains_key(key),
                    "自定义页面只能使用已声明的主题设置"
                );
                ensure!(
                    self.settings.insert(key.clone()),
                    "同一页面内不能重复放置主题设置"
                );
            }
            Widget::When { condition, yes, no } => {
                if let Condition::Setting(key) = condition {
                    ensure!(
                        theme.settings.contains_key(key),
                        "条件引用了未声明的主题设置"
                    );
                }
                let pages = self.pages;
                self.widget(theme, yes, depth + 1)?;
                self.widget(theme, no, depth + 1)?;
                ensure!(self.pages == pages, "ui.page() 不能放在条件分支中");
            }
            Widget::Page => self.pages += 1,
            Widget::Metric { .. }
            | Widget::Preview { .. }
            | Widget::Link { .. }
            | Widget::Spacer => {}
        }
        Ok(())
    }
}

pub(super) fn validate_content(theme: &Plugin, layout: &[Widget], custom: bool) -> Result<()> {
    ensure!(!layout.is_empty(), "页面需要返回至少一个组件");
    let mut check = Check {
        dashboard: !custom,
        custom,
        ..Check::default()
    };
    for widget in layout {
        check.widget(theme, widget, 1)?;
    }
    ensure!(check.pages == 0, "概览或自定义页面中不能放置 ui.page()");
    Ok(())
}

impl Frame {
    pub(super) fn links(&self) -> impl Iterator<Item = &Destination> {
        self.top.iter().filter_map(|item| match item {
            Widget::Link { page, .. } => Some(page),
            _ => None,
        })
    }

    pub(super) fn validate(&self, theme: &Plugin) -> Result<()> {
        ensure!(
            !self.pages.contains_key(&Page::Themes),
            "主题商店由应用保留"
        );
        ensure!(self.top.len() <= 16, "标题栏最多 16 个组件");
        let mut bar = Check::default();
        for item in &self.top {
            bar.widget(theme, item, 1)?;
        }
        ensure!(
            bar.pages == 0 && bar.charts == 0,
            "标题栏不能包含页面或图表"
        );
        if let Some(sidebar) = &self.sidebar {
            let mut side = Check::default();
            side.widget(theme, sidebar, 1)?;
            ensure!(
                side.pages == 0 && side.charts == 0,
                "侧边栏不能包含页面或图表"
            );
        }
        for body in std::iter::once(&self.body).chain(self.pages.values()) {
            let mut check = Check::default();
            check.widget(theme, body, 1)?;
            ensure!(
                check.pages == 1,
                "每个窗口布局必须包含且仅包含一个 ui.page()"
            );
        }
        Ok(())
    }
}
