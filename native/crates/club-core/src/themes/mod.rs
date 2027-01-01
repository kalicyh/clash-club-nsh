//! Installed themes are data. Only an explicit import evaluates author code.
mod compiler;
pub mod cover;
pub mod layout;
pub use layout::*;
mod presets;
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub fn legacy_sunset() -> Plugin {
    let source = Example::Sunset
        .source()
        .replace("\r\n", "\n")
        .replace("'1.7.0'", "'1.6.0'")
        .replace(
            "  settingsPage(items) {\n    return items.filter((item) => item !== 'tailscale' && item !== 'mitm')\n  },\n",
            "  settingsPage(items) {\n    return items.filter((item) => item !== 'tailscale')\n  },\n",
        )
        .replace("            ['mitm', ui.preview('mitm')],\n", "")
        .replace("'1.6.0'", "'1.5.1'")
        .replace(
            "            ['plugins', ui.text('节点探测、机场登录与定时筛选覆写', 'muted', 13)]\n",
            "            ['plugins', ui.text('右键节点探测与 cpx 机场插件', 'muted', 13)]\n",
        )
        .replace(
            "          ],\n          [\n            ['logs', ui.text('实时内核运行事件与排错记录', 'muted', 13)],\n            ['providers', ui.text('管理外部规则集、节点集与地理数据', 'muted', 13)]\n          ]",
            "          ]",
        )
        .replace("'1.5.1'", "'1.5.0'")
        .replace(
            "            ['overrides', ui.preview('overrides')],\n            ['plugins', ui.text('右键节点探测与 cpx 机场插件', 'muted', 13)]\n",
            "            ['overrides', ui.preview('overrides')]\n",
        )
        .replace("'1.5.0'", "'1.4.1'")
        .replace(
            "  settingsPage(items) {\n    return items.filter((item) => item !== 'tailscale')\n  },\n",
            "",
        )
        .replace("            ['tailscale', ui.preview('tailscale')],\n", "")
        .replace("'1.4.1'", "'1.4.0'")
        .replace("'pill', nav)", "'pill')")
        .replace("'1.4.0'", "'1.3.0'")
        .replace("  dashboardScroll: false,\n", "")
        .replace("ui.slot('services', { limit: 4 })", "ui.slot('services')")
        .replace("'1.3.0'", "'1.2.2'")
        .replace("            ['portrait', ui.preview('portrait')],\n", "");
    let traffic = source.rfind("    const traffic = ui.stack(").unwrap()
        ..source.find("    const services =").unwrap();
    let s120 = source.replace("'1.2.2'", "'1.2.0'").replace(
        &source[traffic],
        r#"    const traffic = ui.stack(
      { grow: true, gap: compact ? 14 : 24 },
      ui.row(
        { align: 'stretch', gap: compact ? 10 : 20 },
        ui.counter('download'),
        divider,
        ui.counter('upload'),
        divider,
        ui.counter('connections')
      ),
      ui.when(
        'running',
        ui.chart('area', compact ? 86 : 110, true),
        ui.stack(
          {
            bg: 'surface',
            radius: 12,
            height: compact ? 84 : 116,
            gap: 6,
            justify: 'center',
            align: 'center'
          },
          ui.text('暂无实时流量', 'ink', 16, true),
          ui.text('启动内核后显示下载速率曲线', 'muted', 13)
        )
      )
    )
"#,
    );
    let s111 = s120
        .replace("'1.2.0'", "'1.1.1'")
        .replace("ui.slot('node')", "ui.slot('engine')")
        .replace("ui.slot('exit')", "ui.slot('currentRoute')")
        .replace(
            "ui.stack({ widthPercent: 40 }, ui.slot('services'))",
            "ui.stack({ widthPercent: 40, gap: compact ? 12 : 22, justify: 'between' }, ui.slot('quota'), ui.slot('routes'))",
        );
    compiler::compile(&s111).unwrap()
}

pub use compiler::inspect;
pub use presets::BUILTINS;

use crate::engine::probe::{ServiceId, registry::MAX_CUSTOM_SERVICES};
use crate::storage::{atomic_write, child, read_limited};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    path::Path,
};

const STORE: &str = "themes.json";
const STORE_LIMIT: u64 = 2 * 1024 * 1024;
const PLUGIN_LIMIT: usize = 64 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Example {
    Sunset,
    Tidal,
    Pulse,
    System,
}

impl Example {
    pub fn filename(self) -> &'static str {
        match self {
            Self::Sunset => "sunset.theme.js",
            Self::Tidal => "tidal.theme.js",
            Self::Pulse => "pulse.theme.js",
            Self::System => "system.theme.js",
        }
    }
    fn source(self) -> &'static str {
        match self {
            Self::Sunset => include_str!("../../../../themes/sunset.theme.js"),
            Self::Tidal => include_str!("../../../../themes/tidal.theme.js"),
            Self::Pulse => include_str!("../../../../themes/pulse.theme.js"),
            Self::System => include_str!("../../../../themes/system.theme.js"),
        }
    }
}

// Only the examples bundled with this binary are indexed in the store.
// User-provided scripts are never scanned, imported or run automatically.
pub static EXAMPLES: std::sync::LazyLock<Vec<(Example, Plugin)>> = std::sync::LazyLock::new(|| {
    [
        Example::Sunset,
        Example::Tidal,
        Example::Pulse,
        Example::System,
    ]
    .into_iter()
    .filter_map(|example| {
        compiler::compile(example.source())
            .ok()
            .map(|plugin| (example, plugin))
    })
    .collect()
});

fn bundled_system() -> Option<&'static Plugin> {
    EXAMPLES
        .iter()
        .find(|(example, _)| matches!(example, Example::System))
        .map(|(_, plugin)| plugin)
}

fn bundled_sunset() -> Option<&'static Plugin> {
    EXAMPLES
        .iter()
        .find(|(example, _)| matches!(example, Example::Sunset))
        .map(|(_, plugin)| plugin)
}

pub const SKILL_DOC: &str = include_str!("../../../../themes/SKILL.md");

pub fn export_skill(path: &Path) -> Result<()> {
    ensure!(
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("md")),
        "请使用 .md 扩展名保存 AI 主题 Skill"
    );
    atomic_write(path, SKILL_DOC.as_bytes())
}

pub fn export_example(example: Example, path: &Path) -> Result<()> {
    ensure!(
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("js")),
        "请使用 .js 扩展名保存示例"
    );
    atomic_write(path, example.source().as_bytes())
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Plot {
    #[default]
    Lines,
    Pulse,
    Bars,
    Wave,
    Area,
    UploadArea,
    Sunset,
    Matrix,
    Scope,
    Orbit,
    Ribbon,
    Mist,
    Custom(Vec<Layer>),
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Channel {
    Download,
    Upload,
    Grid,
}

/// Normalized coordinates. Rust applies the last component to the current
/// sample so that a JS-defined path can follow live data without running JS.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    pub channel: Channel,
    pub points: Vec<[f32; 3]>,
    pub width: Option<f32>,
    pub opacity: f32,
}

impl Plot {
    fn validate(&self) -> Result<()> {
        let Self::Custom(layers) = self else {
            return Ok(());
        };
        ensure!(
            (1..=48).contains(&layers.len())
                && layers.iter().map(|l| l.points.len()).sum::<usize>() <= 1200,
            "自定义图表需要 1–48 条路径，总计最多 1200 个点"
        );
        for layer in layers {
            ensure!(
                (0.0..=1.0).contains(&layer.opacity)
                    && layer.width.is_none_or(|w| (0.5..=12.0).contains(&w)),
                "图表透明度范围 0–1，线宽范围 0.5–12"
            );
            let minimum = if layer.width.is_some() { 2 } else { 3 };
            ensure!(
                layer.points.len() >= minimum
                    && layer.points.iter().all(|[x, y, scale]| {
                        (0.0..=1.0).contains(x)
                            && (0.0..=1.0).contains(y)
                            && (-1.0..=1.0).contains(scale)
                            && (layer.channel != Channel::Grid || *scale == 0.)
                    }),
                "请检查图表路径的点数和坐标范围，网格线使用固定坐标"
            );
        }
        Ok(())
    }
}

fn valid_label(text: &str, max: usize) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= max
        && !text.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Plugin {
    pub api_version: u8,
    pub id: String,
    pub name: String,
    pub author: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cover: Option<cover::Cover>,
    pub css_vars: Value,
    #[serde(default)]
    pub chart: Plot,
    #[serde(default)]
    pub layouts: Option<Responsive<Vec<Widget>>>,
    #[serde(default)]
    pub full_bleed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dashboard_scroll: Option<bool>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub system_accent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_backdrop: Option<WindowBackdrop>,
    #[serde(default)]
    pub shell: Option<Responsive<Frame>>,
    #[serde(default)]
    pub nodes: Option<Responsive<NodeRow>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pages: BTreeMap<String, CustomPage>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, Setting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_page: Option<Vec<SettingsItem>>,
}

impl Plugin {
    pub fn page(&self, index: u8) -> Option<&CustomPage> {
        self.pages.values().nth(index as usize)
    }

    // Keep layout-only elements in place. Compact layouts can omit some links.
    pub fn navigation(&self) -> Vec<Destination> {
        let mut links = Vec::new();
        if let Some(shell) = &self.shell {
            for target in shell.wide.links().chain(shell.compact.links()) {
                if !links.contains(target) {
                    links.push(target.clone());
                }
            }
        }
        links
    }

    // SHA-256 of the serialized, compiled examples (without user preferences).
    // Matching only the ID and version would replace user-edited forks too.
    fn upgrade_sunset(&mut self) -> Result<bool> {
        use ring::digest::{SHA256, digest};
        let expected: &[&str] = match (self.id.as_str(), self.version.as_str()) {
            ("example.sunset", "1.0.0") => {
                &["2dfc2fdc677a269bba7ad5367f42ee2e3181bf1279c7987a1a94f1bf7d4ae952"]
            }
            ("example.sunset", "1.0.1") => {
                &["cbb294fc891f7b07aee8f566cd3f1708479434f336f97371a96fc9bdc4ac504c"]
            }
            ("example.sunset", "1.1.0") => {
                &["b2b408addbe847033a38322688e3904ae5831299c6a010a80ab12a1aeaa51b9a"]
            }
            ("example.sunset", "1.1.1") => {
                &["dede2307d6561f1a64ce7dc1781863bd92770c8743adcd839962a6328c8dbf5e"]
            }
            ("example.sunset", "1.2.0") => {
                &["e4a528ba352ddf5b103fbc3cf308f7e0372fbd792b5a5a4422f2166d14d4c084"]
            }
            ("example.sunset", "1.2.1") => {
                &["f109d762a0980d2ddd26e1fd5e004d5be9970a2cc0cc70858568d33f9670217b"]
            }
            ("example.sunset", "1.2.2") => {
                &["bff2e4333eaf8a11ab25864585ca711c73536de02910b74db8b74c92fa930851"]
            }
            ("example.sunset", "1.3.0") => {
                &["cc443e1b4ccfbc4f0864eba99d83c0ffdd21cb531fffb12048b5b742b288e9ec"]
            }
            ("example.sunset", "1.6.0") => &[
                "5c74113538c61097f7797bf7ead801b402b75fc84619b6c0237a2ca7444f92f9",
                "2218f9ae41dc0acd7e30f9ca70089c4e3b61c40f72f446f117897fd985b3eb05",
            ],
            ("example.sunset", "1.5.1") => &[
                "0e6801bced14e443c08f808b620fd7fd410097dd43dcd4b8b8b23100ec52437b",
                "fb13b0de3a5c62571ec4d6cf1245899af64d7035df21d95b78da784afd58e654",
            ],
            ("example.sunset", "1.5.0") => &[
                "0927e5afd3f0f9c37e82a737e07bb2ec42c439e4a2e3b14ab065918fdc6fcb0c",
                "72edc3e750aa9568f5df71d7e532d645413708f9a854e59fc3fbcbdd11c27de1",
                "9215bba0cb29c6158fc5a5d34f5a708c9cb667d2d529ad3a4cf00504ef112045",
                "28086856b6322c69a6949a45e735347caa6f98504881abb368b70284811c4c16",
            ],
            ("example.sunset", "1.4.1") => &[
                "4427e50afc2b098f3816dac2b9f8f42d6a860df9d1175ec436b2ffd5e10a19e9",
                "ce1803482ab535a219e2318783061345347201c9850f147051d44bbff7ca5e02",
            ],
            ("example.sunset", "1.4.0") => &[
                "82de6dad0a794ec720831710cef2d866c8d0707dea848fac82a5a5508d3726e6",
                "030c49989a04e9a08541900eef2ff4a4f96d65159710340470f1e7aba8cabcdd",
            ],
            _ => return Ok(false),
        };
        let digest_hex = |plugin: &Self| -> Result<String> {
            Ok(digest(&SHA256, &serde_json::to_vec(plugin)?)
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect())
        };
        let hash = digest_hex(self)?;
        let matched = if expected.contains(&hash.as_str()) {
            true
        } else {
            let mut normalized = self.clone();
            let mut changed = false;
            if let Some(layouts) = &mut normalized.layouts {
                for widget in layouts.wide.iter_mut().chain(layouts.compact.iter_mut()) {
                    changed |= widget.normalize_legacy_default_services();
                }
            }
            for page in normalized.pages.values_mut() {
                for widget in page
                    .layouts
                    .wide
                    .iter_mut()
                    .chain(page.layouts.compact.iter_mut())
                {
                    changed |= widget.normalize_legacy_default_services();
                }
            }
            changed && expected.contains(&digest_hex(&normalized)?.as_str())
        };
        if !matched {
            return Ok(false);
        }
        let Some(current) = bundled_sunset() else {
            return Ok(false);
        };
        self.clone_from(current);
        Ok(true)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.api_version == 1, "仅支持主题 API 版本 1");
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 64
                && self
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.')),
            "主题 ID 需要 1–64 位字母、数字、点、下划线或短横线"
        );
        ensure!(
            valid_label(&self.name, 28) && valid_label(&self.author, 40),
            "请检查主题名称与作者"
        );
        ensure!(
            self.version.len() <= 32 && semver::Version::parse(&self.version).is_ok(),
            "版本号需要符合语义化版本规范，如 1.0.0"
        );
        ensure!(
            serde_json::to_vec(self)?.len()
                <= PLUGIN_LIMIT + self.cover.as_ref().map_or(0, cover::Cover::len),
            "生成的主题超过 64 KiB"
        );
        let vars = self.css_vars.as_object().context("缺少 cssVars 主题配色")?;
        ensure!(
            vars.keys()
                .all(|k| matches!(k.as_str(), "theme" | "light" | "dark")),
            "cssVars 仅支持 theme、light、dark"
        );
        for (mode, group) in vars {
            let fields = group.as_object().context("主题变量必须是键值对")?;
            ensure!(fields.len() <= 64, "每组主题变量最多 64 项");
            for (key, value) in fields {
                ensure!(valid_label(key, 48), "主题变量名无效");
                let raw = value
                    .as_str()
                    .filter(|s| valid_label(s, 128))
                    .with_context(|| format!("cssVars.{mode}.{key} 需要 1–128 字的字符串"))?;
                if key == "radius" {
                    ensure!(mode == "theme", "请在 cssVars.theme 中设置共用圆角 radius");
                    let px = parse_radius_px(raw)
                        .context("不支持的主题变量，请检查 cssVars 中的颜色和圆角")?;
                    ensure!((0.0..=24.0).contains(&px), "主题圆角范围为 0–24 px");
                } else {
                    ensure!(
                        matches!(
                            key.as_str(),
                            "background"
                                | "foreground"
                                | "card"
                                | "primary"
                                | "primary-foreground"
                                | "accent"
                                | "accent-foreground"
                                | "ring"
                                | "muted"
                                | "muted-foreground"
                                | "secondary"
                                | "border"
                                | "input"
                                | "positive"
                                | "destructive"
                                | "sidebar"
                                | "sidebar-foreground"
                                | "sidebar-accent"
                                | "sidebar-border"
                                | "sidebar-primary"
                                | "chart-1"
                                | "chart-2"
                        ),
                        "不支持主题变量 cssVars.{mode}.{key}"
                    );
                    ensure!(
                        is_valid_css_color(raw),
                        "cssVars.{mode}.{key} 需要有效的颜色"
                    );
                }
            }
        }
        for mode in ["light", "dark"] {
            let has_primary = |key: &str| self.css_vars[key]["primary"].is_string();
            ensure!(
                has_primary(mode) || has_primary("theme"),
                "缺少 {mode} 的 primary 配色"
            );
        }
        self.chart.validate()?;
        ensure!(
            (!self.full_bleed && self.dashboard_scroll.is_none()) || self.layouts.is_some(),
            "fullBleed 和 dashboardScroll 需要提供 dashboard"
        );
        if let Some(nodes) = &self.nodes {
            nodes.wide.validate()?;
            nodes.compact.validate()?;
        }
        let valid_key = |key: &str| {
            (1..=40).contains(&key.len())
                && key
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        };
        ensure!(
            self.settings.len() <= 16
                && self
                    .settings
                    .iter()
                    .all(|(k, v)| valid_key(k) && valid_label(&v.label, 40)),
            "最多 16 项主题设置，请检查设置 ID 和名称"
        );
        ensure!(self.pages.len() <= 12, "最多 12 个自定义页面");
        if let Some(items) = &self.settings_page {
            ensure!(!items.is_empty(), "设置页至少需要一个项目");
            let mut seen = HashSet::new();
            for item in items {
                ensure!(seen.insert(item), "设置页不能重复添加同一项目");
                if let SettingsItem::Link(dest) = item {
                    ensure!(
                        dest.resolve(self)
                            .is_some_and(|p| p != crate::engine::events::Page::Settings),
                        "设置页需要指向已有的其他页面"
                    );
                }
            }
        }
        let mut titles = HashSet::new();
        for (id, page) in &self.pages {
            ensure!(
                valid_key(id) && valid_label(&page.title, 20) && titles.insert(page.title.trim()),
                "请检查页面 ID 和标题，同一主题中的页面标题不能重复"
            );
            for layout in [&page.layouts.compact, &page.layouts.wide] {
                layout::validate_content(self, layout, true)?;
            }
        }
        if let Some(layouts) = &self.layouts {
            for layout in [&layouts.compact, &layouts.wide] {
                layout::validate_content(self, layout, false)?;
            }
        }
        if let Some(shell) = &self.shell {
            for frame in [&shell.wide, &shell.compact] {
                ensure!(
                    frame
                        .top_bg_alpha
                        .is_none_or(|a| a.is_finite() && (0.0..=1.0).contains(&a)),
                    "顶部栏背景透明度范围 0–1"
                );
            }
            for frame in [&shell.compact, &shell.wide] {
                frame.validate(self)?;
            }
        }
        Ok(())
    }

    pub fn json(&self) -> String {
        serde_json::json!({"cssVars": self.css_vars}).to_string()
    }

    pub fn builtin(&self) -> bool {
        self.id.starts_with("builtin:")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub order: Vec<Destination>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<ServiceId>,
    pub settings: BTreeMap<String, bool>,
}

impl Preferences {
    pub fn setting(&self, plugin: &Plugin, key: &str) -> bool {
        self.settings
            .get(key)
            .copied()
            .unwrap_or_else(|| plugin.settings.get(key).is_some_and(|s| s.default))
    }

    // Updates preserve the user's relative order, then append newly added pages.
    fn reconcile(&mut self, plugin: &Plugin) {
        self.settings
            .retain(|key, _| plugin.settings.contains_key(key));
        if !self.services.is_empty() {
            self.services = ServiceLayout::complete_order(&self.services);
        }
        let links = plugin.navigation();
        let mut seen = HashSet::new();
        self.order
            .retain(|key| links.contains(key) && seen.insert(key.clone()));
        if !self.order.is_empty() {
            self.order
                .extend(links.into_iter().filter(|key| !seen.contains(key)));
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Store {
    pub active: String,
    pub plugins: Vec<Plugin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    classic_color: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    preferences: BTreeMap<String, Preferences>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    sources: BTreeMap<String, std::path::PathBuf>,
}

impl Store {
    pub fn active(&self) -> &Plugin {
        self.plugins
            .iter()
            .chain(BUILTINS.iter())
            .find(|p| p.id == self.active)
            .unwrap_or(&BUILTINS[0])
    }

    pub fn classic(&self) -> &Plugin {
        BUILTINS
            .iter()
            .find(|p| p.id == self.active)
            .or_else(|| {
                BUILTINS
                    .iter()
                    .find(|p| Some(&p.id) == self.classic_color.as_ref())
            })
            .unwrap_or(&BUILTINS[0])
    }

    pub fn select(&self, plugin: &Plugin) -> Self {
        let mut next = self.clone();
        if plugin.builtin() {
            next.classic_color = Some(plugin.id.clone());
        } else {
            if self.active.starts_with("builtin:") {
                next.classic_color = Some(self.active.clone());
            }
            match next.plugins.iter_mut().find(|p| p.id == plugin.id) {
                Some(p) if p != plugin => *p = plugin.clone(),
                Some(_) => (),
                None => next.plugins.push(plugin.clone()),
            }
            if let Some(prefs) = next.preferences.get_mut(&plugin.id) {
                prefs.reconcile(plugin);
            }
        }
        next.active.clone_from(&plugin.id);
        next
    }

    pub fn preferences(&self, plugin: &Plugin) -> Preferences {
        let mut prefs = self
            .preferences
            .get(&plugin.id)
            .cloned()
            .unwrap_or_default();
        prefs.reconcile(plugin);
        prefs
    }

    pub fn with_preferences(&self, plugin: &Plugin, mut prefs: Preferences) -> Self {
        let mut next = self.select(plugin);
        if !plugin.builtin() {
            prefs.reconcile(plugin);
            if prefs == Preferences::default() {
                next.preferences.remove(&plugin.id);
            } else {
                next.preferences.insert(plugin.id.clone(), prefs);
            }
        }
        next
    }

    pub fn with_source(&self, id: &str, path: std::path::PathBuf) -> Self {
        let mut next = self.clone();
        next.sources.insert(id.to_owned(), path);
        next
    }

    pub fn source_of(&self, id: &str) -> Option<&std::path::PathBuf> {
        self.sources.get(id)
    }

    pub fn remove(&self, id: &str) -> Self {
        let mut next = self.clone();
        next.plugins.retain(|p| p.id != id);
        next.preferences.remove(id);
        next.sources.remove(id);
        if next.active == id {
            next.active = next.classic_color.clone().unwrap_or_default();
        }
        next
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.plugins.len() <= 64,
            "最多安装 64 个主题，请先移除不用的主题"
        );
        let mut ids = HashSet::new();
        for plugin in &self.plugins {
            plugin.validate()?;
            ensure!(ids.insert(&plugin.id), "已安装的主题 ID 重复");
            if let Some(prefs) = self.preferences.get(&plugin.id) {
                ensure!(
                    prefs.order.len() <= 32 && *prefs == self.preferences(plugin),
                    "主题偏好设置无效"
                );
            }
        }
        ensure!(
            self.preferences.keys().all(|id| ids.contains(id)),
            "主题偏好缺少对应的主题"
        );
        Ok(())
    }

    pub fn load(root: &Path) -> Result<Self> {
        let path = child(root, STORE)?;
        if !path.try_exists()? {
            // A saved empty library means the user removed the active plugin.
            return Ok(bundled_sunset()
                .map(|plugin| Self::default().select(plugin))
                .unwrap_or_default());
        }
        let mut store: Self = serde_json::from_slice(&read_limited(&path, STORE_LIMIT)?)?;
        // Forward-compatible migration: when a new built-in service target is
        // added (e.g. Antigravity), existing saved service orders contain a
        // valid subset of built-in services (possibly mixed with custom IDs).
        // Append missing built-ins before `validate()` so upgrading does not
        // discard the user's `themes.json`.
        for prefs in store.preferences.values_mut() {
            if !prefs.services.is_empty() {
                let mut seen = std::collections::BTreeSet::new();
                let mut custom_count = 0usize;
                let valid = prefs.services.iter().all(|id| {
                    if id.is_exit() || !seen.insert(id) {
                        return false;
                    }
                    if let Some(slug) = id.custom_slug() {
                        custom_count += 1;
                        custom_count <= MAX_CUSTOM_SERVICES && ServiceId::is_valid_custom_slug(slug)
                    } else {
                        true
                    }
                });
                if valid {
                    let completed = ServiceLayout::complete_order(&prefs.services);
                    if completed.len() > prefs.services.len() {
                        prefs.services = completed;
                    }
                }
            }
        }
        store.validate()?;
        for plugin in &mut store.plugins {
            let upgraded = if plugin.id == "example.system"
                && matches!(plugin.author.as_str(), "Clash Party 示例" | "Clash Club")
            {
                bundled_system().is_some_and(|current| {
                    if plugin.version != current.version || plugin.author != current.author {
                        plugin.clone_from(current);
                        true
                    } else {
                        false
                    }
                })
            } else {
                let mut author_updated = false;
                if let Some((_, bundled)) = EXAMPLES.iter().find(|(_, b)| b.id == plugin.id)
                    && plugin.author == "Clash Party 示例"
                {
                    plugin.author.clone_from(&bundled.author);
                    author_updated = true;
                }
                plugin.upgrade_sunset()? || author_updated
            };
            if upgraded && let Some(prefs) = store.preferences.get_mut(&plugin.id) {
                prefs.reconcile(plugin);
                if *prefs == Preferences::default() {
                    store.preferences.remove(&plugin.id);
                }
            }
        }
        Ok(store)
    }

    pub fn save(&self, root: &Path) -> Result<()> {
        self.validate()?;
        let data = serde_json::to_vec(self)?;
        ensure!(
            data.len() as u64 <= STORE_LIMIT,
            "主题库超过 2 MiB，请先移除不用的主题"
        );
        atomic_write(&child(root, STORE)?, &data)
    }
}

fn parse_radius_px(raw: &str) -> Option<f32> {
    let s = raw.trim();
    if s == "0" {
        return Some(0.0);
    }
    let (num, scale) = if let Some(n) = s.strip_suffix("rem") {
        (n.trim(), 16.0f32)
    } else {
        let n = s.strip_suffix("px")?;
        (n.trim(), 1.0f32)
    };
    let val: f32 = num.parse().ok()?;
    let px = val * scale;
    px.is_finite().then_some(px)
}

fn is_valid_css_color(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() {
        return false;
    }
    if let Some(hex) = s.strip_prefix('#') {
        return matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let lower = s.to_ascii_lowercase();
    if let Some(idx) = lower.find('(')
        && lower.ends_with(')')
    {
        let func = lower[..idx].trim();
        let inner = lower[idx + 1..lower.len() - 1].trim();
        if inner.is_empty() {
            return false;
        }
        return match func {
            "rgb" | "rgba" | "hsl" | "hsla" | "oklch" | "oklab" | "lch" | "lab" | "hwb" => {
                valid_color_func_args(inner)
            }
            "color-mix" => valid_color_mix(inner),
            _ => false,
        };
    }
    matches!(
        lower.as_str(),
        "transparent"
            | "black"
            | "white"
            | "red"
            | "green"
            | "blue"
            | "yellow"
            | "orange"
            | "purple"
            | "pink"
            | "gray"
            | "grey"
            | "cyan"
            | "magenta"
            | "silver"
            | "maroon"
            | "olive"
            | "lime"
            | "aqua"
            | "teal"
            | "navy"
            | "fuchsia"
            | "coral"
            | "gold"
            | "indigo"
            | "ivory"
            | "khaki"
            | "lavender"
            | "linen"
            | "mintcream"
            | "mistyrose"
            | "moccasin"
            | "orchid"
            | "peru"
            | "plum"
            | "salmon"
            | "sienna"
            | "skyblue"
            | "slateblue"
            | "snow"
            | "steelblue"
            | "tan"
            | "thistle"
            | "tomato"
            | "turquoise"
            | "violet"
            | "wheat"
            | "crimson"
            | "darkblue"
            | "darkgreen"
            | "darkred"
            | "darkgray"
            | "darkgrey"
            | "lightblue"
            | "lightgreen"
            | "lightgray"
            | "lightgrey"
            | "rebeccapurple"
    )
}

fn valid_color_func_args(inner: &str) -> bool {
    let parts: Vec<&str> = inner
        .split(|c: char| c.is_ascii_whitespace() || c == ',' || c == '/')
        .filter(|p| !p.is_empty())
        .collect();
    if !(3..=4).contains(&parts.len()) {
        return false;
    }
    parts.iter().all(|tok| {
        if *tok == "none" {
            return true;
        }
        let num = tok
            .strip_suffix('%')
            .or_else(|| tok.strip_suffix("deg"))
            .or_else(|| tok.strip_suffix("rad"))
            .or_else(|| tok.strip_suffix("grad"))
            .or_else(|| tok.strip_suffix("turn"))
            .unwrap_or(tok);
        num.parse::<f64>().is_ok_and(f64::is_finite)
    })
}

fn valid_color_mix(inner: &str) -> bool {
    // Expect: in <colorspace>, <color1> [<pct>], <color2> [<pct>]
    let mut depth = 0i32;
    let mut parts = Vec::new();
    let mut start = 0;
    for (i, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            ',' if depth == 0 => {
                parts.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return false;
    }
    parts.push(inner[start..].trim());
    if parts.len() != 3 || !parts[0].starts_with("in ") {
        return false;
    }
    parts[1..].iter().all(|item| {
        let trimmed = item.trim();
        let color_part = if let Some(idx) = trimmed.rfind(|c: char| c.is_ascii_whitespace()) {
            let tail = trimmed[idx + 1..].trim();
            if tail.ends_with('%') && tail[..tail.len() - 1].parse::<f64>().is_ok() {
                trimmed[..idx].trim()
            } else {
                trimmed
            }
        } else {
            trimmed
        };
        is_valid_css_color(color_part)
    })
}
