use super::{displays::scaled, *};
use crate::{
    engine::probe::{
        CustomServiceSpec, Network, Report, Risk, ServiceId, ServiceRequest, Support, Target,
    },
    themes::ServiceLayout,
};
use nsh_core::element::ImageSrc;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

pub(super) static DEFAULT_LAYOUT: std::sync::LazyLock<ServiceLayout> =
    std::sync::LazyLock::new(ServiceLayout::default);

fn builtin_service_icon(target: Target) -> Svg {
    use Target::*;
    let (markup, color) = match target {
        ChatGpt => (
            include_str!("../../../assets/services/openai.svg"),
            0x10a37fff,
        ),
        Claude => (
            include_str!("../../../assets/services/claude.svg"),
            0xd97757ff,
        ),
        Discord => (
            include_str!("../../../assets/services/discord.svg"),
            0x5865f2ff,
        ),
        Bilibili => (
            include_str!("../../../assets/services/bilibili.svg"),
            0xfb7299ff,
        ),
        Google => (
            include_str!("../../../assets/services/google.svg"),
            0x4285f4ff,
        ),
        GitHub => (
            include_str!("../../../assets/services/github.svg"),
            0x181717ff,
        ),
        YouTube => (
            include_str!("../../../assets/services/youtube.svg"),
            0xff0033ff,
        ),
        Gemini => (
            include_str!("../../../assets/services/gemini.svg"),
            0x8875f5ff,
        ),
        Antigravity => (
            include_str!("../../../assets/services/antigravity.svg"),
            0x6366f1ff,
        ),
        Netflix => (
            include_str!("../../../assets/services/netflix.svg"),
            0xe50914ff,
        ),
        Disney => (
            include_str!("../../../assets/services/disneyplus.svg"),
            0x008c99ff,
        ),
        Prime => (
            include_str!("../../../assets/services/primevideo.svg"),
            0x0099ffff,
        ),
        Spotify => (
            include_str!("../../../assets/services/spotify.svg"),
            0x1db954ff,
        ),
        TikTok => (
            include_str!("../../../assets/services/tiktok.svg"),
            0x000000ff,
        ),
        Exit => return icon(Page::Proxies.path(), 18., ink()),
    };
    let tint = if matches!(target, GitHub | TikTok) {
        ink()
    } else {
        palette::legible(AdaptiveColor::new(rgba(color), rgba(color)), surface(), 3.)
    };
    svg(ImageSrc::svg_markup(markup))
        .text_color(tint)
        .flex_shrink_0()
}

fn service_icon(s: State, target: &ServiceId, size: impl Fn() -> Points + Copy + 'static) -> View {
    match target {
        ServiceId::Builtin(builtin) => view()
            .flex_shrink_0()
            .size(size)
            .items_center()
            .justify_center()
            .child(builtin_service_icon(*builtin).size(size)),
        ServiceId::Custom(slug) => {
            let spec = s
                .custom_services
                .with_untracked(|list| list.iter().find(|c| c.id == *slug).cloned());
            if let Some(spec) = spec {
                custom_services::service_icon_view(&spec, size)
            } else {
                view()
                    .flex_shrink_0()
                    .size(size)
                    .items_center()
                    .justify_center()
                    .child(icon(Page::Proxies.path(), 18., muted()).size(size))
            }
        }
    }
}

fn service_name(s: State, target: &ServiceId) -> String {
    match target {
        ServiceId::Builtin(builtin) => builtin.name().to_owned(),
        ServiceId::Custom(slug) => s
            .custom_services
            .with_untracked(|list| list.iter().find(|c| c.id == *slug).map(|c| c.name.clone()))
            .unwrap_or_else(|| slug.clone()),
    }
}

#[derive(Default, PartialEq, Clone)]
pub(in crate::ui) struct Results {
    id: u64,
    selection: u64,
    retry_at: BTreeMap<ServiceId, Instant>,
    pending: BTreeSet<ServiceId>,
    reports: BTreeMap<ServiceId, Report>,
}

impl Results {
    fn plan(
        &self,
        targets: &mut Vec<ServiceId>,
        selection: u64,
        refresh: bool,
        now: Instant,
    ) -> Option<Self> {
        if refresh || self.selection != selection {
            return Some(Self {
                selection,
                ..Default::default()
            });
        }
        targets.retain(|t| {
            !self.pending.contains(t)
                && (!self.reports.contains_key(t)
                    || self.retry_at.get(t).is_some_and(|at| now >= *at))
        });
        (!targets.is_empty() || self.id == 0).then(|| self.clone())
    }

    pub(super) fn exit_node(&self) -> Option<String> {
        self.get(&ServiceId::EXIT)?.node.clone()
    }

    fn get(&self, target: &ServiceId) -> Option<&Report> {
        // After returning from the proxy picker, wait for the current route
        // snapshot before showing any addresses cached for the previous one.
        if self.id == 0 {
            return None;
        }
        self.reports.get(target)
    }

    pub fn sync_custom_services(&mut self, prev: &[CustomServiceSpec], next: &[CustomServiceSpec]) {
        let next_map: BTreeMap<ServiceId, &CustomServiceSpec> =
            next.iter().map(|spec| (spec.service_id(), spec)).collect();
        let drop_ids: Vec<ServiceId> = self
            .reports
            .keys()
            .chain(self.pending.iter())
            .chain(self.retry_at.keys())
            .filter(|id| {
                id.is_custom()
                    && !next_map.get(*id).is_some_and(|spec| {
                        spec.enabled
                            && prev
                                .iter()
                                .find(|old| old.id == spec.id)
                                .is_some_and(|old| {
                                    old.url == spec.url
                                        && old.method == spec.method
                                        && old.headers == spec.headers
                                        && old.body == spec.body
                                        && old.timeout_ms == spec.timeout_ms
                                        && old.max_body_kb == spec.max_body_kb
                                        && old.follow_redirects == spec.follow_redirects
                                        && old.rules == spec.rules
                                        && old.parser_js == spec.parser_js
                                })
                    })
            })
            .cloned()
            .collect();
        for id in drop_ids {
            self.reports.remove(&id);
            self.pending.remove(&id);
            self.retry_at.remove(&id);
        }
    }

    fn exit_location(&self, exit: &Report) -> String {
        // Only reuse an already visible domestic service on the exact same IP.
        let compatible = |known: &Option<String>, zone: &Option<String>| {
            zone.as_deref().is_some_and(|name| {
                known
                    .as_deref()
                    .is_none_or(|value| locality(value) == locality(name))
            })
        };
        if let Some(zone) = self.get(&ServiceId::Builtin(Target::Bilibili))
            && exit.ip.is_some()
            && zone.ip == exit.ip
            && zone.country.as_deref() == Some("CN")
            && exit.country.as_deref().is_none_or(|code| code == "CN")
            && (exit.city.is_none() || exit.region.is_none() || exit.country.is_none())
            && compatible(&exit.region, &zone.region)
            && compatible(&exit.city, &zone.city)
        {
            return location(zone);
        }
        location(exit)
    }

    pub fn pause(&mut self) {
        self.id = 0;
        self.pending.clear();
    }

    pub fn accept(&mut self, id: u64, target: ServiceId, report: Report) -> Option<String> {
        if id != self.id || !self.pending.remove(&target) {
            return None;
        }
        let is_exit = target.is_exit();
        let arrival = if is_exit && report.ip.is_some() {
            report.country.clone()
        } else {
            None
        };
        if matches!(report.support, Support::Failed | Support::Timeout)
            || (is_exit && report.ip.is_none())
        {
            self.retry_at
                .insert(target.clone(), Instant::now() + Duration::from_secs(30));
        } else {
            self.retry_at.remove(&target);
        }
        self.reports.insert(target, report);
        arrival
    }

    pub(in crate::ui) fn country_label(code: &str) -> View {
        let name = format!("{} {}", flag(code), place(code));
        regional_label(move || name.clone(), || px(14.), label)
    }

    fn google_geo_for_node(&self, node: Option<&str>) -> Option<(String, bool)> {
        let node = node?;
        for src in [Target::Gemini, Target::YouTube] {
            if let Some(r) = self.get(&ServiceId::Builtin(src))
                && r.node.as_deref() == Some(node)
                && let Some(code) = r.country.as_deref()
            {
                let blocked = matches!(code, "CN" | "RU" | "BY" | "CU" | "IR" | "KP" | "SY")
                    || (src == Target::Gemini && r.support == Support::Unsupported);
                return Some((code.to_owned(), blocked));
            }
        }
        None
    }

    // Only infer an address when we actually observed both connections on
    // the same outbound and all the evidence agrees. Label it as a reference.
    fn address(&self, target: &ServiceId) -> (Option<String>, Option<std::net::IpAddr>, bool) {
        let Some(report) = self.get(target) else {
            return (None, None, false);
        };
        let builtin = target.as_builtin();
        let region = if builtin == Some(Target::Antigravity) {
            report.country.clone().or_else(|| {
                self.google_geo_for_node(report.node.as_deref())
                    .map(|(code, _)| code)
            })
        } else {
            report.country.clone()
        };
        let exact = (region.clone(), report.ip, false);
        if report.node.is_none() || matches!(report.support, Support::Failed | Support::Timeout) {
            return exact;
        }
        // Google services (Gemini / YouTube / Antigravity) determine region via
        // Google's own GeoIP, which can differ from Cloudflare/IPPure ("送中").
        // Never borrow a peer's country for them; only infer the reference IP.
        let borrow_country = !matches!(
            builtin,
            Some(Target::Gemini | Target::YouTube | Target::Antigravity)
        );
        let mut candidate = report.ip;
        let mut country = region;
        for other in self
            .reports
            .values()
            .filter(|v| v.node == report.node && v.ip.is_some())
        {
            if (candidate.is_some() && candidate != other.ip)
                || (borrow_country
                    && country.is_some()
                    && other.country.is_some()
                    && country != other.country)
            {
                return exact;
            }
            candidate = other.ip;
            if borrow_country {
                country = country.or_else(|| other.country.clone());
            }
        }
        (
            country,
            candidate,
            report.ip.is_none() && candidate.is_some(),
        )
    }
}

impl State {
    fn probe_unavailable(self) -> Option<&'static str> {
        if self.themes.preview.with(Option::is_some) {
            Some("主题预览")
        } else if !self.running() {
            Some("未启动")
        } else if !self.listening() {
            Some("待连接")
        } else if self.mixed_port().is_none() {
            Some("无混合端口")
        } else if !self.mixed_available() {
            Some("端口不可用")
        } else {
            None
        }
    }

    pub(in crate::ui) fn check_services(self, refresh: bool) {
        if self.probe_unavailable().is_some() || !self.viewing(Page::Overview) {
            return;
        }
        let Some(client) = self.service_link() else {
            return;
        };
        let Some(status) = self.status.get_untracked() else {
            return;
        };
        let Some(pid) = status.pid else { return };
        let layout = dashboard::probe_layout(self);
        if !layout.exit && layout.services.is_none() {
            return;
        }
        let all = self
            .panel
            .with_untracked(|p| matches!(p, Some(Panel::Services)));
        let mut targets: Vec<ServiceId> = Vec::new();
        if layout.exit || all {
            targets.push(ServiceId::EXIT);
        }
        if all {
            targets.extend(ServiceId::builtin_services());
            targets.extend(self.custom_services.with_untracked(|list| {
                list.iter()
                    .filter(|spec| spec.enabled)
                    .map(CustomServiceSpec::service_id)
                    .collect::<Vec<_>>()
            }));
        } else if let Some(services) = layout.services {
            targets.extend(
                service_order(self, &services)
                    .into_iter()
                    .take(services.visible_count()),
            );
        }
        let Some(selection) = self.route_selection.get_untracked() else {
            return;
        };
        // Wide and compact layouts can show different services with the same count.
        let Some(mut results) = self
            .probes
            .with_untracked(|v| v.plan(&mut targets, selection, refresh, Instant::now()))
        else {
            return;
        };
        // A retry after client initialization failed needs a fresh worker.
        if results.id == 0
            || (results.pending.is_empty()
                && targets.iter().any(|t| results.retry_at.contains_key(t)))
        {
            results.id = self.feedback.next();
        }
        if targets.is_empty() {
            self.probes.set(results);
            return;
        }
        results.pending.extend(targets.iter().cloned());
        let request = ServiceRequest {
            id: results.id,
            targets,
            pid,
            revision: status.revision,
        };
        if let Err(e) = client.dispatch(Action::Probe(request), None) {
            self.error(e.to_string());
            return;
        }
        self.probes.set(results);
    }

    fn open_services(self) {
        self.services_tab.set(0);
        self.panel.set(Some(Panel::Services));
        self.check_services(false);
    }
}

fn flag(country: &str) -> String {
    country
        .bytes()
        .filter(u8::is_ascii_uppercase)
        .map(|b| char::from_u32(0x1f1e6 + u32::from(b - b'A')).unwrap())
        .collect()
}

// Some system emoji fonts draw the TW sequence as a crossed box.
const TW_PREFIX: &str = "🇹🇼 ";

fn regional_label(
    text: impl Fn() -> String + 'static,
    size: impl Fn() -> Points + Copy + 'static,
    style: fn(String) -> Text,
) -> View {
    dynamic_view(move || {
        let text = text();
        let mut line = row().gap(px(5.)).min_w(px(0.));
        let value = if let Some(rest) = text.strip_prefix(TW_PREFIX) {
            line = line.child(
                svg(ImageSrc::svg_markup(include_str!("../../../assets/tw.svg")))
                    .label("台湾旗")
                    .flex_shrink_0()
                    .w(move || px(size().0 * 1.2))
                    .h(move || px(size().0 * 0.8)),
            );
            rest.trim_start().to_owned()
        } else {
            text
        };
        line.child(
            style(value)
                .flex_1()
                .min_w(px(0.))
                .text_size(size)
                .truncate(),
        )
    })
    .min_w(px(0.))
}

fn place(code: &str) -> &str {
    match code {
        "US" => "美国",
        "CN" => "中国",
        "HK" => "香港",
        "MO" => "澳门",
        "TW" => "台湾",
        "JP" => "日本",
        "SG" => "新加坡",
        "DE" => "德国",
        "KR" => "韩国",
        "CA" => "加拿大",
        "GB" => "英国",
        "AU" => "澳大利亚",
        "FR" => "法国",
        "NL" => "荷兰",
        "CH" => "瑞士",
        "IN" => "印度",
        "RU" => "俄罗斯",
        "MY" => "马来西亚",
        "BR" => "巴西",
        "SE" => "瑞典",
        "TH" => "泰国",
        "TR" => "土耳其",
        "ID" => "印尼",
        "VN" => "越南",
        "PH" => "菲律宾",
        "IT" => "意大利",
        "ES" => "西班牙",
        "FI" => "芬兰",
        "AE" => "阿联酋",
        other => other,
    }
}

fn locality(name: &str) -> &str {
    match name {
        "Beijing" => "北京",
        "Shanghai" => "上海",
        "Chongqing" => "重庆",
        "Tianjin" => "天津",
        "Guangdong" => "广东",
        "Shenzhen" => "深圳",
        "Guangzhou" => "广州",
        "Dongguan" => "东莞",
        "Foshan" => "佛山",
        "Zhejiang" => "浙江",
        "Hangzhou" => "杭州",
        "Jiangsu" => "江苏",
        "Nanjing" => "南京",
        "Suzhou" => "苏州",
        "Fujian" => "福建",
        "Xiamen" => "厦门",
        "Sichuan" => "四川",
        "Chengdu" => "成都",
        "Hong Kong" => "香港",
        "Taiwan" => "台湾",
        "Taichung" | "Taichung City" => "台中",
        "Taipei" | "Taipei City" => "台北",
        "Singapore" => "新加坡",
        "Tokyo" => "东京",
        "Osaka" => "大阪",
        "Seoul" => "首尔",
        "Los Angeles" => "洛杉矶",
        "San Jose" => "圣何塞",
        "New York" | "New York City" => "纽约",
        "California" => "加利福尼亚",
        other => other,
    }
}

fn location(r: &Report) -> String {
    let mut parts = Vec::new();
    if let Some(code) = r.country.as_deref() {
        parts.push(place(code));
    }
    for name in [r.region.as_deref(), r.city.as_deref()]
        .into_iter()
        .flatten()
        .map(locality)
    {
        if !parts.contains(&name) {
            parts.push(name);
        }
    }
    let name = parts.join(" · ");
    match &r.country {
        Some(code) => format!("{} {name}", flag(code)),
        None if name.is_empty() => "出口位置未知".into(),
        None => name,
    }
}

pub(in crate::ui) fn network_name(kind: Network) -> &'static str {
    match kind {
        Network::Business => "商业网络",
        Network::Hosting => "机房网络",
        Network::Residential => "住宅网络",
        Network::Mobile => "移动网络",
    }
}

pub(in crate::ui) fn exit_risk(risk: u8) -> (String, u32) {
    let level = crate::engine::probe::RiskLevel::from_risk(risk);
    (format!("{risk}% {}", level.label()), level.color())
}

fn with_risk(line: View, risk: Option<Risk>) -> View {
    let Some(Risk::IpPure(value) | Risk::Estimated(value)) = risk else {
        return line;
    };
    let (text, color) = exit_risk(value);
    let bg = Hsla::from(rgba(color));
    line.child(
        view()
            .flex_shrink_0()
            .rounded(px(5.))
            .px(px(6.))
            .py(px(2.))
            .bg(bg)
            .child(
                label(format!("风险 {text}"))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_size(|| scaled(0.0115, 11., 16.))
                    .text_color(bg.readable_text()),
            ),
    )
}

fn exit_info(s: State) -> (String, Option<String>, Option<Risk>, bool) {
    if let Some(reason) = s.probe_unavailable() {
        return (reason.to_owned(), None, None, false);
    }
    s.probes.with(|v| {
        if let Some(r) = v.get(&ServiceId::EXIT) {
            if let Some(ip) = r.ip {
                let detail = match r.network {
                    Some(kind) => format!("{} · {ip}", network_name(kind)),
                    None => ip.to_string(),
                };
                return (v.exit_location(r), Some(detail), r.risk, false);
            }
            return ("出口查询失败".into(), None, None, true);
        }
        let status = if v.pending.contains(&ServiceId::EXIT) {
            "正在查询出口…"
        } else {
            "等待检测"
        };
        (status.into(), None, None, false)
    })
}

pub(super) fn exit(s: State) -> View {
    let info = computed(move || exit_info(s));
    row()
        .h(|| scaled(0.045, 46., 66.))
        .gap(px(4.))
        .child(
            control("查看全部节点", move || s.goto(Page::Proxies))
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .flex_row()
                .items_center()
                .pr(px(12.))
                .gap(px(12.))
                .hover(move |v| {
                    let fill = if s.themes.window_backdrop().is_some() {
                        tint().map(|c| c.alpha(0.14))
                    } else {
                        surface().map(|c| c.alpha(0.56))
                    };
                    v.bg(fill)
                })
                .child(
                    view()
                        .min_w(px(0.))
                        .flex_1()
                        .gap(px(4.))
                        .child(dynamic_view(move || {
                            let (name, _, risk, _) = info.get();
                            let location = regional_label(
                                move || name.clone(),
                                || scaled(0.0145, 14., 22.),
                                heading,
                            );
                            with_risk(row().child(location.flex_shrink(1.)), risk)
                        }))
                        .child(
                            secondary(move || {
                                info.with(|v| {
                                    v.1.as_deref()
                                        .unwrap_or(if !s.running() {
                                            "查看订阅节点"
                                        } else if v.3 {
                                            "可重试检测或切换节点"
                                        } else {
                                            "点击切换节点"
                                        })
                                        .to_owned()
                                })
                            })
                            .text_size(|| scaled(0.012, 12., 18.))
                            .truncate(),
                        ),
                )
                .child(
                    icon("M4 7h16l-4-4M20 17H4l4 4", 20., ink())
                        .test_id("exit-switch-icon")
                        .flex_shrink_0(),
                ),
        )
        .child(when(
            move || info.with(|v| v.3),
            move || {
                icon_button("重试出口检测", REFRESH_ICON, accent(), move || {
                    s.check_services(true)
                })
                .disabled(move || cannot_refresh(s))
                .hover(move |v| {
                    let fill = if s.themes.window_backdrop().is_some() {
                        tint().map(|c| c.alpha(0.14))
                    } else {
                        surface().map(|c| c.alpha(0.56))
                    };
                    v.bg(fill)
                })
            },
        ))
}

fn custom_badge() -> View {
    view()
        .flex_shrink_0()
        .px(px(5.))
        .py(px(1.))
        .rounded(px(4.))
        .bg(inset())
        .child(
            label("自定义")
                .text_size(px(10.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(accent()),
        )
}

fn service_name_cell(name: String, custom: bool, width: f32) -> View {
    let mut cell = row().w(px(width)).min_w(px(0.)).gap(px(4.)).items_center();
    cell = cell.child(
        heading(name)
            .text_size(px(14.))
            .min_w(px(0.))
            .flex_shrink(1.)
            .truncate(),
    );
    if custom {
        cell = cell.child(custom_badge());
    }
    cell
}

fn sanitize_detail(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(40)
        .collect()
}

fn format_detail(raw: &str) -> String {
    let clean = sanitize_detail(raw);
    match clean.as_str() {
        "originals-only" => "仅自制内容".into(),
        "disallowed-isp" => "运营商受限".into(),
        "coming-soon" => "尚未上线".into(),
        "unsupported-region" => "地区不支持".into(),
        "blocked" => "已阻止".into(),
        "parser-error" => "脚本解析错误".into(),
        "invalid-url" => "无效地址".into(),
        _ => clean,
    }
}

#[derive(PartialEq, Clone)]
struct Row {
    status: &'static str,
    region: String,
    ip: String,
    node: String,
    tone: Option<Support>,
}

impl Row {
    fn read(s: State, target: &ServiceId) -> Self {
        let empty = s.probe_unavailable();
        let builtin = target.as_builtin();
        s.probes.with(|results| {
            let report = results.get(target).filter(|_| empty.is_none());
            let mut tone = report.map(|r| r.support);
            let (country, ip, inferred) = if report.is_some() {
                results.address(target)
            } else {
                (None, None, false)
            };
            if builtin == Some(Target::Antigravity)
                && tone == Some(Support::Reachable)
                && let Some((_, blocked)) =
                    results.google_geo_for_node(report.and_then(|r| r.node.as_deref()))
            {
                tone = Some(if blocked {
                    Support::Unsupported
                } else {
                    Support::Available
                });
            }
            let status = match tone {
                Some(Support::Available) => "可用",
                Some(Support::Reachable) => "可达",
                Some(Support::Restricted) => "受限",
                Some(Support::Unsupported)
                    if matches!(
                        builtin,
                        Some(Target::Gemini | Target::YouTube | Target::Antigravity)
                    ) && country.as_deref() == Some("CN") =>
                {
                    "已送中"
                }
                Some(Support::Unsupported) => "地区受限",
                Some(Support::Timeout) => "超时",
                Some(Support::Failed) => "失败",
                None => empty.unwrap_or(if results.pending.contains(target) {
                    "检测中"
                } else {
                    "待检测"
                }),
            };
            let region = country
                .as_ref()
                .map_or_else(String::new, |c| format!("{} {}", flag(c), place(c)));
            let detail = report
                .and_then(|r| r.detail.as_deref())
                .map(format_detail)
                .filter(|d| !d.is_empty());
            let ip = match ip {
                Some(addr) if !inferred => addr.to_string(),
                Some(addr) => match detail {
                    Some(d)
                        if target.is_custom()
                            || matches!(tone, Some(Support::Restricted | Support::Unsupported)) =>
                    {
                        d
                    }
                    _ => format!("≈ {addr}"),
                },
                None => match detail {
                    Some(d) => d,
                    None if matches!(
                        tone,
                        Some(
                            Support::Reachable
                                | Support::Available
                                | Support::Restricted
                                | Support::Unsupported
                        )
                    ) =>
                    {
                        "未返回 IP".into()
                    }
                    None => "—".into(),
                },
            };
            Self {
                status,
                tone,
                region,
                ip,
                node: report.and_then(|v| v.node.clone()).unwrap_or_default(),
            }
        })
    }

    fn color(&self) -> AdaptiveColor {
        match self.tone {
            Some(Support::Available | Support::Reachable) => good(),
            Some(Support::Timeout) => accent(),
            Some(_) => danger(),
            None => muted(),
        }
    }

    fn caption(&self, show_ip: bool, show_region: bool) -> String {
        if !show_ip {
            return if self.region.is_empty() {
                "—".into()
            } else {
                self.region.clone()
            };
        }
        let value = if self.ip == "未返回 IP" && !self.node.is_empty() {
            &self.node
        } else {
            &self.ip
        };
        if !show_region || self.region.is_empty() {
            return value.clone();
        }
        let flag = self.region.split_once(' ').map_or("", |v| v.0);
        format!("{flag}  {value}")
    }
}

fn hover_fill(s: State, alpha: Option<f32>, classic: AdaptiveColor) -> AdaptiveColor {
    if let Some(a) = alpha {
        if a <= 0.0 {
            AdaptiveColor::TRANSPARENT
        } else {
            tint().map(move |c| c.alpha(a))
        }
    } else if s.themes.window_backdrop().is_some() {
        tint().map(|c| c.alpha(0.14))
    } else {
        classic
    }
}

fn tile(s: State, target: ServiceId, layout: &ServiceLayout) -> View {
    let read_target = target.clone();
    let data = computed(move || Row::read(s, &read_target));
    let name = service_name(s, &target);
    let (show_ip, show_region) = (layout.show_ip, layout.show_region);
    let show_status = layout.show_status.unwrap_or(true);
    let font = layout.font_size;
    let mut title = row().gap(px(5.));
    if layout.show_icon {
        let size = layout.icon_size;
        title = title.child(service_icon(s, &target, move || {
            size.map_or_else(|| scaled(0.016, 17., 24.), |n| px(n as f32))
        }));
    }
    let mut tile = control(format!("查看 {name} 服务状态"), move || {
        s.open_services()
    })
    .min_w(px(0.))
    .flex_1()
    .justify_center()
    .gap(|| scaled(0.005, 4., 8.))
    .min_h(px(48.));
    if let Some(pad) = layout.card_padding {
        tile = tile.p(px(pad as f32));
    } else {
        tile = tile.px(|| scaled(0.01, 8., 16.));
    }
    if let Some(r) = layout.card_radius {
        tile = tile.rounded(px(r as f32));
    }
    if let Some(glass) = layout.card_glass {
        tile = tile
            .glass_effect(glass.to_nsh())
            .backdrop_blur(px(14.))
            .overflow_hidden();
    }
    if let Some(bg) = layout.card_bg {
        let base = super::dashboard::tone(bg);
        tile = if let Some(alpha) = layout.card_bg_alpha {
            tile.bg(base.map(move |c| c.alpha(alpha)))
        } else {
            tile.bg(base)
        };
    } else if layout.card_glass.is_none() {
        tile = tile.bg(surface());
    }
    if let Some(b) = layout.card_border {
        tile = tile.border_1().border_color(super::dashboard::tone(b));
    }
    let hover_alpha = layout.hover_alpha;
    let is_custom = target.is_custom();
    let tile = tile
        .hover(move |v| v.bg(hover_fill(s, hover_alpha, hover())))
        .child({
            let mut row_view = title.child(
                heading(name)
                    .text_size(move || {
                        font.map_or_else(|| scaled(0.0125, 13., 19.), |n| px(n as f32))
                    })
                    .min_w(px(0.))
                    .flex_1()
                    .truncate(),
            );
            if is_custom {
                row_view = row_view.child(custom_badge());
            }
            if show_status {
                row_view = row_view.child(
                    label(move || data.with(|v| v.status))
                        .text_color(move || data.with(Row::color))
                        .transition_colors()
                        .text_size(move || {
                            font.map_or_else(|| scaled(0.011, 11., 16.), |n| px(n as f32))
                        }),
                );
            }
            row_view
        });
    if !show_ip && !show_region {
        return tile;
    }
    tile.child(regional_label(
        move || data.with(|v| v.caption(show_ip, show_region)),
        move || font.map_or_else(|| scaled(0.0115, 12., 17.), |n| px(n as f32)),
        secondary,
    ))
}

fn cannot_refresh(s: State) -> bool {
    s.probe_unavailable().is_some() || s.probes.with(|v| !v.pending.is_empty())
}

fn service_order(s: State, layout: &ServiceLayout) -> Vec<ServiceId> {
    let enabled_custom: Vec<ServiceId> = s.custom_services.with(|list| {
        list.iter()
            .filter(|spec| spec.enabled)
            .map(CustomServiceSpec::service_id)
            .collect()
    });
    let mut order = s.themes.preferences.with(|prefs| {
        if prefs.services.is_empty() {
            ServiceLayout::complete_order(&layout.items)
        } else {
            ServiceLayout::complete_order(&prefs.services)
        }
    });
    order.retain(|id| id.as_builtin_service().is_some() || enabled_custom.contains(id));
    for custom in enabled_custom {
        if !order.contains(&custom) {
            order.push(custom);
        }
    }
    order
}

pub(super) fn card(s: State, layout: &ServiceLayout) -> View {
    let gap = layout.gap;
    let spacing = move || gap.map_or_else(|| scaled(0.007, 7., 12.), |n| px(n as f32));
    let mut block = view().min_w(px(0.)).flex_grow(1.).gap(spacing);
    if layout.show_header.unwrap_or(true) {
        let heading_text = layout.title.as_deref().unwrap_or("服务状态").to_owned();
        let hover_alpha = layout.hover_alpha;
        let visible_count = layout.visible_count();
        block = block.child(
            row()
                .gap(px(6.))
                .child(heading(heading_text).text_size(|| scaled(0.014, 14., 21.)))
                .child(spacer())
                .child(
                    icon_button("重新检测服务", REFRESH_ICON, muted(), move || {
                        s.check_services(true)
                    })
                    .accessibility_description(format!(
                        "重新检测概览中的 {visible_count} 项服务与出口"
                    ))
                    .disabled(move || cannot_refresh(s)),
                )
                .child(
                    control("查看全部服务", move || s.open_services())
                        .flex_row()
                        .items_center()
                        .gap(px(3.))
                        .h(px(28.))
                        .rounded(px(7.))
                        .px(px(6.))
                        .hover(move |v| v.bg(hover_fill(s, hover_alpha, hover())))
                        .child(label("全部").text_color(accent()))
                        .child(icon("M9 5l7 7-7 7", 14., accent())),
                ),
        );
    }
    let count = layout.visible_count();
    let columns = usize::from(layout.columns).min(count);
    let layout = layout.clone();
    block.child(
        view()
            .grid()
            .grid_cols(columns as u16)
            .items_stretch()
            .flex_grow(1.)
            .gap(spacing)
            .child(dynamic(move || {
                let order = service_order(s, &layout);
                untracked(|| {
                    order
                        .into_iter()
                        .take(count)
                        .map(|target| tile(s, target, &layout))
                        .collect::<Vec<_>>()
                })
            })),
    )
}

fn service_list(s: State, order: Vec<ServiceId>) -> View {
    let mut list = view().w_full().gap(px(4.));
    for target in order {
        let read_target = target.clone();
        let data = computed(move || Row::read(s, &read_target));
        let name = service_name(s, &target);
        let is_custom = target.is_custom();
        list = list.child(
            row()
                .h(px(39.))
                .px(px(9.))
                .gap(px(6.))
                .rounded(px(8.))
                .hover(|v| v.bg(surface()))
                .child(service_icon(s, &target, || px(18.)))
                .child(service_name_cell(name, is_custom, 112.))
                .child(
                    label(move || data.with(|v| v.status))
                        .w(px(70.))
                        .text_color(move || data.with(Row::color))
                        .transition_colors(),
                )
                .child(
                    regional_label(move || data.with(|v| v.region.clone()), || px(13.), label)
                        .w(px(98.)),
                )
                .child(
                    label(move || data.with(|v| v.ip.clone()))
                        .flex_1()
                        .min_w(px(0.))
                        .truncate(),
                )
                .child(
                    secondary(move || data.with(|v| v.node.clone()))
                        .w(px(108.))
                        .truncate(),
                ),
        );
    }
    list
}

fn service_editor(s: State, order: Memo<Vec<ServiceId>>, count: usize) -> View {
    // Track custom service edits (name/icon/color) even when IDs stay identical.
    s.custom_services.with(|_| ());
    let items = order.get();
    let len = items.len();
    view()
        .gap(px(4.))
        .children(items.into_iter().enumerate().map(|(i, target)| {
            let name = service_name(s, &target);
            let is_custom = target.is_custom();
            let move_target = target.clone();
            let move_to = move |index: usize| {
                let mut next = order.get_untracked();
                if index >= next.len() || next.get(i) != Some(&move_target) {
                    return;
                }
                next.remove(i);
                next.insert(index, move_target.clone());
                s.themes.change(s, |prefs| prefs.services = next);
            };
            let visible = i < count;
            let mut title_row = row()
                .flex_1()
                .min_w(px(0.))
                .gap(px(6.))
                .items_center()
                .child(
                    heading(name.clone())
                        .text_size(px(14.))
                        .min_w(px(0.))
                        .flex_shrink(1.)
                        .truncate(),
                );
            if is_custom {
                title_row = title_row.child(custom_badge());
            }
            let mut item = row()
                .h(px(39.))
                .px(px(9.))
                .gap(px(9.))
                .rounded(px(8.))
                .bg(if visible { tint() } else { surface() })
                .child(secondary(format!("{:02}", i + 1)))
                .child(service_icon(s, &target, || px(18.)))
                .child(title_row);
            if count < len {
                let action = if visible {
                    "移出概览"
                } else {
                    "移入概览"
                };
                let move_toggle = move_to.clone();
                item = item.child(
                    control(format!("{action} {name}"), move || {
                        move_toggle(if visible { count } else { 0 })
                    })
                    .px(px(9.))
                    .h(px(30.))
                    .justify_center()
                    .hover(|v| v.bg(hover()))
                    .child(label(action).text_color(if visible { muted() } else { accent() })),
                );
            }
            let move_up = move_to.clone();
            item.child(
                icon_button(format!("上移{name}"), "M5 15l7-7 7 7", ink(), move || {
                    move_up(i.saturating_sub(1))
                })
                .disabled(i == 0),
            )
            .child(
                icon_button(format!("下移{name}"), "M5 9l7 7 7-7", ink(), move || {
                    move_to(i + 1)
                })
                .disabled(i + 1 == len),
            )
        }))
}

pub(in crate::ui) fn service_panel(s: State) -> View {
    let tab = s.services_tab;
    let layout = computed(move || dashboard::probe_layout(s).services.unwrap_or_default());
    let order = computed(move || layout.with(|layout| service_order(s, layout)));
    let count = move || layout.with(ServiceLayout::visible_count);
    dynamic_view(move || match tab.get() {
        1 => forms::content_with_back(
            s,
            "排序与展示",
            row()
                .gap(px(8.))
                .child(
                    button("恢复默认顺序", move || {
                        s.themes.change(s, |prefs| prefs.services.clear())
                    })
                    .disabled(move || {
                        pending(s) || s.themes.preferences.with(|p| p.services.is_empty())
                    }),
                )
                .child(primary_button("完成", move || tab.set(0)).disabled(move || pending(s))),
            view()
                .flex_1()
                .min_h(px(0.))
                .gap(px(10.))
                .child(secondary(move || {
                    format!(
                        "前 {} 项显示在概览，调整立即生效。移入的服务排在首位，其余依次后移。",
                        count()
                    )
                }))
                .child(
                    scrolled(dynamic_view(move || service_editor(s, order, count())))
                        .disabled(move || pending(s)),
                ),
            move || tab.set(0),
        ),
        2 => forms::content_with_back(
            s,
            "自定义服务",
            row()
                .gap(px(8.))
                .child(primary_button("新增服务", move || {
                    s.custom_service_test.set(None);
                    s.panel.set(Some(Panel::CustomServiceEditor(None)));
                }))
                .child(button("完成", move || {
                    tab.set(0);
                    s.check_services(false);
                })),
            custom_services::list_view(s),
            move || {
                tab.set(0);
                s.check_services(false);
            },
        ),
        _ => forms::content(
            s,
            "服务状态",
            row()
                .gap(px(8.))
                .child(button("自定义服务", move || tab.set(2)))
                .child(button("排序与展示", move || tab.set(1)))
                .child(
                    button("重新检测全部", move || s.check_services(true))
                        .disabled(move || cannot_refresh(s)),
                ),
            untracked(|| service_details(s, order)),
        ),
    })
    .flex_1()
    .min_h(px(0.))
}

fn service_details(s: State, order: Memo<Vec<ServiceId>>) -> View {
    view()
        .flex_1()
        .min_h(px(0.))
        .gap(px(10.))
        .child(dynamic_view(move || {
            let (name, detail, risk, _) = exit_info(s);
            let text = if let Some(detail) = detail {
                format!(
                    "出口 IP   {} · {detail}",
                    name.trim_start_matches(TW_PREFIX)
                )
            } else {
                name
            };
            let mut line = row()
                .gap(px(6.))
                .child(secondary(text).flex_1().min_w(px(0.)).truncate());
            if let Some(risk) = risk {
                line = line.child(
                    secondary(match risk {
                        Risk::IpPure(_) => "IPPure",
                        Risk::Estimated(_) => "本地估算",
                    })
                    .flex_shrink_0(),
                );
            }
            let mut section = view().gap(px(4.)).child(with_risk(line, risk));
            if let Some(ip) = s.probes.with(|v| v.get(&ServiceId::EXIT)?.secondary_ipv6) {
                section = section.child(secondary(format!("IPv6   {ip}")).min_w(px(0.)).truncate());
            }
            section
        }))
        .child(
            row()
                .gap(px(6.))
                .px(px(9.))
                .h(px(24.))
                .child(secondary("服务").w(px(136.)))
                .child(secondary("状态").w(px(70.)))
                .child(secondary("地区").w(px(98.)))
                .child(secondary("出口 IP").flex_1())
                .child(secondary("实际节点").w(px(108.))),
        )
        .child(scrolled(dynamic_view(move || {
            s.custom_services.with(|_| ());
            let order = order.get();
            untracked(|| service_list(s, order))
        })))
        .child(
            secondary(
                "可达仅表示公开页面可以访问。≈ 表示同节点的参考 IP，各服务的实际出口可能不同。",
            )
            .text_size(px(12.)),
        )
}

pub(in crate::ui) fn node_exit_summary(exit: &crate::engine::plugins::NodeExitInfo) -> View {
    let report = Report {
        country: exit.country.clone(),
        region: exit.region.clone(),
        city: exit.city.clone(),
        ..Default::default()
    };
    let loc = location(&report);
    let detail = match exit.network {
        Some(kind) => format!("{} · {}", network_name(kind), exit.ip),
        None => exit.ip.clone(),
    };
    let text = format!("出口 IP   {} · {detail}", loc.trim_start_matches(TW_PREFIX));
    let mut line = row()
        .gap(px(6.))
        .child(secondary(text).flex_1().min_w(px(0.)).truncate());
    if let Some(risk) = exit.risk {
        line = line.child(
            secondary(match risk {
                Risk::IpPure(_) => "IPPure",
                Risk::Estimated(_) => "本地估算",
            })
            .flex_shrink_0(),
        );
    }
    let mut section = view().gap(px(4.)).child(with_risk(line, exit.risk));
    if let Some(ip) = &exit.secondary_ipv6 {
        section = section.child(secondary(format!("IPv6   {ip}")).min_w(px(0.)).truncate());
    }
    section
}

pub(in crate::ui) fn node_service_table(
    s: State,
    services: &[crate::engine::plugins::NodeServiceItem],
    fallback_ip: Option<&str>,
) -> View {
    let order = service_order(s, &DEFAULT_LAYOUT);
    let mut sorted: Vec<&crate::engine::plugins::NodeServiceItem> = services.iter().collect();
    sorted.sort_by_key(|item| {
        order
            .iter()
            .position(|o| *o == item.service_id)
            .unwrap_or(usize::MAX)
    });

    let mut list = view().w_full().gap(px(4.));
    for item in sorted {
        let display_name = item
            .service_id
            .as_builtin()
            .map(|t| t.name().to_owned())
            .unwrap_or_else(|| item.name.clone());
        let is_custom = item.custom || item.service_id.is_custom();
        let icon_view = service_icon(s, &item.service_id, || px(18.));
        let status_color = match item.status_code.as_str() {
            "available" | "reachable" => good(),
            "originals-only" | "restricted" | "disallowed-isp" | "coming-soon" | "timeout" => {
                accent()
            }
            _ => danger(),
        };
        let region_text = if item.region.is_empty() {
            String::new()
        } else {
            format!("{} {}", flag(&item.region), place(&item.region))
        };
        let detail_text = format_detail(&item.detail);
        let ip_text = if !item.ip.is_empty() {
            item.ip.clone()
        } else if !detail_text.is_empty() {
            detail_text
        } else if let Some(ip) = fallback_ip.filter(|_| {
            matches!(
                item.status_code.as_str(),
                "available" | "reachable" | "originals-only" | "restricted" | "disallowed-isp"
            )
        }) {
            format!("≈ {ip}")
        } else {
            "—".into()
        };
        let delay_text = if item.delay_ms > 0 {
            format!("{} ms", item.delay_ms)
        } else {
            "—".into()
        };
        list = list.child(
            row()
                .h(px(39.))
                .px(px(9.))
                .gap(px(6.))
                .rounded(px(8.))
                .hover(|v| v.bg(surface()))
                .child(icon_view)
                .child(service_name_cell(display_name, is_custom, 112.))
                .child(
                    label(item.status_label.clone())
                        .w(px(70.))
                        .text_color(status_color),
                )
                .child(regional_label(move || region_text.clone(), || px(13.), label).w(px(98.)))
                .child(label(ip_text).flex_1().min_w(px(0.)).truncate())
                .child(secondary(delay_text).w(px(108.)).truncate()),
        );
    }

    view()
        .flex_1()
        .min_h(px(0.))
        .gap(px(10.))
        .child(
            row()
                .gap(px(6.))
                .px(px(9.))
                .h(px(24.))
                .child(secondary("服务").w(px(136.)))
                .child(secondary("状态").w(px(70.)))
                .child(secondary("地区").w(px(98.)))
                .child(secondary("出口 IP").flex_1())
                .child(secondary("耗时").w(px(108.))),
        )
        .child(scrolled(list))
        .child(
            secondary(
                "可用仅表示公开页面或接口探测通过。≈ 表示同节点的参考 IP，各服务的实际出口可能不同。",
            )
            .text_size(px(12.)),
        )
}

pub(in crate::ui) fn node_service_loading_table(s: State) -> View {
    let order = service_order(s, &DEFAULT_LAYOUT);
    let mut list = view().w_full().gap(px(4.));
    for target in order {
        let name = service_name(s, &target);
        let is_custom = target.is_custom();
        list = list.child(
            row()
                .h(px(39.))
                .px(px(9.))
                .gap(px(6.))
                .rounded(px(8.))
                .hover(|v| v.bg(surface()))
                .child(service_icon(s, &target, || px(18.)))
                .child(service_name_cell(name, is_custom, 112.))
                .child(secondary("检测中…").w(px(70.)))
                .child(secondary("").w(px(98.)))
                .child(secondary("—").flex_1().min_w(px(0.)))
                .child(secondary("—").w(px(108.))),
        );
    }

    view()
        .flex_1()
        .min_h(px(0.))
        .gap(px(10.))
        .child(
            row()
                .gap(px(8.))
                .items_center()
                .child(spinner(false))
                .child(
                    secondary("出口 IP   正在查询出口与纯净度…")
                        .flex_1()
                        .truncate(),
                ),
        )
        .child(
            row()
                .gap(px(6.))
                .px(px(9.))
                .h(px(24.))
                .child(secondary("服务").w(px(136.)))
                .child(secondary("状态").w(px(70.)))
                .child(secondary("地区").w(px(98.)))
                .child(secondary("出口 IP").flex_1())
                .child(secondary("耗时").w(px(108.))),
        )
        .child(scrolled(list))
        .child(secondary("正在通过所选节点并行探测出口与各服务状态，请稍候…").text_size(px(12.)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_cache_retries_only_failed_targets_and_expires_on_route_change() {
        use Target::*;
        let visible = [Exit, GitHub, Gemini, ChatGpt, Claude].map(ServiceId::Builtin);
        let mut cache = Results {
            id: 1,
            selection: 7,
            pending: visible.iter().cloned().collect(),
            ..Default::default()
        };
        for (target, support) in visible.iter().cloned().zip([
            Support::Available,
            Support::Reachable,
            Support::Restricted,
            Support::Timeout,
            Support::Failed,
        ]) {
            cache.accept(
                1,
                target,
                Report {
                    support,
                    ip: "192.0.2.1".parse().ok(),
                    ..Default::default()
                },
            );
        }
        let mut targets = visible.to_vec();
        let due = cache.retry_at[&ServiceId::Builtin(Claude)];
        assert!(
            cache
                .plan(
                    &mut targets,
                    7,
                    false,
                    cache.retry_at[&ServiceId::Builtin(ChatGpt)] - Duration::from_secs(1)
                )
                .is_none()
        );
        targets = visible.to_vec();
        assert!(cache.plan(&mut targets, 7, false, due).is_some());
        assert_eq!(
            targets,
            [ServiceId::Builtin(ChatGpt), ServiceId::Builtin(Claude)]
        );
        cache.pending.extend(targets);
        for t in [ServiceId::Builtin(ChatGpt), ServiceId::Builtin(Claude)] {
            cache.accept(
                1,
                t,
                Report {
                    support: Support::Reachable,
                    ..Default::default()
                },
            );
        }
        let later = due + Duration::from_secs(86400);
        assert!(cache.plan(&mut visible.to_vec(), 7, false, later).is_none());
        cache.pause();
        let mut targets = visible.to_vec();
        let resumed = cache.plan(&mut targets, 7, false, later).unwrap();
        assert!(targets.is_empty());
        assert_eq!(resumed.reports.len(), 5);
        for (selection, refresh) in [(8, false), (0, false), (7, true)] {
            let mut targets = visible.to_vec();
            let next = cache.plan(&mut targets, selection, refresh, later).unwrap();
            assert!(next.reports.is_empty());
            assert_eq!(targets, visible);
        }
    }

    #[test]
    fn exit_risk_uses_six_bands() {
        for (risk, level) in [
            (0, "极度纯净"),
            (14, "极度纯净"),
            (15, "纯净"),
            (24, "纯净"),
            (25, "中性"),
            (39, "中性"),
            (40, "轻度风险"),
            (49, "轻度风险"),
            (50, "中度风险"),
            (69, "中度风险"),
            (70, "极度风险"),
            (100, "极度风险"),
        ] {
            assert_eq!(exit_risk(risk).0, format!("{risk}% {level}"));
        }
    }

    #[test]
    fn domestic_location_requires_a_matching_address_and_consistent_region() {
        let zone = Report {
            ip: Some("203.0.113.7".parse().unwrap()),
            country: Some("CN".into()),
            region: Some("广东".into()),
            city: Some("深圳".into()),
            ..Default::default()
        };
        let mut exit = Report {
            ip: zone.ip,
            country: zone.country.clone(),
            region: Some("Guangdong".into()),
            ..Default::default()
        };
        let results = Results {
            id: 1,
            reports: [(ServiceId::Builtin(Target::Bilibili), zone)].into(),
            ..Default::default()
        };
        assert_eq!(results.exit_location(&exit), "🇨🇳 中国 · 广东 · 深圳");
        exit.region = Some("Shanghai".into());
        assert_eq!(results.exit_location(&exit), "🇨🇳 中国 · 上海");
        exit.region = None;
        exit.ip = Some("2001:db8::1".parse().unwrap());
        assert_eq!(results.exit_location(&exit), "🇨🇳 中国");
    }

    #[test]
    fn service_addresses_are_scoped_to_route_country_and_generation() {
        use Target::*;
        let exit = ServiceId::Builtin(Exit);
        let chatgpt = ServiceId::Builtin(ChatGpt);
        let claude = ServiceId::Builtin(Claude);
        let discord = ServiceId::Builtin(Discord);
        let google = ServiceId::Builtin(Google);
        let known = "203.0.113.1".parse().unwrap();
        let mut results = Results {
            id: 5,
            pending: [
                exit.clone(),
                chatgpt.clone(),
                claude.clone(),
                discord.clone(),
                google.clone(),
            ]
            .into(),
            ..Default::default()
        };
        let mut report = Report {
            support: Support::Reachable,
            node: Some("Tokyo".into()),
            ..Default::default()
        };
        results.accept(4, exit.clone(), report.clone());
        assert!(results.pending.contains(&exit));
        results.accept(5, chatgpt.clone(), report.clone());
        results.accept(
            5,
            google.clone(),
            Report {
                node: Some("Osaka".into()),
                ..report.clone()
            },
        );
        results.accept(
            5,
            discord.clone(),
            Report {
                country: Some("CA".into()),
                ..report.clone()
            },
        );
        report.country = Some("JP".into());
        report.ip = Some(known);
        assert_eq!(results.accept(4, exit.clone(), report.clone()), None);
        assert_eq!(
            results.accept(5, exit.clone(), report.clone()).as_deref(),
            Some("JP")
        );
        assert_eq!(results.accept(5, exit.clone(), report.clone()), None);
        assert_eq!(
            results.address(&chatgpt),
            (Some("JP".into()), Some(known), true)
        );
        assert_eq!(results.address(&discord), (Some("CA".into()), None, false));
        assert_eq!(results.address(&google), (None, None, false));
        report.ip = Some("192.0.2.2".parse().unwrap());
        assert_eq!(results.accept(5, claude.clone(), report.clone()), None);
        assert_eq!(results.address(&chatgpt), (None, None, false));
        assert_eq!(
            results.address(&claude),
            (report.country.clone(), report.ip, false)
        );
        assert_eq!(
            results.address(&exit),
            (report.country.clone(), Some(known), false)
        );
        results.pause();
        assert_eq!(results.address(&exit), (None, None, false));
        assert_eq!(results.exit_node(), None);
        assert_eq!(flag("JP"), "🇯🇵");
    }

    #[test]
    fn detail_formatter_maps_known_codes_and_sanitizes_control_chars() {
        assert_eq!(format_detail("originals-only"), "仅自制内容");
        assert_eq!(format_detail("disallowed-isp"), "运营商受限");
        assert_eq!(format_detail("unsupported-region"), "地区不支持");
        assert_eq!(format_detail("HTTP 403\n\u{202e}secret"), "HTTP 403secret");
    }
}
