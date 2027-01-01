use super::*;
use crate::engine::probe::{
    RiskLevel,
    purity::{CLEAN_MIN_SCORE, Measurement, Update, eligible},
};
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

pub(super) const SHIELD: &str = "M12 3 4 6v6c0 5 5 8 8 10 3-2 8-5 8-10V6zM8 12l3 3 5-6";

#[derive(Clone)]
struct Entry {
    at: Instant,
    result: Result<Box<Measurement>, String>,
}

#[derive(Default, Clone)]
struct Cache {
    entries: HashMap<String, Entry>,
    pending: HashSet<String>,
    total: usize,
}

impl Cache {
    fn score(&self, name: &str) -> Option<u8> {
        self.entries.get(name)?.result.as_ref().ok()?.score()
    }

    fn arrange(&self, nodes: &mut Vec<String>, filter: bool, sort: bool) {
        if filter {
            nodes.retain(|name| {
                self.score(name)
                    .is_some_and(|score| score >= CLEAN_MIN_SCORE)
            });
        }
        if sort {
            nodes.sort_by_cached_key(|name| std::cmp::Reverse(self.score(name)));
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Controls {
    cache: Signal<Cache>,
    pub filter: Signal<bool>,
}

impl Controls {
    pub fn new() -> Self {
        Self {
            cache: state::live(Cache::default()),
            filter: signal(false),
        }
    }

    pub fn reset(self) {
        self.cache.set(Cache::default());
        self.filter.set(false);
    }

    pub fn receive(self, update: Update) {
        match update {
            Update::Started(names) => self.cache.update(|cache| {
                cache.total = names.len();
                cache.pending = names.into_iter().collect();
            }),
            Update::Measured(name, result) => self.cache.update(|cache| {
                cache.pending.remove(&name);
                cache.entries.insert(
                    name,
                    Entry {
                        at: Instant::now(),
                        result,
                    },
                );
            }),
            Update::Expired(names) => self.cache.update(|cache| {
                for name in names {
                    cache.entries.remove(&name);
                }
            }),
            Update::Done => self.cache.update(|cache| cache.pending.clear()),
            Update::Reset => self.reset(),
        }
    }

    pub fn arrange(self, nodes: &mut Vec<String>, order: &str) {
        let filter = self.filter.get();
        if filter || order == "purity" {
            self.cache
                .with(|data| data.arrange(nodes, filter, order == "purity"));
        }
    }

    pub fn filter_targets(self, nodes: &mut Vec<String>) {
        if self.filter.get_untracked() {
            self.cache
                .with_untracked(|data| data.arrange(nodes, true, false));
        }
    }

    pub fn has_entries(self) -> bool {
        self.cache.with(|data| !data.entries.is_empty())
    }

    pub fn has_badge(self, name: &str) -> bool {
        self.cache
            .with(|data| data.pending.contains(name) || data.entries.contains_key(name))
    }

    pub fn busy(self) -> bool {
        self.cache.with(|data| !data.pending.is_empty())
    }
}

pub(super) fn start_single(s: State, name: String) {
    if s.purity.busy() || !s.running() {
        return;
    }
    s.send(Action::Purity {
        names: vec![name],
        force: true,
    });
}

pub(super) fn toolbar(s: State) -> View {
    control("节点纯净度", move || {
        if s.purity.busy() {
            s.send(Action::CancelPurity);
        } else {
            s.panel.set(Some(Panel::Purity(None)));
        }
    })
    .flex_row()
    .items_center()
    .gap(px(4.))
    .px(px(6.))
    .h(px(28.))
    .rounded(px(7.))
    .hover(|hovered| hovered.bg(hover()))
    .child(icon(SHIELD, 15., accent()))
    .child(
        secondary(move || {
            s.purity.cache.with(|data| {
                if data.pending.is_empty() {
                    "纯净度".to_owned()
                } else {
                    format!("停止 {}/{}", data.total - data.pending.len(), data.total)
                }
            })
        })
        .text_color(accent()),
    )
}

pub(super) fn badge(
    s: State,
    group: &str,
    name: String,
    bottom: f32,
    solid: impl Fn() -> bool + Copy + 'static,
) -> impl IntoElement {
    let node = name.clone();
    let status = computed(move || {
        s.purity.cache.with(|cache| {
            let measured = cache.entries.get(&node);
            let estimated = measured
                .is_some_and(|entry| entry.result.as_ref().is_ok_and(|report| report.estimated()));
            (
                cache.pending.contains(&node),
                measured.is_some(),
                cache.score(&node),
                estimated,
            )
        })
    });
    let color = move || {
        if solid() {
            return on_primary();
        }
        match status
            .get()
            .2
            .map(|score| RiskLevel::from_risk(100u8.saturating_sub(score)))
        {
            Some(RiskLevel::VeryClean | RiskLevel::Clean) => good(),
            Some(RiskLevel::Neutral | RiskLevel::LowRisk) => accent(),
            Some(RiskLevel::MediumRisk | RiskLevel::HighRisk) => danger(),
            None => muted(),
        }
    };
    let label_text = format!("纯净度 {group} · {name}");
    when(
        move || {
            let (pending, measured, ..) = status.get();
            pending || measured
        },
        move || {
            let open_name = name.clone();
            control(label_text.clone(), move || {
                if status.get().1 {
                    s.panel.set(Some(Panel::PurityReport(open_name.clone())));
                }
            })
            .disabled(move || !status.get().1)
            .absolute()
            .bottom(px(bottom))
            .right(px(62.))
            .h(px(27.))
            .px(px(4.))
            .flex_row()
            .gap(px(2.))
            .items_center()
            .rounded(px(6.))
            .hover(|hovered| hovered.border_color(selected_edge()))
            .child(icon(SHIELD, 12.5, color))
            .child(
                secondary(move || match status.get() {
                    (true, ..) => "…".to_owned(),
                    (_, _, Some(score), true) => format!("≈{score}"),
                    (_, _, Some(score), false) => score.to_string(),
                    (_, true, ..) => "未知".to_owned(),
                    _ => String::new(),
                })
                .text_size(px(11.5))
                .text_color(color),
            )
        },
    )
}

fn targets(s: State, single: &Option<String>) -> Vec<String> {
    s.groups.with_untracked(|model| {
        model
            .proxies
            .keys()
            .filter(|name| {
                single.as_ref().is_none_or(|target| target == *name) && eligible(model, name)
            })
            .cloned()
            .collect()
    })
}

pub(super) fn setup(s: State, single: Option<String>) -> View {
    let count = targets(s, &single).len();
    let scope = single
        .clone()
        .unwrap_or_else(|| format!("全部 {count} 个节点（含隐藏组，不含直连与代理组）"));
    let force = single.is_some();
    let action_label = if force {
        "检测此节点".to_owned()
    } else if count > 0 {
        format!("检测全部 {count} 个节点")
    } else {
        "检测全部节点".to_owned()
    };
    let start = primary_button(action_label, move || {
        let names = targets(s, &single);
        if names.is_empty() {
            s.error("没有可检测的节点，请先启动内核并刷新代理组".into());
            return;
        }
        s.close();
        s.send(Action::Purity { names, force });
    })
    .disabled(move || s.purity.busy() || !s.running());
    forms::framed_dialog(
        s,
        "节点纯净度检测",
        "不切换当前节点，批量检测自动跳过 30 分钟内已评分的节点",
        start,
        scrolled(
            view()
                .gap(px(12.))
                .pb(px(4.))
                .child(
                    card()
                        .child(label(scope).font_weight(FontWeight::MEDIUM).truncate())
                        .child(secondary(
                            "批量检测优先查询 IPPure，缺失或失败时回退 ipapi.is；单节点右键检测并行查询两项并补齐代理与滥用标记。",
                        ))
                        .child(secondary(
                            "纯净度 = 100 − 风险分，与概览出口风险共享 30 分钟内存缓存。",
                        ))
                        .child(
                            row()
                                .child(secondary("如需强制重测全部节点，可先清除缓存。").flex_1())
                                .child(button("清除纯净度缓存", move || {
                                    s.send(Action::ClearPurityCache);
                                    s.notify("已清除节点纯净度缓存");
                                })),
                        ),
                )
                .child(
                    card()
                        .child(label("第三方信誉源扩展"))
                        .child(secondary(
                            "支持在「插件」页导入自定义 .js 节点脚本，接入 AbuseIPDB、Scamalytics、IPQualityScore 等接口。",
                        ))
                        .child(row().child(button("前往插件管理", move || {
                            s.close();
                            s.plugins_tab.set(0);
                            s.goto(Page::Plugins);
                        }))),
                ),
        ),
    )
}

fn flag(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "是",
        Some(false) => "否",
        None => "未知",
    }
}

fn details(report: &Measurement) -> View {
    let exit = &report.exit;
    let location = [&exit.country, &exit.region, &exit.city]
        .into_iter()
        .filter_map(|part| part.as_deref())
        .collect::<Vec<_>>()
        .join(" · ");
    let score = report.score().map_or_else(
        || "暂无评分".to_owned(),
        |score| {
            format!(
                "纯净度 {score} / 100   ·   风险 {}",
                themes::exit_risk(100 - score).0
            )
        },
    );
    let mut body = card().child(heading(score)).child(secondary(format!(
        "评分来源：{}  ·  仅供参考",
        report.source()
    )));
    if let Some(warning) = report.warning.as_deref() {
        body = body.child(secondary(warning.to_owned()).text_color(danger()));
    }
    let mut rows = vec![(
        "出口 IP",
        exit.ip.map(|ip| ip.to_string()).unwrap_or_default(),
    )];
    if let Some(ipv6) = exit.secondary_ipv6 {
        rows.push(("出口 IPv6", ipv6.to_string()));
    }
    rows.extend([
        ("归属地", location),
        (
            "网络类型",
            exit.network
                .map(themes::network_name)
                .unwrap_or("未知")
                .to_owned(),
        ),
        (
            "运营商 / ASN 组织",
            exit.operator.clone().unwrap_or_default(),
        ),
        (
            "代理识别",
            format!(
                "VPN：{}   代理：{}   Tor：{}",
                flag(exit.vpn),
                flag(exit.proxy),
                flag(exit.tor)
            ),
        ),
        ("滥用标记", flag(exit.abuse).to_owned()),
        ("黑名单标记", flag(exit.listed).to_owned()),
    ]);
    for (title, value) in rows {
        body = body.child(
            row().child(secondary(title).w(px(125.))).child(
                label(if value.is_empty() {
                    "未知".to_owned()
                } else {
                    value
                })
                .flex_1(),
            ),
        );
    }
    body
}

pub(super) fn report(s: State, name: String) -> View {
    let node = name.clone();
    let result = s
        .purity
        .cache
        .with_untracked(|data| data.entries.get(&name).cloned());
    let body = match result {
        Some(entry) => match entry.result {
            Ok(report) => details(&report).child(secondary(format!(
                "检测于 {} 分钟前",
                entry.at.elapsed().as_secs() / 60
            ))),
            Err(error) => card().child(label("检测失败")).child(secondary(error)),
        },
        None => card().child(secondary("检测结果已过期")),
    };
    forms::content(
        s,
        "纯净度报告",
        primary_button("重新检测", move || {
            s.close();
            s.send(Action::Purity {
                names: vec![node.clone()],
                force: true,
            });
        })
        .disabled(move || s.purity.busy() || !s.running()),
        scrolled(stack().child(label(name).truncate()).child(body)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::probe::{Report, Risk};

    #[test]
    fn purity_sort_keeps_zero_above_unknown_and_filters_clean_tier() {
        let mut cache = Cache::default();
        for (name, risk) in [("zero", 100), ("high", 24), ("low", 25)] {
            let exit = Report {
                risk: Some(Risk::IpPure(risk)),
                ..Report::default()
            };
            cache.entries.insert(
                name.into(),
                Entry {
                    at: Instant::now(),
                    result: Ok(Box::new(Measurement::from_report(exit))),
                },
            );
        }
        let mut nodes = vec!["zero", "unknown", "low", "high"]
            .into_iter()
            .map(String::from)
            .collect();
        cache.arrange(&mut nodes, false, true);
        assert_eq!(nodes, ["high", "low", "zero", "unknown"]);
        cache.arrange(&mut nodes, true, false);
        assert_eq!(nodes, ["high"]);
    }
}
