use super::*;
use crate::engine::api::Rule;
use std::{cmp::Reverse, collections::HashMap};

const UNSPECIFIED: &str = "未指定";
const DIRECT_ICON: &str = "M4 12h16m-6-6 6 6-6 6";
const REJECT_ICON: &str = "M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M5.64 5.64l12.72 12.72";
const PASS_ICON: &str = "M5 7l5 5-5 5M13 7l5 5-5 5";

#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    key: String,
    name: String,
}

impl Target {
    fn new(proxy: &str) -> Self {
        Self {
            key: proxy.to_owned(),
            name: target_display_name(proxy).to_owned(),
        }
    }
}

pub(super) fn target_display_name(proxy: &str) -> &str {
    if proxy.is_empty() { UNSPECIFIED } else { proxy }
}

pub(super) fn target_tone(proxy: &str) -> AdaptiveColor {
    match proxy {
        "DIRECT" => good(),
        "REJECT" | "REJECT-DROP" => danger(),
        "PASS" | "PASS-RULE" | "COMPATIBLE" => muted(),
        "TAILSCALE" => accent(),
        _ => accent(),
    }
}

fn target_icon(proxy: &str) -> &'static str {
    match proxy {
        "DIRECT" => DIRECT_ICON,
        "REJECT" | "REJECT-DROP" => REJECT_ICON,
        "PASS" | "PASS-RULE" | "COMPATIBLE" => PASS_ICON,
        "TAILSCALE" => Page::Tailscale.path(),
        _ => Page::Proxies.path(),
    }
}

#[derive(Clone, Copy)]
pub(in crate::ui) struct Selection {
    selected: Signal<Option<String>>,
}

impl Selection {
    pub(in crate::ui) fn new() -> Self {
        Self {
            selected: signal(None),
        }
    }

    pub(in crate::ui) fn reset(self) {
        self.selected.set(None);
    }

    pub(super) fn selected(self) -> Option<String> {
        self.selected.get()
    }

    pub(super) fn is_selected(self) -> bool {
        self.selected.with(Option::is_some)
    }

    pub(super) fn matches(self, rule: &Rule) -> bool {
        self.selected
            .with(|target| target.as_deref().is_none_or(|t| rule.proxy == t))
    }

    pub(super) fn empty(self, s: State) -> View {
        view().flex_1().child(dynamic(move || {
            let loading = s
                .feedback
                .has(|i| matches!(i, feedback::Intent::Load(Page::Rules)));
            if loading || s.feedback.failed(Page::Rules) {
                return no_items(
                    s,
                    Page::Rules,
                    "规则",
                    "暂无规则",
                    "请检查当前配置的规则列表。",
                );
            }
            if let Some(target) = self.selected.get() {
                let target_name = target_display_name(&target).to_owned();
                let query = s.filter.get().trim().to_owned();
                if !query.is_empty() {
                    return view()
                        .flex_1()
                        .min_h(px(135.))
                        .justify_center()
                        .items_center()
                        .gap_2()
                        .child(heading("没有匹配的规则"))
                        .child(
                            secondary(format!("在目标「{target_name}」中未找到「{query}」"))
                                .max_w(px(380.))
                                .truncate(),
                        )
                        .child(
                            row()
                                .child(button("清除搜索", move || {
                                    s.filter.set(String::new());
                                    s.search.focus();
                                }))
                                .child(button("查看全部规则", move || self.reset())),
                        );
                }
                return empty("该目标暂无规则", "当前配置中没有指向该目标的规则。")
                    .child(button("查看全部规则", move || self.reset()));
            }
            no_items(
                s,
                Page::Rules,
                "规则",
                "暂无规则",
                "请检查当前配置的规则列表。",
            )
        }))
    }
}

fn groups(rules: &[Rule], selected: Option<&str>) -> Vec<(Target, usize)> {
    let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
    for (idx, rule) in rules.iter().enumerate() {
        counts
            .entry(rule.proxy.as_str())
            .and_modify(|(_, count)| *count += 1)
            .or_insert((idx, 1));
    }
    let mut entries: Vec<(Target, usize, usize)> = counts
        .iter()
        .map(|(proxy, &(first, count))| (Target::new(proxy), count, first))
        .collect();
    if let Some(key) = selected
        && !counts.contains_key(key)
    {
        entries.push((Target::new(key), 0, usize::MAX));
    }
    entries.sort_unstable_by_key(|(_, count, first)| (Reverse(*count), *first));
    entries
        .into_iter()
        .map(|(target, count, _)| (target, count))
        .collect()
}

fn item(selection: Selection, target: Option<Target>, count: impl Fn() -> usize + 'static) -> View {
    let title = target
        .as_ref()
        .map_or("全部规则", |t| t.name.as_str())
        .to_string();
    let symbol = match &target {
        Some(t) => view()
            .size(px(24.))
            .flex_shrink_0()
            .items_center()
            .justify_center()
            .child(icon(target_icon(&t.key), 16., target_tone(&t.key))),
        None => view()
            .size(px(24.))
            .flex_shrink_0()
            .items_center()
            .justify_center()
            .child(icon(Page::Rules.path(), 17., accent())),
    };
    let next_key = target.as_ref().map(|t| t.key.clone());
    let match_key = next_key.clone();
    let active = computed(move || selection.selected.with(|s| *s == match_key));
    control(format!("筛选 · {title}"), move || {
        selection.selected.set(next_key.clone())
    })
    .accessibility_state(move || selected_state(active.get()))
    .flex_row()
    .items_center()
    .h(px(42.))
    .px(px(7.))
    .gap(px(7.))
    .bg(move || if active.get() { tint() } else { surface() })
    .hover(|v| v.bg(hover()))
    .child(symbol)
    .child(
        label(title)
            .flex_1()
            .min_w(px(0.))
            .truncate()
            .text_color(move || if active.get() { accent() } else { ink() }),
    )
    .child(secondary(move || count().to_string()).flex_shrink_0())
}

pub(super) fn panel(s: State) -> View {
    let selection = s.rule_target;
    let targets = computed(move || {
        let selected = selection.selected();
        s.rules.with(|rules| groups(rules, selected.as_deref()))
    });
    card()
        .w(|| px((window().width.0 * 0.19).clamp(173., 260.)))
        .min_h(px(0.))
        .p(px(8.))
        .gap(px(5.))
        .child(item(selection, None, move || s.rules.with(|r| r.len())))
        .child(view().h(px(1.)).bg(border()))
        .child(
            list(
                move || targets.with(Vec::len),
                move |at| {
                    let target = computed(move || {
                        targets.with(|v| v.get(at.index()).map(|(t, _)| t.clone()))
                    });
                    dynamic_view(move || {
                        target.get().map_or_else(view, |t| {
                            item(selection, Some(t), move || {
                                targets.with(|v| v.get(at.index()).map_or(0, |(_, n)| *n))
                            })
                        })
                    })
                },
            )
            .key_at(move |i| targets.with(|v| v.get(i).map(|(t, _)| t.key.clone())))
            .fade_edges()
            .estimated_item_size(px(42.))
            .flex_1(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(proxy: &str) -> Rule {
        Rule {
            kind: "Domain".into(),
            payload: "example.invalid".into(),
            proxy: proxy.into(),
            ..Default::default()
        }
    }

    #[test]
    fn groups_sort_by_count_desc_with_first_appearance_tiebreak_and_fallback_name() {
        let rules = vec![
            rule("Proxy"),
            rule("DIRECT"),
            rule("REJECT"),
            rule("DIRECT"),
            rule("Proxy"),
            rule(""),
        ];
        let rows = groups(&rules, None);
        let summary: Vec<(&str, &str, usize)> = rows
            .iter()
            .map(|(t, n)| (t.key.as_str(), t.name.as_str(), *n))
            .collect();
        assert_eq!(
            summary,
            vec![
                ("Proxy", "Proxy", 2),
                ("DIRECT", "DIRECT", 2),
                ("REJECT", "REJECT", 1),
                ("", "未指定", 1),
            ]
        );
        assert_eq!(target_icon("TAILSCALE"), Page::Tailscale.path());
        assert_eq!(target_icon("Proxy"), Page::Proxies.path());
        assert_eq!(target_icon("DIRECT"), DIRECT_ICON);
        assert_eq!(target_icon("REJECT-DROP"), REJECT_ICON);
        assert_eq!(target_icon("COMPATIBLE"), PASS_ICON);
    }

    #[test]
    fn groups_preserve_missing_selected_target_with_zero_count() {
        let rules = vec![rule("DIRECT"), rule("Proxy")];
        let rows = groups(&rules, Some("RemovedGroup"));
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2], (Target::new("RemovedGroup"), 0));

        let existing = groups(&rules, Some("DIRECT"));
        assert_eq!(existing.len(), 2);

        let empty_selected = groups(&[], Some(""));
        assert_eq!(
            empty_selected,
            vec![(
                Target {
                    key: String::new(),
                    name: "未指定".into()
                },
                0
            )]
        );
    }
}
