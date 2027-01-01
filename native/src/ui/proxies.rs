//! A single virtualized list for group headers and visible rows of cards.
//! Keep expansion keyed by group name so updates and sorting preserve it.
use super::*;
use crate::{
    engine::api::{Proxies, Proxy},
    themes::{NodeField, NodeRow},
};
use std::collections::{BTreeSet, HashMap, HashSet};

const CHECK: &str = "M4 12l5 5L20 6";
const TUNE: &str = "M3 7h5M12 7h9M3 17h10M17 17h4M8 7a2 2 0 1 0 4 0 2 2 0 1 0-4 0M13 17a2 2 0 1 0 4 0 2 2 0 1 0-4 0";
const TARGET: &str = "M12 2v4M12 18v4M2 12h4M18 12h4M4 12a8 8 0 1 0 16 0 8 8 0 1 0-16 0M10 12a2 2 0 1 0 4 0 2 2 0 1 0-4 0";
const RIGHT: &str = "M9 6l6 6-6 6";

fn display_order(app: &Value) -> &str {
    match string(app, "proxyDisplayOrder") {
        "" => "delay",
        order => order,
    }
}

fn hide_unavailable(app: &Value) -> bool {
    app["hideUnavailableProxies"].as_bool().unwrap_or(true)
}

fn choice(
    title: &'static str,
    path: &'static str,
    checked: impl Fn() -> bool + Copy + 'static,
    select: impl Fn() + 'static,
) -> View {
    control(title, select)
        .accessibility_state(move || selected_state(checked()))
        .flex_row()
        .items_center()
        .gap(px(8.))
        .px(px(7.))
        .min_h(px(32.))
        .hover(|h| h.bg(hover()))
        .child(icon(path, 15., ink()))
        .child(label(title).flex_1())
        .child(when(checked, || icon(CHECK, 16., accent())))
}

fn display_menu(s: State) -> View {
    let group = |title: &'static str| secondary(title).text_size(px(11.)).px(px(9.)).py(px(5.));
    let separator = || view().my(px(4.)).h(px(1.)).bg(border());
    let order = |id: &'static str, title, path| {
        choice(
            title,
            path,
            move || s.config().is_some_and(|c| display_order(&c.app) == id),
            move || s.change(Change::Settings(json!({"proxyDisplayOrder":id}))),
        )
    };
    let hide = move || s.config().is_some_and(|c| hide_unavailable(&c.app));
    let info = |mode: &'static str, title, path| {
        choice(
            title,
            path,
            move || {
                s.config()
                    .is_some_and(|c| (c.app["proxyDisplayMode"] == "simple") == (mode == "simple"))
            },
            move || s.change(Change::Settings(json!({"proxyDisplayMode":mode}))),
        )
    };
    card()
        .w(px(224.))
        .gap(px(1.))
        .p(px(6.))
        .child(group("显示内容"))
        .child(choice(
            "显示隐藏代理组",
            "M3 4h18l-7 8v6l-4 2v-8z",
            move || s.show_hidden.get(),
            move || {
                let show = !s.show_hidden.get_untracked();
                s.show_hidden.set(show);
                if s.has_profile() {
                    let mode = if s.mode_is("global") {
                        "global"
                    } else {
                        "rule"
                    };
                    let total = s
                        .groups
                        .with_untracked(|p| p.visible_groups_in_mode(show, mode).len());
                    s.counts.update(|counts| counts.0 = Some(total));
                }
            },
        ))
        .child(choice(
            "隐藏不可用节点",
            "M3 3l18 18M5 6C2 9 2 12 2 12s4 7 10 7l4-1M8 5l4-1c6 0 10 8 10 8l-3 4",
            hide,
            move || s.change(Change::Settings(json!({"hideUnavailableProxies":!hide()}))),
        ))
        .child(choice(
            "仅显示纯净节点（≥ 76）",
            purity::SHIELD,
            move || s.purity.filter.get(),
            move || s.purity.filter.update(|enabled| *enabled = !*enabled),
        ))
        .child(separator())
        .child(group("排序"))
        .child(order("default", "默认", "M4 6h16M4 12h12M4 18h8"))
        .child(order("delay", "延迟", TEST_ICON))
        .child(order("purity", "纯净度优先", purity::SHIELD))
        .child(order(
            "name",
            "名称",
            "M2 19L8 5l6 14M4 14h8M16 10h5v9h-5v-5h5",
        ))
        .child(separator())
        .child(group("信息模式"))
        .child(info("simple", "简洁信息", "M3 9h18M3 15h18"))
        .child(info("full", "详细信息", "M3 6h18M3 12h18M3 18h18"))
}

pub(super) fn options(s: State) -> View {
    row()
        .gap(px(2.))
        .child(when(
            move || s.has_profile(),
            move || {
                row()
                    .gap(px(2.))
                    .child(when(
                        move || s.running() && !s.groups.with(|model| model.is_preview()),
                        move || purity::toolbar(s),
                    ))
                    .child(filter_groups::toolbar(s))
                    .child(icon_button(
                        "搜索全部节点",
                        SEARCH_ICON,
                        move || {
                            if s.find_nodes.get() {
                                accent()
                            } else {
                                muted()
                            }
                        },
                        move || commands::find(s),
                    ))
                    .child(icon_button(
                        "刷新代理组",
                        REFRESH_ICON,
                        muted(),
                        move || s.send(Action::Refresh),
                    ))
            },
        ))
        .child(
            nsh_base::popover()
                .popup_class("transition duration-150 ease-out")
                .popup_starting_class("opacity-0 -translate-y-[4px]")
                .popup_ending_class("opacity-0 -translate-y-[2px] duration-100")
                .align(Align::End)
                .offset(px(4.))
                .margin(px(8.))
                .trigger(
                    view()
                        .size(px(28.))
                        .focusable(true)
                        .label("节点显示设置")
                        .role(AccessibilityRole::Button)
                        .cursor_pointer()
                        .rounded(px(7.))
                        .transition_colors()
                        .duration(transitions::RESPONSE)
                        .ease_out()
                        .focus_visible(|h| h.outline(px(2.)).outline_color(accent()))
                        .hover(|h| h.bg(hover()))
                        .items_center()
                        .justify_center()
                        .child(icon(TUNE, 17., ink())),
                )
                .child(display_menu(s)),
        )
}

fn column_count(w: f32, preference: &str, theme: Option<NodeRow>) -> usize {
    let automatic = if w >= 1536. {
        5
    } else if w >= 1280. {
        4
    } else if w >= 1024. {
        3
    } else {
        2
    };
    preference
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=5).contains(n))
        .unwrap_or_else(|| theme.map_or(automatic, |t| t.columns as usize))
}

fn delay(proxies: &Proxies, results: &HashMap<String, u32>, name: &str) -> Option<u32> {
    results
        .get(name)
        .copied()
        .or_else(|| proxies.proxies.get(name)?.last_delay())
}

/// Pure display projection for a group's visible cards.
/// Never hides the currently selected (`now`) or pinned (`fixed`) member due to
/// `hideUnavailableProxies`, and keeps nested proxy groups plus already-visible
/// cards being re-tested in place.
fn visible_members(
    proxies: &Proxies,
    group: &str,
    filter: &str,
    order: &str,
    hide: bool,
    results: &HashMap<String, u32>,
    testing: &state::DelayProgress,
) -> Vec<String> {
    let Some(value) = proxies.proxies.get(group) else {
        return vec![];
    };
    let q = filter.trim().to_lowercase();
    let mut list: Vec<_> = value
        .all
        .iter()
        .filter(|name| q.is_empty() || name.to_lowercase().contains(&q))
        .filter(|name| {
            !hide
                || value.is_active_member(name)
                || testing.keeps_visible(name)
                || proxies.proxies.get(*name).is_some_and(Proxy::is_group)
                || delay(proxies, results, name) != Some(0)
        })
        .cloned()
        .collect();
    match order {
        "delay" => {
            list.sort_by_cached_key(|name| testing.sort_key(name, delay(proxies, results, name)))
        }
        "name" => list.sort_by_cached_key(|name| name.to_lowercase()),
        _ => {}
    }
    list
}

/// Pure domain query for group delay testing.
/// Respects explicit search filters, but never drops nodes hidden by
/// `hideUnavailableProxies` so timed-out nodes and auto groups can always recover.
fn group_test_targets(proxies: &Proxies, group: &str, filter: &str) -> Vec<String> {
    let Some(value) = proxies.proxies.get(group) else {
        return vec![];
    };
    let q = filter.trim().to_lowercase();
    value
        .all
        .iter()
        .filter(|name| q.is_empty() || name.to_lowercase().contains(&q))
        .cloned()
        .collect()
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Line {
    Header(String),
    Cards(String, Vec<String>),
    NoMatches(String, Option<usize>),
    Pending(String),
}

fn is_open(s: State, collapsed: Signal<BTreeSet<String>>, group: &str, searching: bool) -> bool {
    if searching {
        !collapsed.with(|set| set.contains(group))
    } else {
        s.expanded
            .with(|set| set.as_ref().is_some_and(|names| names.contains(group)))
    }
}

#[derive(Clone, Copy)]
struct Layout {
    state: State,
    columns: Memo<usize>,
    simple: Memo<bool>,
    search: Signal<String>,
    local_query: Signal<String>,
    collapsed: Signal<BTreeSet<String>>,
    list: ElementRef,
    rows: Memo<Vec<Line>>,
}

impl Layout {
    fn new(s: State) -> Self {
        let search = signal(String::new());
        let local_query = signal(String::new());
        let collapsed = signal(BTreeSet::<String>::new());
        effect(move || {
            s.filter.get();
            collapsed.set(Default::default());
        });
        let columns = computed(move || {
            s.config().map_or(2, |c| {
                column_count(
                    window().width.0,
                    string(&c.app, "proxyCols"),
                    s.themes.node_row(),
                )
            })
        });
        let simple = computed(move || {
            s.config()
                .is_some_and(|c| c.app["proxyDisplayMode"] == "simple")
        });
        let rows = computed(move || {
            let Some(c) = s.config() else { return vec![] };
            let model = s.groups.get();
            let order = display_order(&c.app);
            let hide = hide_unavailable(&c.app);
            let mut rows = vec![];
            let global = s.filter.get().trim().to_lowercase();
            let searching = !global.is_empty();
            let mode = if s.mode_is("global") {
                "global"
            } else {
                "rule"
            };
            for group in model.visible_groups_in_mode(s.show_hidden.get(), mode) {
                let open = is_open(s, collapsed, &group, searching);
                if !searching && !open {
                    rows.push(Line::Header(group));
                    continue;
                }
                let group_matches = searching && group.to_lowercase().contains(&global);
                let query = if searching && !group_matches {
                    global.clone()
                } else if !s.find_nodes.get() && search.with(|q| q == &group) {
                    local_query.get()
                } else {
                    String::new()
                };
                let mut nodes = if hide || order == "delay" {
                    s.testing_nodes.with(|testing| {
                        s.delays.with(|results| {
                            visible_members(&model, &group, &query, order, hide, results, testing)
                        })
                    })
                } else {
                    visible_members(
                        &model,
                        &group,
                        &query,
                        order,
                        hide,
                        &HashMap::new(),
                        &Default::default(),
                    )
                };
                s.purity.arrange(&mut nodes, order);
                if searching && nodes.is_empty() && !group_matches {
                    continue;
                }
                rows.push(Line::Header(group.clone()));
                if !open {
                    continue;
                }
                if nodes.is_empty()
                    && model.proxies[&group].pending_members
                    && query.trim().is_empty()
                {
                    rows.push(Line::Pending(group.clone()));
                } else if nodes.is_empty() {
                    let hidden_total = (hide && !s.purity.filter.get() && query.trim().is_empty())
                        .then(|| model.proxies.get(&group).map_or(0, |p| p.all.len()))
                        .filter(|&total| total > 0);
                    rows.push(Line::NoMatches(group.clone(), hidden_total));
                }
                for chunk in nodes.chunks(columns.get()) {
                    rows.push(Line::Cards(group.clone(), chunk.to_vec()));
                }
            }
            rows
        });
        Self {
            state: s,
            columns,
            simple,
            search,
            local_query,
            collapsed,
            list: element_ref(),
            rows,
        }
    }
    fn toggle(self, name: &str) {
        transitions::disclosure();
        if self.state.filter.with_untracked(|q| !q.trim().is_empty()) {
            self.collapsed.update(|set| {
                if !set.remove(name) {
                    set.insert(name.into());
                }
            });
            return;
        }
        self.state.expanded.update(|v| {
            let open = v.get_or_insert_default();
            if !open.remove(name) {
                open.insert(name.into());
            }
        });
        if self.search.with_untracked(|v| v == name) {
            self.close_search()
        }
    }
    fn close_search(self) {
        self.local_query.set(String::new());
        self.search.set(String::new())
    }
    fn expand(self, name: &str) {
        if self.state.filter.with_untracked(|q| !q.trim().is_empty()) {
            self.collapsed.update(|set| {
                set.remove(name);
            });
            return;
        }
        self.state.expanded.update(|v| {
            v.get_or_insert_default().insert(name.to_owned());
        });
    }
    fn locate(self, group: &str) {
        let s = self.state;
        self.close_search();
        s.find_nodes.set(false);
        s.filter.set(String::new());
        self.expand(group);
        let current = s.groups.with_untracked(|g| {
            g.proxies
                .get(group)
                .map(|p| p.now.clone())
                .unwrap_or_default()
        });
        let at = self.rows.with_untracked(|rows| {
            rows.iter().position(
                |r| matches!(r,Line::Cards(g,nodes) if g==group && nodes.contains(&current)),
            )
        });
        if let Some(index) = at {
            self.list
                .scroll_to_index(index as u32, Percentage(0.5), px(0.), true);
        } else {
            s.notify("当前节点不可见，请检查代理组和筛选条件")
        }
    }
    fn group_query_untracked(self, group: &str) -> String {
        let s = self.state;
        let global = s.filter.with_untracked(|q| q.trim().to_lowercase());
        if !global.is_empty() {
            if group.to_lowercase().contains(&global) {
                String::new()
            } else {
                global
            }
        } else if !s.find_nodes.get_untracked() && self.search.with_untracked(|q| q == group) {
            self.local_query.get_untracked()
        } else {
            String::new()
        }
    }
    fn test(self, group: &str) {
        let s = self.state;
        let query = self.group_query_untracked(group);
        let hide = s.status.with_untracked(|st| {
            st.as_ref()
                .is_none_or(|st| hide_unavailable(&st.config.app))
        });
        let (mut targets, mut currently_visible) = s.groups.with_untracked(|model| {
            let targets = group_test_targets(model, group, &query);
            let visible = s.testing_nodes.with_untracked(|testing| {
                s.delays.with_untracked(|results| {
                    visible_members(model, group, &query, "default", hide, results, testing)
                })
            });
            (targets, visible)
        });
        s.purity.filter_targets(&mut targets);
        s.purity.filter_targets(&mut currently_visible);
        self.expand(group);
        if !targets.is_empty() {
            let target_set: HashSet<&str> = targets.iter().map(String::as_str).collect();
            let keep_visible = currently_visible
                .into_iter()
                .filter(|name| target_set.contains(name.as_str()))
                .collect();
            s.test_group_delays(group.to_owned(), targets, keep_visible);
        }
    }
}

fn header(layout: Layout, name: String, live: bool) -> View {
    let s = layout.state;
    let group = name.clone();
    let open = computed(move || {
        is_open(
            s,
            layout.collapsed,
            &group,
            s.filter.with(|q| !q.trim().is_empty()),
        )
    });
    let query = layout.search;
    let info = name.clone();
    let title = name.clone();
    let n = name.clone();
    let count = name.clone();
    let count_visible = name.clone();
    let test_visible = name.clone();
    let locate = name.clone();
    let find = name.clone();
    let test = name.clone();
    let clear = name.clone();
    let pinned = name.clone();
    let filter_check = name.clone();
    let filter_name = name.clone();
    let text = move || {
        if let Some(preview) = s.feedback.find(|intent| match intent {
            feedback::Intent::Proxy(group, node) if group == &info => {
                Some(format!("正在切换至 {node}…"))
            }
            _ => None,
        }) {
            return preview;
        }
        s.groups.with(|model| {
            model
                .proxies
                .get(&info)
                .map(|v| {
                    if v.pending_members {
                        format!("{}   ·   节点集待加载", v.kind)
                    } else if v.kind.eq_ignore_ascii_case("smart") && !v.now.is_empty() {
                        match v.fixed.as_deref().filter(|x| !x.is_empty()) {
                            Some(pin) => format!("Smart · 已固定 {pin}"),
                            None => format!("Smart · 默认候选 {}", v.now),
                        }
                    } else if v.now.is_empty() {
                        v.kind.clone()
                    } else {
                        format!("{}   ·   {}", v.kind, v.now)
                    }
                })
                .unwrap_or_default()
        })
    };
    let accessible = name.clone();
    let target = control(name.clone(), move || layout.toggle(&n))
        .label(move || format!("{} {accessible}", if open.get() { "折叠" } else { "展开" }))
        .accessibility_state(move || nsh_core::AccessibilityState {
            expanded: Some(open.get()),
            ..Default::default()
        })
        .flex_1()
        .min_w(px(0.))
        .h_full()
        .flex_row()
        .items_center()
        .gap(px(9.))
        .child(
            label(title)
                .text_size(px(15.))
                .font_weight(FontWeight::SEMIBOLD)
                .max_w(|| px((window().width.0 * 0.21).clamp(144., 340.)))
                .truncate(),
        )
        .child(
            view()
                .rounded(px(6.))
                .min_w(px(23.))
                .h(px(21.))
                .px(px(6.))
                .bg(inset())
                .justify_center()
                .items_center()
                .child(
                    secondary(move || {
                        let total = s
                            .groups
                            .with(|data| data.proxies.get(&count).map_or(0, |p| p.all.len()));
                        if open.get() {
                            let visible: usize = layout.rows.with(|lines| {
                                lines
                                    .iter()
                                    .filter_map(|line| match line {
                                        Line::Cards(g, nodes) if g == &count_visible => {
                                            Some(nodes.len())
                                        }
                                        _ => None,
                                    })
                                    .sum()
                            });
                            if visible < total {
                                return format!("{visible}/{total}");
                            }
                        }
                        total.to_string()
                    })
                    .text_size(px(11.)),
                ),
        )
        .child(divider())
        .child(secondary(text).flex_1().min_w(px(0.)).truncate());
    let active = name.clone();
    let show = move || !s.find_nodes.get() && query.with(|v| v == &active);
    let close = move || layout.close_search();
    let header = row()
        .h(px(49.))
        .px(px(9.))
        .rounded(px(10.))
        .border_1()
        .border_color(border())
        .bg(surface())
        .gap(px(4.))
        .child(
            icon_control(format!("展开或折叠 {name}"), move || {
                layout.toggle(&name)
            })
            .child(
                icon(
                    RIGHT,
                    16.,
                    move || if open.get() { accent() } else { muted() },
                )
                .rotate(move || deg(if open.get() { 90. } else { 0. }))
                .transition()
                .duration(185.)
                .ease_out(),
            ),
        )
        .child(target)
        .child(
            when(show, move || {
                transitions::appear(
                    row()
                        .w(move || px((window().width.0 * 0.24).clamp(160., 308.)))
                        .gap(px(2.))
                        .on_key_down(move |e: &KeyEvent| {
                            if e.key.as_str() == "Escape" {
                                close()
                            }
                        })
                        .child(
                            text_field(
                                "搜索代理节点",
                                "输入节点名",
                                layout.local_query,
                                false,
                                true,
                            )
                            .flex_1(),
                        )
                        .child(icon_button("关闭节点搜索", CLOSE_ICON, muted(), close)),
                )
            })
            .otherwise(move || {
                let find = find.clone();
                row().gap(px(3.)).child(icon_button(
                    format!("搜索 {find}"),
                    SEARCH_ICON,
                    muted(),
                    move || {
                        s.filter.set(String::new());
                        s.find_nodes.set(false);
                        layout.expand(&find);
                        layout.local_query.set(String::new());
                        query.set(find.clone());
                    },
                ))
            }),
        )
        .child(when(
            move || {
                s.filter_groups
                    .with(|fg| fg.status_by_group_name(&filter_check).is_some())
            },
            move || {
                let name = filter_name.clone();
                dynamic_view(move || {
                    filter_groups::group_header_extras(s, &name).unwrap_or_else(view)
                })
            },
        ));
    if !live {
        return header;
    }
    header
        .child(when(
            move || {
                s.groups.with(|data| {
                    data.proxies
                        .get(&pinned)
                        .is_some_and(|p| p.fixed.as_deref().is_some_and(|v| !v.is_empty()))
                })
            },
            move || {
                let clear = clear.clone();
                icon_button(
                    format!("取消固定 {clear}"),
                    "M9 3h6M9 4v5l-3 4h12l-3-4V4M12 13v8M2 2l20 20",
                    danger(),
                    move || s.send(Action::Unfix(clear.clone())),
                )
            },
        ))
        .child(icon_button(
            format!("定位当前节点 {locate}"),
            TARGET,
            muted(),
            move || layout.locate(&locate),
        ))
        .child({
            let testing_group = test.clone();
            let test_busy = computed(move || {
                s.testing_nodes
                    .with(|nodes| nodes.testing_group(&testing_group))
            });
            icon_control(format!("组测速 {test}"), move || layout.test(&test))
                .accessibility_description(format!(
                    "测速「{test_visible}」中的节点（包含已隐藏的不可用节点）"
                ))
                .child(when(move || test_busy.get(), || spinner(false)))
                .child(when(
                    move || !test_busy.get(),
                    || icon(TEST_ICON, 16., muted()).transition_colors(),
                ))
        })
}

fn node(
    s: State,
    group: &str,
    name: String,
    simple: bool,
    template: Option<NodeRow>,
    live: bool,
) -> View {
    let key = group.to_owned();
    let selected = name.clone();
    let pending_group = key.clone();
    let pending_node = selected.clone();
    let pending = computed(move || {
        s.feedback.find(|i| match i {
            feedback::Intent::Proxy(group, name) if group == &pending_group => {
                Some(name == &pending_node)
            }
            _ => None,
        })
    });
    let active = computed(move || {
        pending.get().unwrap_or_else(|| {
            s.groups
                .with(|model| model.proxies.get(&key).is_some_and(|p| p.now == selected))
        })
    });
    let details = name.clone();
    let testing_name = name.clone();
    let waiting = computed(move || {
        s.testing_nodes
            .with(|nodes| nodes.pending.contains(&testing_name))
    });
    let ms = name.clone();
    let duration = computed(move || s.groups.with(|g| s.delays.with(|d| delay(g, d, &ms))));
    let channel = group.to_owned();
    let choose = name.clone();
    let inline = template.is_some() || simple;
    let eligible = live
        && s.groups
            .with_untracked(|model| crate::engine::probe::purity::eligible(model, &name));
    let badge_name = name.clone();
    let has_badge = computed(move || eligible && s.purity.has_badge(&badge_name));
    let solid = move || template.is_some_and(|t| t.solid) && active.get();
    let mut target = if live {
        control(format!("选择 {group} · {name}"), move || {
            s.send(Action::SelectProxy(channel.clone(), choose.clone()))
        })
        .accessibility_state(move || selected_state(active.get()))
        .disabled(move || pending.get().is_some())
        .hover(|h| h.border_color(selected_edge()))
    } else {
        view()
    }
    .size_full()
    .rounded(px(nsh_base::theme().radius.0.min(10.)))
    .px(px(11.))
    .py(px(5.))
    .justify_center()
    .gap(px(6.))
    .bg(move || {
        if solid() {
            primary()
        } else if active.get() {
            tint()
        } else {
            surface()
        }
    })
    .border_1()
    .border_color(move || {
        if active.get() {
            selected_edge()
        } else {
            border()
        }
    });
    let protocol = move || {
        s.groups.with(|data| {
            data.proxies
                .get(&details)
                .map(|proxy| {
                    if proxy.udp {
                        format!("{}   ·   UDP", proxy.kind)
                    } else {
                        proxy.kind.clone()
                    }
                })
                .unwrap_or_default()
        })
    };
    let fields = template.map_or(
        [NodeField::Name, NodeField::State, NodeField::Protocol],
        |row| row.fields,
    );
    let mut line = row()
        .gap(px(if template.is_some() { 9. } else { 3. }))
        .pr(move || {
            px(if !inline {
                0.
            } else if has_badge.get() {
                108.
            } else if live {
                65.
            } else {
                0.
            })
        });
    for field in fields {
        line = match field {
            NodeField::Name => line.child(
                label(name.clone())
                    .flex_1()
                    .text_size(px(13.5))
                    .font_weight(FontWeight::MEDIUM)
                    .transition_colors()
                    .duration(transitions::RESPONSE)
                    .text_color(move || {
                        if solid() {
                            on_primary()
                        } else if active.get() {
                            accent()
                        } else {
                            ink()
                        }
                    })
                    .truncate(),
            ),
            NodeField::State => line.child(
                when(
                    move || pending.get() == Some(true),
                    move || {
                        secondary("切换中")
                            .text_color(move || if solid() { on_primary() } else { accent() })
                    },
                )
                .otherwise(move || {
                    when(
                        move || active.get(),
                        || {
                            view()
                                .size(px(16.))
                                .rounded(px(8.))
                                .items_center()
                                .justify_center()
                                .bg(primary())
                                .child(icon(CHECK, 12., on_primary()))
                        },
                    )
                }),
            ),
            NodeField::Protocol if !simple && template.is_some() => line.child(
                secondary(protocol.clone())
                    .max_w(relative(0.32))
                    .text_size(px(11.5))
                    .truncate()
                    .transition_colors()
                    .duration(transitions::RESPONSE)
                    .text_color(move || if solid() { on_primary() } else { muted() }),
            ),
            _ => line,
        }
    }
    target = target.child(line);
    if !inline {
        target = target.child(
            row()
                .gap(px(4.))
                .pr(move || {
                    px(if has_badge.get() {
                        108.
                    } else if live {
                        62.
                    } else {
                        0.
                    })
                })
                .child(secondary(protocol).text_size(px(11.5)).truncate()),
        )
    }
    let menu_name = name.clone();
    let card = view()
        .flex_1()
        .relative()
        .min_w(px(0.))
        .h(px(if simple {
            40.
        } else if inline {
            46.
        } else {
            62.
        }))
        .on_context_menu(move |e: &ContextMenuEvent| {
            if live {
                s.node_menu.set(Some((menu_name.clone(), e.page_position)));
            }
        })
        .child(target);
    if !live {
        return card;
    }
    let bottom = if simple {
        6.
    } else if inline {
        9.
    } else {
        3.
    };
    let card = if eligible {
        card.child(purity::badge(s, group, name.clone(), bottom, solid))
    } else {
        card
    };
    let test_group = group.to_owned();
    card.child(
        control(format!("测速 {group} · {name}"), move || {
            s.test_node_delay(Some(test_group.clone()), name.clone());
        })
        .absolute()
        .bottom(px(bottom))
        .right(px(5.))
        .min_w(px(50.))
        .h(px(27.))
        .px(px(4.))
        .flex_row()
        .gap(px(3.))
        .items_center()
        .justify_end()
        .hover(|h| h.border_color(selected_edge()))
        .child(when(move || waiting.get(), move || spinner(solid())))
        .child(when(
            move || !waiting.get(),
            move || {
                secondary(move || match duration.get() {
                    Some(0) => "超时".into(),
                    Some(n) => n.to_string(),
                    None => "测试".into(),
                })
                .font_weight(FontWeight::MEDIUM)
                .transition_colors()
                .duration(transitions::RESPONSE)
                .text_color(move || {
                    if solid() {
                        on_primary()
                    } else {
                        match duration.get() {
                            Some(0) => danger(),
                            Some(_) => good(),
                            None => accent(),
                        }
                    }
                })
            },
        ))
        .child(when(
            move || !waiting.get() && duration.get().is_some_and(|d| d > 0),
            move || {
                secondary("ms")
                    .text_size(px(10.5))
                    .transition_colors()
                    .duration(transitions::RESPONSE)
                    .text_color(move || if solid() { on_primary() } else { good() })
            },
        )),
    )
}

fn row_view(layout: Layout, line: Line, live: bool) -> View {
    let s = layout.state;
    match line {
        Line::Header(name) => header(layout, name, live),
        Line::Pending(_) => row()
            .h(px(39.))
            .px(px(10.))
            .child(secondary("启动后加载节点集。")),
        Line::Cards(group, nodes) => {
            let simple = layout.simple.get();
            let template = s.themes.node_row();
            let gap = layout.columns.get().saturating_sub(nodes.len());
            row()
                .gap(px(9.))
                .items_stretch()
                .children(
                    nodes
                        .into_iter()
                        .map(|name| node(s, &group, name, simple, template, live)),
                )
                .children((0..gap).map(|_| spacer()))
        }
        Line::NoMatches(group, hidden_total) => {
            let mut empty_row = row().h(px(39.)).px(px(10.)).gap(px(8.)).child(secondary(
                if hidden_total.is_some() {
                    "此组的节点均已隐藏。"
                } else {
                    "组内没有匹配的节点。"
                },
            ));
            if let Some(total) = hidden_total {
                if live {
                    let test_group = group.clone();
                    empty_row = empty_row.child(button(
                        format!("测速全部 {total} 个节点"),
                        move || layout.test(&test_group),
                    ));
                }
                empty_row.child(button("显示不可用节点", move || {
                    s.change(Change::Settings(json!({"hideUnavailableProxies":false})))
                }))
            } else {
                empty_row.child(button("清除筛选", move || {
                    layout.close_search();
                    s.filter.set(String::new());
                    s.purity.filter.set(false);
                }))
            }
        }
    }
}

pub(super) fn context_menu(s: State) -> impl IntoElement {
    dynamic(move || {
        let Some((proxy, pos)) = s.node_menu.get() else {
            return view();
        };
        let plugins = s.plugins.get().enabled_node_plugins();
        let purity_eligible = s
            .groups
            .with_untracked(|model| crate::engine::probe::purity::eligible(model, &proxy));
        let item_count = plugins.len() + usize::from(purity_eligible);
        let win = window();
        let menu_w = 224.;
        let menu_h = (item_count.max(1) as f32 * 34. + 38.).min(380.);
        let x = pos.x.0.min((win.width.0 - menu_w - 12.).max(8.)).max(8.);
        let y = pos.y.0.min((win.height.0 - menu_h - 12.).max(8.)).max(8.);
        let close = move || s.node_menu.set(None);

        let mut menu = card()
            .absolute()
            .left(px(x))
            .top(px(y))
            .w(px(menu_w))
            .p(px(6.))
            .gap(px(2.))
            .child(
                secondary(proxy.clone())
                    .text_size(px(11.))
                    .px(px(8.))
                    .py(px(4.))
                    .truncate(),
            );

        if purity_eligible {
            let target_proxy = proxy.clone();
            menu = menu.child(
                control(format!("检测纯净度 · {target_proxy}"), move || {
                    close();
                    purity::start_single(s, target_proxy.clone());
                })
                .disabled(move || s.purity.busy() || !s.running())
                .flex_row()
                .items_center()
                .gap(px(6.))
                .px(px(8.))
                .min_h(px(32.))
                .rounded(px(6.))
                .hover(|h| h.bg(hover()))
                .child(icon(purity::SHIELD, 13.5, accent()))
                .child(label("检测纯净度").flex_1().truncate()),
            );
        }

        if plugins.is_empty() && !purity_eligible {
            menu = menu.child(secondary("暂无已启用的节点插件").px(px(8.)).py(px(6.)));
        } else {
            for plugin in plugins {
                let pid = plugin.id.clone();
                let pname = plugin.name.clone();
                let pname_open = plugin.name.clone();
                let target_proxy = proxy.clone();
                menu = menu.child(
                    control(format!("{} · {target_proxy}", pname), move || {
                        close();
                        s.panel.set(Some(Panel::NodePluginLoading {
                            plugin_id: pid.clone(),
                            plugin_name: pname_open.clone(),
                            proxy: target_proxy.clone(),
                        }));
                        s.send(Action::Plugin(
                            crate::engine::plugins::PluginAction::RunNodePlugin {
                                plugin_id: pid.clone(),
                                proxy: target_proxy.clone(),
                            },
                        ));
                    })
                    .flex_row()
                    .items_center()
                    .px(px(8.))
                    .min_h(px(32.))
                    .rounded(px(6.))
                    .hover(|h| h.bg(hover()))
                    .child(label(pname).flex_1().truncate()),
                );
            }
        }

        view()
            .absolute()
            .inset(px(0.))
            .on_key_down(move |e: &KeyEvent| {
                if e.key.as_str() == "Escape" {
                    close();
                }
            })
            .child(control("关闭节点菜单", close).absolute().inset(px(0.)))
            .child(menu)
    })
}

pub(super) fn page(s: State) -> View {
    view().flex_1().min_h(px(0.)).child(
        when(
            move || s.has_profile(),
            move || {
                let live = computed(move || s.running() && !s.groups.with(|g| g.is_preview()));
                let layout = Layout::new(s);
                let rows = layout.rows;
                effect(move || {
                    if !live.get() || !s.viewing(Page::Proxies) || !s.has_service() {
                        return;
                    }
                    let model = s.groups.get();
                    let names = rows.with(|lines| {
                        let mut missing = BTreeSet::new();
                        for line in lines {
                            if let Line::Cards(_, nodes) = line {
                                missing.extend(nodes.iter().filter(|n| {
                                    model.proxies.get(*n).is_some_and(|p| p.alive.is_none())
                                }));
                            }
                        }
                        missing.into_iter().cloned().collect::<Vec<_>>()
                    });
                    if !names.is_empty() {
                        s.send(Action::ProxyStates(names));
                    }
                });
                let count = computed(move || {
                    rows.with(|items| {
                        items
                            .iter()
                            .filter(|line| matches!(line, Line::Header(..)))
                            .count()
                    })
                });
                view()
                    .flex_1()
                    .min_h(px(0.))
                    .gap(px(7.))
                    .child(when(move || !live.get(), move || preview_bar(s)))
                    .child(when(
                        move || s.purity.filter.get(),
                        move || {
                            row()
                                .child(secondary("仅显示纯净度 ≥ 76 的已评分节点").flex_1())
                                .child(button("取消纯净度筛选", move || {
                                    s.purity.filter.set(false)
                                }))
                        },
                    ))
                    .child(when(
                        move || {
                            live.get()
                                && !s.purity.filter.get()
                                && !s.purity.has_entries()
                                && !s.purity.busy()
                                && s.config()
                                    .is_some_and(|c| display_order(&c.app) == "purity")
                        },
                        move || {
                            row()
                                .child(secondary("尚未检测纯净度，当前按默认顺序显示").flex_1())
                                .child(button("检测节点纯净度", move || {
                                    s.panel.set(Some(Panel::Purity(None)))
                                }))
                        },
                    ))
                    .child(when(
                        move || s.find_nodes.get(),
                        move || {
                            transitions::appear(
                                row()
                                    .child(activity::search(s, "搜索所有可见代理组和节点", true))
                                    .child(secondary(move || format!("{} 个代理组", count.get())))
                                    .child(button("结束搜索", move || {
                                        s.filter.set(String::new());
                                        s.find_nodes.set(false)
                                    })),
                            )
                        },
                    ))
                    .child(
                        list(
                            move || rows.with(Vec::len),
                            move |at| {
                                let line = computed(move || {
                                    rows.with(|rows| rows.get(at.index()).cloned())
                                });
                                view().pb(px(9.)).child(dynamic(move || {
                                    line.get()
                                        .map_or_else(view, |row| row_view(layout, row, live.get()))
                                }))
                            },
                        )
                        // Keep the header, its focus and its chevron across expansion.
                        // Only the visible virtual rows need an identity.
                        .key_at(move |i| rows.with(|lines| lines.get(i).cloned()))
                        .fade_edges_with(layout.list)
                        .estimated_item_size(px(62.))
                        .flex_1()
                        .empty(dynamic(move || {
                            if s.filter.with(|q| q.trim().is_empty())
                                && !s.show_hidden.get()
                                && s.groups.with(|p| !p.visible_groups(true).is_empty())
                            {
                                return empty("代理组均已隐藏", "可临时显示隐藏的代理组。").child(
                                    button("显示隐藏代理组", move || {
                                        s.show_hidden.set(true)
                                    }),
                                );
                            }
                            activity::no_items(
                                s,
                                Page::Proxies,
                                "代理组或节点",
                                "暂无代理组",
                                "请检查订阅是否包含代理组。",
                            )
                        })),
                    )
            },
        )
        .otherwise(move || activity::no_profile(s)),
    )
}

fn preview_bar(s: State) -> View {
    let bar = row()
        .min_h(px(38.))
        .flex_shrink_0()
        .gap(px(10.))
        .px(px(4.))
        .child(
            label("订阅预览")
                .text_color(accent())
                .font_weight(FontWeight::MEDIUM),
        )
        .child(
            secondary(move || {
                s.feedback.core_message().unwrap_or_else(|| {
                    if s.running() && s.feedback.failed(Page::Proxies) {
                        "实时状态读取失败，仍可浏览订阅"
                    } else if s.running() {
                        "正在读取实时状态…"
                    } else {
                        "启动后可切换节点和测速"
                    }
                })
            })
            .flex_1()
            .truncate(),
        );
    bar.child(when(
        move || !s.running(),
        move || {
            primary_button("启动", move || s.send(Action::Start))
                .label("从代理组启动")
                .disabled(move || s.busy.get() || s.feedback.core_pending())
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_filter_keeps_untested_nodes_and_nested_groups() {
        let proxies: Proxies = serde_json::from_value(json!({"proxies":{
            "Group":{"all":["Tokyo","Backup","alpha","Taipei","Paris"]},
            "Tokyo":{"history":[{"delay":74}]},
            "Backup":{"all":["Paris"],"history":[{"delay":0}]},
            "alpha":{},
            "Taipei":{"history":[{"delay":48},{"delay":0}]},
            "Paris":{"history":[{"delay":50}]}
        }}))
        .unwrap();
        let mut results = HashMap::new();
        assert_eq!(
            visible_members(
                &proxies,
                "Group",
                "",
                "delay",
                true,
                &results,
                &Default::default()
            ),
            ["Paris", "Tokyo", "Backup", "alpha"]
        );
        results.insert("Taipei".to_string(), 31);
        results.insert("Tokyo".to_string(), 0);
        assert_eq!(
            visible_members(
                &proxies,
                "Group",
                "",
                "delay",
                true,
                &results,
                &Default::default()
            ),
            ["Taipei", "Paris", "Backup", "alpha"]
        );
        assert_eq!(
            visible_members(
                &proxies,
                "Group",
                " T ",
                "default",
                false,
                &results,
                &Default::default()
            ),
            ["Tokyo", "Taipei"]
        );
        assert_eq!(
            visible_members(
                &proxies,
                "Group",
                "",
                "name",
                true,
                &results,
                &Default::default()
            ),
            ["alpha", "Backup", "Paris", "Taipei"]
        );
    }

    #[test]
    fn display_preferences_default_to_delay_and_hiding_unavailable() {
        assert_eq!(display_order(&json!({})), "delay");
        assert_eq!(display_order(&json!({"proxyDisplayOrder": ""})), "delay");
        assert_eq!(
            display_order(&json!({"proxyDisplayOrder": "default"})),
            "default"
        );
        assert!(hide_unavailable(&json!({})));
        assert!(hide_unavailable(&json!({"hideUnavailableProxies": null})));
        assert!(!hide_unavailable(&json!({"hideUnavailableProxies": false})));
    }

    #[test]
    fn active_selected_and_pinned_nodes_stay_visible_and_group_test_includes_hidden_nodes() {
        let proxies: Proxies = serde_json::from_value(json!({"proxies":{
            "Auto": {
                "type": "URLTest",
                "now": "SelectedDead",
                "fixed": "PinnedDead",
                "all": ["SelectedDead", "PinnedDead", "HiddenDead", "AliveFast"]
            },
            "SelectedDead": {"history": [{"delay": 0}]},
            "PinnedDead": {"history": [{"delay": 0}]},
            "HiddenDead": {"history": [{"delay": 0}]},
            "AliveFast": {"history": [{"delay": 28}]}
        }}))
        .unwrap();
        let mut results = HashMap::new();

        // Active (now + fixed) stay visible even when hideUnavailableProxies is on and delay == 0;
        // non-selected dead nodes are hidden.
        assert_eq!(
            visible_members(
                &proxies,
                "Auto",
                "",
                "delay",
                true,
                &results,
                &Default::default()
            ),
            ["AliveFast", "SelectedDead", "PinnedDead"]
        );

        // Domain test targets include hidden unavailable nodes so group delay test can recover them,
        // while still honoring explicit search queries.
        assert_eq!(
            group_test_targets(&proxies, "Auto", ""),
            ["SelectedDead", "PinnedDead", "HiddenDead", "AliveFast"]
        );
        assert_eq!(
            group_test_targets(&proxies, "Auto", "dead"),
            ["SelectedDead", "PinnedDead", "HiddenDead"]
        );

        // During silent batch re-test: HiddenDead stays hidden while pending (no dead-card flash),
        // then appears immediately once it recovers with a positive latency.
        let keep_visible = HashSet::from([
            "AliveFast".to_string(),
            "SelectedDead".to_string(),
            "PinnedDead".to_string(),
        ]);
        let mut progress = state::DelayProgress::for_group(
            Some("Auto".into()),
            &group_test_targets(&proxies, "Auto", ""),
            keep_visible,
        );
        assert!(progress.testing_group("Auto"));
        assert!(!progress.keeps_visible("HiddenDead"));
        assert_eq!(
            visible_members(&proxies, "Auto", "", "delay", true, &results, &progress),
            ["SelectedDead", "PinnedDead", "AliveFast"]
        );

        progress.pending.remove("HiddenDead");
        results.insert("HiddenDead".to_string(), 19);
        assert_eq!(
            visible_members(&proxies, "Auto", "", "delay", true, &results, &progress),
            ["HiddenDead", "SelectedDead", "PinnedDead", "AliveFast"]
        );
    }
}
