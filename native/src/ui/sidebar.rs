use super::*;
use chrono::{DateTime, Local};

fn compact() -> bool {
    window().height.0 < 690.
}

fn item_height() -> Points {
    let fixed = if compact() { 164. } else { 222. };
    px(((window().height.0 - fixed) / 15.).clamp(29., 40.))
}

fn current(s: State, page: Page) -> bool {
    s.page.get() == page
}

fn rail_action(
    title: &'static str,
    path: &'static str,
    color: AdaptiveColor,
    click: impl Fn() + 'static,
) -> View {
    icon_button(title, path, color, click)
        .hover(|v| v.bg(rail_line()))
        .focus_visible(|v| v.outline_color(rail_accent()))
}

fn toggle(s: State, page: Page, title: &'static str) -> View {
    use Page::*;
    let key = match page {
        Dns => "controlDns",
        Sniffer => "controlSniff",
        Traffic => "enableTrafficLogger",
        _ => "",
    };
    let active = move || match page {
        Proxy | Tun => s.switch_on(page),
        _ => s.config().is_some_and(|c| c.app[key] == true),
    };
    let toggle = move || match page {
        Proxy | Tun => s.toggle_switch(page),
        _ => s.change(Change::Settings(json!({key:!active()}))),
    };
    control(format!("{title}开关"), toggle)
        .disabled(move || matches!(page, Proxy | Tun) && s.feedback.switches_locked())
        .role(AccessibilityRole::Switch)
        .accessibility_state(move || switch_state(active()))
        .w(px(43.))
        .h_full()
        .focus_visible(|v| v.outline_color(rail_accent()))
        .justify_center()
        .items_center()
        .child(switch_track(
            active,
            (31., 18., 12.),
            rail_accent(),
            rail_off(),
            rail(),
        ))
}

fn entry(s: State, page: Page) -> View {
    use Page::*;
    let title = match page {
        Dns => "DNS 覆写",
        Sniffer => "嗅探覆写",
        _ => page.title(),
    };
    let name = if page == Rules {
        "路由规则"
    } else {
        page.title()
    };
    let active = move || current(s, page);
    let tone = move || if active() { rail_accent() } else { rail_ink() };
    let mut link = control(name, move || s.goto(page))
        .flex_1()
        .min_w(px(0.))
        .h_full()
        .flex_row()
        .items_center()
        .gap(px(11.))
        .px(px(10.))
        .focus_visible(|v| v.outline_color(rail_accent()))
        .accessibility_state(move || selected_state(active()))
        .child(icon(page.path(), 17., move || {
            if active() {
                rail_accent()
            } else {
                rail_muted()
            }
        }))
        .child(
            label(title)
                .flex_1()
                .truncate()
                .font_weight(FontWeight::MEDIUM)
                .text_color(tone)
                .transition_colors(),
        );
    if matches!(page, Proxies | Rules) {
        link = link.child(dynamic(move || {
            let (groups, rules) = s.counts.get();
            let Some(n) = (if page == Proxies { groups } else { rules }) else {
                return view();
            };
            view()
                .rounded(px(5.))
                .bg(rail_inset())
                .px(px(6.))
                .py(px(2.))
                .child(
                    secondary(n.to_string())
                        .text_size(px(11.))
                        .text_color(rail_muted()),
                )
        }));
    }
    let mut item = row()
        .gap(px(0.))
        .h(item_height)
        .pr(px(2.))
        .rounded(px(8.))
        .bg(move || if active() { rail_selected() } else { rail() })
        .transition_colors()
        .duration(transitions::RESPONSE)
        .ease_out()
        .hover(|h| h.bg(rail_inset()))
        .child(link);
    if matches!(page, Proxy | Tun | Dns | Sniffer | Traffic) {
        item = item.child(toggle(s, page, title));
    } else if page == Settings {
        item = item.child(
            icon_button(
                Themes.title(),
                Themes.path(),
                move || {
                    if current(s, Themes) {
                        rail_accent()
                    } else {
                        rail_muted()
                    }
                },
                move || s.goto(Themes),
            )
            .w(px(43.))
            .h_full()
            .bg(move || {
                if current(s, Themes) {
                    rail_selected()
                } else {
                    rail()
                }
            })
            .hover(|h| h.bg(rail_line()))
            .focus_visible(|h| h.outline_color(rail_accent()))
            .accessibility_state(move || selected_state(current(s, Themes))),
        );
    }
    item
}

fn aggregate_link(s: State) -> View {
    control("订阅聚合", move || {
        s.goto(Page::Profiles);
        s.panel.set(Some(Panel::Aggregate(None)))
    })
    .h(item_height)
    .flex_row()
    .items_center()
    .gap(px(11.))
    .px(px(10.))
    .focus_visible(|v| v.outline_color(rail_accent()))
    .hover(|v| v.bg(rail_inset()))
    .child(icon(
        "M4 5h7v5H4zM13 14h7v5h-7zM7 10v6h6M16 14V7h-5",
        17.,
        rail_muted(),
    ))
    .child(
        label("订阅聚合")
            .flex_1()
            .font_weight(FontWeight::MEDIUM)
            .text_color(rail_ink()),
    )
    .child(icon("M12 5v14M5 12h14", 14., rail_muted()))
}

fn group(title: &'static str) -> View {
    view()
        .h(|| px(if compact() { 9. } else { 20. }))
        .justify_center()
        .px(px(11.))
        .child(
            when(
                || !compact(),
                move || {
                    secondary(title)
                        .font_weight(FontWeight::MEDIUM)
                        .text_size(px(11.))
                        .text_color(rail_muted())
                },
            )
            .otherwise(|| view().h(px(1.)).bg(rail_line())),
        )
}

pub(super) fn usage(item: &Value, compact: bool) -> (u64, u64, String) {
    let extra = &item["extra"];
    let total = extra["total"].as_u64().unwrap_or_default();
    let used = extra["upload"]
        .as_u64()
        .unwrap_or_default()
        .saturating_add(extra["download"].as_u64().unwrap_or_default());
    let usage = if total > 0 {
        let (amount, limit) = (bytes(used), bytes(total));
        if compact
            && let Some((n, unit)) = limit.split_once(' ')
            && let Some((count, used_unit)) = amount.split_once(' ')
            && used_unit == unit
        {
            format!("{count} / {} {unit}", n.trim_end_matches(".0"))
        } else {
            format!("{amount} / {limit}")
        }
    } else if item["type"] == "aggregate" {
        format!("聚合 · {} 个来源", array(item, "sources").len())
    } else if item["type"] == "remote" {
        "远程订阅".to_owned()
    } else {
        "本地配置".to_owned()
    };
    (used, total, usage)
}

fn quota(item: &Value, meter: Entrance) -> View {
    let (used, total, usage) = usage(item, false);
    let date = item["extra"]["expire"]
        .as_i64()
        .filter(|n| *n > 0)
        .and_then(|t| DateTime::from_timestamp(t, 0))
        .map(|t| t.with_timezone(&Local).format("%Y/%m/%d").to_string())
        .unwrap_or_default();
    let mut line = view().gap(px(5.)).child(
        row()
            .child(
                secondary(usage)
                    .text_size(px(10.5))
                    .text_color(rail_muted())
                    .flex_1()
                    .truncate(),
            )
            .child(secondary(date).text_size(px(10.5)).text_color(rail_muted())),
    );
    if total > 0 {
        line = line.child(
            view()
                .w_full()
                .h(px(4.))
                .bg(rail_off())
                .rounded(px(5.))
                .overflow_hidden()
                .child(
                    meter.fill(
                        view()
                            .h_full()
                            .w(relative(used.min(total) as f32 / total as f32))
                            .bg(if used >= total {
                                rail_ink()
                            } else {
                                rail_accent()
                            })
                            .rounded(px(5.)),
                    ),
                ),
        );
    }
    line
}

pub(super) fn profile(s: State) -> View {
    profile_card(s, true)
}

pub(in crate::ui) fn profile_slot(s: State) -> View {
    profile_card(s, false)
}

fn profile_card(s: State, show_inspect: bool) -> View {
    let meter = Entrance::meter();
    view()
        .relative()
        .h(|| px(if compact() { 62. } else { 76. }))
        .flex_shrink_0()
        .child(dynamic(move || {
            let config = s.config();
            let active = config
                .as_ref()
                .and_then(|c| c.item(Kind::Profile, c.current()).ok());
            let title = active
                .map(|p| string(p, "name"))
                .unwrap_or("订阅管理")
                .to_owned();
            let can_update = active.is_some_and(library::updatable);
            let card = control("订阅管理", move || s.goto(Page::Profiles))
                .accessibility_state(move || selected_state(current(s, Page::Profiles)))
                .size_full()
                .rounded(px(10.))
                .px(px(10.))
                .py(px(7.))
                .justify_between()
                .bg(rail_inset())
                .border_1()
                .focus_visible(|v| v.outline_color(rail_accent()))
                .border_color(move || {
                    if current(s, Page::Profiles) {
                        rail_accent()
                    } else {
                        rail_line()
                    }
                })
                .hover(|h| h.opacity(0.88))
                .child(
                    row()
                        .h(px(20.))
                        .pr(px(if show_inspect && can_update {
                            49.
                        } else if show_inspect || can_update {
                            23.
                        } else {
                            0.
                        }))
                        .child(
                            label(title)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rail_ink())
                                .flex_1()
                                .truncate(),
                        ),
                )
                .child(match active {
                    Some(item) => quota(item, meter),
                    None => view().child(secondary("添加订阅或导入备份").text_color(rail_muted())),
                });
            let mut panel = view().relative().size_full().child(card);
            if let Some(item) = active {
                let mut actions = row().gap(px(0.)).absolute().right(px(4.)).top(px(3.));
                if show_inspect {
                    actions = actions.child(rail_action(
                        "查看运行配置",
                        Page::Profiles.path(),
                        rail_muted(),
                        move || s.send(Action::Read(Document::Runtime)),
                    ));
                }
                if can_update {
                    let id = string(item, "id").to_owned();
                    let updating = id.clone();
                    actions = actions.child(
                        rail_action(
                            "更新当前订阅",
                            REFRESH_ICON,
                            rail_muted(),
                            move || s.send(Action::RefreshItem(Kind::Profile, id.clone())),
                        )
                        .disabled(move || s.feedback.updating(Kind::Profile, &updating)),
                    );
                }
                panel = panel.child(actions);
            }
            panel
        }))
}

fn sparkline(s: State) -> impl IntoElement {
    let dims = signal((0f32, 0f32));
    nsh_core::element::canvas(move || {
        let (w, h) = dims.get();
        let mut p = Painter::new();
        s.history.with(|values| {
            let samples = values.iter().rev().take(24).rev();
            let peak = samples
                .clone()
                .map(|v| v.up.saturating_add(v.down))
                .max()
                .unwrap_or(0);
            if peak == 0 || w < 1. || h < 1. {
                return p;
            }
            let gradient = nsh_core::canvas::CanvasGradient::linear(
                point(px(0.), px(0.)),
                point(px(0.), px(h)),
            )
            .add_color_stop(Percentage(0.), resolved(good()))
            .add_color_stop(Percentage(1.), resolved(surface()));
            p = p.fill_style(gradient).begin_path().move_to(0., h);
            let mut last = (w * (24 - values.len().min(24)) as f32 / 23., h);
            for (i, v) in samples.enumerate() {
                let x = w * ((24 - values.len().min(24)) + i) as f32 / 23.;
                let y = h - h * 0.92 * (v.up.saturating_add(v.down) as f32 / peak as f32);
                p = p.quadratic_curve_to(
                    point(px(last.0), px(last.1)),
                    point(px((x + last.0) * 0.5), px((y + last.1) * 0.5)),
                );
                last = (x, y);
            }
            p.line_to(last.0, last.1).line_to(w, h).close_path().fill()
        })
    })
    .w(px(89.))
    .h(px(20.))
    .on_layout(move |b: &Bounds<Points>| dims.set((b.size.width.0, b.size.height.0)))
}

pub(super) fn status_bar(s: State) -> View {
    let core = move || {
        s.status.with(|st| {
            st.as_ref()
                .map(|v| {
                    v.version
                        .clone()
                        .unwrap_or_else(|| v.config.core().to_owned())
                })
                .unwrap_or_default()
        })
    };
    row()
        .h(px(37.))
        .flex_shrink_0()
        .px(gutter)
        .gap(px(6.))
        .bg(surface())
        .border_t_1()
        .border_color(border())
        .child(
            control("打开内核设置", move || s.goto(Page::Core))
                .flex_row()
                .gap(px(7.))
                .items_center()
                .h(px(28.))
                .px(px(3.))
                .hover(|h| h.bg(inset()))
                .child(icon(Page::Core.path(), 15., muted()))
                .child(
                    secondary(core)
                        .font_weight(FontWeight::MEDIUM)
                        .max_w(px(145.))
                        .truncate(),
                ),
        )
        .child(when(
            move || s.running(),
            move || {
                row()
                    .gap(px(8.))
                    .child(
                        icon_button("重启内核", REFRESH_ICON, muted(), move || {
                            s.send(Action::Restart)
                        })
                        .disabled(move || s.busy.get()),
                    )
                    .child(when(
                        move || s.summary.with(|v| v.memory > 0),
                        move || {
                            row()
                                .gap(px(10.))
                                .child(divider())
                                .child(secondary(move || {
                                    s.summary.with(|v| format!("内存  {}", bytes(v.memory)))
                                }))
                        },
                    ))
            },
        ))
        .child(spacer())
        .child(when(
            move || s.running(),
            move || {
                control("查看实时连接", move || s.goto(Page::Connections))
                    .flex_row()
                    .items_center()
                    .h(px(30.))
                    .px(px(3.))
                    .gap(px(6.))
                    .hover(|v| v.bg(inset()))
                    .child(sparkline(s))
                    .child(icon("M12 4v16M6 14l6 6 6-6", 15., good()))
                    .child(
                        live_text(move || rate(s.speed.get().down), || 12., "400", ink(), 18.)
                            .w(px(74.)),
                    )
                    .child(icon("M12 20V4M6 10l6-6 6 6", 15., accent()))
                    .child(
                        live_text(move || rate(s.speed.get().up), || 12., "400", ink(), 18.)
                            .w(px(74.)),
                    )
            },
        ))
}

pub(super) fn rail_view(s: State) -> View {
    use Page::*;
    let brand = row()
        .window_drag(true)
        .h(|| {
            px(if has_hidden_title_bar() {
                TITLE_BAR_HEIGHT
            } else if compact() {
                48.
            } else {
                56.
            })
        })
        .flex_shrink_0()
        .gap(px(8.))
        .pl(title_bar_padding)
        .child(image(logo(false)).size(px(26.)).rounded(px(7.)))
        .child(
            heading(crate::APP_NAME)
                .text_color(rail_ink())
                .text_size(px(16.))
                .font_weight(FontWeight::BOLD),
        );
    let nav = view()
        .pt(px(9.))
        .child(group("工作区"))
        .children([Overview, Proxies, Connections, Rules, Logs, Traffic].map(|p| entry(s, p)))
        .child(group("配置"))
        .children([Providers, Overrides].map(|p| entry(s, p)))
        .child(aggregate_link(s))
        .child(group("网络设置"))
        .children([Proxy, Tun, Dns, Sniffer].map(|p| entry(s, p)));
    view()
        .w(|| px((window().width.0 * 0.211).clamp(225., 254.)))
        .h_full()
        .flex_shrink_0()
        .bg(rail())
        .child(brand)
        .child(view().px(px(11.)).flex_shrink_0().child(profile(s)))
        .child(
            scroll()
                .fade_edges()
                .flex_1()
                .min_h(px(0.))
                .child(view().px(px(10.)).child(nav)),
        )
        .child(
            view()
                .mx(px(11.))
                .py(px(6.))
                .border_t_1()
                .border_color(rail_line())
                .flex_shrink_0()
                .child(entry(s, Core))
                .child(entry(s, Settings)),
        )
}
