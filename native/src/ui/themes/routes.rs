use super::{displays::scaled, *};
use feedback::Intent;

fn pending(s: State, group: &str) -> Option<String> {
    s.feedback.find(|i| match i {
        Intent::Proxy(g, node) if g == group => Some(node.clone()),
        _ => None,
    })
}

fn unavailable(s: State) -> &'static str {
    if !s.running() {
        if s.has_profile() {
            "浏览代理组"
        } else {
            "等待订阅"
        }
    } else if s.mode_is("direct") {
        "直连模式"
    } else if s.feedback.failed(Page::Overview) {
        "线路读取失败"
    } else if s.feedback.core_pending() {
        "等待线路就绪"
    } else if s
        .feedback
        .has(|i| matches!(i, Intent::Load(Page::Overview) | Intent::Mode(_)))
    {
        "正在读取线路…"
    } else {
        "暂无可选线路"
    }
}

fn latency(ms: Option<u32>) -> String {
    match ms {
        Some(0) => "超时".to_owned(),
        Some(n) => format!("{n} ms"),
        None => "测速".to_owned(),
    }
}

pub(super) fn current_route(s: State) -> View {
    let current = computed(move || {
        let routes = s.routes.get().filter(|_| !s.mode_is("direct"));
        if let Some(group) = routes {
            let name = pending(s, &group.name).unwrap_or_else(|| group.current.clone());
            let ms = s.delays.with(|d| d.get(&name).copied()).or_else(|| {
                group
                    .choices
                    .iter()
                    .find(|(node, _)| node == &name)
                    .and_then(|(_, delay)| *delay)
            });
            (if name.is_empty() { group.name } else { name }, ms)
        } else {
            (unavailable(s).into(), None)
        }
    });
    let delay = move || current.with(|(_, ms)| *ms);
    control("查看全部节点", move || s.goto(Page::Proxies))
        .h(|| scaled(0.036, 38., 58.))
        .flex_row()
        .items_center()
        .gap(px(12.))
        .hover(|v| v.bg(surface().map(|c| c.alpha(0.56))))
        .child(icon(
            "M12 22S4 14 4 9a8 8 0 1 1 16 0c0 5-8 13-8 13M9 9a3 3 0 1 0 6 0 3 3 0 1 0-6 0",
            23.,
            ink(),
        ))
        .child(
            heading(move || current.with(|(name, _)| name.clone()))
                .text_size(|| scaled(0.022, 19., 34.))
                .font_weight(FontWeight::BOLD)
                .flex_1()
                .min_w(px(0.))
                .truncate(),
        )
        .child(
            label(move || delay().map_or_else(String::new, |n| latency(Some(n))))
                .transition_colors()
                .duration(transitions::RESPONSE)
                .text_color(move || match delay() {
                    Some(0) => danger(),
                    Some(n) if n > 400 => ink(),
                    _ => good(),
                })
                .text_size(|| scaled(0.015, 16., 24.))
                .font_weight(FontWeight::SEMIBOLD),
        )
        .child(icon("M4 7h16l-5-5M20 17H4l5 5", 20., ink()))
}

fn route(s: State, group: &str, name: &str, current: Memo<String>, busy: Memo<bool>) -> View {
    let group_name = group.to_owned();
    let target = name.to_owned();
    let test = target.clone();
    let delay = target.clone();
    let duration = computed(move || {
        s.delays.with(|d| d.get(&delay).copied()).or_else(|| {
            s.routes
                .with(|g| g.as_ref()?.choices.iter().find(|(n, _)| *n == delay)?.1)
        })
    });
    let choice = target.clone();
    let selected = computed(move || current.with(|n| *n == choice));
    let item = control(format!("选择 {group_name} · {name}"), move || {
        if !selected.get_untracked() {
            s.send(Action::SelectProxy(group_name.clone(), target.clone()))
        }
    })
    .accessibility_state(move || selected_state(selected.get()))
    .disabled(move || busy.get())
    .flex_1()
    .min_w(px(0.))
    .h_full()
    .flex_row()
    .items_center()
    .gap(px(14.))
    .pl(px(11.))
    .child(
        view()
            .size(px(19.))
            .rounded(px(10.))
            .border_1()
            .items_center()
            .justify_center()
            .transition_colors()
            .duration(transitions::RESPONSE)
            .border_color(move || {
                if selected.get() {
                    selected_edge()
                } else {
                    switch_off()
                }
            })
            .bg(move || {
                if selected.get() {
                    selected_edge()
                } else {
                    style::canvas()
                }
            })
            .child(
                icon("M5 12l5 5 9-9", 15., thumb())
                    .opacity(move || if selected.get() { 1_f32 } else { 0. })
                    .transition_opacity()
                    .duration(transitions::RESPONSE),
            ),
    )
    .child(
        label(name.to_owned())
            .flex_1()
            .truncate()
            .font_weight(FontWeight::SEMIBOLD)
            .text_size(|| scaled(0.016, 16., 25.)),
    );
    let speed_group = group.to_owned();
    let speed = control(format!("测速 {group} · {name}"), move || {
        s.test_node_delay(Some(speed_group.clone()), test.clone())
    })
    .h_full()
    .px(px(10.))
    .flex_row()
    .items_center()
    .justify_end()
    .gap(px(12.))
    .hover(|v| v.border_color(selected_edge()))
    .child(row().gap(px(2.)).items_end().children((0..4).map(|i| {
        view()
            .w(px(3.))
            .rounded(px(1.))
            .h(px(5. + i as f32 * 3.))
            .transition_colors()
            .duration(transitions::RESPONSE)
            .delay(i as f32 * 18.)
            .bg(move || {
                if duration
                    .get()
                    .is_some_and(|d| d > 0 && d <= [u32::MAX, 400, 200, 80][i])
                {
                    good()
                } else {
                    outline()
                }
            })
    })))
    .child(
        label(move || latency(duration.get()))
            .font_weight(FontWeight::MEDIUM)
            .text_size(|| scaled(0.0145, 15., 22.))
            .transition_colors()
            .duration(transitions::RESPONSE)
            .text_color(move || match duration.get() {
                None => accent(),
                Some(0) => danger(),
                Some(n) if selected.get() && n <= 400 => good(),
                _ => ink(),
            }),
    );
    row()
        .h(|| px((window().height.0 * 0.068).clamp(39., 76.)))
        .gap(px(2.))
        .transition_colors()
        .duration(165.)
        .ease_out()
        .bg(move || {
            if selected.get() {
                tint()
            } else {
                style::canvas()
            }
        })
        .rounded(px(12.))
        .border_b_1()
        .border_color(move || if selected.get() { tint() } else { border() })
        .hover(|v| v.bg(surface()))
        .child(item)
        .child(speed)
}

pub(super) fn choices(s: State) -> View {
    // Keep the same controls and keyboard focus while selection or latency changes.
    let choices = computed(move || {
        s.routes.with(|routes| {
            let group = routes
                .as_ref()
                .filter(|g| !g.choices.is_empty() && !s.mode_is("direct"))?;
            let names = group
                .choices
                .iter()
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>();
            Some((group.name.clone(), names))
        })
    });
    dynamic_view(move || {
        let mut list = view().gap(px(3.));
        if let Some((group, names)) = choices.get() {
            let key = group.clone();
            let proposed = computed(move || pending(s, &key));
            let current = computed(move || {
                proposed.get().unwrap_or_else(|| {
                    s.routes
                        .with(|g| g.as_ref().map(|v| v.current.clone()).unwrap_or_default())
                })
            });
            let busy = computed(move || {
                proposed.with(Option::is_some)
                    || s.feedback
                        .has(|i| matches!(i, Intent::Mode(_) | Intent::Profile(_)))
            });
            for name in names {
                list = list.child(route(s, &group, &name, current, busy));
            }
            list
        } else {
            let (help, target) = if !s.config().is_some_and(|c| c.has_profile()) {
                ("选择订阅后可在这里切换节点", Page::Profiles)
            } else if !s.running() {
                ("可先查看订阅中的节点", Page::Proxies)
            } else if s.mode_is("direct") {
                ("直连时不使用代理节点", Page::Proxies)
            } else {
                (unavailable(s), Page::Proxies)
            };
            list.gap(px(10.))
                .items_start()
                .px(px(9.))
                .child(secondary(help))
                .child(button(format!("前往{}", target.title()), move || {
                    s.goto(target)
                }))
        }
    })
}
