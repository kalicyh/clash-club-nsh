use super::*;
use crate::themes::ServiceLayout;
use crate::themes::{Align as Cross, BoxStyle, Condition, Justify, Reading, Slot, Tone, Widget};

fn condition_met(s: State, condition: &Condition) -> bool {
    match condition {
        Condition::Running => s.running(),
        Condition::Configured => s.config().is_some_and(|c| c.has_profile()),
        Condition::SystemProxy => s.system_proxy(),
        Condition::Tun => s.tun(),
        Condition::Dark => dark(),
        Condition::Setting(key) => s.themes.setting(key),
    }
}

// Network requests must follow the same responsive layout and conditional
// branch as the dashboard, including switches defined by a third-party theme.
#[derive(Default)]
pub(super) struct ProbeLayout {
    pub exit: bool,
    pub services: Option<ServiceLayout>,
}

pub(super) fn probe_layout(s: State) -> ProbeLayout {
    fn visit(s: State, w: &Widget, layout: &mut ProbeLayout) {
        match w {
            Widget::Slot {
                name: Slot::Exit, ..
            } => layout.exit = true,
            Widget::Slot {
                name: Slot::Services,
                options,
            } => {
                layout.services = Some(options.as_deref().cloned().unwrap_or_default());
            }
            Widget::Row { children, .. }
            | Widget::Stack { children, .. }
            | Widget::Card { children, .. }
            | Widget::Section { children, .. } => {
                for child in children {
                    visit(s, child, layout);
                }
            }
            Widget::Banner { content, .. } => visit(s, content, layout),
            Widget::When { condition, yes, no } => visit(
                s,
                if condition_met(s, condition) { yes } else { no },
                layout,
            ),
            _ => {}
        }
    }
    let mut layout = ProbeLayout::default();
    s.themes.current(|p| {
        if let Some(layouts) = &p.layouts {
            for widget in layouts.at(compact(s)) {
                visit(s, widget, &mut layout);
            }
        }
    });
    layout
}

pub(super) fn tone(key: Tone) -> AdaptiveColor {
    match key {
        Tone::Ink => ink(),
        Tone::Muted => muted(),
        Tone::Accent => accent(),
        Tone::Download => download(),
        Tone::Upload => upload(),
        Tone::Canvas => style::canvas(),
        Tone::Surface => surface(),
        Tone::Inset => inset(),
        Tone::Tint => tint(),
        Tone::Primary => primary(),
        Tone::OnPrimary => on_primary(),
        Tone::Rail => rail(),
        Tone::OnRail => rail_ink(),
        Tone::RailMuted => rail_muted(),
        Tone::RailAccent => rail_accent(),
        Tone::Border => border(),
        Tone::Ring => selected_edge(),
        Tone::Good => good(),
    }
}

fn reading(s: State, key: Reading) -> String {
    match key {
        Reading::Mode => MODES
            .iter()
            .find(|(id, _)| s.mode_is(id))
            .map_or("—", |(_, title)| title)
            .to_string(),
        Reading::Status => s
            .feedback
            .core_message()
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if s.listening() {
                    "运行中"
                } else if s.running() {
                    "就绪"
                } else {
                    "已停止"
                }
                .to_owned()
            }),
        Reading::Core => s.status.with(|st| {
            st.as_ref()
                .map(|v| {
                    v.version
                        .clone()
                        .unwrap_or_else(|| v.config.core().to_owned())
                })
                .unwrap_or_default()
        }),
        Reading::Profile => s
            .config()
            .and_then(|c| {
                c.item(Kind::Profile, c.current())
                    .ok()
                    .map(|v| string(v, "name").to_owned())
            })
            .unwrap_or_else(|| "尚未选择订阅".to_owned()),
        _ if !s.running() => "—".into(),
        Reading::DownloadTotal => s.summary.with(|v| bytes(v.download_total)),
        Reading::UploadTotal => s.summary.with(|v| bytes(v.upload_total)),
        Reading::Download => rate(s.speed.get().down),
        Reading::Upload => rate(s.speed.get().up),
        Reading::Connections => s.summary.with(|v| v.count.to_string()),
        Reading::Memory => s.summary.with(|v| {
            if v.memory == 0 {
                "—".into()
            } else {
                bytes(v.memory)
            }
        }),
    }
}

fn metric(s: State, key: Reading) -> View {
    let (name, color) = match key {
        Reading::DownloadTotal => ("本次下载", download()),
        Reading::UploadTotal => ("本次上传", upload()),
        Reading::Download => ("↓ 下载", download()),
        Reading::Upload => ("↑ 上传", upload()),
        Reading::Connections => ("活动连接", ink()),
        Reading::Memory => ("内核内存", ink()),
        Reading::Status => ("内核", accent()),
        Reading::Mode => ("模式", ink()),
        Reading::Profile => ("当前订阅", ink()),
        Reading::Core => ("内核版本", ink()),
    };
    match key {
        Reading::Download | Reading::Upload => {
            overview::live_metric(name, move || reading(s, key), color)
        }
        _ => overview::metric(name, move || reading(s, key), color),
    }
}

fn container(mut v: View, props: &BoxStyle) -> View {
    if let Some(material) = props.backdrop {
        let mut backdrop = nsh_core::MacOsBackdrop::default();
        backdrop.material = material.to_macos();
        backdrop.blending = props.backdrop_blending.unwrap_or_default().to_macos();
        backdrop.state = nsh_core::MacOsBackdropState::FollowsWindowActiveState;
        v = v
            .macos_backdrop(Some(backdrop))
            .windows_backdrop(Some(nsh_core::WindowsBackdrop::default()));
    }
    if let Some(glass) = props.glass {
        v = v
            .glass_effect(glass.to_nsh())
            .backdrop_blur(px(14.))
            .overflow_hidden();
        if let Some(tint) = props.glass_tint {
            v = v.glass_tint_color(Some(tone(tint)));
        }
    }
    if let Some(bg) = props.bg {
        let color = tone(bg);
        v = if let Some(alpha) = props.bg_alpha {
            v.bg(color.map(|c| c.alpha(alpha)))
        } else {
            v.bg(color)
        };
    }
    if let Some(color) = props.border {
        v = v.border_1().border_color(tone(color));
    }
    if let Some(p) = props.padding {
        v = v.p(px(p as f32));
    }
    if let Some(r) = props.radius {
        v = v.rounded(px(r as f32));
    }
    if let Some(gap) = props.gap {
        v = v.gap(px(gap as f32));
    }
    if let Some(w) = props.width {
        v = v.w(px(w as f32)).flex_shrink_0();
    }
    if let Some(percent) = props.width_percent {
        v = v.w(relative(percent as f32 / 100.)).flex_shrink_0();
    }
    if let Some(h) = props.height {
        v = v.h(px(h as f32)).flex_shrink_0();
    }
    if props.grow {
        v = v.flex_1();
    }
    v = match props.align {
        Some(Cross::Start) => v.items_start(),
        Some(Cross::Center) => v.items_center(),
        Some(Cross::End) => v.items_end(),
        Some(Cross::Stretch) => v.items_stretch(),
        None => v,
    };
    match props.justify {
        Some(Justify::Start) => v.justify_start(),
        Some(Justify::End) => v.justify_end(),
        Some(Justify::Center) => v.justify_center(),
        Some(Justify::Between) => v.justify_between(),
        None => v,
    }
}

fn typography(value: impl IntoReactive<SharedString>, color: Tone, size: u8, bold: bool) -> View {
    view().min_w(px(0.)).child(
        label(value)
            .text_size(px(size as f32))
            .font_weight(if bold {
                FontWeight::BOLD
            } else {
                FontWeight::NORMAL
            })
            .text_color(tone(color))
            .truncate(),
    )
}

pub(super) fn widget(s: State, item: &Widget) -> View {
    match item {
        Widget::Banner { artwork, content } => displays::banner(s, *artwork, widget(s, content)),
        Widget::Counter { key, options } => displays::counter(s, *key, options.as_deref()),
        Widget::Card {
            children, style, ..
        }
        | Widget::Stack { children, style }
        | Widget::Row { children, style } => {
            let v = match item {
                Widget::Card {
                    to: Some(target), ..
                } => {
                    let Some(page) = s.themes.resolve(target) else {
                        return view();
                    };
                    pages::link_card(s, page)
                }
                Widget::Card { style, .. } => {
                    if style.glass.is_some() || style.backdrop.is_some() {
                        view()
                            .rounded(nsh_base::theme().radius)
                            .border_1()
                            .border_color(border())
                            .p(px(16.))
                            .gap(px(12.))
                            .flex_shrink_0()
                    } else {
                        card()
                    }
                }
                Widget::Row { .. } => row(),
                _ => view().gap(px(10.)),
            };
            let box_view = container(v.min_w(px(0.)).min_h(px(0.)), style);
            if style.scroll {
                let inner = view()
                    .gap(px(style.gap.unwrap_or(4) as f32))
                    .children(children.iter().map(|c| widget(s, c)));
                box_view.overflow_hidden().child(scrolled(inner))
            } else {
                box_view.children(children.iter().map(|c| widget(s, c)))
            }
        }
        Widget::Section {
            title,
            expanded,
            children,
        } => {
            let open = signal(*expanded);
            let title_text = title.clone();
            let header = control(title_text.clone(), move || {
                transitions::disclosure();
                open.set(!open.get_untracked());
            })
            .flex_row()
            .items_center()
            .justify_between()
            .w_full()
            .h(px(28.))
            .px(px(10.))
            .rounded(px(7.))
            .hover(|h| h.bg(rail_inset()))
            .child(
                label(title_text)
                    .text_size(px(12.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rail_muted())
                    .truncate(),
            )
            .child(dynamic(move || {
                let path = if open.get() {
                    "M6 9l6 6 6-6"
                } else {
                    "M9 6l6 6-6 6"
                };
                icon(path, 13., rail_muted())
            }));
            let list = children.clone();
            view().gap(px(3.)).child(header).child(when(
                move || open.get(),
                move || {
                    transitions::appear(
                        view()
                            .ml(px(12.))
                            .pl(px(8.))
                            .border_l_1()
                            .border_color(rail_line())
                            .gap(px(2.))
                            .children(list.iter().map(|c| widget(s, c))),
                    )
                },
            ))
        }
        Widget::Metric { key } => metric(s, *key),
        Widget::Chart {
            style,
            height,
            stretch,
        } => {
            let chart = style
                .clone()
                .unwrap_or_else(|| s.themes.current(|p| p.chart.clone()));
            plot::live(chart, move || overview::history(s))
                .h(px(*height as f32))
                .flex_grow(if *stretch { 1. } else { 0. })
        }
        Widget::Text {
            text,
            tone,
            size,
            bold,
        } => typography(text.clone(), *tone, *size, *bold),
        Widget::Value {
            key,
            tone,
            size,
            bold,
        } => {
            let key = *key;
            typography(move || reading(s, key), *tone, *size, *bold)
        }
        Widget::Link {
            page,
            style,
            options,
        } => s.themes.resolve(page).map_or_else(view, |p| {
            frame::navigation(s, p, *style, options.unwrap_or_default())
        }),
        Widget::Preview { kind } => previews::preview(s, *kind),
        Widget::NavOrder => pages::nav_order(s),
        Widget::Setting { key } => pages::setting(s, key),
        Widget::Slot { name, options } => frame::slot(s, *name, options.as_deref()),
        Widget::When { condition, yes, no } => {
            let condition = condition.clone();
            let growth = |w: &Widget| match w {
                Widget::Chart { stretch: true, .. } => 1_f32,
                Widget::Row { style, .. }
                | Widget::Stack { style, .. }
                | Widget::Card { style, .. }
                    if style.grow =>
                {
                    1_f32
                }
                _ => 0_f32,
            };
            let grows = (growth(yes), growth(no));
            let (yes, no) = (yes.clone(), no.clone());
            let matches = computed(move || condition_met(s, &condition));
            dynamic_view(move || {
                let branch = if matches.get() { &yes } else { &no };
                untracked(|| widget(s, branch))
            })
            .flex_grow(move || if matches.get() { grows.0 } else { grows.1 })
        }
        Widget::Spacer => spacer(),
        Widget::Page => page_area(s, s.page.get_untracked()),
    }
}

// Transient feedback may shrink the banner, but must not swap out an
// entire dashboard (including the focused route) at a height breakpoint.
pub(super) fn compact(s: State) -> bool {
    let preview = if s.themes.preview.with(Option::is_some) {
        56.
    } else {
        0.
    };
    frame::compact()
        || (s.themes.full_bleed() && window().height.0 < TITLE_BAR_HEIGHT + preview + 605.)
}

pub(in crate::ui) fn overview(s: State) -> View {
    let layouts = s.themes.current(|p| p.layouts.clone());
    if let Some(layouts) = layouts {
        let edge = s.themes.full_bleed();
        let scroll = s.themes.current(|p| p.dashboard_scroll.unwrap_or(true));
        let height = s.themes.dashboard_height;
        let stages = [0, 1, 2, 3].map(Entrance::stage);
        // Meter slots nested in responsive widgets share the page clock.
        provide_context(stages[3]);
        let compact = computed(move || compact(s));
        let content = dynamic(move || {
            let layout = layouts.at(compact.get());
            untracked(|| {
                let mut area = if edge {
                    view().w_full()
                } else {
                    stack().pt(px(16.))
                };
                if !scroll {
                    area = area.flex_1().min_h(px(0.));
                } else if edge {
                    area = area.min_h(move || px(height.get()));
                }
                let banner = matches!(layout.first(), Some(Widget::Banner { .. }));
                area.children(layout.iter().enumerate().map(|(i, item)| {
                    if let Widget::Banner { artwork, content } = item {
                        let controls = stages[1].reveal(widget(s, content), 7.);
                        stages[0].reveal(displays::banner(s, *artwork, controls), 0.)
                    } else {
                        stages[(i + usize::from(banner)).min(3)].reveal(widget(s, item), 8.)
                    }
                }))
            })
        });
        let viewport = if scroll {
            scrolled(view().child(content))
        } else {
            view()
                .flex_1()
                .min_h(px(0.))
                .overflow_hidden()
                .child(content)
        };
        viewport.on_layout(move |bounds: &Bounds<Points>| {
            height.set(bounds.size.height.0);
        })
    } else {
        scrolled(
            stack()
                .child(Entrance::stage(1).reveal(overview::profile(s), 6.))
                .child(Entrance::stage(2).reveal(overview::traffic(s), 7.))
                .child(Entrance::stage(3).reveal(overview::controls(s), 8.)),
        )
    }
}
