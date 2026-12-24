use super::*;
use crate::{
    config::core,
    themes::{Artwork, Counter},
};
use nsh_core::element::ImageSrc;

pub(super) fn art(artwork: Artwork, preview: bool) -> ImageSrc {
    let data: &[u8] = match (artwork, preview) {
        (Artwork::Sunset, false) => include_bytes!("../../../assets/sunset.jpg"),
        (Artwork::Sunset, true) => include_bytes!("../../../assets/sunset-preview.jpg"),
    };
    nsh_core::platform::clipboard::data_uri("image/jpeg", data).into()
}

fn banner_height(s: State) -> Points {
    let available = s.themes.dashboard_height.get();
    let reserve = if dashboard::compact(s) { 223. } else { 276. };
    let limit = if available > 0. {
        available - reserve
    } else {
        window().height.0
    };
    px((window().width.0 / 3.)
        .min(window().height.0 * 0.51)
        .min(limit)
        .max(244.))
}

pub(super) fn scaled(fraction: f32, min: f32, max: f32) -> Points {
    px((window().width.0.min(window().height.0 * 1.9) * fraction).clamp(min, max))
}

pub(super) fn banner(s: State, artwork: Artwork, content: View) -> View {
    let wash = style::canvas();
    // Limit the crop on wide, short windows. The cat and the horizon must
    // remain visible even if only the right side is occupied by the artwork.
    let landscape = view()
        .absolute()
        .right(px(0.))
        .size_full()
        .max_w(move || px(banner_height(s).0 * 3.18))
        .child(
            image(art(artwork, false))
                .absolute()
                .size_full()
                .object_right(),
        )
        .child(
            view()
                .absolute()
                .size_full()
                .bg_linear_to_r()
                .gradient_from(wash)
                .gradient_via(AdaptiveColor::new(
                    wash.light.alpha(0.53),
                    wash.dark.alpha(0.92),
                ))
                .gradient_via_position(Percentage(0.29))
                .gradient_to(AdaptiveColor::new(
                    wash.light.alpha(0.),
                    wash.dark.alpha(0.12),
                ))
                .gradient_to_position(Percentage(0.5)),
        );
    view()
        .relative()
        .w_full()
        .flex_shrink_0()
        .overflow_hidden()
        .justify_center()
        .h(move || banner_height(s))
        .bg(wash)
        .child(landscape)
        .child(
            view()
                .pl(|| scaled(0.032, 22., 58.))
                .child(content.min_h(move || px((banner_height(s).0 * 0.78).min(430.)))),
        )
}

pub(super) fn engine(s: State, show_node: bool) -> View {
    dynamic_view(move || {
        let running = s.running();
        let configured = s.config().is_some_and(|c| c.has_profile());
        let (action, status) = if running {
            ("停止内核", if s.listening() { "运行中" } else { "就绪" })
        } else if configured {
            ("启动内核", if show_node { "已停止" } else { "启动" })
        } else {
            ("配置第一份订阅", "未配置")
        };
        let node = computed(move || {
            if !show_node || !running {
                return None;
            }
            if s.mode_is("direct") {
                return Some("直连模式".to_owned());
            }
            // A Smart group can pick a different server for each request.
            // Prefer a configured leaf, then the outbound observed for the IP lookup.
            let observed = s.probes.with(services::Results::exit_node);
            s.routes.with(|group| {
                group
                    .as_ref()
                    .and_then(|g| g.node.clone())
                    .or(observed)
                    .or_else(|| {
                        group
                            .as_ref()
                            .map(|g| g.current.clone())
                            .filter(|v| !v.is_empty())
                    })
            })
        });
        if show_node {
            view().p(px(2.))
        } else {
            control(action, move || {
                if running || configured {
                    s.start_stop()
                } else {
                    s.add(Kind::Profile)
                }
            })
            .disabled(move || s.busy.get() || s.feedback.core_pending())
            .disabled_style(|v| v.opacity(1.))
            .hover(|v| v.opacity(0.8))
        }
        .flex_row()
        .items_center()
        .gap(px(if frame::compact() { 10. } else { 15. }))
        .child(
            dot(move || {
                if running && !s.feedback.core_pending() {
                    good()
                } else {
                    selected_edge()
                }
            })
            .size(px(16.))
            .rounded(px(8.)),
        )
        .child(
            heading(move || {
                s.feedback
                    .core_title()
                    .map(str::to_owned)
                    .or_else(|| node.get())
                    .unwrap_or_else(|| status.to_owned())
            })
            .min_w(px(0.))
            .truncate()
            .text_size(move || {
                if node.get().is_some() {
                    scaled(0.024, 21., 38.)
                } else {
                    scaled(0.030, 26., 48.)
                }
            })
            .font_weight(FontWeight::BOLD),
        )
        .child(divider().h(px(21.)))
        .child({
            let badge = label(move || {
                if node.get().is_some() && !s.feedback.core_pending() {
                    status.to_owned()
                } else {
                    core::LABEL.to_owned()
                }
            })
            .flex_shrink_0()
            .text_size(|| scaled(0.015, 13., 23.))
            .font_weight(FontWeight::MEDIUM)
            .truncate();
            if show_node && running {
                control("重启内核", move || {
                    s.confirm(
                        "重启内核",
                        "将重新启动内核并中断当前连接，确定要重启吗？",
                        Action::Restart,
                    );
                })
                .flex_shrink_0()
                .px(px(4.))
                .py(px(1.))
                .disabled(move || s.busy.get() || s.feedback.core_pending())
                .disabled_style(|v| v.opacity(1.))
                .hover(|v| v.opacity(0.8))
                .child(badge)
            } else {
                view().flex_shrink_0().child(badge)
            }
        })
    })
}

fn switch(s: State, page: Page, title: &'static str, path: &'static str) -> View {
    let enabled = move || s.switch_on(page);
    control(format!("切换{title}"), move || s.toggle_switch(page))
        .role(AccessibilityRole::Switch)
        .disabled(move || s.feedback.switches_locked())
        .disabled_style(|v| v.opacity(1.))
        .accessibility_state(move || switch_state(enabled()))
        .flex_row()
        .items_center()
        .h(|| px((window().height.0 * 0.054).clamp(33., 55.)))
        .gap(px(12.))
        .hover(move |v| {
            let fill = if s.themes.window_backdrop().is_some() {
                tint().map(|c| c.alpha(0.14))
            } else {
                surface().map(|c| c.alpha(0.56))
            };
            v.bg(fill)
        })
        .child(icon(path, 21., ink()))
        .child(
            label(title)
                .text_size(|| scaled(0.0145, 15., 22.))
                .font_weight(FontWeight::SEMIBOLD),
        )
        .child(spacer())
        .child(secondary(move || s.feedback.switch_progress(page)).text_size(px(12.)))
        .child(switch_track(
            enabled,
            (46., 24., 20.),
            selected_edge(),
            switch_off(),
            thumb(),
        ))
}

pub(super) fn network(s: State) -> View {
    view()
        .pr(px(12.))
        .gap(px(3.))
        .child(switch(s, Page::Proxy, "系统代理", "M3 4h18v13H3zM7 21h10"))
        .child(switch(
            s,
            Page::Tun,
            "虚拟网卡",
            "M2 5h20v13h-5l-1 3H8l-1-3H2zM6 10h1m4 0h1m4 0h1",
        ))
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

pub(super) fn counter(
    s: State,
    key: Counter,
    options: Option<&crate::themes::CounterOptions>,
) -> View {
    let (default_name, path, page) = match key {
        Counter::Download | Counter::DownloadCard => {
            ("下载", "M12 3v18M4 13l8 8 8-8", Page::Traffic)
        }
        Counter::Upload | Counter::UploadCard => ("上传", "M12 21V3M4 11l8-8 8 8", Page::Traffic),
        Counter::Connections | Counter::ConnectionsInline => {
            ("连接", Page::Connections.path(), Page::Connections)
        }
    };
    let name = options
        .and_then(|o| o.label.as_deref())
        .unwrap_or(default_name)
        .to_owned();
    let show_icon = options.and_then(|o| o.show_icon).unwrap_or(true);
    let hover_alpha = options.and_then(|o| o.hover_alpha);
    let action = control(format!("查看{name}详情"), move || s.goto(page));
    let is_card = matches!(key, Counter::UploadCard | Counter::DownloadCard);
    let value = computed(move || {
        if !s.running() {
            return ("—".to_owned(), String::new());
        }
        let bytes = match key {
            Counter::Download | Counter::DownloadCard => s.speed.get().down,
            Counter::Upload | Counter::UploadCard => s.speed.get().up,
            Counter::Connections | Counter::ConnectionsInline => {
                return (s.summary.with(|v| v.count.to_string()), String::new());
            }
        };
        let rate = rate(bytes);
        let (n, unit) = rate.split_once(' ').unwrap_or((&rate, ""));
        (n.to_owned(), unit.to_owned())
    });
    if key == Counter::ConnectionsInline {
        let tone_color = options
            .and_then(|o| o.tone)
            .map(super::dashboard::tone)
            .unwrap_or_else(accent);
        return action
            .flex_row()
            .items_center()
            .h(px(28.))
            .gap(px(4.))
            .rounded(px(7.))
            .px(px(6.))
            .hover(move |v| v.bg(hover_fill(s, hover_alpha, hover())))
            .children(show_icon.then(|| icon(path, 15., tone_color)))
            .child(label(move || value.with(|(n, _)| format!("{n} 个连接"))).text_color(tone_color))
            .child(icon("M9 5l7 7-7 7", 14., tone_color));
    }
    let action = action.flex_1().min_w(px(0.));
    let number = row()
        .items_baseline()
        .gap(px(6.))
        .child(
            heading(move || value.with(|(n, _)| n.clone()))
                .font_weight(FontWeight::BOLD)
                .text_size(move || {
                    // Keep the unit visible at the top of a range, e.g. 1023.9 MiB/s.
                    let chars =
                        value.with(|(n, unit)| n.len() + if unit.is_empty() { 0 } else { 2 });
                    let size = if is_card {
                        scaled(0.031, 27., 48.)
                    } else {
                        scaled(0.039, 30., 62.)
                    };
                    px(size.0 * 6. / chars.max(6) as f32)
                })
                .truncate(),
        )
        .child(
            secondary(move || value.with(|(_, unit)| unit.clone()))
                .font_weight(FontWeight::MEDIUM)
                .flex_shrink_0()
                .text_size(move || {
                    if is_card {
                        scaled(0.013, 13., 19.)
                    } else {
                        scaled(0.015, 12., 22.)
                    }
                }),
        );
    if !is_card {
        let icon_color = options
            .and_then(|o| o.tone)
            .map(super::dashboard::tone)
            .unwrap_or_else(ink);
        return action
            .gap(px(4.))
            .rounded(px(options.and_then(|o| o.radius).unwrap_or(8) as f32))
            .hover(move |v| v.bg(hover_fill(s, hover_alpha, surface())))
            .child(
                row()
                    .gap(px(9.))
                    .children(show_icon.then(|| icon(path, 20., icon_color)))
                    .child(heading(name).text_size(|| scaled(0.015, 16., 24.))),
            )
            .child(number.min_h(|| scaled(0.046, 36., 74.)));
    }
    let uploading = key == Counter::UploadCard;
    let default_chart = if uploading {
        Plot::UploadArea
    } else {
        Plot::Area
    };
    let chart = options
        .and_then(|o| o.chart_style.clone())
        .unwrap_or(default_chart);
    let color = options
        .and_then(|o| o.tone)
        .map(super::dashboard::tone)
        .unwrap_or_else(|| if uploading { upload() } else { selected_edge() });
    let show_total = options.and_then(|o| o.show_total).unwrap_or(true);
    let show_chart = options.and_then(|o| o.show_chart).unwrap_or(true);
    let custom_styled = options.is_some_and(|o| {
        o.glass.is_some()
            || o.bg.is_some()
            || o.border.is_some()
            || o.radius.is_some()
            || o.padding.is_some()
    });
    let mut card_view = action;
    if let Some(glass) = options.and_then(|o| o.glass) {
        card_view = card_view
            .glass_effect(glass.to_nsh())
            .backdrop_blur(px(14.));
    }
    if let Some(bg) = options.and_then(|o| o.bg) {
        let base = super::dashboard::tone(bg);
        card_view = if let Some(alpha) = options.and_then(|o| o.bg_alpha) {
            card_view.bg(base.map(move |c| c.alpha(alpha)))
        } else {
            card_view.bg(base)
        };
    } else if !custom_styled {
        card_view = card_view.bg(surface());
    }
    if let Some(b) = options.and_then(|o| o.border) {
        card_view = card_view.border_1().border_color(super::dashboard::tone(b));
    }
    if let Some(r) = options.and_then(|o| o.radius) {
        card_view = card_view.rounded(px(r as f32));
    } else {
        card_view = card_view.rounded(|| scaled(0.021, 18., 30.));
    }
    let custom_pad = options.and_then(|o| o.padding);
    let chart_h = options.and_then(|o| o.chart_height).unwrap_or(44);
    let mut header = view()
        .px(move || custom_pad.map_or_else(|| scaled(0.018, 15., 28.), |p| px(p as f32)))
        .pt(move || custom_pad.map_or_else(|| scaled(0.018, 15., 28.), |p| px(p as f32)))
        .gap(px(5.))
        .child(
            row()
                .justify_between()
                .min_h(|| scaled(0.038, 34., 59.))
                .child(
                    row()
                        .gap(px(7.))
                        .flex_shrink_0()
                        .children(show_icon.then(|| icon(path, 18., color)))
                        .child(
                            heading(name)
                                .text_color(muted())
                                .text_size(|| scaled(0.014, 14., 20.)),
                        ),
                )
                .child(number),
        );
    if show_total {
        header = header.child(
            secondary(move || {
                if !s.running() {
                    return "本次累计 —".to_owned();
                }
                let total = s.summary.with(|v| {
                    if uploading {
                        v.upload_total
                    } else {
                        v.download_total
                    }
                });
                format!("本次累计 {}", bytes(total))
            })
            .font_weight(FontWeight::MEDIUM)
            .text_size(|| scaled(0.012, 12., 17.))
            .truncate(),
        );
    }
    if !show_chart {
        header =
            header.pb(move || custom_pad.map_or_else(|| scaled(0.018, 15., 28.), |p| px(p as f32)));
    }
    let card_view = card_view
        .overflow_hidden()
        .hover(move |v| v.bg(hover_fill(s, hover_alpha, hover())))
        .child(header);
    if show_chart {
        card_view.child(
            plot::live(chart, move || overview::history(s))
                .flex_1()
                .min_h(px(chart_h as f32)),
        )
    } else {
        card_view
    }
}

pub(super) fn quota(s: State) -> View {
    let meter = Entrance::meter();
    dynamic_view(move || {
        let cfg = s.config();
        let active = cfg
            .as_ref()
            .and_then(|c| c.item(Kind::Profile, c.current()).ok());
        let title = active
            .map(|v| string(v, "name"))
            .unwrap_or("订阅管理")
            .to_owned();
        let (used, total, usage) = active.map(|item| sidebar::usage(item, true)).unwrap_or((
            0,
            0,
            "尚未选择订阅".to_owned(),
        ));
        let mut profile = control("订阅管理", move || s.goto(Page::Profiles))
            .hover(move |v| v.bg(hover_fill(s, None, surface())))
            .px(px(9.))
            .gap(px(12.))
            .child(
                row()
                    .gap(px(10.))
                    .child(icon(Page::Providers.path(), 21., ink()))
                    .child(
                        heading(title)
                            .flex_1()
                            .min_w(px(0.))
                            .text_size(|| scaled(0.021, 18., 32.))
                            .font_weight(FontWeight::BOLD)
                            .truncate(),
                    )
                    .child(
                        label(usage)
                            .font_weight(FontWeight::MEDIUM)
                            .text_size(|| scaled(0.014, 13., 21.)),
                    ),
            );
        if total > 0 {
            profile = profile.child(
                view()
                    .h(|| scaled(0.0115, 10., 18.))
                    .rounded(px(6.))
                    .bg(inset())
                    .overflow_hidden()
                    .child(
                        meter.fill(
                            view()
                                .w(relative(used.min(total) as f32 / total as f32))
                                .h_full()
                                .rounded(px(6.))
                                .bg(if used >= total {
                                    danger()
                                } else {
                                    selected_edge()
                                }),
                        ),
                    ),
            );
        }
        profile
    })
}
