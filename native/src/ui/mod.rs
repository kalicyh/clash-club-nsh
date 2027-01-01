mod activity;
mod aggregate;
mod commands;
mod cores;
mod custom_services;
mod feedback;
mod filter_groups;
mod forms;
mod library;
mod local;
mod markdown;
mod mcp;
mod mesh;
mod mitm;
pub(crate) mod occlusion;
mod overview;
mod plugins;
mod portrait;
mod proxies;
mod purity;
mod rule_edits;
mod settings;
mod sidebar;
mod state;
mod style;
#[cfg(target_os = "macos")]
mod swipe;
#[cfg(test)]
mod tests;
mod themes;
mod transitions;
mod user_agents;
mod uwp;

use crate::{
    config::{Catalog, Document, Kind, array, string},
    engine::events::{Action, Change, Page},
};
use nsh_core::{
    desktop::TrayTitleRun,
    element::desktop::{MenuItem, quit, set_tray, tray as app_tray},
    prelude::*,
};
use serde_json::{Value, json};
pub(crate) use state::State;
use state::{AddMode, Panel};
use style::*;
use transitions::{Entrance, Indicator};

pub(crate) const TITLE_BAR_HEIGHT: f32 = 58.;

fn has_hidden_title_bar() -> bool {
    matches!(
        os(),
        nsh_core::platform::Os::MacOs | nsh_core::platform::Os::Linux
    )
}

fn title_bar_padding() -> Points {
    if has_hidden_title_bar() {
        // NSH reports the inset occupied by leading system window controls and resets it in full screen.
        let inset = nsh_core::element::desktop::title_bar().left.0;
        if inset > 0. {
            return px((inset + 10.).max(18.));
        }
    }
    px(18.)
}

fn title_bar_right_padding(base: f32) -> Points {
    if has_hidden_title_bar() {
        // Reserve space for trailing system window controls (such as GTK buttons on Linux).
        let inset = nsh_core::element::desktop::title_bar().right.0;
        if inset > 0. {
            return px((inset + 10.).max(base));
        }
    }
    px(base)
}

use mesh::MeshFieldUi as _;
use mitm::MitmFieldUi as _;

pub(crate) trait PageUi {
    fn title(self) -> &'static str;
    fn path(self) -> &'static str;
    fn content(self, s: State) -> View;
}

impl PageUi for Page {
    fn title(self) -> &'static str {
        match self {
            Self::Overview => "网络概览",
            Self::Profiles => "订阅管理",
            Self::Proxies => "代理组",
            Self::Connections => "连接",
            Self::Traffic => "流量统计",
            Self::Portrait => "个人画像",
            Self::Rules => "规则",
            Self::Providers => "外部资源",
            Self::Logs => "日志",
            Self::Overrides => "覆写",
            Self::Core => "内核设置",
            Self::Proxy => "系统代理",
            Self::Tun => "虚拟网卡",
            Self::Dns => "DNS",
            Self::Sniffer => "域名嗅探",
            Self::Mitm => "MITM",
            Self::MitmModules => "MITM 模块",
            Self::Tailscale => "Tailscale 组网",
            Self::TailscaleStatus => "组网状态",
            Self::Plugins => "插件",
            Self::Themes => "主题商店",
            Self::ThemeSettings => "主题设置",
            Self::Settings => "应用设置",
            Self::Custom(_) => "主题页面",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Overview => "M3 12h4l3-8 4 16 3-8h4",
            Self::Profiles => "M4 4h16v16H4zM8 9h8M8 14h5",
            Self::Proxies => {
                "M8 4h8M4 8v8M8 20h8M20 8v8M3 3h4v4H3zM17 3h4v4h-4zM3 17h4v4H3zM17 17h4v4h-4zM9 12h6M12 9v6"
            }
            Self::Connections => {
                "M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2"
            }
            Self::Portrait => "M21 3 3 10l7 3 3 8 8-18ZM10 13 21 3",
            Self::Traffic => "M3 20h18M5 16v-5M12 16V4M19 16V8",
            Self::Rules => {
                "M12 20V9M7 4l5 5 5-5M4 4a2 2 0 1 1 4 0 2 2 0 1 1-4 0M16 4a2 2 0 1 1 4 0 2 2 0 1 1-4 0M10 20a2 2 0 1 1 4 0 2 2 0 1 1-4 0"
            }
            Self::Providers => "M3 7l9-4 9 4-9 4zM3 12l9 4 9-4M3 17l9 4 9-4",
            Self::Logs => "M5 3h11l3 3v15H5zM9 9h6M9 13h6M9 17h4",
            Self::Overrides => "M4 20l5-1L21 7l-4-4L5 15zM14 6l4 4M4 8V4h5M15 20h5v-5",
            Self::Core => {
                "M5 5h14v14H5zM9 9h6v6H9zM9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"
            }
            Self::Proxy => "M3 12a9 9 0 1 0 18 0 9 9 0 1 0-18 0M3 12h18M12 3q-8 9 0 18 8-9 0-18",
            Self::Tun => "M3 4h18v12H3zM12 16v4M8 20h8M7 10h3l2-3 2 6 2-3h2",
            Self::Dns => "M4 4h16v6H4zM4 14h16v6H4zM7 7h1M7 17h1",
            Self::Sniffer => "M3 10a7 7 0 1 0 14 0 7 7 0 1 0-14 0M15 15l6 6M7 10h2l1-2 2 4 1-2",
            Self::Mitm | Self::MitmModules => {
                "M12 3l7 3v5c0 4.5-3 8.2-7 10-4-1.8-7-5.5-7-10V6l7-3ZM9.5 12l1.8 1.8 3.5-3.8"
            }
            Self::Tailscale | Self::TailscaleStatus => {
                "M3 4h18v13H3zM12 17v3M8 20h8M7 10h.2M12 10h.2M17 10h.2"
            }
            Self::Plugins => {
                "M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83M9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0"
            }
            Self::Custom(_) => "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
            Self::Themes | Self::ThemeSettings => {
                "M12 3a9 9 0 1 0 0 18c5 0-1-6 4-6h1a4 4 0 0 0 4-4c0-4-4-8-9-8ZM7 12h.2M9 8h.2M14 7h.2M17 10h.2"
            }
            Self::Settings => {
                "M9 3l1-1h4l1 3 3 1 2-1 2 4-2 2v2l2 2-2 4-3-1-2 1-1 3h-4l-1-3-3-1-2 1-2-4 2-2v-2L2 9l2-4 3 1 2-1zM9 12a3 3 0 1 0 6 0 3 3 0 1 0-6 0"
            }
        }
    }

    fn content(self, s: State) -> View {
        match self {
            Self::Themes => themes::page(s),
            Self::Mitm => mitm::page(s),
            Self::MitmModules => mitm::modules_page(s),
            Self::Tailscale => mesh::settings(s),
            Self::TailscaleStatus => mesh::status(s),
            Self::Plugins => plugins::page(s),
            Self::ThemeSettings => themes::classic_settings(s),
            Self::Overview => overview::page(s),
            Self::Profiles => library::library(s, Kind::Profile),
            Self::Overrides => library::library(s, Kind::Override),
            Self::Proxies => proxies::page(s),
            Self::Connections => activity::connections(s),
            Self::Logs => activity::logs(s),
            Self::Rules => activity::rules(s),
            Self::Providers => activity::providers(s),
            Self::Traffic => activity::usage(s),
            Self::Portrait => portrait::page(s),
            Self::Custom(index) => themes::custom_page(s, index),
            other => settings::page(s, other),
        }
    }
}

pub(crate) fn tray(s: State) {
    let icon = logo(true);
    let speed_text = computed(move || {
        // Windows ignores tray title text; skip subscribing to live speed ticks there.
        if !cfg!(target_os = "windows") && s.tray_speed.get() && s.running() {
            let v = s.speed.get();
            Some(format!(" ↓ {}  ↑ {}", rate(v.down), rate(v.up)))
        } else {
            None
        }
    });
    let menu_state = computed(move || {
        let running = s.running();
        let proxy = s.switch_on(Page::Proxy);
        let tun = s.switch_on(Page::Tun);
        let core_pending = s.feedback.core_pending();
        let switches_locked = s.feedback.switches_locked();
        let mode = if running {
            s.config()
                .map(|c| string(&c.control, "mode").to_owned())
                .unwrap_or_default()
        } else {
            String::new()
        };
        (running, proxy, tun, core_pending, switches_locked, mode)
    });
    effect(move || {
        let (running, proxy, tun, core_pending, switches_locked, mode) = menu_state.get();
        let speed = speed_text.get().map(TrayTitleRun::new);
        let show = move || s.show();
        let mut entries = vec![
            MenuItem::new("打开 Clash Club").on_select(show),
            MenuItem::separator(),
            MenuItem::new(if running {
                "停止内核"
            } else {
                "启动内核"
            })
            .disabled(core_pending)
            .on_select(move || s.start_stop()),
        ];
        entries.push(
            MenuItem::new("系统代理")
                .checked(proxy)
                .disabled(switches_locked)
                .on_select(move || s.toggle_switch(Page::Proxy)),
        );
        entries.push(
            MenuItem::new("虚拟网卡")
                .checked(tun)
                .disabled(switches_locked)
                .on_select(move || {
                    s.show();
                    s.toggle_switch(Page::Tun)
                }),
        );
        if running {
            entries.push(MenuItem::submenu(
                "代理模式",
                MODES.map(|(key, title)| {
                    MenuItem::new(title)
                        .checked(mode == key)
                        .on_select(move || s.set_mode(key))
                }),
            ));
            entries.push(MenuItem::new("切换节点…").on_select(move || {
                s.goto(Page::Proxies);
                s.show()
            }));
        }
        entries.push(MenuItem::separator());
        entries.push(MenuItem::new("退出 Clash Club").on_select(move || s.quit()));
        set_tray(
            app_tray()
                .icon(icon.clone())
                .title(speed)
                .menu(entries)
                .on_click(move |_| s.show()),
        );
    });
}

const MODES: [(&str, &str); 3] = [("rule", "规则"), ("global", "全局"), ("direct", "直连")];

fn modes(s: State) -> View {
    mode_strip(s, false)
}

fn mode_strip(s: State, solid: bool) -> View {
    let base = if solid { surface() } else { inset() };
    let strip = if solid {
        row()
            .w_full()
            .gap(px(0.))
            .border_1()
            .border_color(border())
            .rounded(px(12.))
    } else {
        row()
            .p(px(3.))
            .gap(px(2.))
            .w(|| px((window().width.0 * 0.21).clamp(181., 238.)))
            .rounded(px(9.))
    };
    let targets = MODES.map(|_| element_ref());
    let selected = computed(move || MODES.iter().position(|(key, _)| s.mode_is(key)));
    let inset = px(if solid { 0. } else { 3. });
    let radius = px(if solid { 11. } else { 7. });
    let normal = if solid { ink() } else { muted() };
    let selected_text = if solid { on_primary() } else { accent() };
    let highlight = Indicator::new();
    let indicator = highlight
        .background(selected, targets)
        .top(inset)
        .bottom(inset)
        .rounded(radius)
        .bg(if solid { primary() } else { surface() })
        .border_1()
        .border_color(if solid { primary() } else { outline() });
    strip
        .bg(base)
        .child(indicator)
        .children(MODES.into_iter().enumerate().map(|(index, (key, title))| {
            let active = move || selected.get() == Some(index);
            control(title, move || s.set_mode(key))
                .element_ref(&targets[index])
                .disabled(move || s.feedback.has(|i| matches!(i, feedback::Intent::Mode(_))))
                .accessibility_state(move || selected_state(active()))
                .flex_1()
                .h(move || {
                    if solid {
                        px((window().width.0 * 0.032).clamp(34., 51.))
                    } else {
                        px(29.)
                    }
                })
                .items_center()
                .justify_center()
                .rounded(radius)
                .border_1()
                .hover(|h| h.opacity(0.8))
                .child(
                    label(title)
                        .text_color(move || if active() { selected_text } else { normal })
                        .bind_color(&highlight.color(index as f32, normal, selected_text))
                        .font_weight(if solid {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_size(move || {
                            if solid {
                                px((window().width.0 * 0.0145).clamp(15., 22.))
                            } else {
                                px(13.)
                            }
                        }),
                )
        }))
}

fn page_header(s: State, page: Page) -> View {
    let title = if page == Page::Proxies {
        "代理组与节点".to_owned()
    } else if page == Page::Mitm {
        "MITM 设置".to_owned()
    } else if page == Page::Tailscale {
        "Tailscale 设置".to_owned()
    } else {
        s.themes.title(page)
    };
    let mut line = row()
        .flex_shrink_0()
        .h(|| px(if window().height.0 < 670. { 53. } else { 65. }))
        .gap(px(12.));
    if let Some(previous) = s.parent_page() {
        line = line.child(icon_button(
            format!("返回{}", s.themes.title(previous)),
            "M20 12H4m7-7-7 7 7 7",
            ink(),
            move || s.follow_card(previous),
        ));
    }
    let line = line.child(
        heading(title)
            .text_size(px(21.))
            .font_weight(FontWeight::BOLD),
    );
    if page == Page::Proxies {
        return line
            .child(when(
                move || !s.find_nodes.get() && s.counts.with(|v| v.0.is_some()),
                move || {
                    secondary(move || format!("{} 个代理组", s.counts.get().0.unwrap_or_default()))
                },
            ))
            .child(spacer())
            .child(proxies::options(s));
    }
    line
}

fn titlebar(s: State) -> View {
    row()
        .window_drag(true)
        .h(|| {
            px(if has_hidden_title_bar() {
                TITLE_BAR_HEIGHT
            } else {
                56.
            })
        })
        .flex_shrink_0()
        .pl(gutter)
        .pr(|| title_bar_right_padding(gutter().0))
        .gap(px(10.))
        .bg(surface())
        .border_b_1()
        .border_color(border())
        .child(modes(s))
        .child(spacer())
        .child(commands::trigger(s))
        .child(divider())
        .child(dot(move || if s.running() { good() } else { switch_off() }))
        .child(
            secondary(move || {
                let progress = s.feedback.status_progress();
                progress.unwrap_or_else(|| {
                    if s.testing.get() {
                        "正在测速…"
                    } else if s.busy.get() {
                        "处理中…"
                    } else if s.listening() {
                        "运行中"
                    } else if s.running() {
                        "就绪"
                    } else if s.config().is_some_and(|c| c.has_profile()) {
                        "已停止"
                    } else {
                        "等待订阅"
                    }
                    .to_owned()
                })
            })
            .text_color(move || {
                if s.running() && !s.busy.get() {
                    good()
                } else {
                    muted()
                }
            })
            .mx(px(4.)),
        )
        .child(
            when(
                move || s.running(),
                move || {
                    icon_button(
                        "停止内核",
                        "M7 4h10q3 0 3 3v10q0 3-3 3H7q-3 0-3-3V7q0-3 3-3Z",
                        ink(),
                        move || s.start_stop(),
                    )
                    .disabled(move || s.busy.get() || s.feedback.core_pending())
                },
            )
            .otherwise(move || {
                dynamic(move || {
                    if !s.config().is_some_and(|c| c.has_profile()) {
                        return view();
                    }
                    primary_button("启动", move || s.start_stop())
                        .label("启动内核")
                        .disabled(move || s.busy.get() || s.feedback.core_pending())
                        .min_h(px(29.))
                        .py(px(2.))
                })
            }),
        )
        .child(pin(s))
}

fn pin(s: State) -> View {
    icon_button(
        "窗口置顶",
        "M9 3h6M10 3l-1 8-3 3v1h12v-1l-3-3-1-8M12 15v6",
        move || if s.pinned.get() { accent() } else { ink() },
        move || s.pinned.update(|v| *v = !*v),
    )
    .accessibility_state(move || nsh_core::AccessibilityState {
        pressed: Some(if s.pinned.get() {
            nsh_core::Checked::True
        } else {
            nsh_core::Checked::False
        }),
        ..Default::default()
    })
}

fn status_line(error: bool, message: String, compact_single_line: bool, action: View) -> View {
    let tone = if error { danger() } else { good() };
    let long = message.chars().count() > 32 || message.contains('\n');
    let display = if compact_single_line && long {
        message
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        message
    };
    let text = label(display).text_color(tone).role(if error {
        AccessibilityRole::Alert
    } else {
        AccessibilityRole::Summary
    });
    let line = row().py_1();
    let line = if compact_single_line && long {
        line.child(text.flex_1().min_w(px(0.)).truncate())
    } else if long {
        line.child(
            scroll()
                .fade_edges()
                .flex_1()
                .min_w(px(0.))
                .min_h(px(26.))
                .max_h(px(76.))
                .child(text),
        )
    } else {
        line.child(text.flex_1())
    };
    transitions::appear(line.child(action))
}

fn feedback_bar(s: State) -> View {
    let f = s.feedback;
    view().flex_shrink_0().child(dynamic(move || {
        if let Some((id, details)) = s.approval.get() {
            return card()
                .child(heading("MCP 请求操作"))
                .child(scroll().fade_edges().max_h(px(126.)).child(label(details)))
                .child(
                    row()
                        .child(button("拒绝", move || {
                            s.send(Action::McpDecision(id, false))
                        }))
                        .child(destructive("允许本次操作", move || {
                            s.send(Action::McpDecision(id, true))
                        })),
                );
        }
        let mut bars = view().gap(px(4.));
        let in_panel = s.panel.with(Option::is_some);
        let notice = s.messages();
        if let Some((error, msg)) = notice.get() {
            // Keep errors visible until dismissed or superseded; auto-dismiss non-errors after 5s.
            if !error && !in_panel && !s.quitting.get() {
                let expected = (error, msg.clone());
                let hide =
                    nsh_core::element::set_timeout(std::time::Duration::from_secs(5), move || {
                        if notice.with_untracked(|v| v.as_ref() == Some(&expected)) {
                            notice.set(None);
                        }
                    });
                cleanup(move || hide.cancel());
            }
            let long = msg.chars().count() > 32 || msg.contains('\n');
            let fixed_dashboard = !in_panel
                && s.page.get() == Page::Overview
                && s.themes
                    .current(|p| p.dashboard_scroll == Some(false) && p.layouts.is_some());
            let mut actions = row().gap(px(4.)).flex_shrink_0();
            if error && long && !in_panel {
                let detail = msg.clone();
                actions = actions.child(
                    button("查看详情", move || {
                        s.panel
                            .set(Some(Panel::Detail("错误详情".into(), detail.clone())));
                    })
                    .min_h(px(28.))
                    .py(px(2.)),
                );
            }
            if error {
                let copy_text = msg.clone();
                actions = actions.child(icon_button(
                    "复制错误信息",
                    COPY_ICON,
                    danger(),
                    move || {
                        let text = copy_text.clone();
                        spawn(async move {
                            match set_clipboard_text(text).await {
                                ClipboardWrite::Failed => {}
                                _ => s.notify("已复制错误信息"),
                            }
                        });
                    },
                ));
            }
            actions = actions.child(icon_button(
                "关闭",
                CLOSE_ICON,
                if error { danger() } else { good() },
                move || notice.set(None),
            ));
            bars = bars.child(status_line(error, msg, fixed_dashboard, actions));
        }
        if !in_panel
            && let Some((page, message)) = f.load_error.get()
            && page == s.page.get()
        {
            let fixed_dashboard = page == Page::Overview
                && s.themes
                    .current(|p| p.dashboard_scroll == Some(false) && p.layouts.is_some());
            bars = bars.child(status_line(
                true,
                message,
                fixed_dashboard,
                button("重试", move || s.send(Action::Refresh)),
            ));
        }
        if !in_panel && s.can_undo() {
            let info = if f.can_restore_logs.get() {
                "已清空日志列表 · 离开此页前可撤销".to_owned()
            } else {
                let (_, name) = f.removal.get().unwrap();
                format!("已删除「{name}」 · 下次修改配置或退出前可撤销")
            };
            bars = bars.child(transitions::appear(
                row()
                    .px_3()
                    .py_1()
                    .bg(tint())
                    .rounded(px(10.))
                    .child(
                        label(info)
                            .role(AccessibilityRole::Summary)
                            .flex_1()
                            .truncate(),
                    )
                    .child(
                        button("撤销", move || s.undo())
                            .disabled(move || f.has(|i| matches!(i, feedback::Intent::Restore))),
                    )
                    .child(icon_button(
                        "不再撤销",
                        CLOSE_ICON,
                        muted(),
                        move || s.forget(),
                    )),
            ));
        }
        bars
    }))
}

fn notices(s: State) -> impl IntoElement {
    when(
        move || s.panel.with(Option::is_none),
        move || {
            view()
                .px(gutter)
                .child(themes::preview_bar(s))
                .child(feedback_bar(s))
        },
    )
}

fn page_area(s: State, page: Page) -> View {
    let custom_home = page == Page::Overview && s.themes.has_dashboard();
    let mut area = view().flex_1().min_w(px(0.)).min_h(px(0.));
    if !custom_home
        && !matches!(
            page,
            Page::Connections | Page::Rules | Page::Profiles | Page::Overrides
        )
    {
        area = area.child(Entrance::stage(0).reveal(page_header(s, page).px(gutter), 4.));
    }
    let mut body = view().flex_1().min_h(px(0.));
    if !custom_home || !s.themes.full_bleed() {
        body = body.px(gutter).pb(px(12.));
    }
    if page != Page::Overview {
        body = Entrance::stage(1).reveal(body, 7.);
    }
    let area = area.child(body.child(untracked(|| page.content(s))));
    let area = if matches!(
        page,
        Page::Settings
            | Page::Proxy
            | Page::Tun
            | Page::Dns
            | Page::Sniffer
            | Page::Mitm
            | Page::MitmModules
            | Page::Core
            | Page::Tailscale
            | Page::ThemeSettings
    ) {
        settings::list::page(area)
    } else {
        area
    };
    #[cfg(target_os = "macos")]
    if !custom_home && let Some(previous) = s.parent_page() {
        return swipe::bind(area, s, page, previous);
    }
    area
}

fn classic(s: State) -> View {
    view()
        .flex_row()
        .size_full()
        .child(sidebar::rail_view(s))
        .child(
            view()
                .flex_1()
                .min_w(px(0.))
                .h_full()
                .child(titlebar(s))
                .child(dynamic(move || page_area(s, s.page.get())))
                .child(notices(s))
                .child(sidebar::status_bar(s)),
        )
}

fn workspace(s: State) -> View {
    let frame = themes::workspace(s).unwrap_or_else(|| classic(s));
    view()
        .size_full()
        .child(frame)
        .child(proxies::context_menu(s))
}

pub(crate) fn shell(s: State) -> View {
    commands::bind(s);
    themes::bind(s);
    // Hiding keeps the native window alive. Detach rebuildable views after
    // the minimize animation, keeping editors and their local drafts mounted.
    let detached = signal(false);
    effect(move || {
        if s.hidden.get()
            && !s.palette.get()
            && s.panel.with(Option::is_none)
            && matches!(
                s.page.get(),
                Page::Overview
                    | Page::Traffic
                    | Page::Portrait
                    | Page::Connections
                    | Page::Rules
                    | Page::Providers
                    | Page::Logs
                    | Page::Custom(_)
            )
        {
            let timer =
                nsh_core::element::set_timeout(std::time::Duration::from_millis(350), move || {
                    detached.set(true)
                });
            cleanup(move || timer.cancel());
        } else {
            detached.set(false);
        }
    });
    // Keep modals and command palette mounted outside the theme-frame dynamic
    // boundary so OS accent or theme updates never discard active form drafts.
    view()
        .size_full()
        .child(when(
            move || !detached.get(),
            move || {
                // A plugin can replace its frame without changing a single color token.
                dynamic(move || {
                    s.themes.current(|_| ());
                    let _ = nsh_core::element::tokens();
                    untracked(|| styled_shell(s))
                })
            },
        ))
        .child(dynamic(move || {
            let Some(panel) = s.panel.get() else {
                return view();
            };
            forms::overlay(s, panel)
        }))
        .child(when(move || s.palette.get(), move || commands::palette(s)))
}

fn styled_shell(s: State) -> View {
    let root = view().size_full().text_color(ink());
    let root = if s.themes.window_backdrop().is_some() {
        root
    } else {
        root.bg(style::canvas())
    };
    root
        .child(when(move||s.offline.get(), move||{
            view().size_full().items_center().justify_center().gap_3()
                .child(card().w(px(500.)).child(heading("无法打开工作目录"))
                    .child(secondary("检查配置文件和目录权限，并确认没有另一个 Clash Club 实例在使用此目录。"))
                    .child(feedback_bar(s))
                    .child(row()
                        .child(primary_button("重试", move || s.retry_service()))
                        .child(button("打开数据目录",move||{
                            match crate::storage::data_dir() {
                                Ok(path)=>{spawn(async move{if let Err(e)=open_path(path).await{s.error(e)}});},
                                Err(err)=>s.error(err.to_string()),
                            }
                        }))
                        .child(button("退出",move||s.quit()))))
        }).otherwise(move||{
            when(move||s.status.with(Option::is_some), move||workspace(s))
                .otherwise(move||empty("正在读取配置…","正在打开本地订阅和设置。").child(feedback_bar(s)))
        }))
}
