use super::*;

pub(super) fn metric(
    title: &'static str,
    value: impl Fn() -> String + 'static,
    tone: AdaptiveColor,
) -> View {
    view()
        .gap(px(5.))
        .flex_1()
        .min_w(px(0.))
        .child(secondary(title))
        .child(
            text(value)
                .text_size(|| px(if window().width.0 < 960. { 18. } else { 22. }))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(tone)
                .truncate(),
        )
}

pub(super) fn live_metric(
    title: &'static str,
    value: impl Fn() -> String + 'static,
    tone: AdaptiveColor,
) -> View {
    view()
        .gap(px(5.))
        .flex_1()
        .min_w(px(0.))
        .child(secondary(title))
        .child(
            live_text(
                value,
                || if window().width.0 < 960. { 18. } else { 22. },
                "600",
                tone,
                28.,
            )
            .w_full(),
        )
}

fn welcome(s: State) -> View {
    let has_profiles = s
        .config()
        .is_some_and(|c| !c.items(Kind::Profile).is_empty());
    let title = if has_profiles {
        "选择要使用的订阅"
    } else {
        "添加第一份订阅"
    };
    let intro = if has_profiles {
        "选择订阅后可检查配置，再启动内核。"
    } else {
        "粘贴订阅链接、本地 YAML，或通过账号登录获取订阅，保存后再启动内核。"
    };
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .pb(px(25.))
        .child(
            view()
                .w_full()
                .max_w(px(520.))
                .items_center()
                .gap(px(14.))
                .child(image(logo(false)).size(px(72.)).rounded(px(18.)))
                .child(
                    heading(title)
                        .text_size(px(23.))
                        .font_weight(FontWeight::BOLD),
                )
                .child(label(intro).text_color(muted()))
                .child(
                    row()
                        .pt(px(9.))
                        .gap(px(9.))
                        .flex_wrap()
                        .justify_center()
                        .child(
                            primary_button(
                                if has_profiles {
                                    "管理订阅"
                                } else {
                                    "添加订阅"
                                },
                                move || {
                                    if has_profiles {
                                        s.goto(Page::Profiles)
                                    } else {
                                        s.add(Kind::Profile)
                                    }
                                },
                            )
                            .min_h(px(39.))
                            .px(px(19.)),
                        )
                        .child(when(
                            move || !has_profiles && s.plugins.get().mesl_enabled,
                            move || button("MESL 登录", move || s.add_mesl()).min_h(px(39.)),
                        ))
                        .child(button("从旧版导入", move || library::migrate(s)).min_h(px(39.)))
                        .child(button("导入备份", move || library::restore(s)).min_h(px(39.))),
                )
                .child(secondary("导入后不会自动开启系统代理或虚拟网卡。").mt(px(6.))),
        )
}

pub(super) fn page(s: State) -> View {
    if s.themes.has_dashboard() {
        return view()
            .flex_1()
            .child(when(
                move || !s.config().is_some_and(|c| c.has_profile()),
                move || {
                    view()
                        .pt(px(12.))
                        .px(px(if s.themes.full_bleed() { 20. } else { 0. }))
                        .pb(px(if s.themes.full_bleed() { 12. } else { 0. }))
                        .gap(px(4.))
                        .child(
                            row()
                                .flex_wrap()
                                .child(heading("添加第一份订阅"))
                                .child(spacer())
                                .child(primary_button("添加订阅", move || s.add(Kind::Profile)))
                                .child(when(
                                    move || s.plugins.get().mesl_enabled,
                                    move || button("MESL 登录", move || s.add_mesl()),
                                ))
                                .child(button("从旧版导入", move || library::migrate(s)))
                                .child(button("导入备份", move || library::restore(s))),
                        )
                        .child(secondary("导入后不会自动开启系统代理或虚拟网卡。"))
                },
            ))
            .child(themes::overview(s));
    }
    view().flex_1().child(
        when(
            move || s.config().is_some_and(|c| c.has_profile()),
            move || themes::overview(s),
        )
        .otherwise(move || Entrance::stage(1).reveal(welcome(s), 7.)),
    )
}

pub(super) fn profile(s: State) -> View {
    let mode = move || {
        let c = s.config().unwrap();
        let title = MODES
            .iter()
            .find(|(k, _)| *k == string(&c.control, "mode"))
            .map_or("规则", |(_, label)| *label);
        format!(
            "{}  ·  {}模式  ·  混合端口 {}",
            c.core(),
            title,
            c.control["mixed-port"]
        )
    };
    card().child(
        row()
            .gap(px(13.))
            .child(emblem(Page::Profiles.path(), true))
            .child(
                view()
                    .flex_1()
                    .min_w(px(0.))
                    .gap(px(7.))
                    .child(
                        heading(move || {
                            let c = s.config().unwrap();
                            c.item(Kind::Profile, c.current())
                                .map(|item| string(item, "name").to_owned())
                                .unwrap_or_else(|_| "尚未选择订阅".into())
                        })
                        .text_size(px(18.))
                        .truncate(),
                    )
                    .child(secondary(mode)),
            )
            .child(button("管理订阅", move || s.goto(Page::Profiles)))
            .child(
                button("检查配置", move || s.send(Action::Check)).disabled(move || s.busy.get()),
            ),
    )
}
pub(super) fn history(s: State) -> Vec<(u64, u64)> {
    s.history.with(|h| {
        let mut data = vec![(0, 0); 60 - h.len()];
        data.extend(h.iter().map(|v| (v.up, v.down)));
        data
    })
}
pub(super) fn traffic(s: State) -> View {
    view().flex_shrink_0().child(
        when(
            move || s.running(),
            move || {
                card()
                    .child(
                        row()
                            .child(heading("实时流量"))
                            .child(spacer())
                            .child(secondary("最近 60 个采样"))
                            .child(button("历史统计", move || s.goto(Page::Traffic)))
                            .child(button("查看连接", move || s.goto(Page::Connections))),
                    )
                    .child(
                        row()
                            .child(live_metric(
                                "↓ 下载",
                                move || rate(s.speed.get().down),
                                download(),
                            ))
                            .child(live_metric(
                                "↑ 上传",
                                move || rate(s.speed.get().up),
                                upload(),
                            ))
                            .child(metric(
                                "活动连接",
                                move || s.summary.with(|c| c.count.to_string()),
                                ink(),
                            ))
                            .child(metric(
                                "内核内存",
                                move || {
                                    s.summary.with(|c| {
                                        if c.memory == 0 {
                                            "—".to_owned()
                                        } else {
                                            bytes(c.memory)
                                        }
                                    })
                                },
                                ink(),
                            )),
                    )
                    .child(themes::chart(s, move || history(s)))
                    .child(row().justify_between().child(secondary(move || {
                        s.summary.with(|c| {
                            format!(
                                "本次下载 {}    上传 {}",
                                bytes(c.download_total),
                                bytes(c.upload_total)
                            )
                        })
                    })))
            },
        )
        .otherwise(move || {
            card()
                .gap_3()
                .child(heading("订阅已就绪"))
                .child(secondary("可以直接开启系统代理，或先查看代理组。"))
                .child(
                    row()
                        .child(
                            primary_button("启动", move || s.start_stop())
                                .disabled(move || s.busy.get()),
                        )
                        .child(button("查看代理组", move || s.goto(Page::Proxies)))
                        .child(button("历史统计", move || s.goto(Page::Traffic))),
                )
        }),
    )
}
pub(super) fn controls(s: State) -> View {
    row()
        .gap(px(14.))
        .items_stretch()
        .child(
            section("网络接管")
                .flex_1()
                .child(setting(
                    "系统代理",
                    "使用混合端口",
                    network_toggle(s, Page::Proxy, "切换系统代理"),
                ))
                .child(setting(
                    "虚拟网卡",
                    "TUN · 接管系统路由",
                    network_toggle(s, Page::Tun, "切换虚拟网卡"),
                )),
        )
        .child(
            section("内核管理")
                .flex_1()
                .child(secondary(move || {
                    s.status.with(|st| {
                        st.as_ref().and_then(|v| v.pid).map_or_else(
                            || "可调整监听端口和内核版本".to_owned(),
                            |pid| format!("进程 ID   {pid}"),
                        )
                    })
                }))
                .child(
                    row()
                        .flex_wrap()
                        .child(button("内核设置", move || s.goto(Page::Core)))
                        .child(when(
                            move || s.running(),
                            move || {
                                row()
                                    .flex_wrap()
                                    .child(
                                        button("重载配置", move || s.send(Action::Reload))
                                            .disabled(move || s.busy.get()),
                                    )
                                    .child(
                                        button("重启", move || s.send(Action::Restart))
                                            .disabled(move || s.busy.get()),
                                    )
                            },
                        )),
                ),
        )
}
