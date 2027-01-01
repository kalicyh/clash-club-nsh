use super::*;
use nsh_base::{CommandEntry, CommandItem, command, dialog};
use nsh_core::keymap::When;

const PAGES: [(Page, &str); 20] = [
    (Page::Overview, "overview 首页 网络状态"),
    (Page::Profiles, "profiles 线路 订阅管理"),
    (Page::Proxies, "proxies 切换节点 测速"),
    (Page::Connections, "connections 进程 活动连接"),
    (Page::Rules, "rules 路由规则 分流"),
    (Page::Providers, "providers 规则集 节点集"),
    (Page::Overrides, "overrides 脚本"),
    (Page::Logs, "logs 排查 错误"),
    (Page::Portrait, "portrait 个人画像 飞行日志 起飞 足迹"),
    (Page::Traffic, "traffic 用量 历史流量"),
    (Page::Core, "core 端口 Smart 内核管理"),
    (Page::Proxy, "proxy PAC 代理设置"),
    (Page::Tun, "tun 虚拟网卡"),
    (Page::Dns, "dns 域名解析"),
    (Page::Sniffer, "sniffer 域名嗅探"),
    (
        Page::Mitm,
        "mitm https 解密 证书 ca 模块 主机名 hostname quic h2 回环 抓包",
    ),
    (
        Page::Tailscale,
        "tailscale headscale 组网 前置代理 出口节点",
    ),
    (
        Page::Plugins,
        "plugins 插件 节点插件 机场插件 cpx 右键探测 覆写插件 定时筛选 节点筛选",
    ),
    (Page::Themes, "theme skin 外观 皮肤 插件 安装主题"),
    (Page::Settings, "settings 更新软件 WebDAV MCP"),
];

pub(super) fn available(s: State) -> bool {
    !s.offline.get()
        && s.status.with(Option::is_some)
        && s.panel.with(Option::is_none)
        && s.approval.with(Option::is_none)
}

fn can_find(s: State) -> bool {
    match s.page.get() {
        Page::Overrides | Page::Rules => true,
        Page::Proxies => s.has_profile(),
        Page::Connections | Page::Logs | Page::Providers => s.running(),
        _ => false,
    }
}

pub(super) fn find(s: State) {
    if !can_find(s) {
        return;
    }
    if s.page.get_untracked() == Page::Proxies && !s.find_nodes.get_untracked() {
        s.find_nodes.set(true);
    } else {
        s.search.focus();
    }
}

fn add(s: State) {
    s.add(if s.page.get_untracked() == Page::Overrides {
        Kind::Override
    } else {
        Kind::Profile
    });
}

pub(super) fn bind(s: State) {
    on_key("mod+k", move |_| {
        if available(s) {
            s.palette.update(|open| *open = !*open)
        }
    });
    let ready = move || available(s) && !s.palette.get_untracked();
    on_key("mod+f", move |_| {
        if ready() {
            find(s)
        }
    });
    on_key("mod+n", move |_| {
        if ready() {
            add(s)
        }
    });
    on_key_with(
        "mod+z",
        KeyOptions {
            when: When::NotEditing,
            ..Default::default()
        },
        move |_| {
            if ready() {
                s.undo()
            }
        },
    );
}

pub(super) fn trigger(s: State) -> View {
    control("命令面板", move || s.palette.set(true))
        .disabled(move || !available(s))
        .flex_row()
        .items_center()
        .h(px(34.))
        .w(|| px((window().width.0 * 0.187).clamp(143., 255.)))
        .px(px(9.))
        .gap(px(7.))
        .bg(style::canvas())
        .border_1()
        .border_color(border())
        .hover(|h| h.bg(inset()))
        .child(icon(SEARCH_ICON, 15., muted()))
        .child(secondary("搜索命令").flex_1().truncate())
        .child(
            view()
                .rounded(px(5.))
                .px(px(5.))
                .py(px(2.))
                .bg(surface())
                .border_1()
                .border_color(border())
                .child(secondary(key_label("mod+k")).text_size(px(11.))),
        )
}

struct Choice {
    item: CommandItem,
    run: Box<dyn Fn()>,
}

fn choices(s: State) -> Vec<Choice> {
    let mut list = vec![];
    let mut push = |section: &'static str,
                    title: &'static str,
                    words: &'static str,
                    keys: &'static str,
                    run: Box<dyn Fn()>| {
        let mut item = CommandItem::new(title, title)
            .group(section)
            .keywords(words.split_whitespace());
        if !keys.is_empty() {
            item = item.shortcut(keys);
        }
        list.push(Choice { item, run });
    };
    let context = "当前操作";
    let page = s.page.get_untracked();
    let configured = s.config().is_some_and(|c| c.has_profile());
    if s.can_undo() {
        push(
            context,
            if s.feedback.can_restore_logs.get() {
                "撤销清空日志"
            } else {
                "撤销删除"
            },
            "undo 恢复",
            "mod+z",
            Box::new(move || s.undo()),
        );
    }
    if can_find(s) {
        let title = match page {
            Page::Proxies => "搜索全部节点",
            Page::Overrides => "查找覆写",
            Page::Logs => "筛选日志",
            Page::Providers => "查找外部资源",
            Page::Rules => "筛选规则",
            _ => "筛选连接",
        };
        push(
            context,
            title,
            "search find 搜索 筛选",
            "mod+f",
            Box::new(move || find(s)),
        );
    }
    if s.running() && matches!(page, Page::Logs | Page::Connections) {
        let paused = s.paused.get_untracked();
        push(
            context,
            if paused {
                "继续实时更新"
            } else {
                "暂停实时更新"
            },
            "pause resume",
            "",
            Box::new(move || s.paused.set(!paused)),
        );
    }
    if (page == Page::Proxies && configured)
        || (s.running() && matches!(page, Page::Rules | Page::Providers))
    {
        push(
            context,
            "刷新当前列表",
            "refresh 重新加载",
            "",
            Box::new(move || s.send(Action::Refresh)),
        );
    }
    if configured {
        if s.running() {
            push(
                context,
                "停止内核",
                "stop 断开",
                "",
                Box::new(move || {
                    if s.running() {
                        s.start_stop()
                    }
                }),
            );
        } else {
            push(
                context,
                "启动内核",
                "start 连接",
                "",
                Box::new(move || {
                    if !s.running() {
                        s.start_stop()
                    }
                }),
            );
        }
        push(
            context,
            "检查配置",
            "check 校验 排查",
            "",
            Box::new(move || s.send(Action::Check)),
        );
        push(
            context,
            "查看运行配置",
            "runtime YAML",
            "",
            Box::new(move || s.send(Action::Read(Document::Runtime))),
        );
    }
    if let Some(config) = s.config()
        && config
            .item(Kind::Profile, config.current())
            .is_ok_and(library::updatable)
        && !s.feedback.updating(Kind::Profile, config.current())
    {
        let id = config.current().to_owned();
        push(
            context,
            "更新当前订阅",
            "update refresh 拉取",
            "",
            Box::new(move || s.send(Action::RefreshItem(Kind::Profile, id.clone()))),
        );
    }
    if s.running() && !s.feedback.has(|v| matches!(v, feedback::Intent::Mode(_))) {
        for (mode, title) in [
            ("rule", "切换到规则模式"),
            ("global", "切换到全局模式"),
            ("direct", "切换到直连模式"),
        ] {
            if !s.mode_is(mode) {
                push(
                    "代理模式",
                    title,
                    mode,
                    "",
                    Box::new(move || s.set_mode(mode)),
                );
            }
        }
    }
    let create = "添加与管理";
    let override_page = page == Page::Overrides;
    push(
        create,
        "添加订阅",
        "add profile 导入 YAML",
        if override_page { "" } else { "mod+n" },
        Box::new(move || s.add(Kind::Profile)),
    );
    push(
        create,
        "新建聚合",
        "aggregate 多订阅 合并",
        "",
        Box::new(move || s.panel.set(Some(Panel::Aggregate(None)))),
    );
    push(
        create,
        "添加覆写",
        "override JavaScript",
        if override_page { "mod+n" } else { "" },
        Box::new(move || s.add(Kind::Override)),
    );
    push(
        create,
        "添加 WireGuard",
        "wg 二维码",
        "",
        Box::new(move || s.wg()),
    );
    push(
        create,
        "新建定时筛选代理组",
        "filter dynamic group 定时筛选 动态筛选 代理组 送中",
        "",
        Box::new(move || s.panel.set(Some(Panel::FilterGroupEditor(None)))),
    );
    push(
        create,
        "管理自定义服务探测",
        "custom service probe 自定义服务 服务状态 探测",
        "",
        Box::new(move || {
            s.services_tab.set(2);
            s.panel.set(Some(Panel::Services));
        }),
    );
    push(
        create,
        "导出备份",
        "backup 保存",
        "",
        Box::new(move || library::backup(s)),
    );
    for (destination, keywords) in PAGES {
        push(
            "前往",
            destination.title(),
            keywords,
            "",
            Box::new(move || s.goto(destination)),
        );
    }
    s.themes.current(|theme| {
        for (index, (id, page)) in theme.pages.iter().enumerate() {
            list.push(Choice {
                item: CommandItem::new(format!("custom:{id}"), page.title.clone())
                    .group("主题页面")
                    .keywords([id.clone(), theme.name.clone()]),
                run: Box::new(move || s.goto(Page::Custom(index as u8))),
            });
        }
    });
    list
}

pub(super) fn palette(s: State) -> impl IntoElement {
    let commands = choices(s);
    let items = commands.iter().map(|v| v.item.clone()).collect::<Vec<_>>();
    let close = move || s.palette.set(false);
    let list = command()
        .items(items)
        .auto_focus(true)
        .accessibility_label("可用命令")
        .search_accessibility_label("搜索命令")
        .placeholder("输入操作或页面名称，例如「添加订阅」")
        .search_prefix(icon(SEARCH_ICON, 18., accent()))
        .search_suffix(icon_button("关闭命令面板", CLOSE_ICON, muted(), close))
        .search_bar_class("flex-row gap-2 items-center px-2 h-[46px]")
        .search_class("flex-1 h-[34px] text-[15px]")
        .item_class(|| {
            let bg = resolved(tint()).to_hex();
            let edge = resolved(selected_edge()).to_hex();
            Some(SharedString::from(format!(
                "h-[38px] rounded-lg px-3 focus:bg-[{bg}] focus:border-[{edge}] border border-transparent transition-colors duration-100 ease-out"
            )))
        })
        .group_class("px-3 py-2 text-[12px]")
        .separator(false)
        .list_class("flex-1")
        .render_group(|e: &nsh_base::CommandGroup| {
            row().child(secondary(e.heading.clone()).font_weight(FontWeight::MEDIUM))
                .child(view().flex_1().h(px(1.)).bg(border()))
        })
        .render_item(|e: &CommandEntry| {
            let mut line = row().h(px(36.)).child(label(e.label.clone()).flex_1().truncate());
            if let Some(keys) = &e.shortcut_label {
                line = line.child(secondary(keys.clone()));
            }
            line
        })
        .empty(empty("没有匹配的命令", "换个关键词，或按 Esc 清空搜索。"))
        .footer(row().border_t_1().border_color(border()).pt_2().px_2()
            .child(secondary("↑ ↓  选择")).child(secondary("Enter  执行"))
            .child(spacer()).child(secondary("Esc  清空或关闭")))
        .on_select(move |id: &SharedString| {
            if let Some(choice) = commands.iter().find(|v| &v.item.id == id) {
                close();
                (choice.run)();
            }
        })
        .on_cancel(close)
        .flex_1()
        .text_color(ink());
    dialog()
        .animation(transitions::modal())
        .label("命令面板")
        .on_cancel(close)
        .child(
            view()
                .size_full()
                .bg(scrim())
                .items_center()
                .pt(move || px((window().height.0 * 0.13).min(128.)))
                .child(
                    view()
                        .absolute()
                        .top(px(0.))
                        .left(px(0.))
                        .size_full()
                        .on_press(close),
                )
                .child(
                    transitions::dialog_card()
                        .w(px(530.))
                        .h(move || px((window().height.0 * 0.73).min(510.)))
                        .px(px(9.))
                        .py(px(8.))
                        .child(list),
                ),
        )
}
