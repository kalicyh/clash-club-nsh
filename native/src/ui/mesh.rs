use super::*;
use crate::config::mesh::{self as config, Field, Target};
use crate::engine::{
    mesh::{Peer, Request},
    tools::Tool,
};
use settings::list::{self, Badge};
use std::sync::Arc;

fn action(request: Request) -> Action {
    Action::Tool(Tool::Mesh(request))
}

fn peer_row(s: State, peer: &Peer) -> View {
    let ping = peer.target.clone();
    let target = peer.target.clone();
    let name = if peer.name.is_empty() {
        peer.addr().to_string()
    } else {
        peer.name.clone()
    };
    let status = if peer.selected {
        "当前出口"
    } else if peer.online {
        "在线"
    } else {
        "未确认在线"
    };
    let mut line = row().flex_wrap().child(
        view()
            .flex_1()
            .min_w(px(100.))
            .child(label(name.clone()).truncate())
            .child(secondary(format!("{} · {status}", peer.addr()))),
    );
    line = line.child(button("探测延迟", move || {
        s.send(action(Request::Ping(ping.clone())))
    }));
    if peer.exit && !peer.selected {
        let addr = peer.addr();
        let check = if peer.online {
            ""
        } else {
            "将先探测设备，无法连通时保留当前出口。"
        };
        line = line.child(button("设为出口", move || {
            s.confirm_action(
                "切换组网出口",
                format!(
                    "将当前 Tailscale 网络的出口切换到 {name}（{addr}）。{check}请只使用可信设备。"
                ),
                "切换出口",
                action(Request::SetExit(Some(target.clone()))),
            )
        }));
    }
    line
}

fn login_actions(s: State, status: &crate::engine::mesh::Status, mut actions: View) -> View {
    match status.state.as_str() {
        "needsLogin" if status.login == "ready" => actions
            .child(primary_button("在浏览器中登录", move || {
                s.send(action(Request::OpenLogin))
            }))
            .child(button("复制登录链接", move || {
                s.send(action(Request::CopyLogin))
            })),
        "needsLogin" if matches!(status.login.as_str(), "idle" | "failed") => {
            actions.child(button("请求登录链接", move || {
                s.send(action(Request::Login))
            }))
        }
        "running" | "needsApproval" => {
            if status.has_exit {
                actions = actions.child(button("清除出口", move || {
                    s.confirm_action(
                        "清除组网出口",
                        "当前 Tailscale 网络将停止使用出口设备。",
                        "清除出口",
                        action(Request::SetExit(None)),
                    )
                }));
            }
            actions
        }
        _ => actions,
    }
}

fn devices(s: State, expanded: Signal<bool>, offset: Signal<usize>, enabled: bool) -> View {
    if !s.running() {
        return view().child(secondary("启动内核后可查看设备和登录状态。"));
    }
    let status = s.mesh.get();
    let actions = row().flex_wrap().child(button("刷新组网状态", move || {
        s.send(action(Request::Refresh))
    }));
    let mut body = view().gap_2().child(secondary(status.description()));
    if !enabled {
        return body.child(actions);
    }
    if let Some(own) = &status.own {
        body = body.child(
            label(format!(
                "{} · 本机 {} · {}",
                status.name,
                own.name,
                own.addr()
            ))
            .truncate(),
        );
    }
    body = body.child(login_actions(s, &status, actions));
    if status.state != "running" {
        return body;
    }
    if !status.skipped_routes.is_empty() {
        let mut skipped = view()
            .rounded(px(10.))
            .bg(inset())
            .p(px(10.))
            .gap_1()
            .child(
                label(format!(
                    "已跳过 {} 条与本地局域网重叠的子网路由",
                    status.skipped_routes.len()
                ))
                .text_color(accent()),
            )
            .child(secondary(
                "这些网段已自动交由常规规则直连，请勿为它们配置手动 TAILSCALE 规则，否则同网段访问会被拒绝。",
            ));
        for item in status.skipped_routes.iter() {
            let via = if item.peer_name.is_empty() {
                item.route.clone()
            } else {
                format!("{}（{}）", item.route, item.peer_name)
            };
            skipped =
                skipped.child(secondary(format!("{via} ↔ 本机 {}", item.local_link)).truncate());
        }
        body = body.child(skipped);
    }
    let count = status.peers.len();
    body = body.child(disclosure(
        format!("组网设备（{}）", status.count),
        move || expanded.get(),
        move || expanded.update(|v| *v = !*v),
    ));
    if !expanded.get() {
        return body;
    }
    const PAGE: usize = 10;
    let start = offset.get().min(count.saturating_sub(1) / PAGE * PAGE);
    let end = (start + PAGE).min(count);
    if count < status.count {
        body = body.child(secondary(format!("仅列出前 {count} 个地址可用的设备")));
    }
    for peer in &status.peers[start..end] {
        body = body.child(peer_row(s, peer));
    }
    if count > PAGE {
        let previous = button("上一页", move || offset.set(start.saturating_sub(PAGE)))
            .disabled(move || start == 0);
        let next = button("下一页", move || offset.set(end)).disabled(move || end >= count);
        body = body.child(
            row()
                .child(previous)
                .child(secondary(format!("{}–{} / {count}", start + 1, end)))
                .child(next),
        );
    }
    body
}

fn flag(s: State, key: &str) -> bool {
    s.config()
        .is_some_and(|c| c.control["mesh"]["tailscale"][key] == true)
}

fn enabled(s: State) -> bool {
    flag(s, "enable")
}

pub(super) fn dialer_missing(s: State) -> bool {
    s.status
        .with(|st| st.as_ref().is_some_and(|v| v.mesh_dialer_missing))
}

pub(super) fn status(s: State) -> View {
    let expanded = signal(false);
    let offset = signal(0usize);
    scrolled(stack().child(card().child(dynamic_view(move || {
        devices(s, expanded, offset, enabled(s))
    }))))
}

fn switch(s: State, key: &'static str, title: &'static str) -> View {
    list::switch(title, move || flag(s, key), move || {
        let on = !flag(s, key);
        let action = Action::Change(Change::Set(json!({"mesh":{"tailscale":{key:on}}})));
        match key {
            "enable" if on => s.confirm_action(
                "启用 Tailscale",
                "内核将联系组网控制服务器，登录后可改变设备间的路由和名称解析。请先核对本机组网设置。",
                "启用 Tailscale",
                action,
            ),
            "enable" => s.confirm_destructive(
                "停用 Tailscale",
                "停止组网并中断组网连接，保留本机登录状态。如需移除设备，请先退出登录。",
                "停用 Tailscale",
                action,
            ),
            "ephemeral" if enabled(s) && s.running() => s.confirm_destructive(
                "更改 Tailscale 设备类型",
                "更改设备类型将中断当前组网连接，可能需要重新登录。",
                "应用设置",
                action,
            ),
            _ if enabled(s) && s.running() => s.confirm_action(
                "更改 Tailscale 路由设置",
                "更改路由时，当前组网连接可能会短暂中断。",
                "应用设置",
                action,
            ),
            _ => s.send(action),
        }
    }).disabled(move || s.busy.get())
}

fn link(
    title: &'static str,
    value: impl Fn() -> String + 'static,
    open: impl Fn() + 'static,
) -> View {
    let detail = row()
        .max_w(relative(0.70))
        .child(label(value).text_color(muted()).truncate())
        .child(list::chevron());
    list::action(title, open).child(list::item(title, "", detail))
}

fn group(title: &'static str, first: View, second: View) -> View {
    list::group(title, list::rows([first, second]))
}

pub(super) trait MeshFieldUi {
    fn title(self) -> &'static str;
    fn input(self, ts: &Value) -> String;
    fn value(self, s: State) -> String;
    fn row(self, s: State) -> View;
}

impl MeshFieldUi for Field {
    fn title(self) -> &'static str {
        match self {
            Self::ControlUrl => "控制服务器",
            Self::Hostname => "设备名称",
            Self::AuthKey => "认证密钥",
            Self::Proxy => "前置代理",
            Self::Tcp => "TCP 端口",
            Self::Udp => "UDP 端口",
        }
    }

    fn input(self, ts: &Value) -> String {
        match self {
            Self::Tcp | Self::Udp => array(&ts["inbound"], self.key())
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            _ => string(ts, self.key()).to_owned(),
        }
    }

    fn value(self, s: State) -> String {
        let c = s.config().unwrap();
        let ts = &c.control["mesh"]["tailscale"];
        match self {
            Self::AuthKey if !string(ts, self.key()).is_empty() => "••••••••".into(),
            Self::Tcp | Self::Udp if array(&ts["inbound"], self.key()).is_empty() => {
                "未开放".into()
            }
            Self::Tcp | Self::Udp => self.input(ts),
            Self::Proxy => {
                let proxy = config::dialer(&c);
                if dialer_missing(s) {
                    format!("{proxy}（已失效，暂用直连）")
                } else if proxy.is_empty() {
                    "直连".into()
                } else {
                    proxy.into()
                }
            }
            _ if !string(ts, self.key()).is_empty() => self.input(ts),
            Self::Hostname => s.mesh.with(|st| {
                st.own
                    .as_ref()
                    .map(|p| p.name.clone())
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| "使用系统设备名".into())
            }),
            Self::ControlUrl => "Tailscale 官方".into(),
            Self::AuthKey => "使用浏览器登录".into(),
        }
    }

    fn row(self, s: State) -> View {
        link(
            self.title(),
            move || self.value(s),
            move || {
                if self == Self::Proxy {
                    s.send(Action::MeshTargets);
                    return;
                }
                if let Some(st) = s.status.get_untracked() {
                    s.close();
                    if self != Self::AuthKey {
                        s.draft
                            .set(self.input(&st.config.control["mesh"]["tailscale"]));
                    }
                    s.panel.set(Some(Panel::MeshField(st.revision, self)));
                }
            },
        )
        .disabled(move || s.busy.get() || (self == Self::Proxy && !s.has_profile()))
    }
}

pub(super) fn settings(s: State) -> View {
    let connection = list::panel()
        .child(list::entry(
            Badge::Blue.icon(Page::Tailscale.path()),
            list::item("启用 Tailscale", "", switch(s, "enable", "启用 Tailscale")),
        ))
        .child(when(
            move || enabled(s) && s.running(),
            move || {
                view().child(list::separator()).child(link(
                    "状态",
                    move || s.mesh.with(|v| v.summary()),
                    move || s.follow_card(Page::TailscaleStatus),
                ))
            },
        ))
        .child(when(
            move || enabled(s) && !s.running(),
            move || secondary("启动内核后可查看设备和登录状态。").pb(px(10.)),
        ));
    let proxy = view().gap(px(6.)).child(list::panel().child(Field::Proxy.row(s)))
        .child(list::note(move || {
            let c = s.config().unwrap();
            match c.item(Kind::Profile, c.current()) {
                Ok(item) => format!("仅代理控制连接和 DERP 中继。UDP 直连和端口映射由本机发起。当前订阅「{}」的选择单独保存。",string(item,"name")),
                Err(_) => "选择订阅后可设置 Tailscale 的前置代理。".into()
            }
        }));
    let option = |title, key| list::item(title, "", switch(s, key, title));
    scrolled(stack().gap(px(12.))
        .child(view().gap(px(6.)).child(connection)
            .child(when(move || !s.tun(), || list::note("未开启虚拟网卡时，只有使用代理的应用能访问此网络。"))))
        .child(proxy)
        .child(group("本机", Field::Hostname.row(s), option("临时设备", "ephemeral")))
        .child(group("路由", option("接受子网路由", "accept-routes"),
            option("使用出口节点时允许访问局域网", "exit-node-allow-lan-access")))
        .child(group("入站转发", Field::Tcp.row(s), Field::Udp.row(s)))
        .child(group("登录", Field::ControlUrl.row(s), Field::AuthKey.row(s)))
        .child(when(move || enabled(s) && s.running() && s.mesh.with(|st| matches!(st.state.as_str(), "running" | "needsApproval")),
            move || destructive("退出登录", move || {
                let has_key = s.config().is_some_and(|c| !string(&c.control["mesh"]["tailscale"], "auth-key").is_empty());
                s.confirm_destructive("退出 Tailscale 登录", if has_key {
                    "此设备将退出当前网络并中断组网连接。已保存的认证密钥会保留，如需停止自动登录，请在登录设置中清除密钥。"
                } else { "此设备将退出当前网络并中断组网连接，重新接入需再次登录。" }, "退出登录", action(Request::Logout))
            }))))
}

pub(super) fn editor(s: State, revision: u64, field: Field) -> View {
    let secure = field == Field::AuthKey;
    let has_key = secure
        && s.config()
            .is_some_and(|c| !string(&c.control["mesh"]["tailscale"], field.key()).is_empty());
    let hint = match field {
        Field::AuthKey if has_key => "输入新密钥替换已保存的密钥",
        Field::AuthKey => "留空使用浏览器登录",
        Field::ControlUrl => "留空使用 Tailscale 官方服务器",
        Field::Hostname => "留空使用系统设备名",
        Field::Tcp | Field::Udp => "多个端口用逗号分隔，留空关闭转发",
        Field::Proxy => unreachable!(),
    };
    let save_label = match field {
        Field::AuthKey => "保存密钥",
        Field::ControlUrl => "保存服务器",
        Field::Hostname => "保存设备名",
        Field::Tcp => "保存 TCP 端口",
        Field::Udp => "保存 UDP 端口",
        Field::Proxy => unreachable!(),
    };
    let save = forms::submit(s, save_label, move || {
        let value = s.draft.get_untracked();
        if has_key && value.trim().is_empty() {
            s.error("请输入新密钥，或选择清除密钥。".into());
            return;
        }
        s.change(Change::Tailscale(revision, field, value));
    });
    let mut body = view()
        .gap_3()
        .child(text_field(field.title(), hint, s.draft, secure, true));
    if matches!(field, Field::Tcp | Field::Udp) {
        body = body.child(secondary("组网内有访问权限的设备可通过这些端口连接本机回环地址上的同端口服务。仅填写希望共享的端口。"));
    }
    if secure {
        body = body.child(secondary("密钥保存在本机内核配置中，不随备份同步。"));
        if has_key {
            body = body.child(row().child(destructive("清除密钥", move || {
                s.change(Change::Tailscale(revision, field, String::new()))
            })));
        }
    }
    let footer_hint = if enabled(s) && s.running() {
        "保存后组网连接可能中断，部分更改需重新登录"
    } else {
        ""
    };
    forms::framed_dialog(
        s,
        field.title(),
        move || {
            if s.saving() {
                "正在保存…".to_owned()
            } else {
                footer_hint.to_owned()
            }
        },
        save,
        body,
    )
}

pub(super) fn picker(s: State, revision: u64, targets: Arc<[Target]>) -> View {
    let current = config::dialer(&s.config().unwrap()).to_owned();
    let chosen = signal(current.clone());
    let filter = signal(String::new());
    let data = stored(targets);
    let rows = computed(move || {
        let q = filter.get().trim().to_lowercase();
        data.get()
            .iter()
            .enumerate()
            .filter_map(|(i, target)| {
                (q.is_empty()
                    || target.name.to_lowercase().contains(&q)
                    || target.kind.to_lowercase().contains(&q))
                .then_some(i)
            })
            .collect::<Vec<_>>()
    });
    let save = forms::submit(s, "应用前置代理", move || {
        let name = chosen.get_untracked();
        if name == current {
            s.close();
        } else {
            s.change(Change::Tailscale(revision, Field::Proxy, name));
        }
    });
    let options = list(
        move || rows.with(Vec::len),
        move |at| {
            let pos = move || rows.with(|v| v.get(at.index()).copied());
            let name = move || {
                pos()
                    .map(|i| data.get()[i].name.clone())
                    .unwrap_or_default()
            };
            let selected = move || chosen.with(|value| *value == name());
            control("选择前置代理", move || {
                if let Some(i) = pos() {
                    chosen.set(data.get()[i].name.clone())
                }
            })
            .label(move || format!("选择前置代理 {}", name()))
            .accessibility_state(move || selected_state(selected()))
            .flex_row()
            .items_center()
            .gap_2()
            .min_h(px(42.))
            .px(px(8.))
            .bg(move || if selected() { tint() } else { surface() })
            .hover(|v| v.bg(hover()))
            .child(label(name).flex_1().truncate())
            .child(
                secondary(move || {
                    let Some(i) = pos() else { return String::new() };
                    let data = data.get();
                    let target = &data[i];
                    format!(
                        "{} · {}",
                        if target.group { "代理组" } else { "节点" },
                        target.kind
                    )
                })
                .truncate()
                .max_w(relative(0.4)),
            )
            .child(label(move || if selected() { "✓" } else { "" }).text_color(accent()))
        },
    )
    .fade_edges()
    .estimated_item_size(px(42.))
    .flex_1()
    .empty(empty("没有可选的代理", "请检查当前订阅或清除筛选。"));
    let mut body = view()
        .flex_1()
        .gap_2()
        .child(text_field(
            "搜索前置代理",
            "搜索代理组或节点",
            filter,
            false,
            true,
        ))
        .child(
            row()
                .child(chip(
                    "直连",
                    move || chosen.with(String::is_empty),
                    move || chosen.set(String::new()),
                ))
                .child(secondary(move || chosen.get()).flex_1().truncate()),
        )
        .child(options);
    if enabled(s) && s.running() {
        body = body.child(secondary("切换前置代理时，组网连接可能会短暂中断。"));
    }
    forms::content(s, "前置代理", save, body)
}
