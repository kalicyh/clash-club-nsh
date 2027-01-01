//! Small read-only views. Theme scripts never receive the underlying values.
use super::*;
use crate::{config::core, themes::Preview};

const ARROW: &str = "M3 12h17m-6-6 6 6-6 6";

fn tag(text: impl Into<String>, color: AdaptiveColor) -> View {
    view()
        .min_w(px(0.))
        .px(px(6.))
        .py(px(2.))
        .rounded(px(5.))
        .bg(inset())
        .child(
            label(text.into())
                .text_size(px(11.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .truncate(),
        )
}

fn status(on: bool) -> View {
    let color = if on { good() } else { muted() };
    row()
        .gap(px(5.))
        .child(dot(color))
        .child(secondary(if on { "已开启" } else { "已关闭" }).text_color(color))
}

fn rules(s: State) -> View {
    let rows = s.status.with(|st| {
        st.as_ref()
            .map(|v| v.rule_preview.clone())
            .unwrap_or_default()
    });
    if rows.is_empty() {
        return view()
            .gap(px(7.))
            .child(
                row()
                    .gap(px(7.))
                    .child(tag("匹配条件", accent()))
                    .child(icon(ARROW, 14., muted()))
                    .child(tag("目标策略", ink())),
            )
            .child(secondary(if s.running() {
                "暂无可预览的规则"
            } else {
                "启动后显示配置规则"
            }));
    }
    view().gap(px(4.)).children(rows.iter().map(|rule| {
        let color = match rule.proxy.as_str() {
            "DIRECT" => good(),
            "REJECT" | "REJECT-DROP" => danger(),
            _ => accent(),
        };
        let payload = if rule.kind == "MATCH" {
            "其余请求"
        } else {
            &rule.payload
        };
        row()
            .gap(px(5.))
            .child(tag(&rule.kind, muted()).max_w(relative(0.46)))
            .child(secondary(payload.to_owned()).flex_1().truncate())
            .child(icon(ARROW, 13., muted()))
            .child(
                label(rule.proxy.clone())
                    .text_size(px(12.))
                    .text_color(color)
                    .font_weight(FontWeight::SEMIBOLD)
                    .max_w(relative(0.30))
                    .truncate(),
            )
    }))
}

fn navigation(s: State) -> View {
    let order = s.themes.order();
    let count = order.len();
    view()
        .gap(px(9.))
        .child(
            row()
                .gap(px(4.))
                .children(order.iter().take(7).filter_map(|key| {
                    let (path, _) = frame::top_link(s, key)?;
                    let selected = s.themes.resolve(key) == Some(s.page.get());
                    Some(
                        view()
                            .min_w(px(0.))
                            .flex_1()
                            .h(px(29.))
                            .items_center()
                            .justify_center()
                            .rounded(px(8.))
                            .bg(if selected { primary() } else { inset() })
                            .child(icon(
                                path,
                                15.,
                                if selected { on_primary() } else { muted() },
                            )),
                    )
                })),
        )
        .child(secondary(format!("顶部栏 · {count} 个入口")))
}

fn overrides(c: &Catalog) -> View {
    let items = c.items(Kind::Override);
    let global = items.iter().filter(|v| v["global"] == true).count();
    let local = c
        .item(Kind::Profile, c.current())
        .map_or(0, |p| array(p, "override").len());
    view().gap(px(5.)).children(
        [("全局覆写", global), ("当前订阅", local)]
            .into_iter()
            .enumerate()
            .map(|(i, (title, count))| {
                row()
                    .ml(px(12. * i as f32))
                    .mr(px(12. * (1 - i) as f32))
                    .px(px(9.))
                    .h(px(26.))
                    .rounded(px(7.))
                    .bg(if i == 0 { inset() } else { tint() })
                    .child(icon(
                        Page::Providers.path(),
                        14.,
                        if i == 0 { muted() } else { accent() },
                    ))
                    .child(secondary(title))
                    .child(spacer())
                    .child(label(format!("{count} 份文件")))
            }),
    )
}

fn dns(s: State, c: &Catalog) -> View {
    let guarded = s
        .status
        .with(|v| v.as_ref().is_some_and(|st| st.dns_guarded));
    let own = c.app["controlDns"] == true && !guarded;
    let dns = &c.control["dns"];
    let source = if own { "内核 DNS" } else { "订阅 DNS" };
    let detail = if guarded {
        "已保护订阅解析策略".to_string()
    } else if !own {
        "沿用订阅的解析策略".to_string()
    } else if dns["enable"] != true {
        "DNS 服务已关闭".to_string()
    } else {
        format!(
            "{} · {} 个上游",
            string(dns, "enhanced-mode"),
            array(dns, "nameserver").len()
        )
    };
    view()
        .gap(px(9.))
        .child(
            row()
                .gap(px(7.))
                .child(tag("域名", muted()))
                .child(icon(ARROW, 14., muted()))
                .child(tag(source, accent()))
                .child(icon(ARROW, 14., muted()))
                .child(tag("IP", good())),
        )
        .child(secondary(detail).truncate())
}

fn sniffer(c: &Catalog) -> View {
    let info = &c.control["sniffer"];
    if c.app["controlSniff"] != true {
        return view()
            .gap(px(8.))
            .child(heading("沿用订阅"))
            .child(secondary("由订阅配置决定嗅探协议"));
    }
    let protocols = info["sniff"]
        .as_object()
        .into_iter()
        .flat_map(|items| items.keys());
    view()
        .gap(px(9.))
        .child(
            row()
                .gap(px(6.))
                .children(protocols.take(4).map(|p| tag(p, accent()))),
        )
        .child(
            row()
                .child(status(info["enable"] == true))
                .child(divider())
                .child(secondary(format!(
                    "跳过 {} 个域名",
                    array(info, "skip-domain").len()
                ))),
        )
}

pub(super) fn preview(s: State, kind: Preview) -> View {
    dynamic_view(move || {
        let Some(c) = s.config() else { return view() };
        match kind {
            Preview::Rules => rules(s),
            Preview::Navigation => navigation(s),
            Preview::Portrait => portrait::preview(&s.portrait.get()),
            Preview::Overrides => overrides(&c),
            Preview::Dns => dns(s, &c),
            Preview::Sniffer => sniffer(&c),
            Preview::Mitm => {
                let enabled = crate::config::mitm::enabled(&c.control);
                let host_count = crate::config::mitm::hostnames(&c.control).len();
                let modules = crate::config::mitm::modules(&c.control);
                let active_modules = modules
                    .iter()
                    .filter(|m| m["enabled"].as_bool().unwrap_or(true))
                    .count();
                let ca = s.mitm_ca.get();
                let allow_untrusted = crate::config::mitm::decrypt_untrusted(&c.control);
                let ca_label = if ca.problem.is_some() {
                    "CA 异常"
                } else if !ca.exists {
                    "未创建 CA"
                } else if ca.trusted {
                    "CA 已信任"
                } else if allow_untrusted {
                    "未信任也解密"
                } else {
                    "CA 未信任"
                };
                let mut tags = row()
                    .gap(px(6.))
                    .child(tag(format!("{active_modules} 模块"), accent()))
                    .child(tag(format!("{host_count} 主机名"), muted()));
                if crate::config::mitm::h2(&c.control) {
                    tags = tags.child(tag("H2", good()));
                }
                view()
                    .gap(px(9.))
                    .child(
                        row()
                            .child(status(enabled))
                            .child(divider())
                            .child(secondary(ca_label).truncate()),
                    )
                    .child(tags)
            }
            Preview::Tailscale => {
                let ts = &c.control["mesh"]["tailscale"];
                let proxy = match crate::config::mesh::dialer(&c) {
                    "" => "直连",
                    _ if mesh::dialer_missing(s) => "暂用直连",
                    name => name,
                };
                view()
                    .gap(px(9.))
                    .child(
                        row()
                            .child(status(ts["enable"] == true))
                            .child(divider())
                            .child(secondary(if ts["ephemeral"] == true {
                                "临时设备"
                            } else {
                                "持久设备"
                            })),
                    )
                    .child(
                        row()
                            .gap(px(6.))
                            .child(secondary("前置代理"))
                            .child(icon(ARROW, 14., muted()))
                            .child(tag(proxy, accent())),
                    )
            }
            Preview::Proxy => {
                let mode = if c.app["sysProxy"]["mode"] == "auto" {
                    "PAC"
                } else {
                    "手动代理"
                };
                let port = s
                    .mixed_port()
                    .map_or_else(|| "混合端口关闭".to_owned(), |p| format!("127.0.0.1:{p}"));
                view()
                    .gap(px(9.))
                    .child(
                        row()
                            .child(status(s.system_proxy()))
                            .child(divider())
                            .child(secondary(mode)),
                    )
                    .child(
                        row()
                            .gap(px(6.))
                            .child(icon("M3 4h18v12H3zM12 16v4M8 20h8", 16., muted()))
                            .child(icon(ARROW, 14., muted()))
                            .child(tag(port, accent())),
                    )
            }
            Preview::Tun => {
                let tun = &c.control["tun"];
                view()
                    .gap(px(9.))
                    .child(
                        row()
                            .child(status(s.tun()))
                            .child(divider())
                            .child(secondary(if tun["auto-route"] == true {
                                "自动路由"
                            } else {
                                "手动路由"
                            })),
                    )
                    .child(
                        row()
                            .gap(px(6.))
                            .child(tag(
                                tun["congestion-controller"].as_str().unwrap_or("跟随配置"),
                                accent(),
                            ))
                            .child(tag(
                                format!(
                                    "MTU {}",
                                    tun["mtu"]
                                        .as_u64()
                                        .map_or_else(|| "自动".into(), |n| n.to_string())
                                ),
                                muted(),
                            )),
                    )
            }
            Preview::Core => {
                let version = s
                    .status
                    .with(|v| v.as_ref().and_then(|st| st.version.clone()));
                view()
                    .gap(px(6.))
                    .child(
                        row()
                            .gap(px(8.))
                            .child(dot(if s.running() { good() } else { muted() }))
                            .child(heading(core::LABEL).text_size(px(19.)))
                            .child(secondary(if s.listening() {
                                "运行中"
                            } else if s.running() {
                                "就绪"
                            } else {
                                "已停止"
                            })),
                    )
                    .child(
                        secondary(version.unwrap_or_else(|| "内核版本与端口设置".into()))
                            .truncate(),
                    )
            }
        }
    })
    .min_w(px(0.))
    .min_h(px(62.))
    .justify_center()
}
