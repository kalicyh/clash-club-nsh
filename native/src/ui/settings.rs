pub(super) mod list;

use super::*;
use crate::config::wireguard::list as csv;
use crate::themes::SettingsItem;
use crate::{APP_NAME, DISPLAY_VERSION};
use list::Badge;

fn flag(s: State, title: &'static str, detail: &'static str, key: &'static str, app: bool) -> View {
    let get = move || {
        s.config().is_some_and(|c| {
            if app {
                c.app[key] == true
            } else {
                c.control[key] == true
            }
        })
    };
    list::item(
        title,
        detail,
        list::switch(title, get, move || {
            let patch = json!({key:!get()});
            s.change(if app {
                Change::Settings(patch)
            } else {
                Change::Set(patch)
            })
        }),
    )
}

fn nested(
    s: State,
    group: &'static str,
    key: &'static str,
    title: &'static str,
    detail: &'static str,
) -> View {
    let get = move || s.config().is_some_and(|c| c.control[group][key] == true);
    list::item(
        title,
        detail,
        list::switch(title, get, move || {
            s.change(Change::Set(json!({group:{key:!get()}})))
        }),
    )
}

fn core_picker<const N: usize>(
    s: State,
    key: &'static str,
    choices: [(&'static str, &'static str); N],
) -> View {
    list::picker(
        choices,
        move |id| s.config().is_some_and(|c| c.control[key] == id),
        move |id| s.change(Change::Set(json!({key:id}))),
        || false,
    )
}

fn edit_control(s: State) -> View {
    row()
        .flex_wrap()
        .child(button("编辑内核 YAML", move || {
            s.send(Action::Read(Document::Control))
        }))
        .child(button("查看运行配置", move || {
            s.send(Action::Read(Document::Runtime))
        }))
        .child(button("检查配置", move || s.send(Action::Check)))
}

fn smart_settings(s: State) -> View {
    view().child(dynamic(move || {
        let groups = s.status.with(|st| {
            st.as_ref()
                .map(|v| v.smart_groups.clone())
                .unwrap_or_default()
        });
        if groups.is_empty() {
            return view();
        }
        let Some(id) = s.config().map(|c| c.current().to_owned()) else {
            return view();
        };
        let mut panel = list::form().child(secondary(
            "倍率越大越优先。容差内保留原节点。实际出口请查看连接。",
        ));
        for g in groups.iter() {
            let name = string(g, "name").to_owned();
            let priority = signal(string(g, "policy-priority").to_owned());
            let tolerance = signal(g["tolerance"].as_u64().unwrap_or(0).to_string());
            let profile = id.clone();
            let reset = profile.clone();
            let key = name.clone();
            let apply = move || {
                let Ok(ms) = tolerance.get_untracked().trim().parse::<u16>() else {
                    s.error("容差应在 0 到 65535 毫秒之间".into());
                    return;
                };
                let value = priority.get_untracked();
                for pair in value.split(';').map(str::trim).filter(|p| !p.is_empty()) {
                    if !pair.rsplit_once(':').is_some_and(|(pattern, n)| {
                        !pattern.trim().is_empty()
                            && n.trim()
                                .parse::<f64>()
                                .is_ok_and(|v| v.is_finite() && v > 0.)
                    }) {
                        s.error("请使用 匹配模式:正数 格式，例如 ^East$:1.5".into());
                        return;
                    }
                }
                let policy = json!({"policy-priority":value.trim(),"tolerance":ms});
                s.change(Change::Settings(
                    json!({"smartPolicies":{(profile.clone()):{(name.clone()):policy}}}),
                ))
            };
            let restore = move || {
                s.change(Change::Settings(
                    json!({"smartPolicies":{(reset.clone()):{(key.clone()):null}}}),
                ))
            };
            panel = panel
                .child(heading(string(g, "name").to_owned()))
                .child(
                    row()
                        .child(
                            field("优先权重", "正则:倍率，多个用英文分号隔开", priority, false)
                                .flex_1(),
                        )
                        .child(field("容差 (ms)", "0", tolerance, false).w(px(108.))),
                )
                .child(
                    row()
                        .child(primary_button("应用策略", apply))
                        .child(button("恢复订阅值", restore)),
                );
        }
        list::group("Smart 组", panel)
    }))
}

pub(super) fn check_report(s: State) -> View {
    view().child(when(
        move || !s.preflight.with(String::is_empty),
        move || {
            card()
                .child(heading("最近一次分项检查"))
                .child(secondary(move || s.preflight.get()))
        },
    ))
}

fn capabilities(s: State) -> View {
    let expanded = signal(false);
    dynamic_view(move || {
        let caps = s
            .status
            .with(|v| v.as_ref().map(|v| v.capabilities.clone()))
            .unwrap_or_default();
        if !caps.is_object() {
            return view();
        }
        let mut panel = view().gap_2().child(disclosure(
            "内核能力",
            move || expanded.get(),
            move || expanded.update(|v| *v = !*v),
        ));
        if expanded.get() {
            for (title, field) in [
                ("节点", "proxyTypes"),
                ("传输", "transports"),
                ("规则", "ruleTypes"),
                ("SS 插件", "ssPlugins"),
                ("拥塞控制", "congestionControllers"),
            ] {
                panel = panel.child(secondary(format!(
                    "{title} ({})    {}",
                    array(&caps, field).len(),
                    join(&caps, field)
                )));
            }
            let features = ["mitm", "ech", "systemStack"].map(|key| {
                format!(
                    "{key}  {}",
                    if caps["features"][key] == true {
                        "支持"
                    } else {
                        "不支持"
                    }
                )
            });
            panel = panel.child(secondary(features.join("    ")));
        }
        panel
    })
}

fn maintenance(s: State) -> View {
    use crate::engine::maintenance::Maintenance::*;
    let mut actions = row().flex_wrap();
    for (title, verb, danger_tone, message, operation) in [
        (
            "重置流量计数",
            "重置计数",
            false,
            "只重置当前内核的上传和下载计数。流量记录与使用画像将继续累计。",
            ResetTraffic,
        ),
        (
            "释放内存",
            "释放内存",
            false,
            "内核将尝试回收空闲内存，保留正在使用的出站会话。",
            ReleaseMemory,
        ),
        (
            "内存压力警告",
            "发送警告信号",
            false,
            "向内核报告警告级压力并回收缓冲池。信号持续约 60 秒，无法手动提前解除。",
            Pressure { critical: false },
        ),
        (
            "严重内存压力",
            "发送严重压力信号",
            true,
            "向内核报告严重压力。将回收资源并限制部分功能，连接可能中断。信号持续约 60 秒，无法手动提前解除。",
            Pressure { critical: true },
        ),
    ] {
        actions = actions.child(button(title, move || {
            let action = Action::Maintain(operation.clone());
            if danger_tone {
                s.confirm_destructive(title, message, verb, action);
            } else {
                s.confirm_action(title, message, verb, action);
            }
        }));
    }
    list::group("内核维护", list::form().child(actions))
}

fn network_tools(s: State) -> View {
    use crate::engine::maintenance::Maintenance::*;
    let servers = signal(String::new());
    let advanced = signal(false);
    list::group(
        "DNS 与网络维护",
        list::form()
            .child(
                row()
                    .flex_wrap()
                    .gap(px(8.))
                    .child(button("清除 DNS 缓存", move || {
                        s.send(Action::Maintain(ClearDns))
                    }))
                    .child(button("重置上游连接", move || {
                        s.send(Action::Maintain(ResetResolvers))
                    }))
                    .child(button("清空 Fake IP", move || {
                        s.confirm_destructive(
                            "清空 Fake IP 映射",
                            "已缓存的 Fake IP 映射将被清空，正在访问的连接可能短暂中断并需重新解析域名。",
                            "清空 Fake IP",
                            Action::Maintain(FlushFakeIp),
                        )
                    })),
            )
            .child(row().child(disclosure(
                "临时系统 DNS 与网络切换",
                move || advanced.get(),
                move || advanced.update(|v| *v = !*v),
            )))
            .child(when(
                move || advanced.get(),
                move || {
                    view()
                        .gap(px(10.))
                        .child(field(
                            "临时系统 DNS",
                            "可选，IP:端口，多个用逗号分隔",
                            servers,
                            false,
                        ))
                        .child(secondary(
                            "仅通知当前内核，留空保留现有 DNS。重启内核可恢复系统自动识别。",
                        ))
                        .child(row().flex_wrap().gap(px(8.)).children([false, true].map(
                            move |interface| {
                                let label = if interface {
                                    "切换网络并断开连接"
                                } else {
                                    "刷新网络信息"
                                };
                                button(label, move || {
                                    let action = Action::Maintain(Network {
                                        servers: servers.get_untracked(),
                                        interface,
                                    });
                                    if interface {
                                        s.confirm_destructive(
                                            label,
                                            "关闭内核全部连接、重置出站会话和 DNS 缓存，并更新网络信息。",
                                            "断开连接并切换",
                                            action,
                                        )
                                    } else {
                                        s.confirm_action(
                                            label,
                                            "刷新内核的网络接口信息、DNS 上游连接和解析缓存。",
                                            "刷新网络信息",
                                            action,
                                        )
                                    }
                                })
                            },
                        )))
                },
            )),
    )
}

fn core(s: State) -> View {
    let c = s.config().unwrap();
    let node = signal(String::new());
    let ports = [
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
    ];
    let values = ports.map(|k| signal(c.control[k].to_string()));
    let mut listeners = row().flex_wrap();
    for (key, sig) in ports.into_iter().zip(values) {
        listeners = listeners.child(field(key, "0", sig, false).flex_1().min_w(px(100.)));
    }
    scrolled(
        stack()
            .child(list::group(
                "内核与配置",
                list::form()
                    .child(cores::status(s))
                    .child(flag(s, "Smart 自动覆写", "自动转换测速和负载均衡组", "enableSmartOverride", true))
                    .child(edit_control(s))
                    .child(capabilities(s)),
            ))
            .child(check_report(s))
            .child(when(
                move || !s.diagnostics.with(Vec::is_empty),
                move || {
                    list::group(
                        "内核运行诊断",
                        list::form()
                            .child(secondary(move || {
                                s.summary.with(|summary| format!("常驻内存    {}", bytes(summary.memory)))
                            }))
                            .child(dynamic_view(move || {
                                view().gap_2().children(s.diagnostics.get().into_iter().map(secondary))
                            })),
                    )
                },
            ))
            .child(when(
                move || s.running(),
                move || {
                    list::group(
                        "节点诊断",
                        list::form().child(
                            row()
                                .flex_wrap()
                                .child(field("节点或代理组", "运行配置中的名称", node, false).flex_1().min_w(px(148.)))
                                .child(
                                    button("查看定义", move || {
                                        s.confirm_action(
                                            "查看节点定义",
                                            "将显示此节点的明文配置，可能包含密码和密钥。",
                                            "显示明文定义",
                                            Action::Profile(crate::engine::profiles::Request::Definition(
                                                node.get_untracked().trim().to_owned(),
                                            )),
                                        )
                                    })
                                    .disabled(move || node.with(|n| n.trim().is_empty())),
                                )
                                .children([false, true].map(move |services| {
                                    let label = if services { "检查服务" } else { "探测出口 IP" };
                                    let verb = if services { "开始检查服务" } else { "开始探测出口" };
                                    button(label, move || {
                                        let proxy = node.get_untracked().trim().to_owned();
                                        let target = if services {
                                            "内核内置的 13 项外部服务"
                                        } else {
                                            "外部 IP 查询服务"
                                        };
                                        s.confirm_action(
                                            label,
                                            format!("将通过「{proxy}」访问{target}。结果仅代表指定出口，概览页仍按实际分流探测。"),
                                            verb,
                                            Action::Tool(crate::engine::tools::Tool::Probe { proxy, services }),
                                        );
                                    })
                                    .disabled(move || node.with(|n| n.trim().is_empty()))
                                })),
                        ),
                    )
                },
            ))
            .child(when(move || s.running(), move || maintenance(s)))
            .child(smart_settings(s))
            .child(list::group(
                "监听端口",
                list::form()
                    .child(secondary("端口设为 0 时关闭对应入口。"))
                    .child(listeners)
                    .child(row().child(primary_button("应用端口", move || {
                        let mut patch = json!({});
                        for (k, v) in ports.into_iter().zip(values) {
                            let Ok(n) = v.get_untracked().trim().parse::<u16>() else {
                                s.error(format!("{k} 需要 0 至 65535 的整数"));
                                return;
                            };
                            patch[k] = json!(n);
                        }
                        s.change(Change::Set(patch));
                    }))),
            ))
            .child(list::group(
                "常规",
                list::rows([
                    flag(s, "允许局域网连接", "开启后请在内核 YAML 中检查认证和来源限制", "allow-lan", false),
                    flag(s, "IPv6", "允许解析和使用 IPv6 地址", "ipv6", false),
                    flag(s, "统一延迟", "使用相同的延迟计算方式", "unified-delay", false),
                    flag(s, "TCP 并发", "同时尝试目标的多个地址", "tcp-concurrent", false),
                    list::item(
                        "进程识别",
                        "选择始终识别，可在连接页按应用筛选新连接。",
                        core_picker(
                            s,
                            "find-process-mode",
                            [("strict", "按规则"), ("always", "始终识别"), ("off", "关闭")],
                        ),
                    ),
                    list::item(
                        "日志级别",
                        "日志文件保存在数据目录的 logs/core.log，静默时停止记录。",
                        core_picker(
                            s,
                            "log-level",
                            [
                                ("debug", "调试"),
                                ("info", "信息"),
                                ("warning", "警告"),
                                ("error", "错误"),
                                ("silent", "静默"),
                            ],
                        ),
                    ),
                ]),
            )),
    )
}

fn join(v: &Value, key: &str) -> String {
    array(v, key)
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn network_switch(s: State, page: Page, title: &'static str) -> View {
    row()
        .child(secondary(move || s.feedback.switch_progress(page)))
        .child(
            list::switch(
                title,
                move || s.switch_on(page),
                move || s.toggle_switch(page),
            )
            .disabled(move || s.feedback.switches_locked()),
        )
}

fn tun_routes(s: State) -> View {
    if os() != nsh_core::platform::Os::Linux {
        return nested(s, "tun", "auto-route", "自动路由", "由 Concord 维护路由表");
    }
    let route = move || {
        s.config()
            .is_some_and(|c| c.control["tun"]["auto-route"] == true)
    };
    let redirect = move || {
        s.config()
            .is_some_and(|c| c.control["tun"]["auto-redirect"] == true)
    };
    list::rows([
        list::item(
            "自动路由",
            "关闭时同时关闭自动重定向",
            list::switch("自动路由", route, move || {
                let tun = if route() {
                    json!({"auto-route":false,"auto-redirect":false})
                } else {
                    json!({"auto-route":true})
                };
                s.change(Change::Set(json!({"tun":tun})))
            }),
        ),
        list::item(
            "自动重定向",
            "通过 nftables 或 iptables 重定向 TCP 流量，需要开启自动路由",
            list::switch("自动重定向", redirect, move || {
                s.change(Change::Set(json!({"tun":{"auto-redirect":!redirect()}})))
            })
            .disabled(move || !route() && !redirect()),
        ),
    ])
}

fn tun(s: State) -> View {
    let c = s.config().unwrap();
    let cfg = &c.control["tun"];
    let device = signal(string(cfg, "device").to_owned());
    let mtu = signal(
        cfg["mtu"]
            .as_u64()
            .map(|n| n.to_string())
            .unwrap_or_default(),
    );
    let exclude = signal(join(cfg, "route-exclude-address"));
    scrolled(
        stack()
            .child(list::group(
                "TUN",
                list::rows([
                    list::item(
                        "虚拟网卡",
                        "通过虚拟网卡和系统路由接管流量",
                        network_switch(s, Page::Tun, "虚拟网卡"),
                    ),
                    list::item(
                        "拥塞控制",
                        "跟随配置时沿用订阅或内核默认值",
                        list::picker(
                            [("", "跟随配置"), ("cubic", "cubic"), ("reno", "reno"), ("bbr", "bbr")],
                            move |cc| s.config().is_some_and(|c| string(&c.control["tun"], "congestion-controller")==cc),
                            move |cc| {
                                let value = (!cc.is_empty()).then_some(cc);
                                s.change(Change::Set(json!({"tun":{"congestion-controller":value}})))
                            },
                            || false,
                        ),
                    ),
                    tun_routes(s),
                    nested(s, "tun", "auto-detect-interface", "自动检测出口", "跟随默认网络接口"),
                ]),
            ))
            .child(list::group(
                "接口配置",
                list::form()
                    .child(
                        row()
                            .child(field("设备名", "设备名", device, false).flex_1())
                            .child(field("MTU", "1500", mtu, false).flex_1()),
                    )
                    .child(field("额外排除网段", "以逗号分隔的 IPv4 或 IPv6 CIDR", exclude, false))
                    .child(secondary(
                        "配置生成时会合并订阅与覆写中的排除网段，并自动扣减规则中指向代理的私有 IP-CIDR。",
                    ))
                    .child(
                        row()
                            .flex_wrap()
                            .gap(px(8.))
                            .child(primary_button("应用设置", move || {
                                let Ok(mtu) = mtu.get_untracked().trim().parse::<u16>() else {
                                    s.error("请输入有效 MTU".into());
                                    return;
                                };
                                let nets = csv(&exclude.get_untracked());
                                if mtu < 576 || nets.iter().any(|n| n.parse::<ipnet::IpNet>().is_err())
                                {
                                    s.error("请检查 MTU 和排除网段格式".into());
                                    return;
                                }
                                s.change(Change::Set(
                                    json!({"tun":{"device":device.get_untracked(),"mtu":mtu,"route-exclude-address":nets}}),
                                ))
                            }))
                            .child(button("填入常见私网", move || {
                                let mut items = csv(&exclude.get_untracked());
                                for preset in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                                    if !items.iter().any(|v| v.eq_ignore_ascii_case(preset)) {
                                        items.push(preset.to_owned());
                                    }
                                }
                                exclude.set(items.join(", "));
                            })),
                    ),
            )),
    )
}

fn proxy(s: State) -> View {
    let c = s.config().unwrap();
    let raw = &c.app["sysProxy"];
    let bypass = signal(join(raw, "bypass"));
    let script = signal(string(raw, "pacScript").to_owned());
    let pac = move || {
        s.config()
            .is_some_and(|c| c.app["sysProxy"]["mode"] == "auto")
    };
    let locked = move || !cfg!(target_os = "macos") && s.system_proxy();
    let mode = list::picker(
        [("manual", "手动代理"), ("auto", "PAC")],
        move |key| pac() == (key == "auto"),
        move |key| s.change(Change::Settings(json!({"sysProxy":{"mode":key}}))),
        locked,
    );
    let status = dynamic_view(move || {
        if s.system_proxy() {
            list::item(
                "代理开关",
                if cfg!(target_os = "macos") {
                    "切换方式或保存配置后立即生效。"
                } else {
                    "关闭后可更改代理方式和配置。"
                },
                network_switch(s, Page::Proxy, "系统代理"),
            )
        } else if !s.config().is_some_and(|c| c.has_profile()) {
            list::item(
                "代理开关",
                "选择订阅后可用。",
                button("管理订阅", move || s.goto(Page::Profiles)),
            )
        } else if s.mixed_port().is_none() {
            list::item(
                "代理开关",
                "请在「监听端口」中将 mixed-port 设为 1 至 65535。",
                button("设置混合端口", move || s.goto(Page::Core)),
            )
        } else {
            list::item(
                "代理开关",
                "退出应用时自动关闭。",
                network_switch(s, Page::Proxy, "系统代理"),
            )
        }
    });
    scrolled(
        stack()
            .child(
                list::group(
                    "代理模式",
                    list::rows([status, list::item("方式", "", mode)]),
                )
                .child(when(
                    move || s.mixed_port().is_some(),
                    move || {
                        list::note(move || {
                            format!(
                                "代理地址   127.0.0.1:{}",
                                s.mixed_port().unwrap_or_default()
                            )
                        })
                    },
                ))
                .child(when(
                    || cfg!(target_os = "macos"),
                    || list::note("macOS 的手动代理和 PAC 由随 PKG 安装的网络服务设置。"),
                )),
            )
            .child(
                when(pac, move || {
                    list::group(
                        "PAC 自动配置",
                        list::form()
                            .child(secondary(
                                "脚本支持 %mixed-port% 占位符，留空使用内置脚本。",
                            ))
                            .child(
                                area(
                                    "PAC 脚本",
                                    "function FindProxyForURL(url, host) { … }",
                                    script,
                                )
                                .h(px(146.))
                                .flex_none(),
                            )
                            .child(
                                row().child(
                                    primary_button("保存 PAC 脚本", move || {
                                        let value = script.get_untracked();
                                        s.change(Change::Settings(
                                            json!({"sysProxy":{"pacScript":value}}),
                                        ))
                                    })
                                    .disabled(locked),
                                ),
                            ),
                    )
                })
                .otherwise(move || {
                    list::group(
                        "代理例外",
                        list::form()
                            .child(field(
                                "绕过代理的地址",
                                "用逗号分隔，留空使用默认值",
                                bypass,
                                false,
                            ))
                            .child(
                                row().child(
                                    primary_button("保存例外", move || {
                                        let value = csv(&bypass.get_untracked());
                                        s.change(Change::Settings(
                                            json!({"sysProxy":{"bypass":value}}),
                                        ))
                                    })
                                    .disabled(locked),
                                ),
                            ),
                    )
                }),
            )
            .child(when(
                || os() == nsh_core::platform::Os::Windows,
                move || {
                    list::group(
                        "UWP 应用回环豁免",
                        list::form()
                            .child(secondary(
                                "Windows UWP / 商店应用默认禁止访问本地回环代理（127.0.0.1），开启系统代理后可能导致 Microsoft Store、Copilot、Outlook 等无法联网。可按应用勾选放行，或开启虚拟网卡（TUN）接管全部流量。",
                            ))
                            .child(
                                row()
                                    .flex_wrap()
                                    .gap(px(8.))
                                    .child(
                                        primary_button("管理 UWP 回环豁免", move || {
                                            s.open_uwp_loopback();
                                        })
                                        .disabled(move || s.busy.get()),
                                    )
                                    .child(
                                        button("一键全部豁免", move || {
                                            s.confirm_action(
                                                "为全部 UWP 应用开启回环豁免",
                                                "将允许本机所有 UWP / 商店应用访问本地回环代理（127.0.0.1）。若当前未以管理员身份运行，确认后将请求 Windows UAC 授权，不会重启应用。",
                                                "开启全部豁免",
                                                Action::Uwp(
                                                    crate::engine::uwp::UwpAction::ExemptAll,
                                                ),
                                            );
                                        })
                                        .disabled(move || s.busy.get()),
                                    ),
                            ),
                    )
                },
            )),
    )
}

fn dns_status_banner(s: State) -> View {
    dynamic_view(move || {
        let managed = s.config().is_some_and(|c| c.app["controlDns"] == true);
        let guarded = s
            .status
            .with(|v| v.as_ref().is_some_and(|st| st.dns_guarded));
        let (dot_color, title, detail) = if !managed {
            (
                muted(),
                "当前沿用订阅 DNS",
                "内核直接使用当前订阅与覆写中的 DNS 和 hosts；开启上方覆写后才使用内核 DNS 参数。",
            )
        } else if guarded {
            (
                accent(),
                "订阅 DNS 保护已生效",
                "当前订阅自带独立解析策略，已自动沿用订阅 DNS；如需强制替换，请开启「停用订阅 DNS 保护」。",
            )
        } else {
            (
                good(),
                "内核 DNS 覆写已生效",
                "当前运行配置使用下方内核 DNS 参数，并自动合并已启用的解析策略。",
            )
        };
        view().pt(px(14.)).pb(px(6.)).child(
            row()
                .gap(px(10.))
                .px(px(12.))
                .py(px(10.))
                .rounded(px(12.))
                .bg(inset())
                .items_start()
                .child(
                    view()
                        .size(px(8.))
                        .mt(px(5.))
                        .rounded(px(99.))
                        .bg(dot_color)
                        .flex_shrink_0(),
                )
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.))
                        .gap(px(2.))
                        .child(
                            label(title)
                                .text_size(px(13.5))
                                .font_weight(FontWeight::SEMIBOLD),
                        )
                        .child(secondary(detail)),
                ),
        )
    })
}

fn dns(s: State) -> View {
    let c = s.config().unwrap();
    let cfg = &c.control["dns"];
    let nameservers = signal(join(cfg, "nameserver"));
    let direct_nameservers = signal(join(cfg, "direct-nameserver"));
    let proxy_nameservers = signal(join(cfg, "proxy-server-nameserver"));
    let default_nameservers = signal(join(cfg, "default-nameserver"));
    let fake_ip_filter = signal(join(cfg, "fake-ip-filter"));
    let advanced_dns = signal(false);
    let query = signal(String::new());
    let record = signal("A");

    let control_dns_on = move || s.config().is_some_and(|c| c.app["controlDns"] == true);

    scrolled(
        stack()
            .child(list::group(
                "DNS 覆写",
                view()
                    .child(dns_status_banner(s))
                    .child(list::entries([
                        list::entry(
                            Badge::Blue.icon(Page::Dns.path()),
                            flag(
                                s,
                                "使用内核 DNS 设置",
                                "关闭时沿用订阅中的 DNS 和 hosts",
                                "controlDns",
                                true,
                            ),
                        ),
                        list::entry(
                            Badge::Teal.icon(
                                "M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20ZM2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20",
                            ),
                            flag(
                                s,
                                "局域网域名使用系统 DNS",
                                "将 .lan / .local / .home.arpa 放行 Fake-IP 并由 system:// 解析，不泄漏公网查询",
                                "lanDnsToSystem",
                                true,
                            ),
                        ),
                    ]))
                    .child(when(control_dns_on, move || {
                        view()
                            .child(list::icon_separator())
                            .child(list::entries([
                                list::entry(
                                    Badge::Amber.icon(
                                        "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7l8-4Z",
                                    ),
                                    flag(
                                        s,
                                        "停用订阅 DNS 保护",
                                        "开启后允许覆盖自带解析策略的订阅，请确认配置相容",
                                        "disableDnsOverrideGuard",
                                        true,
                                    ),
                                ),
                                list::entry(
                                    Badge::Violet.icon(Page::Rules.path()),
                                    flag(
                                        s,
                                        "使用 nameserver-policy",
                                        "合并内核 YAML 中的自定义域名分流解析策略",
                                        "useNameserverPolicy",
                                        true,
                                    ),
                                ),
                            ]))
                    })),
            ))
            .child(when(control_dns_on, move || {
                list::group(
                    "内核 DNS 参数",
                    view()
                        .child(list::rows([
                            nested(s, "dns", "enable", "DNS 服务", "开启内核内置 DNS 服务"),
                            list::item(
                                "解析模式",
                                "Fake-IP 响应更快并减少 DNS 泄漏，Redir-Host 返回真实 IP",
                                list::picker(
                                    [("fake-ip", "Fake-IP"), ("redir-host", "Redir-Host")],
                                    move |mode| {
                                        s.config().is_some_and(|c| {
                                            let cur = string(&c.control["dns"], "enhanced-mode");
                                            (cur.is_empty() && mode == "fake-ip") || cur == mode
                                        })
                                    },
                                    move |mode| {
                                        s.change(Change::Set(
                                            json!({"dns":{"enhanced-mode":mode}}),
                                        ))
                                    },
                                    || false,
                                ),
                            ),
                            nested(
                                s,
                                "dns",
                                "respect-rules",
                                "按规则分流解析",
                                "直连域名走国内上游，代理域名走海外上游",
                            ),
                            nested(
                                s,
                                "dns",
                                "use-system-hosts",
                                "使用系统 hosts",
                                "解析本机 /etc/hosts 中的自定义域名",
                            ),
                            nested(s, "dns", "ipv6", "IPv6 解析", "返回 AAAA 记录"),
                        ]))
                        .child(list::separator())
                        .child(
                            list::form()
                                .child(field(
                                    "海外 / 默认上游 DNS",
                                    "https://1.1.1.1/dns-query, https://8.8.8.8/dns-query",
                                    nameservers,
                                    false,
                                ))
                                .child(field(
                                    "国内直连上游 DNS",
                                    "https://doh.pub/dns-query, https://dns.alidns.com/dns-query",
                                    direct_nameservers,
                                    false,
                                ))
                                .child(row().child(disclosure(
                                    "高级上游与 Fake-IP 过滤",
                                    move || advanced_dns.get(),
                                    move || advanced_dns.update(|v| *v = !*v),
                                )))
                                .child(when(
                                    move || advanced_dns.get(),
                                    move || {
                                        view()
                                            .gap(px(10.))
                                            .child(field(
                                                "节点域名解析 DNS",
                                                "https://doh.pub/dns-query, https://dns.alidns.com/dns-query",
                                                proxy_nameservers,
                                                false,
                                            ))
                                            .child(field(
                                                "引导 DNS（default-nameserver）",
                                                "223.5.5.5, 119.29.29.29",
                                                default_nameservers,
                                                false,
                                            ))
                                            .child(field(
                                                "Fake-IP 放行名单",
                                                "+.lan, +.local, +.home.arpa",
                                                fake_ip_filter,
                                                false,
                                            ))
                                    },
                                ))
                                .child(secondary(
                                    "多个地址用逗号分隔，支持 DoH / DoT / UDP 与 system://。",
                                ))
                                .child(
                                    row()
                                        .flex_wrap()
                                        .gap(px(8.))
                                        .child(primary_button("保存 DNS 设置", move || {
                                            let ns = csv(&nameservers.get_untracked());
                                            if ns.is_empty() {
                                                s.error("请至少填写一个海外 / 默认上游 DNS".into());
                                                return;
                                            }
                                            s.change(Change::Set(json!({
                                                "dns": {
                                                    "nameserver": ns,
                                                    "direct-nameserver": csv(&direct_nameservers.get_untracked()),
                                                    "proxy-server-nameserver": csv(&proxy_nameservers.get_untracked()),
                                                    "default-nameserver": csv(&default_nameservers.get_untracked()),
                                                    "fake-ip-filter": csv(&fake_ip_filter.get_untracked()),
                                                }
                                            })));
                                        }))
                                        .child(button("重置为推荐 DNS", move || {
                                            let rec = crate::config::recommended_dns();
                                            nameservers.set(join(&rec, "nameserver"));
                                            direct_nameservers.set(join(&rec, "direct-nameserver"));
                                            proxy_nameservers
                                                .set(join(&rec, "proxy-server-nameserver"));
                                            default_nameservers
                                                .set(join(&rec, "default-nameserver"));
                                            fake_ip_filter.set(join(&rec, "fake-ip-filter"));
                                            s.change(Change::Set(json!({"dns": rec})));
                                        }))
                                        .child(button("编辑内核 YAML", move || {
                                            s.send(Action::Read(Document::Control))
                                        })),
                                ),
                        ),
                )
            }))
            .child(list::group(
                "DNS 查询与活动",
                view()
                    .child(
                        list::form()
                            .child(
                                row()
                                    .gap(px(8.))
                                    .child(input_box("域名", "example.com", query, false).flex_1())
                                    .children(["A", "AAAA", "CNAME", "TXT"].map(|t| {
                                        chip(
                                            t,
                                            move || record.get() == t,
                                            move || record.set(t),
                                        )
                                    }))
                                    .child(
                                        primary_button("查询", move || {
                                            s.send(Action::DnsQuery(
                                                query.get_untracked(),
                                                record.get_untracked().to_owned(),
                                            ))
                                        })
                                        .disabled(move || !s.running()),
                                    ),
                            )
                            .child(when(
                                move || !s.dns_result.with(String::is_empty),
                                move || {
                                    view()
                                        .px(px(12.))
                                        .py(px(10.))
                                        .rounded(px(10.))
                                        .bg(inset())
                                        .child(
                                            label(move || s.dns_result.get())
                                                .text_size(px(12.5))
                                                .font_family("monospace"),
                                        )
                                },
                            )),
                    )
                    .child(when(
                        move || s.dns_activity.with(|idx| !idx.is_empty()),
                        move || {
                            view()
                                .child(list::separator())
                                .child(
                                    list::form()
                                        .child(secondary("最近查询（60 秒内）"))
                                        .child(
                                            view()
                                                .px(px(12.))
                                                .py(px(10.))
                                                .rounded(px(10.))
                                                .bg(inset())
                                                .child(
                                                    label(move || {
                                                        s.dns_activity.with(|idx| idx.recent())
                                                    })
                                                    .text_size(px(12.5))
                                                    .text_color(muted())
                                                    .font_family("monospace"),
                                                ),
                                        ),
                                )
                        },
                    )),
            ))
            .child(when(move || s.running(), move || network_tools(s))),
    )
}

fn sniffer(s: State) -> View {
    scrolled(stack().child(list::group(
        "嗅探规则",
        list::rows([
            flag(
                s,
                "覆盖订阅设置",
                "关闭时使用订阅原有的 sniffer 配置",
                "controlSniff",
                true,
            ),
            nested(
                s,
                "sniffer",
                "enable",
                "启用嗅探",
                "从已接管连接中识别目标域名",
            ),
            nested(
                s,
                "sniffer",
                "parse-pure-ip",
                "处理纯 IP 连接",
                "尝试为纯 IP 请求补充域名",
            ),
            nested(
                s,
                "sniffer",
                "force-dns-mapping",
                "强制 DNS 映射",
                "处理已有映射的请求",
            ),
            nested(
                s,
                "sniffer",
                "override-destination",
                "覆盖目标地址",
                "使用识别出的域名连接目标",
            ),
        ]),
    )))
}

fn login_flag(
    s: State,
    title: &'static str,
    detail: &'static str,
    key: &'static str,
    enabled: impl Fn() -> bool + Copy + 'static,
) -> View {
    let get = move || s.config().is_some_and(|c| c.app[key] == true);
    list::item(
        title,
        detail,
        list::switch(title, get, move || {
            s.change(Change::Settings(json!({key:!get()})))
        })
        .disabled(move || !enabled()),
    )
}

fn login_section(s: State) -> View {
    let on = move || {
        s.status
            .with(|st| st.as_ref().is_some_and(|st| st.login_item))
    };
    let windows = os() == nsh_core::platform::Os::Windows;
    list::entries([
        list::entry(
            Badge::Gray.icon("M12 2v9M7 5a9 9 0 1 0 10 0"),
            list::item(
                "登录时启动",
                "由系统管理，macOS 可能需要在登录项中确认",
                list::switch("登录时启动", on, move || {
                    s.send(Action::SetLoginItem(!on()));
                })
                .disabled(move || s.busy.get() || s.status.with(Option::is_none)),
            ),
        ),
        list::entry(
            Badge::Gray.icon("M3 5h18v14H3ZM7 15h10"),
            login_flag(
                s,
                "自启动时隐藏主窗口",
                "登录后仅在托盘运行，手动打开应用时仍显示窗口",
                "silentStart",
                on,
            ),
        ),
        list::entry(
            Badge::Blue.icon(Page::Proxy.path()),
            login_flag(
                s,
                "自启动时开启系统代理",
                "登录时有订阅就启动内核，确认端口可用后开启系统代理",
                "loginSystemProxy",
                on,
            ),
        ),
        list::entry(
            Badge::Teal.icon(Page::Tun.path()),
            login_flag(
                s,
                "自启动时开启虚拟网卡",
                if windows {
                    "Windows 登录自启为普通权限，暂不支持免 UAC 自动开启虚拟网卡"
                } else {
                    "登录时有订阅就启动内核和 TUN，请先完成所需授权"
                },
                "loginTun",
                move || on() && !windows,
            ),
        ),
    ])
}

pub(super) fn updates(s: State) -> View {
    use crate::engine::update::{State as Update, release_tag_url, releases_url};
    list::group(
        "软件更新",
        view()
            .child(dynamic(move || {
                let skipped = s.config().and_then(|c| c.app["skippedUpdateTag"].as_str().map(str::to_owned)).unwrap_or_default();
                if skipped.is_empty() {
                    return view();
                }
                row()
                    .py(px(8.))
                    .gap(px(8.))
                    .child(secondary(format!("已忽略 {skipped} 的更新弹窗（下一版本将自动提示）")).flex_1().min_w(px(0.)))
                    .child(button("恢复提示", move || {
                        s.change(Change::Settings(json!({"skippedUpdateTag": ""})));
                    }))
            }))
            .child(dynamic(move || {
                let state = s.app_update.get();
                let message = match &state {
                    Update::Idle => format!("当前版本 {DISPLAY_VERSION}"),
                    Update::Checking => "正在检查 GitHub 发布页…".to_owned(),
                    Update::Current => format!("当前版本 {DISPLAY_VERSION}，暂无更新"),
                    Update::Available { tag, size, .. } => format!("{DISPLAY_VERSION} → {tag}  ·  {}", bytes(*size)),
                    Update::Manual { tag, reason, .. } => format!("发现 {tag}。{reason}"),
                    Update::Downloading(percent) => format!("正在下载更新  {percent}%"),
                    Update::Staging => "校验已通过，正在准备安装…".to_owned(),
                    Update::Ready(tag) => format!("{tag} 已就绪"),
                    Update::Installing => "正在停止内核并安装更新…".to_owned(),
                    Update::Failed(reason) => format!("更新失败。{reason}"),
                };
                let target_url = match &state {
                    Update::Available { tag, .. } | Update::Manual { tag, .. } | Update::Ready(tag) => release_tag_url(tag),
                    _ => releases_url(),
                };
                let color = if matches!(state, Update::Failed(_)) { danger() } else { ink() };
                let mut actions = row().flex_wrap();
                match state {
                    Update::Checking | Update::Downloading(_) | Update::Staging => {
                        actions = actions.child(button("取消更新", move || s.send(Action::CancelAppUpdate)));
                    }
                    Update::Ready(tag) => {
                        let (button_text, title, verb, detail) = if cfg!(target_os = "macos") {
                            (
                                "打开安装器",
                                format!("安装 {tag} 并退出"),
                                "打开安装器并退出",
                                "应用会关闭自己设置的系统代理、停止内核并退出。请在 macOS 安装器中完成更新，然后重新打开 Clash Club。订阅与设置会保留。",
                            )
                        } else {
                            (
                                "安装并重启",
                                format!("安装 {tag} 并重启"),
                                "安装并重启",
                                "安装时会关闭系统代理并停止内核，连接将中断。订阅与设置会保留，重启后按启动设置运行内核。",
                            )
                        };
                        actions = actions
                            .child(
                                primary_button(button_text, move || {
                                    s.confirm_action(
                                        title.clone(),
                                        detail,
                                        verb,
                                        Action::InstallAppUpdate(tag.clone()),
                                    )
                                })
                                .disabled(move || s.busy.get()),
                            )
                            .child(button("丢弃更新", move || s.send(Action::CancelAppUpdate)));
                    }
                    Update::Installing => {}
                    _ => {
                        if matches!(state, Update::Available { .. }) {
                            actions = actions.child(primary_button("下载更新", move || s.send(Action::DownloadAppUpdate)));
                        }
                        if matches!(state, Update::Available { .. } | Update::Manual { .. }) {
                            actions = actions.child(button("查看更新说明", move || {
                                s.panel.set(Some(Panel::AppUpdate));
                            }));
                        }
                        actions = actions.child(button("检查更新", move || s.send(Action::CheckAppUpdate)));
                    }
                }
                list::entry(
                    Badge::Blue.icon("M3 11a9 9 0 1 1 2 7M3 5v6h6M12 17V7M8 11l4-4 4 4"),
                    row()
                        .py(px(9.))
                        .flex_wrap()
                        .child(label(message).text_color(color).font_weight(FontWeight::MEDIUM).flex_1().min_w(px(200.)))
                        .child(actions.child(button("GitHub 发布页", move || {
                            let url = target_url.clone();
                            spawn(async move {
                                if !open_url(url.clone()).await {
                                    s.error(format!("无法打开浏览器，请访问 {url}"));
                                }
                            });
                        }))),
                )
            })),
    )
    .child(list::note(
        "每次启动自动检查 GitHub 正式版，发现新版本时提示。跳过仅对当前版本生效，下一版本会恢复提示。",
    ))
}

pub(super) fn update_modal(s: State) -> View {
    use crate::engine::update::{State as Update, release_tag_url, releases_url};

    let open_release = move |url: String| {
        spawn(async move {
            if !open_url(url.clone()).await {
                s.error(format!("无法打开浏览器，请访问 {url}"));
            }
        });
    };

    dynamic_view(move || {
        let state = s.app_update.get();
        let (title, subtitle, notes, target_url) = match &state {
            Update::Available { tag, size, notes } => (
                format!("发现新版本 {tag}"),
                format!("{DISPLAY_VERSION} → {tag}  ·  {}", bytes(*size)),
                notes.clone(),
                release_tag_url(tag),
            ),
            Update::Manual { tag, notes, .. } => (
                format!("发现新版本 {tag}"),
                format!("{DISPLAY_VERSION} → {tag}"),
                notes.clone(),
                release_tag_url(tag),
            ),
            Update::Downloading(percent) => (
                "正在下载更新".into(),
                format!("当前版本 {DISPLAY_VERSION}  ·  {percent}%"),
                String::new(),
                releases_url(),
            ),
            Update::Staging => (
                "正在校验安装包".into(),
                format!("当前版本 {DISPLAY_VERSION}"),
                String::new(),
                releases_url(),
            ),
            Update::Ready(tag) => (
                format!("{tag} 已就绪"),
                format!("{DISPLAY_VERSION} → {tag}"),
                String::new(),
                release_tag_url(tag),
            ),
            Update::Installing => (
                "正在安装更新".into(),
                format!("当前版本 {DISPLAY_VERSION}"),
                String::new(),
                releases_url(),
            ),
            Update::Failed(_) => (
                "更新失败".into(),
                format!("当前版本 {DISPLAY_VERSION}"),
                String::new(),
                releases_url(),
            ),
            Update::Checking => (
                "检查更新".into(),
                format!("当前版本 {DISPLAY_VERSION}"),
                String::new(),
                releases_url(),
            ),
            Update::Current => (
                "已是最新版本".into(),
                format!("当前版本 {DISPLAY_VERSION}"),
                String::new(),
                releases_url(),
            ),
            Update::Idle => (
                "软件更新".into(),
                format!("当前版本 {DISPLAY_VERSION}"),
                String::new(),
                releases_url(),
            ),
        };

        let (emblem_bg, emblem_fg, emblem_icon) = match &state {
            Update::Ready(_) | Update::Current => (ok_bg(), good(), "M20 6L9 17l-5-5"),
            Update::Failed(_) => (
                danger_bg(),
                danger(),
                "M12 8v5M12 16h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z",
            ),
            _ => (tint(), accent(), EXPORT_ICON),
        };

        let show_route_pill = matches!(
            &state,
            Update::Available { .. } | Update::Checking | Update::Downloading(_)
        );
        let route_pill = show_route_pill.then(|| {
            let via_local = s.mixed_available();
            row()
                .gap(px(5.))
                .px(px(7.))
                .py(px(2.))
                .rounded(px(6.))
                .flex_shrink_0()
                .bg(if via_local { ok_bg() } else { inset() })
                .child(dot(if via_local { good() } else { muted() }).size(px(6.)))
                .child(
                    secondary(if via_local {
                        "本地代理"
                    } else {
                        "系统代理 / 直连"
                    })
                    .text_size(px(11.))
                    .text_color(if via_local { good() } else { muted() }),
                )
        });

        let header = row()
            .px(px(20.))
            .py(px(14.))
            .gap(px(12.))
            .border_b_1()
            .border_color(border())
            .flex_shrink_0()
            .child(
                view()
                    .size(px(36.))
                    .rounded(px(10.))
                    .bg(emblem_bg)
                    .items_center()
                    .justify_center()
                    .flex_shrink_0()
                    .child(icon(emblem_icon, 18., emblem_fg)),
            )
            .child(
                view()
                    .flex_1()
                    .min_w(px(0.))
                    .gap(px(3.))
                    .child(heading(title).text_size(px(16.)).truncate())
                    .child(
                        row()
                            .gap(px(8.))
                            .min_w(px(0.))
                            .child(secondary(subtitle).text_size(px(12.)).truncate())
                            .children(route_pill),
                    ),
            )
            .child(
                icon_button("关闭弹窗", CLOSE_ICON, muted(), move || s.close())
                    .size(px(30.))
                    .rounded(px(8.)),
            );

        let changelog_card = |notes: String, url: String| {
            view()
                .flex_1()
                .min_h(px(0.))
                .rounded(px(12.))
                .bg(style::canvas())
                .border_1()
                .border_color(border())
                .overflow_hidden()
                .child(
                    row()
                        .px(px(14.))
                        .py(px(9.))
                        .border_b_1()
                        .border_color(border())
                        .flex_shrink_0()
                        .child(
                            secondary("更新日志")
                                .text_size(px(12.))
                                .font_weight(FontWeight::MEDIUM)
                                .flex_1(),
                        )
                        .child(
                            control("GitHub 发布页", move || open_release(url.clone()))
                                .flex_row()
                                .items_center()
                                .gap(px(4.))
                                .px(px(7.))
                                .py(px(3.))
                                .rounded(px(6.))
                                .hover(|h| h.bg(hover()))
                                .child(
                                    secondary("GitHub 发布页 ↗")
                                        .text_size(px(11.5))
                                        .text_color(accent()),
                                ),
                        ),
                )
                .child(
                    scrolled(markdown::render(s, &notes).p(px(14.)))
                        .flex_1()
                        .min_h(px(0.)),
                )
        };

        let mut body = view()
            .flex_1()
            .min_h(px(0.))
            .px(px(20.))
            .py(px(16.))
            .gap(px(12.));

        match &state {
            Update::Available { .. } => {
                if !notes.is_empty() {
                    body = body.child(changelog_card(notes, target_url.clone()));
                } else {
                    let url = target_url.clone();
                    body = body.child(
                        view()
                            .p(px(14.))
                            .rounded(px(12.))
                            .bg(style::canvas())
                            .border_1()
                            .border_color(border())
                            .gap(px(8.))
                            .child(secondary("该版本未提供更新日志，可前往发布页查看变更详情。"))
                            .child(row().child(button("GitHub 发布页", move || {
                                open_release(url.clone());
                            }))),
                    );
                }
            }
            Update::Manual { reason, .. } => {
                body = body.child(
                    view()
                        .px(px(12.))
                        .py(px(10.))
                        .rounded(px(10.))
                        .bg(tint())
                        .border_1()
                        .border_color(selected_edge())
                        .flex_shrink_0()
                        .child(
                            label(reason.clone())
                                .text_size(px(12.5))
                                .text_color(accent()),
                        ),
                );
                if !notes.is_empty() {
                    body = body.child(changelog_card(notes, target_url.clone()));
                }
            }
            Update::Downloading(percent) => {
                let pct = (*percent).min(100);
                body = body.child(
                    view()
                        .p(px(16.))
                        .rounded(px(12.))
                        .bg(style::canvas())
                        .border_1()
                        .border_color(border())
                        .gap(px(10.))
                        .child(
                            row()
                                .child(
                                    label(format!("正在下载更新  {pct}%"))
                                        .font_weight(FontWeight::MEDIUM)
                                        .flex_1(),
                                )
                                .child(secondary("GitHub Releases").text_size(px(11.5))),
                        )
                        .child(
                            view()
                                .w_full()
                                .h(px(6.))
                                .rounded(px(3.))
                                .bg(inset())
                                .overflow_hidden()
                                .child(
                                    view()
                                        .w(relative(f32::from(pct) / 100.))
                                        .h_full()
                                        .rounded(px(3.))
                                        .bg(primary()),
                                ),
                        )
                        .child(
                            secondary("下载完成后将自动校验 Ed25519 签名与 SHA-256 哈希。")
                                .text_size(px(12.)),
                        ),
                );
            }
            Update::Checking | Update::Staging | Update::Installing => {
                let msg = match &state {
                    Update::Checking => "正在连接 GitHub 检查最新版本…",
                    Update::Staging => "校验已通过，正在准备安装文件…",
                    _ => "正在停止内核并启动安装…",
                };
                body = body.child(
                    row()
                        .p(px(16.))
                        .gap(px(12.))
                        .rounded(px(12.))
                        .bg(style::canvas())
                        .border_1()
                        .border_color(border())
                        .child(spinner(false))
                        .child(label(msg).font_weight(FontWeight::MEDIUM)),
                );
            }
            Update::Ready(tag) => {
                body = body.child(
                    view()
                        .p(px(14.))
                        .rounded(px(12.))
                        .bg(ok_bg())
                        .gap(px(6.))
                        .child(
                            label(format!("{tag} 下载并校验完成，可以开始安装。"))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(good()),
                        )
                        .child(
                            secondary(if cfg!(target_os = "macos") {
                                "点击「打开安装器」后将退出旧版并启动 macOS 安装向导，订阅与设置会自动保留。"
                            } else {
                                "安装时会临时停止内核并重启应用，所有订阅与设置都会保留。"
                            })
                            .text_size(px(12.)),
                        ),
                );
            }
            Update::Failed(reason) => {
                body = body.child(
                    view()
                        .p(px(14.))
                        .rounded(px(12.))
                        .bg(danger_bg())
                        .gap(px(6.))
                        .child(
                            label(format!("更新失败。{reason}"))
                                .text_color(danger())
                                .font_weight(FontWeight::MEDIUM),
                        ),
                );
            }
            Update::Current => {
                body = body.child(
                    view()
                        .p(px(14.))
                        .rounded(px(12.))
                        .bg(style::canvas())
                        .border_1()
                        .border_color(border())
                        .child(label(format!("当前版本 {DISPLAY_VERSION}，已是最新。"))),
                );
            }
            Update::Idle => {
                body = body.child(
                    view()
                        .p(px(14.))
                        .rounded(px(12.))
                        .bg(style::canvas())
                        .border_1()
                        .border_color(border())
                        .child(label(format!("当前版本 {DISPLAY_VERSION}"))),
                );
            }
        }

        let mut footer = row()
            .px(px(20.))
            .py(px(13.))
            .gap(px(8.))
            .border_t_1()
            .border_color(border())
            .flex_shrink_0();
        match &state {
            Update::Available { tag, .. } => {
                let skip_tag = tag.clone();
                footer = footer
                    .child(button("此版本不提示", move || {
                        s.change(Change::Settings(json!({"skippedUpdateTag": skip_tag})));
                        s.close();
                    }))
                    .child(spacer())
                    .child(button("稍后提醒", move || s.close()))
                    .child(primary_button("下载更新", move || {
                        s.send(Action::DownloadAppUpdate);
                    }));
            }
            Update::Manual { tag, .. } => {
                let skip_tag = tag.clone();
                let url = target_url.clone();
                footer = footer
                    .child(button("此版本不提示", move || {
                        s.change(Change::Settings(json!({"skippedUpdateTag": skip_tag})));
                        s.close();
                    }))
                    .child(spacer())
                    .child(button("稍后提醒", move || s.close()))
                    .child(primary_button("前往 GitHub 发布页", move || {
                        open_release(url.clone());
                    }));
            }
            Update::Checking | Update::Downloading(_) | Update::Staging => {
                footer = footer
                    .child(spacer())
                    .child(button("取消更新", move || {
                        s.send(Action::CancelAppUpdate);
                    }))
                    .child(button("后台进行", move || s.close()));
            }
            Update::Ready(tag) => {
                let tag = tag.clone();
                let (button_text, confirm_title, verb, detail) = if cfg!(target_os = "macos") {
                    (
                        "打开安装器",
                        format!("安装 {tag} 并退出"),
                        "打开安装器并退出",
                        "应用会关闭自己设置的系统代理、停止内核并退出。请在 macOS 安装器中完成更新，然后重新打开 Clash Club。订阅与设置会保留。",
                    )
                } else {
                    (
                        "安装并重启",
                        format!("安装 {tag} 并重启"),
                        "安装并重启",
                        "安装时会关闭系统代理并停止内核，连接将中断。订阅与设置会保留，重启后按启动设置运行内核。",
                    )
                };
                footer = footer
                    .child(spacer())
                    .child(button("稍后安装", move || s.close()))
                    .child(
                        primary_button(button_text, move || {
                            s.confirm_action(
                                confirm_title.clone(),
                                detail,
                                verb,
                                Action::InstallAppUpdate(tag.clone()),
                            );
                        })
                        .disabled(move || s.busy.get()),
                    );
            }
            Update::Installing => {
                footer = footer.child(secondary("请稍候，安装即将开始…"));
            }
            Update::Failed(_) => {
                let url = target_url.clone();
                footer = footer
                    .child(button("GitHub 发布页", move || open_release(url.clone())))
                    .child(spacer())
                    .child(button("关闭", move || s.close()))
                    .child(primary_button("重新检查", move || {
                        s.send(Action::CheckAppUpdate);
                    }));
            }
            _ => {
                footer = footer
                    .child(spacer())
                    .child(button("关闭", move || s.close()));
            }
        }

        view()
            .flex_1()
            .min_h(px(0.))
            .child(header)
            .child(body)
            .child(when(
                move || {
                    s.feedback.form_notice.with(Option::is_some)
                        || s.approval.with(Option::is_some)
                },
                move || view().px(px(20.)).pb(px(10.)).child(feedback_bar(s)),
            ))
            .child(footer)
    })
    .flex_1()
    .min_h(px(0.))
}

pub(super) fn appearance(s: State) -> View {
    list::picker(
        [("system", "跟随系统"), ("light", "浅色"), ("dark", "深色")],
        move |id| s.config().is_some_and(|c| c.app["appTheme"] == id),
        move |id| s.change(Change::Settings(json!({"appTheme":id}))),
        || false,
    )
}

fn backup(s: State) -> View {
    let location = s
        .status
        .with(|v| crate::storage::display_path(&v.as_ref().unwrap().root));
    let path = location.display().to_string();
    let directory = list::action("打开数据目录", move || {
        let path = location.clone();
        spawn(async move {
            if let Err(e) = open_path(path).await {
                s.error(e)
            }
        });
    })
    .child(list::entry(
        Badge::Blue.icon("M3 7V5h7l2 3h9v11H3ZM3 11h18"),
        list::item("打开数据目录", path, list::chevron()),
    ));
    let local = list::entry(
        Badge::Amber.icon("M3 11a9 9 0 1 1 2 7M3 5v6h6M12 7v5l3 2"),
        list::item(
            "本地备份",
            "",
            row()
                .flex_wrap()
                .child(button("导出 ZIP", move || library::backup(s)))
                .child(button("从目录导入", move || {
                    library::pick(s, "选择旧版数据目录", true, move |p| {
                        library::import(s, p)
                    })
                }))
                .child(button("从 ZIP 恢复", move || {
                    library::pick(s, "选择配置备份", false, move |p| {
                        library::import(s, p)
                    })
                })),
        ),
    );
    let cloud = list::entry(
        Badge::Teal.icon("M7 19a5 5 0 0 1-1-10 7 7 0 0 1 13 1 4.5 4.5 0 0 1-2 9H7Z"),
        list::item(
            "WebDAV",
            "",
            row()
                .flex_wrap()
                .child(button("WebDAV 设置", move || {
                    s.panel.set(Some(Panel::WebDav))
                }))
                .child(button("上传备份", move || {
                    let encrypted = s
                        .config()
                        .is_some_and(|c| !string(&c.app, "webdavPassphrase").is_empty());
                    let mode_note = if encrypted {
                        "已启用 age 加密上传。"
                    } else {
                        "当前未设置加密口令，将以明文 ZIP 上传。"
                    };
                    s.confirm_destructive(
                        "上传并覆盖远程备份",
                        format!(
                            "将覆盖远程目录中的 native.zip（含订阅、覆写与规则；不含本机凭据、Tailscale/MITM、插件、主题与流量记录）。{mode_note}"
                        ),
                        "覆盖远程备份",
                        Action::Upload,
                    )
                }))
                .child(button("恢复备份", move || {
                    s.confirm_destructive(
                        "从 WebDAV 恢复并替换配置",
                        "将替换订阅、覆写和规则；替换前会自动备份至数据目录的 backups/ 文件夹。\n恢复后会自动关闭系统代理、虚拟网卡、允许局域网、MCP 与开机自启，保留本机 Tailscale、MITM 与 WebDAV 凭据。\n请确认信任备份中的 JavaScript 脚本。",
                        "恢复并替换配置",
                        Action::Restore,
                    )
                })),
        ),
    );
    list::group("数据与备份", list::entries([directory, local, cloud])).child(list::note(
        "ZIP 包含订阅地址、脚本和节点密钥，请妥善保管；不包含本机 WebDAV/MCP 凭据、Tailscale/MITM、插件、主题与流量记录。",
    ))
}

fn link(s: State, page: Page) -> View {
    let title = s.themes.title(page);
    let badge = match page {
        Page::Plugins => Badge::Amber,
        Page::Themes => Badge::Teal,
        Page::Mitm | Page::ThemeSettings => Badge::Violet,
        _ => Badge::Blue,
    };
    let (action, content) = if page == Page::Themes {
        let name = s.themes.current(|p| p.name.clone());
        (
            "打开主题商店".to_owned(),
            list::item(
                title,
                "切换界面布局，导入或编写 JS 主题插件",
                row()
                    .child(secondary(name).max_w(px(170.)).truncate())
                    .child(list::chevron()),
            ),
        )
    } else {
        (
            format!("前往{title}"),
            list::item(title, "", list::chevron()),
        )
    };
    let path = if page == Page::ThemeSettings {
        Page::Settings.path()
    } else {
        s.themes.icon(page)
    };
    list::action(action, move || s.follow_card(page)).child(list::entry(badge.icon(path), content))
}

fn settings_group(item: &SettingsItem) -> Option<&'static str> {
    use crate::themes::{Destination, SettingsItem::*};
    match item {
        Appearance | Link(Destination::Builtin(Page::Themes)) => Some("外观与主题"),
        Link(_) | UserAgents => Some("功能与扩展"),
        LaunchAtLogin | AutoStartCore | TraySpeed | TrafficLogger | AutoCloseConnection => {
            Some("通用")
        }
        Updates | Mcp | Backup | About => None,
    }
}

fn settings_item(s: State, item: &SettingsItem) -> View {
    use crate::themes::{Destination, SettingsItem::*};
    match item {
        Appearance => list::entry(
            Badge::Blue.icon("M12 3a9 9 0 1 1 0 18 9 9 0 1 1 0-18ZM12 3v18M15 4v16M18 6v12"),
            list::item("外观", "", appearance(s)),
        ),
        Link(Destination::Builtin(Page::Themes)) if s.themes.current(|p| p.builtin()) => {
            list::entries([link(s, Page::Themes), link(s, Page::ThemeSettings)])
        }
        Link(destination) => link(s, s.themes.resolve(destination).expect("validated page")),
        UserAgents => user_agents::settings(s),
        LaunchAtLogin => login_section(s),
        AutoStartCore => list::entry(
            Badge::Blue.icon("M6 4q0-1 1-1l13 8q1 1 0 2L7 21q-1 0-1-1Z"),
            flag(
                s,
                "打开应用时启动内核",
                "有订阅时自动运行，端口被占用时仍可选节点和测速",
                "autoStartCore",
                true,
            ),
        ),
        TraySpeed => view()
            .child(list::entry(
                Badge::Teal.icon("M3 18a10 10 0 1 1 18 0H3ZM12 14l5-6M5 12h1M8 7l1 1M12 5v1"),
                flag(
                    s,
                    "托盘显示速率",
                    "关闭窗口后仍订阅实时速率",
                    "traySpeed",
                    true,
                ),
            ))
            .child(list::icon_separator())
            .child(list::entry(
                Badge::Gray.icon("M5 7h14M5 12h14M5 17h10"),
                list::item(
                    "关闭窗口后释放界面内存",
                    "关闭主窗口后自动退出界面进程，后台代理与托盘保持运行",
                    list::picker(
                        [
                            ("immediate", "立即"),
                            ("30s", "30 秒后"),
                            ("never", "保持常驻"),
                        ],
                        move |id| {
                            s.config()
                                .and_then(|c| c.app["uiIdleExit"].as_str().map(str::to_owned))
                                .unwrap_or_else(|| "30s".to_owned())
                                == id
                        },
                        move |id| s.change(Change::Settings(json!({"uiIdleExit": id}))),
                        || false,
                    ),
                ),
            )),
        TrafficLogger => list::entry(
            Badge::Violet.icon(Page::Traffic.path()),
            flag(
                s,
                "流量记录",
                "本地明细最多保留 31 天，每日分类汇总保留 366 天",
                "enableTrafficLogger",
                true,
            ),
        ),
        AutoCloseConnection => view()
            .child(list::entry(
                Badge::Amber.icon(Page::Connections.path()),
                flag(
                    s,
                    "切换节点时关闭连接",
                    "让已有连接重新选择出口",
                    "autoCloseConnection",
                    true,
                ),
            ))
            .child(when(
                move || {
                    s.config()
                        .is_some_and(|c| c.app["autoCloseConnection"] == true)
                },
                move || {
                    view().child(list::icon_separator()).child(list::entry(
                        Badge::Gray.icon(Page::Rules.path()),
                        flag(
                            s,
                            "仅关闭对应代理组的连接",
                            "关闭此项时，切换节点会断开所有连接。",
                            "autoCloseConnectionOnlyGroup",
                            true,
                        ),
                    ))
                },
            )),
        Updates => updates(s),
        Mcp => mcp::settings(s),
        Backup => backup(s),
        About => list::group(
            "关于",
            list::entry(
                Badge::Gray.icon("M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18ZM12 11v6M12 7h.1"),
                list::item(
                    format!("{APP_NAME}   {DISPLAY_VERSION}"),
                    "",
                    button("编辑应用 YAML", move || {
                        s.send(Action::Read(Document::App))
                    }),
                ),
            ),
        ),
    }
}

fn settings(s: State) -> View {
    let items = s.themes.current(|p| {
        p.settings_page
            .as_deref()
            .unwrap_or(crate::themes::DEFAULT_SETTINGS)
            .to_vec()
    });
    let mut body = stack().gap(px(22.));
    // Only merge adjacent rows so a theme can reorder or omit individual settings.
    for part in items.chunk_by(|a, b| settings_group(a) == settings_group(b)) {
        let content = part.iter().map(|item| settings_item(s, item));
        body = match settings_group(&part[0]) {
            Some(title) => body.child(list::group(title, list::entries(content))),
            None => body.children(content),
        };
    }
    scrolled(body)
}

pub(super) fn page(s: State, page: Page) -> View {
    match page {
        Page::Core => core(s),
        Page::Tun => tun(s),
        Page::Proxy => proxy(s),
        Page::Dns => dns(s),
        Page::Sniffer => sniffer(s),
        _ => settings(s),
    }
}
