use super::*;
mod capture;
use crate::config::mitm::{self as cfg, Field, ModuleDraft, ModuleSource};
use crate::engine::{mitm::Request, tools::Tool};
use settings::list::{self, Badge};

fn action(request: Request) -> Action {
    Action::Tool(Tool::Mitm(request))
}

fn flag_enabled(s: State) -> bool {
    s.config().is_some_and(|c| cfg::enabled(&c.control))
}

fn mitm_switch(
    s: State,
    title: &'static str,
    get: impl Fn() -> bool + Copy + 'static,
    on_toggle: impl Fn(bool) + 'static,
) -> View {
    list::switch(title, get, move || on_toggle(!get())).disabled(move || s.busy.get())
}

fn link_row(
    title: &'static str,
    detail: &'static str,
    value: impl Fn() -> String + 'static,
    open: impl Fn() + 'static,
) -> View {
    let trailing = row()
        .max_w(relative(0.60))
        .child(label(value).text_color(muted()).truncate())
        .child(list::chevron());
    list::action(title, open).child(list::item(title, detail, trailing))
}

fn host_summary(items: &[String]) -> String {
    match items.len() {
        0 => "未配置".into(),
        1 => items[0].clone(),
        2 => format!("{}, {}", items[0], items[1]),
        n => format!("{} 项 · {}, …", n, items[0]),
    }
}

fn open_field(s: State, field: Field) {
    if let Some(st) = s.status.get_untracked() {
        s.close();
        s.draft.set(field.format(&st.config.control));
        s.panel.set(Some(Panel::MitmField(st.revision, field)));
    }
}

fn open_module(s: State, index: Option<usize>) {
    if let Some(st) = s.status.get_untracked() {
        s.close();
        s.panel.set(Some(Panel::MitmModule(st.revision, index)));
    }
}

fn enable_section(s: State) -> View {
    let switch = mitm_switch(
        s,
        "启用 MITM",
        move || flag_enabled(s),
        move |on| {
            let act = Action::Change(Change::Set(json!({"mitm": {"enable": on}})));
            if on {
                s.confirm_action(
                    "启用 MITM",
                    "内核将按下方主机名与模块拦截匹配流量。MITM 配置仅保存在本机内核配置中，不会随订阅、覆写或备份同步。",
                    "启用 MITM",
                    act,
                );
            } else {
                s.send(act);
            }
        },
    );
    let panel = list::panel().child(list::entry(
        Badge::Violet.icon(Page::Mitm.path()),
        list::item(
            "启用 MITM",
            "拦截并按规则解密或改写匹配主机的 HTTP / HTTPS 流量",
            switch,
        ),
    ));
    let status_note = dynamic_view(move || {
        let Some(c) = s.config() else { return view() };
        if !cfg::enabled(&c.control) {
            return view();
        }
        let ca = s.mitm_ca.get();
        let decrypt_tls = cfg::decrypt_tls(&c.control);
        let allow_untrusted = cfg::decrypt_untrusted(&c.control);
        let msg = if !s.running() {
            Some("启动内核后生效。".to_owned())
        } else if let Some(problem) = ca.problem {
            Some(problem)
        } else if decrypt_tls && !allow_untrusted && !ca.exists {
            Some(
                "尚未创建本机 CA，当前已自动跳过 HTTPS 解密。请先创建并信任本机 CA，或开启「本机未信任时也解密」。"
                    .to_owned(),
            )
        } else if decrypt_tls && !allow_untrusted && !ca.trusted {
            Some(
                "本机系统尚未信任该 CA，HTTPS 解密已自动暂停。可点击下方「安装并信任 CA」，或开启「本机未信任时也解密」。"
                    .to_owned(),
            )
        } else {
            None
        };
        match msg {
            Some(text) => view().child(list::note(text)),
            None => view(),
        }
    });
    view().gap(px(6.)).child(panel).child(status_note)
}

fn certificate_section(s: State) -> View {
    use crate::engine::mitm::Certificate;
    let request = move |op| action(Request::Certificate(op));
    let status_line = dynamic_view(move || {
        let ca = s.mitm_ca.get();
        let (color, headline, detail) = if let Some(problem) = &ca.problem {
            (danger(), "CA 文件异常".to_owned(), problem.clone())
        } else if !ca.exists {
            (
                muted(),
                "尚未创建本机 CA".to_owned(),
                if s.running() {
                    "点击下方按钮在当前内核工作目录生成独立 CA 证书与私钥。".to_owned()
                } else {
                    "启动内核后可创建本机 CA 并签发自检证书。".to_owned()
                },
            )
        } else if ca.trusted {
            (
                good(),
                "本机 CA · 系统已信任".to_owned(),
                ca.short_fingerprint()
                    .map(|fp| format!("SHA-256  {fp}"))
                    .unwrap_or_default(),
            )
        } else {
            (
                accent(),
                "本机 CA · 系统未信任".to_owned(),
                ca.short_fingerprint()
                    .map(|fp| format!("SHA-256  {fp}"))
                    .unwrap_or_default(),
            )
        };
        row().gap(px(10.)).items_center().child(dot(color)).child(
            view()
                .flex_1()
                .min_w(px(0.))
                .gap(px(2.))
                .child(label(headline).font_weight(FontWeight::MEDIUM))
                .child(secondary(detail).truncate()),
        )
    });

    let actions = dynamic_view(move || {
        let ca = s.mitm_ca.get();
        let running = s.running();
        let create = move || {
            let note = "证书和私钥将保存在当前内核工作目录，已有文件会阻止创建。不会修改系统信任。";
            s.confirm_action(
                "创建本机 CA",
                note,
                "创建本机 CA",
                request(Certificate::Create),
            )
        };
        let export = move || {
            library::save_as(s, "concord-ca.crt", move |path| {
                if s.viewing(Page::Mitm) {
                    s.send(request(Certificate::Export(path)))
                }
            })
        };
        let check_localhost = move || {
            let note = "将用已有 CA 为 localhost 签发测试证书，仅显示指纹，不发送网络请求。";
            s.confirm_action(
                "本机签发自检",
                note,
                "签发测试证书",
                request(Certificate::TestLocalhost),
            )
        };
        let install_trust = move || {
            let note = match os() {
                nsh_core::platform::Os::MacOs => {
                    "将本机 MITM 公开证书安装到当前账户的 macOS 登录钥匙串并设为始终信任，将弹出密码或触控 ID 确认窗口。私钥仅留在工作目录，随时可在此移除信任。"
                }
                nsh_core::platform::Os::Windows => {
                    "将本机 MITM 公开证书安装到当前用户的「受信任的根证书颁发机构」，将弹出 Windows 安全确认窗口。私钥仅留在工作目录，随时可在此移除信任。"
                }
                _ => {
                    "将通过 pkexec 请求管理员授权，把本机 MITM 公开证书写入系统信任存储并刷新证书束。私钥仅留在工作目录，随时可在此移除信任。"
                }
            };
            s.confirm_action(
                "安装并信任本机 CA",
                note,
                "安装并信任",
                Action::InstallMitmCaTrust,
            )
        };
        let remove_trust = move || {
            let note = "将从系统信任库撤销并删除当前本机 MITM 公开 CA 证书，不会删除工作目录中的证书和私钥。若未开启「本机未信任时也解密」，HTTPS 解密将立即暂停。";
            s.confirm_destructive(
                "移除系统 CA 信任",
                note,
                "移除信任",
                Action::UninstallMitmCaTrust,
            )
        };
        let mut bar = row().flex_wrap().gap(px(8.));
        if !ca.exists {
            bar = bar.child(primary_button("创建本机 CA", create).disabled(move || !running));
        } else {
            if !ca.trusted {
                bar = bar.child(
                    primary_button("安装并信任 CA", install_trust).disabled(move || s.busy.get()),
                );
            }
            bar = bar.child(button("导出公开 CA", export)).child(
                button("重新检测信任", move || s.send(Action::RefreshMitmCa))
                    .disabled(move || s.busy.get()),
            );
            if ca.trusted {
                bar =
                    bar.child(button("移除系统信任", remove_trust).disabled(move || s.busy.get()));
            }
        }
        if running {
            bar = bar.child(button("查看 CA 信息", move || {
                s.send(request(Certificate::Info))
            }));
            if ca.exists {
                bar = bar.child(button("本机签发自检", check_localhost));
            }
        }
        bar
    });

    view()
        .gap(px(6.))
        .child(list::group(
            "证书",
            list::form().child(status_line).child(actions),
        ))
        .child(list::note(
            "私钥仅留在内核工作目录（mitm/ca.key），不会导出或写入系统。点击「安装并信任 CA」会弹出系统授权窗口；也可导出公开 CA 手动安装到其他设备。",
        ))
}

fn modules_section(s: State) -> View {
    let modules_row = link_row(
        "模块列表",
        "管理已导入的本地模块与内联模块",
        move || {
            let Some(c) = s.config() else {
                return String::new();
            };
            let items = cfg::modules(&c.control);
            if items.is_empty() {
                "未添加".into()
            } else {
                let enabled = items
                    .iter()
                    .filter(|item| item["enabled"].as_bool().unwrap_or(true))
                    .count();
                if enabled == items.len() {
                    format!("{} 个模块", items.len())
                } else {
                    format!("{enabled}/{} 已启用", items.len())
                }
            }
        },
        move || s.follow_card(Page::MitmModules),
    );

    let policy_row = link_row(
        "策略映射",
        "将模块内的策略名映射到本机节点或代理组",
        move || {
            let Some(c) = s.config() else {
                return String::new();
            };
            let pairs = cfg::module_policy(&c.control);
            if pairs.is_empty() {
                "未配置".into()
            } else {
                format!("已配置 {} 项", pairs.len())
            }
        },
        move || open_field(s, Field::ModulePolicy),
    );

    list::group("模块", list::rows([modules_row, policy_row]))
}

pub(super) fn modules_page(s: State) -> View {
    let offset = signal(0usize);
    let import_local = move || {
        library::pick(s, "导入本地模块", false, move |path| {
            if s.viewing(Page::Mitm) || s.viewing(Page::MitmModules) {
                s.change(Change::MitmImportModule(path));
            }
        })
    };
    let toolbar = row()
        .flex_wrap()
        .gap(px(8.))
        .child(primary_button("导入本地模块", import_local))
        .child(button("新建内联模块", move || open_module(s, None)))
        .child(when(
            move || s.running(),
            move || {
                button("查看模块状态", move || {
                    s.send(action(Request::Modules))
                })
            },
        ));

    let list_view = dynamic_view(move || {
        let Some(st) = s.status.get() else {
            return view();
        };
        let revision = st.revision;
        let configured = cfg::modules(&st.config.control);
        let live = s.modules.get();
        let mut body = view().gap(px(10.));
        if live.as_ref().is_some_and(|l| l.requested) {
            body = body.child(list::note(
                "已提交刷新请求。下载在后台进行，可再次查看模块状态。",
            ));
        }
        let count = configured.len();
        if count == 0 {
            let detail = if live.as_ref().is_some_and(|l| !l.rows.is_empty()) {
                "运行配置已加载模块，但当前本机模块列表为空。"
            } else {
                "支持导入本地 Surge / Loon / Quantumult X / Stash 模块，或新建内联模块。"
            };
            return body.child(
                list::panel().child(
                    list::form()
                        .py(px(24.))
                        .items_center()
                        .gap(px(6.))
                        .child(label("尚未添加模块").font_weight(FontWeight::MEDIUM))
                        .child(secondary(detail)),
                ),
            );
        }
        const PAGE: usize = 12;
        let start = offset.get().min(count.saturating_sub(1) / PAGE * PAGE);
        let end = (start + PAGE).min(count);
        let mut rows_vec = Vec::with_capacity(end - start);
        for (i, item) in configured[start..end].iter().enumerate() {
            let idx = start + i;
            let raw_name = string(item, "name");
            let display_name = if raw_name.trim().is_empty() {
                format!("本机模块 #{}", idx + 1)
            } else {
                raw_name.to_owned()
            };
            let enabled = item["enabled"].as_bool().unwrap_or(true);
            let source_label =
                if let Some(path) = item["path"].as_str().filter(|p| !p.trim().is_empty()) {
                    format!("文件 · {path}")
                } else {
                    "内联模块".to_owned()
                };
            let live_match = live
                .as_ref()
                .and_then(|l| l.rows.iter().find(|r| r.label == display_name));
            let subtitle = match live_match {
                Some(row) => format!("{source_label} · {}", row.summary),
                None if !enabled => format!("{source_label} · 已停用"),
                None => source_label,
            };
            let toggle_name = display_name.clone();
            let toggle = list::switch(
                "启用模块",
                move || enabled,
                move || {
                    s.change(Change::MitmToggleModule {
                        revision,
                        index: idx,
                        enabled: !enabled,
                    })
                },
            )
            .label(format!("切换模块 {toggle_name}"))
            .disabled(move || s.busy.get());

            let remove_name = display_name.clone();
            let mut controls = row()
                .flex_wrap()
                .gap(px(8.))
                .items_center()
                .child(toggle)
                .child(button("编辑", move || open_module(s, Some(idx))));
            if let Some(target) = live_match.and_then(|r| r.refresh.clone()) {
                let refresh_name = display_name.clone();
                controls = controls.child(button("刷新资源", move || {
                    let message = format!(
                        "内核将重新请求「{refresh_name}」在本机配置的资源，更新内容可能改变规则或脚本。仅刷新可信模块。"
                    );
                    s.confirm_action(
                        "刷新模块资源",
                        message,
                        "刷新资源",
                        action(Request::Fetch(target.clone())),
                    )
                }));
            }
            controls = controls.child(button("移除", move || {
                s.confirm_destructive(
                    "移除模块",
                    format!(
                        "将从本机 mitm.modules 列表中移除「{remove_name}」，不会删除磁盘上的原始模块文件。"
                    ),
                    "移除模块",
                    Action::Change(Change::MitmRemoveModule {
                        revision,
                        index: idx,
                    }),
                )
            }));
            let row_line = row()
                .flex_wrap()
                .min_h(px(54.))
                .py(px(10.))
                .gap(px(10.))
                .items_center()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(180.))
                        .gap(px(3.))
                        .child(
                            label(display_name.clone())
                                .font_weight(FontWeight::MEDIUM)
                                .truncate(),
                        )
                        .child(secondary(subtitle).truncate()),
                )
                .child(controls);
            rows_vec.push(row_line);
        }
        body = body.child(list::rows(rows_vec));
        if count > PAGE {
            body = body.child(
                row()
                    .child(
                        button("上一页", move || offset.set(start.saturating_sub(PAGE)))
                            .disabled(move || start == 0),
                    )
                    .child(secondary(format!("{}–{} / {count}", start + 1, end)))
                    .child(
                        button("下一页", move || offset.set(end)).disabled(move || end >= count),
                    ),
            );
        }
        body
    });

    scrolled(
        stack()
            .gap(px(12.))
            .child(toolbar)
            .child(list_view)
            .child(list::note(
                "模块仅保存在本机内核配置中，不会随订阅、覆写或备份同步。修改模块后若内核正在运行将自动重载配置。",
            )),
    )
}

fn hostname_section(s: State) -> View {
    let include = link_row(
        "解密主机名",
        "需要拦截与解密的主机名列表",
        move || {
            s.config()
                .map(|c| host_summary(&cfg::hostnames(&c.control)))
                .unwrap_or_default()
        },
        move || open_field(s, Field::Hostname),
    );
    let exclude = link_row(
        "排除主机名",
        "强制排除的主机名，可覆盖模块带入的条目",
        move || {
            s.config()
                .map(|c| host_summary(&cfg::hostnames_disabled(&c.control)))
                .unwrap_or_default()
        },
        move || open_field(s, Field::HostnameDisabled),
    );
    view()
        .gap(px(6.))
        .child(list::group("主机名", list::rows([include, exclude])))
        .child(list::note(
            "支持 * 与 ? 通配符、端口限定（如 api.example.com:8443）及前缀 - 排除，按顺序优先生效。",
        ))
}

fn options_section(s: State) -> View {
    let skip_verify_get = move || {
        s.config()
            .is_some_and(|c| cfg::skip_server_cert_verify(&c.control))
    };
    let skip_verify = list::item(
        "跳过服务器证书验证",
        "不校验上游目标服务器的 TLS 证书，仅限调试可信目标",
        mitm_switch(
            s,
            "跳过服务器证书验证",
            skip_verify_get,
            move |on| {
                let act = Action::Change(Change::Set(
                    json!({"mitm": {"skip-server-cert-verify": on}}),
                ));
                if on {
                    s.confirm_destructive(
                    "跳过服务器证书验证",
                    "开启后内核将接受任意上游服务器证书，可能遭受中间人攻击。如只需放行个别域名，可使用「按主机名跳过验证」。",
                    "跳过证书验证",
                    act,
                );
                } else {
                    s.send(act);
                }
            },
        ),
    );

    let skip_hosts = link_row(
        "按主机名跳过验证",
        "全局验证开启时，仅跳过此处指定主机的服务器证书验证",
        move || {
            s.config()
                .map(|c| host_summary(&cfg::skip_verify_hostnames(&c.control)))
                .unwrap_or_default()
        },
        move || open_field(s, Field::SkipVerifyHostname),
    );

    let block_quic_get = move || s.config().is_none_or(|c| cfg::auto_quic_block(&c.control));
    let block_quic = list::item(
        "阻止 QUIC",
        "自动阻断匹配主机的 QUIC（UDP 443），促使客户端回退至 TCP/TLS 以便解密",
        mitm_switch(s, "阻止 QUIC", block_quic_get, move |on| {
            s.change(Change::Set(json!({"mitm": {"auto-quic-block": on}})));
        }),
    );

    let h2_get = move || s.config().is_some_and(|c| cfg::h2(&c.control));
    let h2_row = list::item(
        "HTTP/2",
        "向客户端协商提供 HTTP/2 协议支持",
        mitm_switch(s, "HTTP/2", h2_get, move |on| {
            s.change(Change::Set(json!({"mitm": {"h2": on}})));
        }),
    );

    let untrusted_get = move || {
        s.config()
            .is_some_and(|c| cfg::decrypt_untrusted(&c.control))
    };
    let untrusted_row = list::item(
        "本机未信任时也解密",
        "关闭时仅在本机系统已信任 CA 后解密 HTTPS；开启后未信任也强制解密（适合局域网设备或指定 CA 的测试客户端）",
        mitm_switch(s, "本机未信任时也解密", untrusted_get, move |on| {
            let act = Action::Change(Change::Set(json!({"mitm": {cfg::DECRYPT_UNTRUSTED: on}})));
            if on {
                s.confirm_action(
                    "本机未信任时也解密",
                    "开启后即使本机系统尚未信任 CA，内核仍会对匹配主机执行 TLS 解密。未信任该 CA 的本机应用将出现证书错误。",
                    "允许未信任解密",
                    act,
                );
            } else {
                s.send(act);
            }
        }),
    );

    list::group(
        "选项",
        list::rows([skip_verify, skip_hosts, block_quic, h2_row, untrusted_row]),
    )
}

pub(super) fn confirm_script(s: State, review: crate::engine::mitm::Review) {
    s.confirm_action(
        "试运行本机脚本",
        review.description(),
        "试运行脚本",
        action(Request::RunScript(review)),
    )
}

fn script_test(s: State) -> View {
    let name = signal(String::new());
    let check = button("核对脚本", move || {
        s.send(action(Request::ReviewScript(
            name.get_untracked().trim().to_owned(),
        )))
    })
    .disabled(move || name.with(|n| n.trim().is_empty()));
    row()
        .flex_wrap()
        .child(
            field("本机脚本", "mitm.script 中的任务名称", name, false)
                .flex_1()
                .min_w(px(160.)),
        )
        .child(check)
}

fn diagnostics_section(s: State) -> View {
    let expanded = signal(false);
    let pick = move |module| {
        let title = if module {
            "解析本地模块"
        } else {
            "检查 MITM 配置"
        };
        library::pick(s, title, false, move |path| {
            if s.viewing(Page::Mitm) {
                let request = if module {
                    Request::ReadModule(path)
                } else {
                    Request::Validate(path)
                };
                s.send(action(request));
            }
        })
    };
    let is_open = move || expanded.get() || s.http_test.with(Option::is_some);
    let controls = list::form()
        .child(row().child(disclosure(
            "离线检查、脚本试运行与回环抓包",
            is_open,
            move || expanded.update(|v| *v = !*v),
        )))
        .child(when(is_open, move || {
            view()
                .gap(px(10.))
                .child(secondary(
                    "离线检查本地文件，不启用拦截；回环测试使用独立内核，离开本页自动停止并清理。",
                ))
                .child(
                    row()
                        .flex_wrap()
                        .gap(px(8.))
                        .child(button("检查 MITM 配置", move || pick(false)))
                        .child(button("解析本地模块", move || pick(true))),
                )
                .child(when(move || s.running(), move || script_test(s)))
                .child(capture::controls(s))
        }));
    list::group("诊断与测试", controls)
}

pub(super) fn page(s: State) -> View {
    scrolled(
        stack()
            .gap(px(12.))
            .child(enable_section(s))
            .child(certificate_section(s))
            .child(modules_section(s))
            .child(hostname_section(s))
            .child(options_section(s))
            .child(diagnostics_section(s)),
    )
}

pub(super) trait MitmFieldUi {
    fn title(self) -> &'static str;
    fn hint(self) -> &'static str;
    fn note(self) -> &'static str;
    fn save_label(self) -> &'static str;
}

impl MitmFieldUi for Field {
    fn title(self) -> &'static str {
        match self {
            Self::Hostname => "解密主机名",
            Self::HostnameDisabled => "排除主机名",
            Self::SkipVerifyHostname => "按主机名跳过验证",
            Self::ModulePolicy => "模块策略映射",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::Hostname => {
                "每行或逗号分隔一项，例如：\n*.example.com\n-login.example.com\napi.example.net:8443"
            }
            Self::HostnameDisabled => {
                "每行或逗号分隔一项，例如：\nlogin.example.com\n*.bank.example.com"
            }
            Self::SkipVerifyHostname => {
                "每行或逗号分隔一项，例如：\nselfsigned.local\n192.168.1.1:8443"
            }
            Self::ModulePolicy => {
                "每行一条「模块策略 = 目标节点或代理组」，例如：\nPROXY = 节点选择"
            }
        }
    }

    fn note(self) -> &'static str {
        match self {
            Self::Hostname => {
                "支持 * 和 ? 通配、:端口（:0 表示任意端口）及前缀 - 排除，按顺序优先生效。留空表示清空。"
            }
            Self::HostnameDisabled => {
                "此列表中的主机名会从最终解密列表中移除，可覆盖模块引入的域名。"
            }
            Self::SkipVerifyHostname => {
                "仅对此列表命中的上游主机跳过证书验证，其余主机仍保持严格校验。"
            }
            Self::ModulePolicy => "模块中声明的策略名（如 PROXY）会映射为右侧指定的节点或代理组。",
        }
    }

    fn save_label(self) -> &'static str {
        match self {
            Self::Hostname => "保存主机名",
            Self::HostnameDisabled => "保存排除主机名",
            Self::SkipVerifyHostname => "保存跳过验证列表",
            Self::ModulePolicy => "保存策略映射",
        }
    }
}

pub(super) fn field_editor(s: State, revision: u64, field: Field) -> View {
    let save = forms::submit(s, field.save_label(), move || {
        s.change(Change::MitmField(revision, field, s.draft.get_untracked()));
    });
    let body = view()
        .flex_1()
        .min_h(px(0.))
        .gap_3()
        .child(
            area(field.title(), field.hint(), s.draft)
                .flex_1()
                .min_h(px(120.)),
        )
        .child(secondary(field.note()).flex_shrink_0());
    let footer_hint = if flag_enabled(s) && s.running() {
        "保存后将重载内核配置"
    } else {
        "仅保存在本机内核配置中，不随备份同步"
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

pub(super) fn module_editor(s: State, revision: u64, index: Option<usize>) -> View {
    let initial = index
        .and_then(|i| {
            s.config()
                .and_then(|c| cfg::modules(&c.control).get(i).map(ModuleDraft::from_value))
        })
        .unwrap_or_else(ModuleDraft::empty_inline);
    let is_path_initial = matches!(initial.source, ModuleSource::Path(_));
    let (init_path, init_text) = match initial.source {
        ModuleSource::Path(p) => (p, String::new()),
        ModuleSource::Text(t) => (String::new(), t),
    };
    let name = signal(initial.name);
    let enabled = signal(initial.enabled);
    let use_path = signal(is_path_initial);
    let path = signal(init_path);
    let text = signal(init_text);
    let arguments = signal(initial.arguments);
    let user_agent = signal(initial.user_agent);

    let title = if index.is_some() {
        "编辑 MITM 模块"
    } else {
        "新建 MITM 模块"
    };
    let save_label = if index.is_some() {
        "保存模块"
    } else {
        "添加模块"
    };

    let save = forms::submit(s, save_label, move || {
        let source = if use_path.get_untracked() {
            ModuleSource::Path(path.get_untracked())
        } else {
            ModuleSource::Text(text.get_untracked())
        };
        let draft = ModuleDraft {
            name: name.get_untracked(),
            enabled: enabled.get_untracked(),
            source,
            arguments: arguments.get_untracked(),
            user_agent: user_agent.get_untracked(),
        };
        s.change(Change::MitmModule {
            revision,
            index,
            draft,
        });
    });

    let mode_row = row()
        .gap(px(8.))
        .child(chip(
            "内联内容",
            move || !use_path.get(),
            move || use_path.set(false),
        ))
        .child(chip(
            "本地路径",
            move || use_path.get(),
            move || use_path.set(true),
        ))
        .child(spacer())
        .child(secondary("启用"))
        .child(list::switch(
            "启用此模块",
            move || enabled.get(),
            move || enabled.update(|v| *v = !*v),
        ));

    let body = scroll()
        .fade_edges()
        .flex_1()
        .min_h(px(0.))
        .child(
            view()
                .gap(px(12.))
                .pb(px(4.))
                .child(
                    view()
                        .gap(px(6.))
                        .child(secondary("模块名称"))
                        .child(text_field("模块名称", "在配置中保持唯一", name, false, true)),
                )
                .child(mode_row)
                .child(
                    when(
                        move || use_path.get(),
                        move || {
                            view()
                                .gap(px(6.))
                                .child(field(
                                    "相对路径（位于工作目录 mitm/ 下）",
                                    "modules/example.sgmodule",
                                    path,
                                    false,
                                ))
                                .child(secondary(
                                    "建议使用「导入本地模块」自动复制到工作目录 mitm/modules/。",
                                ))
                        },
                    )
                    .otherwise(move || {
                        view()
                            .gap(px(6.))
                            .child(secondary("模块内容（Surge / Loon / QX / Stash）"))
                            .child(
                                area(
                                    "模块内容（Surge / Loon / QX / Stash）",
                                    "#!name=示例\n[MITM]\nhostname = %APPEND% api.example.com\n[URL Rewrite]\n^https://ads\\.example\\.com/ _ reject",
                                    text,
                                )
                                .flex_none()
                                .min_h(px(140.))
                                .h(px(160.)),
                            )
                    }),
                )
                .child(
                    view()
                        .gap(px(6.))
                        .child(secondary("模块参数（可选）"))
                        .child(
                            area(
                                "模块参数（可选）",
                                "YAML 映射或「键 = 值」，例如：\nregion: us",
                                arguments,
                            )
                            .flex_none()
                            .min_h(px(76.))
                            .h(px(84.)),
                        ),
                )
                .child(field(
                    "下载资源 User-Agent（可选）",
                    "留空使用全局默认",
                    user_agent,
                    false,
                )),
        );

    let footer_hint = if flag_enabled(s) && s.running() {
        "保存后将重载内核配置"
    } else {
        "仅保存在本机内核配置中"
    };

    forms::framed_dialog(
        s,
        title,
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
