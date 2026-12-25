//! Plugins management page (Node right-click plugins + cpx-plugin/2 airport plugins)
//! and structured modal view for node plugin results.
use super::*;
use crate::engine::plugins::{
    BadgeTone, NodePlugin, NodePluginResult, PluginAction, ProviderPlugin, ProviderStatus,
};
use nsh_core::file_dialog::{FileFilter, OpenDialog};
use std::sync::Arc;

fn pick_file(
    title: &'static str,
    ext: &'static str,
    send: impl FnOnce(std::path::PathBuf) + 'static,
) {
    spawn(async move {
        let dialog = OpenDialog::files()
            .title(title)
            .filter(FileFilter::new(ext, [ext]));
        if let Ok(Some(paths)) = pick_paths(dialog).await
            && let Some(path) = paths.into_iter().next()
        {
            send(path);
        }
    });
}

fn badge_view(label_text: String, tone: BadgeTone) -> View {
    let fg_color = match tone {
        BadgeTone::Good => good(),
        BadgeTone::Warn => accent(),
        BadgeTone::Danger => danger(),
        BadgeTone::Neutral => muted(),
    };
    view()
        .px(px(8.))
        .py(px(3.))
        .rounded(px(999.))
        .bg(inset())
        .child(
            label(label_text)
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(fg_color),
        )
}

fn node_plugin_row(s: State, plugin: NodePlugin) -> View {
    let id_toggle = plugin.id.clone();
    let id_remove = plugin.id.clone();
    let enabled = plugin.enabled;
    let builtin = plugin.builtin;
    let name = plugin.name.clone();
    let desc = if plugin.description.is_empty() {
        format!("ID: {}", plugin.id)
    } else {
        plugin.description.clone()
    };
    let mut actions = row().gap(px(8.)).items_center();
    if !builtin {
        let name_del = name.clone();
        actions = actions.child(
            button("删除", move || {
                s.confirm(
                    format!("删除「{name_del}」"),
                    "删除后该自定义节点插件将从右键菜单移除。",
                    Action::Plugin(PluginAction::RemoveNodePlugin(id_remove.clone())),
                );
            })
            .disabled(move || s.busy.get()),
        );
    }
    actions = actions.child(
        toggle(
            "切换节点插件",
            move || enabled,
            move || {
                s.send(Action::Plugin(PluginAction::ToggleNodePlugin(
                    id_toggle.clone(),
                    !enabled,
                )))
            },
        )
        .label(format!("切换节点插件 {name}"))
        .disabled(move || s.busy.get()),
    );
    row()
        .py(px(10.))
        .gap(px(12.))
        .items_center()
        .child(
            view()
                .flex_1()
                .min_w(px(0.))
                .gap(px(3.))
                .child(
                    row()
                        .gap(px(6.))
                        .items_center()
                        .child(label(name).font_weight(FontWeight::MEDIUM).truncate())
                        .child(badge_view(
                            if builtin {
                                "内置".into()
                            } else {
                                "自定义 JS".into()
                            },
                            if builtin {
                                BadgeTone::Neutral
                            } else {
                                BadgeTone::Good
                            },
                        )),
                )
                .child(secondary(desc).text_size(px(12.)).truncate()),
        )
        .child(actions)
}

fn node_plugins_tab(s: State) -> View {
    let header = card().p(px(16.)).gap(px(10.)).child(
        row()
            .gap(px(12.))
            .items_center()
            .child(
                view()
                    .flex_1()
                    .gap(px(4.))
                    .child(heading("右键节点插件"))
                    .child(secondary(
                        "在「代理组」页面右键任意节点，即可快速调用已启用的插件探测出口纯净度、Google 送中与流媒体解锁。支持点击导入或直接拖入 .js 脚本。",
                    )),
            )
            .child(
                primary_button("导入 JS 插件", move || {
                    pick_file("选择节点插件 (.js)", "js", move |path| {
                        s.send(Action::Plugin(PluginAction::ImportNodePlugin(path)));
                    });
                })
                .disabled(move || s.busy.get()),
            ),
    );

    let list = dynamic(move || {
        let snapshot = s.plugins.get();
        let builtins: Vec<_> = snapshot
            .node_plugins
            .iter()
            .filter(|p| p.builtin)
            .cloned()
            .collect();
        let custom: Vec<_> = snapshot
            .node_plugins
            .iter()
            .filter(|p| !p.builtin)
            .cloned()
            .collect();

        let mut builtin_card = card()
            .p(px(16.))
            .gap(px(2.))
            .child(secondary("内置探测插件").text_size(px(12.)).mb(px(4.)));
        for (idx, plugin) in builtins.into_iter().enumerate() {
            if idx > 0 {
                builtin_card = builtin_card.child(view().h(px(1.)).bg(border()));
            }
            builtin_card = builtin_card.child(node_plugin_row(s, plugin));
        }

        let mut custom_card = card()
            .p(px(16.))
            .gap(px(2.))
            .child(secondary("自定义脚本插件").text_size(px(12.)).mb(px(4.)));
        if custom.is_empty() {
            custom_card = custom_card.child(
                secondary("尚未导入自定义节点脚本。脚本需调用 defineNodePlugin({ id, name, description, needs: ['exit', 'services'], run(ctx) { ... } })。")
                    .py(px(8.)),
            );
        } else {
            for (idx, plugin) in custom.into_iter().enumerate() {
                if idx > 0 {
                    custom_card = custom_card.child(view().h(px(1.)).bg(border()));
                }
                custom_card = custom_card.child(node_plugin_row(s, plugin));
            }
        }

        view().gap(px(12.)).child(builtin_card).child(custom_card)
    });

    view().gap(px(12.)).child(header).child(list)
}

fn provider_card(s: State, provider: ProviderPlugin) -> View {
    let id_login = provider.id.clone();
    let id_refresh = provider.id.clone();
    let id_remove = provider.id.clone();
    let name = provider.name.clone();
    let name_del = provider.name.clone();
    let tone = match provider.status {
        ProviderStatus::Active => BadgeTone::Good,
        ProviderStatus::Pending => BadgeTone::Neutral,
        ProviderStatus::NeedsRelogin => BadgeTone::Warn,
    };
    let login_label = match provider.status {
        ProviderStatus::Pending => "浏览器登录",
        ProviderStatus::Active => "重新登录",
        ProviderStatus::NeedsRelogin => "重新登录",
    };

    let mut info = view().flex_1().min_w(px(0.)).gap(px(4.)).child(
        row()
            .gap(px(8.))
            .items_center()
            .child(label(name).font_weight(FontWeight::MEDIUM).truncate())
            .child(badge_view(provider.status.label().into(), tone)),
    );
    if !provider.description.is_empty() {
        info = info.child(secondary(provider.description.clone()).text_size(px(12.)));
    }
    if !provider.site.is_empty() {
        info = info.child(secondary(format!("官网：{}", provider.site)).text_size(px(11.5)));
    }
    if let Some(err) = &provider.last_error {
        info = info.child(
            label(format!("最近错误：{err}"))
                .text_size(px(11.5))
                .text_color(danger()),
        );
    }

    let mut btns = row().gap(px(8.)).items_center();
    if provider.status == ProviderStatus::Active {
        btns = btns.child(
            primary_button("更新订阅", move || {
                s.send(Action::Plugin(PluginAction::RefreshProvider(
                    id_refresh.clone(),
                )));
            })
            .disabled(move || s.busy.get()),
        );
    }
    btns = btns
        .child(
            button(login_label, move || {
                s.send(Action::Plugin(PluginAction::LoginProvider(
                    id_login.clone(),
                )));
            })
            .disabled(move || s.busy.get()),
        )
        .child(
            button("卸载", move || {
                s.confirm(
                    format!("卸载「{name_del}」"),
                    "将尝试解绑当前设备并移除关联的机场插件订阅与本地密钥。",
                    Action::Plugin(PluginAction::RemoveProvider(id_remove.clone())),
                );
            })
            .disabled(move || s.busy.get()),
        );

    card()
        .p(px(16.))
        .child(row().gap(px(12.)).items_center().child(info).child(btns))
}

fn mesl_provider_card(s: State) -> View {
    dynamic_view(move || {
        let snap = s.plugins.get();
        let enabled = snap.mesl_enabled;
        let logged_in = snap.mesl_logged_in;
        let email = snap.mesl_email.clone();
        let status_label = if logged_in {
            if email.is_empty() {
                "已登录".to_owned()
            } else {
                format!("已登录 · {email}")
            }
        } else {
            "未登录".to_owned()
        };
        let status_tone = if logged_in {
            BadgeTone::Good
        } else {
            BadgeTone::Neutral
        };
        let mut right = row().gap(px(8.)).items_center();
        if logged_in {
            right = right.child(
                button("清除登录", move || {
                    s.send(Action::Plugin(PluginAction::LogoutMesl))
                })
                .disabled(move || s.busy.get()),
            );
        }
        right = right.child(
            toggle(
                "启用 MESL 订阅登录",
                move || s.plugins.get().mesl_enabled,
                move || {
                    let next = !s.plugins.get_untracked().mesl_enabled;
                    s.send(Action::Plugin(PluginAction::ToggleMesl(next)));
                },
            )
            .disabled(move || s.busy.get()),
        );
        card().p(px(16.)).child(
            row()
                .gap(px(12.))
                .items_center()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.))
                        .gap(px(4.))
                        .child(
                            row()
                                .gap(px(8.))
                                .items_center()
                                .child(heading("MESL 订阅登录"))
                                .child(badge_view("内置".into(), BadgeTone::Neutral))
                                .child(badge_view(status_label, status_tone)),
                        )
                        .child(secondary(
                            "自动匹配 em.mesl.cloud / client.meslapp.com 订阅，支持账号密码与二次验证，优先获取现有订阅，失效时自动重新开启并更新。",
                        ))
                        .child(
                            secondary(if enabled {
                                "匹配域名：*.mesl.cloud · *.meslapp.com · 已在订阅列表显示「登录更新」"
                            } else {
                                "匹配域名：*.mesl.cloud · *.meslapp.com · 已停用"
                            })
                            .text_size(px(12.)),
                        ),
                )
                .child(right),
        )
    })
}

fn provider_plugins_tab(s: State) -> View {
    let header = card().p(px(16.)).gap(px(10.)).child(
        row()
            .gap(px(12.))
            .items_center()
            .child(
                view()
                    .flex_1()
                    .gap(px(4.))
                    .child(heading("机场插件（内置 + cpx-plugin/2）"))
                    .child(secondary(
                        "内置 MESL 临时订阅刷新插件，同时支持点击导入或直接拖入服务商分发的 .cpx 描述文件进行 OAuth + Ed25519 订阅同步。",
                    )),
            )
            .child(
                primary_button("导入 .cpx 插件", move || {
                    pick_file("选择机场插件 (.cpx)", "cpx", move |path| {
                        s.send(Action::Plugin(PluginAction::ImportProvider(path)));
                    });
                })
                .disabled(move || s.busy.get()),
            ),
    );

    let list = dynamic(move || {
        let providers = s.plugins.get().providers.clone();
        if providers.is_empty() {
            return card().p(px(20.)).child(
                secondary("尚未安装第三方 .cpx 机场插件。点击右上角「导入 .cpx 插件」添加支持 cpx-plugin/2 的服务商。"),
            );
        }
        let mut box_view = view().gap(px(10.));
        for p in providers {
            box_view = box_view.child(provider_card(s, p));
        }
        box_view
    });

    view()
        .gap(px(12.))
        .child(header)
        .child(mesl_provider_card(s))
        .child(list)
}

fn paths_from_uris(uris: &[String]) -> Vec<std::path::PathBuf> {
    uris.iter()
        .filter_map(|uri| {
            url::Url::parse(uri)
                .ok()
                .and_then(|u| u.to_file_path().ok())
                .or_else(|| {
                    let p = std::path::PathBuf::from(uri);
                    p.is_absolute().then_some(p)
                })
        })
        .collect()
}

pub(super) fn page(s: State) -> View {
    let tab = s.plugins_tab;
    let dragging = signal(false);
    let switcher = row()
        .gap(px(6.))
        .p(px(4.))
        .rounded(px(10.))
        .bg(inset())
        .child(
            control("节点插件", move || tab.set(0))
                .px(px(12.))
                .py(px(6.))
                .rounded(px(8.))
                .bg(move || if tab.get() == 0 { surface() } else { inset() })
                .child(
                    label("节点插件")
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(move || if tab.get() == 0 { ink() } else { muted() }),
                ),
        )
        .child(
            control("机场插件", move || tab.set(1))
                .px(px(12.))
                .py(px(6.))
                .rounded(px(8.))
                .bg(move || if tab.get() == 1 { surface() } else { inset() })
                .child(
                    label("机场插件")
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(move || if tab.get() == 1 { ink() } else { muted() }),
                ),
        );

    let drop_banner = dynamic(move || {
        if !dragging.get() {
            return view();
        }
        view()
            .px(px(14.))
            .py(px(10.))
            .rounded(px(10.))
            .bg(tint())
            .border_1()
            .border_color(accent())
            .child(
                label("松开鼠标以导入插件（自动识别 .js 节点插件 / .cpx 机场插件）")
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(accent()),
            )
    });

    view()
        .flex_1()
        .min_h(px(0.))
        .on_file_drag_enter(move || dragging.set(true))
        .on_file_drag_leave(move || dragging.set(false))
        .on_file_drop(move |ev: &nsh_core::prelude::FileDropEvent| {
            dragging.set(false);
            if s.busy.get_untracked() {
                return;
            }
            let paths = paths_from_uris(&ev.uris);
            let mut imported = 0usize;
            for path in paths {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::to_ascii_lowercase);
                match ext.as_deref() {
                    Some("js") => {
                        tab.set(0);
                        s.send(Action::Plugin(PluginAction::ImportNodePlugin(path)));
                        imported += 1;
                    }
                    Some("cpx") => {
                        tab.set(1);
                        s.send(Action::Plugin(PluginAction::ImportProvider(path)));
                        imported += 1;
                    }
                    _ => {}
                }
            }
            if imported == 0 {
                s.error("仅支持拖入 .js 节点插件或 .cpx 机场插件文件".into());
            }
        })
        .child(scrolled(
            view()
                .p(px(18.))
                .gap(px(14.))
                .child(row().child(switcher).child(spacer()))
                .child(drop_banner)
                .child(dynamic(move || {
                    if tab.get() == 0 {
                        node_plugins_tab(s)
                    } else {
                        provider_plugins_tab(s)
                    }
                })),
        ))
}

pub(super) fn loading_panel(
    s: State,
    plugin_id: String,
    plugin_name: String,
    proxy: String,
) -> View {
    let actions = button("检测中…", || {}).disabled(true);
    let body = if plugin_id == crate::engine::plugins::node::BUILTIN_FULL {
        themes::node_service_loading_table()
    } else {
        view()
            .flex_1()
            .min_h(px(0.))
            .items_center()
            .justify_center()
            .gap(px(10.))
            .child(spinner(false))
            .child(secondary(format!("正在通过「{proxy}」执行检测…")))
    };
    forms::content(s, format!("{plugin_name} · {proxy}"), actions, body)
}

pub(super) fn result_panel(s: State, result: Arc<NodePluginResult>) -> View {
    let rerun_id = result.plugin_id.clone();
    let rerun_name = result.plugin_name.clone();
    let rerun_proxy = result.proxy.clone();

    let actions = button("重新探测", move || {
        s.panel.set(Some(Panel::NodePluginLoading {
            plugin_id: rerun_id.clone(),
            plugin_name: rerun_name.clone(),
            proxy: rerun_proxy.clone(),
        }));
        s.send(Action::Plugin(PluginAction::RunNodePlugin {
            plugin_id: rerun_id.clone(),
            proxy: rerun_proxy.clone(),
        }));
    })
    .disabled(move || s.busy.get());

    let body = if !result.services.is_empty() {
        let mut section = view().flex_1().min_h(px(0.)).gap(px(10.));
        if let Some(exit) = &result.exit {
            section = section.child(themes::node_exit_summary(exit));
        }
        if !result.badges.is_empty() {
            let mut badges_row = row().gap(px(6.)).flex_wrap();
            for b in &result.badges {
                badges_row = badges_row.child(badge_view(b.label.clone(), b.tone));
            }
            section = section.child(badges_row);
        }
        section.child(themes::node_service_table(
            &result.services,
            result.exit.as_ref().map(|e| e.ip.as_str()),
        ))
    } else {
        let mut section = view().flex_1().min_h(px(0.)).gap(px(10.));
        if let Some(exit) = &result.exit {
            section = section.child(themes::node_exit_summary(exit));
        } else if !result.badges.is_empty() {
            let mut badges_row = row().gap(px(6.)).flex_wrap();
            for b in &result.badges {
                badges_row = badges_row.child(badge_view(b.label.clone(), b.tone));
            }
            section = section.child(badges_row);
        }
        let mut rows_view = view().gap(px(6.));
        for (k, v) in &result.rows {
            rows_view = rows_view.child(
                row()
                    .h(px(39.))
                    .px(px(10.))
                    .rounded(px(8.))
                    .hover(|v| v.bg(surface()))
                    .gap(px(12.))
                    .items_center()
                    .child(secondary(k.clone()).w(px(110.)).truncate())
                    .child(label(v.clone()).flex_1().min_w(px(0.)).truncate()),
            );
        }
        section.child(scrolled(rows_view))
    };

    forms::content(
        s,
        format!("{} · {}", result.title, result.proxy),
        actions,
        body,
    )
}

pub(super) fn mesl_login_panel(s: State, profile_id: String, profile_name: String) -> View {
    let email = signal(s.plugins.get_untracked().mesl_email.clone());
    let password = signal(String::new());
    let code = signal(String::new());

    let pid_body = profile_id.clone();
    let pname_body = profile_name.clone();
    let body = dynamic_view(move || {
        let active_challenge = s
            .mesl_challenge
            .get()
            .filter(|ch| ch.profile_id == pid_body);
        if let Some(ch) = active_challenge {
            let pid_submit = pid_body.clone();
            let ticket = ch.ticket.clone();
            let kind = ch.kind;
            return view()
                .flex_1()
                .gap(px(14.))
                .child(secondary(format!(
                    "账号需要额外验证才能完成「{}」订阅更新。",
                    pname_body
                )))
                .child(
                    view()
                        .gap(px(6.))
                        .child(secondary(ch.prompt.clone()))
                        .child(text_field("验证码", "输入验证码", code, false, true)),
                )
                .child(spacer())
                .child(
                    row()
                        .gap(px(8.))
                        .justify_end()
                        .child(
                            button("返回重填", move || {
                                code.set(String::new());
                                s.mesl_challenge.set(None);
                            })
                            .disabled(move || s.busy.get()),
                        )
                        .child(
                            primary_button(
                                if s.busy.get() {
                                    "验证中…"
                                } else {
                                    "验证并更新"
                                },
                                move || {
                                    s.send(Action::Plugin(PluginAction::MeslVerify {
                                        profile_id: pid_submit.clone(),
                                        ticket: ticket.clone(),
                                        kind,
                                        code: code.get_untracked(),
                                    }));
                                },
                            )
                            .disabled(move || s.busy.get()),
                        ),
                );
        }

        let pid_submit = pid_body.clone();
        let email_empty = email.get_untracked().trim().is_empty();
        view()
            .flex_1()
            .gap(px(12.))
            .child(secondary(format!(
                "登录 MESL 账号后将自动开启临时订阅、替换「{}」的地址并更新配置（仅保存会话凭据，不保存明文密码）。",
                pname_body
            )))
            .child(
                view()
                    .gap(px(6.))
                    .child(secondary("邮箱"))
                    .child(text_field("邮箱", "name@example.com", email, false, email_empty)),
            )
            .child(secret_field("密码", "输入登录密码", password, !email_empty))
            .child(spacer())
            .child(
                row()
                    .gap(px(8.))
                    .justify_end()
                    .child(button("取消", move || {
                        s.mesl_challenge.set(None);
                        s.close();
                    }))
                    .child(
                        primary_button(
                            if s.busy.get() {
                                "登录中…"
                            } else {
                                "登录并更新"
                            },
                            move || {
                                code.set(String::new());
                                s.send(Action::Plugin(PluginAction::MeslLogin {
                                    profile_id: pid_submit.clone(),
                                    email: email.get_untracked(),
                                    password: password.get_untracked(),
                                }));
                            },
                        )
                        .disabled(move || s.busy.get()),
                    ),
            )
    });

    forms::content_with_back(s, "MESL 登录更新", view(), body, move || {
        s.mesl_challenge.set(None);
        s.close();
    })
}
