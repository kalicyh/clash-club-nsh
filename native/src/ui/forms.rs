use super::*;
use crate::{
    config::wireguard::{self, Fields, Peer},
    storage,
};
use anyhow::{Context, Result};
use library::pick;

pub(super) fn overlay(s: State, value: Panel) -> View {
    let local = matches!(value, Panel::Local(_));
    let (title, width, height) = match &value {
        Panel::Confirm(spec) => (spec.title.clone(), 500., 268.),
        Panel::Services => ("服务状态".into(), 740., 716.),
        Panel::CustomServiceEditor(id) => (
            if id.is_some() {
                "编辑自定义服务"
            } else {
                "新增自定义服务"
            }
            .into(),
            740.,
            740.,
        ),
        Panel::FilterGroupEditor(id) => (
            if id.is_some() {
                "编辑定时筛选代理组"
            } else {
                "新建定时筛选代理组"
            }
            .into(),
            740.,
            720.,
        ),
        Panel::Provider(p) => (p.name.clone(), 590., 380.),
        Panel::RuleTools => ("规则集工具".into(), 590., 340.),
        Panel::Detail(title, ..) => (title.clone(), 720., 510.),
        Panel::Purity(_) => ("节点纯净度检测".into(), 580., 430.),
        Panel::PurityReport(_) => ("纯净度报告".into(), 600., 530.),
        Panel::NodePluginLoading {
            plugin_id,
            plugin_name,
            ..
        } => {
            let full = plugin_id == crate::engine::plugins::node::BUILTIN_FULL;
            (
                plugin_name.clone(),
                if full { 740. } else { 620. },
                if full { 716. } else { 460. },
            )
        }
        Panel::NodePluginResult(res) => (
            res.title.clone(),
            if !res.services.is_empty() { 740. } else { 620. },
            if !res.services.is_empty() { 716. } else { 460. },
        ),
        Panel::MeslLogin { .. } => ("MESL 登录更新".into(), 480., 380.),
        Panel::ConnectionDetail(detail) => (detail.title.clone(), 720., 510.),
        Panel::ConnectionRule(..) => ("添加前置规则".into(), 580., 520.),
        Panel::Rename(..) => ("重命名".into(), 470., 256.),
        Panel::MeshField(_, field) => (field.title().into(), 510., 296.),
        Panel::MeshProxy(..) => ("前置代理".into(), 560., 590.),
        Panel::MitmField(_, field) => (field.title().into(), 580., 420.),
        Panel::MitmModule(_, index) => (
            if index.is_some() {
                "编辑 MITM 模块"
            } else {
                "新建 MITM 模块"
            }
            .into(),
            640.,
            660.,
        ),
        Panel::WebDav => ("WebDAV 设置".into(), 620., 560.),
        Panel::McpConnection => ("MCP 连接设置".into(), 500., 356.),
        Panel::AppUpdate => ("软件更新".into(), 600., 520.),
        Panel::UwpLoopback => ("UWP 应用回环豁免".into(), 720., 640.),
        Panel::UserAgent(id) => (
            if id.is_some() {
                "编辑 User-Agent"
            } else {
                "新增 User-Agent"
            }
            .into(),
            620.,
            336.,
        ),
        Panel::Add(Kind::Profile, _) => ("添加订阅".into(), 580., 392.),
        Panel::Add(Kind::Override, _) => ("添加覆写".into(), 640., 436.),
        Panel::Source(..) => ("订阅设置".into(), 760., 740.),
        Panel::RuleOverrides(..) => ("规则覆写".into(), 1120., 800.),
        Panel::Edit(_) => ("编辑配置".into(), 1120., 900.),
        Panel::WireGuard => ("添加 WireGuard".into(), 890., 750.),
        Panel::Local(_) => ("本地订阅".into(), 920., 790.),
        Panel::Aggregate(_) => ("订阅聚合".into(), 980., 780.),
    };
    let confirm = matches!(value, Panel::Confirm(..));
    let role = if confirm {
        AccessibilityRole::AlertDialog
    } else {
        AccessibilityRole::Dialog
    };
    let dismissible = confirm
        || matches!(
            value,
            Panel::Detail(..)
                | Panel::NodePluginLoading { .. }
                | Panel::NodePluginResult(..)
                | Panel::ConnectionDetail(..)
                | Panel::Services
        );
    let mut backdrop = view()
        .absolute()
        .top(px(0.))
        .left(px(0.))
        .size_full()
        .bg(scrim());
    if dismissible {
        backdrop = backdrop.on_press(move || s.close());
    }
    let adding = matches!(value, Panel::Add(..));
    let app_update = matches!(value, Panel::AppUpdate);
    let framed_modal = matches!(
        value,
        Panel::Add(..)
            | Panel::AppUpdate
            | Panel::Rename(..)
            | Panel::WebDav
            | Panel::Provider(..)
            | Panel::RuleTools
            | Panel::Purity(..)
            | Panel::MeslLogin { .. }
            | Panel::UserAgent(..)
            | Panel::MeshField(..)
            | Panel::MitmField(..)
            | Panel::MitmModule(..)
            | Panel::McpConnection
    );
    let preferred_height = signal(height);
    let current_height = move || {
        let mut preferred = if adding {
            preferred_height.get()
        } else if app_update {
            let has_notes = s.app_update.with(|st| match st {
                crate::engine::update::State::Available { notes, .. }
                | crate::engine::update::State::Manual { notes, .. } => !notes.is_empty(),
                _ => false,
            });
            if has_notes { 520. } else { 296. }
        } else {
            height
        };
        if framed_modal && s.feedback.form_notice.with(Option::is_some) {
            preferred += 56.;
        }
        preferred
    };
    let top = move || {
        let h = window().height.0;
        if adding {
            ((h - 440.) * 0.30).clamp(32., 160.)
        } else {
            ((h - current_height()) * 0.5).max(28.)
        }
    };
    let body = untracked(|| panel(s, value, preferred_height));
    let mut modal_card = transitions::dialog_card()
        .rounded(px(16.))
        .text_color(ink())
        .w(move || px((window().width.0 - 44.).min(width)))
        .h(move || px((window().height.0 - top() - 28.).min(current_height())));
    modal_card = if framed_modal {
        modal_card
            .bg(surface())
            .border_1()
            .border_color(outline())
            .overflow_hidden()
            .child(body)
    } else {
        modal_card
            .bg(style::canvas())
            .p(px(20.))
            .child(body)
            .child(feedback_bar(s))
    };
    view().child(
        nsh_base::dialog()
            .label(title)
            .role(role)
            .animation(transitions::modal())
            .close_on_escape(!local)
            .on_cancel(move || {
                if !local {
                    s.close()
                }
            })
            .child(
                view()
                    .size_full()
                    .items_center()
                    // Expanding advanced fields grows down from the same header.
                    .pt(move || px(top()))
                    .child(backdrop)
                    .child(modal_card),
            ),
    )
}

pub(super) fn submit(s: State, title: &'static str, save: impl Fn() + 'static) -> View {
    let save = std::rc::Rc::new(save);
    let action = save.clone();
    on_key_with(
        "mod+s",
        KeyOptions {
            when: nsh_core::keymap::When::Always,
            ..Default::default()
        },
        move |_| {
            if !s.saving() && !s.busy.get_untracked() {
                action()
            }
        },
    );
    primary_button(title, move || save()).disabled(move || s.saving() || s.busy.get())
}

pub(super) fn back(title: impl Into<String>, go_back: impl Fn() + 'static) -> View {
    row()
        .border_b_1()
        .border_color(border())
        .pb(px(13.))
        .flex_shrink_0()
        .child(
            control("返回", go_back)
                .flex_row()
                .items_center()
                .gap(px(4.))
                .h(px(34.))
                .px(px(6.))
                .hover(|h| h.bg(hover()))
                .child(icon("M15 5l-7 7 7 7", 16., muted()))
                .child(label("返回")),
        )
        .child(divider())
        .child(heading(title.into()).text_size(px(18.)).flex_1().truncate())
}

pub(super) fn framed_dialog(
    s: State,
    title: impl Into<String>,
    hint: impl IntoReactive<SharedString>,
    action: impl IntoElement,
    body: impl IntoElement,
) -> View {
    framed_dialog_with_close(s, title, hint, action, body, "取消", move || s.close())
}

pub(super) fn framed_dialog_with_close(
    s: State,
    title: impl Into<String>,
    hint: impl IntoReactive<SharedString>,
    action: impl IntoElement,
    body: impl IntoElement,
    cancel_label: &'static str,
    on_close: impl Fn() + Copy + 'static,
) -> View {
    let header = row()
        .px(px(20.))
        .py(px(14.))
        .border_b_1()
        .border_color(border())
        .flex_shrink_0()
        .child(
            heading(title.into())
                .text_size(px(16.5))
                .flex_1()
                .truncate(),
        )
        .child(
            icon_button("关闭弹窗", CLOSE_ICON, muted(), on_close)
                .size(px(30.))
                .rounded(px(8.)),
        );
    let footer = row()
        .px(px(20.))
        .py(px(13.))
        .gap(px(10.))
        .border_t_1()
        .border_color(border())
        .flex_shrink_0()
        .child(
            secondary(hint)
                .text_size(px(12.))
                .flex_1()
                .min_w(px(0.))
                .truncate(),
        )
        .child(
            row()
                .gap(px(8.))
                .flex_shrink_0()
                .child(button(cancel_label, on_close))
                .child(action),
        );
    view()
        .flex_1()
        .min_h(px(0.))
        .child(header)
        .child(
            view()
                .flex_1()
                .min_h(px(0.))
                .overflow_hidden()
                .px(px(20.))
                .py(px(16.))
                .disabled(move || s.saving())
                .child(body),
        )
        .child(when(
            move || {
                s.feedback.form_notice.with(Option::is_some) || s.approval.with(Option::is_some)
            },
            move || view().px(px(20.)).pb(px(10.)).child(feedback_bar(s)),
        ))
        .child(footer)
}

pub(super) fn content(
    s: State,
    title: impl Into<String>,
    action: impl IntoElement,
    body: impl IntoElement,
) -> View {
    content_with_back(s, title, action, body, move || s.close())
}

pub(super) fn content_with_back(
    s: State,
    title: impl Into<String>,
    action: impl IntoElement,
    body: impl IntoElement,
    go_back: impl Fn() + 'static,
) -> View {
    view()
        .flex_1()
        .min_h(px(0.))
        .gap_3()
        .child(
            back(title, go_back)
                .child(when(
                    move || s.saving(),
                    move || secondary(move || s.feedback.progress().unwrap_or("正在保存…")),
                ))
                .child(action),
        )
        .child(
            view()
                .flex_1()
                .min_h(px(0.))
                .disabled(move || s.saving())
                .child(body),
        )
}

fn panel(s: State, panel: Panel, preferred_height: Signal<f32>) -> View {
    match panel {
        Panel::Add(kind, initial_mode) => add(s, kind, initial_mode, preferred_height),
        Panel::Aggregate(id) => aggregate::panel(s, id),
        Panel::Local(list) => local::panel(s, list),
        Panel::UserAgent(id) => user_agents::editor(s, id),
        Panel::MeshField(revision, field) => mesh::editor(s, revision, field),
        Panel::MeshProxy(revision, targets) => mesh::picker(s, revision, targets),
        Panel::MitmField(revision, field) => mitm::field_editor(s, revision, field),
        Panel::MitmModule(revision, index) => mitm::module_editor(s, revision, index),
        Panel::RuleOverrides(book, global) => rule_edits::panel(s, book, global),
        Panel::Edit(editor) => {
            let title = match &editor.document {
                Document::App => "应用配置",
                Document::Profile(_) => "订阅配置",
                Document::Override(_) => "覆写配置",
                Document::Rules(_) | Document::GlobalRules => "规则覆写",
                Document::Control => "内核配置",
                Document::Runtime => "运行配置",
            };
            if editor.document == Document::Runtime {
                return detail(s, title.into(), s.draft.get_untracked(), view());
            }
            let is_js_override = matches!(
                &editor.document,
                Document::Override(id)
                    if s.config().is_some_and(|c| {
                        c.item(Kind::Override, id)
                            .is_ok_and(|item| item["ext"] == "js")
                    })
            );
            let hint = match &editor.document {
                Document::Control => {
                    "组网 mesh 和 HTTPS 诊断 mitm 仅从本机内核配置读取，不随备份同步。保存前请检查授权、域名和脚本来源。"
                }
                Document::Rules(_) | Document::GlobalRules => {
                    "使用 prepend、append 和 delete 调整规则。带位置的规则示例为 '1,MATCH,DIRECT'。"
                }
                Document::Profile(_) => {
                    "编辑本地 YAML。远程订阅更新会覆盖此文件，长期修改建议使用覆写。"
                }
                Document::Override(_) if is_js_override => {
                    "JavaScript 覆写支持 main(config, ctx)，可通过只读 ctx.probe（节点探测缓存）和 ctx.plugins 动态筛选与编排代理组。"
                }
                Document::Override(_) => {
                    "YAML 支持 +rules、proxies+、dns! 和绑定订阅的 rule-overrides。JavaScript 需要提供 main(config, ctx)。"
                }
                _ => "保存时将检查 YAML 格式。正在运行的内核会先校验，再应用新配置。",
            };
            let mut actions = row();
            if matches!(&editor.document, Document::Override(_)) {
                let filename = if is_js_override {
                    "override.js"
                } else {
                    "override.yaml"
                };
                actions = actions.child(button("导出覆写", move || {
                    let text = s.draft.get_untracked();
                    library::save_as(s, filename, move |path| {
                        match crate::storage::export_new(&path, text.as_bytes()) {
                            Ok(()) => s.notify("已导出覆写"),
                            Err(e) => s.error(format!("导出覆写失败：{e}")),
                        }
                    });
                }));
            }
            let ctx_help = is_js_override.then(|| {
                let expanded = signal(false);
                let api_summary = "ctx.profile: { id, name }\nctx.probe: { updatedAt, nodes, services, get(name), filter({ noGoogleCn, services, anyServices, maxRisk, minPurity, maxDelayMs, countries, googleRegions }) }\nctx.plugins: { enabled, dynamicGroups }";
                view()
                    .rounded(px(10.))
                    .bg(surface())
                    .border_1()
                    .border_color(border())
                    .overflow_hidden()
                    .child(
                        row()
                            .px(px(12.))
                            .py(px(8.))
                            .gap(px(8.))
                            .child(
                                disclosure(
                                    "ctx API 参考与代码片段",
                                    move || expanded.get(),
                                    move || expanded.update(|v| *v = !*v),
                                )
                                .min_h(px(28.)),
                            )
                            .child(spacer())
                            .child(
                                button("插入 AI 筛选组模板", move || {
                                    s.draft.set(
                                        crate::engine::plugins::JS_OVERRIDE_CTX_TEMPLATE.to_owned(),
                                    );
                                    s.notify("已插入 main(config, ctx) 模板");
                                })
                                .min_h(px(28.))
                                .py(px(3.)),
                            )
                            .child(
                                button("复制 API 说明", move || {
                                    spawn(async move {
                                        match set_clipboard_text(api_summary.to_owned()).await {
                                            ClipboardWrite::Failed => {
                                                s.error("无法写入剪贴板，请稍后重试。".into())
                                            }
                                            _ => s.notify("已复制 ctx API 说明"),
                                        }
                                    });
                                })
                                .min_h(px(28.))
                                .py(px(3.)),
                            ),
                    )
                    .child(when(
                        move || expanded.get(),
                        move || {
                            view()
                                .px(px(12.))
                                .pb(px(10.))
                                .pt(px(8.))
                                .border_t_1()
                                .border_color(border())
                                .gap(px(4.))
                                .child(secondary(
                                    "• ctx.probe.nodes / ctx.probe.get(name)：同步只读节点探测缓存（含 exit、googleCn、services、risk、delayMs）",
                                ))
                                .child(secondary(
                                    "• ctx.probe.filter({ noGoogleCn: true, services: ['gemini', 'chatgpt', 'claude'], maxRisk: 40 })：返回匹配节点名数组",
                                ))
                                .child(secondary(
                                    "• ctx.plugins / ctx.profile：读取已启用插件、定时筛选组状态与当前订阅信息（同步执行，无网络 IO，限时 2 秒）",
                                ))
                        },
                    ))
            });
            content(
                s,
                title,
                actions.child(submit(s, "保存", move || {
                    let mut change = editor.clone();
                    change.text = s.draft.get_untracked();
                    s.change(Change::Write(change))
                })),
                view()
                    .flex_1()
                    .gap_3()
                    .child(secondary(hint))
                    .children(ctx_help)
                    .child(area(
                        title,
                        if is_js_override { "JavaScript" } else { "YAML" },
                        s.draft,
                    )),
            )
        }
        Panel::Source(kind, id) => source(s, kind, id),
        Panel::Rename(kind, id) => {
            let hint = if kind == Kind::Profile {
                "仅修改显示名称，不改变订阅来源与规则绑定"
            } else {
                "仅修改显示名称，不影响现有覆写绑定"
            };
            let title = if kind == Kind::Profile {
                "重命名订阅"
            } else {
                "重命名覆写"
            };
            framed_dialog(
                s,
                title,
                move || {
                    if s.saving() {
                        "正在重命名…".to_owned()
                    } else {
                        hint.to_owned()
                    }
                },
                submit(s, "重命名", move || {
                    s.change(Change::Rename(kind, id.clone(), s.name.get_untracked()))
                }),
                view()
                    .gap(px(8.))
                    .child(secondary("名称"))
                    .child(text_field("名称", "请输入新名称", s.name, false, true)),
            )
        }
        Panel::Confirm(spec) => {
            let action = spec.action;
            let confirm = move || {
                s.close();
                s.send(action.clone())
            };
            let confirm_btn = match spec.tone {
                state::ConfirmTone::Destructive => destructive(spec.confirm_label, confirm),
                state::ConfirmTone::Primary => primary_button(spec.confirm_label, confirm),
            };
            view()
                .flex_1()
                .gap_3()
                .child(heading(spec.title).text_size(px(17.)).truncate())
                .child(scroll().fade_edges().flex_1().child(label(spec.message)))
                .child(
                    row()
                        .justify_end()
                        .gap(px(8.))
                        .child(super::button(spec.cancel_label, move || s.close()))
                        .child(confirm_btn),
                )
        }
        Panel::Detail(title, text) => detail(s, title, text, view()),
        Panel::Purity(name) => purity::setup(s, name),
        Panel::PurityReport(name) => purity::report(s, name),
        Panel::NodePluginLoading {
            plugin_id,
            plugin_name,
            proxy,
        } => plugins::loading_panel(s, plugin_id, plugin_name, proxy),
        Panel::NodePluginResult(res) => plugins::result_panel(s, res),
        Panel::MeslLogin {
            profile_id,
            profile_name,
        } => plugins::mesl_login_panel(s, profile_id, profile_name),
        Panel::ConnectionDetail(connection) => {
            let request = connection.clone();
            detail(
                s,
                connection.title.clone(),
                connection.text.clone(),
                primary_button("添加前置规则", move || {
                    s.send(Action::ConnectionRules {
                        profile: request.profile.clone(),
                        connection: request.id.clone(),
                    })
                })
                .disabled(connection.presets.is_empty()),
            )
        }
        Panel::ConnectionRule(book, connection) => {
            rule_edits::connection_panel(s, book, connection)
        }
        Panel::Services => themes::service_panel(s),
        Panel::CustomServiceEditor(id) => custom_services::editor_panel(s, id),
        Panel::FilterGroupEditor(id) => filter_groups::editor_panel(s, id),
        Panel::AppUpdate => settings::update_modal(s),
        Panel::UwpLoopback => uwp::panel(s),
        Panel::Provider(p) => activity::provider(s, p),
        Panel::RuleTools => activity::rule_tools(s),
        Panel::WebDav => webdav(s),
        Panel::McpConnection => mcp::editor(s),
        Panel::WireGuard => wg(s),
    }
}

fn detail(s: State, title: String, body: String, action: View) -> View {
    let value = signal(body);
    content(
        s,
        title,
        row().child(action).child(button("复制", move || {
            let text = value.get_untracked();
            spawn(async move {
                match set_clipboard_text(text).await {
                    nsh_core::element::ClipboardWrite::Written => s.notify("已复制"),
                    nsh_core::element::ClipboardWrite::Requested => s.notify("已请求系统复制"),
                    nsh_core::element::ClipboardWrite::Failed => {
                        s.error("无法写入剪贴板，请稍后重试。".into())
                    }
                }
            });
        })),
        view()
            .flex_1()
            .min_h(px(0.))
            .gap_2()
            .child(secondary("只读"))
            .child(
                view()
                    .flex_1()
                    .min_h(px(0.))
                    .bg(surface())
                    .p_3()
                    .rounded(px(12.))
                    .child(
                        nsh_base::input()
                            .multiline(true)
                            .label("详细内容")
                            .readonly(true)
                            .value(move || value.get())
                            .flex_1()
                            .w_full()
                            .text_size(px(13.))
                            .text_color(ink())
                            .font_family("monospace"),
                    ),
            ),
    )
}

fn source(s: State, kind: Kind, id: String) -> View {
    let status = s.status.get_untracked().unwrap();
    let Ok(item) = status.config.item(kind, &id) else {
        return content(s, "订阅设置", view(), secondary("配置已删除"));
    };
    let field_value = |k| signal(string(item, k).to_owned());
    let address = field_value("url");
    let auth = field_value("authToken");
    let agent = field_value("userAgent");
    let agent_preset = field_value("userAgentPreset");
    let multi_uas = signal(user_agents::string_list(item, "multiUserAgents"));
    let proto_priority = signal(user_agents::string_list(item, "protocolPriority"));
    let identity = field_value("ageSecretKey");
    let via = signal(item["useProxy"] == true);
    let update = signal(item["autoUpdate"] == true);
    let fixed = signal(item["allowFixedInterval"] == true);
    let minutes = signal(item["interval"].as_u64().unwrap_or_default().to_string());
    let timeout = signal(
        item["updateTimeout"]
            .as_u64()
            .filter(|n| *n > 0)
            .unwrap_or(30)
            .to_string(),
    );
    let save_id = id.clone();
    let build_patch = std::rc::Rc::new(move || -> Option<Value> {
        let Ok(mins) = minutes.get_untracked().parse::<u32>() else {
            s.error("请填写更新间隔".into());
            return None;
        };
        if mins > 35791 || mins == 0 && update.get_untracked() {
            s.error("自动更新间隔应为 1 至 35791 分钟".into());
            return None;
        }
        let Some(secs) = timeout
            .get_untracked()
            .parse::<u16>()
            .ok()
            .filter(|s| (1..=300).contains(s))
        else {
            s.error("超时应为 1 至 300 秒".into());
            return None;
        };
        let mut patch = json!({
            "url": address.get_untracked().trim(),
            "authToken": auth.get_untracked(),
            "ageSecretKey": identity.get_untracked(),
            "userAgent": agent.get_untracked().trim(),
            "userAgentPreset": agent_preset.get_untracked(),
            "interval": mins,
            "updateTimeout": secs,
            "autoUpdate": update.get_untracked(),
            "useProxy": via.get_untracked(),
            "allowFixedInterval": fixed.get_untracked()
        });
        if kind == Kind::Profile {
            patch["multiUserAgents"] = json!(multi_uas.get_untracked());
            patch["protocolPriority"] = json!(proto_priority.get_untracked());
        }
        Some(patch)
    });
    let build_save = build_patch.clone();
    let save_id_only = save_id.clone();
    let save = move || {
        let Some(patch) = build_save() else { return };
        s.change(Change::Source(
            kind,
            save_id_only.clone(),
            status.revision,
            patch,
        ))
    };
    let build_refresh = build_patch;
    let save_id_refresh = save_id;
    let save_and_refresh = move || {
        let Some(patch) = build_refresh() else { return };
        s.change(Change::Source(
            kind,
            save_id_refresh.clone(),
            status.revision,
            patch,
        ));
        s.send(Action::RefreshItem(kind, save_id_refresh.clone()));
    };
    content(
        s,
        "订阅设置",
        row()
            .child(
                button("保存并更新", save_and_refresh).disabled(move || s.saving() || s.busy.get()),
            )
            .child(submit(s, "保存", save)),
        scrolled(
            stack()
                .child(
                    section("来源与认证")
                        .child(revealable_url_field(s, address, false))
                        .child(dynamic(move || {
                            if kind == Kind::Profile
                                && s.plugins.get().mesl_enabled
                                && crate::engine::plugins::mesl::matches_url(&address.get())
                            {
                                let pid = id.clone();
                                let pname = s
                                    .config()
                                    .and_then(|c| c.item(Kind::Profile, &pid).ok().cloned())
                                    .map(|v| string(&v, "name").to_owned())
                                    .unwrap_or_else(|| "MESL".into());
                                return row()
                                    .gap(px(8.))
                                    .px(px(10.))
                                    .py(px(8.))
                                    .rounded(px(8.))
                                    .bg(inset())
                                    .items_center()
                                    .child(
                                        secondary("已匹配 MESL 订阅插件（临时链接 10 分钟有效）")
                                            .flex_1()
                                            .truncate(),
                                    )
                                    .child(button("登录更新", move || {
                                        s.mesl_challenge.set(None);
                                        s.panel.set(Some(Panel::MeslLogin {
                                            profile_id: pid.clone(),
                                            profile_name: pname.clone(),
                                        }));
                                    }));
                            }
                            view()
                        }))
                        .child(field("Authorization", "可选，完整请求头的值", auth, true))
                        .child(user_agents::source_field(s, agent_preset, agent))
                        .child(when(
                            move || kind == Kind::Profile,
                            move || field("age 私钥", "可选，多个密钥用逗号分隔", identity, true),
                        ))
                        .child(secondary(
                            "保存后保留现有内容，下次更新或点击「保存并更新」时生效。",
                        )),
                )
                .child(when(
                    move || kind == Kind::Profile,
                    move || {
                        section("多 UA 与协议优先")
                            .child(user_agents::multi_ua_field(
                                s,
                                multi_uas,
                                !multi_uas.with_untracked(Vec::is_empty),
                            ))
                            .child(user_agents::protocol_priority_field(
                                proto_priority,
                                !proto_priority.with_untracked(Vec::is_empty),
                            ))
                    },
                ))
                .child(
                    section("更新")
                        .child(
                            row()
                                .child(field("更新间隔（分钟）", "60", minutes, false).flex_1())
                                .child(field("下载超时（秒）", "30", timeout, false).flex_1()),
                        )
                        .child(setting(
                            "自动更新",
                            "应用运行期间按间隔更新",
                            toggle(
                                "自动更新",
                                move || update.get(),
                                move || update.update(|v| *v = !*v),
                            ),
                        ))
                        .child(setting(
                            "固定更新间隔",
                            "忽略服务器提供的更新时间",
                            toggle(
                                "固定更新间隔",
                                move || fixed.get(),
                                move || fixed.update(|v| *v = !*v),
                            ),
                        ))
                        .child(setting(
                            "通过本地代理下载",
                            "需启用本地混合端口",
                            toggle(
                                "通过本地代理下载",
                                move || via.get(),
                                move || via.update(|v| *v = !*v),
                            ),
                        )),
                ),
        ),
    )
}

fn read_file(s: State, image: bool) {
    pick(
        s,
        if image {
            "选择 WireGuard 二维码"
        } else {
            "选择配置文件"
        },
        false,
        move |path| {
            spawn(async move {
                let result =
                    blocking(move || storage::read_limited(&path, storage::DOCUMENT_LIMIT)).await;
                match result {
                    Ok(Ok(data)) if image => s.send(Action::DecodeQr(data)),
                    Ok(Ok(data)) => match String::from_utf8(data) {
                        Ok(t) => s.draft.set(t),
                        Err(_) => s.error("请使用 UTF-8 文本文件".into()),
                    },
                    Ok(Err(e)) => s.error(e.to_string()),
                    Err(_) => s.error("读取文件失败".into()),
                }
            });
        },
    )
}

fn segmented_tab(
    title: &'static str,
    icon_path: &'static str,
    active: impl Fn() -> bool + Copy + 'static,
    on_click: impl Fn() + 'static,
) -> View {
    let transparent = AdaptiveColor::new(rgba(0), rgba(0));
    control(title, on_click)
        .accessibility_state(move || selected_state(active()))
        .flex_1()
        .flex_row()
        .items_center()
        .justify_center()
        .gap(px(6.))
        .h(px(32.))
        .px(px(10.))
        .rounded(px(8.))
        .border_1()
        .border_color(move || if active() { outline() } else { transparent })
        .bg(move || if active() { surface() } else { transparent })
        .hover(|v| v.bg(hover()))
        .child(icon(icon_path, 14., move || {
            if active() { accent() } else { muted() }
        }))
        .child(
            label(title)
                .text_size(px(12.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(move || if active() { ink() } else { muted() }),
        )
}

fn form_field_header(title: &'static str, hint: &'static str) -> View {
    row()
        .gap(px(8.))
        .child(
            label(title)
                .text_size(px(12.5))
                .font_weight(FontWeight::MEDIUM)
                .flex_1(),
        )
        .children((!hint.is_empty()).then(|| secondary(hint).text_size(px(11.5))))
}

fn add(s: State, kind: Kind, initial_mode: AddMode, preferred_height: Signal<f32>) -> View {
    let profile = kind == Kind::Profile;
    let initial = if profile {
        initial_mode
    } else if initial_mode == AddMode::Remote {
        AddMode::Remote
    } else {
        AddMode::Local
    };
    let mode = signal(initial);
    let script = signal(false);
    let via_proxy = signal(false);
    let auto_update = signal(false);
    let interval = signal("60".to_string());
    let local = s.draft;
    let address = signal(String::new());
    let auth = blank();
    let agent = blank();
    let agent_preset = blank();
    let multi_uas = signal(Vec::<String>::new());
    let proto_priority = signal(Vec::<String>::new());
    let identity = blank();
    let advanced = signal(false);
    let mesl_email = signal(s.plugins.get_untracked().mesl_email.clone());
    let mesl_password = blank();
    let mesl_code = blank();

    effect(move || {
        let h = match mode.get() {
            AddMode::Remote => {
                if advanced.get() {
                    640.
                } else if profile {
                    392.
                } else {
                    436.
                }
            }
            AddMode::Local => 580.,
            AddMode::Mesl => {
                let verifying = s
                    .mesl_challenge
                    .get()
                    .is_some_and(|ch| ch.profile_id.is_none());
                if verifying {
                    348.
                } else if s.plugins.get().mesl_logged_in {
                    510.
                } else {
                    428.
                }
            }
        };
        preferred_height.set(h);
    });

    if profile {
        effect(move || {
            local.with(|_| ());
            identity.with(|_| ());
            mode.get();
            s.reset_preview();
        });
    }

    let save = std::rc::Rc::new(move || match mode.get_untracked() {
        AddMode::Remote => {
            let mut item = json!({"name":s.name.get_untracked()});
            if !profile {
                item["ext"] = json!(if script.get_untracked() { "js" } else { "yaml" });
                item["global"] = json!(s.global.get_untracked());
            }
            let url = address.get_untracked();
            if crate::config::subscription::parse_url(url.trim()).is_err() {
                s.error("请输入 HTTP 或 HTTPS 地址".into());
                return;
            }
            let mins = if auto_update.get_untracked() {
                let Some(v) = interval
                    .get_untracked()
                    .trim()
                    .parse::<u32>()
                    .ok()
                    .filter(|v| (1..=35791).contains(v))
                else {
                    advanced.set(true);
                    s.error("自动更新间隔请填写 1 至 35791 的整数（分钟）。".into());
                    return;
                };
                v
            } else {
                0
            };
            if via_proxy.get_untracked() && !s.mixed_available() {
                advanced.set(true);
                s.error("本地代理端口尚未启用。请先开启代理，或取消「通过本地代理下载」。".into());
                return;
            }
            item["url"] = json!(url.trim());
            if !agent.get_untracked().trim().is_empty() {
                item["userAgent"] = json!(agent.get_untracked().trim());
            }
            if !agent_preset.with_untracked(String::is_empty) {
                item["userAgentPreset"] = json!(agent_preset.get_untracked());
            }
            if profile && !multi_uas.with_untracked(Vec::is_empty) {
                item["multiUserAgents"] = json!(multi_uas.get_untracked());
            }
            if profile && !proto_priority.with_untracked(Vec::is_empty) {
                item["protocolPriority"] = json!(proto_priority.get_untracked());
            }
            if !auth.get_untracked().is_empty() {
                item["authToken"] = json!(auth.get_untracked())
            }
            if profile && !identity.get_untracked().is_empty() {
                item["ageSecretKey"] = json!(identity.get_untracked())
            }
            item["useProxy"] = json!(via_proxy.get_untracked());
            item["interval"] = json!(mins);
            item["autoUpdate"] = json!(mins > 0);
            item["allowFixedInterval"] = json!(true);
            s.send(Action::Fetch(kind, item));
        }
        AddMode::Local => {
            let mut item = json!({"name":s.name.get_untracked()});
            if !profile {
                item["ext"] = json!(if script.get_untracked() { "js" } else { "yaml" });
                item["global"] = json!(s.global.get_untracked());
            }
            if crate::config::valid_name(&s.name.get_untracked()).is_err() {
                s.error("请为本地配置填写名称，最长 160 个字符。".into());
                return;
            }
            if local.with_untracked(|v| v.trim().is_empty()) {
                s.error("请读取文件或粘贴配置内容。".into());
                return;
            }
            if profile && !identity.with_untracked(String::is_empty) {
                item["ageSecretKey"] = json!(identity.get_untracked());
            }
            s.change(Change::Add(kind, item, local.get_untracked()))
        }
        AddMode::Mesl => {
            let profile_name = s.name.get_untracked();
            if let Some(ch) = s
                .mesl_challenge
                .get_untracked()
                .filter(|ch| ch.profile_id.is_none())
            {
                s.send(Action::Plugin(
                    crate::engine::plugins::PluginAction::MeslVerify {
                        profile_id: None,
                        profile_name,
                        ticket: ch.ticket,
                        kind: ch.kind,
                        code: mesl_code.get_untracked(),
                    },
                ));
            } else {
                mesl_code.set(String::new());
                s.send(Action::Plugin(
                    crate::engine::plugins::PluginAction::MeslLogin {
                        profile_id: None,
                        profile_name,
                        email: mesl_email.get_untracked(),
                        password: mesl_password.get_untracked(),
                    },
                ));
            }
        }
    });

    let save_key = save.clone();
    on_key_with(
        "mod+s",
        KeyOptions {
            when: nsh_core::keymap::When::Always,
            ..Default::default()
        },
        move |_| {
            if !s.saving() && !s.busy.get_untracked() {
                save_key()
            }
        },
    );

    let close_modal = move || {
        s.mesl_challenge.set(None);
        s.close();
    };

    let header = row()
        .px(px(20.))
        .py(px(14.))
        .border_b_1()
        .border_color(border())
        .flex_shrink_0()
        .child(
            heading(if profile {
                "添加订阅"
            } else {
                "添加覆写"
            })
            .text_size(px(16.5))
            .flex_1()
            .truncate(),
        )
        .child(
            icon_button("关闭弹窗", CLOSE_ICON, muted(), close_modal)
                .size(px(30.))
                .rounded(px(8.)),
        );

    let segmented = row()
        .gap(px(3.))
        .p(px(3.))
        .rounded(px(11.))
        .bg(inset())
        .border_1()
        .border_color(border())
        .flex_shrink_0()
        .child(segmented_tab(
            "远程地址",
            LINK_ICON,
            move || mode.get() == AddMode::Remote,
            move || {
                s.mesl_challenge.set(None);
                mode.set(AddMode::Remote);
            },
        ))
        .child(segmented_tab(
            "本地 / 粘贴",
            FILE_ICON,
            move || mode.get() == AddMode::Local,
            move || {
                s.mesl_challenge.set(None);
                mode.set(AddMode::Local);
            },
        ))
        .child(when(
            move || profile && s.plugins.get().mesl_enabled,
            move || {
                segmented_tab(
                    "MESL 登录",
                    USER_ICON,
                    move || mode.get() == AddMode::Mesl,
                    move || mode.set(AddMode::Mesl),
                )
            },
        ));

    let override_bar = when(
        move || !profile,
        move || {
            row()
                .gap(px(8.))
                .flex_shrink_0()
                .child(chip(
                    "YAML",
                    move || !script.get(),
                    move || script.set(false),
                ))
                .child(chip(
                    "JavaScript",
                    move || script.get(),
                    move || script.set(true),
                ))
                .child(spacer())
                .child(button("添加 WireGuard", move || s.wg()).test_id("add-wg"))
        },
    );

    let adv_summary = move || {
        let ua_part = if profile && !multi_uas.with(Vec::is_empty) {
            format!("多 UA ({})", multi_uas.with(Vec::len))
        } else {
            let preset = agent_preset.get();
            if !preset.is_empty() {
                s.config()
                    .map(|c| crate::config::user_agent::label(&c.app, &preset))
                    .unwrap_or(preset)
            } else if !agent.with(|v| v.trim().is_empty()) {
                "自定义 UA".into()
            } else {
                "默认 UA".into()
            }
        };
        let upd_part = if auto_update.get() {
            let mins = interval.get();
            let mins = mins.trim();
            if mins.is_empty() {
                "定时更新".into()
            } else {
                format!("每 {mins} 分钟更新")
            }
        } else {
            "仅手动更新".into()
        };
        let proxy_part = if via_proxy.get() {
            "代理下载"
        } else {
            "直连下载"
        };
        format!("{ua_part} · {upd_part} · {proxy_part}")
    };

    let body_content = dynamic(move || match mode.get() {
        AddMode::Remote => scrolled(
            view()
                .gap(px(14.))
                .pb(px(4.))
                .child(
                    view()
                        .gap(px(6.))
                        .child(form_field_header(
                            if profile {
                                "订阅地址"
                            } else {
                                "配置地址"
                            },
                            if profile {
                                "支持 Clash YAML / 分享链接 / Sing-box"
                            } else {
                                "默认隐藏，可点击眼睛图标查看"
                            },
                        ))
                        .child(secret_input(
                            "配置地址",
                            "https://…",
                            address,
                            true,
                            Some(dynamic_view(move || {
                                if address.with(|v| v.trim().is_empty()) {
                                    return control("粘贴订阅地址", move || {
                                        spawn(async move {
                                            let clip = clipboard_text().await;
                                            let trimmed = clip.trim();
                                            if trimmed.is_empty() {
                                                s.error("剪贴板中没有订阅地址".into());
                                            } else {
                                                address.set(trimmed.to_owned());
                                            }
                                        });
                                    })
                                    .focusable(false)
                                    .h(px(26.))
                                    .px(px(8.))
                                    .rounded(px(6.))
                                    .bg(inset())
                                    .items_center()
                                    .justify_center()
                                    .hover(|h| h.bg(hover()))
                                    .child(
                                        label("粘贴")
                                            .text_size(px(12.))
                                            .font_weight(FontWeight::MEDIUM),
                                    );
                                }
                                control("复制配置地址", move || {
                                    let text = address.get_untracked().trim().to_owned();
                                    spawn(async move {
                                        let _ = set_clipboard_text(text).await;
                                        s.notify("已复制配置地址");
                                    });
                                })
                                .focusable(false)
                                .size(px(28.))
                                .rounded(px(6.))
                                .items_center()
                                .justify_center()
                                .hover(|h| h.bg(hover()))
                                .child(icon(
                                    COPY_ICON,
                                    15.,
                                    muted(),
                                ))
                            })),
                        )),
                )
                .child(
                    view()
                        .gap(px(6.))
                        .child(form_field_header(
                            if profile {
                                "订阅名称"
                            } else {
                                "覆写名称"
                            },
                            "可选，留空使用域名",
                        ))
                        .child(text_field("名称", "例如：主力机场", s.name, false, false)),
                )
                .child(
                    view()
                        .rounded(px(10.))
                        .bg(style::canvas())
                        .border_1()
                        .border_color(border())
                        .overflow_hidden()
                        .child(
                            control("高级选项", move || {
                                transitions::disclosure();
                                advanced.update(|v| *v = !*v);
                            })
                            .accessibility_state(move || AccessibilityState {
                                expanded: Some(advanced.get()),
                                ..Default::default()
                            })
                            .flex_row()
                            .items_center()
                            .gap(px(8.))
                            .px(px(12.))
                            .py(px(10.))
                            .rounded(px(0.))
                            .hover(|h| h.bg(hover()))
                            .child(
                                label("高级选项")
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .flex_shrink_0(),
                            )
                            .child(
                                secondary(adv_summary)
                                    .text_size(px(11.5))
                                    .flex_1()
                                    .min_w(px(0.))
                                    .truncate(),
                            )
                            .child(
                                icon("M6 9l6 6 6-6", 14., muted())
                                    .rotate(move || deg(if advanced.get() { 180. } else { 0. }))
                                    .transition_transform()
                                    .duration(185.)
                                    .ease_out(),
                            ),
                        )
                        .child(when(
                            move || advanced.get(),
                            move || {
                                view()
                                    .p(px(12.))
                                    .gap(px(12.))
                                    .border_t_1()
                                    .border_color(border())
                                    .child(user_agents::source_field(s, agent_preset, agent))
                                    .child(field(
                                        "Authorization",
                                        "可选，完整请求头的值",
                                        auth,
                                        true,
                                    ))
                                    .child(when(
                                        move || profile,
                                        move || {
                                            view()
                                                .gap(px(12.))
                                                .child(user_agents::multi_ua_field(
                                                    s, multi_uas, false,
                                                ))
                                                .child(user_agents::protocol_priority_field(
                                                    proto_priority,
                                                    false,
                                                ))
                                                .child(field(
                                                    "age 私钥",
                                                    "可选，多个密钥用逗号分隔",
                                                    identity,
                                                    true,
                                                ))
                                        },
                                    ))
                                    .child(
                                        view()
                                            .pt(px(10.))
                                            .border_t_1()
                                            .border_color(border())
                                            .gap(px(10.))
                                            .child(setting(
                                                "定时自动更新",
                                                "应用运行期间按设定间隔自动拉取",
                                                row()
                                                    .gap(px(8.))
                                                    .child(when(
                                                        move || auto_update.get(),
                                                        move || {
                                                            row()
                                                                .gap(px(6.))
                                                                .child(
                                                                    input_box(
                                                                        "自动更新间隔（分钟）",
                                                                        "60",
                                                                        interval,
                                                                        false,
                                                                    )
                                                                    .w(px(74.)),
                                                                )
                                                                .child(
                                                                    secondary("分钟")
                                                                        .flex_shrink_0(),
                                                                )
                                                        },
                                                    ))
                                                    .child(toggle(
                                                        "定时自动更新",
                                                        move || auto_update.get(),
                                                        move || auto_update.update(|v| *v = !*v),
                                                    )),
                                            ))
                                            .child(setting(
                                                "通过本地代理下载",
                                                "订阅源直连受限时开启（需启用本地混合端口）",
                                                toggle(
                                                    "代理下载",
                                                    move || via_proxy.get(),
                                                    move || via_proxy.update(|v| *v = !*v),
                                                ),
                                            )),
                                    )
                            },
                        )),
                ),
        ),
        AddMode::Local => view()
            .flex_1()
            .min_h(px(0.))
            .gap(px(12.))
            .child(
                view()
                    .gap(px(6.))
                    .child(form_field_header(
                        if profile {
                            "订阅名称"
                        } else {
                            "覆写名称"
                        },
                        "必填",
                    ))
                    .child(text_field("名称", "为本地配置命名", s.name, false, false)),
            )
            .child(
                view()
                    .flex_1()
                    .min_h(px(0.))
                    .gap(px(8.))
                    .child(
                        row()
                            .child(
                                label("配置内容")
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM),
                            )
                            .child(spacer())
                            .child(when(
                                move || profile,
                                move || {
                                    button("预览解析", move || {
                                        s.reset_preview();
                                        s.send(Action::Profile(
                                            crate::engine::profiles::Request::Preview {
                                                serial: s.preview_serial.get_untracked(),
                                                text: local.get_untracked(),
                                                key: identity.get_untracked(),
                                            },
                                        ))
                                    })
                                    .min_h(px(28.))
                                    .py(px(3.))
                                },
                            ))
                            .child(when(
                                move || !profile && script.get(),
                                move || {
                                    button("插入 ctx 模板", move || {
                                        local.set(
                                            crate::engine::plugins::JS_OVERRIDE_CTX_TEMPLATE
                                                .to_owned(),
                                        );
                                    })
                                    .min_h(px(28.))
                                    .py(px(3.))
                                },
                            ))
                            .child(
                                button("读取文件", move || read_file(s, false))
                                    .min_h(px(28.))
                                    .py(px(3.)),
                            ),
                    )
                    .child(when(
                        move || {
                            profile
                                && local.with(|text| {
                                    text.trim_start_matches('\u{feff}')
                                        .trim_start()
                                        .starts_with("-----BEGIN AGE")
                                })
                        },
                        move || field("age 私钥", "用于本地解密", identity, true),
                    ))
                    .child(when(
                        move || profile && !s.profile_preview.with(String::is_empty),
                        move || {
                            scroll()
                                .max_h(px(90.))
                                .child(secondary(move || s.profile_preview.get()))
                        },
                    ))
                    .child(area(
                        "配置内容",
                        if profile {
                            "粘贴 YAML、分享链接或 Base64 订阅"
                        } else {
                            "粘贴配置内容"
                        },
                        local,
                    )),
            ),
        AddMode::Mesl => {
            let active_challenge = s.mesl_challenge.get().filter(|ch| ch.profile_id.is_none());
            if let Some(ch) = active_challenge {
                return scrolled(
                    view()
                        .gap(px(14.))
                        .child(secondary("账号需要额外验证才能完成 MESL 订阅获取与添加。"))
                        .child(
                            view()
                                .gap(px(6.))
                                .child(form_field_header("验证码", ""))
                                .child(secondary(ch.prompt.clone()))
                                .child(text_field("验证码", "输入验证码", mesl_code, false, true)),
                        )
                        .child(
                            row().justify_end().child(
                                button("返回重填", move || {
                                    mesl_code.set(String::new());
                                    s.mesl_challenge.set(None);
                                })
                                .disabled(move || s.busy.get()),
                            ),
                        ),
                );
            }
            let snap = s.plugins.get();
            let email_empty = mesl_email.get_untracked().trim().is_empty();
            let mut body = view().gap(px(14.)).pb(px(4.));
            if snap.mesl_logged_in {
                let account_text = if snap.mesl_email.is_empty() {
                    "已保存会话凭据，可直接拉取订阅".to_owned()
                } else {
                    format!("{} · 仅保存会话凭据", snap.mesl_email)
                };
                body = body
                    .child(
                        row()
                            .gap(px(10.))
                            .p(px(12.))
                            .rounded(px(10.))
                            .bg(style::canvas())
                            .border_1()
                            .border_color(border())
                            .child(
                                view()
                                    .size(px(34.))
                                    .rounded(px(9.))
                                    .bg(ok_bg())
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(icon("M20 6L9 17l-5-5", 16., good())),
                            )
                            .child(
                                view()
                                    .flex_1()
                                    .min_w(px(0.))
                                    .gap(px(2.))
                                    .child(
                                        label("已登录 MESL 账号")
                                            .text_size(px(13.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .truncate(),
                                    )
                                    .child(secondary(account_text).text_size(px(11.5)).truncate()),
                            )
                            .child(
                                primary_button("使用已登录账号获取", move || {
                                    s.send(Action::Plugin(
                                        crate::engine::plugins::PluginAction::MeslAddFromSession {
                                            profile_name: s.name.get_untracked(),
                                        },
                                    ));
                                })
                                .min_h(px(32.))
                                .disabled(move || s.busy.get()),
                            ),
                    )
                    .child(
                        row()
                            .gap(px(10.))
                            .child(view().h(px(1.)).flex_1().bg(border()))
                            .child(secondary("或登录其他账号").text_size(px(11.5)))
                            .child(view().h(px(1.)).flex_1().bg(border())),
                    );
            }
            scrolled(
                body.child(
                    row()
                        .gap(px(10.))
                        .child(
                            view()
                                .flex_1()
                                .gap(px(6.))
                                .child(form_field_header("邮箱", ""))
                                .child(text_field(
                                    "邮箱",
                                    "name@example.com",
                                    mesl_email,
                                    false,
                                    email_empty,
                                )),
                        )
                        .child(
                            view()
                                .flex_1()
                                .gap(px(6.))
                                .child(form_field_header("密码", ""))
                                .child(secret_input(
                                    "密码",
                                    "输入登录密码",
                                    mesl_password,
                                    !email_empty,
                                    None,
                                )),
                        ),
                )
                .child(
                    view()
                        .gap(px(6.))
                        .child(form_field_header("订阅名称", "可选，留空默认为 MESL"))
                        .child(text_field("名称", "MESL", s.name, false, false)),
                ),
            )
        }
    });

    let footer_hint = secondary(move || {
        if s.saving() {
            return s.feedback.progress().unwrap_or("正在保存…").to_owned();
        }
        match mode.get() {
            AddMode::Remote | AddMode::Local => {
                if !profile {
                    "保存时校验语法，可在覆写列表启用".into()
                } else if !s.has_profile() {
                    "添加后自动选中，不会自动开启系统代理或虚拟网卡".into()
                } else {
                    "添加后保留当前正在使用的订阅".into()
                }
            }
            AddMode::Mesl => "仅保存会话凭据，不保存明文密码".into(),
        }
    })
    .text_size(px(12.))
    .flex_1()
    .min_w(px(0.))
    .truncate();

    let action_btn = dynamic(move || {
        let save_btn = save.clone();
        let title = match mode.get() {
            AddMode::Remote => {
                if s.saving() {
                    "下载中…"
                } else if profile {
                    "下载并添加"
                } else {
                    "下载并添加覆写"
                }
            }
            AddMode::Local => {
                if s.saving() {
                    "保存中…"
                } else if profile {
                    "保存并添加"
                } else {
                    "保存覆写"
                }
            }
            AddMode::Mesl => {
                let verifying = s
                    .mesl_challenge
                    .get()
                    .is_some_and(|ch| ch.profile_id.is_none());
                match (verifying, s.busy.get()) {
                    (true, true) => "验证中…",
                    (true, false) => "验证并添加",
                    (false, true) => "登录中…",
                    (false, false) => "登录并添加",
                }
            }
        };
        primary_button(title, move || save_btn()).disabled(move || s.saving() || s.busy.get())
    });

    let footer = row()
        .px(px(20.))
        .py(px(13.))
        .gap(px(10.))
        .border_t_1()
        .border_color(border())
        .flex_shrink_0()
        .child(footer_hint)
        .child(
            row()
                .gap(px(8.))
                .flex_shrink_0()
                .child(button("取消", close_modal))
                .child(action_btn),
        );

    view()
        .flex_1()
        .min_h(px(0.))
        .child(header)
        .child(
            view()
                .flex_1()
                .min_h(px(0.))
                .px(px(20.))
                .py(px(16.))
                .gap(px(14.))
                .disabled(move || s.saving())
                .child(segmented)
                .child(override_bar)
                .child(body_content),
        )
        .child(when(
            move || {
                s.feedback.form_notice.with(Option::is_some) || s.approval.with(Option::is_some)
            },
            move || view().px(px(20.)).pb(px(10.)).child(feedback_bar(s)),
        ))
        .child(footer)
}

#[derive(Clone, Copy)]
struct PeerForm {
    endpoint: Signal<String>,
    key: Signal<String>,
    shared: Signal<String>,
    allowed: Signal<String>,
    keep: Signal<String>,
}
fn blank() -> Signal<String> {
    signal(String::new())
}

fn optional_number(s: Signal<String>) -> Result<Option<u16>> {
    let text = s.get_untracked();
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    Ok(Some(t.parse().context("请输入 0 至 65535 的整数")?))
}
impl PeerForm {
    fn new() -> Self {
        Self {
            endpoint: blank(),
            key: blank(),
            shared: blank(),
            allowed: blank(),
            keep: blank(),
        }
    }
    fn fields(&self) -> Result<Peer> {
        Ok(Peer {
            endpoint: self.endpoint.get_untracked(),
            public_key: self.key.get_untracked(),
            pre_shared_key: self.shared.get_untracked(),
            allowed_ips: wireguard::list(&self.allowed.get_untracked()),
            persistent_keepalive: optional_number(self.keep)?,
            reserved: None,
        })
    }
}

fn paste(s: State) {
    spawn(async move {
        if let Some(img) = clipboard_image().await {
            match fetch(img.url).await {
                Ok(response) => s.send(Action::DecodeQr(response.body)),
                Err(_) => s.error("无法读取剪贴板图片，请选择二维码文件".into()),
            }
        } else {
            let text = clipboard_text().await;
            if text.trim().is_empty() {
                s.error("剪贴板中没有图片或配置文本".into())
            } else {
                s.manual.set(false);
                s.draft.set(text);
            }
        }
    });
}

fn wg(s: State) -> View {
    let key = blank();
    let addresses = blank();
    let dns = blank();
    let mtu = blank();
    let peers = state::live(vec![PeerForm::new()]);
    let owner = Owner::current();
    let save = move || -> Result<()> {
        let (default, fields) = if s.manual.get_untracked() {
            (
                "WireGuard".to_owned(),
                Fields {
                    private_key: key.get_untracked(),
                    addresses: wireguard::list(&addresses.get_untracked()),
                    dns: wireguard::list(&dns.get_untracked()),
                    mtu: optional_number(mtu)?,
                    udp: None,
                    peers: peers.with_untracked(|v| {
                        v.iter()
                            .map(PeerForm::fields)
                            .collect::<Result<Vec<Peer>>>()
                    })?,
                },
            )
        } else {
            wireguard::parse(&s.draft.get_untracked())?
        };
        let name = s.name.get_untracked();
        let name = if name.trim().is_empty() {
            default
        } else {
            name.trim().to_owned()
        };
        let global = s.global.get_untracked();
        let profile = if !global && s.attached.get_untracked() {
            Some(s.config().context("请先添加订阅")?.current().to_owned())
        } else {
            None
        };
        s.change(Change::WireGuard {
            fields,
            name,
            global,
            profile,
        });
        Ok(())
    };
    let has_current = s
        .config()
        .is_some_and(|c| !matches!(c.current(), "" | "default"));
    let body=view().flex_1().gap_3()
        .child(row().flex_wrap()
            .child(chip("粘贴配置",move||!s.manual.get(),move||s.manual.set(false)))
            .child(chip("手动填写",move||s.manual.get(),move||s.manual.set(true)))
            .child(spacer())
            .child(button("粘贴图片或文本",move||paste(s)))
            .child(button("上传二维码",move||read_file(s,true))))
        .child(row().items_end()
            .child(field("节点名称","留空使用 Loon 名称或 WireGuard",s.name,false).flex_1())
            .child(chip("仅保存",move||!s.attached.get()&&!s.global.get(),move||{s.attached.set(false);s.global.set(false)}))
            .child(chip("当前订阅",move||s.attached.get(),move||{s.attached.set(true);s.global.set(false)}).disabled(!has_current))
            .child(chip("全局",move||s.global.get(),move||{s.global.set(true);s.attached.set(false)})))
        .child(when(move||!s.manual.get(),move||view().flex_1().gap_2()
            .child(secondary("支持 WireGuard [Interface] / [Peer] 和 Loon 格式。配置仅在本机解析。"))
            .child(area("WireGuard 配置","[Interface]\nPrivateKey = …\nAddress = …\n\n[Peer]\nPublicKey = …\nEndpoint = …\nAllowedIPs = …",s.draft))
        ).otherwise(move||scrolled(stack()
            .child(section("Interface")
                .child(row().child(field("私钥","PrivateKey",key,true).flex_1()).child(field("接口地址","10.0.0.2/32, fd00::2/64",addresses,false).flex_1()))
                .child(row().child(field("DNS","可选，多个地址用逗号分隔",dns,false).flex_1()).child(field("MTU","可选",mtu,false).flex_1())) )
            .child(dynamic(move||{
                let entries=peers.get();
                let many=entries.len()>1;
                view().gap_3().children(entries.into_iter().enumerate().map(move|(i,f)|card()
                    .child(row().child(heading(format!("Peer {}",i+1))).child(spacer())
                        .child(when(move||many,move||destructive("移除 Peer",move||peers.update(|v|{if i<v.len(){v.remove(i);}})))))
                    .child(row().child(field("端点","host:port 或 [IPv6]:port",f.endpoint,false).flex_1()).child(field("公钥","PublicKey",f.key,true).flex_1()))
                    .child(row().child(field("允许的 IP","AllowedIPs",f.allowed,false).flex_1()).child(field("预共享密钥","可选",f.shared,true).flex_1()).child(field("保活间隔（秒）","可选",f.keep,false).w(px(155.)))) ))
            }))
            .child(button("添加 Peer",move||owner.run(move||peers.update(|v|v.push(PeerForm::new())))).disabled(move||peers.with(|p|p.len()>=32))))));
    content(
        s,
        "添加 WireGuard",
        submit(s, "导入覆写", move || {
            if let Err(e) = save() {
                s.error(e.to_string())
            }
        }),
        body,
    )
}

fn webdav(s: State) -> View {
    let c = s.config().unwrap();
    let field_value = |key| signal(string(&c.app, key).to_owned());
    let url = field_value("webdavUrl");
    let dir = field_value("webdavDir");
    let user = field_value("webdavUsername");
    let password = field_value("webdavPassword");
    let passphrase = field_value("webdavPassphrase");
    framed_dialog(
        s,
        "WebDAV 设置",
        move || {
            if s.saving() {
                "正在保存…".to_owned()
            } else {
                "凭据与口令仅存本机，不写入备份文件".to_owned()
            }
        },
        submit(s, "保存 WebDAV 设置", move || {
            s.change(Change::Settings(json!({
                "webdavUrl": url.get_untracked(),
                "webdavDir": dir.get_untracked(),
                "webdavUsername": user.get_untracked(),
                "webdavPassword": password.get_untracked(),
                "webdavPassphrase": passphrase.get_untracked()
            })))
        }),
        scrolled(
            view()
                .gap(px(12.))
                .pb(px(4.))
                .child(field("服务器", "https://…", url, false))
                .child(field("备份目录", "clash-party", dir, false))
                .child(field("用户名", "用户名", user, false))
                .child(field("密码", "应用专用密码", password, true))
                .child(field(
                    "备份加密口令（可选）",
                    "留空则明文上传；填写后上传时使用 age 加密",
                    passphrase,
                    true,
                )),
        ),
    )
}

fn revealable_url_field(s: State, value: Signal<String>, auto_focus: bool) -> View {
    let copy_btn = dynamic_view(move || {
        if value.with(|v| v.trim().is_empty()) {
            return view();
        }
        control("复制配置地址", move || {
            let text = value.get_untracked().trim().to_owned();
            spawn(async move {
                let _ = set_clipboard_text(text).await;
                s.notify("已复制配置地址");
            });
        })
        .focusable(false)
        .w(px(28.))
        .h(px(28.))
        .rounded(px(6.))
        .items_center()
        .justify_center()
        .hover(|h| h.bg(hover()))
        .child(icon(COPY_ICON, 15., muted()))
    });
    view()
        .gap(px(6.))
        .child(secondary("配置地址"))
        .child(secret_input(
            "配置地址",
            "https://…",
            value,
            auto_focus,
            Some(copy_btn),
        ))
}
