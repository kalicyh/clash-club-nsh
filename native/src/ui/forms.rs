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
        Panel::Confirm { title, .. } => (title.clone(), 500., 268.),
        Panel::Services => ("服务状态".into(), 740., 716.),
        Panel::Provider(p) => (p.name.clone(), 590., 368.),
        Panel::RuleTools => ("规则集工具".into(), 590., 350.),
        Panel::Detail(title, ..) => (title.clone(), 720., 510.),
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
        Panel::MeslLogin { .. } => ("MESL 登录更新".into(), 480., 360.),
        Panel::ConnectionDetail(detail) => (detail.title.clone(), 720., 510.),
        Panel::ConnectionRule(..) => ("添加前置规则".into(), 580., 520.),
        Panel::Rename(..) => ("重命名".into(), 470., 232.),
        Panel::MeshField(_, field) => (field.title().into(), 510., 275.),
        Panel::MeshProxy(..) => ("前置代理".into(), 560., 590.),
        Panel::WebDav => ("WebDAV 设置".into(), 620., 540.),
        Panel::AppUpdate => ("软件更新".into(), 580., 480.),
        Panel::UserAgent(id) => (
            if id.is_some() {
                "编辑 User-Agent"
            } else {
                "新增 User-Agent"
            }
            .into(),
            620.,
            330.,
        ),
        Panel::Add(Kind::Profile) => ("添加订阅".into(), 684., 650.),
        Panel::Add(Kind::Override) => ("添加覆写".into(), 684., 650.),
        Panel::Source(..) => ("订阅设置".into(), 760., 690.),
        Panel::RuleOverrides(..) => ("规则覆写".into(), 1120., 800.),
        Panel::Edit(_) => ("编辑配置".into(), 1120., 900.),
        Panel::WireGuard => ("添加 WireGuard".into(), 890., 750.),
        Panel::Local(_) => ("本地订阅".into(), 920., 790.),
        Panel::Aggregate(_) => ("订阅聚合".into(), 980., 780.),
    };
    let confirm = matches!(value, Panel::Confirm { .. });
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
    let adding = matches!(value, Panel::Add(_));
    let top = move || {
        let h = window().height.0;
        if adding {
            ((h - 420.) * 0.34).clamp(40., 180.)
        } else {
            ((h - height) * 0.5).max(28.)
        }
    };
    let compact = signal(matches!(value, Panel::Add(Kind::Profile)));
    let body = untracked(|| panel(s, value, compact));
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
                    .child(
                        transitions::dialog_card()
                            .bg(style::canvas())
                            .rounded(px(16.))
                            .p(px(20.))
                            .text_color(ink())
                            .w(move || px((window().width.0 - 44.).min(width)))
                            .h(move || {
                                let preferred = if compact.get() {
                                    if s.feedback.form_notice.with(Option::is_some) {
                                        492.
                                    } else {
                                        420.
                                    }
                                } else {
                                    height
                                };
                                px((window().height.0 - top() - 28.).min(preferred))
                            })
                            .child(body)
                            .child(feedback_bar(s)),
                    ),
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

fn panel(s: State, panel: Panel, compact: Signal<bool>) -> View {
    match panel {
        Panel::Add(kind) => add(s, kind, compact),
        Panel::Aggregate(id) => aggregate::panel(s, id),
        Panel::Local(list) => local::panel(s, list),
        Panel::UserAgent(id) => user_agents::editor(s, id),
        Panel::MeshField(revision, field) => mesh::editor(s, revision, field),
        Panel::MeshProxy(revision, targets) => mesh::picker(s, revision, targets),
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
                return detail(s, title.into(), editor.text, view());
            }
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
                Document::Override(_) => {
                    "YAML 支持 +rules、proxies+、dns! 和绑定订阅的 rule-overrides。JavaScript 需要提供 main(config)。"
                }
                _ => "保存时将检查 YAML 格式。正在运行的内核会先校验，再应用新配置。",
            };
            let mut actions = row();
            if let Document::Override(id) = &editor.document {
                let filename = if s.config().is_some_and(|c| {
                    c.item(Kind::Override, id)
                        .is_ok_and(|item| item["ext"] == "js")
                }) {
                    "override.js"
                } else {
                    "override.yaml"
                };
                actions = actions.child(button("导出覆写", move || {
                    let text = s.draft.get_untracked();
                    library::save_as(s, filename, move |path| match std::fs::write(path, text) {
                        Ok(()) => s.notify("已导出覆写"),
                        Err(e) => s.error(format!("导出覆写失败：{e}")),
                    });
                }));
            }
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
                    .child(area(title, "YAML", s.draft)),
            )
        }
        Panel::Source(kind, id) => source(s, kind, id),
        Panel::Rename(kind, id) => content(
            s,
            "重命名",
            submit(s, "保存", move || {
                s.change(Change::Rename(kind, id.clone(), s.name.get_untracked()))
            }),
            card().child(secondary("名称")).child(text_field(
                "名称",
                "请输入名称",
                s.name,
                false,
                true,
            )),
        ),
        Panel::Confirm {
            title,
            message,
            action,
        } => {
            let verb = match &action {
                #[cfg(target_os = "macos")]
                Action::InstallAppUpdate(_) => "打开安装器并退出",
                #[cfg(not(target_os = "macos"))]
                Action::InstallAppUpdate(_) => "确认安装并重启",
                Action::SaveThemes(_) => "移除主题",
                Action::Close(_) => "关闭所有连接",
                Action::Restore => "恢复并替换配置",
                Action::Upload => "覆盖远程备份",
                Action::Import(_) => "导入并替换配置",
                Action::Change(Change::Settings(p)) if p.get("mcpAutoApprove").is_some() => {
                    "允许免确认写入"
                }
                Action::Change(Change::Settings(_)) => "允许本机操作",
                Action::Change(Change::Remove(kind, _)) => {
                    if *kind == Kind::Profile
                        && s.config()
                            .is_some_and(|c| c.items(Kind::Profile).len() <= 1)
                    {
                        "删除并停止内核"
                    } else {
                        "删除并切换订阅"
                    }
                }
                Action::Tun(true) => {
                    if cfg!(target_os = "windows") {
                        "以管理员身份重启"
                    } else {
                        "授予权限并开启"
                    }
                }
                _ => "继续",
            };
            let destructive_action = matches!(
                action,
                Action::Close(_)
                    | Action::SaveThemes(_)
                    | Action::Import(_)
                    | Action::Upload
                    | Action::Restore
                    | Action::Change(Change::Remove(..))
            );
            let confirm = move || {
                s.close();
                s.send(action.clone())
            };
            let button = if destructive_action {
                destructive(verb, confirm)
            } else {
                primary_button(verb, confirm)
            };
            view()
                .flex_1()
                .gap_3()
                .child(heading(title).text_size(px(17.)).truncate())
                .child(scroll().fade_edges().flex_1().child(label(message)))
                .child(
                    row()
                        .justify_end()
                        .child(super::button("返回", move || s.close()))
                        .child(button),
                )
        }
        Panel::Detail(title, text) => detail(s, title, text, view()),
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
        Panel::AppUpdate => settings::update_modal(s),
        Panel::Provider(p) => activity::provider(s, p),
        Panel::RuleTools => activity::rule_tools(s),
        Panel::WebDav => webdav(s),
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
        view().flex_1().gap_2().child(secondary("只读")).child(
            view().flex_1().bg(surface()).p_3().rounded(px(12.)).child(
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
    let save = move || {
        let Ok(mins) = minutes.get_untracked().parse::<u32>() else {
            s.error("请填写更新间隔".into());
            return;
        };
        if mins > 35791 || mins == 0 && update.get_untracked() {
            s.error("自动更新间隔应为 1 至 35791 分钟".into());
            return;
        }
        let Some(secs) = timeout
            .get_untracked()
            .parse::<u16>()
            .ok()
            .filter(|s| (1..=300).contains(s))
        else {
            s.error("超时应为 1 至 300 秒".into());
            return;
        };
        let patch = json!({"url":address.get_untracked().trim(),"authToken":auth.get_untracked(),"ageSecretKey":identity.get_untracked(),
            "userAgent":agent.get_untracked().trim(),"userAgentPreset":agent_preset.get_untracked(),
            "interval":mins,"updateTimeout":secs,"autoUpdate":update.get_untracked(),
            "useProxy":via.get_untracked(),"allowFixedInterval":fixed.get_untracked()});
        s.change(Change::Source(
            kind,
            save_id.clone(),
            status.revision,
            patch,
        ))
    };
    content(
        s,
        "订阅设置",
        submit(s, "保存", save),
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
                        .child(secondary("保存后保留现有内容，下次更新时使用新设置。")),
                )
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

fn add(s: State, kind: Kind, compact: Signal<bool>) -> View {
    let profile = kind == Kind::Profile;
    let remote = signal(profile);
    let script = signal(false);
    let via_proxy = signal(false);
    let interval = signal("0".to_string());
    let local = s.draft;
    let address = signal(String::new());
    let auth = blank();
    let agent = blank();
    let agent_preset = blank();
    let identity = blank();
    let advanced = signal(false);
    effect(move || compact.set(remote.get() && !advanced.get()));
    if profile {
        effect(move || {
            local.with(|_| ());
            identity.with(|_| ());
            remote.get();
            s.reset_preview();
        });
    }
    let save = move || {
        let mut item = json!({"name":s.name.get_untracked()});
        if !profile {
            item["ext"] = json!(if script.get_untracked() { "js" } else { "yaml" });
            item["global"] = json!(s.global.get_untracked());
        }
        if remote.get_untracked() {
            let url = address.get_untracked();
            if crate::config::subscription::parse_url(url.trim()).is_err() {
                s.error("请输入 HTTP 或 HTTPS 地址".into());
                return;
            }
            let Some(mins) = interval
                .get_untracked()
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|v| *v <= 35791)
            else {
                advanced.set(true);
                s.error("更新间隔请填写 0 至 35791 的整数，0 表示仅手动更新。".into());
                return;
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
        } else {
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
    };
    content(
        s,
        if profile {
            "添加订阅"
        } else {
            "添加覆写"
        },
        submit(s, "保存并检查", save),
        view()
            .flex_1()
            .gap_3()
            .child(
                row()
                    .child(chip(
                        "远程地址",
                        move || remote.get(),
                        move || remote.set(true),
                    ))
                    .child(chip(
                        "本地文件或粘贴",
                        move || !remote.get(),
                        move || remote.set(false),
                    ))
                    .child(when(
                        move || !profile,
                        move || {
                            row()
                                .flex_1()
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
                    )),
            )
            .child(
                when(
                    move || remote.get(),
                    move || field("名称", "可选，留空使用域名", s.name, false),
                )
                .otherwise(move || field("名称", "为本地配置命名", s.name, false)),
            )
            .child(
                when(
                    move || remote.get(),
                    move || {
                        scrolled(
                            card()
                                .child(revealable_url_field(s, address, true))
                                .child(secondary(
                                    "默认隐藏显示，可点击「显示」查看。保存时下载并检查配置，默认仅手动更新。",
                                ))
                                .child(row().child(disclosure(
                                    "认证与更新设置",
                                    move || advanced.get(),
                                    move || advanced.update(|v| *v = !*v),
                                )))
                                .child(when(
                                    move || advanced.get(),
                                    move || {
                                        view()
                                            .gap_3()
                                            .child(field(
                                                "Authorization",
                                                "可选，完整请求头的值",
                                                auth,
                                                true,
                                            ))
                                            .child(user_agents::source_field(
                                                s,
                                                agent_preset,
                                                agent,
                                            ))
                                            .child(when(
                                                move || profile,
                                                move || {
                                                    field(
                                                        "age 私钥",
                                                        "可选，多个密钥用逗号分隔",
                                                        identity,
                                                        true,
                                                    )
                                                },
                                            ))
                                            .child(
                                                row()
                                                    .child(
                                                        field(
                                                            "自动更新间隔（分钟）",
                                                            "0 表示仅手动更新",
                                                            interval,
                                                            false,
                                                        )
                                                        .flex_1(),
                                                    )
                                                    .child(
                                                        setting(
                                                            "通过本地代理下载",
                                                            "需启用本地混合端口",
                                                            toggle(
                                                                "代理下载",
                                                                move || via_proxy.get(),
                                                                move || {
                                                                    via_proxy.update(|v| *v = !*v)
                                                                },
                                                            ),
                                                        )
                                                        .flex_1(),
                                                    ),
                                            )
                                    },
                                )),
                        )
                    },
                )
                .otherwise(move || {
                    view()
                        .flex_1()
                        .gap_2()
                        .child(
                            row()
                                .child(secondary("配置内容"))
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
                                    },
                                ))
                                .child(button("读取文件", move || read_file(s, false))),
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
                                    .max_h(px(98.))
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
                        ))
                }),
            ),
    )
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
    content(s,"WebDAV 设置",submit(s,"保存",move||s.change(Change::Settings(json!({
        "webdavUrl":url.get_untracked(),"webdavDir":dir.get_untracked(),"webdavUsername":user.get_untracked(),"webdavPassword":password.get_untracked()
    })))),scrolled(stack().child(card()
        .child(field("服务器","https://…",url,false)).child(field("备份目录","clash-party",dir,false))
        .child(field("用户名","用户名",user,false)).child(field("密码","应用专用密码",password,true))
        .child(secondary("连接信息保存在本机私有配置目录。上传的 ZIP 包含订阅地址和节点配置，请使用受信任的 WebDAV 服务。")))))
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
