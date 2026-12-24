mod preview;
use super::*;
use crate::{config::aggregate::is_aggregate, storage};
use nsh_core::file_dialog::{OpenDialog, SaveDialog};
pub(super) use preview::Preview;
use std::path::PathBuf;

pub(super) fn pick(
    s: State,
    title: &'static str,
    folder: bool,
    done: impl FnOnce(PathBuf) + 'static,
) {
    let dialog = if folder {
        OpenDialog::folders()
    } else {
        OpenDialog::files()
    };
    spawn(async move {
        match pick_paths(dialog.title(title)).await {
            Ok(Some(paths)) => {
                if let Some(path) = paths.into_iter().next() {
                    done(path)
                }
            }
            Ok(None) => {}
            Err(e) => s.error(e),
        }
    });
}

pub(super) fn save_as(s: State, name: &'static str, done: impl FnOnce(PathBuf) + 'static) {
    spawn(async move {
        match pick_save_path(SaveDialog::new().title("另存为新文件").file_name(name)).await {
            Ok(Some(p)) => done(p),
            Ok(None) => {}
            Err(e) => s.error(e),
        }
    });
}

pub(super) fn backup(s: State) {
    spawn(async move {
        let filename = chrono::Local::now()
            .format("Clash-Club-%Y-%m-%d-%H%M%S.zip")
            .to_string();
        match pick_save_path(SaveDialog::new().title("保存配置备份").file_name(filename)).await
        {
            Ok(Some(p)) => s.send(Action::Backup(p)),
            Ok(None) => {}
            Err(e) => s.error(e),
        }
    });
}

pub(super) fn import(s: State, path: PathBuf) {
    s.confirm("导入备份或旧版配置",format!("将导入选定的订阅、覆写和规则。仅导入已保存的 YAML 配置，旧版内置服务的订阅将保留为本地快照。替换前会自动备份。不会改动源文件。请确认信任其中的 JavaScript 脚本。\n\n{}",path.display()),Action::Import(path));
}

fn metadata(item: &Value, kind: Kind) -> String {
    let mut parts = vec![];
    if kind != Kind::Profile || item["type"] != "remote" {
        parts.push(if is_aggregate(item) {
            format!("聚合 · {} 个来源", array(item, "sources").len())
        } else if item["type"] == "remote" {
            "远程".to_owned()
        } else {
            "本地".to_owned()
        });
    }
    if kind == Kind::Override {
        parts.push(
            if item["ext"] == "js" {
                "JavaScript"
            } else {
                "YAML"
            }
            .into(),
        )
    } else if !array(item, "override").is_empty() {
        parts.push(format!("{} 项覆写", array(item, "override").len()));
    }
    if let Some(note) = item["linkImport"].as_str() {
        parts.push(note.to_owned());
    }
    if kind != Kind::Profile {
        let dates = profile_dates(item);
        if !dates.is_empty() {
            parts.push(dates);
        }
    }
    parts.join("    ·    ")
}

fn profile_dates(item: &Value) -> String {
    let mut parts = vec![];
    if let Some(t) = item["updated"]
        .as_i64()
        .and_then(chrono::DateTime::from_timestamp_millis)
    {
        parts.push(
            t.with_timezone(&chrono::Local)
                .format("%m-%d %H:%M 更新")
                .to_string(),
        );
    }
    if let Some(t) = item["extra"]["expire"]
        .as_i64()
        .filter(|n| *n > 0)
        .and_then(|sec| chrono::DateTime::from_timestamp(sec, 0))
    {
        parts.push(
            t.with_timezone(&chrono::Local)
                .format("%Y-%m-%d 到期")
                .to_string(),
        );
    }
    parts.join("    ·    ")
}

pub(super) fn migrate(s: State) {
    if let Ok(path) = storage::legacy_dir()
        && path.join("profile.yaml").is_file()
    {
        import(s, path)
    } else {
        pick(s, "选择旧版数据目录", true, move |path| {
            import(s, path)
        })
    }
}

pub(super) fn restore(s: State) {
    pick(s, "选择 ZIP 备份", false, move |path| import(s, path))
}

pub(super) fn updatable(item: &Value) -> bool {
    item["type"] == "remote" && !item["pluginId"].is_string()
}

fn more_actions(
    s: State,
    kind: Kind,
    item: &Value,
    position: usize,
    c: &Catalog,
    managed: &str,
) -> View {
    let id = string(item, "id").to_owned();
    let name = string(item, "name").to_owned();
    let title = name.clone();
    let key = id.clone();
    let mut actions = row().gap(px(7.)).flex_wrap();
    if kind == Kind::Profile {
        let key = id.clone();
        if is_aggregate(item) {
            actions = actions.child(button("编辑聚合", move || {
                s.panel.set(Some(Panel::Aggregate(Some(key.clone()))))
            }));
        } else {
            let doc = Document::Profile(key);
            actions = actions.child(button("编辑", move || s.send(Action::Read(doc.clone()))));
        }
    }
    actions = actions.child(button("重命名", move || {
        s.name.set(title.clone());
        s.panel.set(Some(Panel::Rename(kind, key.clone())));
    }));
    if updatable(item) {
        let key = id.clone();
        actions = actions.child(button("订阅设置", move || {
            s.panel.set(Some(Panel::Source(kind, key.clone())))
        }));
    }
    if kind == Kind::Profile
        && item["type"] == "remote"
        && crate::engine::plugins::mesl::matches_url(string(item, "url"))
    {
        actions = actions.child(button("管理登录信息", move || {
            s.plugins_tab.set(1);
            s.goto(Page::Plugins);
        }));
    }
    if kind == Kind::Override
        && c.item(Kind::Profile, managed)
            .is_ok_and(|p| p["ruleOverride"] != id)
        && crate::config::rule_edits::bindable(item)
    {
        let pid = managed.to_owned();
        let key = id.clone();
        actions = actions.child(button("绑定订阅规则", move || {
            bind_rules(s, pid.clone(), key.clone())
        }));
    }
    let len = c.items(kind).len();
    if len > 1 {
        for (delta, label, at_end) in [
            (-1, "上移", position == 0),
            (1, "下移", position + 1 == len),
        ] {
            let key = id.clone();
            actions = actions.child(
                button(label, move || {
                    s.change(Change::Move(kind, key.clone(), delta))
                })
                .disabled(move || {
                    at_end || s.busy.get() || !s.filter.with(|q| q.trim().is_empty())
                }),
            );
        }
    }
    let active = kind == Kind::Profile && id == c.current();
    let replacement = c
        .items(kind)
        .iter()
        .find(|v| v["id"] != id)
        .map(|v| string(v, "name").to_owned());
    actions.child(spacer()).child(
        destructive("删除", move || {
            let action = Action::Change(Change::Remove(kind, id.clone()));
            if active && s.running() {
                if let Some(next) = &replacement {
                    s.confirm(
                        format!("删除「{name}」"),
                        format!(
                            "内核正在使用这份订阅。删除后会立即改用「{next}」，现有连接可能中断。"
                        ),
                        action,
                    );
                } else {
                    s.confirm(
                        format!("删除「{name}」"),
                        "这是最后一份订阅。删除后会停止内核并释放代理，现有连接会中断。",
                        action,
                    );
                }
            } else {
                s.send(action)
            }
        })
        .disabled(move || s.busy.get()),
    )
}

fn bind_rules(s: State, profile: String, id: String) {
    if let Some(revision) = s
        .status
        .with_untracked(|status| status.as_ref().map(|st| st.revision))
    {
        s.change(Change::RuleOverrides {
            revision,
            profile,
            global: None,
            local: None,
            binding: Some(id),
            override_text: None,
        });
    }
}

fn entry(
    s: State,
    c: &Catalog,
    kind: Kind,
    position: usize,
    expanded: Signal<String>,
    managed: &str,
) -> View {
    let item = &c.items(kind)[position];
    let id = string(item, "id").to_owned();
    let name = string(item, "name").to_owned();
    let active = kind == Kind::Profile && c.current() == id;
    let aggregate = kind == Kind::Profile && is_aggregate(item);
    let key = id.clone();
    let switching = computed(move || {
        s.feedback.find(|i| match i {
            feedback::Intent::Profile(v) if kind == Kind::Profile => Some(*v == key),
            _ => None,
        })
    });
    let selected = move || switching.get().unwrap_or(active);
    let mut actions = row().gap(px(7.)).flex_wrap();
    if kind == Kind::Profile && !active {
        let key = id.clone();
        actions = actions.child(
            button("使用", move || {
                s.change(Change::SelectProfile(key.clone()))
            })
            .disabled(move || switching.get().is_some())
            .accessibility_description(format!("切换到「{name}」")),
        );
    }
    if item["type"] == "remote" {
        if !item["pluginId"].is_string() {
            let key = id.clone();
            let status = id.clone();
            actions = actions.child(dynamic(move || {
                let waiting = s.feedback.updating(kind, &status);
                let key = key.clone();
                button(if waiting { "更新中…" } else { "更新" }, move || {
                    s.send(Action::RefreshItem(kind, key.clone()))
                })
                .disabled(waiting)
            }));
            if kind == Kind::Profile
                && crate::engine::plugins::mesl::matches_url(string(item, "url"))
            {
                let key = id.clone();
                let pname = name.clone();
                actions = actions.child(dynamic(move || {
                    let snap = s.plugins.get();
                    if !snap.mesl_enabled {
                        return view();
                    }
                    let btn_label = if snap.mesl_logged_in {
                        if snap.mesl_email.is_empty() {
                            "已登录".to_owned()
                        } else {
                            format!("已登录 {}", snap.mesl_email)
                        }
                    } else {
                        "登录更新".to_owned()
                    };
                    let key = key.clone();
                    let pname = pname.clone();
                    button(btn_label, move || {
                        s.mesl_challenge.set(None);
                        s.panel.set(Some(Panel::MeslLogin {
                            profile_id: key.clone(),
                            profile_name: pname.clone(),
                        }));
                    })
                    .disabled(move || s.busy.get())
                }));
            }
        } else {
            actions = actions.child(secondary("请在旧版更新此订阅"));
        }
    }
    let mut bound_editor = None;
    if kind == Kind::Override {
        use crate::config::OverrideScope;
        let profile = c.item(Kind::Profile, managed).ok();
        let global = item["global"] == true;
        let has_profile = profile.is_some();
        let attached = profile.is_some_and(|p| array(p, "override").iter().any(|v| v == &id));
        let key = id.clone();
        actions = actions
            .child(
                labeled_toggle(
                    "全局",
                    move || global,
                    move || {
                        s.change(Change::OverrideScope {
                            id: key.clone(),
                            profile: String::new(),
                            scope: if global {
                                OverrideScope::None
                            } else {
                                OverrideScope::Global
                            },
                        });
                    },
                )
                .disabled(move || s.busy.get()),
            )
            .child({
                let key = id.clone();
                let pid = managed.to_owned();
                button(
                    if global || attached {
                        "已应用"
                    } else {
                        "应用"
                    },
                    move || {
                        s.change(Change::OverrideScope {
                            id: key.clone(),
                            profile: pid.clone(),
                            scope: if attached {
                                OverrideScope::None
                            } else {
                                OverrideScope::Subscription
                            },
                        });
                    },
                )
                .opacity(if attached && !global { 0.50 } else { 1.0 })
                .disabled(move || global || !has_profile || s.busy.get())
            });
        if let Some(profile) = profile.filter(|p| p["ruleOverride"] == id).or_else(|| {
            c.items(Kind::Profile)
                .iter()
                .find(|p| p["ruleOverride"] == id)
        }) {
            bound_editor = Some(string(profile, "id").to_owned());
        }
        actions = actions.child(spacer());
    }
    if kind == Kind::Override {
        let key = id.clone();
        actions = actions.child(if let Some(profile) = bound_editor {
            button("编辑规则", move || {
                s.send(Action::RuleOverrides {
                    profile: profile.clone(),
                    global: false,
                })
            })
        } else {
            let doc = Document::Override(key);
            button("编辑", move || s.send(Action::Read(doc.clone())))
        });
    }
    if kind == Kind::Profile && item["type"] == "local" && !item["pluginId"].is_string() {
        let key = id.clone();
        actions = actions.child(button("节点与规则", move || {
            s.send(Action::BrowseLocal(
                key.clone(),
                crate::config::local::Section::Nodes,
            ))
        }));
    }
    let key = id.clone();
    let open = computed(move || expanded.with(|v| v == &key));
    let more_id = id.clone();
    let more = disclosure(
        "更多",
        move || open.get(),
        move || {
            expanded.set(if open.get_untracked() {
                String::new()
            } else {
                more_id.clone()
            })
        },
    )
    .label(format!("更多操作 {name}"));
    let details = metadata(item, kind);
    let remote_badge = (kind == Kind::Profile && item["type"] == "remote").then(|| {
        row()
            .gap(px(6.))
            .rounded(px(6.))
            .px(px(7.))
            .py(px(3.))
            .flex_shrink_0()
            .bg(tint())
            .child(dot(accent()))
            .child(secondary("远程").text_color(accent()).text_size(px(11.)))
    });
    let title = row()
        .min_w(px(0.))
        .gap(px(8.))
        .child(heading(name).truncate().min_w(px(0.)))
        .children(remote_badge)
        .child(when(selected, move || {
            row()
                .transition_colors()
                .duration(transitions::RESPONSE)
                .gap(px(6.))
                .rounded(px(6.))
                .px(px(7.))
                .py(px(3.))
                .flex_shrink_0()
                .bg(move || {
                    if switching.get() == Some(true) {
                        tint()
                    } else {
                        ok_bg()
                    }
                })
                .child(dot(move || {
                    if switching.get() == Some(true) {
                        accent()
                    } else {
                        good()
                    }
                }))
                .child(
                    secondary(move || {
                        if switching.get() == Some(true) {
                            "切换中…"
                        } else {
                            "使用中"
                        }
                    })
                    .text_color(move || {
                        if switching.get() == Some(true) {
                            accent()
                        } else {
                            good()
                        }
                    })
                    .text_size(px(11.)),
                )
        }));
    let glyph = if aggregate {
        "M4 5h7v5H4zM13 14h7v5h-7zM7 10v6h6M16 14V7h-5"
    } else if kind == Kind::Override {
        Page::Overrides.path()
    } else if item["type"] == "remote" {
        "M6 18a4.5 4.5 0 0 1-.6-9A6.5 6.5 0 0 1 18 8a5 5 0 1 1 .8 10H6Z"
    } else {
        Page::Profiles.path()
    };
    let more_key = id.clone();
    let managed = managed.to_owned();
    let target = id.clone();
    let highlight = id.clone();
    let mut entry_card = card();
    if kind == Kind::Profile {
        entry_card = entry_card
            .role(AccessibilityRole::Button)
            .label(format!("预览订阅 {}", string(item, "name")))
            .focusable(true)
            .cursor_pointer()
            .focus_visible(|v| v.outline(px(2.)).outline_color(accent()))
            .hover(|v| v.bg(hover()))
            .on_press(move || s.preview.id.set(target.clone()));
    }
    let (used, total, usage) = sidebar::usage(item, false);
    let quota = (kind == Kind::Profile && total > 0).then(|| {
        view()
            .pl(px(50.))
            .gap(px(6.))
            .child(
                row()
                    .flex_wrap()
                    .gap(px(6.))
                    .child(secondary(format!("已用 {usage}")).flex_1())
                    .child(label(format!("剩余 {}", bytes(total.saturating_sub(used))))),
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
                            .w(relative(used.min(total) as f32 / total as f32))
                            .h_full()
                            .rounded(px(3.))
                            .bg(if used >= total {
                                danger()
                            } else {
                                selected_edge()
                            }),
                    ),
            )
    });
    if kind == Kind::Profile {
        let dates = profile_dates(item);
        if !dates.is_empty() {
            actions = actions.child(
                secondary(dates)
                    .text_right()
                    .flex_1()
                    .min_w(px(118.))
                    .test_id("subscription-dates"),
            );
        }
    }
    let icon_id = id.clone();
    let avatar = dynamic_view(move || {
        if kind == Kind::Profile
            && let Some(path) = s.plugins.get().profile_icons.get(&icon_id).cloned()
            && let Ok(bytes) = std::fs::read(&path)
            && let Ok(img) = image::load_from_memory(&bytes)
        {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            return view()
                .size(px(40.))
                .rounded(px(12.))
                .bg(if active { tint() } else { inset() })
                .items_center()
                .justify_center()
                .overflow_hidden()
                .flex_shrink_0()
                .child(
                    image(nsh_core::element::ImageSrc::rgba(w, h, rgba.into_raw()))
                        .size(px(26.))
                        .rounded(px(6.)),
                );
        }
        emblem(glyph, active)
    });
    entry_card
        .key(id)
        .transition_colors()
        .duration(transitions::RESPONSE)
        .p(px(15.))
        .gap(px(13.))
        .border_color(move || {
            if kind == Kind::Profile && s.preview.id.with(|v| v == &highlight) {
                selected_edge()
            } else {
                border()
            }
        })
        .child(
            row()
                .gap(px(12.))
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.))
                        .flex_row()
                        .items_center()
                        .gap(px(10.))
                        .child(avatar)
                        .child(
                            view()
                                .min_w(px(0.))
                                .flex_1()
                                .gap(px(5.))
                                .child(title)
                                .children((!details.is_empty()).then(|| secondary(details))),
                        ),
                )
                .child(more),
        )
        .children(quota)
        .child(actions.pl(px(50.)))
        .child(when(
            move || open.get(),
            move || {
                let Some(c) = s.config() else { return view() };
                let Some((pos, item)) = c
                    .items(kind)
                    .iter()
                    .enumerate()
                    .find(|(_, v)| v["id"] == more_key)
                else {
                    return view();
                };
                more_actions(s, kind, item, pos, &c, &managed)
                    .pt(px(11.))
                    .border_t_1()
                    .border_color(border())
            },
        ))
}

fn add_subscription(s: State, address: &str) {
    let url = address.trim();
    if crate::config::subscription::parse_url(url).is_err() {
        s.error("请输入 HTTP 或 HTTPS 地址".into());
        return;
    }
    s.send(Action::Fetch(
        Kind::Profile,
        json!({
            "name": "",
            "url": url,
            "useProxy": false,
            "interval": 0,
            "autoUpdate": false,
            "allowFixedInterval": true
        }),
    ));
}

fn paste_subscription(s: State) {
    spawn(async move {
        let address = clipboard_text().await;
        if address.trim().is_empty() {
            s.error("剪贴板中没有订阅地址".into());
            return;
        }
        add_subscription(s, &address);
    });
}

pub(super) fn library(s: State, kind: Kind) -> View {
    let profiles = kind == Kind::Profile;
    let expanded = signal(String::new());
    let backups = signal(false);
    let selection = signal(String::new());
    let managed = computed(move || {
        let Some(c) = s.config() else {
            return String::new();
        };
        let id = selection.get();
        if c.item(Kind::Profile, &id).is_ok() {
            id
        } else {
            c.current().to_owned()
        }
    });
    let downloading = move || {
        s.busy.get()
            || s.feedback.has(|intent| {
                matches!(
                    intent,
                    feedback::Intent::Download | feedback::Intent::QuickDownload
                )
            })
    };
    let what = if profiles { "订阅" } else { "覆写" };
    let entries = view()
        .flex_1()
        .min_h(px(0.))
        .child(scroll().fade_edges().flex_1().child(dynamic(move || {
            let c = s.config().unwrap();
            let items = c.items(kind);
            let profile = managed.get();
            if items.is_empty() {
                return empty(
                    if profiles {
                        "还没有订阅"
                    } else {
                        "还没有文件覆写"
                    },
                    if profiles {
                        "添加远程地址、本地 YAML，或导入已有配置。"
                    } else {
                        "使用 YAML、JavaScript 或 WireGuard 调整订阅配置。"
                    },
                );
            }
            let q = s.filter.get().trim().to_lowercase();
            if profiles {
                let rows: Vec<_> = items
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| activity::matches_filter(&q, string(item, "name")))
                    .map(|(i, _)| entry(s, &c, kind, i, expanded, &profile))
                    .collect();
                if rows.is_empty() {
                    return activity::clear_filter(s, what);
                }
                return stack().gap(px(10.)).children(rows);
            }
            let profile_item = c.item(Kind::Profile, &profile).ok();
            let mut enabled = Vec::new();
            let mut disabled = Vec::new();
            for (i, item) in items.iter().enumerate() {
                if !activity::matches_filter(&q, string(item, "name")) {
                    continue;
                }
                let id = string(item, "id");
                let active = item["global"] == true
                    || profile_item.is_some_and(|p| array(p, "override").iter().any(|v| v == id));
                let card = entry(s, &c, kind, i, expanded, &profile);
                if active {
                    enabled.push(card);
                } else {
                    disabled.push(card);
                }
            }
            if enabled.is_empty() && disabled.is_empty() {
                return activity::clear_filter(s, what);
            }
            if enabled.is_empty() || disabled.is_empty() {
                let rows = if enabled.is_empty() {
                    disabled
                } else {
                    enabled
                };
                return stack().gap(px(10.)).children(rows);
            }
            let separator = |label: &'static str| {
                row()
                    .gap(px(8.))
                    .child(secondary(label))
                    .child(view().h(px(1.)).flex_1().bg(border()))
            };
            stack()
                .gap(px(10.))
                .child(separator("已启用"))
                .children(enabled)
                .child(separator("未启用").pt(px(4.)))
                .children(disabled)
        })));
    view()
        .flex_1()
        .min_h(px(0.))
        .gap_3()
        .child(if profiles {
            let toolbar = row()
                .gap(px(8.))
                .child(
                    button("新建聚合", move || {
                        s.panel.set(Some(Panel::Aggregate(None)))
                    })
                    .min_h(px(35.)),
                )
                .child(
                    disclosure(
                        "导入与备份",
                        move || backups.get(),
                        move || backups.update(|v| *v = !*v),
                    )
                    .min_h(px(35.)),
                );
            view()
                .gap(px(0.))
                .child(
                    page_header(s, Page::Profiles).child(spacer()).child(
                        row()
                            .gap(px(8.))
                            .child(toolbar.flex_shrink_0())
                            .child(
                                control("粘贴", move || paste_subscription(s))
                                    .size(px(35.))
                                    .flex_shrink_0()
                                    .items_center()
                                    .justify_center()
                                    .bg(surface())
                                    .border_1()
                                    .border_color(outline())
                                    .hover(|s| s.bg(hover()))
                                    .child(icon(
                                        "M8 5H5v16h14V5h-3M8 3h8v4H8zM8 12h8M8 16h6",
                                        18.,
                                        ink(),
                                    ))
                                    .disabled(downloading),
                            )
                            .child(
                                primary_button("添加订阅", move || s.add(Kind::Profile))
                                    .disabled(downloading),
                            ),
                    ),
                )
                .child(when(
                    move || !s.preflight.with(String::is_empty),
                    move || settings::check_report(s).pb(px(12.)),
                ))
                .child(when(
                    move || backups.get(),
                    move || {
                        view().pb(px(12.)).child(
                            card()
                                .p(px(11.))
                                .gap_2()
                                .child(
                                    row()
                                        .flex_wrap()
                                        .child(
                                            button("从旧版导入", move || migrate(s))
                                                .disabled(move || s.running()),
                                        )
                                        .child(
                                            button("导入备份", move || restore(s))
                                                .disabled(move || s.running()),
                                        )
                                        .child(button("导出备份", move || backup(s))),
                                )
                                .child(secondary(move || {
                                    if s.running() {
                                        "导入前请先停止内核。运行期间仍可导出备份。"
                                    } else {
                                        "导入会替换当前配置，替换前会自动备份。"
                                    }
                                })),
                        )
                    },
                ))
                .child(
                    secondary(move || {
                        s.config().map_or_else(String::new, |c| {
                            let count = c.items(kind).len();
                            format!("共 {count} 份订阅")
                        })
                    })
                    .truncate(),
                )
        } else {
            let choices = move || {
                s.config().map_or_else(Vec::new, |c| {
                    c.items(Kind::Profile)
                        .iter()
                        .map(|p| {
                            nsh_base::SelectItem::new(
                                string(p, "id").to_owned(),
                                string(p, "name").to_owned(),
                            )
                        })
                        .collect()
                })
            };
            let open = move |global| {
                s.send(Action::RuleOverrides {
                    profile: managed.get(),
                    global,
                })
            };
            // The theme can replace the first frame before NSH mounts the
            // select. Bind it only once its host has survived layout.
            let mounted = signal(false);
            page_header(s, Page::Overrides).child(spacer()).child(
                row()
                    .gap(px(8.))
                    .child(secondary("管理订阅").flex_shrink_0())
                    .child(
                        view()
                            .h(px(38.))
                            .w(px(200.))
                            .min_w(px(120.))
                            .on_layout(move |_: &Bounds<Points>| mounted.set(true))
                            .child(when(
                                move || mounted.get(),
                                move || {
                                    rule_edits::picker(
                                        "管理订阅",
                                        choices,
                                        move || managed.get(),
                                        move |v| selection.set(v),
                                    )
                                },
                            )),
                    )
                    .child(button("全局规则", move || open(true)).flex_shrink_0())
                    .child(button("订阅规则", move || open(false)).flex_shrink_0())
                    .child(primary_button("添加覆写", move || s.add(kind)).flex_shrink_0()),
            )
        })
        .child(if profiles {
            row()
                .flex_1()
                .min_h(px(0.))
                .gap_3()
                .items_stretch()
                .child(entries.min_w(px(0.)))
                .child(preview::panel(s))
        } else {
            entries
        })
}
