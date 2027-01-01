use super::*;
use crate::config::local::{self, Form, Operation, Section};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Browse,
    Edit(Option<usize>),
    Remove(usize),
}

#[derive(Clone, Copy)]
struct Browser {
    state: State,
    data: Stored<Arc<local::List>>,
    mode: Signal<Mode>,
    filter: Signal<String>,
}

trait SectionUi {
    fn label(self) -> &'static str;
}

impl SectionUi for Section {
    fn label(self) -> &'static str {
        match self {
            Self::Nodes => "节点",
            Self::Groups => "代理组",
            Self::Rules => "规则",
        }
    }
}

impl Browser {
    fn back(self) {
        if self.mode.get_untracked() == Mode::Browse {
            self.state.close();
        } else {
            self.mode.set(Mode::Browse);
        }
    }

    fn send(self, op: Operation) {
        if !self.state.busy.get_untracked() {
            self.state
                .send(Action::EditLocal(self.data.get().target.clone(), op))
        }
    }

    fn title(self, text: String, action: impl IntoElement) -> View {
        forms::back(text, move || self.back()).child(action)
    }

    fn browse(self) -> View {
        let data = self.data.get();
        let section = data.target.section;
        let rows = computed(move || {
            let q = self.filter.get().trim().to_lowercase();
            self.data
                .get()
                .entries
                .iter()
                .enumerate()
                .filter_map(|(i, v)| {
                    let found = q.is_empty()
                        || if section == Section::Rules {
                            v.as_str().is_some_and(|s| s.to_lowercase().contains(&q))
                        } else {
                            ["name", "type", "server"]
                                .iter()
                                .any(|k| string(v, k).to_lowercase().contains(&q))
                        };
                    found.then_some(i)
                })
                .collect::<Vec<_>>()
        });
        let body = list(
            move || rows.with(Vec::len),
            move |at| {
                let pos = move || rows.with(|items| items.get(at.index()).copied());
                let entry = move || {
                    let data = self.data.get();
                    let Some((i, v)) = pos().and_then(|i| data.entries.get(i).map(|v| (i, v)))
                    else {
                        return String::new();
                    };
                    if section == Section::Rules {
                        format!("{}    {}", i + 1, v.as_str().unwrap_or("请在 YAML 中编辑"))
                    } else {
                        format!("{}    {}", i + 1, string(v, "name"))
                    }
                };
                let detail = move || {
                    let data = self.data.get();
                    let Some(v) = pos().and_then(|i| data.entries.get(i)) else {
                        return String::new();
                    };
                    match section {
                        Section::Nodes => {
                            format!("{}    {}", string(v, "type"), string(v, "server"))
                        }
                        Section::Groups => format!(
                            "{}    {} 个成员",
                            string(v, "type"),
                            array(v, "proxies").len()
                        ),
                        Section::Rules => String::new(),
                    }
                };
                let last = self.data.with(|data| data.entries.len());
                let mut info = view().flex_1().gap_1().child(label(entry).truncate());
                if section != Section::Rules {
                    info = info.child(secondary(detail).truncate())
                }
                row()
                    .h(px(60.))
                    .border_b_1()
                    .border_color(border())
                    .child(info)
                    .child(
                        button("上移", move || {
                            if let Some(i) = pos() {
                                self.send(Operation::Move(i, -1))
                            }
                        })
                        .disabled(move || pos().is_none_or(|i| i == 0) || self.state.busy.get()),
                    )
                    .child(
                        button("下移", move || {
                            if let Some(i) = pos() {
                                self.send(Operation::Move(i, 1))
                            }
                        })
                        .disabled(move || {
                            pos().is_none_or(|i| i + 1 >= last) || self.state.busy.get()
                        }),
                    )
                    .child(button("编辑", move || {
                        if let Some(i) = pos() {
                            self.mode.set(Mode::Edit(Some(i)))
                        }
                    }))
                    .child(destructive("删除", move || {
                        if let Some(i) = pos() {
                            self.mode.set(Mode::Remove(i))
                        }
                    }))
            },
        )
        .fade_edges()
        .estimated_item_size(px(60.))
        .flex_1()
        .empty(empty("没有匹配的条目", "可以添加条目或清除筛选。"));
        view()
            .flex_1()
            .gap_3()
            .child(self.title(
                format!("本地订阅 · {}", data.title),
                primary_button(format!("添加{}", section.label()), move || {
                    self.mode.set(Mode::Edit(None))
                }),
            ))
            .child(
                row()
                    .children([Section::Nodes, Section::Groups, Section::Rules].map(|x| {
                        chip(
                            x.label(),
                            move || x == section,
                            move || {
                                if x != section {
                                    self.state.send(Action::BrowseLocal(
                                        self.data.get().target.id.clone(),
                                        x,
                                    ));
                                }
                            },
                        )
                    }))
                    .child(
                        input_box(
                            "筛选条目",
                            "按名称、类型、服务器或规则内容筛选",
                            self.filter,
                            false,
                        )
                        .flex_1(),
                    )
                    .child(secondary(move || format!("共 {} 条", rows.with(Vec::len)))),
            )
            .child(card().flex_1().child(body))
            .child(secondary(
                "保存时会重新生成订阅 YAML，注释和锚点可能变化。需要保留原文时请返回使用「编辑」。",
            ))
    }

    fn remove(self, i: usize) -> View {
        let data = self.data.get();
        let value = &data.entries[i];
        let name = value.as_str().unwrap_or_else(|| string(value, "name"));
        let kind = data.target.section.label();
        view()
            .flex_1()
            .gap_3()
            .child(
                self.title(
                    format!("删除{kind}"),
                    destructive(format!("删除{kind}"), move || {
                        self.send(Operation::Remove(i))
                    })
                    .disabled(move || self.state.busy.get()),
                ),
            )
            .child(card().child(label(name.to_owned())).child(secondary(
                "将从本地订阅中永久移除此条目，无法撤销。仍有引用的节点或代理组无法删除。",
            )))
    }

    fn edit(self, i: Option<usize>) -> View {
        let data = self.data.get();
        let section = data.target.section;
        let form = match Form::open(section, i.and_then(|n| data.entries.get(n))) {
            Ok(f) => f,
            Err(e) => {
                return view()
                    .gap_3()
                    .child(self.title("无法分项编辑".into(), view()))
                    .child(label(e.to_string()));
            }
        };
        let kind = signal(form.kind);
        let name = signal(form.name);
        let server = signal(form.server);
        let port = signal(form.port);
        let members = signal(form.members);
        let extra = signal(form.extra);
        let pattern = signal(form.pattern);
        let target = signal(form.target);
        let flags = signal(form.flags);
        let save = move || {
            self.send(Operation::Save(
                i,
                Box::new(Form {
                    kind: kind.get_untracked(),
                    name: name.get_untracked(),
                    server: server.get_untracked(),
                    port: port.get_untracked(),
                    members: members.get_untracked(),
                    extra: extra.get_untracked(),
                    pattern: pattern.get_untracked(),
                    target: target.get_untracked(),
                    flags: flags.get_untracked(),
                }),
            ))
        };
        let mut body = card();
        if section != Section::Groups {
            let field = if section == Section::Rules {
                "ruleTypes"
            } else {
                "proxyTypes"
            };
            let caps = self
                .state
                .status
                .with(|v| v.as_ref().map(|v| v.capabilities.clone()))
                .unwrap_or_default();
            if !array(&caps, field).is_empty() {
                let options = array(&caps, field)
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join("、");
                body = body.child(secondary(format!("内核支持    {options}")));
            }
        }
        if section == Section::Rules {
            body = body
                .child(
                    row()
                        .child(field("规则类型", "DOMAIN-SUFFIX", kind, false).flex_1())
                        .child(
                            field("目标", "节点、代理组、DIRECT 或 REJECT", target, false).flex_1(),
                        ),
                )
                .child(field(
                    "匹配内容",
                    "MATCH 留空，其他类型填写域名、网段或规则条件",
                    pattern,
                    false,
                ))
                .child(field("附加选项", "可选，src 或 no-resolve", flags, false))
                .child(secondary(
                    "新规则会插在第一条 MATCH 前。可在规则列表中调整顺序。",
                ));
        } else {
            body = body.child(
                row()
                    .child(field("名称", "在本订阅内唯一", name, false).flex_1())
                    .child(
                        field(
                            "类型",
                            if section == Section::Nodes {
                                "例如 socks5、ss 或 vmess"
                            } else {
                                "例如 select 或 url-test"
                            },
                            kind,
                            false,
                        )
                        .flex_1(),
                    ),
            );
            if section == Section::Nodes {
                body = body.child(
                    row()
                        .child(field("服务器", "域名或 IP 地址", server, false).flex_1())
                        .child(field("端口", "1 至 65535", port, false).w(px(148.))),
                );
            } else {
                body = body.child(secondary("代理组成员，每行一个名称")).child(
                    area(
                        "代理组成员",
                        "填写节点、其他代理组或 DIRECT 等内置策略",
                        members,
                    )
                    .h(px(145.))
                    .flex_none(),
                );
            }
            body = body
                .child(secondary("其他参数（YAML） · 可能包含密钥，请勿分享"))
                .child(
                    area("其他参数", "可选，填写协议相关参数或提供者配置", extra)
                        .h(px(168.))
                        .flex_none(),
                )
                .child(secondary(
                    "重命名会同步修改本地订阅内的引用。请单独核对外部覆写和脚本。",
                ));
        }
        let verb = if i.is_some() { "编辑" } else { "添加" };
        let save_label = match section {
            Section::Nodes => "保存节点",
            Section::Groups => "保存代理组",
            Section::Rules => "保存规则",
        };
        view()
            .flex_1()
            .gap_3()
            .child(self.title(
                format!("{verb}{}", section.label()),
                forms::submit(self.state, save_label, save),
            ))
            .child(scrolled(body))
    }
}

pub(super) fn panel(s: State, data: Arc<local::List>) -> View {
    let b = Browser {
        state: s,
        data: stored(data),
        mode: signal(Mode::Browse),
        filter: signal(String::new()),
    };
    on_key_with(
        "escape",
        KeyOptions {
            when: nsh_core::keymap::When::Always,
            ..Default::default()
        },
        move |_| b.back(),
    );
    view().flex_1().child(dynamic(move || match b.mode.get() {
        Mode::Browse => b.browse(),
        Mode::Edit(i) => b.edit(i),
        Mode::Remove(i) => b.remove(i),
    }))
}
