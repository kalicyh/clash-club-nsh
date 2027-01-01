use super::*;
use crate::{
    config::{subscription_merge, user_agent},
    engine::events::ProfileNode,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

#[derive(Clone, Copy)]
pub(in crate::ui) struct Preview {
    pub id: Signal<String>,
    pub loaded_id: Signal<String>,
    /// Revision of the profile currently loaded into the preview cache.
    /// Keeping it separate from the request serial lets us reuse completed
    /// results when the user leaves and returns to the page.
    pub revision: Signal<Option<u64>>,
    pub next_serial: Signal<u64>,
    pub serial: Signal<u64>,
    pub delay_serial: Signal<u64>,
    pub nodes: Signal<Arc<Vec<ProfileNode>>>,
    pub partial: Signal<bool>,
    pub error: Signal<Option<String>>,
    pub loading: Signal<bool>,
    pub loaded: Signal<bool>,
    pub delay_id: Signal<String>,
    pub progress: Signal<state::DelayProgress>,
    pub delays: Signal<HashMap<String, HashMap<String, u32>>>,
}

impl Preview {
    pub fn new() -> Self {
        Self {
            id: signal(String::new()),
            loaded_id: signal(String::new()),
            revision: signal(None),
            next_serial: signal(0),
            serial: signal(0),
            delay_serial: signal(0),
            nodes: signal(Arc::default()),
            partial: signal(false),
            error: signal(None),
            loading: signal(false),
            loaded: signal(false),
            delay_id: signal(String::new()),
            progress: signal(state::DelayProgress::default()),
            delays: signal(HashMap::new()),
        }
    }

    fn alloc_serial(self) -> u64 {
        let mut next = 0;
        self.next_serial.update(|v| {
            *v += 1;
            next = *v;
        });
        next
    }

    pub fn reset(self) {
        let serial = self.alloc_serial();
        self.serial.set(serial);
        self.nodes.set(Arc::default());
        self.loaded_id.set(String::new());
        self.partial.set(false);
        self.error.set(None);
        self.loading.set(false);
        self.loaded.set(false);
    }

    fn request(self, s: State, names: Vec<String>) {
        self.request_for(s, self.id.get_untracked(), names);
    }

    fn request_for(self, s: State, id: String, names: Vec<String>) {
        let Some(client) = s.service_link() else {
            return;
        };
        let serial = if names.is_empty() {
            self.reset();
            self.loading.set(true);
            self.serial.get_untracked()
        } else {
            let serial = self.alloc_serial();
            self.delay_serial.set(serial);
            self.delay_id.set(id.clone());
            self.error.set(None);
            self.progress.set(state::DelayProgress::new(&names));
            serial
        };
        if let Err(error) = client.send(Action::ProfileNodes(serial, id, names)) {
            if serial == self.delay_serial.get_untracked() {
                self.finish_delay(Some(error.to_string()));
            } else {
                self.finish_load(Some(error.to_string()));
            }
        }
    }

    pub fn finish_load(self, error: Option<String>) {
        self.loading.set(false);
        self.loaded.set(error.is_none());
        self.error.set(error);
    }

    pub fn finish_delay(self, error: Option<String>) {
        self.progress.set(state::DelayProgress::default());
        if error.is_some() {
            self.error.set(error);
        }
    }
}

fn open_work_dir(s: State, profile_id: String) {
    let info = s.status.with_untracked(|v| {
        v.as_ref()
            .map(|st| (st.root.clone(), st.config.app["diffWorkDir"] == true))
    });
    let (root, diff) = match info {
        Some(pair) => pair,
        None => match storage::data_dir() {
            Ok(root) => (root, false),
            Err(err) => {
                s.error(err.to_string());
                return;
            }
        },
    };
    let target = if diff && !profile_id.is_empty() && profile_id != "default" {
        storage::child(&root, &format!("work/{profile_id}"))
            .or_else(|_| storage::child(&root, "work"))
            .unwrap_or_else(|_| root.clone())
    } else {
        storage::child(&root, "work").unwrap_or_else(|_| root.clone())
    };
    let existing = if target.is_dir() || (storage::private_dir(&target).is_ok() && target.is_dir())
    {
        target
    } else {
        root
    };
    let open_target = storage::display_path(&existing);
    spawn(async move {
        if let Err(e) = open_path(open_target).await {
            s.error(e)
        }
    });
}

fn node(s: State, n: ProfileNode) -> View {
    let p = s.preview;
    let name = n.name.clone();
    let waiting = computed(move || {
        let id = p.id.get();
        p.delay_id.with(|active| *active == id)
            && p.progress.with(|set| set.pending.contains(&name))
    });
    let name = n.name.clone();
    let ms = computed(move || {
        let id = p.id.get();
        p.delays
            .with(|d| d.get(&id).and_then(|m| m.get(&name).copied()))
    });
    let test = n.name.clone();
    row()
        .h(px(44.))
        .gap(px(8.))
        .border_t_1()
        .border_color(border())
        .child(label(n.name.clone()).flex_1().min_w(px(0.)).truncate())
        .child(secondary(if n.udp {
            format!("{} · UDP", n.kind)
        } else {
            n.kind
        }))
        .child(
            control(format!("订阅测速 {}", n.name), move || {
                p.request(s, vec![test.clone()])
            })
            .w(px(76.))
            .h(px(30.))
            .flex_row()
            .items_center()
            .justify_end()
            .px(px(4.))
            .hover(|h| h.border_color(selected_edge()))
            .child(dynamic(move || {
                if waiting.get() {
                    spinner(false)
                } else {
                    view().child(
                        secondary(move || match ms.get() {
                            None => "测速".into(),
                            Some(0) => "超时".into(),
                            Some(v) => format!("{v} ms"),
                        })
                        .text_color(move || match ms.get() {
                            None => accent(),
                            Some(0) => danger(),
                            Some(_) => good(),
                        }),
                    )
                }
            })),
        )
}

pub(super) fn panel(s: State) -> View {
    let p = s.preview;
    let strategy_open = signal(false);
    let draft_multi = signal(Vec::<String>::new());
    let draft_priority = signal(Vec::<String>::new());
    let synced_key = signal((String::new(), Option::<u64>::None));

    let selection = computed(move || {
        let c = s.config()?;
        let q = s.filter.get().trim().to_lowercase();
        let id = p.id.get();
        let selected = c
            .items(Kind::Profile)
            .iter()
            .filter(|item| activity::matches_filter(&q, string(item, "name")))
            .min_by_key(|item| {
                if item["id"] == id {
                    0
                } else if item["id"] == c.current() {
                    1
                } else {
                    2
                }
            })?;
        Some((
            string(selected, "id").to_owned(),
            string(selected, "name").to_owned(),
            s.status.with(|st| st.as_ref().map(|st| st.revision)),
            updatable(selected),
        ))
    });
    effect(move || {
        if !s.visible() || s.page.get() != Page::Profiles {
            return;
        }
        if let Some((id, _, revision, is_remote)) = selection.get() {
            let cached = p.loaded.get_untracked()
                && !p.partial.get_untracked()
                && p.loaded_id.get_untracked() == id
                && p.revision.get_untracked() == revision;
            if p.id.get_untracked() != id {
                p.id.set(id.clone());
            }
            if p.revision.get_untracked() != revision {
                p.revision.set(revision);
            }
            if !is_remote && strategy_open.get_untracked() {
                strategy_open.set(false);
            }
            if synced_key.get_untracked() != (id.clone(), revision) {
                synced_key.set((id.clone(), revision));
                if let Some(c) = s.config()
                    && let Ok(item) = c.item(Kind::Profile, &id)
                {
                    draft_multi.set(user_agents::string_list(item, "multiUserAgents"));
                    draft_priority.set(user_agents::string_list(item, "protocolPriority"));
                }
            }
            if !cached {
                p.request_for(s, id, vec![]);
            }
        } else {
            p.reset();
            strategy_open.set(false);
        }
    });
    let order = computed(move || {
        let id = p.id.get();
        let active_delay = p.delay_id.with(|active| *active == id);
        p.nodes.with(|nodes| {
            let mut indices: Vec<_> = (0..nodes.len()).collect();
            p.delays.with(|all| {
                let delays = all.get(&id);
                p.progress.with(|pending| {
                    let idle = state::DelayProgress::default();
                    let progress = if active_delay { pending } else { &idle };
                    indices.sort_by_cached_key(|i| {
                        let name = &nodes[*i].name;
                        progress.sort_key(name, delays.and_then(|d| d.get(name).copied()))
                    })
                })
            });
            indices
        })
    });
    let protocol_summary = computed(move || {
        p.nodes.with(|nodes| {
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for n in nodes.iter() {
                let key = subscription_merge::canonical_protocol(&n.kind);
                if !key.is_empty() {
                    *counts.entry(key).or_default() += 1;
                }
            }
            let mut items: Vec<_> = counts.into_iter().collect();
            items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            items
        })
    });
    let save_strategy = move |refresh: bool| {
        let Some((id, _, Some(revision), true)) = selection.get_untracked() else {
            return;
        };
        let patch = json!({
            "multiUserAgents": draft_multi.get_untracked(),
            "protocolPriority": draft_priority.get_untracked(),
        });
        s.change(Change::Source(Kind::Profile, id.clone(), revision, patch));
        if refresh {
            s.send(Action::RefreshItem(Kind::Profile, id));
        }
        strategy_open.set(false);
    };

    card()
        .flex_1()
        .min_w(px(0.))
        .min_h(px(0.))
        .gap(px(10.))
        .child(
            row()
                .child(
                    heading(move || {
                        selection
                            .get()
                            .map_or_else(|| "订阅节点".into(), |(_, name, ..)| name)
                    })
                    .truncate()
                    .flex_1()
                    .min_w(px(0.)),
                )
                .child(secondary(move || {
                    format!("{} 个节点", p.nodes.with(|v| v.len()))
                }))
                .child(when(
                    move || selection.get().is_some_and(|(_, _, _, remote)| remote),
                    move || {
                        disclosure(
                            "协议与多 UA",
                            move || strategy_open.get(),
                            move || strategy_open.update(|v| *v = !*v),
                        )
                    },
                ))
                .child(dynamic(move || {
                    let count = p.nodes.with(|v| v.len());
                    button(
                        if count > 0 {
                            format!("测速全部 {count} 个")
                        } else {
                            "全部测速".into()
                        },
                        move || {
                            p.request(
                                s,
                                p.nodes
                                    .with_untracked(|v| v.iter().map(|n| n.name.clone()).collect()),
                            )
                        },
                    )
                    .disabled(count == 0)
                })),
        )
        .child(dynamic(move || {
            let counts = protocol_summary.get();
            let active_info = selection.get().and_then(|(id, _, _, _)| {
                let c = s.config()?;
                let item = c.item(Kind::Profile, &id).ok()?;
                let multi: Vec<String> = array(item, "multiUserAgents")
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|raw| user_agent::label(&c.app, raw))
                    .collect();
                let prio: Vec<String> = array(item, "protocolPriority")
                    .iter()
                    .filter_map(Value::as_str)
                    .map(subscription_merge::protocol_label)
                    .collect();
                Some((multi, prio))
            });
            let (multi, prio) = active_info.unwrap_or_default();
            if counts.is_empty() && multi.is_empty() && prio.is_empty() {
                return view();
            }
            let mut strip = row().flex_wrap().gap(px(6.));
            for (proto, count) in counts.into_iter().take(6) {
                strip = strip.child(
                    row()
                        .px(px(7.))
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(inset())
                        .child(
                            secondary(format!(
                                "{} {}",
                                subscription_merge::protocol_label(&proto),
                                count
                            ))
                            .text_size(px(11.)),
                        ),
                );
            }
            if !multi.is_empty() {
                strip = strip.child(
                    row()
                        .px(px(7.))
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(tint())
                        .child(
                            secondary(format!("多 UA：{}", multi.join(" + ")))
                                .text_color(accent())
                                .text_size(px(11.)),
                        ),
                );
            }
            if !prio.is_empty() {
                let text = prio.iter().take(4).cloned().collect::<Vec<_>>().join(" > ");
                let suffix = if prio.len() > 4 { "…" } else { "" };
                strip = strip.child(
                    row()
                        .px(px(7.))
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(tint())
                        .child(
                            secondary(format!("优先：{text}{suffix}"))
                                .text_color(accent())
                                .text_size(px(11.)),
                        ),
                );
            }
            strip
        }))
        .child(when(
            move || strategy_open.get(),
            move || {
                view()
                    .p(px(10.))
                    .gap(px(8.))
                    .rounded(px(10.))
                    .bg(inset())
                    .border_1()
                    .border_color(border())
                    .child(
                        scroll().fade_edges().max_h(px(330.)).child(
                            view()
                                .gap(px(10.))
                                .child(user_agents::multi_ua_field(s, draft_multi, true))
                                .child(view().h(px(1.)).w_full().bg(border()))
                                .child(user_agents::protocol_priority_field(draft_priority, true)),
                        ),
                    )
                    .child(
                        row()
                            .justify_end()
                            .gap(px(8.))
                            .pt(px(8.))
                            .border_t_1()
                            .border_color(border())
                            .child(
                                button("保存（下次更新生效）", move || {
                                    save_strategy(false)
                                })
                                .disabled(move || s.busy.get()),
                            )
                            .child(
                                primary_button("保存并立即拉取", move || {
                                    save_strategy(true)
                                })
                                .disabled(move || s.busy.get()),
                            ),
                    )
            },
        ))
        .child(when(
            move || p.partial.get(),
            move || {
                let hint = computed(move || {
                    let diff = s.config().is_some_and(|c| c.app["diffWorkDir"] == true);
                    if diff {
                        let id = p.id.get();
                        if !id.is_empty() && id != "default" {
                            return format!(
                                "部分外部节点集未加载（远程集合尚未缓存或本地文件不可读）。本地 type: file 集合请放在工作目录 work/{id}/ 下。"
                            );
                        }
                    }
                    "部分外部节点集未加载（远程集合尚未缓存或本地文件不可读）。本地 type: file 集合请放在内核工作目录 work/ 下。".to_owned()
                });
                row()
                    .gap(px(8.))
                    .items_center()
                    .child(secondary(move || hint.get()).flex_1())
                    .child(button("打开工作目录", move || {
                        open_work_dir(s, p.id.get_untracked())
                    }))
                    .child(button("重新加载", move || p.request(s, vec![])))
            },
        ))
        .child(when(
            move || p.error.with(Option::is_some),
            move || {
                row()
                    .child(
                        secondary(move || p.error.get().unwrap_or_default())
                            .flex_1()
                            .text_color(danger()),
                    )
                    .child(button("重新加载", move || p.request(s, vec![])))
            },
        ))
        .child(
            list(
                move || order.with(Vec::len),
                move |at| {
                    let item = computed(move || {
                        let idx = at.index();
                        order
                            .with(|v| v.get(idx).copied())
                            .and_then(|i| p.nodes.with(|v| v.get(i).cloned()))
                    });
                    view().h(px(44.)).child(dynamic(move || {
                        item.get().map_or_else(view, |n| node(s, n))
                    }))
                },
            )
            .key_at(move |i| {
                (
                    p.nodes.with(|v| Arc::as_ptr(v) as usize),
                    order.with(|v| v.get(i).copied()),
                )
            })
            .estimated_item_size(px(44.))
            .flex_1()
            .empty(secondary(move || {
                if p.loading.get() {
                    "正在读取节点…"
                } else if selection.get().is_none() {
                    "请选择订阅"
                } else {
                    "暂无可预览的节点"
                }
            })),
        )
}
