use super::*;
use crate::engine::events::ProfileNode;
use std::{collections::HashMap, sync::Arc};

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
        let Some(client) = s.client.get() else { return };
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
        ))
    });
    effect(move || {
        if !s.visible() || s.page.get() != Page::Profiles {
            return;
        }
        if let Some((id, _, revision)) = selection.get() {
            let cached = p.loaded.get_untracked()
                && p.loaded_id.get_untracked() == id
                && p.revision.get_untracked() == revision;
            if p.id.get_untracked() != id {
                p.id.set(id.clone());
            }
            if p.revision.get_untracked() != revision {
                p.revision.set(revision);
            }
            if !cached {
                p.request_for(s, id, vec![]);
            }
        } else {
            p.reset();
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
                            .map_or_else(|| "订阅节点".into(), |(_, name, _)| name)
                    })
                    .truncate()
                    .flex_1()
                    .min_w(px(0.)),
                )
                .child(secondary(move || {
                    format!("{} 个节点", p.nodes.with(|v| v.len()))
                }))
                .child(
                    button("全部测速", move || {
                        p.request(
                            s,
                            p.nodes
                                .with_untracked(|v| v.iter().map(|n| n.name.clone()).collect()),
                        )
                    })
                    .disabled(move || p.nodes.with(|v| v.is_empty())),
                ),
        )
        .child(when(
            move || p.partial.get(),
            || secondary("仅展示静态节点和可直接解析的内联节点，未加载外部或复杂改名节点集。"),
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
                    dynamic(move || {
                        order
                            .with(|v| v.get(at.index()).copied())
                            .and_then(|i| p.nodes.with(|v| v.get(i).cloned()))
                            .map_or_else(view, |n| node(s, n))
                    })
                },
            )
            .key_at(move |i| order.with(|v| v.get(i).copied()))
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
