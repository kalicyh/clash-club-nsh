mod dashboard;
mod displays;
mod frame;
mod pages;
mod palette;
mod plot;
mod previews;
mod routes;
use crate::theme_nsh::*;
mod services;
mod thumbnail;
use super::*;
use crate::themes::{BUILTINS, Destination, EXAMPLES, Example, Plot, Plugin, Preferences, Store};
use nsh_core::file_dialog::FileFilter;
use std::sync::Arc;

pub(super) use dashboard::overview;
pub(super) use frame::workspace;
pub(super) use pages::custom_page;
pub(super) use plot::chart;
pub(super) use services::{
    Results, exit_risk, network_name, node_exit_summary, node_service_loading_table,
    node_service_table, service_panel,
};

#[derive(Clone, Copy)]
pub(super) struct Selection {
    library: Signal<Arc<Store>>,
    active: Signal<Arc<Plugin>>,
    preferences: Signal<Preferences>,
    dashboard_height: Signal<f32>,
    preview: Signal<Option<Arc<Plugin>>>,
}

impl Selection {
    pub fn new() -> Self {
        Self {
            library: signal(Arc::default()),
            active: signal(Arc::new(BUILTINS[0].clone())),
            preferences: signal(Preferences::default()),
            dashboard_height: signal(0.),
            preview: signal(None),
        }
    }

    pub(super) fn current<T>(self, f: impl FnOnce(&Plugin) -> T) -> T {
        if let Some(p) = self.preview.get() {
            f(&p)
        } else {
            self.active.with(|p| f(p))
        }
    }

    pub fn node_row(self) -> Option<crate::themes::NodeRow> {
        self.current(|p| p.nodes.as_ref().map(|rows| *rows.at(frame::compact())))
    }

    pub fn has_dashboard(self) -> bool {
        self.current(|p| p.layouts.is_some())
    }

    pub fn full_bleed(self) -> bool {
        self.current(|p| p.full_bleed)
    }

    pub fn window_backdrop(self) -> Option<nsh_core::desktop::Backdrop> {
        self.current(|p| {
            p.window_backdrop
                .filter(|b| *b != crate::themes::WindowBackdrop::None)
                .map(|b| b.to_desktop())
        })
    }

    pub fn needs_routes(self) -> bool {
        self.current(|p| {
            p.layouts.as_ref().is_some_and(|layout| {
                layout
                    .wide
                    .iter()
                    .chain(&layout.compact)
                    .any(crate::themes::Widget::needs_routes)
            })
        })
    }

    pub fn saved(self, store: Arc<Store>) {
        let plugin = store.active();
        if self.active.with_untracked(|p| **p != *plugin) {
            self.active.set(Arc::new(plugin.clone()));
        }
        self.preferences.set(store.preferences(plugin));
        self.library.set(store);
        if self.preview.with_untracked(Option::is_some) {
            self.preview.set(None);
        }
    }

    pub fn try_plugin(self, plugin: Arc<Plugin>) {
        self.preferences.set(
            self.library
                .with_untracked(|store| store.preferences(&plugin)),
        );
        self.preview.set(Some(plugin));
    }

    fn cancel(self, s: State) {
        s.leave_theme_pages();
        self.preferences.set(
            self.library
                .with_untracked(|store| store.preferences(store.active())),
        );
        self.preview.set(None);
    }

    fn change(self, s: State, update: impl FnOnce(&mut Preferences)) {
        if pending(s) {
            return;
        }
        let mut prefs = self.preferences.get_untracked();
        update(&mut prefs);
        if self.preview.with_untracked(Option::is_some) {
            self.preferences.set(prefs);
        } else {
            let store = self.library.get_untracked();
            s.send(Action::SaveThemes(Arc::new(
                store.with_preferences(store.active(), prefs),
            )));
        }
    }

    pub(super) fn resolve(self, destination: &Destination) -> Option<Page> {
        self.current(|plugin| destination.resolve(plugin))
    }

    fn setting(self, key: &str) -> bool {
        self.current(|p| self.preferences.with(|prefs| prefs.setting(p, key)))
    }

    fn order(self) -> Vec<Destination> {
        let order = self.preferences.with(|prefs| prefs.order.clone());
        if order.is_empty() {
            self.current(Plugin::navigation)
        } else {
            order
        }
    }
}

pub(super) fn bind(s: State) {
    effect(move || {
        let system_accent = nsh_core::element::accent_color();
        let (palette, radius) = s
            .themes
            .current(|plugin| Palette::for_plugin_with_accent(plugin, system_accent));
        if !s.needs_routes() {
            s.route_selection.set(None);
            s.routes.set(None);
            s.probes.update(|v| v.pause());
        }
        nsh_core::element::set_tokens(palette.tokens(radius));
    });
}

fn pending(s: State) -> bool {
    s.feedback.has(|i| matches!(i, feedback::Intent::Theme))
}

fn copy_skill(s: State) {
    spawn(async move {
        match set_clipboard_text(crate::themes::SKILL_DOC.to_owned()).await {
            ClipboardWrite::Failed => s.error("无法写入系统剪贴板".into()),
            ClipboardWrite::Requested => s.notify("已请求复制 AI 主题 Skill"),
            ClipboardWrite::Written => {
                s.notify("已复制 AI 主题 Skill 到剪贴板，可直接发给 AI 使用")
            }
        }
    });
}

fn choose_file(s: State, export: Option<Example>) {
    spawn(async move {
        let filter = FileFilter::new("JavaScript 主题", ["js"]);
        let path = if let Some(example) = export {
            file_dialog()
                .title("保存主题插件示例")
                .file_name(example.filename())
                .filter(filter)
                .save_file()
                .await
        } else {
            file_dialog()
                .title("选择可信的 JavaScript 主题插件")
                .filter(filter)
                .open_file()
                .await
        };
        match path {
            Ok(Some(path)) => {
                s.notice.set(None);
                s.send(if let Some(example) = export {
                    Action::ExportThemeExample(example, path)
                } else {
                    Action::InspectTheme(path)
                });
            }
            Ok(None) => {}
            Err(e) => s.error(e),
        }
    });
}

fn installed_themes(store: &Store) -> Vec<&Plugin> {
    std::iter::once(store.classic())
        .chain(EXAMPLES.iter().map(|(_, bundled)| {
            store
                .plugins
                .iter()
                .find(|p| p.id == bundled.id)
                .unwrap_or(bundled)
        }))
        .chain(
            store
                .plugins
                .iter()
                .filter(|p| !EXAMPLES.iter().any(|(_, bundled)| bundled.id == p.id)),
        )
        .collect()
}

fn step_preview(s: State, forward: bool) {
    let Some(current) = s.themes.preview.get_untracked() else {
        return;
    };
    let store = s.themes.library.get_untracked();
    let items = installed_themes(&store);
    let index = items
        .iter()
        .position(|p| p.id == current.id || (current.builtin() && p.builtin()));
    let next = if forward {
        index.map_or(0, |i| (i + 1) % items.len())
    } else {
        index.unwrap_or(0).checked_sub(1).unwrap_or(items.len() - 1)
    };
    preview(s, Arc::new(items[next].clone()));
}

pub(super) fn preview_bar(s: State) -> impl IntoElement {
    dynamic(move || {
        let Some(plugin) = s.themes.preview.get() else {
            return view();
        };
        let library = s.themes.library.get();
        let old = library.plugins.iter().find(|p| p.id == plugin.id);
        let action = if plugin.builtin()
            || old == Some(&plugin)
            || (old.is_none() && EXAMPLES.iter().any(|(_, p)| p == plugin.as_ref()))
        {
            "使用主题"
        } else if old.is_some() {
            "更新并使用"
        } else {
            "安装并使用"
        };
        let title = if let Some(old) = old.filter(|p| **p != *plugin) {
            format!("将替换「{}」v{} · {}", old.name, old.version, old.author)
        } else {
            format!("{}  ·  v{}", plugin.author, plugin.version)
        };
        on_key("escape", move |_| {
            if !s.palette.get_untracked() && !pending(s) {
                s.themes.cancel(s);
            }
        });
        transitions::appear(
            row()
                .flex_shrink_0()
                .bg(surface())
                .border_1()
                .border_color(selected_edge())
                .rounded(px(10.))
                .px(px(12.))
                .py(px(7.))
                .child(
                    row()
                        .gap(px(2.))
                        .child(
                            icon_button("上一个主题", "M15 6l-6 6 6 6", accent(), move || {
                                step_preview(s, false)
                            })
                            .disabled(move || pending(s)),
                        )
                        .child(
                            icon_button("下一个主题", "M9 6l6 6-6 6", accent(), move || {
                                step_preview(s, true)
                            })
                            .disabled(move || pending(s)),
                        ),
                )
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.))
                        .child(
                            label(format!("正在预览 · {}", plugin.name))
                                .font_weight(FontWeight::SEMIBOLD)
                                .truncate(),
                        )
                        .child(secondary(title).truncate()),
                )
                .child(
                    when(
                        move || s.page.get() == Page::Themes,
                        move || button("查看概览", move || s.goto(Page::Overview)),
                    )
                    .otherwise(move || button("返回商店", move || s.goto(Page::Themes))),
                )
                .child(button("取消预览", move || s.themes.cancel(s)).disabled(move || pending(s)))
                .child(
                    primary_button(action, move || {
                        let prefs = s.themes.preferences.get_untracked();
                        let next = library.with_preferences(&plugin, prefs);
                        s.send(Action::SaveThemes(Arc::new(next)));
                    })
                    .disabled(move || pending(s)),
                ),
        )
    })
}

pub(super) fn preview(s: State, plugin: Arc<Plugin>) {
    let page = if !plugin.pages.is_empty() && plugin.shell.is_none() && plugin.layouts.is_none() {
        Page::Custom(0)
    } else if plugin.nodes.is_some() && plugin.layouts.is_none() && plugin.shell.is_none() {
        Page::Proxies
    } else if plugin.builtin() || plugin.shell.is_some() || plugin.layouts.is_some() {
        Page::Overview
    } else {
        Page::Themes
    };
    s.themes.try_plugin(plugin);
    s.goto(page);
}

pub(super) fn classic_settings(s: State) -> View {
    s.themes.current(|current| {
        scrolled(stack().child(settings::list::group(
            "主题配色",
            color_picker(s, current).py(px(14.)),
        )))
    })
}

fn color_picker(s: State, current: &Plugin) -> View {
    let (paint, radius) = Palette::for_plugin(current);
    let chart = view()
        .h(px(176.))
        .flex_shrink_0()
        .p(px(16.))
        .gap(px(12.))
        .bg(paint.surface)
        .rounded(px(radius))
        .border_1()
        .border_color(paint.border)
        .child(
            row()
                .child(
                    label(current.name.clone())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(paint.ink),
                )
                .child(secondary(plot::label(&current.chart)).text_color(paint.muted))
                .child(spacer())
                .child(secondary("↓ 下载").text_color(paint.download))
                .child(secondary("↑ 上传").text_color(paint.upload)),
        )
        .child(plot::thumbnail(current.chart.clone(), paint));
    let options = row().gap(px(6.)).children(BUILTINS.iter().map(|plugin| {
        let (colors, _) = Palette::for_plugin(plugin);
        let selected = current == plugin;
        control(format!("选择配色 {}", plugin.name), move || {
            if selected {
                return;
            }
            if s.themes.preview.with_untracked(Option::is_some) {
                s.themes.try_plugin(Arc::new(plugin.clone()));
            } else {
                let store = s.themes.library.get_untracked();
                s.send(Action::SaveThemes(Arc::new(store.select(plugin))));
            }
        })
        .disabled(move || pending(s))
        .accessibility_state(selected_state(selected))
        .flex_1()
        .min_w(px(0.))
        .h(px(36.))
        .p(px(4.))
        .bg(colors.surface)
        .border_color(if selected { selected_edge() } else { border() })
        .hover(|h| h.border_color(accent()))
        .child(
            row()
                .flex_1()
                .items_stretch()
                .gap(px(0.))
                .rounded(px(4.))
                .overflow_hidden()
                .child(view().flex_1().bg(colors.download))
                .child(view().flex_1().bg(colors.upload)),
        )
    }));
    view()
        .gap(px(10.))
        .flex_shrink_0()
        .child(chart)
        .child(options)
}

fn tile(s: State, plugin: &Plugin, library: &Store, example: Option<Example>) -> View {
    let name = if plugin.builtin() {
        "经典".to_owned()
    } else {
        plugin.name.clone()
    };
    let selected = library.active() == plugin;
    let preview = s.themes.preview.with(|p| p.as_deref() == Some(plugin));
    let id = plugin.id.clone();
    let installed = library.plugins.contains(plugin);
    let byline = if plugin.builtin() {
        plugin.name.clone()
    } else if let Some(example) = example {
        match example {
            Example::Sunset => "全景概览 · 功能卡片 · 导航排序",
            Example::Tidal => "顶部导航 · 分栏概览",
            Example::Pulse => "图标侧栏 · 右侧控制台",
            Example::System => "系统强调色 · 原生毛玻璃侧栏",
        }
        .to_owned()
    } else {
        format!("{} · v{}", plugin.author, plugin.version)
    };
    let (paint, radius) = Palette::for_plugin(plugin);
    let target = Arc::new(plugin.clone());
    let preview_button = control(format!("预览主题 {name}"), move || {
        self::preview(s, target.clone())
    })
    .disabled(move || pending(s))
    .accessibility_state(selected_state(selected || preview))
    .bg(paint.canvas)
    .border_color(if preview || selected {
        selected_edge()
    } else {
        border()
    })
    .rounded(px(radius.clamp(5., 14.)))
    .overflow_hidden()
    .hover(|h| h.border_color(accent()));
    let mut footer = row().gap(px(6.)).child(
        view()
            .flex_1()
            .min_w(px(0.))
            .gap(px(2.))
            .child(
                label(name.clone())
                    .font_weight(FontWeight::SEMIBOLD)
                    .truncate(),
            )
            .child(secondary(byline).text_size(px(11.)).truncate()),
    );
    footer = footer.child(
        secondary(if preview {
            "预览中"
        } else if selected {
            "使用中"
        } else {
            "预览"
        })
        .text_color(if preview || selected {
            accent()
        } else {
            muted()
        }),
    );
    if let Some(example) = example {
        footer = footer.child(
            icon_button(
                format!("保存示例 {name}"),
                "M12 3v12M7 10l5 5 5-5M4 15v5h16v-5",
                muted(),
                move || choose_file(s, Some(example)),
            )
            .disabled(move || pending(s)),
        );
    }
    if installed {
        footer = footer.child(
            icon_button(
                format!("移除主题 {name}"),
                CLOSE_ICON,
                muted(),
                move || {
                    let store = s.themes.library.get_untracked();
                    let fallback = store.classic().name.clone();
                    s.confirm_destructive(
                        format!("移除「{name}」"),
                        if selected {
                            format!(
                                "移除后将切回「{fallback}」主题，并清除该主题的个性化偏好。原始 JS 文件不受影响。"
                            )
                        } else {
                            "只从应用内移除该主题及其个性化偏好，原始 JS 文件不受影响。".into()
                        },
                        "移除主题",
                        Action::SaveThemes(Arc::new(store.remove(&id))),
                    );
                },
            )
            .disabled(move || pending(s)),
        );
    }
    view()
        .flex_1()
        .min_w(px(0.))
        .gap(px(8.))
        .child(preview_button.child(thumbnail::thumbnail(plugin, paint).h(px(146.))))
        .child(footer)
}

fn catalog(s: State, library: &Store, cols: usize) -> View {
    let data = installed_themes(library);
    view().gap(px(18.)).children(data.chunks(cols).map(|line| {
        row()
            .gap(px(16.))
            .items_stretch()
            .children(line.iter().map(|&plugin| {
                let example = EXAMPLES
                    .iter()
                    .find(|(_, p)| p == plugin)
                    .map(|(example, _)| *example);
                tile(s, plugin, library, example)
            }))
            .children((line.len()..cols).map(|_| spacer()))
    }))
}

pub(super) fn page(s: State) -> View {
    let cols = computed(|| if window().width.0 >= 1360. { 4 } else { 2 });
    view()
        .flex_1()
        .gap(px(12.))
        .child(
            row()
                .flex_wrap()
                .gap(px(8.))
                .child(settings::appearance(s))
                .child(spacer())
                .child(button("复制 AI Skill", move || copy_skill(s)))
                .child(
                    button("热重载", move || {
                        s.notice.set(None);
                        s.send(Action::ReloadTheme);
                    })
                    .disabled(move || pending(s)),
                )
                .child(
                    primary_button("导入 JS 插件", move || choose_file(s, None))
                        .disabled(move || pending(s)),
                ),
        )
        .child(secondary(
            "点选预览，按 Esc 还原。导入时会运行脚本，请只选择可信的 .js 文件。",
        ))
        .child(scrolled(view().pb_4().child(dynamic(move || {
            let store = s.themes.library.get();
            view()
                .gap(px(14.))
                .child(heading("已安装的主题"))
                .child(catalog(s, &store, cols.get()))
        }))))
}
