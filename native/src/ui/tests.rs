use super::*;
use crate::{
    engine::{
        api::{Connection, Connections, Delay, Metadata, Proxies, Proxy, Rule},
        events::{Event, Log, Provider, Status},
    },
    storage::Workspace,
};
use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;
use std::{sync::Arc, time::Duration};

// Use the same sidebar and pages as the app, without starting any service.
#[component]
fn RunningFixture() -> impl IntoElement {
    crate::window(running_state())
}

fn running_state() -> State {
    let dir = tempfile::tempdir().unwrap();
    let ws = Workspace::open(dir.path().into()).unwrap();
    let s = State::new();
    let mut d = Catalog::load(&ws).unwrap().draft();
    d.add(
        Kind::Profile,
        json!({"name":"Offline"}),
        "rules: ['MATCH,DIRECT']".into(),
    )
    .unwrap();
    s.receive(Event::Ready(Status {
        config: Arc::new(d.catalog),
        smart_groups:Arc::default(),
        mesh_dialer_missing:false,
        rule_preview: Rule::preview(&json!({"rules":["DOMAIN-SUFFIX,example.org,DIRECT", "GEOIP,CN,DIRECT,no-resolve", "MATCH,Test group"]})),
        core_installed: true,
        capabilities: Arc::default(),
        version: Some("fixture".into()),
        pid: Some(1),
        system_proxy: false,
        standby: false,
        mixed_ready: true,
        core_authorized: !cfg!(target_os = "macos"),
        dns_guarded: false,
        root: ws.root.clone(),
        revision: 1,
    }));
    effect(move || match s.page.get() {
        Page::Proxies | Page::Overview if s.page.get() == Page::Proxies || s.needs_routes() => {
            if !s.running() {
                s.receive(Event::Proxies(Arc::new(Proxies::preview(&json!({
                    "proxy-groups":[
                        {"name":"Test group","type":"select","proxies":["Example A", "Example B"]},
                        {"name":"Video","type":"smart","proxies":["Example B"]}
                    ]
                })).unwrap())));
                return;
            }
            let mut groups = Proxies::default();
            groups.proxies.insert(
                "Test group".into(),
                Proxy {
                    kind: "Selector".into(),
                    all: [
                        "Example A",
                        "Example B",
                        "Example C",
                        "Example D",
                        "Example E",
                        "Example F",
                    ]
                    .map(str::to_owned)
                    .into(),
                    now: "Example A".into(),
                    ..Default::default()
                },
            );
            groups.proxies.insert(
                "Video".into(),
                Proxy {
                    kind: "Fallback".into(),
                    now: "Example B".into(),
                    all: vec!["Example B".into(), "Example A".into()],
                    ..Default::default()
                },
            );
            groups.proxies.insert(
                "Private".into(),
                Proxy {
                    kind: "Selector".into(),
                    now: "Endpoint 4921".into(),
                    all: (0..5000).map(|i| format!("Endpoint {i}")).collect(),
                    hidden: true,
                    ..Default::default()
                },
            );
            for (member, ms) in [("Example A", 78), ("Example B", 43), ("Example C", 0)] {
                groups.proxies.insert(
                    member.into(),
                    Proxy {
                        kind: "AnyTLS".into(),
                        udp: true,
                        alive: Some(ms > 0),
                        history: vec![Delay { delay: ms }],
                        ..Default::default()
                    },
                );
            }
            if s.page.get() == Page::Overview {
                s.receive(Event::Routes(groups.routes("rule"), groups.selection()));
            } else {
                s.receive(Event::Proxies(Arc::new(groups)));
            }
        }
        Page::Core => s.receive(Event::Diagnostics(vec![
            "mixed  ·  端口被占用".into(),
            "DNS 主缓存 14 / 4096".into(),
        ])),
        Page::Connections => {
            let data = Connections {
                connections: (0..5_000)
                    .map(|n| Connection {
                        id: n.to_string(),
                        metadata: Metadata {
                            host: format!("site-{n}.invalid"),
                            destination_ip: if n == 1 { "192.0.2.1".into() } else { String::new() },
                            destination_port: "443".into(),
                            process: match n {
                                0 => "",
                                1 => "Browser",
                                2 => "Browser Helper",
                                _ => "Fixture",
                            }.into(),
                            process_path: match n {
                                1 => "/Applications/Browser.app/Contents/MacOS/Browser",
                                2 => "/Applications/Browser.app/Contents/Frameworks/Helper.app/Contents/MacOS/Browser Helper",
                                _ => "",
                            }.into(),
                            ..Default::default()
                        },
                        start: format!("2026-01-01T00:00:00.{n:04}Z"),
                        download: n * 100,
                        upload: n,
                        chains: vec!["DIRECT".into()],
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            };
            s.receive(Event::Connections(Arc::new(data)));
        }
        Page::Rules => {
            let rule:Rule=serde_json::from_value(json!({"type":"Domain","index":37,"payload":"offline.invalid","proxy":"DIRECT","extra":{"disabled":true}})).unwrap();
            assert!(rule.is_disabled());
            s.receive(Event::Rules(Arc::new(vec![rule])))
        }
        Page::Logs => s.receive(Event::Log(Log {
            level: "info".into(),
            time: "15:32".into(),
            text: "Offline log entry".into(),
        })),
        Page::Providers => s.receive(Event::Providers(Arc::new(vec![
            Provider {
                name: "LocalProvider".into(),
                kind: "rules".into(),
                driver: "File".into(),
                count: 12,
                ..Default::default()
            },
            Provider {
                name: "Included".into(),
                kind: "proxies".into(),
                driver: "Inline".into(),
                count: 5,
                ..Default::default()
            },
        ]))),
        _ => {}
    });
    s
}

fn fixture(width: f32, height: f32) -> Headless {
    fixture_on(
        Root::of::<RunningFixture>(),
        nsh_core::platform::Os::MacOs,
        width,
        height,
    )
}

fn fixture_on(root: Root, os: nsh_core::platform::Os, width: f32, height: f32) -> Headless {
    let config = fixture_config(root, os, width, height);
    let viewport = config.viewport;
    let mut app = Headless::start(config).unwrap();
    // NSH opens the desktop window at its own default size before it can be resized.
    app.first_render().unwrap();
    app.set_viewport(viewport).unwrap();
    app
}

fn fixture_config(root: Root, os: nsh_core::platform::Os, width: f32, height: f32) -> EngineConfig {
    let mut config = EngineConfig::new(root);
    config.environment.os = os;
    config.environment.idiom = nsh_core::platform::Idiom::Desktop;
    config.environment.window = size(px(width), px(height));
    config.viewport = config.environment.window;
    config
}

#[test]
fn hiding_releases_read_only_views_but_preserves_filters_snapshots_and_drafts() -> Result<(), String>
{
    #[component]
    fn VisibilityFixture() -> impl IntoElement {
        let s = running_state();
        crate::bind_view(s);
        on_key("f8", move |_| s.hidden.update(|v| *v = !*v));
        crate::window(s)
    }

    let mut config = fixture_config(
        Root::of::<VisibilityFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    config.clock = nsh_core::time::Clock::manual(std::time::SystemTime::UNIX_EPOCH);
    let mut app = Headless::start(config).unwrap();
    app.first_render()?;
    app.wait_for("代理组与节点")?;
    app.press("连接")?;
    app.wait_for("5000 条连接")?;
    app.press("暂停")?;
    app.type_text("label:筛选", "site-1782.")?;
    let cell = "site-1782.invalid:443";
    app.wait_for(cell)?;
    app.press_key("f8")?;
    app.wait_for_gone(cell, Duration::from_secs(2))?;
    app.press_key("f8")?;
    app.wait_for(cell)?;
    app.wait_for("继续")?;
    app.press_key("mod+n")?;
    app.type_text("label:名称", "Unfinished")?;
    app.press_key("f8")?;
    app.run_for(Duration::from_millis(500))?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.press_key("f8")?;
    assert_eq!(
        app.screen().input_field_text("label:名称")?,
        Some("Unfinished")
    );
    Ok(())
}

#[test]
fn runtime_diagnostics_show_faults_and_cache_usage() -> Result<(), String> {
    let mut app = fixture(1120., 900.);
    app.wait_for("停止内核")?;
    app.press("label:内核设置 >> nth=0")?;
    app.wait_for("内核运行诊断")?;
    app.wait_for("mixed  ·  端口被占用")?;
    app.wait_for("DNS 主缓存 14 / 4096")?;
    Ok(())
}

#[test]
fn app_updates_are_available_in_settings() -> Result<(), String> {
    let mut app = fixture(1120., 900.);
    app.wait_for("停止内核")?;
    app.press("label:应用设置")?;
    app.wait_for("软件更新")?;
    app.wait_for("启动时检查更新")?;
    app.wait_for("GitHub 发布页")?;
    app.wait_for(&format!("当前版本 {}", crate::DISPLAY_VERSION))?;
    app.wait_for(&format!("Clash Club   {}", crate::DISPLAY_VERSION))?;
    app.press("检查更新")?;
    app.wait_for("后台服务没有启动")?;
    Ok(())
}

#[cfg(target_os = "macos")]
#[component]
fn ConflictFixture() -> impl IntoElement {
    let s = running_state();
    let (_, sunset) = crate::themes::EXAMPLES
        .iter()
        .find(|(_, p)| p.id == "example.sunset")
        .unwrap();
    s.themes
        .saved(Arc::new(crate::themes::Store::default().select(sunset)));
    s.page.set(Page::Proxies);
    let mut status = s.status.get_untracked().unwrap();
    status.pid = None;
    status.version = None;
    s.receive(Event::Ready(status.clone()));
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let handle = spawn(async move {
        while let Some((action, ticket)) = actions.recv().await {
            match action {
                Action::Start => {
                    status.pid = Some(2);
                    status.mixed_ready = false;
                    status.version = Some("fixture".into());
                }
                Action::SystemProxy(on) => {
                    assert_ne!(status.system_proxy, on);
                    status.pid = Some(2);
                    status.mixed_ready = true;
                    status.system_proxy = on;
                }
                Action::View(_) | Action::ViewRoutes => continue,
                _ => panic!("unexpected action during port conflict"),
            }
            s.receive(Event::Ready(status.clone()));
            s.receive(Event::Completed(ticket.unwrap(), Ok(())));
        }
    });
    cleanup(move || handle.cancel());
    crate::window(s)
}

#[cfg(target_os = "macos")]
#[test]
fn port_conflict_starts_live_groups_without_a_dialog() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ConflictFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("label:从代理组启动")?;
    app.wait_for("Example A")?;
    assert!(!app.shows("label:选择 Test group · Example A"));
    assert!(!app.shows("label:组测速 Test group"));
    assert!(!app.shows("label:测速 Test group · Example A"));
    app.press("label:展开 Video")?;
    app.press_key("mod+f")?;
    app.type_text("label:筛选", "example b")?;
    app.wait_for("Example B")?;
    assert!(!app.shows("Example A"));
    app.press("结束搜索")?;
    app.wait_for("label:折叠 Video")?;
    app.press("label:从代理组启动")?;
    app.wait_for_gone("订阅预览", Duration::from_secs(2))?;
    app.wait_for("代理组与节点")?;
    app.wait_for("label:选择 Test group · Example A")?;
    app.wait_for("label:组测速 Video")?;
    assert!(!app.shows("role:dialog"));
    app.press("label:网络概览")?;
    app.wait_for("端口不可用")?;
    assert!(!app.shows("label:关闭") && !app.shows("role:dialog"));
    app.press("label:切换系统代理")?;
    app.wait_for_gone("端口不可用", Duration::from_secs(2))?;
    app.wait_for("运行中")?;
    assert!(!app.shows("role:dialog"));
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn proxy_switch_works_from_stopped_without_a_start_step() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ConflictFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("订阅预览")?;
    app.press("label:网络概览")?;
    app.wait_for("label:切换系统代理")?;
    app.wait_for("已停止")?;
    assert!(app.screen().press_target("已停止")?.is_none());
    app.press("label:切换系统代理")?;
    app.wait_for_gone("端口不可用", Duration::from_secs(2))?;
    app.wait_for("运行中")?;
    assert!(!app.shows("role:dialog"));
    Ok(())
}

fn sunset_state() -> State {
    let s = running_state();
    let (_, sunset) = crate::themes::EXAMPLES
        .iter()
        .find(|(_, p)| p.id == "example.sunset")
        .unwrap();
    s.themes
        .saved(Arc::new(crate::themes::Store::default().select(sunset)));
    s.goto(Page::Overview);
    s
}

#[test]
fn macos_title_bar_centers_the_brand_and_tracks_the_window_controls() -> Result<(), String> {
    use nsh_core::{Edges, EventKind, EventPayload, ROOT_ID, desktop::WindowEvent};
    let mut app = fixture_on(
        Root::of::<ThemePagesFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:更多")?;
    let window = app
        .screen()
        .layout_nodes()
        .into_iter()
        .find(|n| n.parent == ROOT_ID)
        .unwrap()
        .id;
    for inset in [77., 85., 0., 77.] {
        app.engine().control().dispatch_event(
            window,
            EventKind::Window,
            EventPayload::Window(Box::new(WindowEvent::TitleBar(Edges {
                top: px(TITLE_BAR_HEIGHT),
                left: px(inset),
                ..Default::default()
            }))),
        );
        app.settle();
        let brand = app.screen().layout("Clash Club")?.unwrap();
        let bounds = brand.bounds;
        let center = bounds.origin.y.0 + bounds.size.height.0 / 2.;
        assert!((center - TITLE_BAR_HEIGHT / 2.).abs() <= 1., "{brand:?}");
        // The 27 pt logo and 8 pt gap precede the title.
        let logo = bounds.origin.x.0 - 35.;
        assert!(
            (logo - (inset + 10.).max(18.)).abs() <= 1.,
            "{inset}: {brand:?}"
        );
        let first = app.screen().layout("label:网络概览")?.unwrap();
        assert!(bounds.origin.x + bounds.size.width < first.bounds.origin.x);
        for label in ["更多", "应用设置", "命令面板"] {
            let item = app.screen().layout(&format!("label:{label}"))?.unwrap();
            assert!(!item.hidden && !item.clipped, "{item:?}");
        }
    }
    Ok(())
}

#[component]
fn ThemePagesFixture() -> impl IntoElement {
    saving_theme_window(sunset_state(), false)
}

#[test]
fn sunset_navigation_hover_changes_only_the_background() -> Result<(), String> {
    use nsh_core::platform::{ColorScheme, Os};
    for (scheme, width, tint) in [
        (ColorScheme::Light, 892., 0xffead5ff),
        (ColorScheme::Dark, 1120., 0x512d27ff),
    ] {
        let mut config = fixture_config(Root::of::<ThemePagesFixture>(), Os::MacOs, width, 740.);
        config.environment.color_scheme = scheme;
        config.clock = nsh_core::time::Clock::manual(std::time::SystemTime::UNIX_EPOCH);
        let mut app = Headless::start(config).unwrap();
        app.wait_for("label:更多")?;
        app.pause_clock()?;
        for target in ["label:订阅管理", "label:更多"] {
            let normal = app.screen().view_style(target)?.unwrap();
            assert_eq!(normal.border_colors, [0; 4]);
            assert_eq!(normal.background_color, None);
            app.hover(target)?;
            app.run_for(Duration::from_millis(200))?;
            let mut hovered = normal;
            hovered.background_color = Some(tint);
            assert_eq!(app.screen().view_style(target)?, Some(hovered), "{target}");
            app.hover("label:网络概览")?;
            app.run_for(Duration::from_millis(200))?;
            assert_eq!(app.screen().view_style(target)?, Some(normal), "{target}");
        }
    }
    Ok(())
}

#[component]
fn NavRingFixture() -> impl IntoElement {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("nav.theme.js");
    std::fs::write(
        &file,
        r#"defineTheme({
          apiVersion: 1, id: 'test.nav', name: 'Nav', author: 'Test', version: '1.0.0',
          cssVars: { theme: { card: '#ffffff', primary: '#112233', ring: '#008000',
                              border: '#113355', accent: '#ddeecc' } },
          pages: { tools: { title: '自定义网络工具', render: ({ui}) => [ui.text('工具')] } },
          shell({ ui, compact }) {
            return {
              top: [
                ui.nav('overview', 'pill'),
                ui.nav('profiles', 'pill', { ring: 'none', hoverBg: 'tint', radius: 5 }),
                ui.nav('connections', 'pill', {
                  ring: 'always', ringColor: 'border', hoverRingColor: 'ring',
                  radius: 0, ringWidth: compact ? 1 : 6, transitionMs: 0
                }),
                ui.nav('settings', 'pill', { ring: 'selected', radius: 9, hoverBg: 'tint' })
              ],
              body: ui.stack(ui.page(), ui.row(
                ui.nav('logs', 'button', { ring: 'none', hoverBg: 'tint' }),
                ui.nav('rules', 'tab', { ringWidth: 3, radius: 4, ringColor: 'border' }),
                ui.nav('proxy', 'icon', { ring: 'none' }),
                ui.nav('custom:tools', 'tile', { ringWidth: 6, radius: 2 })
              ))
            }
          }
        })"#,
    )
    .unwrap();
    let s = running_state();
    s.themes
        .try_plugin(Arc::new(crate::themes::inspect(&file).unwrap()));
    crate::window(s)
}

#[test]
fn theme_navigation_rings_follow_hover_selection_and_layout() -> Result<(), String> {
    let mut config = fixture_config(
        Root::of::<NavRingFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    config.clock = nsh_core::time::Clock::manual(std::time::SystemTime::UNIX_EPOCH);
    let mut app = Headless::start(config).unwrap();
    let overview = "label:网络概览";
    let profiles = "label:订阅管理";
    let connections = "label:连接";
    let settings = "label:应用设置";
    app.wait_for(profiles)?;
    app.pause_clock()?;
    let style = |app: &Headless, target| app.screen().view_style(target).unwrap().unwrap();
    let hover = |app: &mut Headless, target| -> Result<_, String> {
        app.hover(target)?;
        app.run_for(Duration::from_millis(200))?;
        Ok(style(app, target))
    };
    let clear = [0; 4];
    let ring = [0x008000ff; 4];
    let border = [0x113355ff; 4];
    let tint = Some(0xddeeccff);
    assert_eq!(style(&app, overview).border_colors, clear);
    let default = hover(&mut app, overview)?;
    assert_eq!(default.border_colors, ring);
    assert_eq!(default.border_widths, [px(2.); 4]);
    assert_eq!(default.corner_radii, [px(14.); 4]);
    let hidden = hover(&mut app, profiles)?;
    assert_eq!(hidden.border_colors, clear);
    assert_eq!(hidden.background_color, tint);
    assert_eq!(hidden.corner_radii, [px(5.); 4]);
    assert_eq!(style(&app, overview).border_colors, clear);
    for (width, stroke) in [(1120., 6.), (892., 1.)] {
        app.set_viewport(size(px(width), px(740.)))?;
        let bounds = app.screen().layout(connections)?.unwrap().bounds;
        assert_eq!(
            bounds.size,
            app.screen().layout(profiles)?.unwrap().bounds.size
        );
        assert_eq!(style(&app, connections).border_colors, border);
        app.hover(connections)?;
        let active = style(&app, connections);
        assert_eq!(active.border_colors, ring);
        assert_eq!(active.border_widths, [px(stroke); 4]);
        assert_eq!(active.corner_radii, [px(0.); 4]);
        assert_eq!(app.screen().layout(connections)?.unwrap().bounds, bounds);
        assert_eq!(hover(&mut app, settings)?.border_colors, clear);
        assert_eq!(style(&app, connections).border_colors, border);
    }
    app.press(settings)?;
    let selected = hover(&mut app, settings)?;
    assert_eq!(selected.border_colors, ring);
    assert_eq!(selected.background_color, None);
    assert_eq!(hover(&mut app, "label:日志")?.border_colors, clear);
    assert_eq!(style(&app, "label:日志").background_color, tint);
    assert_eq!(style(&app, settings).border_colors, ring);
    let tab = hover(&mut app, "label:规则")?;
    assert_eq!(tab.border_widths, [px(3.); 4]);
    assert_eq!(tab.border_colors, border);
    assert_eq!(tab.corner_radii, [px(4.); 4]);
    assert_eq!(hover(&mut app, "label:系统代理")?.border_colors, clear);
    let tile = hover(&mut app, "label:自定义网络工具")?;
    assert_eq!(tile.border_widths, [px(6.); 4]);
    assert_eq!(tile.border_colors, ring);
    assert_eq!(tile.corner_radii, [px(2.); 4]);
    let title = app.screen().layout("text:自定义网络工具")?.unwrap();
    assert!(!title.clipped && title.bounds.size.width <= px(54.));
    app.press(overview)?;
    app.run_for(Duration::from_millis(250))?;
    assert_eq!(style(&app, settings).border_colors, clear);
    Ok(())
}

#[component]
fn PortraitFixture() -> impl IntoElement {
    use crate::engine::portrait::{Portrait, Switches};
    use crate::engine::usage::insights::{Insights, Period};
    let s = sunset_state();
    let mut days = vec![0; 365];
    days[0] = 1024;
    days[1] = 3072;
    s.receive(Event::Insights(Some(Arc::new(Insights {
        year: 2026,
        days,
        today: Period {
            routes: [2048, 1024, 0],
            previous: 1024,
            domains: vec![("today.invalid".into(), 2048)],
            nodes: vec![("DIRECT".into(), 1024)],
        },
        month: Period {
            routes: [2048, 2048, 0],
            domains: vec![("month.invalid".into(), 2048)],
            nodes: vec![("Test node with a very long name ".repeat(5), 2048)],
            ..Default::default()
        },
    }))));
    s.receive(Event::Portrait(Arc::new(Portrait {
        since: "2026.12.01".into(),
        departures: [1, 6, 1, 0],
        visits: [("JP".into(), 7), ("TW".into(), 1)].into(),
        proxy: Switches { on: 5, off: 4 },
        tun: Switches { on: 2, off: 2 },
        seconds: 12 * 3600,
        longest: 4 * 3600,
        upload: 1024,
        download: 3072,
        ..Default::default()
    })));
    saving_theme_window(s, false)
}

#[test]
fn portrait_shows_ranked_arrivals_totals_and_switches() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<PortraitFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:更多")?;
    app.press("label:更多")?;
    app.wait_for("起飞 8 次 · 2 个地区")?;
    app.press("label:前往个人画像")?;
    app.wait_for("晨光领航员")?;
    for name in [
        "流量分布",
        "较昨日 +200%",
        "2026 年活跃 2 天",
        "域名排行",
        "节点排行",
        "today.invalid",
    ] {
        app.wait_for(name)?;
    }
    app.press("label:本月")?;
    app.wait_for("month.invalid")?;
    let long_name = "Test node with a very long name ".repeat(5);
    app.wait_for(&long_name)?;
    assert!(!app.screen().layout(&long_name)?.unwrap().clipped);
    app.scroll("晨光领航员", px(600.))?;
    for name in [
        "8 次",
        "2 个",
        "12 小时 0 分",
        "4 小时 0 分",
        "4.0 KiB",
        "开启 5 次",
        "关闭 4 次",
        "台湾旗",
        "起飞时段",
    ] {
        app.wait_for(name)?;
    }
    let first = app.screen().layout("7 次")?.unwrap();
    let second = app.screen().layout("台湾")?.unwrap();
    assert!(first.bounds.origin.y < second.bounds.origin.y && !second.clipped);
    app.press("label:返回更多")?;
    app.wait_for("label:前往个人画像")?;
    Ok(())
}

#[component]
fn NewThemeFixture() -> impl IntoElement {
    saving_theme_window(running_state(), false)
}

#[component]
fn ThirdPartyPagesFixture() -> impl IntoElement {
    let source = include_str!("../../themes/README.md")
        .split("```js")
        .nth(3)
        .unwrap()
        .split_once("```")
        .unwrap()
        .0;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("tools.theme.js");
    std::fs::write(&file, source).unwrap();
    let plugin = crate::themes::inspect(&file).unwrap();
    let state = running_state();
    state
        .themes
        .saved(Arc::new(crate::themes::Store::default().select(&plugin)));
    saving_theme_window(state, false)
}

#[component]
fn RetryThemeFixture() -> impl IntoElement {
    saving_theme_window(sunset_state(), true)
}

fn saving_theme_window(s: State, mut reject_next: bool) -> impl IntoElement {
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let task = spawn(async move {
        let root = tempfile::tempdir().unwrap();
        while let Some((action, ticket)) = actions.recv().await {
            if let Action::SaveThemes(store) = action {
                let ticket = ticket.unwrap();
                if std::mem::take(&mut reject_next) {
                    s.receive(Event::Completed(ticket, Err("主题偏好写入失败".into())));
                    continue;
                }
                store.save(root.path()).unwrap();
                s.receive(Event::Themes(Arc::new(
                    crate::themes::Store::load(root.path()).unwrap(),
                )));
                s.receive(Event::Completed(ticket, Ok(())));
            }
        }
    });
    cleanup(move || task.cancel());
    crate::window(s)
}

#[test]
fn theme_pages_cards_open_native_destinations_and_fit_the_window() -> Result<(), String> {
    for os in [
        nsh_core::platform::Os::MacOs,
        nsh_core::platform::Os::Windows,
    ] {
        let mut app = fixture_on(Root::of::<ThemePagesFixture>(), os, 1120., 740.);
        app.wait_for("label:更多")?;
        app.press("label:更多")?;
        app.wait_for("DOMAIN-SUFFIX")?;
        assert!(app.shows("example.org") && app.shows("MATCH") && app.shows("Test group"));
        for (w, h) in [
            (892., 600.),
            (1049., 600.),
            (1050., 600.),
            (1120., 740.),
            (1586., 992.),
        ] {
            app.set_viewport(size(px(w), px(h)))?;
            app.wait_for("label:前往规则")?;
            for name in [
                "更多",
                "应用设置",
                "前往规则",
                "前往流量统计",
                "前往覆写",
                "前往DNS",
                "前往域名嗅探",
                "前往内核设置",
                "前往Tailscale 组网",
                "前往系统代理",
                "前往虚拟网卡",
                "前往个人画像",
                "前往主题设置",
            ] {
                let node = app.screen().layout(&format!("label:{name}"))?.unwrap();
                assert!(
                    !node.clipped && !node.hidden,
                    "{os:?} {w}×{h} {name} {node:?}"
                );
            }
        }
        app.press_at("example.org", point(px(3.), px(3.)))?;
        app.wait_for("offline.invalid")?;
        app.press("label:返回更多")?;
        for (target, content) in [
            ("个人画像", "等待首航"),
            ("流量统计", "出站"),
            ("覆写", "还没有文件覆写"),
            ("DNS", "DNS 覆写"),
            ("域名嗅探", "启用嗅探"),
            ("内核设置", "监听端口"),
            ("Tailscale 组网", "接受子网路由"),
            ("系统代理", "代理开关"),
            ("虚拟网卡", "拥塞控制"),
        ] {
            app.press(&format!("label:前往{target}"))?;
            app.wait_for(content)?;
            app.press("label:返回更多")?;
            app.wait_for("example.org")?;
        }
        app.press("label:前往主题设置")?;
        app.wait_for("顶部栏顺序")?;
        assert!(!app.shows("label:显示卡片预览"));
        assert!(!app.shows("label:前往规则"));
        assert!(!app.shows("example.org"));
        app.press("label:返回更多")?;
        app.wait_for("example.org")?;
        assert!(!app.shows("label:返回主题设置"));
        app.press("label:应用设置")?;
        app.wait_for("打开主题商店")?;
        assert!(!app.shows("label:前往Tailscale 组网"));
    }
    Ok(())
}

fn more_before_settings(app: &Headless) -> bool {
    let x = |name| app.screen().layout(name).unwrap().unwrap().bounds.origin.x;
    x("label:更多") < x("label:应用设置")
}

#[test]
fn theme_pages_third_party_switch_still_controls_its_own_cards() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ThirdPartyPagesFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:更多")?;
    app.press("label:更多")?;
    app.wait_for("example.org")?;
    app.press("label:前往主题设置")?;
    app.press("label:显示规则摘录")?;
    app.press("label:返回更多")?;
    app.wait_for("查看分流条件与目标策略")?;
    assert!(!app.shows("example.org"));
    app.press("label:前往主题设置")?;
    app.press("label:显示规则摘录")?;
    app.press("label:返回更多")?;
    app.wait_for("example.org")?;
    Ok(())
}

#[test]
fn theme_pages_keep_order_on_write_failure_and_allow_retry() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<RetryThemeFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("label:更多")?;
    app.press("label:更多")?;
    app.press("label:前往主题设置")?;
    app.press("label:上移更多")?;
    app.wait_for("主题偏好写入失败")?;
    assert!(!more_before_settings(&app));
    app.press("label:上移更多")?;
    app.wait_for("label:下移更多")?;
    assert!(more_before_settings(&app));
    Ok(())
}

#[test]
fn theme_pages_install_keeps_the_preview_order_and_cards_clear_of_actions() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<NewThemeFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("label:主题商店")?;
    app.press("label:主题商店")?;
    app.press("label:预览主题 日落橘猫")?;
    app.wait_for("使用主题")?;
    app.press("label:更多")?;
    for width in [892., 1050.] {
        app.set_viewport(size(px(width), px(600.)))?;
        app.wait_for("label:前往主题设置")?;
        let last = app.screen().layout("label:前往主题设置")?.unwrap();
        let apply = app.screen().layout("使用主题")?.unwrap();
        assert!(
            !last.clipped
                && !last.hidden
                && last.bounds.origin.y + last.bounds.size.height < apply.bounds.origin.y,
            "{last:?} {apply:?}"
        );
    }
    app.press("label:前往主题设置")?;
    app.press("label:上移更多")?;
    assert!(more_before_settings(&app));
    app.press("使用主题")?;
    app.wait_for("label:返回更多")?;
    app.press("label:返回更多")?;
    app.wait_for("example.org")?;
    assert!(!app.shows("使用主题") && more_before_settings(&app));
    Ok(())
}

#[test]
fn theme_pages_preferences_and_order_persist_and_preview_is_reversible() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ThemePagesFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:更多")?;
    app.set_viewport(size(px(892.), px(600.)))?;
    assert!(!more_before_settings(&app));
    app.press_key("mod+k")?;
    app.type_text("label:搜索命令", "主题设置")?;
    app.press_key("enter")?;
    app.wait_for("顶部栏顺序")?;
    app.press("label:上移更多")?;
    app.wait_for("label:下移更多")?;
    assert!(more_before_settings(&app));
    assert!(!app.shows("label:显示卡片预览") && !app.shows("label:前往规则"));
    app.press("label:更多")?;
    app.wait_for("MATCH")?;
    app.press("label:主题商店")?;
    app.press("label:预览主题 日落橘猫")?;
    app.wait_for("取消预览")?;
    app.press("label:更多")?;
    app.press("label:前往主题设置")?;
    app.press("恢复默认顺序")?;
    assert!(!more_before_settings(&app));
    app.press("取消预览")?;
    app.wait_for("label:切换系统代理")?;
    assert!(more_before_settings(&app));
    app.press("label:更多")?;
    app.wait_for("example.org")?;
    Ok(())
}

#[component]
fn SwitchFixture() -> impl IntoElement {
    let s = sunset_state();
    capture_switches(s);
    crate::window(s)
}

#[component]
fn SidebarSwitchFixture() -> impl IntoElement {
    let s = running_state();
    s.goto(Page::Proxy);
    capture_switches(s);
    crate::window(s)
}

fn capture_switches(s: State) {
    let (client, commands) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let commands = stored(commands);
    let finish = move |success| {
        let (action, id) = commands.with(|rx| {
            loop {
                let (action, id) = rx.try_recv().expect("expected queued switch");
                if !matches!(
                    action,
                    Action::View(_) | Action::ViewRoutes | Action::Probe(_)
                ) {
                    break (action, id.unwrap());
                }
            }
        });
        let mut st = s.status.get_untracked().unwrap();
        match action {
            Action::SystemProxy(on) => st.system_proxy = on,
            Action::Tun(on) => Arc::make_mut(&mut st.config).control["tun"]["enable"] = json!(on),
            Action::Reload => {}
            _ => panic!("unexpected action"),
        }
        commands.with(|rx| {
            while let Ok((action, _)) = rx.try_recv() {
                assert!(
                    matches!(
                        action,
                        Action::View(_) | Action::ViewRoutes | Action::Probe(_)
                    ),
                    "only one network action may run"
                );
            }
        });
        if success {
            s.receive(Event::Ready(st));
            s.receive(Event::Completed(id, Ok(())));
        } else {
            s.receive(Event::Completed(id, Err("模拟失败".into())));
        }
    };
    on_key("f4", move |_| s.receive(Event::Busy(true)));
    on_key("f5", move |_| finish(true));
    on_key("f6", move |_| finish(false));
    on_key("f7", move |_| s.start_stop());
    on_key("f8", move |_| s.send(Action::Reload));
    on_key("f9", move |_| {
        s.toggle_switch(Page::Proxy);
        s.toggle_switch(Page::Tun);
    });
    on_key("f10", move |_| {
        s.receive(Event::Exited);
        assert!(!s.feedback.core_pending());
        assert_eq!(s.switch_on(Page::Proxy), s.system_proxy());
        assert_eq!(s.switch_on(Page::Tun), s.tun());
    });
}

#[test]
fn network_switches_queue_independently_in_click_order() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<SwitchFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    let proxy = "label:切换系统代理";
    let tun = "label:切换虚拟网卡";
    let tun_on = "开启网卡";
    app.wait_for(proxy)?;
    for (first, second, title, next, finish) in [
        (proxy, tun, "开启代理", tun_on, "f6"),
        (tun, proxy, tun_on, "开启代理", "f5"),
        (proxy, tun, "关闭代理", "关闭网卡", "f5"),
    ] {
        app.press(first)?;
        app.press_key("f4")?;
        let expected = if title == "关闭代理" {
            nsh_core::Checked::False
        } else {
            nsh_core::Checked::True
        };
        assert_eq!(
            app.screen().accessibility_state(first)?.checked,
            Some(expected)
        );
        assert!(app.screen().enabled(first)? && app.screen().enabled(second)?);
        app.press(second)?;
        assert_eq!(
            app.screen().accessibility_state(second)?.checked,
            Some(expected)
        );
        app.wait_for("排队中")?;
        for switch in [first, second] {
            assert!(app.screen().enabled(switch)?);
            assert_eq!(app.screen().view_style(switch)?.unwrap().opacity, 1.);
        }
        app.wait_for(title)?;
        app.press_key("f7")?; // Core shutdown must not interrupt a switch.
        app.press_key(finish)?;
        app.wait_for(next)?;
        if finish == "f6" {
            assert_eq!(
                app.screen().accessibility_state(first)?.checked,
                Some(nsh_core::Checked::False)
            );
            assert_eq!(
                app.screen().accessibility_state(second)?.checked,
                Some(nsh_core::Checked::True)
            );
        }
        assert!(app.screen().enabled(first)? && app.screen().enabled(second)?);
        app.press_key(finish)?;
        app.wait_for("运行中")?;
        assert!(app.screen().enabled(first)? && app.screen().enabled(second)?);
    }
    Ok(())
}

#[test]
fn network_switches_share_pending_state_with_sidebar_and_clear_on_exit() -> Result<(), String> {
    use nsh_core::Checked;
    let mut app = fixture_on(
        Root::of::<SidebarSwitchFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    let sidebar = "label:系统代理开关";
    let settings = "label:系统代理 >> nth=1";
    app.wait_for("代理开关")?;
    app.press(sidebar)?;
    app.press_key("f4")?;
    app.wait_for("开启中")?;
    for switch in [sidebar, settings] {
        assert!(app.screen().enabled(switch)?);
        assert_eq!(
            app.screen().accessibility_state(switch)?.checked,
            Some(Checked::True)
        );
    }
    app.press(settings)?;
    app.wait_for("排队中")?;
    assert_eq!(
        app.screen().accessibility_state(sidebar)?.checked,
        Some(Checked::False)
    );
    app.press_key("f5")?;
    app.wait_for("关闭中")?;
    app.press("label:虚拟网卡开关")?;
    assert_eq!(
        app.screen()
            .accessibility_state("label:虚拟网卡开关")?
            .checked,
        Some(Checked::True)
    );
    app.press_key("f10")?;
    app.wait_for("无法打开工作目录")?;
    Ok(())
}

#[test]
fn network_switches_coalesce_reversals_and_recover_from_failure() -> Result<(), String> {
    use nsh_core::Checked;
    let mut app = fixture_on(
        Root::of::<SwitchFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    for (switch, start, stop) in [
        ("label:切换系统代理", "开启代理", "关闭代理"),
        ("label:切换虚拟网卡", "开启网卡", "关闭网卡"),
    ] {
        app.wait_for(switch)?;
        for expected in [Checked::True, Checked::False, Checked::True, Checked::False] {
            app.press(switch)?;
            assert_eq!(
                app.screen().accessibility_state(switch)?.checked,
                Some(expected)
            );
            assert!(app.screen().enabled(switch)?);
            assert_eq!(app.screen().view_style(switch)?.unwrap().opacity, 1.);
        }
        app.wait_for(start)?;
        app.wait_for("排队中")?;
        app.press_key("f5")?;
        app.wait_for(stop)?;
        assert_eq!(
            app.screen().accessibility_state(switch)?.checked,
            Some(Checked::False)
        );
        app.press_key("f6")?;
        app.wait_for("模拟失败")?;
        assert_eq!(
            app.screen().accessibility_state(switch)?.checked,
            Some(Checked::True)
        );

        // The original close fails. The final request to stay on needs no retry.
        app.press(switch)?;
        app.press(switch)?;
        app.press_key("f6")?;
        app.wait_for("运行中")?;
        assert!(!app.shows("排队中"));
        assert_eq!(
            app.screen().accessibility_state(switch)?.checked,
            Some(Checked::True)
        );
        app.press(switch)?;
        app.press_key("f5")?;
        app.wait_for("运行中")?;
        assert_eq!(
            app.screen().accessibility_state(switch)?.checked,
            Some(Checked::False)
        );
    }
    Ok(())
}

#[test]
fn network_switches_cancel_queued_work_and_respect_core_exclusion() -> Result<(), String> {
    use nsh_core::Checked;
    let mut app = fixture_on(
        Root::of::<SwitchFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    let proxy = "label:切换系统代理";
    let tun = "label:切换虚拟网卡";
    app.wait_for(proxy)?;
    app.press_key("f8")?;
    app.wait_for("重载配置")?;
    assert!(!app.screen().enabled(proxy)? && !app.screen().enabled(tun)?);
    app.press_key("f9")?;
    app.press_key("f5")?;
    app.wait_for("运行中")?;
    app.press(proxy)?;
    app.press(tun)?;
    app.press_key("f9")?; // Reverse both from another entry point before any reply.
    for switch in [proxy, tun] {
        assert!(app.screen().enabled(switch)?);
        assert_eq!(
            app.screen().accessibility_state(switch)?.checked,
            Some(Checked::False)
        );
    }
    app.press_key("f5")?;
    app.wait_for("关闭代理")?;
    app.press(tun)?;
    app.press(proxy)?;
    app.press_key("f5")?;
    app.wait_for("开启网卡")?;
    app.press_key("f5")?;
    app.wait_for("开启代理")?;
    app.press_key("f5")?;
    app.wait_for("运行中")?;
    for switch in [proxy, tun] {
        assert_eq!(
            app.screen().accessibility_state(switch)?.checked,
            Some(Checked::True)
        );
    }
    Ok(())
}

#[component]
fn HandoffFixture() -> impl IntoElement {
    use crate::engine::events::CoreProgress;
    let s = sunset_state();
    let mut status = s.status.get_untracked().unwrap();
    status.standby = true;
    s.receive(Event::Ready(status.clone()));
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let active = stored(0);
    let handle = spawn(async move {
        while let Some((Action::SystemProxy(true), Some(id))) = actions.recv().await {
            active.replace(id);
            s.receive(Event::CoreProgress(id, CoreProgress::Activating));
        }
    });
    cleanup(move || handle.cancel());
    on_key("f4", move |_| {
        s.receive(Event::CoreProgress(
            active.get() + 10,
            CoreProgress::ApplyingProxy,
        ));
    });
    on_key("f5", move |_| {
        s.receive(Event::Completed(active.get(), Err("模拟端口占用".into())));
        s.receive(Event::CoreProgress(
            active.get(),
            CoreProgress::ApplyingProxy,
        ));
    });
    on_key("f6", move |_| {
        s.receive(Event::CoreProgress(
            active.get(),
            CoreProgress::ApplyingProxy,
        ))
    });
    on_key("f7", move |_| {
        let mut ready = status.clone();
        ready.standby = false;
        ready.system_proxy = true;
        s.receive(Event::Ready(ready));
        s.receive(Event::Completed(active.get(), Ok(())));
        s.receive(Event::CoreProgress(active.get(), CoreProgress::Activating));
    });
    crate::window(s)
}

#[test]
fn sunset_keeps_logs_available_from_the_command_palette() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<SwitchFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:切换系统代理")?;
    assert!(!app.shows("日志"));
    app.press_key("mod+k")?;
    app.type_text("label:搜索命令", "logs")?;
    app.press_key("enter")?;
    app.wait_for("Offline log entry")?;
    Ok(())
}

#[test]
fn proxy_progress_keeps_routes_browsable_and_ignores_stale_tickets() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<HandoffFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    let toggle = "label:切换系统代理";
    app.wait_for("就绪")?;
    app.wait_for("Example A")?;
    assert!(app.screen().press_target("Example A")?.is_none());
    assert!(app.screen().press_target("就绪")?.is_some());
    app.press(toggle)?;
    app.wait_for("启用端口")?;
    let route = "label:查看全部节点";
    let original = app.screen().id(route)?;
    app.press_key("f4")?;
    app.wait_for("启用端口")?;
    assert_eq!(app.screen().id(route)?, original);
    assert!(!app.shows("正在读取线路…") && !app.shows("role:dialog"));
    for (width, height) in [(892., 600.), (1050., 600.), (1120., 740.), (1586., 992.)] {
        app.set_viewport(size(px(width), px(height)))?;
        for label in ["启用端口", route] {
            let item = app.screen().layout(label)?.unwrap();
            assert!(!item.clipped && !item.hidden, "{width} {label} {item:?}");
        }
    }
    app.press("label:查看全部节点")?;
    app.wait_for("代理组与节点")?;
    app.press("label:网络概览")?;
    app.wait_for("启用端口")?;
    app.press_key("f5")?;
    app.wait_for("模拟端口占用")?;
    app.wait_for("就绪")?;
    assert!(!app.shows("启用端口"));
    app.press(toggle)?;
    app.wait_for("启用端口")?;
    app.press_key("f6")?;
    app.wait_for("设置代理")?;
    app.press_key("f7")?;
    app.wait_for("运行中")?;
    assert!(!app.shows("启用端口") && app.shows("Example A"));
    Ok(())
}

#[cfg(target_os = "macos")]
#[component]
fn SmartPermissionFixture() -> impl IntoElement {
    let s = running_state();
    let mut status = s.status.get_untracked().unwrap();
    status.core_authorized = true;
    s.receive(Event::Ready(status));
    s.page.set(Page::Overview);
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let handle = spawn(async move {
        while let Some((action, ticket)) = actions.recv().await {
            let mut current = s.status.get_untracked().unwrap();
            match action {
                Action::Stop => current.pid = None,
                Action::Tun(on) => {
                    assert!(!on || current.core_authorized);
                    Arc::make_mut(&mut current.config).control["tun"]["enable"] = json!(on);
                    s.receive(Event::Notice(
                        if on {
                            "模拟已开启"
                        } else {
                            "模拟已关闭"
                        }
                        .into(),
                    ));
                }
                Action::View(_) | Action::ViewRoutes => continue,
                _ => panic!("unexpected action during Smart authorization"),
            }
            s.receive(Event::Ready(current));
            if let Some(id) = ticket {
                s.receive(Event::Completed(id, Ok(())));
            }
        }
    });
    cleanup(move || handle.cancel());
    crate::window(s)
}

#[cfg(target_os = "macos")]
#[test]
fn pkg_permission_is_read_only_and_separate_from_tun() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<SmartPermissionFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        900.,
    );
    app.wait_for("停止内核")?;
    app.press("label:内核设置 >> nth=0")?;
    app.wait_for("网络服务已授权")?;
    assert!(app.shows("重启内核") && app.shows("停止 Concord"));
    assert!(!app.shows("授权 Smart") && !app.shows("撤销授权"));
    app.press("label:虚拟网卡开关")?;
    app.wait_for("模拟已开启")?;
    assert!(!app.shows("role:dialog"));
    app.press("label:虚拟网卡开关")?;
    app.wait_for("模拟已关闭")?;
    app.press("label:虚拟网卡开关")?;
    app.wait_for("模拟已开启")?;
    app.press("停止 Concord")?;
    app.wait_for("网络服务已授权")?;
    app.press("取消自动开启 TUN")?;
    app.wait_for("模拟已关闭")?;
    assert!(app.shows("网络服务已授权"));
    Ok(())
}

#[component]
fn UpdateFixture() -> impl IntoElement {
    use crate::engine::update::State as Update;
    let s = State::new();
    s.page.set(Page::Settings);
    s.receive(Event::AppUpdate(Update::Downloading(35)));
    view()
        .child(button("模拟已是最新", move || {
            s.receive(Event::AppUpdate(Update::Current));
        }))
        .child(button("模拟发现更新", move || {
            s.receive(Event::AppUpdate(Update::Available {
                tag: "v9.0.0".into(),
                size: 512,
                notes: "- fix: demo update note".into(),
            }));
        }))
        .child(button("模拟无包平台更新", move || {
            s.receive(Event::AppUpdate(Update::Manual {
                tag: "v9.1.0".into(),
                reason: "当前平台（macos/aarch64）暂无预编译安装包，可查看更新说明或前往 GitHub 拉取源码自行编译。".into(),
                notes: "- feat: antigravity probe".into(),
            }));
        }))
        .child(button("模拟下载完成", move || {
            s.receive(Event::AppUpdate(Update::Ready("v3.1.0".into())));
        }))
        .child(button("模拟安装完成", move || {
            s.receive(Event::RestartApp)
        }))
        .child(dynamic(move || {
            if let Some(panel) = s.panel.get() {
                forms::overlay(s, panel)
            } else {
                settings::updates(s)
            }
        }))
}

#[test]
fn update_status_shows_local_build_and_preserves_release_tag() -> Result<(), String> {
    let mut app = Headless::start(EngineConfig::new(Root::of::<UpdateFixture>())).unwrap();
    app.wait_for("模拟已是最新")?;
    app.press("模拟已是最新")?;
    app.wait_for(&format!("当前版本 {}，暂无更新", crate::DISPLAY_VERSION))?;
    app.press("模拟发现更新")?;
    app.wait_for(&format!("{} → v9.0.0  ·  512 B", crate::DISPLAY_VERSION))?;
    app.wait_for("- fix: demo update note")?;
    app.press("稍后提醒")?;
    app.press("模拟无包平台更新")?;
    app.wait_for("前往 GitHub 发布页")?;
    app.wait_for("- feat: antigravity probe")?;
    Ok(())
}

#[test]
fn ready_update_waits_for_confirmation_and_can_be_dismissed() -> Result<(), String> {
    let mut app = Headless::start(EngineConfig::new(Root::of::<UpdateFixture>())).unwrap();
    app.wait_for("取消更新")?;
    app.wait_for("正在下载更新  35%")?;
    app.press("模拟下载完成")?;
    use nsh_core::desktop::DesktopCommand;
    let command = if cfg!(target_os = "macos") {
        app.press("打开安装器")?;
        app.wait_for("安装 v3.1.0 并退出")?;
        app.wait_for("打开安装器并退出")?;
        DesktopCommand::Quit
    } else {
        app.press("安装并重启")?;
        app.wait_for("安装 v3.1.0 并重启")?;
        app.wait_for("确认安装并重启")?;
        DesktopCommand::Restart
    };
    app.press("返回")?;
    app.wait_for("丢弃更新")?;
    let exit = nsh_core::Command::Desktop(Box::new(command));
    assert!(!app.screen().sent(&exit));
    app.press("模拟安装完成")?;
    app.wait_until("请求退出应用", Duration::from_secs(1), |screen| {
        screen.sent(&exit)
    })?;
    Ok(())
}

#[component]
fn LazyProxyFixture() -> impl IntoElement {
    let s = running_state();
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    on_key("f5", move |_| {
        s.expanded.set(Some(["A".to_string()].into()));
        let groups = serde_json::from_value(json!({"proxies":{
            "A":{"all":["cached"]}, "B":{"all":["cached","new"]},
            "C":{"all":["match","other"]}, "D":{"all":["match"]},
            "Hidden":{"hidden":true,"all":["match-private"]},
            "cached":{"alive":true},"new":{},"match":{},"other":{},"match-private":{}
        }}))
        .unwrap();
        s.receive(Event::Proxies(Arc::new(groups)));
    });
    on_key("f6", move |_| s.filter.set("match".into()));
    on_key("f7", move |_| s.show_hidden.set(true));
    let handle = spawn(async move {
        let mut batch = 0;
        while let Some((action, ticket)) = actions.recv().await {
            if let Action::ProxyStates(names) = action {
                assert!(ticket.is_none());
                batch += 1;
                let mut groups = s.groups.get_untracked();
                for name in &names {
                    let p = Arc::make_mut(&mut groups).proxies.get_mut(name).unwrap();
                    assert!(p.alive.replace(true).is_none());
                    p.history.push(Delay { delay: 84 });
                }
                s.receive(Event::Proxies(groups));
                s.receive(Event::Notice(format!("读取 {batch} {}", names.join(","))));
            }
        }
    });
    cleanup(move || handle.cancel());
    crate::window(s)
}

#[test]
fn proxy_grid_queries_only_new_cards_on_expand_search_and_reveal() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<LazyProxyFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("代理组与节点")?;
    app.press_key("F5")?;
    app.wait_for("label:展开 B")?;
    app.press("label:展开 B")?;
    app.wait_for("读取 1 new")?;
    app.wait_for("84")?;
    app.press("label:折叠 B")?;
    app.press("label:展开 B")?;
    app.press_key("F6")?;
    app.wait_for("读取 2 match")?;
    app.press_key("F7")?;
    app.wait_for("读取 3 match-private")?;
    Ok(())
}

#[test]
fn proxy_grid_uses_available_width() -> Result<(), String> {
    for (w, h, cols) in [
        (892., 600., 2),
        (1120., 740., 3),
        (1360., 820., 4),
        (1600., 950., 5),
    ] {
        let mut app = fixture(w, h);
        app.wait_for("停止内核")?;
        app.set_viewport(size(px(w), px(h)))?;
        app.press("代理组")?;
        app.wait_for("Example F")?;
        let mut cells = vec![];
        for name in 'A'..='F' {
            let cell = app
                .screen()
                .layout(&format!("label:选择 Test group · Example {name}"))?
                .unwrap();
            assert!(!cell.clipped && !cell.hidden, "{w} {name} {cell:?}");
            cells.push(cell.bounds);
        }
        let first = cells[0];
        assert!(first.size.width.0 >= 180., "{first:?}");
        assert_eq!(cells[cols - 1].origin.y, first.origin.y, "{w} {cells:?}");
        assert!(cells[cols].origin.y > first.origin.y, "{w} {cells:?}");
        assert_eq!(cells[cols].origin.x, first.origin.x);
        assert_eq!(cells[cols].size.width, first.size.width);
        let test = app
            .screen()
            .layout("label:测速 Test group · Example A")?
            .unwrap()
            .bounds;
        assert!(
            test.origin.x > first.origin.x
                && test.origin.x.0 + test.size.width.0 <= first.origin.x.0 + first.size.width.0
        );
    }
    Ok(())
}

#[test]
fn proxy_grid_can_expand_search_locate_and_show_hidden() -> Result<(), String> {
    let mut app = fixture(1120., 740.);
    app.wait_for("停止内核")?;
    app.wait_for("代理组与节点")?;
    app.wait_for("超时")?;
    app.wait_for("78")?;
    app.wait_for("测试")?;
    let header = app.screen().id("label:展开 Video")?;
    app.press("label:展开 Video")?;
    app.wait_for("label:选择 Video · Example B")?;
    assert_eq!(app.screen().id("label:折叠 Video")?, header);
    app.wait_for("label:选择 Test group · Example A")?;
    app.press("label:搜索 Test group")?;
    app.type_text("label:搜索代理节点", "example a")?;
    app.wait_for_gone("label:选择 Test group · Example B", Duration::from_secs(1))?;
    app.wait_for("label:选择 Video · Example B")?;
    app.press("关闭节点搜索")?;
    app.wait_for("label:选择 Test group · Example B")?;
    app.press("label:折叠 Test group")?;
    app.wait_for_gone("label:选择 Test group · Example B", Duration::from_secs(1))?;
    app.press("label:定位当前节点 Test group")?;
    app.wait_for("label:选择 Test group · Example A")?;
    assert!(app.screen().layout("label:展开 Private")?.is_none());
    app.press("label:节点显示设置")?;
    app.wait_for("信息模式")?;
    app.press("显示隐藏代理组")?;
    app.wait_for("label:展开 Private")?;
    app.press_key("Escape")?;
    app.press("label:定位当前节点 Private")?;
    app.wait_for("label:选择 Private · Endpoint 4921")?;
    assert!(
        app.screen().texts().len() < 500,
        "grid must stay virtualized"
    );
    Ok(())
}

#[test]
fn main_window_error_disappears_after_five_seconds() -> Result<(), String> {
    let mut config = EngineConfig::new(Root::of::<RunningFixture>());
    config.environment.os = nsh_core::platform::Os::MacOs;
    config.environment.idiom = nsh_core::platform::Idiom::Desktop;
    config.environment.window = size(px(1120.), px(740.));
    config.viewport = config.environment.window;
    config.clock = nsh_core::time::Clock::manual(std::time::SystemTime::UNIX_EPOCH);
    let mut app = Headless::start(config).unwrap();
    app.wait_for("label:系统代理开关")?;
    app.pause_clock()?;
    app.press("label:系统代理开关")?;
    app.run_for(Duration::from_secs(4))?;
    assert!(app.shows("后台服务没有启动"));
    app.run_for(Duration::from_millis(1200))?;
    assert!(!app.shows("后台服务没有启动"));
    Ok(())
}

#[test]
fn sidebar_actions_keep_the_title_in_place() -> Result<(), String> {
    let mut app = fixture(1120., 740.);
    app.wait_for("代理组与节点")?;
    let title = app.screen().layout("代理组与节点")?.unwrap();
    // This fixture has no client. The nested switch should report that
    // error in place, without opening the surrounding card's settings.
    app.press("label:系统代理开关")?;
    app.wait_for("后台服务没有启动")?;
    assert_eq!(app.screen().layout("代理组与节点")?, Some(title));
    app.press("关闭")?;
    app.press("label:系统代理")?;
    app.wait_for("代理开关")?;
    app.press("label:订阅聚合")?;
    app.wait_for("保存聚合")?;
    app.press("返回")?;
    app.wait_for("添加订阅")?;
    Ok(())
}

#[test]
fn connection_controls_share_the_title_row() -> Result<(), String> {
    for (root, width) in [
        (Root::of::<RunningFixture>(), 892.),
        (Root::of::<ThemePagesFixture>(), 1133.),
    ] {
        let config = fixture_config(root, nsh_core::platform::Os::MacOs, width, 600.);
        #[cfg(target_os = "macos")]
        let mut app =
            Headless::start_with_text_engine(config, nsh_platform_macos::CoreTextEngine::default)
                .unwrap();
        #[cfg(not(target_os = "macos"))]
        let mut app = Headless::start(config).unwrap();
        app.wait_for("label:连接")?;
        app.set_viewport(size(px(width), px(600.)))?;
        app.press("label:连接")?;
        app.wait_for("5000 条连接")?;
        let mut right = 0.;
        let mut center = None;
        for name in [
            "role:header[连接]",
            "label:应用",
            "label:进程",
            "label:筛选",
            "5000 条连接",
            "label:时间",
            "label:下载",
            "label:上传",
            "label:暂停",
            "label:关闭全部",
        ] {
            let item = app.screen().layout(name)?.ok_or_else(|| name.to_string())?;
            let bounds = item.bounds;
            assert!(!item.hidden && !item.clipped, "{name}: {item:?}");
            assert!(bounds.origin.x.0 >= right, "{name}: {bounds:?}");
            right = bounds.origin.x.0 + bounds.size.width.0;
            assert!(right <= width, "{name}: {bounds:?}");
            let y = bounds.origin.y.0 + bounds.size.height.0 / 2.;
            assert!(
                (y - *center.get_or_insert(y)).abs() <= 1.,
                "{name}: {bounds:?}"
            );
        }
        let input = app.screen().layout("label:筛选")?.unwrap().bounds;
        assert!(input.size.width.0 >= 52., "{width}: {input:?}");
        app.press("label:关闭全部")?;
        app.wait_for("关闭所有连接")?;
        app.press("返回")?;
        app.wait_for("5000 条连接")?;
    }
    Ok(())
}

#[test]
fn connection_owners_combine_with_search_and_split_helpers() -> Result<(), String> {
    let mut app = fixture(892., 600.);
    app.wait_for("停止内核")?;
    app.press("连接")?;
    app.wait_for("5000 条连接")?;
    app.press("label:筛选 · Browser")?;
    app.wait_for("2 条连接")?;
    for name in ["label:筛选 · Browser", "site-2.invalid:443"] {
        assert!(!app.screen().layout(name)?.unwrap().clipped, "{name}");
    }
    app.type_text("label:筛选", "site-1.")?;
    app.wait_for("1 条连接")?;
    app.wait_for("site-1.invalid:443")?;
    assert!(!app.screen().layout("label:关闭连接")?.unwrap().clipped);
    app.press("清除")?;
    app.wait_for("2 条连接")?;
    app.press("label:进程")?;
    app.wait_for("5000 条连接")?;
    app.press("label:筛选 · Browser Helper")?;
    app.wait_for("1 条连接")?;
    app.wait_for("site-2.invalid:443")?;
    app.press("label:筛选 · 未知进程")?;
    app.wait_for("site-0.invalid:443")?;
    app.press("label:筛选 · 全部连接")?;
    app.wait_for("5000 条连接")?;
    Ok(())
}

#[test]
fn native_lists_filter_pause_and_clear() -> Result<(), String> {
    let mut app = fixture(1120., 740.);
    app.wait_for("停止内核")?;
    app.press("代理组")?;
    app.wait_for("Example B")?;
    app.press("连接")?;
    app.wait_for("5000 条连接")?;
    app.wait_for("site-4999.invalid:443")?;
    assert!(
        app.screen().texts().len() < 400,
        "connection list must stay virtualized"
    );
    app.press("暂停")?;
    app.wait_for("继续")?;
    app.type_text("label:筛选", "site-1782.")?;
    app.wait_for("1 条连接")?;
    app.wait_for("site-1782.invalid:443")?;
    app.press("清除")?;
    app.wait_for("5000 条连接")?;
    app.press("label:路由规则")?;
    app.wait_for("offline.invalid")?;
    app.wait_for("已关闭")?;
    app.press("规则集工具")?;
    app.wait_for("MRS 导出文本")?;
    app.press("返回")?;
    app.press("外部资源")?;
    app.wait_for("LocalProvider")?;
    app.wait_for("更新")?;
    app.type_text("label:筛选", "LocalProvider")?;
    app.press("管理")?;
    app.wait_for("载入本地文件")?;
    app.press("恢复上一份")?;
    app.wait_for("恢复集合内容")?;
    app.press("返回")?;
    app.press("清除")?;
    app.press("管理订阅")?;
    app.wait_for("新建聚合")?;
    app.press("日志")?;
    app.wait_for("Offline log entry")?;
    app.press("清空")?;
    app.wait_for("暂无日志")?;
    Ok(())
}

#[test]
fn palette_keyboard_can_search_cancel_and_open_a_screen() -> Result<(), String> {
    let mut app = fixture(892., 600.);
    app.wait_for("代理组与节点")?;
    let title = app.screen().layout("代理组与节点")?;
    app.press_key("mod+k")?;
    app.wait_for("role:dialog[命令面板]")?;
    app.wait_for("label:搜索命令")?;
    app.press_key("x")?;
    assert_eq!(app.screen().input_field_text("label:搜索命令")?, Some("x"));
    app.type_text("label:搜索命令", "zzz")?;
    app.wait_for("没有匹配的命令")?;
    app.press_key("escape")?;
    app.wait_for("role:option[搜索全部节点]")?;
    app.press_key("escape")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    assert_eq!(app.screen().layout("代理组与节点")?, title);
    app.press("label:命令面板")?;
    app.type_text("label:搜索命令", "connections")?;
    app.press_key("enter")?;
    app.wait_for("5000 条连接")?;
    app.press_key("mod+f")?;
    app.press_key("q")?;
    assert_eq!(app.screen().input_field_text("label:筛选")?, Some("q"));
    app.wait_for("没有匹配的连接")?;
    app.press("清除筛选")?;
    app.wait_for("5000 条连接")?;
    Ok(())
}

#[test]
fn find_filters_across_collapsed_groups_then_restores_expansion() -> Result<(), String> {
    let mut app = fixture(1120., 740.);
    app.wait_for("label:展开 Video")?;
    app.press_key("mod+f")?;
    app.wait_for("label:筛选")?;
    app.type_text("label:筛选", "example b")?;
    app.wait_for("label:选择 Video · Example B")?;
    app.wait_for("label:选择 Test group · Example B")?;
    assert!(
        app.screen()
            .layout("label:选择 Test group · Example A")?
            .is_none()
    );
    app.type_text("label:筛选", "xyz")?;
    app.wait_for("没有匹配的代理组或节点")?;
    app.press("结束搜索")?;
    app.wait_for("label:展开 Video")?;
    app.wait_for("label:选择 Test group · Example A")?;
    Ok(())
}

#[test]
fn details_and_page_changes_keep_per_page_context() -> Result<(), String> {
    let mut app = fixture(1120., 740.);
    app.wait_for("代理组与节点")?;
    app.press("连接")?;
    app.wait_for("5000 条连接")?;
    app.press("暂停")?;
    app.press("label:下载")?;
    app.type_text("label:筛选", "site-1782.")?;
    let cell = "site-1782.invalid:443";
    app.wait_for(cell)?;
    let position = app.screen().layout(cell)?;
    app.press("label:查看连接详情")?;
    app.wait_for("label:详细内容")?;
    app.press_key("mod+k")?;
    assert!(app.screen().layout("label:搜索命令")?.is_none());
    app.press_key("escape")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    assert_eq!(app.screen().layout(cell)?, position);
    app.wait_for("继续")?;
    assert!(app.screen().accessibility_state("label:下载")?.selected);
    app.press("外部资源")?;
    app.wait_for("LocalProvider")?;
    app.type_text("label:筛选", "Inline")?;
    app.wait_for_gone("LocalProvider", Duration::from_secs(1))?;
    app.press("连接")?;
    app.wait_for("1 条连接")?;
    assert_eq!(
        app.screen().input_field_text("label:筛选")?,
        Some("site-1782.")
    );
    assert!(app.screen().accessibility_state("label:下载")?.selected);
    app.press("外部资源")?;
    assert_eq!(app.screen().input_field_text("label:筛选")?, Some("Inline"));
    Ok(())
}

#[test]
fn connection_rule_edits_prepend_selected_match_to_scope() -> Result<(), String> {
    #[component]
    fn ConnectionRuleFixture() -> impl IntoElement {
        use crate::config::rule_edits::Book;
        let s = running_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Connections);
        let task = spawn(async move {
            let profile = s.config().unwrap().current().to_owned();
            let mut local = "prepend: ['DOMAIN,old.test,DIRECT']".to_owned();
            while let Some((action, ticket)) = actions.recv().await {
                match action {
                    Action::ConnectionRules {
                        profile: requested,
                        connection,
                    } => {
                        assert_eq!(requested, profile);
                        assert_eq!(connection, "1");
                        s.receive(Event::ConnectionRules(
                            Arc::new(Book {
                                profile: profile.clone(),
                                name: "Offline".into(),
                                revision: 1,
                                global: "{}".into(),
                                local: local.clone(),
                                binding: String::new(),
                                override_sources: Default::default(),
                                other_overrides: vec![],
                                base: vec!["MATCH,DIRECT".into()],
                                nodes: vec![],
                                groups: vec!["Video".into()],
                                sub_rules: vec![],
                                preview_error: None,
                            }),
                            connection,
                        ));
                    }
                    Action::Change(Change::RuleOverrides {
                        revision,
                        profile: requested,
                        global,
                        local: updated,
                        ..
                    }) => {
                        assert_eq!(revision, 1);
                        assert_eq!(requested, profile);
                        if let Some(text) = updated {
                            assert!(global.is_none());
                            assert_eq!(
                                crate::config::parse(&text).unwrap()["prepend"],
                                json!(["IP-CIDR,192.0.2.1/32,TAILSCALE", "DOMAIN,old.test,DIRECT"])
                            );
                            local = text;
                        } else {
                            assert_eq!(
                                crate::config::parse(&global.unwrap()).unwrap()["prepend"][0],
                                "DOMAIN-SUFFIX,site-1.invalid,Video"
                            );
                        }
                        s.receive(Event::Completed(ticket.unwrap(), Ok(())));
                    }
                    _ => {}
                }
            }
        });
        cleanup(move || task.cancel());
        crate::window(s)
    }
    let mut app = fixture_on(
        Root::of::<ConnectionRuleFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("5000 条连接")?;
    app.type_text("label:筛选", "site-1.invalid")?;
    app.wait_for("1 条连接")?;
    app.press("label:查看连接详情")?;
    app.press("label:添加前置规则")?;
    app.wait_for("role:dialog[添加前置规则]")?;
    app.press("label:返回")?;
    app.wait_for("role:dialog[site-1.invalid]")?;
    app.press("label:添加前置规则")?;
    app.wait_for("role:dialog[添加前置规则]")?;
    assert_eq!(
        app.screen().input_field_text("label:匹配内容")?,
        Some("site-1.invalid")
    );
    app.press("label:规则类型")?;
    app.press("text:IP-CIDR")?;
    assert_eq!(
        app.screen().input_field_text("label:匹配内容")?,
        Some("192.0.2.1/32")
    );
    app.press("label:代理目标")?;
    app.press("text:TAILSCALE")?;
    app.press("label:添加并保存")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(2))?;
    app.press("label:查看连接详情")?;
    app.press("label:添加前置规则")?;
    app.wait_for("role:dialog[添加前置规则]")?;
    app.press("label:添加到")?;
    app.press("text:全局规则")?;
    app.press("label:规则类型")?;
    app.press("text:DOMAIN-SUFFIX")?;
    app.press("label:代理目标")?;
    app.type_text("label:搜索代理目标", "代理组")?;
    app.press_key("enter")?;
    app.press("role:dialog[添加前置规则] >> label:代理组")?;
    app.press("text:Video")?;
    app.press("label:添加并保存")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(2))?;
    Ok(())
}

#[test]
fn windows_shortcuts_target_the_current_page_and_respect_dialogs() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<RunningFixture>(),
        nsh_core::platform::Os::Windows,
        892.,
        600.,
    );
    app.wait_for("代理组与节点")?;
    app.wait_for("Ctrl+K")?;
    app.press_key("ctrl+k")?;
    app.type_text("label:搜索命令", "logs")?;
    app.press_key("enter")?;
    app.wait_for("Offline log entry")?;
    app.press("清空")?;
    app.wait_for("暂无日志")?;
    app.press_key("ctrl+f")?;
    app.press_key("ctrl+z")?;
    app.wait_for("撤销")?;
    assert!(!app.shows("Offline log entry"));
    app.press("撤销")?;
    app.wait_for("Offline log entry")?;
    app.press("覆写")?;
    app.press_key("ctrl+n")?;
    app.wait_for("role:dialog[添加覆写]")?;
    app.press_key("ctrl+k")?;
    assert!(!app.shows("label:搜索命令"));
    app.press_key("escape")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    app.press("label:路由规则")?;
    app.press_key("ctrl+f")?;
    app.press_key("z")?;
    app.wait_for("没有匹配的规则")?;
    app.press_key("escape")?;
    app.wait_for("offline.invalid")?;
    Ok(())
}

#[component]
fn ResponseFixture() -> impl IntoElement {
    let s = running_state();
    let start = move |id, action| {
        let intent = feedback::Intent::from_action(s, &action).unwrap();
        s.feedback.start(id, intent);
    };
    on_key("f3", move |_| {
        start(
            1,
            Action::SelectProxy("Test group".into(), "Example B".into()),
        )
    });
    on_key("f4", move |_| {
        s.receive(Event::Completed(1, Err("模拟内核拒绝".into())))
    });
    on_key("f5", move |_| {
        start(2, Action::Change(Change::Set(json!({"mode":"global"}))))
    });
    on_key("f6", move |_| {
        s.receive(Event::Completed(2, Err("模拟校验失败".into())))
    });
    on_key("f7", move |_| {
        start(3, Action::Fetch(Kind::Profile, json!({})))
    });
    on_key("f8", move |_| s.receive(Event::Completed(3, Ok(()))));
    on_key("f10", move |_| {
        s.receive(Event::RefreshFailed(
            Page::Proxies,
            "已切换节点，但刷新列表失败。内核响应超时，请检查运行状态后重试。".into(),
        ));
        s.receive(Event::Completed(1, Ok(())));
    });
    on_key("ctrl+shift+e", move |_| {
        start(4, Action::ToggleRule(37, false))
    });
    on_key("ctrl+shift+r", move |_| {
        s.receive(Event::Completed(4, Err("规则更新未生效".into())))
    });
    on_key("f9", move |_| {
        s.receive(Event::Log(Log {
            text: "New log entry".into(),
            ..Default::default()
        }))
    });
    on_key("ctrl+shift+l", move |_| {
        s.receive(Event::LogHistory(
            ["Latest entry", "Previous entry"]
                .map(|text| Log {
                    text: text.into(),
                    ..Default::default()
                })
                .into(),
        ))
    });
    crate::window(s)
}

#[test]
fn log_history_survives_navigation_and_only_log_pause_freezes_the_list() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ResponseFixture>(),
        nsh_core::platform::Os::Windows,
        1120.,
        740.,
    );
    app.wait_for("代理组与节点")?;
    app.press("日志")?;
    app.wait_for("Offline log entry")?;
    app.press_key("f9")?;
    app.wait_for("New log entry")?;
    app.press("暂停")?;
    app.press_key("ctrl+shift+l")?;
    assert!(!app.shows("Latest entry"));
    app.press("连接")?;
    app.wait_for("5000 条连接")?;
    app.press("暂停")?;
    app.press_key("ctrl+shift+l")?;
    app.press("日志")?;
    for entry in ["Latest entry", "Previous entry", "New log entry"] {
        app.wait_for(entry)?;
    }
    assert!(
        app.screen()
            .layout("Latest entry")?
            .unwrap()
            .bounds
            .origin
            .y
            < app
                .screen()
                .layout("Previous entry")?
                .unwrap()
                .bounds
                .origin
                .y
    );
    Ok(())
}

#[test]
fn pending_selections_are_scoped_and_fail_back_to_confirmed_values() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ResponseFixture>(),
        nsh_core::platform::Os::Windows,
        1120.,
        740.,
    );
    let old = "label:选择 Test group · Example A";
    let new = "label:选择 Test group · Example B";
    app.wait_for(old)?;
    assert!(app.screen().accessibility_state(old)?.selected);
    app.press_key("f3")?;
    app.wait_for("切换中")?;
    app.wait_for("正在切换至 Example B…")?;
    assert!(app.screen().accessibility_state(new)?.selected);
    assert!(!app.screen().accessibility_state(old)?.selected);
    app.press_key("f5")?;
    assert!(app.screen().accessibility_state("label:全局")?.selected);
    app.press_key("f4")?;
    app.wait_for("无法切换到「Test group / Example B」。模拟内核拒绝")?;
    assert!(app.screen().accessibility_state(old)?.selected);
    assert!(!app.screen().accessibility_state(new)?.selected);
    assert!(app.screen().accessibility_state("label:全局")?.selected);
    app.press_key("f6")?;
    app.wait_for("无法切换代理模式。模拟校验失败")?;
    assert!(!app.screen().accessibility_state("label:全局")?.selected);
    Ok(())
}

#[test]
fn late_download_does_not_dismiss_a_new_draft_and_log_undo_keeps_new_data() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ResponseFixture>(),
        nsh_core::platform::Os::Windows,
        1120.,
        740.,
    );
    app.wait_for("代理组与节点")?;
    app.press_key("mod+n")?;
    app.wait_for("label:配置地址")?;
    app.press_key("f7")?;
    app.wait_for("role:dialog >> 正在下载配置…")?;
    app.press("返回")?;
    app.press_key("mod+n")?;
    app.type_text("label:名称", "Second")?;
    app.press_key("mod+s")?;
    app.wait_for("请输入 HTTP 或 HTTPS 地址")?;
    app.press_key("f8")?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.wait_for("请输入 HTTP 或 HTTPS 地址")?;
    assert_eq!(app.screen().input_field_text("label:名称")?, Some("Second"));
    app.press("返回")?;
    app.press("日志")?;
    app.wait_for("Offline log entry")?;
    app.press("清空")?;
    app.press_key("f9")?;
    app.wait_for("New log entry")?;
    app.press_key("mod+z")?;
    app.wait_for("Offline log entry")?;
    app.wait_for("New log entry")?;
    Ok(())
}

#[test]
fn command_palette_fits_desktop_sizes_and_transfers_focus_to_search() -> Result<(), String> {
    for (width, height) in [(892., 600.), (960., 690.), (1120., 740.), (1600., 1000.)] {
        let mut app = fixture_on(
            Root::of::<RunningFixture>(),
            nsh_core::platform::Os::Windows,
            width,
            height,
        );
        app.wait_for("代理组与节点")?;
        // The window is created with its own default bounds before the first resize.
        app.set_viewport(size(px(width), px(height)))?;
        let bottom = app.screen().layout("label:查看实时连接")?.unwrap().bounds;
        assert!(
            (height - 40. ..=height).contains(&bottom.origin.y.0),
            "{width}×{height} {bottom:?}"
        );
        let visible = |app: &Headless, query: &str| -> Result<(), String> {
            let layout = app
                .screen()
                .layout(query)?
                .ok_or_else(|| format!("missing {query}"))?;
            assert!(
                !layout.clipped && !layout.hidden,
                "{width}×{height} {query}: {layout:?}"
            );
            Ok(())
        };
        for control in [
            "label:订阅管理",
            "label:代理组",
            "label:连接",
            "label:流量统计开关",
            "label:订阅聚合",
            "label:系统代理开关",
            "label:嗅探覆写开关",
            "label:内核设置",
            "label:应用设置",
            "label:打开内核设置",
            "label:重启内核",
            "label:查看实时连接",
            "label:命令面板",
            "label:搜索全部节点",
            "label:停止内核",
            "label:窗口置顶",
        ] {
            visible(&app, control)?;
        }
        app.press_key("ctrl+k")?;
        app.wait_for("role:option[搜索全部节点]")?;
        for control in [
            "role:dialog[命令面板]",
            "label:搜索命令",
            "role:option[搜索全部节点]",
            "Esc  清空或关闭",
        ] {
            visible(&app, control)?;
        }
        app.press_key("enter")?;
        app.wait_for("label:筛选")?;
        app.press_key("x")?;
        assert_eq!(app.screen().input_field_text("label:筛选")?, Some("x"));
        app.press_key("escape")?;
        app.press_key("escape")?;
        app.wait_for_gone("label:筛选", Duration::from_secs(1))?;
        app.press("连接")?;
        app.wait_for("5000 条连接")?;
        app.press_key("ctrl+k")?;
        app.wait_for("role:option[筛选连接]")?;
        app.press_key("enter")?;
        app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
        app.press_key("x")?;
        assert_eq!(app.screen().input_field_text("label:筛选")?, Some("x"));
    }
    Ok(())
}

#[test]
fn accepted_selection_never_reverts_to_a_stale_list_and_rule_rejections_do_revert()
-> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ResponseFixture>(),
        nsh_core::platform::Os::Windows,
        892.,
        600.,
    );
    app.wait_for("label:选择 Test group · Example A")?;
    app.press_key("f3")?;
    app.press_key("f10")?;
    app.wait_for("无法读取列表")?;
    app.wait_for("重试")?;
    assert!(!app.shows("label:选择 Test group · Example A"));
    let retry = app.screen().layout("重试")?.unwrap();
    assert!(!retry.clipped && !retry.hidden, "{retry:?}");
    app.press("label:路由规则")?;
    app.wait_for("offline.invalid")?;
    app.wait_for("已关闭")?;
    assert!(!app.shows("重试"));
    app.press_key("ctrl+shift+e")?;
    app.wait_for("已开启")?;
    app.press_key("ctrl+shift+r")?;
    app.wait_for("规则更新未生效")?;
    app.wait_for("已关闭")?;
    Ok(())
}

#[test]
fn theme_preview_cycles_through_layouts_and_colors() -> Result<(), String> {
    let mut app = fixture(892., 600.);
    app.wait_for("代理组与节点")?;
    app.press("label:主题商店")?;
    app.wait_for("已安装的主题")?;
    assert!(!app.shows("label:选择配色 青岚水墨"));
    for name in ["经典", "日落橘猫", "潮汐", "脉冲控制台"] {
        app.wait_for(&format!("label:预览主题 {name}"))?;
    }
    assert!(!app.shows("主题设置"));
    app.press("label:预览主题 经典")?;
    app.wait_for("正在预览 · 经典橙")?;
    app.press("label:应用设置")?;
    app.press("label:前往主题设置")?;
    app.wait_for("主题配色")?;
    app.wait_for("label:返回应用设置")?;
    app.wait_for("双色折线")?;
    let header = app.screen().layout("双色折线")?.unwrap();
    let first = app.screen().layout("label:选择配色 经典橙")?.unwrap();
    let last = app.screen().layout("label:选择配色 青岚水墨")?.unwrap();
    assert!(
        !first.clipped && !last.clipped && !first.hidden && !last.hidden,
        "{first:?} {last:?}"
    );
    assert_eq!(first.bounds.origin.y, last.bounds.origin.y);
    assert!(first.bounds.origin.y.0 - header.bounds.origin.y.0 > 140.);
    app.press("label:选择配色 青岚水墨")?;
    app.wait_for("青绿山峦")?;
    app.press("label:返回应用设置")?;
    app.press("label:前往主题设置")?;
    app.wait_for("青绿山峦")?;
    app.wait_for_gone("双色折线", Duration::from_secs(1))?;
    let option = app.screen().layout("label:选择配色 经典橙")?.unwrap();
    assert!(!option.hidden && !option.clipped, "{option:?}");
    app.press("label:选择配色 经典橙")?;
    app.wait_for("正在预览 · 经典橙")?;
    for key in ["label:上一个主题", "label:下一个主题", "使用主题"] {
        let item = app.screen().layout(key)?.unwrap();
        assert!(!item.hidden && !item.clipped, "{key}: {item:?}");
    }
    app.press("label:下一个主题")?;
    app.wait_for("正在预览 · 日落橘猫")?;
    app.press("label:上一个主题")?;
    app.wait_for("正在预览 · 经典橙")?;
    app.press("label:上一个主题")?;
    app.wait_for("流量趋势")?;
    app.press("label:上一个主题")?;
    app.wait_for("↓  下载速率")?;
    app.press("label:上一个主题")?;
    app.wait_for("↓  实时下载")?;
    app.press("label:上一个主题")?;
    app.wait_for("正在预览 · 日落橘猫")?;
    app.press("label:上一个主题")?;
    app.wait_for("正在预览 · 经典橙")?;
    app.press("label:下一个主题")?;
    app.wait_for("正在预览 · 日落橘猫")?;
    app.press("取消预览")?;
    app.wait_for_gone("label:下一个主题", Duration::from_secs(1))?;
    app.wait_for("label:系统代理开关")?;
    Ok(())
}

#[test]
fn theme_frames_replace_navigation_and_keep_virtual_proxy_actions() -> Result<(), String> {
    for os in [
        nsh_core::platform::Os::Windows,
        nsh_core::platform::Os::MacOs,
    ] {
        let mut app = fixture_on(Root::of::<RunningFixture>(), os, 1120., 740.);
        app.wait_for("代理组与节点")?;
        app.press("label:主题商店")?;
        app.wait_for("已安装的主题")?;
        app.press("label:预览主题 潮汐")?;
        app.wait_for("↓  实时下载")?;
        let top = app.screen().layout("label:代理组")?.unwrap();
        assert!(!top.clipped && top.bounds.origin.y.0 < 58., "{top:?}");
        app.press("label:代理组")?;
        app.wait_for("网络工具")?;
        app.wait_for("label:选择 Test group · Example B")?;
        for (w, h, cols) in [(1120., 740., 2), (892., 600., 1), (1300., 800., 2)] {
            app.set_viewport(size(px(w), px(h)))?;
            app.wait_for("label:选择 Test group · Example A")?;
            let a = app
                .screen()
                .layout("label:选择 Test group · Example A")?
                .unwrap();
            let b = app
                .screen()
                .layout("label:选择 Test group · Example B")?
                .unwrap();
            let speed = app
                .screen()
                .layout("label:测速 Test group · Example A")?
                .unwrap();
            assert!(!a.clipped && !speed.hidden && !speed.clipped);
            assert_eq!(
                a.bounds.origin.y == b.bounds.origin.y,
                cols == 2,
                "{w} {a:?} {b:?}"
            );
            assert!(speed.bounds.origin.x > a.bounds.origin.x);
            let cancel = app.screen().layout("取消预览")?.unwrap();
            assert!(!cancel.hidden && !cancel.clipped);
        }
        app.press("label:搜索全部节点")?;
        app.type_text("label:筛选", "Example B")?;
        app.wait_for_gone("label:选择 Test group · Example A", Duration::from_secs(1))?;
        app.press("结束搜索")?;
        app.press("返回商店")?;
        app.press("label:预览主题 脉冲控制台")?;
        app.wait_for("↓  下载速率")?;
        app.wait_for("label:切换系统代理")?;
        app.press("label:命令面板")?;
        app.wait_for("label:搜索命令")?;
        app.press_key("Escape")?;
        app.wait_for_gone("label:搜索命令", Duration::from_secs(1))?;
        app.wait_for("返回商店")?;
        app.press("label:应用设置")?;
        app.wait_for("软件更新")?;
        app.press("打开主题商店")?;
        app.wait_for("导入 JS 插件")?;
        app.press("取消预览")?;
        app.wait_for("label:系统代理开关")?;
    }
    Ok(())
}

#[test]
fn sunset_preview_keeps_navigation_and_services_in_view() -> Result<(), String> {
    for os in [
        nsh_core::platform::Os::Windows,
        nsh_core::platform::Os::MacOs,
    ] {
        let mut app = fixture_on(Root::of::<RunningFixture>(), os, 1120., 740.);
        app.wait_for("代理组与节点")?;
        app.press("label:主题商店")?;
        app.press("label:预览主题 日落橘猫")?;
        app.wait_for("正在预览 · 日落橘猫")?;
        app.wait_for("label:查看 Discord 服务状态")?;
        assert!(app.shows("运行中") && app.shows("Example A"));
        assert!(app.screen().press_target("Example A")?.is_none());
        assert!(app.screen().press_target("运行中")?.is_some());
        app.press("运行中")?;
        app.wait_for("将重新启动内核并中断当前连接，确定要重启吗？")?;
        app.press("返回")?;
        app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
        assert!(app.shows("服务状态") && !app.screen().enabled("label:重新检测服务")?);
        assert!(!app.shows("Offline") && !app.shows("本地配置"));
        assert!(!app.shows("label:选择 Test group · Example D"));
        for (w, h) in [(892., 600.), (1050., 600.), (1120., 740.), (1586., 992.)] {
            app.set_viewport(size(px(w), px(h)))?;
            app.wait_for("label:查看 Discord 服务状态")?;
            let visible = |query: &str| -> Result<_, String> {
                let item = app
                    .screen()
                    .layout(query)?
                    .unwrap_or_else(|| panic!("{query}"));
                assert!(
                    !item.clipped && !item.hidden,
                    "{os:?} {w}×{h} {query} {item:?}"
                );
                Ok(item.bounds)
            };
            let nav = visible("label:应用设置")?;
            let mode = visible("label:全局")?;
            let toggle = visible("label:切换虚拟网卡")?;
            let active = visible("label:查看全部节点")?;
            let meter = visible("label:查看下载详情")?;
            let node = visible("label:查看 Discord 服务状态")?;
            let delay = visible("label:查看 Bilibili 服务状态")?;
            let apply = visible("使用主题")?;
            assert!(
                nav.origin.y.0 < 58.
                    && mode.origin.y < toggle.origin.y
                    && toggle.origin.y < active.origin.y
            );
            assert!(active.origin.y < meter.origin.y && meter.origin.x < node.origin.x);
            assert!(
                node.origin.x < delay.origin.x
                    && delay.origin.y + delay.size.height <= apply.origin.y
            );
        }
        for card in ["label:查看上传详情", "label:查看下载详情"] {
            app.press(card)?;
            app.wait_for("域名")?;
            app.press("label:网络概览")?;
            app.wait_for("label:查看 ChatGPT 服务状态")?;
        }
        app.press("label:查看连接详情")?;
        app.wait_for("label:筛选")?;
        app.press("label:网络概览")?;
        app.wait_for("label:查看 ChatGPT 服务状态")?;
        app.press("label:查看全部节点")?;
        app.wait_for("代理组与节点")?;
        app.wait_for("label:选择 Test group · Example F")?;
        app.press("label:命令面板")?;
        app.press_key("Escape")?;
        app.wait_for("取消预览")?;
        app.press_key("Escape")?;
        app.wait_for("label:系统代理开关")?;
    }
    Ok(())
}

#[component]
fn RouteFixture() -> impl IntoElement {
    let s = running_state();
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let plugin = crate::themes::legacy_sunset();
    s.receive(Event::ThemePreview(Arc::new(plugin)));
    let handle = spawn(async move {
        while let Some((action, ticket)) = actions.recv().await {
            let result = match action {
                Action::SelectProxy(group, node) if group == "Test group" => {
                    if node == "Example C" {
                        Err("模拟内核拒绝".into())
                    } else {
                        let mut routes = s.routes.get_untracked().unwrap();
                        routes.current = node;
                        s.receive(Event::Routes(Some(routes), 1));
                        Ok(())
                    }
                }
                Action::Delay(names) if names == ["Example B"] => {
                    s.receive(Event::Delay(names[0].clone(), 21));
                    s.receive(Event::DelaysDone);
                    Ok(())
                }
                _ => Err("意外的快捷操作".into()),
            };
            s.receive(Event::Completed(ticket.unwrap(), result))
        }
    });
    cleanup(move || handle.cancel());
    crate::window(s)
}

#[test]
fn sunset_route_buttons_select_test_and_recover_from_failed_changes() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<RouteFixture>(),
        nsh_core::platform::Os::Windows,
        1120.,
        740.,
    );
    let a = "label:选择 Test group · Example A";
    let b = "label:选择 Test group · Example B";
    let c = "label:选择 Test group · Example C";
    app.wait_for(a)?;
    let button = app.screen().id(b)?;
    let current = app.screen().id("label:查看全部节点")?;
    assert!(app.screen().accessibility_state(a)?.selected);
    app.press(b)?;
    assert!(app.screen().accessibility_state(b)?.selected);
    assert!(!app.screen().accessibility_state(a)?.selected);
    assert_eq!(app.screen().id(b)?, button, "after selection");
    app.press("label:测速 Test group · Example B")?;
    app.wait_for("21 ms")?;
    assert_eq!(app.screen().id(b)?, button, "after latency");
    assert_eq!(app.screen().id("label:查看全部节点")?, current);
    app.press(c)?;
    app.wait_for("无法切换到「Test group / Example C」。模拟内核拒绝")?;
    assert!(app.screen().accessibility_state(b)?.selected);
    assert!(!app.screen().accessibility_state(c)?.selected);
    assert!(app.shows("21 ms"));
    assert_eq!(app.screen().id(b)?, button);
    assert_eq!(app.screen().id("label:查看全部节点")?, current);
    Ok(())
}

#[test]
fn chart_reveal_clips_without_moving_samples_on_resize() -> Result<(), String> {
    #[component]
    fn ChartFixture() -> impl IntoElement {
        crate::app_window()
            .id("chart")
            .default_size(size(px(400.), px(200.)))
            .open(true)
            .content(probe)
    }
    fn probe() -> impl IntoElement {
        let hit = signal(-1);
        let drawing = nsh_core::element::canvas(Painter::new())
            .size_full()
            .on_press(move |event: &nsh_core::PressEvent| {
                hit.set(event.position.x.0.round() as i32)
            });
        // Press through fixed targets to hit-test the animated clip.
        let target = |name: &'static str| {
            view()
                .absolute()
                .size(px(50.))
                .label(name)
                .pointer_events(PointerEvents::None)
                .on_press(|| ())
        };
        view()
            .size_full()
            .on_press(move || hit.set(-1))
            .child(Entrance::stage(3).chart(drawing))
            .child(target("left").left(px(0.)))
            .child(target("right").right(px(0.)))
            .child(
                label(move || format!("sample {}", hit.get()))
                    .absolute()
                    .bottom(px(0.)),
            )
    }

    for reduced in [false, true] {
        let mut config = fixture_config(
            Root::of::<ChartFixture>(),
            nsh_core::platform::Os::MacOs,
            400.,
            200.,
        );
        config.environment.reduce_motion = reduced;
        config.clock = nsh_core::time::Clock::manual(std::time::SystemTime::UNIX_EPOCH);
        let mut app = Headless::start(config).unwrap();
        app.wait_for("label:left")?;
        app.pause_clock()?;
        app.run_for(Duration::from_millis(150))?;
        for width in [400., 800.] {
            app.set_viewport(size(px(width), px(200.)))?;
            app.press("label:left")?;
            assert!(app.shows("sample 25"));
            app.press("label:right")?;
            let expected = if reduced { width as i32 - 25 } else { -1 };
            assert!(app.shows(&format!("sample {expected}")));
        }
        app.run_for(Duration::from_millis(400))?;
        app.press("label:right")?;
        assert!(app.shows("sample 775"));
    }
    Ok(())
}

#[test]
fn navigation_and_search_stay_interactive_during_transitions() -> Result<(), String> {
    for reduce_motion in [false, true] {
        let mut config = EngineConfig::new(Root::of::<RouteFixture>());
        config.environment.os = nsh_core::platform::Os::MacOs;
        config.environment.idiom = nsh_core::platform::Idiom::Desktop;
        config.environment.window = size(px(1120.), px(740.));
        config.environment.reduce_motion = reduce_motion;
        config.viewport = config.environment.window;
        config.clock = nsh_core::time::Clock::manual(std::time::SystemTime::UNIX_EPOCH);
        let mut app = Headless::start(config).unwrap();
        app.wait_for("label:查看全部节点")?;
        app.pause_clock()?;
        let nav = app.screen().id("label:代理组")?;
        app.press("label:代理组")?;
        app.run_for(Duration::from_millis(32))?;
        app.press("label:网络概览")?;
        app.press("label:代理组")?;
        assert_eq!(app.screen().id("label:代理组")?, nav);
        assert!(app.screen().accessibility_state("label:代理组")?.selected);
        app.press("label:搜索全部节点")?;
        let search = app.screen().id("label:筛选")?;
        app.set_viewport(size(px(980.), px(740.)))?;
        assert_eq!(app.screen().id("label:筛选")?, search);
        app.type_text("label:筛选", "Example B")?;
        app.press("label:命令面板")?;
        app.press_key("Escape")?;
        app.run_for(Duration::from_millis(400))?;
        assert!(!app.screen().matches("label:搜索命令")?);
        assert!(app.screen().matches("label:选择 Test group · Example B")?);
        assert!(!app.screen().matches("label:选择 Test group · Example A")?);
    }
    Ok(())
}
#[component]
fn TrafficSessionFixture() -> impl IntoElement {
    let s = sunset_state();
    let snapshot = move || {
        s.receive(Event::Summary(crate::engine::api::Summary {
            upload_total: 1024,
            download_total: 4096,
            ..Default::default()
        }))
    };
    snapshot();
    for (key, pid) in [
        ("f5", Some(1)),
        ("f6", Some(2)),
        ("f7", None),
        ("f8", Some(3)),
    ] {
        on_key(key, move |_| {
            let mut status = s.status.get_untracked().unwrap();
            status.revision += 1;
            status.pid = pid;
            s.receive(Event::Ready(status));
        });
    }
    on_key("f9", move |_| snapshot());
    crate::window(s)
}

#[test]
fn traffic_cards_only_count_the_current_core_session() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<TrafficSessionFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("本次累计 1.0 KiB")?;
    app.press_key("f5")?;
    app.wait_for("本次累计 4.0 KiB")?;
    app.press_key("f6")?;
    app.wait_for("本次累计 0 B")?;
    assert_eq!(app.screen().count("本次累计 0 B")?, 2);
    app.press_key("f9")?;
    app.wait_for("本次累计 1.0 KiB")?;
    app.press_key("f7")?;
    app.wait_for("本次累计 —")?;
    app.press_key("f8")?;
    app.wait_for("本次累计 0 B")?;
    assert_eq!(app.screen().count("本次累计 0 B")?, 2);
    Ok(())
}

#[component]
fn ServicesFixture() -> impl IntoElement {
    use crate::engine::probe::{Network, Report, Risk, Support, Target};
    let s = sunset_state();
    s.receive(Event::Speed(crate::engine::api::Speed {
        up: 6144,
        down: 1_073_636_966,
    }));
    s.summary.set(crate::engine::api::Summary {
        count: 42,
        upload_total: 3 << 20,
        download_total: 5 << 30,
        ..Default::default()
    });
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let handle = spawn(async move {
        let mut previous = 0;
        let mut cycle = 0;
        while let Some((action, _)) = actions.recv().await {
            let Action::Probe(request) = action else {
                continue;
            };
            if request.id != previous {
                previous = request.id;
                cycle += 1;
                assert!(cycle <= 3, "unexpected dashboard refresh");
            }
            if cycle == 1 && request.targets.contains(&Target::Google) {
                assert_eq!(request.targets, &Target::SERVICES[4..]);
            }
            for t in request.targets {
                let (region, ip, node, support) = match t {
                    Target::Exit => ("JP", "192.0.2.8", "Example A", Support::Available),
                    Target::ChatGpt if cycle > 1 => {
                        ("CA", "192.0.2.16", "Toronto", Support::Reachable)
                    }
                    Target::ChatGpt => ("US", "198.51.100.12", "Seattle", Support::Reachable),
                    Target::Claude => (
                        "JP",
                        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                        "Tokyo · Example · long long long long name",
                        Support::Available,
                    ),
                    Target::Gemini => ("SG", "203.0.113.32", "Singapore", Support::Restricted),
                    Target::Discord => ("SG", "203.0.113.32", "Singapore", Support::Restricted),
                    Target::Bilibili => ("HK", "192.0.2.90", "Hong Kong", Support::Reachable),
                    Target::Google => ("", "", "Example A", Support::Available),
                    Target::GitHub => ("HK", "192.0.2.90", "Unknown", Support::Reachable),
                    Target::Antigravity => ("", "", "Isolated", Support::Reachable),
                    _ => ("", "", "", Support::Timeout),
                };
                let report = Report {
                    support,
                    country: (!region.is_empty()).then(|| region.to_owned()),
                    ip: ip.parse().ok(),
                    node: (!node.is_empty()).then(|| node.to_owned()),
                    region: (t == Target::Exit).then(|| "Tokyo".into()),
                    city: (t == Target::Exit).then(|| "Tokyo".into()),
                    network: (t == Target::Exit).then_some(Network::Business),
                    risk: (t == Target::Exit).then_some(Risk::IpPure(10)),
                    secondary_ipv6: (t == Target::Exit).then(|| "2001:db8::2".parse().unwrap()),
                };
                s.receive(Event::Probe(request.id, t, report));
            }
        }
    });
    cleanup(move || handle.cancel());
    on_key("f5", move |_| {
        let mut status = s.status.get_untracked().unwrap();
        status.revision += 1;
        s.receive(Event::Ready(status));
        s.receive(Event::Summary(Default::default()));
    });
    crate::window(s)
}

#[test]
fn hovering_controls_does_not_add_floating_text() -> Result<(), String> {
    let mut config = EngineConfig::new(Root::of::<ServicesFixture>());
    config.environment.os = nsh_core::platform::Os::MacOs;
    config.environment.idiom = nsh_core::platform::Idiom::Desktop;
    config.environment.window = size(px(1120.), px(740.));
    config.viewport = config.environment.window;
    config.clock = nsh_core::time::Clock::manual(std::time::SystemTime::UNIX_EPOCH);
    let mut app = Headless::start(config).unwrap();
    app.wait_for("🇯🇵 日本 · 东京")?;
    app.wait_for("10% 极度纯净")?;
    app.pause_clock()?;
    app.run_for(Duration::from_secs(1))?;
    let before = app
        .screen()
        .texts()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    for target in [
        "label:查看全部节点",
        "label:查看上传详情",
        "label:查看下载详情",
        "label:查看连接详情",
        "label:查看 ChatGPT 服务状态",
        "label:命令面板",
        "label:重新检测服务",
    ] {
        app.hover(target)?;
        app.run_for(Duration::from_secs(1))?;
        assert_eq!(app.screen().texts(), before, "hovering over {target}");
    }
    Ok(())
}

#[test]
fn sunset_shows_per_service_flags_addresses_and_refreshes_shared_results() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ServicesFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    let tile = "label:查看 ChatGPT 服务状态";
    let refresh = "label:重新检测服务";
    let all = "label:查看全部服务";
    let first = "🇺🇸  198.51.100.12";
    let updated = "🇨🇦  192.0.2.16";
    app.wait_for(tile)?;
    app.wait_for(first)?;
    assert!(!app.shows("Offline") && !app.shows("本地配置"));
    app.wait_for("🇯🇵 日本 · 东京")?;
    app.wait_for("10% 极度纯净")?;
    app.wait_for("🇸🇬  203.0.113.32")?;
    app.wait_for("🇭🇰  192.0.2.90")?;
    for (width, height) in [(892., 600.), (1050., 600.), (1120., 740.), (1586., 992.)] {
        app.set_viewport(size(px(width), px(height)))?;
        let card = app
            .screen()
            .layout("label:查看 Claude 服务状态")?
            .unwrap()
            .bounds;
        let address = app
            .screen()
            .layout("🇯🇵  2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")?
            .unwrap();
        let down = app.screen().layout("label:下载速率")?.unwrap();
        let up = app.screen().layout("label:上传速率")?.unwrap();
        for graph in [&down, &up] {
            assert!(
                !graph.hidden && !graph.clipped && graph.bounds.size.height.0 >= 44.,
                "{width} {graph:?}"
            );
        }
        assert!(up.bounds.origin.x.0 + up.bounds.size.width.0 < down.bounds.origin.x.0);
        for (graph, card, total, speed, unit) in [
            (
                &up,
                "label:查看上传详情",
                "本次累计 3.0 MiB",
                "6.0",
                "KiB/s",
            ),
            (
                &down,
                "label:查看下载详情",
                "本次累计 5.0 GiB",
                "1023.9",
                "MiB/s",
            ),
        ] {
            let bounds = app.screen().layout(card)?.unwrap().bounds;
            let number = app.screen().layout(speed)?.unwrap().bounds;
            let suffix = app.screen().layout(unit)?.unwrap().bounds;
            assert!(number.origin.y < app.screen().layout(total)?.unwrap().bounds.origin.y);
            assert!(number.origin.x + number.size.width <= suffix.origin.x);
            assert!(
                bounds.origin.x.0 + bounds.size.width.0 - suffix.origin.x.0 - suffix.size.width.0
                    <= 30.,
                "{width} {bounds:?} {number:?} {suffix:?}"
            );
            for text in [total, speed, unit] {
                let item = app.screen().layout(text)?.unwrap();
                assert!(
                    !item.clipped
                        && !item.hidden
                        && item.bounds.origin.x >= bounds.origin.x
                        && item.bounds.origin.x + item.bounds.size.width
                            <= bounds.origin.x + bounds.size.width
                        && item.bounds.origin.y + item.bounds.size.height <= graph.bounds.origin.y,
                    "{width} {text} {item:?}"
                );
            }
        }
        assert!(app.shows("42 个连接"));
        assert!((down.bounds.size.width.0 - up.bounds.size.width.0).abs() <= 1.);
        assert!(
            !address.hidden
                && !address.clipped
                && address.bounds.size.width.0 > 0.
                && address.bounds.origin.x.0 + address.bounds.size.width.0
                    <= card.origin.x.0 + card.size.width.0 - 8.,
            "{width} {card:?} {address:?}"
        );
        for label in [
            tile,
            all,
            refresh,
            "GitHub",
            "ChatGPT",
            "Gemini",
            "Claude",
            "label:查看 Claude 服务状态",
            "label:查看全部节点",
            "🇯🇵 日本 · 东京",
            "商业网络 · 192.0.2.8",
            "10% 极度纯净",
            "Example A",
            first,
        ] {
            let item = app.screen().layout(label)?.unwrap();
            assert!(!item.clipped && !item.hidden, "{width} {label} {item:?}");
        }
    }
    app.press(tile)?;
    app.wait_for("role:dialog")?;
    for target in crate::engine::probe::Target::SERVICES {
        assert!(app.screen().matches(target.name())?, "{target:?}");
    }
    app.wait_for("IPPure")?;
    app.wait_for("IPv6   2001:db8::2")?;
    app.wait_for("≈ 192.0.2.8")?;
    app.wait_for("未返回 IP")?;
    app.wait_for("🇺🇸 美国")?;
    app.wait_for("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")?;
    app.press("重新检测全部")?;
    app.wait_for("🇨🇦 加拿大")?;
    app.press_key("Escape")?;
    app.wait_for(updated)?;
    assert!(!app.shows(first));
    app.set_viewport(size(px(892.), px(600.)))?;
    app.press(all)?;
    app.wait_for("role:dialog")?;
    app.press_key("Escape")?;
    app.press(refresh)?;
    app.wait_for(updated)?;
    app.press_key("f5")?;
    app.wait_for(updated)?;
    app.press("label:查看全部节点")?;
    app.wait_for("代理组与节点")?;
    app.press("label:网络概览")?;
    app.wait_for(updated)?;
    Ok(())
}

#[component]
fn ServiceLayoutFixture() -> impl IntoElement {
    use crate::engine::probe::{Report, Risk, Support, Target};
    let s = running_state();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("services.theme.js");
    std::fs::write(
        &file,
        r#"defineTheme({
        apiVersion: 1, id: 'test.services', name: 'Services', version: '1.0.0', author: 'Test',
        cssVars: { theme: { primary: '#ff924e' } },
        dashboard({ui, compact}) {
            return [ui.slot('exit'), ui.when('running', ui.slot('services', {
                items: ['github', 'youtube', 'chatgpt', compact ? 'spotify' : 'claude', 'netflix', 'google'],
                limit: 5,
                columns: compact ? 2 : 4, showIp: !compact, showRegion: compact,
                showIcon: !compact, gap: 10, iconSize: 18, fontSize: 13
            }), ui.spacer())]
        }
    })"#,
    )
    .unwrap();
    let plugin = crate::themes::inspect(&file).unwrap();
    s.themes
        .saved(Arc::new(crate::themes::Store::default().select(&plugin)));
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let handle = spawn(async move {
        use Target::*;
        let mut batch = 0;
        while let Some((action, ticket)) = actions.recv().await {
            let request = match action {
                Action::Probe(request) => request,
                Action::SaveThemes(store) => {
                    s.receive(Event::Themes(store));
                    s.receive(Event::Completed(ticket.unwrap(), Ok(())));
                    continue;
                }
                _ => continue,
            };
            batch += 1;
            match batch {
                1 => assert_eq!(
                    request.targets,
                    [Exit, GitHub, YouTube, ChatGpt, Claude, Netflix]
                ),
                2 => assert_eq!(request.targets, [Spotify]),
                3 => assert_eq!(
                    request.targets,
                    [
                        Gemini,
                        Antigravity,
                        Google,
                        Bilibili,
                        TikTok,
                        Discord,
                        Disney,
                        Prime
                    ]
                ),
                4 => assert_eq!(
                    request.targets,
                    [Exit, Google, GitHub, YouTube, ChatGpt, Spotify]
                ),
                _ => panic!("redundant probes"),
            }
            for t in request.targets {
                let tw = matches!(t, Exit | Spotify);
                let report = Report {
                    support: Support::Reachable,
                    country: Some(if tw { "TW" } else { "JP" }.into()),
                    ip: Some(if tw { "192.0.2.1" } else { "192.0.2.2" }.parse().unwrap()),
                    risk: (t == Exit).then_some(Risk::Estimated(if batch == 4 { 1 } else { 0 })),
                    ..Default::default()
                };
                s.receive(Event::Probe(request.id, t, report));
            }
        }
    });
    cleanup(move || handle.cancel());
    on_key("f5", move |_| s.receive(Event::Summary(Default::default())));
    s.goto(Page::Overview);
    crate::window(s)
}

#[test]
fn service_layout_follows_visible_cards_and_reuses_cached_probes() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ServiceLayoutFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("台湾")?;
    app.wait_for("0% 极度纯净")?;
    app.wait_for("192.0.2.2")?;
    let flag = "label:台湾旗";
    let item = app.screen().layout(flag)?.unwrap();
    assert!(!item.clipped && !item.hidden && item.bounds.size.width.0 > 0.);
    assert!(!app.shows("🇯🇵  192.0.2.2"));
    let bounds = |app: &Headless, name: &str| {
        app.screen()
            .layout(&format!("label:查看 {name} 服务状态"))
            .unwrap()
            .unwrap()
            .bounds
    };
    assert!(!app.shows("label:查看 Google 服务状态"));
    assert!(
        app.screen()
            .layout_nodes()
            .iter()
            .any(|node| node.scroll.is_some())
    );
    let first = bounds(&app, "GitHub");
    let fourth = bounds(&app, "Claude");
    let last = bounds(&app, "Netflix");
    assert_eq!(first.origin.y, fourth.origin.y);
    assert!(fourth.origin.x > first.origin.x && last.origin.y > first.origin.y);
    assert_eq!(first.origin.x, last.origin.x);
    assert!((first.size.width.0 - last.size.width.0).abs() <= 1.);
    app.set_viewport(size(px(892.), px(600.)))?;
    app.press_key("f5")?;
    app.wait_for("台湾")?;
    assert_eq!(app.screen().count(flag)?, 2);
    assert!(!app.shows("192.0.2.2") && !app.shows("Claude"));
    assert!(bounds(&app, "Spotify").origin.y > bounds(&app, "GitHub").origin.y);
    app.press("label:查看全部服务")?;
    app.wait_for("role:dialog")?;
    app.wait_for("TikTok")?;
    app.wait_for("192.0.2.2")?;
    app.wait_for_gone("检测中", Duration::from_secs(2))?;
    app.wait_for(flag)?;
    assert!(!app.shows("🇹🇼 台湾"));
    app.press("排序与展示")?;
    let y = |query| app.screen().layout(query).unwrap().unwrap().bounds.origin.y;
    assert!(
        y("label:上移Netflix") < y("label:上移Google")
            && y("label:上移Google") < y("label:上移Claude")
    );
    app.press("label:移入概览 Google")?;
    app.wait_for("label:移出概览 Google")?;
    app.press("完成")?;
    app.press_key("Escape")?;
    app.wait_for("label:查看 Google 服务状态")?;
    assert!(!app.shows("label:查看 Netflix 服务状态"));
    app.press("label:重新检测服务")?;
    app.wait_for("1% 极度纯净")?;
    Ok(())
}

#[test]
fn sunset_service_order_updates_the_fixed_dashboard_and_survives_reopening() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ThemePagesFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    let first = "label:查看 GitHub 服务状态";
    let last = "label:查看 Claude 服务状态";
    let added = "label:查看 Google 服务状态";
    app.wait_for(first)?;
    app.set_viewport(size(px(892.), px(600.)))?;
    assert!(
        !app.screen()
            .layout_nodes()
            .iter()
            .any(|node| node.scroll.is_some())
    );
    let before = app.screen().layout(first)?.unwrap().bounds;
    app.wheel(first, point(px(0.), px(200.)))?;
    assert_eq!(app.screen().layout(first)?.unwrap().bounds, before);
    app.press("label:查看全部服务")?;
    app.press("排序与展示")?;
    app.wait_for("label:移入概览 Google")?;
    assert!(!app.screen().enabled("label:上移GitHub")?);
    assert!(!app.screen().enabled("恢复默认顺序")?);
    app.press("label:移入概览 Google")?;
    app.wait_for("label:移出概览 Google")?;
    app.press("label:下移Google")?;
    app.wait_for("label:移入概览 Claude")?;
    app.press("完成")?;
    app.wait_for("重新检测全部")?;
    app.press_key("Escape")?;
    app.wait_for(added)?;
    assert!(!app.shows(last));
    let google = app.screen().layout(added)?.unwrap().bounds;
    assert_eq!(google.origin.y, before.origin.y);
    assert!(google.origin.x > before.origin.x);
    app.press(added)?;
    app.press("排序与展示")?;
    let y = |query| app.screen().layout(query).unwrap().unwrap().bounds.origin.y;
    assert!(
        y("label:上移GitHub") < y("label:上移Google")
            && y("label:上移Google") < y("label:上移ChatGPT")
    );
    app.press("label:移出概览 Google")?;
    app.wait_for("label:移入概览 Google")?;
    app.scroll("label:下移ChatGPT", px(250.))?;
    let end = app.screen().layout("label:下移Prime Video")?.unwrap();
    assert!(!end.hidden && !end.clipped && !app.screen().enabled("label:下移Prime Video")?);
    app.press("恢复默认顺序")?;
    app.press("完成")?;
    app.press_key("Escape")?;
    app.wait_for(last)?;
    assert!(!app.shows(added));
    Ok(())
}

#[component]
fn MeshPeersFixture() -> impl IntoElement {
    let s = running_state();
    let mut status = s.status.get_untracked().unwrap();
    Arc::make_mut(&mut status.config).control["mesh"]["tailscale"]["enable"] = json!(true);
    s.receive(Event::Ready(status));
    s.page.set(Page::Settings);
    s.follow_card(Page::Tailscale);
    s.mesh.set(crate::engine::mesh::Status::parse(&json!({
        "state":"running","peers":[{"name":"fixture","id":"device",
            "addrs":["100.64.0.7"],"exitOption":true,"online":false}]
    })));
    crate::window(s)
}

#[test]
fn mesh_unknown_presence_keeps_ping_and_exit_confirmation_available() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<MeshPeersFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        900.,
    );
    app.wait_for("已连接")?;
    app.press("label:状态")?;
    app.wait_for("组网设备（1）")?;
    app.press("组网设备（1）")?;
    app.wait_for("探测延迟")?;
    assert!(app.screen().enabled("探测延迟")?);
    app.press("设为出口")?;
    app.wait_for("切换组网出口")?;
    app.press("label:返回 >> nth=0")?;
    app.wait_for("探测延迟")?;
    app.press("label:返回Tailscale 组网")?;
    app.wait_for("已连接")?;
    app.press("label:退出登录")?;
    app.wait_for("退出 Tailscale 登录")?;
    app.press("label:返回 >> nth=0")?;
    app.press("label:返回应用设置")?;
    app.wait_for("打开主题商店")?;
    Ok(())
}

#[test]
fn automatic_tcp_redirect_requires_linux_and_auto_route() -> Result<(), String> {
    use nsh_core::{Checked, platform::Os};
    #[component]
    fn TunFixture() -> impl IntoElement {
        let s = running_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Tun);
        let task = spawn(async move {
            while let Some((action, ticket)) = actions.recv().await {
                if let Action::Change(Change::Set(patch)) = action {
                    let mut status = s.status.get_untracked().unwrap();
                    let control = &mut Arc::make_mut(&mut status.config).control;
                    crate::config::compile::merge(control, patch, false).unwrap();
                    status.revision += 1;
                    s.receive(Event::Ready(status));
                    if let Some(ticket) = ticket {
                        s.receive(Event::Completed(ticket, Ok(())));
                    }
                }
            }
        });
        cleanup(move || task.cancel());
        crate::window(s)
    }
    let route = "label:自动路由";
    let redirect = "label:自动重定向";
    for os in [Os::MacOs, Os::Windows, Os::Linux] {
        let mut app = fixture_on(Root::of::<TunFixture>(), os, 1120., 900.);
        app.wait_for(route)?;
        if os != Os::Linux {
            assert!(!app.shows(redirect));
            continue;
        }
        app.press(redirect)?;
        assert_eq!(
            app.screen().accessibility_state(redirect)?.checked,
            Some(Checked::True)
        );
        app.press(route)?;
        assert_eq!(
            app.screen().accessibility_state(redirect)?.checked,
            Some(Checked::False)
        );
        assert!(!app.screen().enabled(redirect)?);
        app.press(route)?;
        assert!(app.screen().enabled(redirect)?);
    }
    Ok(())
}

#[test]
fn mesh_enabling_requires_local_confirmation() -> Result<(), String> {
    let mut app = fixture(1120., 900.);
    app.wait_for("停止内核")?;
    app.press("label:内核设置 >> nth=0")?;
    app.wait_for("检查 MITM 配置")?;
    assert!(!app.shows("label:启用 Tailscale"));
    app.press("label:应用设置")?;
    app.wait_for("label:前往Tailscale 组网")?;
    app.press("label:前往Tailscale 组网")?;
    app.wait_for("Tailscale 设置")?;
    for label in [
        "设备名称",
        "临时设备",
        "前置代理",
        "接受子网路由",
        "使用出口节点时允许访问局域网",
        "TCP 端口",
        "UDP 端口",
        "控制服务器",
        "认证密钥",
    ] {
        let node = app.screen().layout(&format!("label:{label}"))?.unwrap();
        assert!(!node.hidden && !node.clipped, "{label}: {node:?}");
    }
    app.press("label:启用 Tailscale")?;
    app.wait_for("role:alertdialog")?;
    app.press("label:返回 >> nth=0")?;
    app.wait_for("label:返回应用设置")?;
    assert!(!app.shows("label:刷新组网状态"));
    Ok(())
}

#[test]
fn https_diagnostic_actions_require_confirmation() -> Result<(), String> {
    let mut app = fixture(1120., 1000.);
    app.wait_for("停止内核")?;
    app.press("label:内核设置 >> nth=0")?;
    app.wait_for("检查 MITM 配置")?;
    for action in ["创建本机 CA", "本机签发自检"] {
        app.scroll("检查 MITM 配置", px(150.))?;
        app.press(action)?;
        app.wait_for("label:返回 >> nth=0")?;
        app.press("label:返回 >> nth=0")?;
    }
    app.wait_for("查看模块状态")?;
    Ok(())
}

#[test]
fn http_test_requires_a_valid_port_and_explicit_consent() -> Result<(), String> {
    let mut app = fixture(1120., 1100.);
    app.wait_for("停止内核")?;
    app.press("label:内核设置 >> nth=0")?;
    app.wait_for("开始回环测试")?;
    assert!(!app.screen().enabled("开始回环测试")?);
    app.type_text("label:本机 HTTP 服务端口", "8081")?;
    app.press("开始回环测试")?;
    app.wait_for("记录本机 HTTP 测试")?;
    app.press("label:返回 >> nth=0")?;
    app.wait_for("开始回环测试")?;
    Ok(())
}

#[test]
fn subscription_toolbar_opens_dialog_and_downloads_clipboard() -> Result<(), String> {
    #[component]
    fn QuickSubscriptionFixture() -> impl IntoElement {
        let s = running_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Profiles);
        let task = spawn(async move {
            let mut attempts = 0;
            while let Some((action, ticket)) = actions.recv().await {
                if let Action::Fetch(kind, item) = action {
                    assert_eq!(kind, Kind::Profile);
                    assert_eq!(item["interval"], 0);
                    assert_eq!(item["useProxy"], false);
                    assert_eq!(item["autoUpdate"], false);
                    let url = string(&item, "url");
                    attempts += 1;
                    let result = if attempts == 1 {
                        assert_eq!(url, "https://first.example/sub");
                        Err("模拟下载失败".into())
                    } else {
                        assert_eq!(
                            url,
                            if attempts == 2 {
                                "https://first.example/sub"
                            } else {
                                "https://clipboard.example/sub"
                            }
                        );
                        Ok(())
                    };
                    s.receive(Event::Completed(ticket.unwrap(), result));
                }
            }
        });
        cleanup(move || task.cancel());
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<QuickSubscriptionFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("label:添加订阅")?;
    assert!(!app.shows("label:订阅地址"));
    app.press("label:添加订阅")?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.press("label:返回")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    app.set_clipboard(Some("invalid".into()));
    app.press("label:粘贴")?;
    app.wait_for("请输入 HTTP 或 HTTPS 地址")?;
    app.set_clipboard(Some("https://first.example/sub".into()));
    app.press("label:粘贴")?;
    app.wait_for("下载配置失败。模拟下载失败")?;
    app.press("label:粘贴")?;
    app.wait_for("已下载并保存配置")?;
    app.press("label:添加订阅")?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.press("label:返回")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    app.set_clipboard(None);
    app.press("label:粘贴")?;
    app.wait_for("剪贴板中没有订阅地址")?;
    app.set_clipboard(Some("  https://clipboard.example/sub  ".into()));
    app.press("label:粘贴")?;
    app.wait_for("已下载并保存配置")?;
    assert!(!app.shows("role:dialog[添加订阅]"));
    Ok(())
}

#[test]
fn inactive_subscription_preview_and_test_stay_separate_from_activation() -> Result<(), String> {
    #[component]
    fn PreviewFixture() -> impl IntoElement {
        let s = sunset_state();
        let mut draft = s.config().unwrap().draft();
        let active = draft.catalog.current().to_owned();
        let other = draft
            .add(
                Kind::Profile,
                json!({"name":"Second","type":"remote","updated":1760000000000_i64,"extra":{"upload": 0, "download": 50 * 1024 * 1024 * 1024_u64, "total": 100 * 1024 * 1024 * 1024_u64,"expire":1800000000_i64}}),
                "rules: ['MATCH,DIRECT']".into(),
            )
            .unwrap();
        s.status
            .update(|v| v.as_mut().unwrap().config = Arc::new(draft.catalog));
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Profiles);
        let handle = spawn(async move {
            while let Some((action, _)) = actions.recv().await {
                assert_eq!(s.config().unwrap().current(), active);
                match action {
                    Action::ProfileNodes(serial, id, names) if names.is_empty() => {
                        let name = if id == other {
                            "Other endpoint"
                        } else {
                            "Live endpoint"
                        };
                        s.receive(Event::ProfileNodes(
                            serial,
                            vec![crate::engine::events::ProfileNode {
                                name: name.into(),
                                kind: "ss".into(),
                                udp: true,
                            }],
                            false,
                        ));
                    }
                    Action::ProfileNodes(serial, id, names) => {
                        assert_eq!(id, other);
                        assert_eq!(names, ["Other endpoint"]);
                        s.receive(Event::ProfileDelay(serial, "Other endpoint".into(), 24));
                        s.receive(Event::ProfileDone(serial, None));
                        s.receive(Event::ProfileDelay(serial - 1, "Other endpoint".into(), 99));
                    }
                    Action::Change(Change::SelectProfile(_)) => {
                        panic!("preview activated a profile")
                    }
                    _ => {}
                }
            }
        });
        cleanup(move || handle.cancel());
        crate::window(s)
    }
    for (w, h) in [(892., 600.), (1337., 740.)] {
        let mut app = fixture_on(
            Root::of::<PreviewFixture>(),
            nsh_core::platform::Os::MacOs,
            w,
            h,
        );
        app.wait_for("Live endpoint")?;
        let title = app.screen().layout("text:订阅管理")?.unwrap().bounds;
        let aggregate = app.screen().layout("label:新建聚合")?.unwrap().bounds;
        let backup = app.screen().layout("label:导入与备份")?.unwrap().bounds;
        let paste = app.screen().layout("label:粘贴")?.unwrap().bounds;
        let add = app.screen().layout("label:添加订阅")?.unwrap().bounds;
        let center_y = |bounds: Bounds<Points>| bounds.origin.y.0 + bounds.size.height.0 / 2.;
        for control in [aggregate, backup, paste] {
            assert!((center_y(title) - center_y(control)).abs() < 2.);
            assert!((control.size.height.0 - add.size.height.0).abs() < 1.);
        }
        assert!((center_y(title) - center_y(add)).abs() < 2.);
        assert!(title.origin.x.0 < aggregate.origin.x.0 && paste.origin.x.0 < add.origin.x.0);
        let count = app.screen().layout("text:共 2 份订阅")?.unwrap().bounds;
        let gap = count.origin.y.0 - add.origin.y.0 - add.size.height.0;
        assert!((0. ..=18.).contains(&gap), "toolbar to count gap: {gap}");
        let target = "label:预览订阅 Second";
        app.wait_for("剩余 50.0 GiB")?;
        let badge = app.screen().layout("text:远程")?.unwrap();
        let card = app.screen().layout(target)?.unwrap().bounds;
        let dates = app
            .screen()
            .layout("label:预览订阅 Second >> id:subscription-dates")?
            .unwrap();
        assert!(!badge.clipped && !dates.clipped);
        assert!(dates.bounds.origin.y.0 > badge.bounds.origin.y.0);
        assert!(
            (card.origin.x.0 + card.size.width.0
                - dates.bounds.origin.x.0
                - dates.bounds.size.width.0
                - 16.)
                .abs()
                < 3.
        );
        app.press("label:更多操作 Second")?;
        app.wait_for("label:重命名")?;
        assert!(app.shows("Live endpoint"));
        app.press("label:更多操作 Second")?;
        let bounds = app.screen().layout(target)?.unwrap().bounds;
        app.press_at(
            target,
            point(bounds.size.width - px(8.), bounds.size.height - px(8.)),
        )?;
        app.wait_for("Other endpoint")?;
        app.wait_for("使用中")?;
        let left = app.screen().layout(target)?.unwrap();
        let right = app.screen().layout("Other endpoint")?.unwrap();
        assert!(
            left.bounds.origin.x.0 + left.bounds.size.width.0 <= right.bounds.origin.x.0
                && !right.clipped
        );
        app.press("label:订阅测速 Other endpoint")?;
        app.wait_for("24 ms")?;
        app.press("全部测速")?;
        app.wait_for("24 ms")?;
        app.press("代理组")?;
        app.wait_for("代理组与节点")?;
        app.press("订阅")?;
        app.wait_for("24 ms")?;
        app.press("label:预览订阅 Offline")?;
        app.wait_for("Live endpoint")?;
        assert!(!app.shows("24 ms"));
        app.press("label:预览订阅 Second")?;
        app.wait_for("Other endpoint")?;
        app.wait_for("24 ms")?;
    }
    Ok(())
}

#[test]
fn proxy_delay_reorders_before_batch_finishes() -> Result<(), String> {
    #[component]
    fn DelayFixture() -> impl IntoElement {
        let s = running_state();
        s.status.update(|v| {
            Arc::make_mut(&mut v.as_mut().unwrap().config).app["proxyDisplayOrder"] = json!("delay")
        });
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        let handle = spawn(async move {
            while let Some((_, ticket)) = actions.recv().await {
                if let Some(ticket) = ticket {
                    s.receive(Event::Completed(ticket, Ok(())));
                }
            }
        });
        cleanup(move || handle.cancel());
        on_key("f6", move |_| {
            s.receive(Event::Delay("Example A".into(), 12))
        });
        on_key("f7", move |_| {
            s.receive(Event::Delay("Example B".into(), 8))
        });
        on_key("f8", move |_| s.receive(Event::DelaysDone));
        s.goto(Page::Proxies);
        crate::window(s)
    }
    let mut app = fixture_on(
        Root::of::<DelayFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    let a = "label:测速 Test group · Example A";
    let b = "label:测速 Test group · Example B";
    app.wait_for(a)?;
    let first = app.screen().layout(b)?.unwrap().bounds.origin.x;
    app.press("label:组测速 Test group")?;
    app.wait_for("label:测速中")?;
    assert!(app.screen().enabled("label:组测速 Test group")?);
    assert!(app.screen().enabled(b)?);
    app.press_key("f6")?;
    app.wait_for("12")?;
    assert_eq!(app.screen().layout(a)?.unwrap().bounds.origin.x, first);
    assert!(app.screen().matches("label:测速中")?);
    app.press_key("f7")?;
    app.wait_for("8")?;
    assert_eq!(app.screen().layout(b)?.unwrap().bounds.origin.x, first);
    assert!(app.screen().matches("label:测速中")?);
    app.press_key("f8")?;
    app.wait_for_gone("label:测速中", Duration::from_secs(1))?;
    let before = app.screen().layout(a)?.unwrap().bounds.origin;
    app.press(a)?;
    app.wait_for("label:测速中")?;
    assert_eq!(app.screen().layout(a)?.unwrap().bounds.origin, before);
    assert!(app.shows("8"));
    Ok(())
}

#[test]
fn settings_page_respects_theme_order_and_link_back_stack() -> Result<(), String> {
    #[component]
    fn SettingsLinksFixture() -> impl IntoElement {
        let s = sunset_state();
        let mut theme = s.themes.current(Clone::clone);
        theme.settings_page =
            Some(serde_json::from_value(json!(["dns", "custom:more", "appearance"])).unwrap());
        theme.validate().unwrap();
        s.themes
            .saved(Arc::new(crate::themes::Store::default().select(&theme)));
        s.goto(Page::Settings);
        crate::window(s)
    }
    let mut app = fixture_on(
        Root::of::<SettingsLinksFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:前往更多")?;
    let y = |name| app.screen().layout(name).unwrap().unwrap().bounds.origin.y;
    assert!(y("label:前往DNS") < y("label:前往更多") && y("label:前往更多") < y("外观"));
    assert!(!app.shows("打开主题商店") && !app.shows("登录时启动") && !app.shows("数据与备份"));
    app.press("label:前往更多")?;
    app.press("label:前往Tailscale 组网")?;
    app.wait_for("Tailscale 设置")?;
    app.press("label:返回更多")?;
    app.press("label:返回应用设置")?;
    app.wait_for("label:前往DNS")?;
    Ok(())
}

#[test]
fn mesh_missing_proxy_is_visible_on_more_and_settings() -> Result<(), String> {
    #[component]
    fn MissingProxyFixture() -> impl IntoElement {
        let s = sunset_state();
        let mut status = s.status.get_untracked().unwrap();
        let c = Arc::make_mut(&mut status.config);
        c.control["mesh"]["tailscale"]["enable"] = json!(true);
        crate::config::mesh::Field::Proxy.save(c, "Paris").unwrap();
        status.mesh_dialer_missing = true;
        s.receive(Event::Ready(status));
        crate::window(s)
    }
    let mut app = fixture_on(
        Root::of::<MissingProxyFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.press("label:更多")?;
    app.wait_for("暂用直连")?;
    app.press("label:前往Tailscale 组网")?;
    app.wait_for("Paris（已失效，暂用直连）")?;
    Ok(())
}

#[test]
fn mesh_can_edit_device_credentials_and_filter_profile_targets() -> Result<(), String> {
    #[component]
    fn MeshFormsFixture() -> impl IntoElement {
        let s = sunset_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Tailscale);
        let task = spawn(async move {
            while let Some((action, ticket)) = actions.recv().await {
                let mut status = s.status.get_untracked().unwrap();
                match action {
                    Action::MeshTargets => {
                        let targets = crate::config::mesh::targets(&json!({
                            "proxy-groups":[{"name":"Paris","type":"select"}],
                            "proxies":[{"name":"Tokyo","type":"ss"}]
                        }));
                        s.receive(Event::MeshTargets(status.revision, targets.into()));
                    }
                    Action::Change(Change::Tailscale(rev, field, value)) => {
                        assert_eq!(rev, status.revision);
                        field
                            .save(Arc::make_mut(&mut status.config), &value)
                            .unwrap();
                        status.revision += 1;
                        s.receive(Event::Ready(status));
                        s.receive(Event::Completed(ticket.unwrap(), Ok(())));
                    }
                    _ => {}
                }
            }
        });
        cleanup(move || task.cancel());
        crate::window(s)
    }
    let mut app = fixture_on(
        Root::of::<MeshFormsFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        900.,
    );
    app.wait_for("Tailscale 设置")?;
    for (field, value, expected) in [
        ("设备名称", "work-laptop", "work-laptop"),
        ("TCP 端口", "8080,443,8080", "443, 8080"),
        ("UDP 端口", "5353", "5353"),
        (
            "控制服务器",
            "https://local.invalid",
            "https://local.invalid",
        ),
        ("认证密钥", "test-key", "••••••••"),
    ] {
        app.press(&format!("label:{field}"))?;
        app.wait_for("label:保存")?;
        app.type_text(&format!("label:{field}"), value)?;
        app.press("label:保存")?;
        app.wait_for(&format!("text:{expected}"))?;
    }
    assert!(!app.shows("test-key"));
    app.press("label:认证密钥")?;
    app.press("label:清除密钥")?;
    app.wait_for("使用浏览器登录")?;
    app.press("label:前置代理")?;
    app.wait_for("Paris")?;
    app.type_text("label:搜索前置代理", "tok")?;
    app.wait_for("Tokyo")?;
    assert!(!app.shows("Paris"));
    app.press("label:选择前置代理 Tokyo")?;
    app.press("label:保存")?;
    app.wait_for_gone("label:搜索前置代理", Duration::from_secs(2))?;
    app.wait_for("Tokyo")?;
    Ok(())
}

#[component]
fn RuleEditsFixture() -> impl IntoElement {
    use crate::config::rule_edits::Book;
    let s = running_state();
    let mut status = s.status.get_untracked().unwrap();
    let c = Arc::make_mut(&mut status.config);
    let mut d = c.draft();
    let other = d
        .add(Kind::Profile, json!({"name":"Travel"}), "rules: []".into())
        .unwrap();
    let custom = d
        .add(
            Kind::Override,
            json!({"name":"Custom","ext":"yaml"}),
            "dns: {}".into(),
        )
        .unwrap();
    *c = d.catalog;
    s.receive(Event::Ready(status));
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    s.goto(Page::Overrides);
    let task = spawn(async move {
        while let Some((action, ticket)) = actions.recv().await {
            match action {
                Action::Change(Change::OverrideScope { id, profile, scope }) => {
                    let mut status = s.status.get_untracked().unwrap();
                    let mut draft = status.config.draft();
                    draft.override_scope(&id, &profile, scope).unwrap();
                    status.config = Arc::new(draft.catalog);
                    status.revision += 1;
                    s.receive(Event::Ready(status));
                    if let Some(ticket) = ticket {
                        s.receive(Event::Completed(ticket, Ok(())));
                    }
                }
                Action::RuleOverrides { profile, global } => {
                    let c = s.config().unwrap();
                    let name = string(c.item(Kind::Profile, &profile).unwrap(), "name").to_owned();
                    s.receive(Event::RuleOverrides(
                        Arc::new(Book {
                            profile,
                            name,
                            revision: 1,
                            global: "{}".into(),
                            local: "{}".into(),
                            binding: String::new(),
                            override_sources: Default::default(),
                            other_overrides: vec![],
                            base: vec!["DOMAIN,base.example,DIRECT".into(), "MATCH,DIRECT".into()],
                            nodes: vec!["Example node".into()],
                            groups: vec!["Video".into()],
                            sub_rules: vec!["network".into()],
                            preview_error: None,
                        }),
                        global,
                    ));
                }
                Action::Change(Change::RuleOverrides {
                    profile,
                    global,
                    local,
                    binding,
                    ..
                }) => {
                    assert_eq!(profile, other);
                    assert_eq!(binding.as_deref(), Some(custom.as_str()));
                    assert_eq!(
                        crate::config::parse(&global.unwrap()).unwrap()["prepend"][0],
                        "DOMAIN-SUFFIX,alpha.test,Video"
                    );
                    let edits = crate::config::parse(&local.unwrap()).unwrap();
                    assert_eq!(edits["append"][0], "1,DOMAIN-SUFFIX,beta.test,Video");
                    assert_eq!(edits["delete"], json!(["DOMAIN,base.example,DIRECT"]));
                    s.receive(Event::Completed(ticket.unwrap(), Ok(())));
                }
                Action::Change(Change::SelectProfile(_)) => {
                    panic!("editing must not switch profiles")
                }
                _ => {}
            }
        }
    });
    cleanup(move || task.cancel());
    crate::window(s)
}

#[test]
fn override_application_and_global_switch_share_one_scope() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<RuleEditsFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:应用")?;
    app.press("label:应用")?;
    app.wait_for("label:已应用")?;
    app.press("role:switch[全局]")?;
    app.wait_for("label:已应用")?;
    assert!(!app.screen().enabled("label:已应用")?);
    app.press("role:switch[全局]")?;
    app.wait_for("label:已应用")?;
    assert!(app.screen().enabled("label:已应用")?);
    app.press("label:已应用")?;
    app.wait_for("label:应用")?;
    Ok(())
}

#[test]
fn rule_edits_manage_another_profile_and_both_scopes() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<RuleEditsFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:管理订阅")?;
    app.press("label:管理订阅")?;
    app.wait_for("text:Travel")?;
    app.press("text:Travel")?;
    app.wait_for("label:应用")?;
    assert!(!app.shows("text:订阅规则保存位置"));
    assert!(!app.shows("label:当前运行配置"));
    assert!(!app.shows("text:覆写应用到所选订阅，开启全局时应用到所有订阅。"));
    app.press("label:更多操作 Custom")?;
    app.wait_for("label:绑定订阅规则")?;
    app.press("label:全局规则")?;
    app.wait_for("role:dialog[规则覆写]")?;
    app.wait_for("text:base.example")?;
    for label in [
        "规则类型",
        "代理目标",
        "添加后置规则",
        "保存",
        "搜索规则",
        "删除规则 2",
    ] {
        let item = app.screen().layout(&format!("label:{label}"))?.unwrap();
        assert!(!item.hidden && !item.clipped, "{item:?}");
    }
    app.press("label:规则类型")?;
    app.wait_for("label:搜索规则类型")?;
    app.type_text("label:搜索规则类型", "SUFFIX")?;
    app.press("text:DOMAIN-SUFFIX")?;
    app.type_text("label:匹配内容", "alpha.test")?;
    app.press("label:代理目标")?;
    app.wait_for("text:TAILSCALE")?;
    app.press("text:TAILSCALE")?;
    app.press("label:代理目标")?;
    app.press("text:节点")?;
    app.press("label:代理节点")?;
    app.press("text:Example node")?;
    app.press("label:代理目标")?;
    app.type_text("label:搜索代理目标", "代理组")?;
    app.press_key("enter")?;
    app.wait_for("role:dialog[规则覆写] >> label:代理组")?;
    app.press("role:dialog[规则覆写] >> label:代理组")?;
    app.wait_for("text:Video")?;
    app.press("text:Video")?;
    app.press("label:添加前置规则")?;
    app.wait_for("text:alpha.test")?;
    app.press("label:YAML")?;
    app.wait_for("label:规则覆写 YAML")?;
    app.press("label:图形编辑")?;
    app.wait_for("text:alpha.test")?;
    app.press("role:dialog[规则覆写] >> label:订阅规则")?;
    app.wait_for("role:dialog[规则覆写] >> text:全局")?;
    app.type_text("label:匹配内容", "beta.test")?;
    app.press("label:添加后置规则")?;
    app.wait_for("text:beta.test")?;
    app.press("label:上移规则 4")?;
    app.wait_for("label:下移规则 3")?;
    app.type_text("label:搜索规则", "base.example")?;
    app.press("label:删除规则 2")?;
    app.wait_for("label:撤销删除规则 2")?;
    app.press("label:撤销删除规则 2")?;
    app.wait_for("label:删除规则 2")?;
    app.press("label:删除规则 2")?;
    app.press("label:绑定覆写")?;
    app.press("role:dialog[规则覆写] >> text:Custom")?;
    app.wait_for("规则绑定已修改")?;
    app.press("label:保存")?;
    app.wait_for_gone("role:dialog[规则覆写]", Duration::from_secs(2))?;
    Ok(())
}

#[test]
fn rule_edits_preserve_yaml_and_validate_from_overrides_and_rules() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<RuleEditsFixture>(),
        nsh_core::platform::Os::Windows,
        1120.,
        760.,
    );
    app.press("label:订阅管理")?;
    app.wait_for("label:添加订阅")?;
    assert!(!app.shows("label:运行配置"));
    app.press("label:更多操作 Offline")?;
    for label in ["内核解析", "导出分享链接", "导出展开的 YAML", "规则覆写"] {
        assert!(!app.shows(&format!("label:{label}")));
    }
    app.press("覆写")?;
    app.press("label:订阅规则")?;
    app.wait_for("role:dialog[规则覆写]")?;
    app.press("label:YAML")?;
    let input = "label:规则覆写 YAML";
    app.clear(input)?;
    app.type_text(input, "rule-overrides:\n  prepend: [2]")?;
    app.press("label:图形编辑")?;
    app.wait_for("订阅规则：prepend 应为规则字符串列表")?;
    app.press("label:保存")?;
    app.wait_for("订阅规则：prepend 应为规则字符串列表")?;
    assert_eq!(
        app.screen().input_field_text(input)?,
        Some("rule-overrides:\n  prepend: [2]")
    );
    let yaml = "# sample\nrule-overrides:\n  prepend: ['DOMAIN,manual.test,DIRECT']\ntun:\n  route-exclude-address: [192.168.1.0/24]";
    app.clear(input)?;
    app.type_text(input, yaml)?;
    app.press("role:dialog[规则覆写] >> label:全局规则")?;
    assert_eq!(app.screen().input_field_text(input)?, Some("{}"));
    app.press("role:dialog[规则覆写] >> label:订阅规则")?;
    app.press("label:图形编辑")?;
    app.wait_for("text:manual.test")?;
    app.press("label:YAML")?;
    assert_eq!(app.screen().input_field_text(input)?, Some(yaml));
    app.press("label:返回")?;
    app.press("label:路由规则")?;
    app.press("label:编辑规则覆写")?;
    app.wait_for("role:dialog[规则覆写]")?;
    app.wait_for("text:base.example")?;
    assert!(!app.shows("manual.test"));
    app.press("label:规则类型")?;
    app.type_text("label:搜索规则类型", "IP-CIDR6")?;
    app.press("text:IP-CIDR6")?;
    app.type_text("label:匹配内容", "2001:db8::/32")?;
    app.press("label:no-resolve")?;
    app.press("label:src")?;
    app.press("label:添加前置规则")?;
    app.press("label:规则类型")?;
    app.type_text("label:搜索规则类型", "MATCH")?;
    app.press("text:MATCH")?;
    app.press("label:添加后置规则")?;
    app.press("label:YAML")?;
    let text = app.screen().input_field_text(input)?.unwrap().to_owned();
    let source = crate::config::parse(&text).map_err(|e| e.to_string())?;
    let rules = &source["rule-overrides"];
    assert_eq!(
        rules["prepend"][0],
        "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve,src"
    );
    assert_eq!(rules["append"][0], "MATCH,DIRECT");
    Ok(())
}
