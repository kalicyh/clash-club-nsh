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
        login_item: false,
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
fn login_controls_are_available_in_settings() -> Result<(), String> {
    for os in [
        nsh_core::platform::Os::MacOs,
        nsh_core::platform::Os::Linux,
        nsh_core::platform::Os::Windows,
    ] {
        let mut app = fixture_on(Root::of::<RunningFixture>(), os, 1120., 740.);
        app.wait_for("停止内核")?;
        app.press("label:应用设置")?;
        for title in [
            "登录时启动",
            "自启动时隐藏主窗口",
            "自启动时开启系统代理",
            "自启动时开启虚拟网卡",
        ] {
            app.wait_for(&format!("label:{title}"))?;
        }
        // Sub-options stay disabled while LaunchAtLogin is off.
        assert!(!app.screen().enabled("label:自启动时隐藏主窗口")?);
        assert!(!app.screen().enabled("label:自启动时开启系统代理")?);
        assert!(!app.screen().enabled("label:自启动时开启虚拟网卡")?);
        if os == nsh_core::platform::Os::Windows {
            app.wait_for("Windows 登录自启为普通权限，暂不支持免 UAC 自动开启虚拟网卡")?;
        }
    }
    Ok(())
}

#[test]
fn app_updates_are_available_in_settings() -> Result<(), String> {
    let mut app = fixture(1120., 900.);
    app.wait_for("停止内核")?;
    app.press("label:应用设置")?;
    app.wait_for("软件更新")?;
    app.wait_for("检查更新")?;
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
        if app
            .screen()
            .layout("label:前往MITM")?
            .is_some_and(|n| n.clipped)
        {
            app.scroll("label:前往内核设置", px(160.))?;
        }
        app.press("label:前往MITM")?;
        app.wait_for("MITM 设置")?;
        app.press("label:返回更多")?;
        app.wait_for("example.org")?;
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
        assert!(!app.shows("label:前往MITM"));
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
    app.wait_for("重试")?;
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
    assert!(app.screen().press_target("就绪")?.is_none());
    assert!(app.screen().press_target("label:重启内核")?.is_some());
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
                notes: "## 更新说明\n- [下载安装包](https://github.com/kalicyh/clash-club-nsh/releases/tag/v9.0.0)（`demo-cmd`）\n- fix: demo update note".into(),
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
    app.wait_for("发现新版本 v9.0.0")?;
    app.wait_for(&format!("{} → v9.0.0  ·  512 B", crate::DISPLAY_VERSION))?;
    app.wait_for("更新说明")?;
    app.wait_for("下载安装包")?;
    app.wait_for("下载安装包（ demo-cmd ）")?;
    app.wait_for("text:fix: demo update note")?;
    assert!(!app.shows("https://github.com/kalicyh/clash-club-nsh/releases/tag/v9.0.0"));
    app.press("稍后提醒")?;
    app.press("模拟无包平台更新")?;
    app.wait_for("前往 GitHub 发布页")?;
    app.wait_for("text:feat: antigravity probe")?;
    app.press("label:关闭弹窗")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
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
        app.wait_for("role:alertdialog >> label:安装并重启")?;
        DesktopCommand::Restart
    };
    app.press("取消")?;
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
fn purity_checks_cache_filter_and_keep_unmeasured_cards_clean() -> Result<(), String> {
    #[component]
    fn PurityFixture() -> impl IntoElement {
        use crate::engine::probe::{
            Report, Risk,
            purity::{Measurement, Update},
        };
        let s = running_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        let handle = spawn(async move {
            let mut cached = std::collections::HashSet::<String>::new();
            while let Some((action, _)) = actions.recv().await {
                match action {
                    Action::SelectProxy(..) => panic!("检测不应切换节点"),
                    Action::ClearPurityCache => {
                        cached.clear();
                        s.receive(Event::Purity(Update::Reset));
                    }
                    Action::Purity {
                        mut names, force, ..
                    } => {
                        if !force {
                            names.retain(|name| !cached.contains(name));
                            if names.is_empty() {
                                s.receive(Event::Notice(
                                    "全部节点已有近期结果，可点击分数重新检测".into(),
                                ));
                                continue;
                            }
                        }
                        s.receive(Event::Purity(Update::Started(names.clone())));
                        for name in names {
                            let risk = if name == "Example A" { 4 } else { 75 };
                            let exit = Report {
                                risk: Some(Risk::IpPure(risk)),
                                ..Report::default()
                            };
                            let measured = Measurement::from_report(exit);
                            cached.insert(name.clone());
                            s.receive(Event::Purity(Update::Measured(
                                name,
                                Ok(Box::new(measured)),
                            )));
                        }
                        s.receive(Event::Purity(Update::Done));
                    }
                    _ => {}
                }
            }
        });
        cleanup(move || handle.cancel());
        s.goto(Page::Proxies);
        crate::window(s)
    }
    let mut app = fixture_on(
        Root::of::<PurityFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    let badge_a = "label:纯净度 Test group · Example A";
    app.wait_for("label:选择 Test group · Example A")?;
    // Progressive disclosure: unmeasured cards do not show a permanent purity button.
    assert!(!app.shows(badge_a));
    app.press("label:节点纯净度")?;
    app.press("label:检测全部 3 个节点")?;
    app.wait_for(badge_a)?;
    app.wait_for("96")?;
    app.wait_for("25")?;
    app.press(badge_a)?;
    app.wait_for("纯净度 96 / 100   ·   风险 4% 极度纯净")?;
    app.press_key("Escape")?;
    app.press("label:节点纯净度")?;
    app.press("label:检测全部 3 个节点")?;
    app.wait_for("全部节点已有近期结果，可点击分数重新检测")?;
    app.press("label:节点显示设置")?;
    app.press("仅显示纯净节点（≥ 76）")?;
    app.press_key("Escape")?;
    app.wait_for("取消纯净度筛选")?;
    app.wait_for(badge_a)?;
    app.wait_for_gone("label:选择 Test group · Example B", Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn proxy_grid_uses_available_width() -> Result<(), String> {
    #[component]
    fn GridFixture() -> impl IntoElement {
        let s = running_state();
        s.status.update(|v| {
            let app = &mut Arc::make_mut(&mut v.as_mut().unwrap().config).app;
            app["proxyDisplayOrder"] = json!("default");
            app["hideUnavailableProxies"] = json!(false);
        });
        crate::window(s)
    }

    for (w, h, cols) in [
        (892., 600., 2),
        (1120., 740., 3),
        (1360., 820., 4),
        (1600., 950., 5),
    ] {
        let mut app = fixture_on(
            Root::of::<GridFixture>(),
            nsh_core::platform::Os::MacOs,
            w,
            h,
        );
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
    app.wait_for("78")?;
    app.wait_for("43")?;
    app.wait_for("测试")?;
    assert!(!app.shows("超时"));
    assert!(
        app.screen()
            .layout("label:选择 Test group · Example B")?
            .unwrap()
            .bounds
            .origin
            .x
            < app
                .screen()
                .layout("label:选择 Test group · Example A")?
                .unwrap()
                .bounds
                .origin
                .x
    );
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
    assert!(
        app.screen()
            .accessibility_state("label:隐藏不可用节点")?
            .selected
    );
    assert!(app.screen().accessibility_state("label:延迟")?.selected);
    assert!(!app.screen().accessibility_state("label:默认")?.selected);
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
fn main_window_error_persists_until_dismissed_and_supports_copy() -> Result<(), String> {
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
    // Errors stay visible beyond 5 seconds so users never miss diagnostics.
    app.run_for(Duration::from_secs(3))?;
    assert!(app.shows("后台服务没有启动"));
    let copy = app
        .screen()
        .layout("label:复制错误信息")?
        .expect("copy error button should be rendered");
    assert!(!copy.clipped && !copy.hidden, "{copy:?}");
    app.press("label:关闭")?;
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
        app.wait_for("关闭全部 5000 条连接")?;
        app.press("取消")?;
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
    app.wait_for("显示 2 / 共 5000 条")?;
    app.wait_for("label:关闭全部 5000 条")?;
    for name in ["label:筛选 · Browser", "site-2.invalid:443"] {
        assert!(!app.screen().layout(name)?.unwrap().clipped, "{name}");
    }
    app.type_text("label:筛选", "site-1.")?;
    app.wait_for("显示 1 / 共 5000 条")?;
    app.wait_for("site-1.invalid:443")?;
    assert!(!app.screen().layout("label:关闭连接")?.unwrap().clipped);
    app.press("清除")?;
    app.wait_for("显示 2 / 共 5000 条")?;
    app.press("label:进程")?;
    app.wait_for("5000 条连接")?;
    app.press("label:筛选 · Browser Helper")?;
    app.wait_for("显示 1 / 共 5000 条")?;
    app.wait_for("site-2.invalid:443")?;
    app.press("label:筛选 · 未知进程")?;
    app.wait_for("site-0.invalid:443")?;
    app.press("label:筛选 · 全部连接")?;
    app.wait_for("5000 条连接")?;
    Ok(())
}

#[component]
fn RuleTargetsFixture() -> impl IntoElement {
    let s = running_state();
    let initial_rules: Vec<Rule> = vec![
        serde_json::from_value(
            json!({"type":"Domain","index":10,"payload":"ads.invalid","proxy":"REJECT"}),
        )
        .unwrap(),
        serde_json::from_value(
            json!({"type":"DomainSuffix","index":11,"payload":"cn.invalid","proxy":"DIRECT"}),
        )
        .unwrap(),
        serde_json::from_value(
            json!({"type":"Domain","index":12,"payload":"app.invalid","proxy":"Proxy","extra":{"disabled":true}}),
        )
        .unwrap(),
        serde_json::from_value(json!({"type":"GeoIP","payload":"CN","proxy":"DIRECT"})).unwrap(),
        serde_json::from_value(
            json!({"type":"Match","index":14,"payload":"fallback.invalid","proxy":"Proxy"}),
        )
        .unwrap(),
    ];
    let store = stored(initial_rules);
    effect(move || {
        if s.page.get() == Page::Rules {
            let snapshot = store.with(|v| Arc::new(v.clone()));
            s.receive(Event::Rules(snapshot));
        }
    });
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let task = spawn(async move {
        while let Some((action, ticket)) = actions.recv().await {
            if let Action::ToggleRule(idx, disabled) = action {
                let updated = store.with(|rules| {
                    if let Some(rule) = rules
                        .iter_mut()
                        .enumerate()
                        .find(|(pos, r)| r.index.unwrap_or(*pos) == idx)
                        .map(|(_, r)| r)
                    {
                        rule.disabled = disabled;
                        rule.extra = None;
                    }
                    Arc::new(rules.clone())
                });
                s.receive(Event::Rules(updated));
                if let Some(id) = ticket {
                    s.receive(Event::Completed(id, Ok(())));
                }
            }
        }
    });
    cleanup(move || task.cancel());
    crate::window(s)
}

#[test]
fn rule_targets_filter_search_toggle_and_fit_narrow_window() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<RuleTargetsFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("停止内核")?;
    app.press("label:路由规则")?;
    app.wait_for("共 5 条规则，开关仅在本次运行生效。")?;
    for name in [
        "label:筛选 · 全部规则",
        "label:筛选 · DIRECT",
        "label:筛选 · Proxy",
        "label:筛选 · REJECT",
        "目标",
        "ads.invalid",
        "已关闭",
    ] {
        assert!(!app.screen().layout(name)?.unwrap().clipped, "{name}");
    }
    assert!(app.shows("目标"));

    app.press("label:筛选 · Proxy")?;
    app.wait_for("目标「Proxy」· 2 / 共 5 条规则，开关仅在本次运行生效。")?;
    assert!(!app.shows("目标"));
    assert!(app.shows("app.invalid") && app.shows("fallback.invalid"));
    assert!(!app.shows("ads.invalid") && !app.shows("cn.invalid"));
    assert!(app.shows("3"));
    for name in [
        "label:筛选 · Proxy",
        "app.invalid",
        "fallback.invalid",
        "已关闭",
        "已开启",
    ] {
        assert!(!app.screen().layout(name)?.unwrap().clipped, "{name}");
    }

    app.type_text("label:筛选", "app.")?;
    app.wait_for("目标「Proxy」· 匹配 1 / 本目标 2 条（共 5 条），开关仅在本次运行生效。")?;
    assert!(app.shows("app.invalid") && !app.shows("fallback.invalid"));
    app.press("role:switch[规则状态]")?;
    app.wait_for("已开启")?;
    assert!(app.shows("目标「Proxy」· 匹配 1 / 本目标 2 条（共 5 条），开关仅在本次运行生效。"));

    app.type_text("label:筛选", "zzz")?;
    app.wait_for("没有匹配的规则")?;
    app.wait_for("在目标「Proxy」中未找到「app.zzz」")?;
    app.wait_for("查看全部规则")?;
    app.press("清除搜索")?;
    app.wait_for("目标「Proxy」· 2 / 共 5 条规则，开关仅在本次运行生效。")?;
    assert!(app.shows("app.invalid") && app.shows("fallback.invalid"));

    app.press("label:筛选 · DIRECT")?;
    app.wait_for("目标「DIRECT」· 2 / 共 5 条规则，开关仅在本次运行生效。")?;
    app.type_text("label:筛选", "GeoIP")?;
    app.wait_for("目标「DIRECT」· 匹配 1 / 本目标 2 条（共 5 条），开关仅在本次运行生效。")?;
    assert!(app.shows("4"));
    app.press("role:switch[规则状态]")?;
    app.wait_for("已关闭")?;

    app.press("清除")?;
    app.press("label:筛选 · 全部规则")?;
    app.wait_for("共 5 条规则，开关仅在本次运行生效。")?;
    assert!(app.shows("目标"));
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
    app.wait_for("显示 1 / 共 5000 条")?;
    app.wait_for("site-1782.invalid:443")?;
    app.press("清除")?;
    app.wait_for("5000 条连接")?;
    app.press("label:路由规则")?;
    app.wait_for("offline.invalid")?;
    app.wait_for("已关闭")?;
    app.press("规则集工具")?;
    app.wait_for("将 MRS 导出为文本")?;
    app.press("关闭")?;
    app.press("外部资源")?;
    app.wait_for("LocalProvider")?;
    app.wait_for("更新")?;
    app.type_text("label:筛选", "LocalProvider")?;
    app.press("管理")?;
    app.wait_for("载入本地文件")?;
    app.press("恢复上一份")?;
    app.wait_for("恢复集合内容")?;
    app.press("取消")?;
    app.press("清除")?;
    app.press("管理订阅")?;
    app.wait_for("新建聚合")?;
    app.press("日志")?;
    app.wait_for("Offline log entry")?;
    app.press("清空列表")?;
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
    app.wait_for("显示 1 / 共 5000 条")?;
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
    app.wait_for("显示 1 / 共 5000 条")?;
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
    app.press("清空列表")?;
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
    app.press("取消")?;
    app.press_key("mod+n")?;
    app.type_text("label:名称", "Second")?;
    app.press_key("mod+s")?;
    app.wait_for("请输入 HTTP 或 HTTPS 地址")?;
    app.press_key("f8")?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.wait_for("请输入 HTTP 或 HTTPS 地址")?;
    assert_eq!(app.screen().input_field_text("label:名称")?, Some("Second"));
    app.press("关闭弹窗")?;
    app.press("日志")?;
    app.wait_for("Offline log entry")?;
    app.press("清空列表")?;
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
        app.wait_for("label:查看 Gemini 服务状态")?;
        assert!(app.shows("运行中") && app.shows("Example A"));
        assert!(app.screen().press_target("Example A")?.is_none());
        assert!(app.screen().press_target("运行中")?.is_none());
        assert!(app.screen().press_target("label:重启内核")?.is_some());
        app.press("label:重启内核")?;
        app.wait_for("重启期间会中断当前所有网络连接，约数秒后自动恢复。")?;
        app.press("取消")?;
        app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
        assert!(app.shows("服务状态") && !app.screen().enabled("label:重新检测服务")?);
        assert!(!app.shows("Offline") && !app.shows("本地配置"));
        assert!(!app.shows("label:选择 Test group · Example D"));
        for (w, h) in [(892., 600.), (1050., 600.), (1120., 740.), (1586., 992.)] {
            app.set_viewport(size(px(w), px(h)))?;
            app.wait_for("label:查看 Gemini 服务状态")?;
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
            let node = visible("label:查看 Gemini 服务状态")?;
            let delay = visible("label:查看 Claude 服务状态")?;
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
                Action::Delay {
                    serial,
                    names,
                    group,
                } if names == ["Example B"] && group.as_deref() == Some("Test group") => {
                    s.receive(Event::Delay(serial, names[0].clone(), 21));
                    s.receive(Event::DelaysDone(serial));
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
    app.wait_for("内核未运行")?;
    app.wait_for("label:启动内核")?;
    app.press_key("f8")?;
    app.wait_for("本次累计 0 B")?;
    assert_eq!(app.screen().count("本次累计 0 B")?, 2);
    Ok(())
}

#[component]
fn ServicesFixture() -> impl IntoElement {
    use crate::engine::probe::{Network, Report, Risk, ServiceId, Support, Target};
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
            if cycle == 1
                && request
                    .targets
                    .contains(&ServiceId::Builtin(Target::Google))
            {
                let expected: Vec<_> = Target::SERVICES[4..]
                    .iter()
                    .copied()
                    .map(ServiceId::Builtin)
                    .collect();
                assert_eq!(request.targets, expected);
            }
            for t in request.targets {
                let (region, ip, node, support) = match t.as_builtin() {
                    Some(Target::Exit) => ("JP", "192.0.2.8", "Example A", Support::Available),
                    Some(Target::ChatGpt) if cycle > 1 => {
                        ("CA", "192.0.2.16", "Toronto", Support::Reachable)
                    }
                    Some(Target::ChatGpt) => ("US", "198.51.100.12", "Seattle", Support::Reachable),
                    Some(Target::Claude) => (
                        "JP",
                        "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                        "Tokyo · Example · long long long long name",
                        Support::Available,
                    ),
                    Some(Target::Gemini) => {
                        ("SG", "203.0.113.32", "Singapore", Support::Restricted)
                    }
                    Some(Target::Discord) => {
                        ("SG", "203.0.113.32", "Singapore", Support::Restricted)
                    }
                    Some(Target::Bilibili) => ("HK", "192.0.2.90", "Hong Kong", Support::Reachable),
                    Some(Target::Google) => ("", "", "Example A", Support::Available),
                    Some(Target::GitHub) => ("HK", "192.0.2.90", "Unknown", Support::Reachable),
                    Some(Target::Antigravity) => ("", "", "Isolated", Support::Reachable),
                    _ => ("", "", "", Support::Timeout),
                };
                let is_exit = t.is_exit();
                let report = Report {
                    support,
                    country: (!region.is_empty()).then(|| region.to_owned()),
                    ip: ip.parse().ok(),
                    node: (!node.is_empty()).then(|| node.to_owned()),
                    region: is_exit.then(|| "Tokyo".into()),
                    city: is_exit.then(|| {
                        if cycle == 1 {
                            "Tokyo"
                        } else {
                            "Chiyoda City, Marunouchi"
                        }
                        .into()
                    }),
                    network: is_exit.then_some(Network::Business),
                    risk: is_exit.then_some(Risk::IpPure(10)),
                    secondary_ipv6: is_exit.then(|| "2001:db8::2".parse().unwrap()),
                    ..Report::default()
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
    on_key("f6", move |_| {
        let mut status = s.status.get_untracked().unwrap();
        status.system_proxy = true;
        s.receive(Event::Ready(status));
    });
    crate::window(s)
}

#[test]
fn sunset_reflects_proxy_startup_without_a_switch_click() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ServicesFixture>(),
        nsh_core::platform::Os::Linux,
        892.,
        600.,
    );
    let toggle = "label:切换系统代理";
    app.wait_for(toggle)?;
    assert_eq!(
        app.screen().accessibility_state(toggle)?.checked,
        Some(nsh_core::Checked::False)
    );
    app.press_key("f6")?;
    assert_eq!(
        app.screen().accessibility_state(toggle)?.checked,
        Some(nsh_core::Checked::True)
    );
    Ok(())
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
    app.wait_for("风险 10% 极度纯净")?;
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
    app.wait_for("风险 10% 极度纯净")?;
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
        let exit = app.screen().layout("label:查看全部节点")?.unwrap().bounds;
        let icon = app.screen().layout("id:exit-switch-icon")?.unwrap().bounds;
        let badge = app.screen().layout("风险 10% 极度纯净")?.unwrap().bounds;
        let detail = app.screen().layout("商业网络 · 192.0.2.8")?.unwrap().bounds;
        assert!(icon.size.width.0 >= 20.);
        assert!(icon.origin.x.0 + icon.size.width.0 + 12. <= exit.origin.x.0 + exit.size.width.0);
        for text in [badge, detail] {
            assert!(text.origin.x.0 + text.size.width.0 + 10. <= icon.origin.x.0);
        }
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
            "风险 10% 极度纯净",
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
    let long_name = "🇯🇵 日本 · 东京 · Chiyoda City, Marunouchi";
    app.wait_for(long_name)?;
    let location = app.screen().layout(long_name)?.unwrap().bounds;
    let badge = app.screen().layout("风险 10% 极度纯净")?.unwrap().bounds;
    let icon = app.screen().layout("id:exit-switch-icon")?.unwrap().bounds;
    assert!(
        location.size.width.0 > 0.
            && location.origin.x.0 + location.size.width.0 + 10. <= badge.origin.x.0
    );
    assert!(
        badge.origin.x.0 + badge.size.width.0 + 16. <= icon.origin.x.0,
        "{badge:?} {icon:?}"
    );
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
    use crate::engine::probe::{Report, Risk, ServiceId, Support, Target};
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
                    [Exit, GitHub, YouTube, ChatGpt, Claude, Netflix].map(ServiceId::Builtin)
                ),
                2 => assert_eq!(request.targets, [ServiceId::Builtin(Spotify)]),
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
                    .map(ServiceId::Builtin)
                ),
                4 => assert_eq!(
                    request.targets,
                    [Exit, Google, GitHub, YouTube, ChatGpt, Spotify].map(ServiceId::Builtin)
                ),
                _ => panic!("redundant probes"),
            }
            for t in request.targets {
                let tw = matches!(t.as_builtin(), Some(Exit | Spotify));
                let is_exit = t.is_exit();
                let report = Report {
                    support: Support::Reachable,
                    country: Some(if tw { "TW" } else { "JP" }.into()),
                    ip: Some(if tw { "192.0.2.1" } else { "192.0.2.2" }.parse().unwrap()),
                    risk: is_exit.then_some(Risk::Estimated(if batch == 4 { 1 } else { 0 })),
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
    app.wait_for("风险 0% 极度纯净")?;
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
    app.wait_for("风险 1% 极度纯净")?;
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
    app.wait_for("label:切换出口")?;
    app.press("label:取消 >> nth=0")?;
    app.wait_for("探测延迟")?;
    app.press("label:返回Tailscale 组网")?;
    app.wait_for("已连接")?;
    app.press("label:退出登录")?;
    app.wait_for("退出 Tailscale 登录")?;
    app.press("label:取消 >> nth=0")?;
    app.press("label:返回应用设置")?;
    app.wait_for("打开主题商店")?;
    Ok(())
}

#[test]
fn mesh_status_displays_skipped_overlapping_routes() -> Result<(), String> {
    #[component]
    fn SkippedFixture() -> impl IntoElement {
        let s = running_state();
        let mut status = s.status.get_untracked().unwrap();
        Arc::make_mut(&mut status.config).control["mesh"]["tailscale"]["enable"] = json!(true);
        s.receive(Event::Ready(status));
        s.page.set(Page::Settings);
        s.follow_card(Page::Tailscale);
        s.mesh.set(crate::engine::mesh::Status::parse(&json!({
            "state": "running",
            "peers": [{"name": "router", "id": "r", "addrs": ["100.64.0.2"], "online": true}],
            "skippedRoutes": [{
                "route": "192.168.9.0/24",
                "peerId": "r",
                "peerName": "router",
                "localLink": "192.168.9.101/24"
            }]
        })));
        crate::window(s)
    }
    let mut app = fixture_on(
        Root::of::<SkippedFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        900.,
    );
    app.wait_for("已连接 · 1 条子网与本地重叠")?;
    app.press("label:状态")?;
    app.wait_for("已跳过 1 条与本地局域网重叠的子网路由")?;
    app.wait_for("192.168.9.0/24（router） ↔ 本机 192.168.9.101/24")?;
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
    app.wait_for("监听端口")?;
    assert!(!app.shows("label:启用 Tailscale"));
    assert!(!app.shows("label:启用 MITM"));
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
    app.press("label:取消 >> nth=0")?;
    app.wait_for("label:返回应用设置")?;
    assert!(!app.shows("label:刷新组网状态"));
    Ok(())
}

#[test]
fn https_diagnostic_actions_require_confirmation() -> Result<(), String> {
    let mut app = fixture(1120., 1000.);
    app.wait_for("停止内核")?;
    app.press("label:应用设置")?;
    app.wait_for("label:前往MITM")?;
    app.press("label:前往MITM")?;
    app.wait_for("MITM 设置")?;
    for (scroll_y, action) in [
        (0., "label:启用 MITM"),
        (0., "创建本机 CA"),
        (360., "label:跳过服务器证书验证"),
        (0., "label:本机未信任时也解密"),
    ] {
        if scroll_y > 0. {
            app.scroll("启用 MITM", px(scroll_y))?;
        }
        app.press(action)?;
        app.wait_for("role:alertdialog")?;
        app.press("label:取消 >> nth=0")?;
    }
    app.scroll("启用 MITM", px(-400.))?;
    app.press("label:模块列表")?;
    app.wait_for("MITM 模块")?;
    app.wait_for("查看模块状态")?;
    Ok(())
}

#[test]
fn http_test_requires_a_valid_port_and_explicit_consent() -> Result<(), String> {
    let mut app = fixture(1120., 1100.);
    app.wait_for("停止内核")?;
    app.press("label:应用设置")?;
    app.wait_for("label:前往MITM")?;
    app.press("label:前往MITM")?;
    app.wait_for("MITM 设置")?;
    app.press("离线检查、脚本试运行与回环抓包")?;
    app.scroll("启用 MITM", px(400.))?;
    app.wait_for("开始回环测试")?;
    assert!(!app.screen().enabled("开始回环测试")?);
    app.type_text("label:本机 HTTP 服务端口", "8081")?;
    app.press("开始回环测试")?;
    app.wait_for("记录本机 HTTP 测试")?;
    app.wait_for("label:开始本机抓包")?;
    app.press("label:取消 >> nth=0")?;
    app.wait_for("开始回环测试")?;
    Ok(())
}

#[test]
fn mitm_more_card_and_page_manage_options_hostnames_and_modules() -> Result<(), String> {
    #[component]
    fn MitmFormsFixture() -> impl IntoElement {
        let s = sunset_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.receive(Event::MitmCa(crate::engine::mitm::CaStatus {
            exists: true,
            key_exists: true,
            fingerprint: Some("AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99".into()),
            trusted: false,
            problem: None,
        }));
        let task = spawn(async move {
            while let Some((action, ticket)) = actions.recv().await {
                let mut status = s.status.get_untracked().unwrap();
                let changed = match action {
                    Action::Change(Change::Set(patch)) => {
                        crate::config::compile::merge(
                            &mut Arc::make_mut(&mut status.config).control,
                            patch,
                            false,
                        )
                        .unwrap();
                        true
                    }
                    Action::Change(Change::MitmField(rev, field, value)) => {
                        assert_eq!(rev, status.revision);
                        field
                            .save(Arc::make_mut(&mut status.config), &value)
                            .unwrap();
                        true
                    }
                    Action::Change(Change::MitmModule {
                        revision,
                        index,
                        draft,
                    }) => {
                        assert_eq!(revision, status.revision);
                        crate::config::mitm::save_module(
                            Arc::make_mut(&mut status.config),
                            index,
                            draft,
                        )
                        .unwrap();
                        true
                    }
                    Action::Change(Change::MitmToggleModule {
                        revision,
                        index,
                        enabled,
                    }) => {
                        assert_eq!(revision, status.revision);
                        crate::config::mitm::toggle_module(
                            Arc::make_mut(&mut status.config),
                            index,
                            enabled,
                        )
                        .unwrap();
                        true
                    }
                    Action::Change(Change::MitmRemoveModule { revision, index }) => {
                        assert_eq!(revision, status.revision);
                        crate::config::mitm::remove_module(
                            Arc::make_mut(&mut status.config),
                            index,
                        )
                        .unwrap();
                        true
                    }
                    Action::InstallMitmCaTrust => {
                        let mut ca = s.mitm_ca.get_untracked();
                        ca.trusted = true;
                        s.receive(Event::MitmCa(ca));
                        false
                    }
                    Action::UninstallMitmCaTrust => {
                        let mut ca = s.mitm_ca.get_untracked();
                        ca.trusted = false;
                        s.receive(Event::MitmCa(ca));
                        false
                    }
                    _ => false,
                };
                if changed {
                    status.revision += 1;
                    s.receive(Event::Ready(status));
                    if let Some(id) = ticket {
                        s.receive(Event::Completed(id, Ok(())));
                    }
                }
            }
        });
        cleanup(move || task.cancel());
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<MitmFormsFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        920.,
    );
    app.press("label:更多")?;
    app.wait_for("CA 未信任")?;
    app.press("label:前往MITM")?;
    app.wait_for("MITM 设置")?;
    app.wait_for("本机 CA · 系统未信任")?;
    app.wait_for("安装并信任 CA")?;
    app.wait_for("导出公开 CA")?;
    app.wait_for("重新检测信任")?;

    // One-click install & trust CA, then remove trust, both with explicit confirmation
    app.press("安装并信任 CA")?;
    app.wait_for("安装并信任本机 CA")?;
    app.press("label:安装并信任")?;
    app.wait_for("本机 CA · 系统已信任")?;
    app.wait_for("移除系统信任")?;
    app.press("移除系统信任")?;
    app.wait_for("移除系统 CA 信任")?;
    app.press("label:移除信任")?;
    app.wait_for("本机 CA · 系统未信任")?;

    // Edit policy mapping and verify modal note does not overlap footer button
    app.press("label:策略映射")?;
    app.wait_for("label:保存策略映射")?;
    let policy_note = app
        .screen()
        .layout("模块中声明的策略名（如 PROXY）会映射为右侧指定的节点或代理组。")?
        .unwrap();
    let policy_save = app.screen().layout("label:保存策略映射")?.unwrap();
    assert!(
        !policy_note.clipped && policy_note.bounds.bottom() + px(12.) <= policy_save.bounds.top(),
        "policy modal overlap: note={policy_note:?}, save={policy_save:?}"
    );
    app.press("label:取消")?;
    app.wait_for("MITM 设置")?;

    // Edit hostnames
    app.press("label:解密主机名")?;
    app.wait_for("label:保存主机名")?;
    app.type_text("label:解密主机名", "*.example.com\n-login.example.com")?;
    app.press("label:保存主机名")?;
    app.wait_for("*.example.com, -login.example.com")?;

    // Open standalone modules list page, create an inline module, and verify modal layout
    app.press("label:模块列表")?;
    app.wait_for("MITM 模块")?;
    app.wait_for("尚未添加模块")?;
    app.press("新建内联模块")?;
    app.wait_for("label:添加模块")?;
    for label in [
        "模块名称",
        "模块内容（Surge / Loon / QX / Stash）",
        "模块参数（可选）",
        "下载资源 User-Agent（可选）",
    ] {
        let node = app.screen().layout(label)?.unwrap();
        assert!(!node.hidden && !node.clipped, "{label}: {node:?}");
    }
    let ua_input = app
        .screen()
        .layout("label:下载资源 User-Agent（可选）")?
        .unwrap();
    let add_save = app.screen().layout("label:添加模块")?.unwrap();
    assert!(
        !ua_input.hidden && ua_input.bounds.bottom() + px(12.) <= add_save.bounds.top(),
        "module modal overlap: ua_input={ua_input:?}, save={add_save:?}"
    );
    app.type_text("label:模块名称", "AdBlock")?;
    app.type_text(
        "label:模块内容（Surge / Loon / QX / Stash）",
        "[URL Rewrite]\n^https://ads.example.com/ _ reject",
    )?;
    app.press("label:添加模块")?;
    app.wait_for("AdBlock")?;

    // Return to MITM settings and verify module count summary updated
    app.press("label:返回MITM")?;
    app.wait_for("MITM 设置")?;
    app.wait_for("1 个模块")?;

    // Toggle options: HTTP/2 (immediate), untrusted decrypt (with confirmation)
    app.scroll("启用 MITM", px(500.))?;
    app.press("label:HTTP/2")?;
    app.press("label:本机未信任时也解密")?;
    app.wait_for("label:允许未信任解密")?;
    app.press("label:允许未信任解密")?;

    // Navigate back to More and verify live preview reflects updated state
    app.press("label:返回更多")?;
    app.wait_for("1 模块")?;
    app.wait_for("2 主机名")?;
    app.wait_for("H2")?;
    app.wait_for("未信任也解密")?;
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
    app.press("label:取消")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    app.set_clipboard(Some("invalid".into()));
    app.press("label:从剪贴板导入订阅")?;
    app.wait_for("请输入 HTTP 或 HTTPS 地址")?;
    app.set_clipboard(Some("https://first.example/sub".into()));
    app.press("label:从剪贴板导入订阅")?;
    app.wait_for("下载配置失败。模拟下载失败")?;
    app.press("label:从剪贴板导入订阅")?;
    app.wait_for("已下载并保存配置")?;
    app.press("label:添加订阅")?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.press("label:关闭弹窗")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    app.set_clipboard(None);
    app.press("label:从剪贴板导入订阅")?;
    app.wait_for("剪贴板中没有订阅地址")?;
    app.set_clipboard(Some("  https://clipboard.example/sub  ".into()));
    app.press("label:从剪贴板导入订阅")?;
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
        let paste = app
            .screen()
            .layout("label:从剪贴板导入订阅")?
            .unwrap()
            .bounds;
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
        app.press("测速全部 1 个")?;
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
fn subscription_preview_nodes_sort_strictly_by_delay() -> Result<(), String> {
    #[component]
    fn PreviewSortFixture() -> impl IntoElement {
        let s = sunset_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Profiles);
        let handle = spawn(async move {
            while let Some((action, _)) = actions.recv().await {
                match action {
                    Action::ProfileNodes(serial, _, names) if names.is_empty() => {
                        let nodes = ["Node-A", "Node-B", "Node-C", "Node-D", "Node-E", "Node-F"]
                            .into_iter()
                            .map(|name| crate::engine::events::ProfileNode {
                                name: name.into(),
                                kind: "anytls".into(),
                                udp: true,
                            })
                            .collect();
                        s.receive(Event::ProfileNodes(serial, nodes, false));
                    }
                    Action::ProfileNodes(serial, _, _) => {
                        // Deliver delays out-of-order so virtual-list cells must reorder
                        // and recycle across multiple non-LCS permutations.
                        for (name, ms) in [
                            ("Node-B", 57),
                            ("Node-A", 313),
                            ("Node-C", 179),
                            ("Node-E", 242),
                            ("Node-D", 53),
                            ("Node-F", 52),
                        ] {
                            s.receive(Event::ProfileDelay(serial, name.into(), ms));
                        }
                        s.receive(Event::ProfileDone(serial, None));
                    }
                    _ => {}
                }
            }
        });
        cleanup(move || handle.cancel());
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<PreviewSortFixture>(),
        nsh_core::platform::Os::MacOs,
        1180.,
        740.,
    );
    app.wait_for("Node-A")?;
    app.press("测速全部 6 个")?;
    app.wait_for("313 ms")?;
    app.wait_for("52 ms")?;

    let expected = [
        ("Node-F", "52 ms"),
        ("Node-D", "53 ms"),
        ("Node-B", "57 ms"),
        ("Node-C", "179 ms"),
        ("Node-E", "242 ms"),
        ("Node-A", "313 ms"),
    ];
    let mut prev_y = f32::NEG_INFINITY;
    for (name, ms) in expected {
        let name_y = app
            .screen()
            .layout(&format!("text:{name}"))?
            .ok_or_else(|| format!("missing {name}"))?
            .bounds
            .origin
            .y
            .0;
        let ms_y = app
            .screen()
            .layout(&format!("text:{ms}"))?
            .ok_or_else(|| format!("missing {ms}"))?
            .bounds
            .origin
            .y
            .0;
        assert!(
            (name_y - ms_y).abs() < 12.,
            "{name} ({name_y}) and {ms} ({ms_y}) should be on the same row"
        );
        assert!(
            name_y > prev_y,
            "{name} ({ms}) rendered at y={name_y}, expected strictly below prev_y={prev_y}"
        );
        prev_y = name_y;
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
            s.receive(Event::Delay(
                s.delay_serial.get_untracked(),
                "Example A".into(),
                12,
            ))
        });
        on_key("f7", move |_| {
            s.receive(Event::Delay(
                s.delay_serial.get_untracked(),
                "Example B".into(),
                8,
            ))
        });
        on_key("f8", move |_| {
            s.receive(Event::DelaysDone(s.delay_serial.get_untracked()))
        });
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
fn settings_lists_keep_theme_navigation_and_align_controls() -> Result<(), String> {
    #[component]
    fn SystemFixture() -> impl IntoElement {
        let s = running_state();
        let (_, system) = crate::themes::EXAMPLES
            .iter()
            .find(|(_, p)| p.id == "example.system")
            .unwrap();
        s.themes
            .saved(Arc::new(crate::themes::Store::default().select(system)));
        crate::window(s)
    }
    for (root, theme, sidebar) in [
        (Root::of::<SystemFixture>(), "系统原生", true),
        (Root::of::<ThemePagesFixture>(), "日落橘猫", false),
    ] {
        let mut app = fixture_on(root, nsh_core::platform::Os::MacOs, 1120., 740.);
        app.press("label:应用设置")?;
        app.wait_for("外观与主题")?;
        assert!(app.shows(theme));
        assert_eq!(
            app.screen().layout("label:前往Tailscale 组网")?.is_some(),
            sidebar
        );
        for (w, h) in [(892., 600.), (1120., 740.), (1586., 992.)] {
            app.set_viewport(size(px(w), px(h)))?;
            app.wait_for("label:打开主题商店")?;
            let visible = |name: &str| -> Result<_, String> {
                let node = app.screen().layout(name)?.unwrap();
                assert!(!node.clipped && !node.hidden, "{theme} {w} {name} {node:?}");
                Ok(node.bounds)
            };
            let nav = visible("label:应用设置")?;
            let store = visible("label:打开主题商店")?;
            assert_eq!(nav.origin.x + nav.size.width < store.origin.x, sidebar);
            assert_eq!(nav.origin.y < store.origin.y, !sidebar);
            assert!(store.size.height.0 >= 46. && store.size.width.0 <= 940.);
            let login = visible("label:登录时启动")?;
            let speed = visible("label:托盘显示速率")?;
            assert_eq!(login.origin.x, speed.origin.x);
            assert!(login.origin.y + login.size.height < speed.origin.y);
            assert!(speed.origin.x + speed.size.width <= store.origin.x + store.size.width);
            visible("有订阅时自动运行，端口被占用时仍可选节点和测速")?;
        }
        app.press_at("label:管理 User-Agent", point(px(15.), px(24.)))?;
        app.wait_for("label:新增 User-Agent")?;
        app.press("label:管理 User-Agent")?;
        app.wait_for_gone("label:新增 User-Agent", Duration::from_secs(1))?;
        app.press("label:打开主题商店")?;
        app.wait_for("已安装的主题")?;
        app.press("label:返回应用设置")?;
        app.wait_for("label:打开主题商店")?;
        assert!(!app.shows("label:返回主题商店"));
        app.set_viewport(size(px(892.), px(600.)))?;
        app.wait_for("label:主题商店")?;
        app.press("label:主题商店")?;
        app.wait_for("已安装的主题")?;
        assert!(!app.shows("label:返回应用设置"));
    }
    Ok(())
}

#[component]
fn McpFixture() -> impl IntoElement {
    let s = sunset_state();
    let mut theme = s.themes.current(Clone::clone);
    theme.settings_page = Some(vec![crate::themes::SettingsItem::Mcp]);
    s.themes
        .saved(Arc::new(crate::themes::Store::default().select(&theme)));
    s.goto(Page::Settings);
    let (client, mut actions) = crate::engine::service::Client::capture();
    s.client.replace(Some(client));
    let task = spawn(async move {
        while let Some((action, ticket)) = actions.recv().await {
            if let Action::Change(Change::Settings(patch)) = action {
                let mut status = s.status.get_untracked().unwrap();
                let app = &mut Arc::make_mut(&mut status.config).app;
                crate::config::compile::merge(app, patch, false).unwrap();
                status.revision += 1;
                s.receive(Event::Ready(status));
                if let Some(id) = ticket {
                    s.receive(Event::Completed(id, Ok(())));
                }
            }
        }
    });
    cleanup(move || task.cancel());
    crate::window(s)
}

#[test]
fn mcp_copy_menu_uses_saved_connection_and_keeps_the_address_public() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<McpFixture>(),
        nsh_core::platform::Os::MacOs,
        892.,
        600.,
    );
    app.wait_for("label:连接设置")?;
    assert!(!app.shows("复制") && !app.shows("允许 MCP 编辑和操作"));
    app.press("label:连接设置")?;
    app.wait_for("label:保存并启用")?;
    app.clear("label:MCP 端口")?;
    app.type_text("label:MCP 端口", "80")?;
    app.press("label:保存并启用")?;
    app.wait_for("MCP 端口应为 1024 至 65535")?;
    app.clear("label:MCP 端口")?;
    app.type_text("label:MCP 端口", "19876")?;
    app.press("label:保存并启用")?;
    let url = "http://127.0.0.1:19876/mcp";
    app.wait_for(&format!("text:{url}"))?;
    app.wait_for_gone("label:MCP 端口", Duration::from_secs(2))?;
    assert!(!app.shows("Codex 配置") && !app.shows("复制访问令牌"));
    app.press("label:复制")?;
    app.wait_for("label:复制服务地址")?;
    for name in [
        "复制服务地址",
        "复制访问令牌",
        "Codex 配置",
        "Claude Code 配置",
        "Cursor 配置",
        "VS Code 配置",
    ] {
        let item = app.screen().layout(&format!("label:{name}"))?.unwrap();
        assert!(!item.hidden && !item.clipped, "{name}: {item:?}");
    }
    assert_eq!(app.screen().clipboard(), None);
    app.press("label:复制服务地址")?;
    app.settle();
    assert_eq!(app.screen().clipboard(), Some(url));
    app.wait_for("已请求系统复制服务地址")?;
    assert!(!app.shows("复制访问令牌"));
    app.press("label:复制")?;
    app.press("label:复制访问令牌")?;
    app.wait_for("已请求系统复制，请仅交给可信客户端")?;
    let token = app.screen().clipboard().unwrap().to_owned();
    assert_eq!(token.len(), 64);
    app.press("label:复制")?;
    app.press("label:Codex 配置")?;
    app.settle();
    let snippet = app.screen().clipboard().unwrap();
    assert!(snippet.contains(url) && snippet.contains(&token));
    for (client, key, has_type) in [
        ("Claude Code", "mcpServers", true),
        ("Cursor", "mcpServers", false),
        ("VS Code", "servers", true),
    ] {
        app.press("label:复制")?;
        app.press(&format!("label:{client} 配置"))?;
        app.settle();
        let config: Value = serde_json::from_str(app.screen().clipboard().unwrap()).unwrap();
        let server = &config[key]["clash-party"];
        assert_eq!(server["url"], url);
        assert_eq!(server.get("type").is_some(), has_type);
        assert_eq!(
            server["headers"]["Authorization"],
            format!("Bearer {token}")
        );
    }
    Ok(())
}

#[test]
fn mcp_connection_edits_preserve_permissions_only_for_the_same_token() -> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<McpFixture>(),
        nsh_core::platform::Os::Windows,
        892.,
        600.,
    );
    app.wait_for("label:本机 MCP 服务")?;
    app.press("label:本机 MCP 服务")?;
    app.wait_for("text:http://127.0.0.1:28765/mcp")?;
    let auto = "label:MCP 操作免确认";
    assert!(!app.screen().enabled(auto)?);
    app.press("label:允许 MCP 编辑和操作")?;
    app.wait_for("label:允许 MCP 写入")?;
    app.press("label:允许 MCP 写入")?;
    app.wait_for_gone("role:alertdialog", Duration::from_secs(2))?;
    app.press(auto)?;
    app.wait_for("label:允许免确认写入")?;
    app.press("label:允许免确认写入")?;
    app.wait_for_gone("role:alertdialog", Duration::from_secs(2))?;
    app.press("label:连接设置")?;
    app.wait_for("label:保存连接设置")?;
    app.clear("label:MCP 端口")?;
    app.type_text("label:MCP 端口", "20001")?;
    app.press("label:保存连接设置")?;
    app.wait_for("text:http://127.0.0.1:20001/mcp")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(2))?;
    assert_eq!(
        app.screen().accessibility_state(auto)?.checked,
        Some(nsh_core::Checked::True)
    );
    app.press("label:连接设置")?;
    app.clear("label:访问令牌")?;
    app.press("label:取消")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(2))?;
    assert!(app.screen().enabled(auto)?);
    app.press("label:连接设置")?;
    app.clear("label:访问令牌")?;
    app.press("label:保存连接设置")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(2))?;
    assert!(!app.screen().enabled(auto)?);
    app.press("label:本机 MCP 服务")?;
    app.wait_for_gone("label:复制", Duration::from_secs(2))?;
    app.press("label:本机 MCP 服务")?;
    app.wait_for("text:http://127.0.0.1:20001/mcp")?;
    assert!(!app.screen().enabled(auto)?);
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
    for (field, save_label, value, expected) in [
        ("设备名称", "保存设备名", "work-laptop", "work-laptop"),
        ("TCP 端口", "保存 TCP 端口", "8080,443,8080", "443, 8080"),
        ("UDP 端口", "保存 UDP 端口", "5353", "5353"),
        (
            "控制服务器",
            "保存服务器",
            "https://local.invalid",
            "https://local.invalid",
        ),
        ("认证密钥", "保存密钥", "test-key", "••••••••"),
    ] {
        app.press(&format!("label:{field}"))?;
        app.wait_for(&format!("label:{save_label}"))?;
        app.type_text(&format!("label:{field}"), value)?;
        app.press(&format!("label:{save_label}"))?;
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
    app.press("label:应用前置代理")?;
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
        "保存规则覆写",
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
    app.wait_for("Tailscale 域名、节点 IP 和已接受子网会自动接管，并在与本机网段重叠时回退常规规则；手动指向 TAILSCALE 仅用于出口节点。")?;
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
    app.press("label:保存规则覆写")?;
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
    app.press("label:保存规则覆写")?;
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

#[test]
fn runtime_config_viewer_shows_text_and_yaml_buttons_stay_on_core_page() -> Result<(), String> {
    #[component]
    fn RuntimeViewerFixture() -> impl IntoElement {
        let s = running_state();
        s.goto(Page::Core);
        on_key("f6", move |_| {
            s.receive(Event::Editor(crate::engine::events::Editor {
                document: Document::Runtime,
                text: "tun:\n  congestion-controller: cubic\n".into(),
                revision: 1,
            }));
        });
        on_key("f7", move |_| s.goto(Page::Tun));
        on_key("f8", move |_| s.goto(Page::Dns));
        on_key("f9", move |_| s.goto(Page::Sniffer));
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<RuntimeViewerFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("label:编辑内核 YAML")?;
    app.press_key("f6")?;
    app.wait_for("label:详细内容")?;
    assert_eq!(
        app.screen().input_field_text("label:详细内容")?,
        Some("tun:\n  congestion-controller: cubic\n")
    );
    app.press("label:返回")?;
    app.wait_for_gone("label:详细内容", Duration::from_secs(1))?;
    for key in ["f7", "f8", "f9"] {
        app.press_key(key)?;
        app.wait_for_gone("label:编辑内核 YAML", Duration::from_secs(1))?;
    }
    Ok(())
}

#[test]
fn linux_title_bar_reserves_system_window_controls_on_either_side() -> Result<(), String> {
    use nsh_core::{Edges, EventKind, EventPayload, ROOT_ID, desktop::WindowEvent};

    // 1. Themed Sunset frame on Linux: right-side (default GNOME/KDE) and left-side controls.
    let mut themed = fixture_on(
        Root::of::<ThemePagesFixture>(),
        nsh_core::platform::Os::Linux,
        892.,
        600.,
    );
    themed.wait_for("label:窗口置顶")?;
    let themed_win = themed
        .screen()
        .layout_nodes()
        .into_iter()
        .find(|n| n.parent == ROOT_ID)
        .unwrap()
        .id;

    // Right-side GTK buttons (e.g. 96 pt wide) push the trailing pin button left.
    themed.engine().control().dispatch_event(
        themed_win,
        EventKind::Window,
        EventPayload::Window(Box::new(WindowEvent::TitleBar(Edges {
            top: px(TITLE_BAR_HEIGHT),
            right: px(96.),
            ..Default::default()
        }))),
    );
    themed.settle();
    let pin = themed.screen().layout("label:窗口置顶")?.unwrap();
    assert!(!pin.hidden && !pin.clipped, "{pin:?}");
    let pin_right = pin.bounds.origin.x.0 + pin.bounds.size.width.0;
    assert!(
        (892. - pin_right - 106.).abs() <= 1.,
        "expected 106 pt trailing inset on Linux, got {} ({pin:?})",
        892. - pin_right
    );
    let brand = themed.screen().layout("Clash Club")?.unwrap();
    let logo_x = brand.bounds.origin.x.0 - 35.;
    assert!((logo_x - 18.).abs() <= 1., "base left margin: {brand:?}");

    // Left-side GTK buttons shift the leading brand right and restore base trailing margin.
    themed.engine().control().dispatch_event(
        themed_win,
        EventKind::Window,
        EventPayload::Window(Box::new(WindowEvent::TitleBar(Edges {
            top: px(TITLE_BAR_HEIGHT),
            left: px(92.),
            ..Default::default()
        }))),
    );
    themed.settle();
    let brand = themed.screen().layout("Clash Club")?.unwrap();
    let logo_x = brand.bounds.origin.x.0 - 35.;
    assert!((logo_x - 102.).abs() <= 1., "left inset: {brand:?}");
    let pin = themed.screen().layout("label:窗口置顶")?.unwrap();
    let pin_right = pin.bounds.origin.x.0 + pin.bounds.size.width.0;
    assert!(
        (892. - pin_right - 15.).abs() <= 1.,
        "restored base right margin: {} ({pin:?})",
        892. - pin_right
    );

    // Fullscreen resets both insets to zero.
    themed.engine().control().dispatch_event(
        themed_win,
        EventKind::Window,
        EventPayload::Window(Box::new(WindowEvent::TitleBar(Edges::default()))),
    );
    themed.settle();
    let brand = themed.screen().layout("Clash Club")?.unwrap();
    assert!((brand.bounds.origin.x.0 - 35. - 18.).abs() <= 1.);

    // 2. Classic shell on Linux also reserves trailing controls in `titlebar` and matches height.
    let mut classic = fixture_on(
        Root::of::<RunningFixture>(),
        nsh_core::platform::Os::Linux,
        1120.,
        600.,
    );
    classic.wait_for("label:窗口置顶")?;
    let classic_win = classic
        .screen()
        .layout_nodes()
        .into_iter()
        .find(|n| n.parent == ROOT_ID)
        .unwrap()
        .id;
    classic.engine().control().dispatch_event(
        classic_win,
        EventKind::Window,
        EventPayload::Window(Box::new(WindowEvent::TitleBar(Edges {
            top: px(TITLE_BAR_HEIGHT),
            right: px(104.),
            ..Default::default()
        }))),
    );
    classic.settle();
    let pin = classic.screen().layout("label:窗口置顶")?.unwrap();
    assert!(!pin.hidden && !pin.clipped, "{pin:?}");
    let pin_right = pin.bounds.origin.x.0 + pin.bounds.size.width.0;
    assert!(
        (1120. - pin_right - 114.).abs() <= 1.,
        "expected 114 pt trailing inset in classic titlebar, got {} ({pin:?})",
        1120. - pin_right
    );
    let pin_center_y = pin.bounds.origin.y.0 + pin.bounds.size.height.0 / 2.;
    assert!(
        (pin_center_y - TITLE_BAR_HEIGHT / 2.).abs() <= 1.,
        "classic titlebar height should match TITLE_BAR_HEIGHT: {pin:?}"
    );
    Ok(())
}

#[test]
fn custom_node_plugin_result_renders_both_exit_summary_and_custom_badges() -> Result<(), String> {
    use crate::engine::{
        plugins::{Badge, BadgeTone, NodeExitInfo, NodePluginResult},
        probe::{Network, Risk},
    };

    #[component]
    fn PluginResultFixture() -> impl IntoElement {
        let s = running_state();
        s.panel.set(Some(Panel::NodePluginLoading {
            plugin_id: "custom.reputation".into(),
            plugin_name: "AbuseIPDB 信誉查询".into(),
            proxy: "Example A".into(),
        }));
        s.receive(Event::NodePluginResult(Arc::new(NodePluginResult {
            plugin_id: "custom.reputation".into(),
            plugin_name: "AbuseIPDB 信誉查询".into(),
            proxy: "Example A".into(),
            title: "AbuseIPDB 信誉报告".into(),
            badges: vec![
                Badge {
                    label: "滥用置信度 5%".into(),
                    tone: BadgeTone::Good,
                },
                Badge {
                    label: "住宅 ISP".into(),
                    tone: BadgeTone::Neutral,
                },
            ],
            rows: vec![
                ("举报次数".into(), "0 次".into()),
                ("使用类型".into(), "Fixed Line ISP".into()),
            ],
            exit: Some(NodeExitInfo {
                ip: "198.51.100.42".into(),
                secondary_ipv6: None,
                country: Some("JP".into()),
                region: Some("Tokyo".into()),
                city: Some("Tokyo".into()),
                network: Some(Network::Residential),
                risk: Some(Risk::IpPure(8)),
                operator: Some("Example Telecom".into()),
                vpn: Some(false),
                proxy: Some(false),
                tor: Some(false),
                abuse: Some(false),
                listed: Some(false),
                delay_ms: 42,
                chains: "Example A".into(),
            }),
            services: Vec::new(),
        })));
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<PluginResultFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("AbuseIPDB 信誉报告 · Example A")?;
    app.wait_for("出口 IP   🇯🇵 日本 · 东京 · 住宅网络 · 198.51.100.42")?;
    app.wait_for("风险 8% 极度纯净")?;
    app.wait_for("滥用置信度 5%")?;
    app.wait_for("住宅 ISP")?;
    app.wait_for("Fixed Line ISP")?;
    Ok(())
}

#[test]
fn proxies_context_menu_triggers_single_node_purity_check() -> Result<(), String> {
    use std::sync::Mutex;

    type PurityCalls = Vec<(Vec<String>, bool)>;
    static CAPTURED: Mutex<PurityCalls> = Mutex::new(Vec::new());
    CAPTURED.lock().unwrap().clear();

    #[component]
    fn ContextMenuPurityFixture() -> impl IntoElement {
        let s = running_state();
        s.page.set(Page::Proxies);
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        let handle = spawn(async move {
            while let Some((action, _ticket)) = actions.recv().await {
                if let Action::Purity { names, force } = action {
                    CAPTURED.lock().unwrap().push((names, force));
                }
            }
        });
        cleanup(move || handle.cancel());
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<ContextMenuPurityFixture>(),
        nsh_core::platform::Os::Linux,
        1120.,
        740.,
    );
    app.wait_for("label:选择 Test group · Example A")?;
    app.right_click("label:选择 Test group · Example A")?;
    app.wait_for("label:检测纯净度 · Example A")?;
    app.press("label:检测纯净度 · Example A")?;
    app.settle();
    let calls = std::mem::take(&mut *CAPTURED.lock().unwrap());
    assert_eq!(calls, vec![(vec!["Example A".to_owned()], true)]);
    Ok(())
}

#[test]
fn plugins_page_copies_reputation_template_to_clipboard() -> Result<(), String> {
    #[component]
    fn PluginsPageFixture() -> impl IntoElement {
        let s = running_state();
        s.goto(Page::Plugins);
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<PluginsPageFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("label:复制信誉插件模板")?;
    app.press("label:复制信誉插件模板")?;
    app.wait_for("已请求复制第三方信誉插件模板")?;
    assert_eq!(
        app.screen().clipboard(),
        Some(crate::engine::plugins::node::REPUTATION_TEMPLATE)
    );
    Ok(())
}

#[test]
fn first_subscription_supports_mesl_login_and_session_add() -> Result<(), String> {
    use crate::engine::plugins::{PluginAction, PluginSnapshot, mesl};
    use std::sync::Mutex;

    static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    CAPTURED.lock().unwrap().clear();

    #[component]
    fn FirstMeslFixture() -> impl IntoElement {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path().into()).unwrap();
        let s = State::new();
        let catalog = Catalog::load(&ws).unwrap();
        s.receive(Event::Ready(Status {
            config: Arc::new(catalog),
            smart_groups: Arc::default(),
            mesh_dialer_missing: false,
            rule_preview: Arc::default(),
            core_installed: true,
            capabilities: Arc::default(),
            version: None,
            pid: None,
            system_proxy: false,
            standby: false,
            mixed_ready: false,
            core_authorized: true,
            dns_guarded: false,
            login_item: false,
            root: ws.root.clone(),
            revision: 1,
        }));
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        let handle = spawn(async move {
            while let Some((action, _ticket)) = actions.recv().await {
                if let Action::Plugin(plugin_action) = action {
                    match plugin_action {
                        PluginAction::MeslLogin {
                            profile_id,
                            profile_name,
                            email,
                            password,
                        } => {
                            CAPTURED.lock().unwrap().push(format!(
                                "login:{profile_id:?}:{profile_name}:{email}:{password}"
                            ));
                            s.receive(Event::MeslChallenge(mesl::MeslChallenge {
                                profile_id: None,
                                ticket: "tk-1".into(),
                                kind: mesl::MeslChallengeKind::TwoFactor,
                                prompt: "请输入动态码或恢复码（2FA）".into(),
                            }));
                        }
                        PluginAction::MeslVerify {
                            profile_id,
                            profile_name,
                            ticket,
                            code,
                            ..
                        } => {
                            CAPTURED.lock().unwrap().push(format!(
                                "verify:{profile_id:?}:{profile_name}:{ticket}:{code}"
                            ));
                            s.receive(Event::Plugins(Arc::new(PluginSnapshot {
                                mesl_enabled: true,
                                mesl_logged_in: true,
                                mesl_email: "user@example.com".into(),
                                ..Default::default()
                            })));
                            s.receive(Event::MeslDone("p-mesl".into()));
                        }
                        PluginAction::MeslAddFromSession { profile_name } => {
                            CAPTURED
                                .lock()
                                .unwrap()
                                .push(format!("session:{profile_name}"));
                            s.receive(Event::MeslDone("p-mesl-2".into()));
                        }
                        _ => {}
                    }
                }
            }
        });
        cleanup(move || handle.cancel());
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<FirstMeslFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("添加第一份订阅")?;
    app.wait_for("label:MESL 登录")?;
    app.press("label:MESL 登录")?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.wait_for("label:登录并添加")?;
    app.type_text("label:名称", "主力 MESL")?;
    app.type_text("label:邮箱", "user@example.com")?;
    app.type_text("label:密码", "s3cr3t")?;
    app.press("label:登录并添加")?;
    app.wait_for("label:验证并添加")?;
    app.type_text("label:验证码", "654321")?;
    app.press("label:验证并添加")?;
    app.wait_for_gone("role:dialog[添加订阅]", Duration::from_secs(2))?;

    // Reopen via "添加订阅" -> switch to "MESL 登录" chip -> quick-add from saved session.
    app.press("label:添加订阅")?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.press("role:dialog[添加订阅] >> label:MESL 登录")?;
    app.wait_for("label:使用已登录账号获取")?;
    app.press("label:使用已登录账号获取")?;
    app.wait_for_gone("role:dialog[添加订阅]", Duration::from_secs(2))?;

    let calls = std::mem::take(&mut *CAPTURED.lock().unwrap());
    assert_eq!(
        calls,
        vec![
            "login:None:主力 MESL:user@example.com:s3cr3t".to_owned(),
            "verify:None:主力 MESL:tk-1:654321".to_owned(),
            "session:".to_owned(),
        ]
    );
    Ok(())
}

#[test]
fn dns_page_discloses_kernel_params_and_resets_recommended_dns() -> Result<(), String> {
    use std::sync::Mutex;

    static RESET_CALLED: Mutex<bool> = Mutex::new(false);
    *RESET_CALLED.lock().unwrap() = false;

    #[component]
    fn DnsPageFixture() -> impl IntoElement {
        let s = running_state();
        s.goto(Page::Dns);
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        let handle = spawn(async move {
            while let Some((action, _ticket)) = actions.recv().await {
                match action {
                    Action::Change(Change::Settings(patch)) => {
                        let mut st = s.status.get_untracked().unwrap();
                        let mut cfg = (*st.config).clone();
                        crate::config::compile::merge(&mut cfg.app, patch, false).unwrap();
                        st.config = Arc::new(cfg);
                        s.receive(Event::Ready(st));
                    }
                    Action::Change(Change::Set(patch))
                        if patch.get("dns").and_then(|d| d.get("respect-rules"))
                            == Some(&json!(true))
                            && patch["dns"]["nameserver"]
                                == json!([
                                    "https://1.1.1.1/dns-query",
                                    "https://8.8.8.8/dns-query"
                                ]) =>
                    {
                        *RESET_CALLED.lock().unwrap() = true;
                    }
                    _ => {}
                }
            }
        });
        cleanup(move || handle.cancel());
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<DnsPageFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("DNS 覆写")?;
    app.wait_for("当前沿用订阅 DNS")?;
    app.wait_for("局域网域名使用系统 DNS")?;
    app.wait_for("DNS 查询与活动")?;
    assert!(!app.shows("内核 DNS 参数"));

    app.press("label:使用内核 DNS 设置")?;
    app.wait_for("内核 DNS 覆写已生效")?;
    app.wait_for("内核 DNS 参数")?;
    app.wait_for("label:重置为推荐 DNS")?;
    app.press("label:重置为推荐 DNS")?;
    app.settle();
    assert!(*RESET_CALLED.lock().unwrap());
    Ok(())
}

#[test]
fn subscription_page_configures_multi_ua_and_protocol_priority() -> Result<(), String> {
    use std::sync::Mutex;

    static SAVED: Mutex<Vec<String>> = Mutex::new(Vec::new());
    SAVED.lock().unwrap().clear();

    #[component]
    fn MultiUaFixture() -> impl IntoElement {
        let s = running_state();
        let mut draft = s.config().unwrap().draft();
        let remote_id = draft
            .add(
                Kind::Profile,
                json!({
                    "name": "MultiProto",
                    "type": "remote",
                    "url": "https://sub.example/feed"
                }),
                "proxies:\n  - {name: HK, type: anytls, server: hk.example, port: 443, password: p}\nrules: ['MATCH,DIRECT']\n"
                    .into(),
            )
            .unwrap();
        draft.catalog.profiles["current"] = json!(remote_id);
        s.status
            .update(|v| v.as_mut().unwrap().config = Arc::new(draft.catalog));
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Profiles);
        let handle = spawn(async move {
            while let Some((action, ticket)) = actions.recv().await {
                match action {
                    Action::ProfileNodes(serial, _, _) => {
                        s.receive(Event::ProfileNodes(
                            serial,
                            vec![
                                crate::engine::events::ProfileNode {
                                    name: "香港 01 [AnyTLS]".into(),
                                    kind: "anytls".into(),
                                    udp: true,
                                },
                                crate::engine::events::ProfileNode {
                                    name: "日本 01 [Trojan]".into(),
                                    kind: "trojan".into(),
                                    udp: true,
                                },
                            ],
                            false,
                        ));
                    }
                    Action::Change(Change::Source(Kind::Profile, id, _, patch)) => {
                        SAVED.lock().unwrap().push(format!(
                            "source:{id}:{}:{}",
                            patch["multiUserAgents"], patch["protocolPriority"]
                        ));
                        if let Some(t) = ticket {
                            s.receive(Event::Completed(t, Ok(())));
                        }
                    }
                    Action::RefreshItem(Kind::Profile, id) => {
                        SAVED.lock().unwrap().push(format!("refresh:{id}"));
                        if let Some(t) = ticket {
                            s.receive(Event::Completed(t, Ok(())));
                        }
                    }
                    _ => {}
                }
            }
        });
        cleanup(move || handle.cancel());
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<MultiUaFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("AnyTLS 1")?;
    app.wait_for("Trojan 1")?;
    app.press("label:协议与多 UA")?;
    app.wait_for("label:常用多协议组合")?;
    app.press("label:常用多协议组合")?;
    app.press("label:推荐顺序")?;
    app.wait_for("1. AnyTLS")?;
    app.press("label:保存并立即拉取")?;
    app.settle();

    let events = std::mem::take(&mut *SAVED.lock().unwrap());
    assert_eq!(
        events.len(),
        2,
        "expected source save + refresh: {events:?}"
    );
    assert!(events[0].contains("[\"flclash\",\"clash-party\",\"v2rayn\"]"));
    assert!(
        events[0]
            .contains("[\"anytls\",\"hysteria2\",\"tuic\",\"vless\",\"trojan\",\"ss\",\"vmess\"]")
    );
    assert!(events[1].starts_with("refresh:"));
    Ok(())
}

#[test]
fn subscription_card_export_menu_and_redesigned_add_modal() -> Result<(), String> {
    #[component]
    fn ExportAndAddFixture() -> impl IntoElement {
        let s = sunset_state();
        let mut draft = s.config().unwrap().draft();
        draft
            .add(
                Kind::Profile,
                json!({
                    "name": "RemoteSub",
                    "type": "remote",
                    "url": "https://sub.example/profile.yaml",
                    "updated": 1760000000000_i64,
                    "extra": {
                        "upload": 0,
                        "download": 10 * 1024 * 1024 * 1024_u64,
                        "total": 100 * 1024 * 1024 * 1024_u64,
                        "expire": 1800000000_i64
                    }
                }),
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
                if let Action::ProfileNodes(serial, _, _) = action {
                    s.receive(Event::ProfileNodes(serial, vec![], false));
                }
            }
        });
        cleanup(move || handle.cancel());
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<ExportAndAddFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("label:更多操作 RemoteSub")?;

    // Remote profile exposes both YAML export modes and copy-url action.
    app.press("label:更多操作 RemoteSub")?;
    app.wait_for("label:导出订阅 YAML")?;
    app.wait_for("label:导出编译后的 YAML")?;
    app.wait_for("label:复制订阅地址")?;
    app.press("label:复制订阅地址")?;
    app.wait_for("已复制订阅地址")?;
    assert_eq!(
        app.screen().clipboard(),
        Some("https://sub.example/profile.yaml")
    );

    // Local profile exposes both YAML export modes without remote URL copy.
    app.press("label:更多操作 Offline")?;
    app.wait_for("label:导出订阅 YAML")?;
    app.wait_for("label:导出编译后的 YAML")?;
    assert!(!app.shows("label:复制订阅地址"));
    app.press_key("escape")?;

    // Redesigned Add Subscription dialog: top-right close, bottom footer, inline paste,
    // and collapsible advanced options with live summary.
    app.press("label:添加订阅")?;
    app.wait_for("role:dialog[添加订阅]")?;
    app.wait_for("label:关闭弹窗")?;
    app.wait_for("label:取消")?;
    app.wait_for("label:下载并添加")?;
    app.wait_for("默认 UA · 仅手动更新 · 直连下载")?;

    app.set_clipboard(Some("  https://pasted.example/sub  ".into()));
    app.press("label:粘贴订阅地址")?;
    assert_eq!(
        app.screen().input_field_text("label:配置地址")?,
        Some("https://pasted.example/sub")
    );

    app.press("label:高级选项")?;
    app.wait_for("label:定时自动更新")?;
    app.press("label:定时自动更新")?;
    app.wait_for("默认 UA · 每 60 分钟更新 · 直连下载")?;
    app.press("label:取消")?;
    app.wait_for_gone("role:dialog[添加订阅]", Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn custom_service_crud_reorder_node_modal_and_live_test_flow() -> Result<(), String> {
    use crate::engine::{
        events::CustomServiceAction,
        plugins::{NodeExitInfo, NodePluginResult, NodeServiceItem},
        probe::{CustomServiceSpec, Network, Report, Risk, ServiceId, Support, Target},
    };
    use std::sync::Mutex;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Captured {
        Save(String),
        Test { ticket: u64, id: String },
    }

    static LOG: Mutex<Vec<Captured>> = Mutex::new(Vec::new());
    LOG.lock().unwrap().clear();

    #[component]
    fn CustomServiceFlowFixture() -> impl IntoElement {
        let s = sunset_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        let handle = spawn(async move {
            let mut stored: Vec<CustomServiceSpec> = Vec::new();
            while let Some((action, ticket)) = actions.recv().await {
                match action {
                    Action::Probe(request) => {
                        for target in request.targets {
                            let report = match &target {
                                ServiceId::Builtin(Target::Exit) => Report {
                                    support: Support::Available,
                                    country: Some("JP".into()),
                                    region: Some("Tokyo".into()),
                                    city: Some("Tokyo".into()),
                                    ip: "192.0.2.8".parse().ok(),
                                    network: Some(Network::Residential),
                                    risk: Some(Risk::IpPure(12)),
                                    node: Some("Example A".into()),
                                    ..Report::default()
                                },
                                ServiceId::Custom(slug) if slug == "openai-api" => Report {
                                    support: Support::Available,
                                    country: Some("US".into()),
                                    ip: "198.51.100.77".parse().ok(),
                                    node: Some("Example A".into()),
                                    delay_ms: Some(41),
                                    status_code: Some(200),
                                    ..Report::default()
                                },
                                _ => Report {
                                    support: Support::Reachable,
                                    country: Some("JP".into()),
                                    ip: "192.0.2.9".parse().ok(),
                                    node: Some("Example A".into()),
                                    ..Report::default()
                                },
                            };
                            s.receive(Event::Probe(request.id, target, report));
                        }
                    }
                    Action::SaveThemes(store) => {
                        s.receive(Event::Themes(store));
                        if let Some(id) = ticket {
                            s.receive(Event::Completed(id, Ok(())));
                        }
                    }
                    Action::CustomService(cmd) => match *cmd {
                        CustomServiceAction::Save(spec) => {
                            LOG.lock().unwrap().push(Captured::Save(spec.id.clone()));
                            if let Some(existing) = stored.iter_mut().find(|c| c.id == spec.id) {
                                *existing = spec;
                            } else {
                                stored.push(spec);
                            }
                            s.receive(Event::CustomServices(Arc::new(stored.clone())));
                            if let Some(id) = ticket {
                                s.receive(Event::Completed(id, Ok(())));
                            }
                        }
                        CustomServiceAction::Test {
                            ticket: test_ticket,
                            spec,
                            ..
                        } => {
                            LOG.lock().unwrap().push(Captured::Test {
                                ticket: test_ticket,
                                id: spec.id,
                            });
                            s.receive(Event::CustomServiceTestResult(
                                test_ticket,
                                Ok(Report {
                                    support: Support::Available,
                                    country: Some("JP".into()),
                                    ip: "198.51.100.88".parse().ok(),
                                    delay_ms: Some(47),
                                    status_code: Some(200),
                                    detail: Some("ok-live".into()),
                                    ..Report::default()
                                }),
                            ));
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        });
        cleanup(move || handle.cancel());

        on_key("f7", move |_| {
            s.panel.set(Some(Panel::NodePluginLoading {
                plugin_id: crate::engine::plugins::node::BUILTIN_FULL.into(),
                plugin_name: "节点状态检测".into(),
                proxy: "Example A".into(),
            }));
            s.receive(Event::NodePluginResult(Arc::new(NodePluginResult {
                plugin_id: crate::engine::plugins::node::BUILTIN_FULL.into(),
                plugin_name: "节点状态检测".into(),
                proxy: "Example A".into(),
                title: "节点状态检测".into(),
                badges: Vec::new(),
                rows: Vec::new(),
                exit: Some(NodeExitInfo {
                    ip: "198.51.100.42".into(),
                    secondary_ipv6: None,
                    country: Some("US".into()),
                    region: Some("California".into()),
                    city: Some("San Jose".into()),
                    network: Some(Network::Residential),
                    risk: Some(Risk::IpPure(10)),
                    operator: Some("Example ISP".into()),
                    vpn: Some(false),
                    proxy: Some(false),
                    tor: Some(false),
                    abuse: Some(false),
                    listed: Some(false),
                    delay_ms: 35,
                    chains: "Example A".into(),
                }),
                services: vec![
                    NodeServiceItem {
                        service_id: ServiceId::Builtin(Target::ChatGpt),
                        name: "ChatGPT".into(),
                        custom: false,
                        status_code: "available".into(),
                        status_label: "可用".into(),
                        region: "US".into(),
                        ip: "198.51.100.42".into(),
                        delay_ms: 52,
                        detail: String::new(),
                    },
                    NodeServiceItem {
                        service_id: ServiceId::Custom("openai-api".into()),
                        name: "OpenAI API".into(),
                        custom: true,
                        status_code: "available".into(),
                        status_label: "可用".into(),
                        region: "US".into(),
                        ip: String::new(),
                        delay_ms: 63,
                        detail: String::new(),
                    },
                ],
            })));
        });

        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<CustomServiceFlowFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );

    // 1. Open Services panel -> Custom tab -> starter presets appear -> add OpenAI API preset.
    app.wait_for("label:查看全部服务")?;
    app.press("label:查看全部服务")?;
    app.wait_for("role:dialog[服务状态]")?;
    app.press("label:自定义服务")?;
    app.wait_for("尚未添加自定义服务")?;
    app.wait_for("label:添加预设 OpenAI API")?;
    app.wait_for("label:添加预设 Cursor")?;
    app.press("label:添加预设 OpenAI API")?;
    app.wait_for("text:custom:openai-api  ·  api.openai.com")?;
    app.wait_for("声明式规则")?;

    // 2. Open CustomServiceEditor -> run live Test -> verify report renders cleanly.
    app.press("label:编辑自定义服务 OpenAI API")?;
    app.wait_for("role:dialog[编辑自定义服务]")?;
    app.wait_for("text:custom:openai-api")?;
    app.press("label:测试探测")?;
    app.wait_for("HTTP 200")?;
    app.wait_for("47 ms")?;
    app.wait_for("地区：JP")?;
    app.wait_for("IP：198.51.100.88")?;
    app.wait_for("诊断详情：ok-live")?;
    app.press("label:返回")?;
    app.wait_for("role:dialog[服务状态]")?;
    app.wait_for("text:custom:openai-api  ·  api.openai.com")?;

    // 3. Return to Status list -> verify custom service appears with 自定义 tag.
    app.press("label:完成")?;
    app.wait_for("label:排序与展示")?;
    app.wait_for("text:OpenAI API")?;
    app.wait_for("text:自定义")?;

    // 4. Reorder -> promote OpenAI API into Overview top-4 -> close -> verify Overview tile.
    app.press("label:排序与展示")?;
    app.scroll("label:下移ChatGPT", px(400.))?;
    app.wait_for("label:移入概览 OpenAI API")?;
    app.press("label:移入概览 OpenAI API")?;
    app.wait_for("label:移出概览 OpenAI API")?;
    app.press("label:完成")?;
    app.press_key("Escape")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    app.wait_for("label:查看 OpenAI API 服务状态")?;
    app.wait_for("🇺🇸  198.51.100.77")?;

    // 5. Right-click NodePluginResult renders built-in + custom services in promoted user order.
    app.press_key("f7")?;
    app.wait_for("节点状态检测 · Example A")?;
    app.wait_for("text:OpenAI API")?;
    app.wait_for("text:ChatGPT")?;
    app.wait_for("text:自定义")?;
    app.wait_for("63 ms")?;
    let custom_y = app
        .screen()
        .layout("role:dialog >> text:OpenAI API")?
        .unwrap()
        .bounds
        .origin
        .y;
    let builtin_y = app
        .screen()
        .layout("role:dialog >> text:ChatGPT")?
        .unwrap()
        .bounds
        .origin
        .y;
    assert!(
        custom_y < builtin_y,
        "promoted custom service should render ahead of ChatGPT: {custom_y:?} vs {builtin_y:?}"
    );

    let events = std::mem::take(&mut *LOG.lock().unwrap());
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Captured::Save(id) if id == "openai-api")),
        "expected Save(openai-api), got {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Captured::Test { id, .. } if id == "openai-api")),
        "expected Test(openai-api), got {events:?}"
    );
    Ok(())
}

#[test]
fn dynamic_filter_group_plugins_editor_and_proxies_integration() -> Result<(), String> {
    use crate::engine::{
        events::FilterGroupAction,
        filter::{
            FilterGroupRule, FilterGroupStatusSnapshot, FilterGroupsSnapshot, FilterRejectBucket,
            FilterRunProgress, ProfileGroupMeta,
        },
        probe::{ServiceId, Target, starter_presets},
    };
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Debug, Clone)]
    enum Captured {
        Save(Box<FilterGroupRule>),
        SaveAndRun(Box<FilterGroupRule>),
        Cancel(Option<String>),
        Run(String),
    }

    static LOG: Mutex<Vec<Captured>> = Mutex::new(Vec::new());
    LOG.lock().unwrap().clear();

    fn make_snapshot(
        rule: &FilterGroupRule,
        running: bool,
        completed: usize,
        total: usize,
    ) -> Arc<FilterGroupsSnapshot> {
        let mut statuses = BTreeMap::new();
        statuses.insert(
            rule.id.clone(),
            FilterGroupStatusSnapshot {
                rule_id: rule.id.clone(),
                name: rule.name.clone(),
                enabled: rule.enabled,
                matched_count: 5,
                matched_nodes: vec!["Example A".into(), "Example B".into()],
                candidate_count: 12,
                total_scope_count: 20,
                reject_summary: vec![
                    FilterRejectBucket {
                        key: "google-cn".into(),
                        label: "已送中".into(),
                        count: 4,
                    },
                    FilterRejectBucket {
                        key: "unreachable".into(),
                        label: "超时/不通".into(),
                        count: 2,
                    },
                    FilterRejectBucket {
                        key: "svc:gemini".into(),
                        label: "Gemini 不可用".into(),
                        count: 1,
                    },
                ],
                last_run_at: crate::config::now() - 120_000,
                last_applied_at: crate::config::now() - 120_000,
                last_error: None,
                used_fallback: false,
                progress: FilterRunProgress {
                    running,
                    completed,
                    total,
                },
            },
        );
        Arc::new(FilterGroupsSnapshot {
            enabled: true,
            rules: vec![rule.clone()],
            statuses,
            profile_groups: vec![
                ProfileGroupMeta {
                    name: "MESL".into(),
                    kind: "select".into(),
                    hidden: false,
                    leading_passthrough: false,
                },
                ProfileGroupMeta {
                    name: "🤖 AI".into(),
                    kind: "select".into(),
                    hidden: false,
                    leading_passthrough: false,
                },
                ProfileGroupMeta {
                    name: "🍎 Apple".into(),
                    kind: "select".into(),
                    hidden: false,
                    leading_passthrough: true,
                },
                ProfileGroupMeta {
                    name: "⚡ 自动选择".into(),
                    kind: "url-test".into(),
                    hidden: false,
                    leading_passthrough: false,
                },
            ],
            profile_providers: vec!["AirportA".into()],
        })
    }

    #[component]
    fn DynamicFilterUiFixture() -> impl IntoElement {
        let s = running_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Plugins);

        let cursor_preset = starter_presets()
            .into_iter()
            .find(|p| p.id == "cursor")
            .unwrap();
        s.receive(Event::CustomServices(Arc::new(vec![cursor_preset])));

        let handle = spawn(async move {
            while let Some((action, ticket)) = actions.recv().await {
                if let Action::FilterGroup(cmd) = action {
                    match *cmd {
                        FilterGroupAction::Save(rule) => {
                            LOG.lock()
                                .unwrap()
                                .push(Captured::Save(Box::new(rule.clone())));
                            s.receive(Event::FilterGroups(make_snapshot(&rule, false, 0, 0)));
                            if let Some(id) = ticket {
                                s.receive(Event::Completed(id, Ok(())));
                            }
                        }
                        FilterGroupAction::SaveAndRun(rule) => {
                            LOG.lock()
                                .unwrap()
                                .push(Captured::SaveAndRun(Box::new(rule.clone())));
                            s.receive(Event::FilterGroups(make_snapshot(&rule, false, 0, 0)));
                            if let Some(id) = ticket {
                                s.receive(Event::Completed(id, Ok(())));
                            }
                        }
                        FilterGroupAction::Cancel(id) => {
                            LOG.lock().unwrap().push(Captured::Cancel(id));
                        }
                        FilterGroupAction::Run(id) => {
                            LOG.lock().unwrap().push(Captured::Run(id));
                        }
                        _ => {}
                    }
                }
            }
        });
        cleanup(move || handle.cancel());

        let rule_idle = FilterGroupRule::ai_clean_preset();
        let rule_run_plugins = rule_idle.clone();
        let rule_run_proxies = rule_idle.clone();

        on_key("f6", move |_| {
            s.receive(Event::FilterGroups(make_snapshot(
                &rule_run_plugins,
                true,
                3,
                12,
            )));
        });
        on_key("f7", move |_| {
            s.receive(Event::FilterGroups(make_snapshot(&rule_idle, false, 0, 0)));
        });
        on_key("f8", move |_| {
            let mut groups = Proxies::default();
            groups.proxies.insert(
                "AI 严选".into(),
                Proxy {
                    kind: "Selector".into(),
                    all: vec!["Example A".into(), "Example B".into()],
                    now: "Example A".into(),
                    ..Default::default()
                },
            );
            groups.proxies.insert(
                "Test group".into(),
                Proxy {
                    kind: "Selector".into(),
                    all: vec!["Example A".into(), "Example B".into()],
                    now: "Example A".into(),
                    ..Default::default()
                },
            );
            for name in ["Example A", "Example B"] {
                groups.proxies.insert(
                    name.into(),
                    Proxy {
                        kind: "AnyTLS".into(),
                        udp: true,
                        alive: Some(true),
                        history: vec![Delay { delay: 55 }],
                        ..Default::default()
                    },
                );
            }
            s.receive(Event::Proxies(Arc::new(groups)));
        });
        on_key("f9", move |_| {
            s.receive(Event::FilterGroups(make_snapshot(
                &rule_run_proxies,
                true,
                7,
                12,
            )));
        });

        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<DynamicFilterUiFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        760.,
    );

    // 1. Plugins page -> 覆写插件 tab -> 1-click AI 严选 preset dispatches SaveAndRun.
    app.wait_for("label:覆写插件")?;
    app.press("label:覆写插件")?;
    app.wait_for("定时筛选代理组")?;
    app.press("label:一键创建「AI 严选（不送中 + Gemini + ChatGPT + Claude）」")?;

    // 2. Idle matched state renders matched count, summary, reject-reason pills, and row actions.
    app.wait_for("5/12 匹配")?;
    app.wait_for(
        "不送中 · Gemini + ChatGPT + Claude · 每 1 小时 · 淘汰 1 天复查 · 上次 2 分钟前 · 自动分流",
    )?;
    app.wait_for("已送中 4")?;
    app.wait_for("超时/不通 2")?;
    app.wait_for("Gemini 不可用 1")?;
    app.wait_for("仅测 12/20")?;
    app.wait_for("label:立即筛选 AI 严选")?;
    assert!(
        app.screen()
            .press_target("label:查看筛选组 AI 严选")?
            .is_none()
    );
    app.wait_for("label:编辑筛选组 AI 严选")?;

    // 3. Editor modal shows auto-route toggle, visual subscription proxy group selector
    //    (even when opened from Plugins page where s.groups is empty!), auto-attach-all-selectors
    //    toggle, Google CN toggle, built-in + custom service chips, advanced options, and Save.
    app.press("label:编辑筛选组 AI 严选")?;
    app.wait_for("role:dialog[编辑定时筛选代理组]")?;
    app.wait_for("role:switch[自动为所选服务添加前置分流规则（指向本组）]")?;
    app.press("role:switch[自动为所选服务添加前置分流规则（指向本组）]")?;
    // Pick a subscription selector group via searchable dropdown, then use 全选非直连.
    app.wait_for("label:选择附加代理组")?;
    app.press("label:选择附加代理组")?;
    app.wait_for("text:MESL")?;
    app.wait_for("text:🍎 Apple  ·  默认直连/拦截")?;
    assert!(app.screen().press_target("text:⚡ 自动选择")?.is_none());
    app.press("text:MESL")?;
    app.wait_for("label:移除附加代理组 MESL")?;
    app.press("label:全选非直连")?;
    app.wait_for("label:移除附加代理组 🤖 AI")?;
    assert!(
        app.screen()
            .press_target("label:移除附加代理组 🍎 Apple")?
            .is_none()
    );
    // Toggle auto-attach to all manual selector groups (Plan B).
    app.wait_for("role:switch[自动附加到全部手动选择组]")?;
    app.press("role:switch[自动附加到全部手动选择组]")?;
    app.wait_for(
        "当前订阅共 3 个手动选择组将自动接入本筛选组（其中 1 个默认直连/拦截组将插在 DIRECT / REJECT 之后）。",
    )?;
    app.wait_for("label:保存并立即筛选")?;
    app.wait_for("label:保存筛选组")?;
    app.scroll("label:代理组名称", px(460.))?;
    app.wait_for("role:switch[排除 Google 送中节点]")?;
    app.wait_for("label:Cursor · 自定义")?;
    app.scroll("label:Cursor · 自定义", px(680.))?;
    app.wait_for("label:高级稳定性选项")?;
    app.press("label:高级稳定性选项")?;
    app.scroll("label:高级稳定性选项", px(480.))?;
    app.wait_for("被过滤节点复查间隔")?;
    app.wait_for("label:同普通缓存")?;
    app.wait_for("label:1 天")?;
    app.wait_for("label:3 天")?;
    app.press("label:3 天")?;
    app.wait_for("最大候选节点数")?;
    app.wait_for("label:不限 (0)")?;
    app.wait_for("label:100")?;
    app.wait_for("label:200")?;
    app.press("label:100")?;
    app.press("label:保存筛选组")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    app.wait_for("不送中 · Gemini + ChatGPT + Claude · 每 1 小时 · 淘汰 3 天复查 · 上次 2 分钟前 · 已附加到全部手动组")?;

    // 4. Running state in Plugins tab shows progress and Cancel button.
    app.press_key("f6")?;
    app.wait_for("筛选中 3/12")?;
    app.press("label:取消筛选 AI 严选")?;

    // 5. Switch back to idle -> navigate to Proxies -> inject AI 严选 into live Proxies.
    app.press_key("f7")?;
    app.wait_for("label:立即筛选 AI 严选")?;
    app.press("代理组")?;
    app.wait_for("代理组与节点")?;
    app.press_key("f8")?;
    app.wait_for("定时筛选 · 命中 5")?;
    app.wait_for("label:查看 AI 严选 淘汰原因")?;
    app.press("label:查看 AI 严选 淘汰原因")?;
    app.wait_for("筛选淘汰明细")?;
    app.wait_for("已送中 4")?;
    app.wait_for("仅测 12/20")?;
    app.press_key("Escape")?;
    app.wait_for_gone("筛选淘汰明细", Duration::from_secs(1))?;
    app.wait_for("label:定时筛选代理组")?;
    app.wait_for("label:立即筛选 AI 严选")?;
    app.wait_for("label:编辑筛选规则 AI 严选")?;
    app.press("label:立即筛选 AI 严选")?;

    // Open Proxies toolbar popover and verify rule listing + reject-reason tags + actions.
    app.press("label:定时筛选代理组")?;
    app.wait_for("5/12 匹配")?;
    app.wait_for("已送中 4")?;
    app.wait_for("超时/不通 2")?;
    app.wait_for("label:全部筛选")?;
    app.wait_for("label:管理全部")?;
    app.press_key("Escape")?;
    app.wait_for_gone("label:管理全部", Duration::from_secs(1))?;

    // Running state updates BOTH toolbar button and dynamic group header pill.
    app.press_key("f9")?;
    app.wait_for("筛选中 7/12")?;
    app.wait_for("label:取消筛选 AI 严选")?;

    let events = std::mem::take(&mut *LOG.lock().unwrap());
    let saved = events
        .iter()
        .find_map(|e| match e {
            Captured::SaveAndRun(rule) => Some(rule.as_ref()),
            _ => None,
        })
        .expect("expected SaveAndRun");
    assert_eq!(saved.name, "AI 严选");
    assert!(saved.require_not_google_cn);
    assert!(saved.auto_route_services);
    assert_eq!(saved.max_candidates, 0);
    assert_eq!(saved.probe_concurrency, 6);
    assert_eq!(saved.failed_recheck_minutes, 1440);
    assert_eq!(
        saved.services,
        vec![
            ServiceId::Builtin(Target::Gemini),
            ServiceId::Builtin(Target::ChatGpt),
            ServiceId::Builtin(Target::Claude),
        ]
    );
    let edited = events
        .iter()
        .find_map(|e| match e {
            Captured::Save(rule) => Some(rule.as_ref()),
            _ => None,
        })
        .expect("expected Save after editing auto_route / failed_recheck / max_candidates");
    assert!(!edited.auto_route_services);
    assert!(edited.attach_to_all_selectors);
    assert_eq!(edited.attach_to_groups, vec!["MESL", "🤖 AI"]);
    assert_eq!(edited.failed_recheck_minutes, 4320);
    assert_eq!(edited.max_candidates, 100);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Captured::Cancel(Some(id)) if id == "ai-clean")),
        "expected Cancel(Some(ai-clean)), got {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Captured::Run(id) if id == "ai-clean")),
        "expected Run(ai-clean), got {events:?}"
    );
    Ok(())
}

#[test]
fn managed_overrides_and_js_ctx_editor_integration() -> Result<(), String> {
    use crate::{
        config::OverrideScope,
        engine::plugins::{
            BUILTIN_DYNAMIC_FILTER, JS_OVERRIDE_CTX_TEMPLATE, ManagedOverrideInfo, OverridePlugin,
            OverrideStage, PluginAction, PluginSnapshot,
        },
    };
    use std::sync::Mutex;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Captured {
        Preview(String),
        ToggleDynamicFilter(bool),
        ToggleOverridePlugin(String, bool),
        SetScope {
            id: String,
            profile: String,
            scope: OverrideScope,
        },
    }

    static LOG: Mutex<Vec<Captured>> = Mutex::new(Vec::new());
    LOG.lock().unwrap().clear();

    #[component]
    fn ManagedOverridesFixture() -> impl IntoElement {
        let s = running_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));

        let custom_plugin = OverridePlugin {
            id: "override.ai-clean".into(),
            name: "AI 自动分组插件".into(),
            description: "基于只读探测缓存生成 AI 代理组".into(),
            enabled: true,
            stage: OverrideStage::Post,
            global: false,
            profile_ids: Vec::new(),
            source: "defineOverridePlugin({ id: 'override.ai-clean', name: 'AI 自动分组插件', apply(c){ return c; } });".into(),
        };
        s.receive(Event::Plugins(Arc::new(PluginSnapshot {
            node_plugins: crate::engine::plugins::node::builtins(),
            override_plugins: vec![custom_plugin],
            dynamic_filter_enabled: true,
            managed_overrides: vec![
                ManagedOverrideInfo {
                    id: BUILTIN_DYNAMIC_FILTER.into(),
                    name: "定时筛选代理组".into(),
                    description: "内置动态筛选代理组覆写".into(),
                    builtin: true,
                    enabled: true,
                    stage: OverrideStage::Pre,
                    global: true,
                    profile_ids: Vec::new(),
                    summary: "2 个筛选组已启用".into(),
                },
                ManagedOverrideInfo {
                    id: "override.ai-clean".into(),
                    name: "AI 自动分组插件".into(),
                    description: "基于只读探测缓存生成 AI 代理组".into(),
                    builtin: false,
                    enabled: true,
                    stage: OverrideStage::Post,
                    global: false,
                    profile_ids: Vec::new(),
                    summary: "未绑定订阅".into(),
                },
            ],
            mesl_enabled: true,
            ..Default::default()
        })));
        s.goto(Page::Overrides);

        let handle = spawn(async move {
            while let Some((action, _)) = actions.recv().await {
                if let Action::Plugin(cmd) = action {
                    match cmd {
                        PluginAction::PreviewManagedOverride(id) => {
                            LOG.lock().unwrap().push(Captured::Preview(id));
                        }
                        PluginAction::ToggleDynamicFilter(on) => {
                            LOG.lock().unwrap().push(Captured::ToggleDynamicFilter(on));
                        }
                        PluginAction::ToggleOverridePlugin(id, on) => {
                            LOG.lock()
                                .unwrap()
                                .push(Captured::ToggleOverridePlugin(id, on));
                        }
                        PluginAction::SetOverridePluginScope { id, profile, scope } => {
                            LOG.lock()
                                .unwrap()
                                .push(Captured::SetScope { id, profile, scope });
                        }
                        _ => {}
                    }
                }
            }
        });
        cleanup(move || handle.cancel());

        // Populate JS + YAML overrides on demand and open their editors.
        let mut draft = s.config().unwrap().draft();
        let js_id = draft
            .add(
                Kind::Override,
                json!({"name": "ScriptOverride", "ext": "js"}),
                "function main(config) { return config; }\n".into(),
            )
            .unwrap();
        let yaml_id = draft
            .add(
                Kind::Override,
                json!({"name": "YamlOverride", "ext": "yaml"}),
                "ipv6: false\n".into(),
            )
            .unwrap();
        let with_files = Arc::new(draft.catalog);

        let js_catalog = Arc::clone(&with_files);
        let js_doc_id = js_id.clone();
        on_key("f6", move |_| {
            s.status.update(|st| {
                st.as_mut().unwrap().config = Arc::clone(&js_catalog);
            });
            s.receive(Event::Editor(crate::engine::events::Editor {
                document: Document::Override(js_doc_id.clone()),
                text: "function main(config) { return config; }\n".into(),
                revision: 1,
            }));
        });

        let yaml_catalog = Arc::clone(&with_files);
        let yaml_doc_id = yaml_id.clone();
        on_key("f7", move |_| {
            s.status.update(|st| {
                st.as_mut().unwrap().config = Arc::clone(&yaml_catalog);
            });
            s.receive(Event::Editor(crate::engine::events::Editor {
                document: Document::Override(yaml_doc_id.clone()),
                text: "ipv6: false\n".into(),
                revision: 1,
            }));
        });

        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<ManagedOverridesFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        760.,
    );

    // 1. Even with 0 file overrides, 插件托管 renders BOTH built-in & custom override plugins.
    app.wait_for("插件托管")?;
    app.wait_for("定时筛选代理组")?;
    app.wait_for("AI 自动分组插件")?;
    app.wait_for("2 个筛选组已启用")?;
    app.wait_for("还没有文件覆写")?;

    // 2. Verify actions dispatch expected PluginAction variants.
    // Built-in dynamic filter card omits [查看生成], so the single [查看生成] belongs to the custom plugin.
    assert!(
        app.screen()
            .press_target("label:查看生成 >> nth=1")?
            .is_none()
    );
    app.press("label:查看生成")?;
    app.press("role:switch[切换 定时筛选代理组]")?;
    app.press("role:switch[全局]")?;
    app.press("label:应用")?;
    app.press("role:switch[切换 AI 自动分组插件]")?;
    app.settle();

    let events = std::mem::take(&mut *LOG.lock().unwrap());
    assert!(
        events
            .iter()
            .any(|e| e == &Captured::Preview("override.ai-clean".into())),
        "expected PreviewManagedOverride for custom plugin, got {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e == &Captured::ToggleDynamicFilter(false)),
        "expected ToggleDynamicFilter(false), got {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e == &Captured::ToggleOverridePlugin("override.ai-clean".into(), false)),
        "expected ToggleOverridePlugin(false), got {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            Captured::SetScope {
                id,
                scope: OverrideScope::Global,
                ..
            } if id == "override.ai-clean"
        )),
        "expected SetOverridePluginScope(Global), got {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            Captured::SetScope {
                id,
                profile,
                scope: OverrideScope::Subscription,
            } if id == "override.ai-clean" && !profile.is_empty()
        )),
        "expected SetOverridePluginScope(Subscription), got {events:?}"
    );

    // 3. JS override editor shows ctx API helper and inserts main(config, ctx) template.
    app.press_key("f6")?;
    app.wait_for("role:dialog[编辑配置]")?;
    app.wait_for("label:ctx API 参考与代码片段")?;
    app.press("label:ctx API 参考与代码片段")?;
    app.wait_for(
        "text:• ctx.probe.filter({ noGoogleCn: true, services: ['gemini', 'chatgpt', 'claude'], maxRisk: 40 })：返回匹配节点名数组",
    )?;
    app.press("label:插入 AI 筛选组模板")?;
    assert_eq!(
        app.screen().input_field_text("label:覆写配置")?,
        Some(JS_OVERRIDE_CTX_TEMPLATE)
    );
    app.press("label:返回")?;
    app.wait_for_gone("role:dialog[编辑配置]", Duration::from_secs(1))?;

    // 4. YAML override editor does NOT show the JS ctx helper.
    app.press_key("f7")?;
    app.wait_for("role:dialog[编辑配置]")?;
    app.wait_for("label:覆写配置")?;
    assert!(!app.shows("label:ctx API 参考与代码片段"));
    assert!(!app.shows("label:插入 AI 筛选组模板"));
    app.press("label:返回")?;
    Ok(())
}

#[test]
fn windows_uwp_loopback_modal_only_shows_on_windows_and_preserves_unknown_sids()
-> Result<(), String> {
    use crate::engine::uwp::{UwpAction, UwpApp, UwpSnapshot};
    use std::sync::Mutex;

    static ACTIONS: Mutex<Vec<UwpAction>> = Mutex::new(Vec::new());
    ACTIONS.lock().unwrap().clear();

    #[component]
    fn UwpFixture() -> impl IntoElement {
        let s = running_state();
        let (client, mut rx) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        s.goto(Page::Proxy);

        let handle = spawn(async move {
            while let Some((action, _)) = rx.recv().await {
                if let Action::Uwp(uwp_action) = action {
                    let should_reply = matches!(uwp_action, UwpAction::Load);
                    ACTIONS.lock().unwrap().push(uwp_action);
                    if should_reply {
                        s.receive(Event::UwpLoopback(Arc::new(UwpSnapshot {
                            apps: vec![
                                UwpApp {
                                    sid: "S-1-15-2-100-1".into(),
                                    name: "microsoft.windowsstore_8wekyb3d8bbwe".into(),
                                    display_name: "Microsoft Store".into(),
                                    package_full_name:
                                        "Microsoft.WindowsStore_1_x64__8wekyb3d8bbwe".into(),
                                    exempted: true,
                                },
                                UwpApp {
                                    sid: "S-1-15-2-200-2".into(),
                                    name: "microsoft.copilot_8wekyb3d8bbwe".into(),
                                    display_name: "Microsoft Copilot".into(),
                                    package_full_name: "Microsoft.Copilot_1_x64__8wekyb3d8bbwe"
                                        .into(),
                                    exempted: false,
                                },
                            ],
                            unknown_exempt_sids: vec!["S-1-15-2-999-9".into()],
                            elevated: false,
                        })));
                    }
                }
            }
        });
        cleanup(move || handle.cancel());
        crate::window(s)
    }

    // macOS must NOT show the Windows-only UWP loopback card.
    let mut mac = fixture_on(
        Root::of::<UwpFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        760.,
    );
    mac.wait_for("代理模式")?;
    assert!(!mac.shows("UWP 应用回环豁免"));
    drop(mac);

    // Windows shows the UWP loopback section on Proxy settings and manages exemptions.
    let mut win = fixture_on(
        Root::of::<UwpFixture>(),
        nsh_core::platform::Os::Windows,
        1120.,
        760.,
    );
    win.wait_for("UWP 应用回环豁免")?;
    win.press("label:管理 UWP 回环豁免")?;
    win.wait_for("role:dialog[UWP 应用回环豁免]")?;
    win.wait_for("Microsoft Store")?;
    win.wait_for("Microsoft Copilot")?;
    win.wait_for("共 2 个 UWP 应用 · 已勾选 1 个")?;

    // Search filters to Copilot and toggling marks 1 unsaved change.
    win.type_text("label:搜索 UWP 应用", "copilot")?;
    win.wait_for("Microsoft Copilot")?;
    assert!(!win.shows("microsoft.windowsstore_8wekyb3d8bbwe"));
    win.press("role:switch[UWP 回环豁免 Microsoft Copilot]")?;
    win.wait_for("· 1 项待保存")?;
    win.press("label:授权并应用 1 项")?;
    win.settle();

    let recorded = std::mem::take(&mut *ACTIONS.lock().unwrap());
    assert!(recorded.contains(&UwpAction::Load), "{recorded:?}");
    assert!(
        recorded.iter().any(|act| matches!(
            act,
            UwpAction::Apply { selected, unknown }
                if selected.len() == 2
                    && selected.contains(&"S-1-15-2-100-1".to_owned())
                    && selected.contains(&"S-1-15-2-200-2".to_owned())
                    && unknown == &vec!["S-1-15-2-999-9".to_owned()]
        )),
        "expected Apply preserving unknown SIDs, got {recorded:?}"
    );

    // Close modal and trigger one-click ExemptAll via confirmation dialog.
    win.press("label:返回")?;
    win.wait_for_gone("role:dialog[UWP 应用回环豁免]", Duration::from_secs(1))?;
    win.press("label:一键全部豁免")?;
    win.wait_for("role:alertdialog[为全部 UWP 应用开启回环豁免]")?;
    win.press("label:开启全部豁免")?;
    win.settle();
    let recorded = std::mem::take(&mut *ACTIONS.lock().unwrap());
    assert!(recorded.contains(&UwpAction::ExemptAll), "{recorded:?}");

    // Verify nsh.json allows both https and http schemes for openUrl.
    let manifest: serde_json::Value = serde_json::from_str(include_str!("../../nsh.json")).unwrap();
    let schemes = manifest["capabilities"]["openUrl"]["schemes"]
        .as_array()
        .unwrap();
    assert!(schemes.iter().any(|v| v == "https"));
    assert!(schemes.iter().any(|v| v == "http"));
    Ok(())
}

#[test]
fn sunset_more_page_exposes_logs_and_providers_and_services_back_steps_out_of_subtab()
-> Result<(), String> {
    let mut app = fixture_on(
        Root::of::<ThemePagesFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );
    app.wait_for("label:更多")?;
    app.press("label:更多")?;
    app.wait_for("label:前往日志")?;
    app.wait_for("label:前往外部资源")?;
    app.wait_for("节点探测、机场登录与定时筛选覆写")?;
    app.press("label:前往日志")?;
    app.wait_for("Offline log entry")?;

    // Return to Overview, open Services modal, enter sub-tabs, and verify ← 返回 steps back to tab 0.
    app.press("label:网络概览")?;
    app.wait_for("label:查看全部服务")?;
    app.press("label:查看全部服务")?;
    app.wait_for("role:dialog[服务状态]")?;
    app.press("label:排序与展示")?;
    app.wait_for("恢复默认顺序")?;
    app.press("label:返回")?;
    app.wait_for("role:dialog[服务状态]")?;
    app.wait_for("label:排序与展示")?;
    app.press("label:自定义服务")?;
    app.wait_for("label:新增服务")?;
    app.press("label:返回")?;
    app.wait_for("role:dialog[服务状态]")?;
    app.wait_for("label:排序与展示")?;
    app.press("label:返回")?;
    app.wait_for_gone("role:dialog", Duration::from_secs(1))?;
    Ok(())
}

#[test]
fn filtered_logs_show_true_bulk_scope_and_explicit_confirm_verbs_never_fall_back_to_continue()
-> Result<(), String> {
    let mut app = fixture(1120., 740.);
    app.wait_for("代理组与节点")?;

    // Logs page with active filter must disclose full clear count.
    app.press("日志")?;
    app.wait_for("Offline log entry")?;
    app.type_text("label:筛选", "no-match-zzz")?;
    app.wait_for("label:清空全部 1 条")?;
    app.press("label:清空全部 1 条")?;
    app.wait_for("已清空日志列表 · 离开此页前可撤销")?;

    // Plugins page custom script empty states collapse raw JS signature behind disclosure.
    app.press("label:应用设置")?;
    app.press("label:前往插件")?;
    app.wait_for("label:覆写插件")?;
    app.press("label:节点插件")?;
    app.wait_for("label:脚本接口格式参考")?;
    Ok(())
}

#[test]
fn hidden_unavailable_nodes_keep_selected_visible_and_recover_via_group_test_and_epoch_reset()
-> Result<(), String> {
    #[component]
    fn RecoveryFixture() -> impl IntoElement {
        let s = running_state();
        let (client, mut actions) = crate::engine::service::Client::capture();
        s.client.replace(Some(client));
        let handle = spawn(async move {
            while let Some((action, ticket)) = actions.recv().await {
                if let Action::Delay { names, group, .. } = &action {
                    s.receive(Event::Notice(format!(
                        "延迟请求 {} => {}",
                        group.as_deref().unwrap_or(""),
                        names.join(",")
                    )));
                }
                if let Some(ticket) = ticket {
                    s.receive(Event::Completed(ticket, Ok(())));
                }
            }
        });
        cleanup(move || handle.cancel());

        on_key("f5", move |_| {
            let mut groups: Proxies = serde_json::from_value(json!({"proxies": {
                "Test group": {
                    "type": "Selector",
                    "now": "Example A",
                    "all": ["Example A", "Example B", "Example C"]
                },
                "Load group": {
                    "type": "LoadBalance",
                    "now": "",
                    "all": ["Dead 1", "Dead 2"]
                },
                "Example A": {"type": "Shadowsocks", "alive": false, "history": [{"delay": 0}]},
                "Example B": {"type": "Shadowsocks", "alive": true, "history": [{"delay": 43}]},
                "Example C": {"type": "Shadowsocks", "alive": false, "history": [{"delay": 0}]},
                "Dead 1": {"type": "Shadowsocks", "alive": false, "history": [{"delay": 0}]},
                "Dead 2": {"type": "Shadowsocks", "alive": false, "history": [{"delay": 0}]}
            }}))
            .unwrap();
            groups.snapshot_epoch = 1;
            s.expanded.set(Some(["Test group".to_string()].into()));
            s.receive(Event::Proxies(Arc::new(groups)));
        });
        on_key("f6", move |_| {
            let serial = s.delay_serial.get_untracked();
            s.receive(Event::Delay(serial, "Example C".into(), 19));
            s.receive(Event::Delay(serial, "Example A".into(), 0));
            s.receive(Event::Delay(serial, "Example B".into(), 43));
            s.receive(Event::DelaysDone(serial));
        });
        on_key("f7", move |_| {
            // Simulate a refresh / hot-reload snapshot (new epoch) where Concord reports
            // Example A recovered to 35 ms; stale `0` in s.delays must be cleared.
            let mut refreshed: Proxies = serde_json::from_value(json!({"proxies": {
                "Test group": {
                    "type": "Selector",
                    "now": "Example A",
                    "all": ["Example A", "Example B", "Example C"]
                },
                "Load group": {
                    "type": "LoadBalance",
                    "now": "",
                    "all": ["Dead 1", "Dead 2"]
                },
                "Example A": {"type": "Shadowsocks", "alive": true, "history": [{"delay": 35}]},
                "Example B": {"type": "Shadowsocks", "alive": true, "history": [{"delay": 43}]},
                "Example C": {"type": "Shadowsocks", "alive": true, "history": [{"delay": 19}]},
                "Dead 1": {"type": "Shadowsocks", "alive": false, "history": [{"delay": 0}]},
                "Dead 2": {"type": "Shadowsocks", "alive": false, "history": [{"delay": 0}]}
            }}))
            .unwrap();
            refreshed.snapshot_epoch = 2;
            s.receive(Event::Proxies(Arc::new(refreshed)));
        });

        s.goto(Page::Proxies);
        crate::window(s)
    }

    let mut app = fixture_on(
        Root::of::<RecoveryFixture>(),
        nsh_core::platform::Os::MacOs,
        1120.,
        740.,
    );

    app.wait_for("代理组与节点")?;
    app.press_key("f5")?;

    // Default hideUnavailableProxies = true:
    // 1. Currently selected Example A (delay=0) MUST remain visible and locatable.
    app.wait_for("label:选择 Test group · Example A")?;
    app.wait_for("label:选择 Test group · Example B")?;
    app.wait_for("超时")?;
    assert!(
        app.screen()
            .layout("label:选择 Test group · Example C")?
            .is_none(),
        "non-selected timed-out node should stay hidden initially"
    );
    app.press("label:定位当前节点 Test group")?;
    assert!(!app.shows("当前节点不可见，请检查代理组和筛选条件"));

    // 2. Clicking 组测速 dispatches all group members (including hidden Example C) with group name,
    //    keeps Example C silently hidden while pending, then reveals it once it recovers.
    app.press("label:组测速 Test group")?;
    app.wait_for("延迟请求 Test group => Example A,Example B,Example C")?;
    app.wait_for("label:测速中")?;
    assert!(
        app.screen()
            .layout("label:选择 Test group · Example C")?
            .is_none(),
        "hidden dead node should not flash into view before recovering"
    );
    app.press_key("f6")?;
    app.wait_for_gone("label:测速中", Duration::from_secs(1))?;
    app.wait_for("label:选择 Test group · Example C")?;
    app.wait_for("19")?;

    // 3. New snapshot_epoch clears stale `0` from s.delays so Example A displays fresh 35 ms.
    app.press_key("f7")?;
    app.wait_for("35")?;

    // 4. All-hidden LoadBalance group exposes both bulk retest and show-unavailable actions.
    app.press("label:展开 Load group")?;
    app.wait_for("此组的节点均已隐藏。")?;
    app.wait_for("label:测速全部 2 个节点")?;
    app.wait_for("label:显示不可用节点")?;
    app.press("label:测速全部 2 个节点")?;
    app.wait_for("延迟请求 Load group => Dead 1,Dead 2")?;
    Ok(())
}
