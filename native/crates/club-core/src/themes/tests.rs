use super::*;

const TIDE: &str = include_str!("../../../../themes/tidal.theme.js");
const SUNSET_SERVICES: &str = "ui.slot('services', { limit: 4 })";

fn sunset_160() -> String {
    Example::Sunset
        .source()
        .replace("\r\n", "\n")
        .replace("'1.7.0'", "'1.6.0'")
        .replace(
            "  settingsPage(items) {\n    return items.filter((item) => item !== 'tailscale' && item !== 'mitm')\n  },\n",
            "  settingsPage(items) {\n    return items.filter((item) => item !== 'tailscale')\n  },\n",
        )
        .replace("            ['mitm', ui.preview('mitm')],\n", "")
}

fn sunset_151() -> String {
    sunset_160()
        .replace("'1.6.0'", "'1.5.1'")
        .replace(
            "            ['plugins', ui.text('节点探测、机场登录与定时筛选覆写', 'muted', 13)]\n",
            "            ['plugins', ui.text('右键节点探测与 cpx 机场插件', 'muted', 13)]\n",
        )
        .replace(
            "          ],\n          [\n            ['logs', ui.text('实时内核运行事件与排错记录', 'muted', 13)],\n            ['providers', ui.text('管理外部规则集、节点集与地理数据', 'muted', 13)]\n          ]",
            "          ]",
        )
}

fn sunset_150() -> String {
    sunset_151()
        .replace("'1.5.1'", "'1.5.0'")
        .replace(
            "            ['overrides', ui.preview('overrides')],\n            ['plugins', ui.text('右键节点探测与 cpx 机场插件', 'muted', 13)]\n",
            "            ['overrides', ui.preview('overrides')]\n",
        )
}

fn sunset_141() -> String {
    sunset_150()
        .replace("'1.5.0'", "'1.4.1'")
        .replace(
            "  settingsPage(items) {\n    return items.filter((item) => item !== 'tailscale')\n  },\n",
            "",
        )
        .replace("            ['tailscale', ui.preview('tailscale')],\n", "")
}

fn sunset_140() -> String {
    sunset_141()
        .replace("'1.4.1'", "'1.4.0'")
        .replace("'pill', nav)", "'pill')")
}

fn sunset_130() -> String {
    sunset_140()
        .replace("'1.4.0'", "'1.3.0'")
        .replace("  dashboardScroll: false,\n", "")
        .replace(SUNSET_SERVICES, "ui.slot('services')")
}

fn sunset_122() -> String {
    sunset_130()
        .replace("'1.3.0'", "'1.2.2'")
        .replace("            ['portrait', ui.preview('portrait')],\n", "")
}

fn sunset_121() -> String {
    let source = sunset_122();
    let traffic = source.rfind("    const traffic = ui.stack(").unwrap()
        ..source.find("    const services =").unwrap();
    source.replace("'1.2.2'", "'1.2.1'").replace(
        &source[traffic],
        r#"    const curves = ui.row(
      { align: 'stretch', gap: compact ? 12 : 20, grow: true },
      ui.stack({ grow: true }, ui.chart('area', compact ? 86 : 110, true)),
      divider,
      ui.stack({ grow: true }, ui.chart('uploadArea', compact ? 86 : 110, true))
    )
    const traffic = ui.stack(
      { grow: true, gap: compact ? 14 : 24 },
      ui.row(
        { align: 'stretch', gap: compact ? 10 : 20 },
        ui.counter('download'),
        divider,
        ui.counter('upload'),
        divider,
        ui.counter('connections')
      ),
      ui.when(
        'running',
        curves,
        ui.stack(
          {
            bg: 'surface',
            radius: 12,
            height: compact ? 84 : 116,
            gap: 6,
            justify: 'center',
            align: 'center'
          },
          ui.text('暂无实时流量', 'ink', 16, true),
          ui.text('启动内核后显示下载和上传速率曲线', 'muted', 13)
        )
      )
    )
"#,
    )
}

fn sunset_120() -> String {
    let source = sunset_121();
    let curves = source.find("    const curves =").unwrap()
        ..source.rfind("    const traffic = ui.stack(").unwrap();
    source
        .replace(&source[curves], "")
        .replace("'1.2.1'", "'1.2.0'")
        .replace(
            "        curves,",
            "        ui.chart('area', compact ? 86 : 110, true),",
        )
        .replace("下载和上传速率曲线", "下载速率曲线")
}

pub(crate) fn sunset_111() -> String {
    sunset_120()
        .replace("'1.2.0'", "'1.1.1'")
        .replace("ui.slot('node')", "ui.slot('engine')")
        .replace("ui.slot('exit')", "ui.slot('currentRoute')")
        .replace(
            "ui.stack({ widthPercent: 40 }, ui.slot('services'))",
            "ui.stack({ widthPercent: 40, gap: compact ? 12 : 22, justify: 'between' }, ui.slot('quota'), ui.slot('routes'))",
        )
}

// Recreate the published 1.1.0 layouts only in tests, including both settings
// branches. Keep the original captions because upgrade_sunset checks the
// compiled layout digest. The order and switch value live outside the plugin.
fn sunset_110() -> String {
    sunset_111()
        .replace("'1.1.1'", "'1.1.0'")
        .replace("  pages: {", "  settings: { details: { label: '显示卡片预览', default: true } }, pages: {")
        .replace("const rows =", r#"const captions = {
            rules: '查看分流条件与目标策略', traffic: '按时间和进程查看用量', overrides: '管理全局和订阅覆写',
            dns: '设置上游服务器与解析策略', sniffer: '识别连接中的目标域名', core: '切换内核与配置端口',
            proxy: '设置代理方式与绕过列表', tun: '配置协议栈和路由', 'custom:preferences': '调整顶部栏与卡片预览'
        }; const rows ="#)
        .replace("...cards.map(", r#"...cards.map(([to, preview]) => [to,
            ui.when('setting:details', preview, ui.text(captions[to], 'muted', 13))
        ]).map("#)
        .replace("return [ui.card(ui.navOrder())]", r#"return [ui.row(
            { gap: 16, align: 'start' }, ui.card({ grow: true }, ui.navOrder()),
            ui.stack({ widthPercent: 40, gap: 14 },
                ui.card(ui.text('「更多」页的卡片', 'ink', 16, true), ui.setting('details'),
                    ui.text('关闭后显示功能简介，下方以规则卡为例。', 'muted', 13)),
                ui.card({ to: 'rules' }, ui.when('setting:details', ui.preview('rules'),
                    ui.text('查看分流条件与目标策略', 'muted', 13)))
            ))]"#)
}

#[test]
fn fresh_library_uses_sunset_and_respects_saved_choices() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let fresh = Store::load(dir.path())?;
    assert_eq!(fresh.active().id, "example.sunset");
    assert!(!dir.path().join(STORE).exists());
    let classic = fresh.select(&BUILTINS[0]);
    classic.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, classic);
    let colored = fresh.select(&BUILTINS[1]).select(fresh.active());
    colored.save(dir.path())?;
    let restored = Store::load(dir.path())?;
    assert_eq!(restored.classic(), &BUILTINS[1]);
    assert_eq!(restored.remove(&restored.active).active(), &BUILTINS[1]);
    fresh.remove(&fresh.active).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, Store::default());
    Ok(())
}

#[test]
fn author_code_is_compiled_once_and_only_data_is_installed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("test.theme.js");
    std::fs::write(&path, TIDE)?;
    let plugin = inspect(&path)?;
    let layouts = plugin.layouts.as_ref().unwrap();
    assert_ne!(layouts.compact, layouts.wide);
    assert!(matches!(plugin.chart, Plot::Custom(_)));
    let shell = plugin.shell.as_ref().unwrap();
    assert_ne!(shell.wide, shell.compact);
    assert!(
        shell
            .wide
            .pages
            .contains_key(&crate::engine::events::Page::Proxies)
    );
    let installed = Store::default().select(&plugin);
    installed.save(dir.path())?;
    std::fs::remove_file(path)?;
    let text = std::fs::read_to_string(dir.path().join(STORE))?;
    assert!(!text.contains("defineTheme"));
    let restored = Store::load(dir.path())?;
    assert_eq!(restored.active(), &plugin);
    let updated = compiler::compile(&TIDE.replace("1.0.0", "1.1.0"))?;
    let replaced = restored.select(&updated);
    assert_eq!(replaced.plugins.len(), 1);
    assert_eq!(replaced.active().version, "1.1.0");
    let fallback = replaced.remove(&updated.id);
    assert_eq!(fallback.active(), &BUILTINS[0]);
    assert!(fallback.plugins.is_empty());
    for preset in BUILTINS.iter() {
        let saved = restored.select(preset);
        saved.save(dir.path())?;
        let after = Store::load(dir.path())?;
        assert_eq!(after.active(), preset);
        assert_eq!(after.plugins.len(), 1);
    }
    Ok(())
}

#[test]
fn malformed_plugins_are_rejected_before_saving() -> Result<()> {
    for source in [
        "invalid(".to_owned(),
        "defineTheme({})".into(),
        TIDE.replace("apiVersion: 1", "apiVersion: 2"),
        TIDE.replace("example.tidal", "builtin:classic"),
        TIDE.replace("16px", "90px"),
        TIDE.replace("ui.slot('switches')", "ui.slot('modes')"),
        TIDE.replace("ui.slot('switches')", "ui.nav('unknown')"),
        TIDE.replace("ui.slot('switches')", "ui.chart('lines', 900)"),
        TIDE.replace("ui.slot('switches')", "ui.page()"),
        TIDE.replace(
            "ui.slot('switches')",
            "ui.row(...Array(25).fill(ui.metric('mode')))",
        ),
        TIDE.replace("ui.page()", "ui.spacer()"),
        TIDE.replace("ui.page()", "ui.row(ui.page(),ui.page())"),
        TIDE.replace("width: 218", "width: 4000"),
        TIDE.replace("down, 2.5", "down, 200"),
        TIDE.replace("0.59, -0.56", "0.59, -4"),
        TIDE.replace("#194ded", "banana"),
        format!("{TIDE}\ndefineTheme({{}})"),
    ] {
        assert!(
            compiler::compile(&source).is_err(),
            "unexpected valid plugin: {source}"
        );
    }
    let dir = tempfile::tempdir()?;
    let store = Store::default().select(&compiler::compile(TIDE)?);
    store.save(dir.path())?;
    let mut invalid = store.clone();
    invalid.plugins[0].name.clear();
    assert!(invalid.save(dir.path()).is_err());
    assert_eq!(Store::load(dir.path())?, store);
    Ok(())
}

#[test]
fn theme_context_is_bounded_and_does_not_expose_host_apis() -> Result<()> {
    compiler::compile(&format!(
        "if (typeof process !== 'undefined' || typeof require !== 'undefined' || typeof fetch !== 'undefined' || typeof navigator !== 'undefined') throw Error();\n{TIDE}"
    ))?;
    let start = std::time::Instant::now();
    assert!(compiler::compile("for (;;) {}").is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    Ok(())
}

#[test]
fn bundled_examples_use_the_same_contract_as_external_scripts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    assert_eq!(EXAMPLES.len(), 4);
    for (example, expected) in EXAMPLES.iter() {
        let file = dir.path().join(example.filename());
        export_example(*example, &file)?;
        assert_eq!(inspect(&file)?, *expected);
        assert!(expected.shell.is_some() && expected.nodes.is_some());
    }
    let file = dir.path().join("unrelated.js");
    std::fs::write(&file, include_str!("../../../../themes/minimal.theme.js"))?;
    let plugin = inspect(&file)?;
    assert!(plugin.shell.is_some() && plugin.layouts.is_none());
    let installed = Store::default().select(&plugin);
    installed.save(dir.path())?;
    std::fs::write(&file, "throw Error('changed after install')")?;
    assert_eq!(Store::load(dir.path())?, installed);
    std::fs::write(&file, vec![b' '; 128 * 1024 + 1])?;
    assert!(inspect(&file).is_err());
    std::fs::write(&file, [0xff])?;
    assert!(inspect(&file).is_err());
    assert!(export_example(Example::Pulse, &dir.path().join("config.yaml")).is_err());
    Ok(())
}

#[test]
fn invalid_window_and_node_templates_fail_before_preview() {
    for (from, to) in [
        ("'state', 'name', 'protocol'", "'state', 'state', 'name'"),
        ("compact ? 1 : 2", "compact ? 0 : 2"),
        ("ui.page()", "ui.when('dark',ui.page(),ui.spacer())"),
        ("proxies: ui.row", "themes: ui.row"),
        ("ui.slot('power')", "ui.page()"),
    ] {
        let js = TIDE.replace(from, to);
        assert_ne!(js, TIDE, "test fixture missing {from}");
        assert!(compiler::compile(&js).is_err(), "accepted {to}");
    }
    let e = compiler::compile("throw Error('bad layout')").unwrap_err();
    assert!(e.to_string().contains("bad layout"));
}

#[test]
fn navigation_options_round_trip_without_changing_legacy_links() -> Result<()> {
    let source = include_str!("../../../../themes/minimal.theme.js");
    let theme = compiler::compile(&source.replace(
        "ui.slot('brand')",
        r#"ui.nav('overview'), ui.nav('profiles', 'pill', {
            ring: compact ? 'none' : 'selected', ringWidth: compact ? 0.5 : 6,
            radius: compact ? 0 : 64, ringColor: 'ring', hoverRingColor: 'accent',
            hoverBg: 'tint', transitionMs: compact ? 0 : 1000
        }), ui.nav('settings', 'button', {ring: compact ? 'hover' : 'always'})"#,
    ))?;
    let shell = theme.shell.as_ref().unwrap();
    for compact in [false, true] {
        let top = &shell.at(compact).top;
        assert_eq!(
            serde_json::to_value(&top[0])?,
            serde_json::json!({"type":"link", "page":"overview", "style":"tab"})
        );
        let Widget::Link { options, .. } = &top[1] else {
            panic!("expected a navigation link")
        };
        assert_eq!(
            *options,
            Some(NavOptions {
                ring: Some(if compact {
                    NavRing::None
                } else {
                    NavRing::Selected
                }),
                ring_width: Some(if compact { 0.5 } else { 6. }),
                radius: Some(if compact { 0 } else { 64 }),
                ring_color: Some(Tone::Ring),
                hover_ring_color: Some(Tone::Accent),
                hover_bg: Some(Tone::Tint),
                transition_ms: Some(if compact { 0 } else { 1000 }),
            })
        );
    }
    let dir = tempfile::tempdir()?;
    let store = Store::default().select(&theme);
    store.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, store);
    let mut invalid = serde_json::to_value(&store)?;
    invalid["plugins"][0]["shell"]["compact"]["top"][1]["options"]["ringWidth"] = 0.into();
    std::fs::write(dir.path().join(STORE), serde_json::to_vec(&invalid)?)?;
    assert!(Store::load(dir.path()).is_err());
    Ok(())
}

#[test]
fn navigation_options_are_checked_in_nested_and_responsive_layouts() {
    let source = include_str!("../../../../themes/minimal.theme.js");
    for options in [
        "compact ? {ringWidth: 0.49} : {ring: 'hover'}",
        "compact ? {ring: 'always'} : {ringWidth: 6.1}",
        "{ringWidth: NaN}",
        "{radius: Infinity}",
        "{radius: 65}",
        "{radius: 1.5}",
        "{transitionMs: -1}",
        "{transitionMs: 1001}",
        "{ring: 'focus'}",
        "{ringColor: '#ff924e'}",
        "{hoverBg: 'unknown'}",
        "{hoverringColor: 'ring'}",
        "[]",
    ] {
        let js = source.replace("ui.nav(page)", &format!("ui.nav(page, 'tab', {options})"));
        assert!(compiler::compile(&js).is_err(), "accepted {options}");
    }
}

#[test]
fn only_unmodified_sunset_gets_the_new_pages() -> Result<()> {
    use crate::engine::events::Page;
    let dir = tempfile::tempdir()?;
    let source = Example::Sunset.source();
    let current = compiler::compile(source)?;
    let previous = sunset_111()
        .replace("'1.1.1'", "'1.0.1'")
        .replace("        ui.nav('custom:more', 'pill'),\n", "");
    let previous = format!(
        "{}{}",
        previous.split_once("  pages: {").unwrap().0,
        &previous[previous.find("  dashboard({").unwrap()..]
    );
    let mut old = compiler::compile(&previous.replace("'1.0.1'", "'1.0.0'").replace(
        "'connections', 'settings'",
        "'connections', 'logs', 'settings'",
    ))?;
    let has_logs = |frame: &Frame| {
        frame.top.iter().any(|w| {
            matches!(
                w,
                Widget::Link {
                    page: Destination::Builtin(Page::Logs),
                    ..
                }
            )
        })
    };
    for compact in [false, true] {
        assert!(has_logs(old.shell.as_ref().unwrap().at(compact)));
        assert!(!has_logs(current.shell.as_ref().unwrap().at(compact)));
    }
    let tidal = compiler::compile(TIDE)?;
    assert!(has_logs(&tidal.shell.as_ref().unwrap().wide));
    let base = Store::default().select(&tidal);
    let before_mitm = compiler::compile(&sunset_160())?;
    base.select(&before_mitm).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let before_more = compiler::compile(&sunset_151())?;
    base.select(&before_more).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    // Pre-02539633 installs saved Sunset 1.5.1 with the legacy default service
    // order (`chatgpt, claude, discord, bilibili`) and without `mitm` in
    // `settingsPage`. Unmodified copies must still auto-upgrade to current,
    // while user-customized copies must remain untouched.
    let mut legacy_151 = before_more.clone();
    if let Some(items) = &mut legacy_151.settings_page {
        items.retain(|item| *item != SettingsItem::Link(Destination::Builtin(Page::Mitm)));
    }
    fn set_legacy_services(widget: &mut Widget) {
        use crate::engine::probe::Target;
        match widget {
            Widget::Slot {
                name: Slot::Services,
                options: Some(opts),
            } => {
                opts.items = [
                    Target::ChatGpt,
                    Target::Claude,
                    Target::Discord,
                    Target::Bilibili,
                ]
                .into_iter()
                .map(ServiceId::Builtin)
                .collect();
            }
            Widget::Row { children, .. }
            | Widget::Stack { children, .. }
            | Widget::Card { children, .. }
            | Widget::Section { children, .. } => children.iter_mut().for_each(set_legacy_services),
            Widget::Banner { content, .. } => set_legacy_services(content),
            Widget::When { yes, no, .. } => {
                set_legacy_services(yes);
                set_legacy_services(no);
            }
            _ => {}
        }
    }
    if let Some(layouts) = &mut legacy_151.layouts {
        for widget in layouts.wide.iter_mut().chain(layouts.compact.iter_mut()) {
            set_legacy_services(widget);
        }
    }
    base.select(&legacy_151).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let mut modified_legacy_151 = legacy_151;
    modified_legacy_151.css_vars["dark"]["ring"] = "#123456".into();
    let custom_legacy = base.select(&modified_legacy_151);
    custom_legacy.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, custom_legacy);
    let before_plugins = compiler::compile(&sunset_150())?;
    base.select(&before_plugins).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let before_mesh = compiler::compile(&sunset_141())?;
    base.select(&before_mesh).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let mut before_tint = compiler::compile(&sunset_140())?;
    let mut prefs = Preferences {
        order: before_tint.navigation(),
        services: vec![ServiceId::Builtin(crate::engine::probe::Target::Google)],
        ..Default::default()
    };
    prefs.order.rotate_right(1);
    let saved = base.with_preferences(&before_tint, prefs);
    saved.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, saved.select(&current));
    before_tint.css_vars["dark"]["ring"] = "#abcd12".into();
    let customized = saved.select(&before_tint);
    customized.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, customized);
    let previous_sunset = compiler::compile(&sunset_130())?;
    assert!(previous_sunset.dashboard_scroll.is_none());
    base.select(&previous_sunset).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let before_portrait = compiler::compile(&sunset_122())?;
    base.select(&before_portrait).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let dual_chart = compiler::compile(&sunset_121())?;
    base.select(&dual_chart).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let single_chart = compiler::compile(&sunset_120())?;
    base.select(&single_chart).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let published = compiler::compile(&sunset_111())?;
    base.select(&published).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    let recent = compiler::compile(&previous)?;
    assert!(recent.pages.is_empty());
    base.select(&recent).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    base.select(&old).save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, base.select(&current));
    old.name = "我的日落".into();
    let custom = base.select(&old);
    custom.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, custom);
    Ok(())
}

#[test]
fn sunset_upgrade_keeps_the_navigation_and_removes_only_its_retired_option() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut old = compiler::compile(&sunset_110())?;
    let current = compiler::compile(Example::Sunset.source())?;
    let mut order = old.navigation();
    order.rotate_right(1);
    let mut prefs = Preferences {
        order,
        settings: BTreeMap::from([("details".into(), false)]),
        ..Default::default()
    };
    let original = Store::default().with_preferences(&old, prefs.clone());
    original.save(dir.path())?;
    let upgraded = Store::load(dir.path())?;
    prefs.settings.clear();
    assert_eq!(upgraded, Store::default().with_preferences(&current, prefs));
    upgraded.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, upgraded);
    old.pages.get_mut("preferences").unwrap().title = "我的布局".into();
    let fork = original.select(&old);
    fork.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, fork);
    Ok(())
}

#[test]
fn sunset_round_trips_and_validates_layout_extensions() -> Result<()> {
    let source = include_str!("../../../../themes/sunset.theme.js");
    let plugin = compiler::compile(source)?;
    assert!(plugin.full_bleed);
    assert_eq!(plugin.dashboard_scroll, Some(false));
    let layout = plugin.layouts.as_ref().unwrap();
    for items in [&layout.compact, &layout.wide] {
        assert!(matches!(
            items[0],
            Widget::Banner {
                artwork: Artwork::Sunset,
                ..
            }
        ));
        assert!(items.iter().any(Widget::needs_routes));
    }
    let dir = tempfile::tempdir()?;
    let store = Store::default().select(&plugin);
    store.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, store);
    for (from, to) in [
        ("'sunset',", "'file:///tmp/background.jpg',"),
        ("dashboardScroll: false", "dashboardScroll: 0"),
        ("widthPercent: 40", "widthPercent: 101"),
        ("widthPercent: 30", "widthPercent: 30, width: 5"),
        ("ui.slot('brand')", "ui.slot('routes')"),
        ("ui.slot('brand')", "ui.slot('node')"),
        ("ui.slot('brand')", "ui.slot('exit')"),
        ("ui.slot('brand')", "ui.slot('services')"),
        ("ui.slot('exit')", "ui.slot('services')"),
        ("ui.slot('node')", "ui.banner('sunset', ui.slot('engine'))"),
        ("ui.counter('uploadCard')", "ui.counter('profile')"),
        (
            "ui.counter('uploadCard')",
            "ui.counter('uploadCard'), ui.chart('area'), ui.chart('area')",
        ),
    ] {
        let js = source.replace(from, to);
        assert_ne!(source, js);
        assert!(
            compiler::compile(&js).is_err(),
            "unexpected valid widget: {to}"
        );
    }
    Ok(())
}

#[test]
fn author_guide_examples_compile_with_the_import_runtime() -> Result<()> {
    let mut scripts = include_str!("../../../../themes/README.md")
        .split("```js")
        .skip(1)
        .map(|s| s.split_once("```").unwrap().0);
    let plugin = scripts.next().unwrap();
    let graph = scripts.next().unwrap();
    let example = compiler::compile(plugin)?;
    assert!(example.shell.is_some() && example.layouts.is_some());
    let with_chart = plugin.replace("apiVersion: 1,", "apiVersion: 1, chart: draw,");
    assert!(matches!(
        compiler::compile(&format!("{graph}\n{with_chart}"))?.chart,
        Plot::Custom(_)
    ));
    let pages = compiler::compile(scripts.next().unwrap())?;
    assert_eq!(pages.pages["more"].title, "更多");
    assert!(pages.settings["details"].default);
    assert_eq!(pages.navigation().len(), 2);
    assert!(scripts.next().is_none());
    Ok(())
}

#[test]
fn custom_pages_only_subscribe_to_connection_totals_when_used() -> Result<()> {
    let source = Example::Sunset.source();
    let theme = compiler::compile(source)?;
    assert!(!theme.needs_summary(0) && !theme.needs_summary(1));
    let totals = compiler::compile(&source.replace(
        "ui.preview('dns')",
        "compact ? ui.value('connections') : ui.preview('dns')",
    ))?;
    assert!(totals.needs_summary(0));
    assert!(!totals.needs_summary(1));
    let shared = compiler::compile(&source.replace("ui.slot('brand')", "ui.metric('memory')"))?;
    assert!(shared.needs_summary(0) && shared.needs_summary(1));
    Ok(())
}

#[test]
fn custom_pages_validate_references_and_actions_in_both_layouts() {
    let source = sunset_110();
    for (before, after) in [
        ("'custom:more'", "'custom:unknown'"),
        ("'custom:preferences'", "'preferences'"),
        ("title: '主题设置'", "title: '更多'"),
        ("preferences: {", "'bad id': {"),
        ("icon: 'grid'", "icon: 'unavailable'"),
        ("ui.setting('details')", "ui.setting('unknown')"),
        ("'setting:details'", "'setting:unknown'"),
        (
            "ui.setting('details')",
            "ui.setting('details'), ui.setting('details')",
        ),
        ("ui.navOrder()", "ui.navOrder(), ui.navOrder()"),
        ("'connections', 'settings'", "'connections', 'connections'"),
        ("ui.slot('brand')", "ui.navOrder()"),
        ("ui.navOrder()", "ui.page()"),
        ("to: 'rules'", "to: null"),
        (
            "ui.preview('dns')",
            "ui.when('dark', ui.text('OK'), ui.nav('dns'))",
        ),
        (
            "ui.preview('dns')",
            "ui.card({ to: 'dns' }, ui.text('DNS'))",
        ),
        ("ui.preview('dns')", "ui.slot('power')"),
        ("ui.preview('dns')", "ui.setting('details')"),
        (
            "ui.preview('dns')",
            "compact ? ui.preview('dns') : ui.page()",
        ),
        (
            "ui.preview('dns')",
            "compact ? ui.nav('rules') : ui.preview('dns')",
        ),
    ] {
        let invalid = source.replace(before, after);
        assert_ne!(invalid, source, "fixture missing {before}");
        assert!(compiler::compile(&invalid).is_err(), "accepted {after}");
    }
}

#[test]
fn custom_pages_limit_settings_and_pages() -> Result<()> {
    let mut theme = compiler::compile(&sunset_110())?;
    let option = theme.settings["details"].clone();
    for n in 1..=16 {
        theme.settings.insert(format!("opt{n}"), option.clone());
    }
    assert!(theme.validate().is_err());
    theme.settings.remove("opt16");
    let mut page = theme.pages["preferences"].clone();
    for n in 1..=10 {
        page.title = format!("项目 {n}");
        theme.pages.insert(format!("page{n}"), page.clone());
    }
    theme.validate()?;
    page.title = "额外页面".to_owned();
    theme.pages.insert("another".into(), page);
    assert!(theme.validate().is_err());
    Ok(())
}

#[test]
fn theme_preferences_follow_stable_ids_and_are_removed_with_the_plugin() -> Result<()> {
    use crate::engine::events::Page;
    let root = tempfile::tempdir()?;
    let original = compiler::compile(&sunset_110())?;
    let more = Destination::Custom("custom:more".into());
    let mut order = original.navigation();
    order.rotate_right(1);
    assert_eq!(order[0], more);
    let prefs = Preferences {
        order,
        settings: BTreeMap::from([("details".into(), false)]),
        ..Default::default()
    };
    let saved = Store::default().with_preferences(&original, prefs.clone());
    let mut fork = original.clone();
    fork.id = "local.fork".into();
    let other = saved.select(&fork);
    assert!(other.preferences(&fork).setting(&fork, "details"));
    assert!(other.preferences(&fork).order.is_empty());
    assert_eq!(other.select(&original).preferences(&original), prefs);

    let mut newer = compiler::compile(
        &sunset_110()
            .replace("'connections', 'settings'", "'traffic', 'settings'")
            .replace("details", "panels"),
    )?;
    let mut page = newer.pages["preferences"].clone();
    page.title = "新增页面".into();
    newer.pages.insert("another".into(), page);
    assert_ne!(more.resolve(&original), more.resolve(&newer));
    other.select(&newer).save(root.path())?;
    let loaded = Store::load(root.path())?;
    let prefs = loaded.preferences(loaded.active());
    assert!(prefs.settings.is_empty());
    assert_eq!(prefs.order[0], more);
    assert_eq!(
        prefs.order.last(),
        Some(&Destination::Builtin(Page::Traffic))
    );
    assert!(
        !prefs
            .order
            .contains(&Destination::Builtin(Page::Connections))
    );
    let removed = loaded.remove(&original.id);
    removed.save(root.path())?;
    assert_eq!(removed.preferences(&original), Preferences::default());
    assert_eq!(removed.plugins, [fork]);
    Ok(())
}

#[test]
fn service_layout_round_trips_and_only_accepts_builtin_services() -> Result<()> {
    use crate::engine::probe::Target;
    let source = Example::Sunset.source();
    let compile = |options: &str| {
        compiler::compile(
            &source.replace(SUNSET_SERVICES, &format!("ui.slot('services', {options})")),
        )
    };
    let all = serde_json::to_string(&Target::SERVICES)?;
    let theme = compile(&format!(
        "{{ items: {all}, columns: 4, showRegion: false, iconSize: 20, fontSize: 14 }}"
    ))?;
    let dir = tempfile::tempdir()?;
    let store = Store::default().select(&theme);
    store.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, store);
    for invalid in [
        "{items: []}",
        "{items: ['github'], limit: 0}",
        "{items: ['github'], limit: 2}",
        "{items: ['github', 'github']}",
        "{items: ['exit']}",
        "{items: ['custom:openai-api']}",
        "{items: ['https://example.org']}",
        "{columns: 0}",
        "{columns: 5}",
        "{gap: 65}",
        "{iconSize: 0}",
        "{fontSize: 25}",
        "{showIP: false}",
    ] {
        assert!(compile(invalid).is_err(), "{invalid}");
    }
    assert!(
        compiler::compile(&source.replace("ui.slot('node')", "ui.slot('node', {columns: 2})"))
            .is_err()
    );
    Ok(())
}

#[test]
fn preferences_preserve_custom_service_ids_across_save_and_load() -> Result<()> {
    use crate::engine::probe::Target;
    let dir = tempfile::tempdir()?;
    let sunset = compiler::compile(Example::Sunset.source())?;
    let custom_a = ServiceId::custom("openai-api")?;
    let custom_b = ServiceId::custom("cursor_ide")?;
    let prefs = Preferences {
        services: vec![
            custom_a.clone(),
            ServiceId::Builtin(Target::Google),
            custom_b.clone(),
        ],
        ..Default::default()
    };
    let store = Store::default().with_preferences(&sunset, prefs);
    store.save(dir.path())?;
    let loaded = Store::load(dir.path())?;
    assert_eq!(loaded, store);
    let saved_services = &loaded.preferences(loaded.active()).services;
    assert_eq!(saved_services[0], custom_a);
    assert_eq!(saved_services[1], ServiceId::Builtin(Target::Google));
    assert_eq!(saved_services[2], custom_b);
    assert_eq!(saved_services.len(), Target::SERVICES.len() + 2);

    // Forward-compatible load of a saved JSON subset containing custom IDs and
    // only a partial list of built-in targets appends missing built-ins cleanly.
    let mut raw: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("themes.json"))?)?;
    raw["preferences"][&sunset.id]["services"] = serde_json::json!(["custom:openai-api", "github"]);
    std::fs::write(dir.path().join("themes.json"), serde_json::to_vec(&raw)?)?;
    let migrated = Store::load(dir.path())?;
    let order = &migrated.preferences(migrated.active()).services;
    assert_eq!(order[0], custom_a);
    assert_eq!(order[1], ServiceId::Builtin(Target::GitHub));
    assert_eq!(order.len(), Target::SERVICES.len() + 1);
    Ok(())
}

fn data_uri(mime: &str, bytes: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

#[test]
fn theme_cover_import_and_reload() -> Result<()> {
    use image::{ImageFormat, RgbImage};
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("cover.theme.js");
    let source =
        |uri: &str| TIDE.replace("defineTheme({", &format!("defineTheme({{cover:'{uri}',"));
    for (mime, format) in [
        ("image/png", ImageFormat::Png),
        ("image/jpeg", ImageFormat::Jpeg),
        ("image/webp", ImageFormat::WebP),
    ] {
        let mut bytes = std::io::Cursor::new(Vec::new());
        RgbImage::new(48, 24).write_to(&mut bytes, format)?;
        let uri = data_uri(mime, bytes.get_ref());
        std::fs::write(&file, source(&uri))?;
        let plugin = inspect(&file)?;
        let installed = Store::default().select(&plugin);
        installed.save(dir.path())?;
        std::fs::remove_file(&file)?;
        let restored = Store::load(dir.path())?;
        assert_eq!(
            restored.active().cover.as_ref().unwrap().uri().as_ref(),
            uri
        );
    }
    let big = data_uri(
        "image/jpeg",
        include_bytes!("../../../../assets/sunset.jpg"),
    );
    std::fs::write(&file, source(&big))?;
    assert!(inspect(&file)?.cover.is_some());
    assert!(compiler::compile(TIDE)?.cover.is_none());
    Ok(())
}

#[test]
fn theme_cover_rejects_external_and_invalid_images() -> Result<()> {
    let mut oversized = std::io::Cursor::new(Vec::new());
    image::RgbImage::new(2561, 1).write_to(&mut oversized, image::ImageFormat::Png)?;
    for uri in [
        "https://example.org/image.png".to_owned(),
        "file:///tmp/cover.png".to_owned(),
        "data:image/svg+xml;base64,PHN2Zy8+".to_owned(),
        "data:image/png;base64,not-base64".to_owned(),
        "data:image/webp;base64,UklGRg==".to_owned(),
        data_uri(
            "image/png",
            include_bytes!("../../../../assets/sunset-preview.jpg"),
        ),
        data_uri("image/png", oversized.get_ref()),
        data_uri("image/jpeg", &vec![0; 512 * 1024 + 1]),
    ] {
        let source = TIDE.replace("defineTheme({", &format!("defineTheme({{cover:'{uri}',"));
        assert!(compiler::compile(&source).is_err());
    }
    Ok(())
}

#[test]
fn settings_page_can_filter_reorder_and_link_without_receiving_values() -> Result<()> {
    let source = |script: &str| {
        sunset_141().replace(
            "  pages: {",
            &format!("  settingsPage(items) {{ {script} }},\n  pages: {{"),
        )
    };
    let old = compiler::compile(&sunset_141())?;
    assert!(old.settings_page.is_none());
    let all = compiler::compile(&source("return items"))?;
    assert_eq!(all.settings_page.as_deref(), Some(DEFAULT_SETTINGS));
    let custom = compiler::compile(&source(
        "return ['custom:more', 'dns', ...items.filter(i => i === 'appearance' || i === 'about').reverse()]",
    ))?;
    assert_eq!(
        serde_json::to_value(&custom.settings_page)?,
        serde_json::json!(["custom:more", "dns", "about", "appearance"])
    );
    let store = Store::default().select(&custom);
    let dir = tempfile::tempdir()?;
    store.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, store);
    for script in [
        "return null",
        "return []",
        "return ['settings']",
        "return ['missing']",
        "return ['custom:unknown']",
        "return ['dns', 'dns']",
        "return [...items, 'tailscale']",
    ] {
        assert!(compiler::compile(&source(script)).is_err(), "{script}");
    }
    Ok(())
}

#[test]
fn system_native_theme_and_backdrop_options_validate_and_round_trip() -> Result<()> {
    let system = compiler::compile(Example::System.source())?;
    assert_eq!(system.id, "example.system");
    assert!(system.system_accent);
    assert_eq!(system.window_backdrop, Some(WindowBackdrop::Window));
    let shell = system.shell.as_ref().expect("system theme has shell");
    assert_eq!(shell.wide.top_bar, Some(false));
    assert!(shell.wide.sidebar.is_some());

    let dir = tempfile::tempdir()?;
    let store = Store::default().select(&system);
    store.save(dir.path())?;
    assert_eq!(Store::load(dir.path())?, store);

    let invalid_alpha = Example::System
        .source()
        .replace("bgAlpha: 0.16", "bgAlpha: 1.5");
    assert!(compiler::compile(&invalid_alpha).is_err());
    Ok(())
}
