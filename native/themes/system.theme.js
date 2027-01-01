/* global defineTheme */
// macOS 液态玻璃主题：无顶栏全高通透设计、左下角集中控制区、边缘状态引导与 Liquid Glass Bento 卡片。
defineTheme({
  apiVersion: 1,
  id: 'example.system',
  name: '系统原生',
  author: 'Clash Club',
  version: '1.5.4',
  systemAccent: true,
  windowBackdrop: 'window',
  fullBleed: true,
  chart: 'wave',
  cssVars: {
    theme: { radius: '12px' },
    light: {
      background: '#f5f5f7',
      card: '#ffffff',
      foreground: '#1d1d1f',
      primary: '#0066cc',
      'primary-foreground': '#ffffff',
      'muted-foreground': '#5a5a60',
      border: '#d8d8de',
      sidebar: '#ececef',
      'sidebar-foreground': '#1d1d1f',
      'sidebar-accent': '#ffffff',
      'chart-2': '#28cd41'
    },
    dark: {
      background: '#1c1c1e',
      card: '#252528',
      foreground: '#f5f5f7',
      primary: '#0066dc',
      'primary-foreground': '#ffffff',
      'muted-foreground': '#a8a8b2',
      border: '#3e3e42',
      sidebar: '#232326',
      'sidebar-foreground': '#f5f5f7',
      'sidebar-accent': '#444448',
      'chart-2': '#30d158'
    }
  },
  shell({ ui, compact }) {
    /** @type {ThemeNavOptions} */
    const nav = { ring: 'none', radius: 8, hoverBg: 'tint', transitionMs: 80 }
    /** @type {ThemePage[]} */
    const primaryPages = ['overview', 'proxies', 'profiles', 'connections']
    /** @type {ThemePage[]} */
    const analysisPages = ['rules', 'traffic', 'portrait', 'logs']
    /** @type {ThemePage[]} */
    const networkPages = ['proxy', 'tun', 'dns', 'sniffer', 'mitm', 'tailscale']
    /** @type {ThemePage[]} */
    const kernelPages = ['providers', 'overrides', 'plugins', 'core']
    const sidebar = compact
      ? ui.stack(
          {
            width: 60,
            backdrop: 'sidebar',
            backdropBlending: 'behindWindow',
            align: 'center',
            padding: 8,
            gap: 4
          },
          ui.stack(
            { grow: true, scroll: true, align: 'center', gap: 4 },
            ...primaryPages.map((p) => ui.nav(p, 'icon', nav)),
            ...analysisPages.map((p) => ui.nav(p, 'icon', nav))
          ),
          ui.slot('commands'),
          ui.slot('themes'),
          ui.slot('pin'),
          ui.nav('settings', 'icon', nav)
        )
      : ui.stack(
          {
            width: 220,
            backdrop: 'sidebar',
            backdropBlending: 'behindWindow',
            padding: 12,
            gap: 6
          },
          ui.row(
            { align: 'center', gap: 8, padding: 4 },
            ui.slot('brand'),
            ui.spacer(),
            ui.value('status', 'good', 12, true)
          ),
          ui.stack(
            { grow: true, scroll: true, gap: 4 },
            ...primaryPages.map((p) => ui.nav(p, 'sidebar', nav)),
            ui.stack({ height: 4 }, ui.spacer()),
            ui.section(
              { title: '分析与规则', expanded: true },
              ...analysisPages.map((p) => ui.nav(p, 'sidebar', nav))
            ),
            ui.section(
              { title: '网络与接管', expanded: false },
              ...networkPages.map((p) => ui.nav(p, 'sidebar', nav))
            ),
            ui.section(
              { title: '内核与扩展', expanded: false },
              ...kernelPages.map((p) => ui.nav(p, 'sidebar', nav))
            )
          ),
          ui.stack(
            { gap: 6, padding: 2 },
            ui.slot('subscription'),
            ui.nav('settings', 'sidebar', nav)
          )
        )
    return {
      topBar: false,
      sidebar,
      body: ui.stack(
        {
          grow: true,
          backdrop: 'underWindowBackground',
          backdropBlending: 'behindWindow'
        },
        ui.page()
      )
    }
  },
  nodes({ compact }) {
    return { columns: compact ? 1 : 2, fields: ['state', 'name', 'protocol'] }
  },
  dashboard({ ui, compact }) {
    /** @type {ThemeBox} */
    const glassCard = {
      glass: 'regular',
      bg: 'surface',
      bgAlpha: 0.16,
      border: 'border',
      padding: 16,
      radius: 12
    }
    const header = ui.row(
      { align: 'center', gap: 10 },
      ui.text('概览', 'ink', 18, true),
      ui.value('profile', 'muted', 13, false),
      ui.spacer(),
      ui.slot('commands'),
      ui.slot('themes'),
      ui.slot('pin')
    )
    const kpis = ui.row(
      { gap: 12, align: 'stretch' },
      ui.counter('downloadCard', {
        glass: 'regular',
        bg: 'surface',
        bgAlpha: 0.16,
        border: 'border',
        radius: 12,
        padding: 14,
        chartHeight: 42,
        hoverAlpha: 0.14
      }),
      ui.counter('uploadCard', {
        glass: 'regular',
        bg: 'surface',
        bgAlpha: 0.16,
        border: 'border',
        radius: 12,
        padding: 14,
        chartHeight: 42,
        hoverAlpha: 0.14
      }),
      ui.card(
        { ...glassCard, grow: true },
        ui.counter('connections', { hoverAlpha: 0 }),
        ui.metric('memory')
      )
    )
    const liveChart = ui.stack(
      { gap: 10 },
      ui.row(
        { align: 'center', gap: 16 },
        ui.text('流量趋势', 'ink', 14, true),
        ui.spacer(),
        ui.metric('downloadTotal'),
        ui.metric('uploadTotal')
      ),
      ui.chart('wave', compact ? 104 : 144)
    )
    const stoppedGuide = ui.when(
      'configured',
      ui.stack(
        { gap: 10, padding: 8 },
        ui.text('内核已就绪', 'ink', 18, true),
        ui.text('请先在系统托盘或内核设置中启动内核，或先前往代理组预设节点', 'muted', 13),
        ui.row({ gap: 8 }, ui.nav('proxies', 'button'), ui.nav('core', 'button'))
      ),
      ui.stack(
        { gap: 10, padding: 8 },
        ui.text('添加订阅以开始使用', 'ink', 18, true),
        ui.text('导入订阅或本地配置后，即可接管系统代理与查看实时流量', 'muted', 13),
        ui.row({ gap: 8 }, ui.nav('profiles', 'button'))
      )
    )
    const chartCard = ui.card(
      { ...glassCard, widthPercent: compact ? 100 : 62, gap: 10 },
      ui.when('running', liveChart, stoppedGuide)
    )
    const switchCard = ui.card(
      { ...glassCard, grow: true, gap: 12 },
      ui.slot('network'),
      ui.spacer(),
      ui.slot('segments')
    )
    const middle = compact
      ? [chartCard, switchCard]
      : [ui.row({ gap: 12, align: 'stretch' }, chartCard, switchCard)]
    return [
      ui.stack(
        { padding: 20, gap: 12 },
        header,
        kpis,
        ...middle,
        ui.card(glassCard, ui.slot('exit')),
        ui.slot('services', {
          items: ['github', 'chatgpt', 'claude', 'gemini', 'youtube', 'netflix'],
          limit: compact ? 4 : 6,
          columns: compact ? 2 : 3,
          showIp: !compact,
          showRegion: true,
          gap: 10,
          cardGlass: 'regular',
          cardBg: 'surface',
          cardBgAlpha: 0.16,
          cardBorder: 'border',
          cardRadius: 12,
          cardPadding: 12,
          hoverAlpha: 0.14
        })
      )
    ]
  }
})
