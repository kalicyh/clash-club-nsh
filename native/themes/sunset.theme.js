/* global defineTheme */
// 横幅中只有风景，所有读数、开关与线路都由原生组件实时更新。
defineTheme({
  apiVersion: 1,
  id: 'example.sunset',
  name: '日落橘猫',
  version: '1.7.0',
  author: 'Clash Party',
  fullBleed: true,
  dashboardScroll: false,
  chart: 'area',
  cssVars: {
    theme: { radius: '15px' },
    light: {
      background: '#fff9f1',
      card: '#fff3e6',
      foreground: '#38190f',
      primary: '#581a35',
      'primary-foreground': '#fffaf4',
      'muted-foreground': '#715449',
      muted: '#f3e3d4',
      secondary: '#f7e5d5',
      border: '#e7cdb8',
      input: '#d7b298',
      accent: '#ffead5',
      'accent-foreground': '#983508',
      ring: '#eb560e',
      positive: '#347516',
      'chart-1': '#be4306',
      'chart-2': '#77253b'
    },
    dark: {
      background: '#21151a',
      card: '#2c1c21',
      foreground: '#fff0df',
      primary: '#ffbc95',
      'primary-foreground': '#421828',
      'muted-foreground': '#d5b7ac',
      muted: '#432c32',
      secondary: '#512f32',
      border: '#58383c',
      input: '#885457',
      accent: '#512d27',
      'accent-foreground': '#ffbd8c',
      ring: '#ff924e',
      positive: '#a2dc88',
      'chart-1': '#ff9955',
      'chart-2': '#ffb4c2'
    }
  },
  shell({ ui }) {
    /** @type {ThemePage[]} */
    const pages = ['overview', 'proxies', 'profiles', 'connections', 'settings']
    /** @type {ThemeNavOptions} */
    const nav = { ring: 'none', hoverBg: 'tint' }
    return {
      top: [
        ui.slot('brand'),
        ui.spacer(),
        ...pages.map((page) => ui.nav(page, 'pill', nav)),
        ui.nav('custom:more', 'pill', nav),
        ui.spacer()
      ],
      body: ui.page()
    }
  },
  nodes({ compact }) {
    return { columns: compact ? 2 : 3, fields: ['state', 'name', 'protocol'] }
  },
  settingsPage(items) {
    return items.filter((item) => item !== 'tailscale' && item !== 'mitm')
  },
  pages: {
    more: {
      title: '更多',
      icon: 'grid',
      render({ ui, compact }) {
        const traffic = ui.stack(
          { gap: 4 },
          ui.row(
            { gap: 6 },
            ui.text('↓', 'download'),
            ui.value('download', 'download', 14),
            ui.spacer(),
            ui.text('↑', 'upload'),
            ui.value('upload', 'upload', 14)
          ),
          ui.chart('area', 38)
        )
        /** @type {[to: ThemeDestination, preview: ThemeWidget][][]} */
        const rows = [
          [
            ['rules', ui.preview('rules')],
            [
              'traffic',
              ui.when('running', traffic, ui.text('按时间、域名和进程查看历史用量', 'muted', 13))
            ],
            ['overrides', ui.preview('overrides')],
            ['plugins', ui.text('节点探测、机场登录与定时筛选覆写', 'muted', 13)]
          ],
          [
            ['dns', ui.preview('dns')],
            ['sniffer', ui.preview('sniffer')],
            ['tailscale', ui.preview('tailscale')],
            ['core', ui.preview('core')]
          ],
          [
            ['portrait', ui.preview('portrait')],
            ['proxy', ui.preview('proxy')],
            ['tun', ui.preview('tun')],
            ['custom:preferences', ui.preview('navigation')]
          ],
          [
            ['mitm', ui.preview('mitm')],
            ['logs', ui.text('实时内核运行事件与排错记录', 'muted', 13)],
            ['providers', ui.text('管理外部规则集、节点集与地理数据', 'muted', 13)]
          ]
        ]
        return rows.map((cards) =>
          ui.row(
            { gap: compact ? 10 : 14, align: 'stretch' },
            ...cards.map(([to, preview]) =>
              ui.card(
                { to, grow: true, padding: compact ? 12 : 17, gap: compact ? 9 : 14 },
                preview
              )
            )
          )
        )
      }
    },
    preferences: {
      title: '主题设置',
      icon: 'sliders',
      render({ ui }) {
        return [ui.card(ui.navOrder())]
      }
    }
  },
  dashboard({ ui, compact }) {
    const hero = ui.banner(
      'sunset',
      ui.stack(
        { widthPercent: 30, gap: compact ? 8 : 10, justify: 'between' },
        ui.slot('node'),
        ui.slot('segments'),
        ui.slot('network'),
        ui.row({ height: 1, bg: 'border' }, ui.spacer()),
        ui.slot('exit')
      )
    )
    const divider = ui.stack({ width: 1, bg: 'border' }, ui.spacer())
    const traffic = ui.stack(
      { grow: true, gap: compact ? 7 : 8 },
      ui.row(
        { height: 28 },
        ui.when(
          'running',
          ui.text('实时流量', 'ink', 16, true),
          ui.text('暂无实时流量', 'muted', 15)
        ),
        ui.spacer(),
        ui.counter('connectionsInline')
      ),
      ui.row(
        { align: 'stretch', gap: compact ? 10 : 14, grow: true },
        ui.counter('uploadCard'),
        ui.counter('downloadCard')
      )
    )
    const services = ui.stack({ widthPercent: 40 }, ui.slot('services', { limit: 4 }))
    return [
      hero,
      ui.row(
        { padding: compact ? 16 : 24, gap: compact ? 14 : 22, align: 'stretch', grow: true },
        traffic,
        divider,
        services
      )
    ]
  }
})
