// QuickJS evaluates this expression in a fresh context on explicit import.
globalThis.compileTheme = function (source, defaultSettings) {
  'use strict'
  delete globalThis.compileTheme
  const api = {
    group:
      (type) =>
      (...items) => {
        const style = items[0]?.type || Array.isArray(items[0]) ? {} : items.shift()
        if (type === 'card' && style?.to !== undefined) {
          const { to, ...box } = style
          if (typeof to !== 'string' || !to) throw new Error('跳转卡片需要指定有效页面')
          return { type, to, style: box, children: items.flat() }
        }
        return { type, style, children: items.flat() }
      },
    plot(style) {
      if (typeof style !== 'function') return style
      const custom = []
      const pen = Object.freeze({
        line: (channel, points, width = 2, opacity = 1) => {
          custom.push({ channel, points, width, opacity })
        },
        fill: (channel, points, opacity = 0.18) => {
          custom.push({ channel, points, opacity })
        },
        samples: (baseline = 1, scale = -1) =>
          Array.from({ length: 60 }, (_, i) => [i / 59, baseline, scale])
      })
      if (style(pen) !== undefined) throw new Error('chart 请同步调用 line 或 fill，无需返回值')
      for (const path of custom) {
        path.points = path.points.map((p) => (p.length === 2 ? [...p, 0] : p))
      }
      return { custom }
    },
    responsive(render) {
      if (typeof render !== 'function') throw new Error('请提供布局函数')
      return { wide: render({ compact: false, ui }), compact: render({ compact: true, ui }) }
    }
  }
  const ui = Object.freeze({
    row: api.group('row'),
    stack: api.group('stack'),
    card: api.group('card'),
    section: (options, ...items) => {
      if (!options || typeof options !== 'object' || Array.isArray(options)) {
        throw new Error('section 需要传入配置对象 { title, expanded? }')
      }
      const { title, expanded = false } = options
      return { type: 'section', title, expanded: Boolean(expanded), children: items.flat() }
    },
    banner: (artwork, content) => ({ type: 'banner', artwork, content }),
    counter: (key, options) => {
      if (options !== undefined) {
        if (!options || typeof options !== 'object' || Array.isArray(options)) {
          throw new Error('counter 选项需要是对象')
        }
        const { chartStyle, ...rest } = options
        return {
          type: 'counter',
          key,
          options: {
            ...rest,
            ...(chartStyle !== undefined ? { chartStyle: api.plot(chartStyle) } : {})
          }
        }
      }
      return { type: 'counter', key }
    },
    text: (text, tone = 'ink', size = 14, bold = false) => ({
      type: 'text',
      text,
      tone,
      size,
      bold
    }),
    value: (key, tone = 'ink', size = 20, bold = true) => ({
      type: 'value',
      key,
      tone,
      size,
      bold
    }),
    metric: (key) => ({ type: 'metric', key }),
    chart: (style, height = 104, stretch = false) => ({
      type: 'chart',
      style: api.plot(style),
      height,
      stretch
    }),
    nav(page, style = 'tab', options) {
      if (options !== undefined) {
        if (!options || typeof options !== 'object' || Array.isArray(options)) {
          throw new Error('导航样式参数需要是对象')
        }
        // JSON.stringify turns non-finite numbers into null, losing the invalid value.
        for (const value of Object.values(options)) {
          if (value !== undefined && typeof value !== 'string' && !Number.isFinite(value)) {
            throw new Error('导航样式参数只支持字符串和有限数值')
          }
        }
      }
      return { type: 'link', page, style, options }
    },
    preview: (kind) => ({ type: 'preview', kind }),
    navOrder: () => ({ type: 'navOrder' }),
    setting: (key) => ({ type: 'setting', key }),
    slot: (name, options) => ({ type: 'slot', name, options }),
    when: (condition, yes, no) => ({
      type: 'when',
      condition: condition.startsWith('setting:') ? { setting: condition.slice(8) } : condition,
      yes,
      no
    }),
    spacer: () => ({ type: 'spacer' }),
    page: () => ({ type: 'page' })
  })
  let calls = 0
  let plugin
  const stringify = JSON.stringify
  const parseJson = JSON.parse
  const objectEntries = Object.entries
  const objectFromEntries = Object.fromEntries
  const isArray = Array.isArray
  new Function('defineTheme', '"use strict";\n' + source)((spec) => {
    calls++
    plugin = spec
  })
  if (calls !== 1 || !plugin || typeof plugin !== 'object') {
    throw new Error('请调用一次 defineTheme({...})')
  }
  const { dashboard, shell, nodes, pages, settingsPage, ...data } = plugin
  if (settingsPage !== undefined) {
    if (typeof settingsPage !== 'function') throw new Error('settingsPage 需要是函数')
    const items = settingsPage(parseJson(defaultSettings))
    if (!isArray(items)) throw new Error('settingsPage 需要返回设置项列表')
    data.settingsPage = items
  }
  data.chart = api.plot(data.chart)
  if (pages !== undefined) {
    if (!pages || typeof pages !== 'object' || isArray(pages)) {
      throw new Error('pages 需要是按页面 ID 索引的对象')
    }
    data.pages = objectFromEntries(
      objectEntries(pages).map(([id, { render, ...info }]) => [
        id,
        { ...info, layouts: api.responsive(render) }
      ])
    )
  }
  if (nodes !== undefined) data.nodes = api.responsive(nodes)
  if (shell !== undefined) data.shell = api.responsive(shell)
  if (dashboard !== undefined) data.layouts = api.responsive(dashboard)
  return stringify(data)
}
