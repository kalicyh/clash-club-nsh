---
name: clash-club-theme
description: Write, customize, and hot-reload native JavaScript themes for Clash Club (NSH 0.11.1 desktop client). Use when asked to create, edit, restyle, or debug a Clash Club `.theme.js` file.
---

# Clash Club Theme Authoring Skill

Clash Club themes are single UTF-8 `.theme.js` files evaluated once in a sandboxed QuickJS runtime on import. Rust renders all layouts natively via NSH (`nsh-core` / `nsh-base` / `nsh-platform-*`).

## Quick Workflow (with Hot Reload)

1. Export a starting template (such as `system.theme.js` or `sunset.theme.js`) from **主题商店 (Theme Store)**, or create a new `<name>.theme.js`.
2. Give your theme a unique `id` (e.g. `'local.my-theme'`), `name`, `author`, and `version`.
3. In Clash Club's **主题商店**, click **「导入 JS 插件」** once to install and activate it.
4. Edit the `.theme.js` file in place, then click **「热重载」** in **主题商店** (or press `⌘R` / re-click reload) to re-compile and apply changes immediately without re-picking the file.

## Minimal Contract (`defineTheme`)

```js
/* global defineTheme */
defineTheme({
  apiVersion: 1,
  id: 'local.example',
  name: '示例主题',
  author: 'Your Name',
  version: '1.0.0',
  systemAccent: true, // Optional: follow macOS/Windows system accent color
  windowBackdrop: 'window', // Optional: 'none' | 'window' | 'sidebar' | 'popover' | 'hud'
  fullBleed: true, // Optional: let dashboard manage its own outer padding (keeps scrollbar at window edge)
  dashboardScroll: true, // Optional: default true
  chart: 'wave', // 'lines' | 'pulse' | 'bars' | 'wave' | 'area' | 'uploadArea' | 'sunset' | 'matrix' | 'scope' | 'orbit' | 'ribbon' | 'mist' | ((pen) => void)
  cssVars: {
    theme: { radius: '12px' }, // radius: 0-24px
    light: {
      background: '#f5f5f7',
      card: '#ffffff',
      foreground: '#1d1d1f',
      primary: '#0066cc',
      'primary-foreground': '#ffffff',
      border: '#d8d8de',
      sidebar: '#ececef'
    },
    dark: {
      background: '#1c1c1e',
      card: '#252528', // IMPORTANT: must be dark in dark mode so text contrast stays light!
      foreground: '#f5f5f7',
      primary: '#0066dc',
      'primary-foreground': '#ffffff',
      border: '#3e3e42',
      sidebar: '#232326'
    }
  },
  shell({ ui, compact }) {
    // ...
  },
  nodes({ compact }) {
    return { columns: compact ? 1 : 2, fields: ['state', 'name', 'protocol'] }
  },
  dashboard({ ui, compact }) {
    // ...
  }
})
```

## Native macOS / Liquid Glass & Material APIs

- **Window Transparency**: Set `windowBackdrop: 'window'` (or `'sidebar'`, `'popover'`, `'hud'`) at the top level. Keep `body: ui.stack({ grow: true }, ui.page())` without an opaque `bg` so desktop wallpaper bleeds through.
- **Container Vibrancy (`backdrop`)**: On `ui.row`, `ui.stack`, `ui.card`:
  - `backdrop`: `'sidebar' | 'titlebar' | 'headerView' | 'windowBackground' | 'underWindowBackground' | 'contentBackground' | 'popover' | 'hudWindow' | 'sheet' | 'menu'`
  - `backdropBlending`: `'behindWindow' | 'withinWindow'` (default `'behindWindow'`)
- **Liquid Glass (`glass`, macOS 26+ with automatic blur fallback on earlier OS)**:
  - `glass`: `'regular' | 'clear' | 'regularInteractive'`
  - `glassTint`: `ThemeTone` (optional)
  - `bgAlpha`: `0.0`–`1.0` (e.g. `bg: 'surface', bgAlpha: 0.14`)
- **Full-Height Split Sidebar & No Top Bar**:
  - In `shell({ ui, compact })`, return `sidebar: ui.stack(...)` and `topBar: false` (keeps a 28px invisible drag strip at the top of the content pane).
  - Or keep `top: [...]` with `topBackdrop`, `topGlass`, `topBgAlpha`, `topBorder`.

## Layout Components (`ui.*`)

- Containers: `ui.row(style?, ...children)`, `ui.stack(style?, ...children)`, `ui.card(style?, ...children)`
  - `style` supports: `bg`, `bgAlpha`, `border`, `radius`, `padding`, `gap`, `width`, `widthPercent`, `height`, `grow`, `scroll`, `align`, `justify`, `backdrop`, `backdropBlending`, `glass`, `glassTint`.
- Collapsible Sidebar Group:
  - `ui.section({ title: '分组名', expanded: true }, ...children)` — renders an animated collapsible group with a vertical guide line.
- Navigation:
  - `ui.nav(page, style?, options?)` where `style` is `'sidebar' | 'pill' | 'tab' | 'icon' | 'tile' | 'button'`.
  - Valid `ThemePage`s: `'overview' | 'proxies' | 'profiles' | 'connections' | 'traffic' | 'portrait' | 'rules' | 'providers' | 'logs' | 'overrides' | 'core' | 'proxy' | 'tun' | 'dns' | 'sniffer' | 'mitm' | 'tailscale' | 'settings'`.
- Native Slots (`ui.slot(name)`):
  - Window / Chrome: `'brand'`, `'power'`, `'commands'`, `'themes'`, `'pin'`, `'status'`, `'title'`
  - Dashboard / Controls: `'engine'`, `'segments'`, `'network'`, `'modes'`, `'switches'`, `'subscription'`, `'profile'`, `'traffic'`, `'controls'`, `'check'`, `'restart'`, `'reload'`, `'currentRoute'`, `'routes'`, `'node'`, `'exit'`, `'quota'`, `'services'`
  - Note: Each slot name can appear **at most once** per layout (including across `ui.when` branches).
- Conditional & Live Data:
  - `ui.when(condition, yes, no)` where `condition` is `'running' | 'configured' | 'dark' | 'systemProxy' | 'tun' | 'setting:<key>'`.
  - `ui.counter('download' | 'upload' | 'connections' | 'downloadCard' | 'uploadCard' | 'connectionsInline', options?)`
    - `options`: `{ label?, tone?, bg?, bgAlpha?, border?, radius?, padding?, glass?, hoverAlpha?, showIcon?, showTotal?, showChart?, chartStyle?, chartHeight? }`
  - `ui.slot('services', options)`
    - `options`: `{ items?, limit?, columns?, showIp?, showRegion?, showIcon?, showHeader?, showStatus?, title?, gap?, iconSize?, fontSize?, cardBg?, cardBgAlpha?, cardBorder?, cardRadius?, cardPadding?, cardGlass?, hoverAlpha? }`
  - `ui.metric(key)`, `ui.value(key, tone?, size?, bold?)`, `ui.text(text, tone?, size?, bold?)`, `ui.chart(style?, height?, stretch?)`, `ui.spacer()`, `ui.page()`.

## Validation Limits

- Containers: 1–24 children (`ui.section`: 1–16 children).
- Tree depth <= 8, total nodes <= 96 per layout.
- `cssVars.dark.card` must be dark if `foreground` is light (contrast ratio >= 4.5 is enforced automatically).
- `padding` / `gap` / `radius`: 0–64; `bgAlpha`: 0–1; `width`: 1–640; `height`: 1–480; `charts`: max 3 per layout.
