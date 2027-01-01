type ThemePage =
  | 'overview'
  | 'profiles'
  | 'proxies'
  | 'connections'
  | 'traffic'
  | 'portrait'
  | 'rules'
  | 'providers'
  | 'logs'
  | 'overrides'
  | 'core'
  | 'proxy'
  | 'tun'
  | 'dns'
  | 'sniffer'
  | 'mitm'
  | 'tailscale'
  | 'plugins'
  | 'settings'
  | 'themes'
type ThemeDestination = ThemePage | `custom:${string}`
type ThemeSettingsItem =
  | Exclude<ThemeDestination, 'settings'>
  | 'appearance'
  | 'launchAtLogin'
  | 'autoStartCore'
  | 'traySpeed'
  | 'trafficLogger'
  | 'autoCloseConnection'
  | 'userAgents'
  | 'updates'
  | 'mcp'
  | 'backup'
  | 'about'
type ThemeCondition =
  'running' | 'configured' | 'dark' | 'systemProxy' | 'tun' | `setting:${string}`
type ThemePreview =
  | 'rules'
  | 'dns'
  | 'overrides'
  | 'proxy'
  | 'tun'
  | 'core'
  | 'sniffer'
  | 'mitm'
  | 'navigation'
  | 'portrait'
  | 'tailscale'
type ThemeTone =
  | 'ink'
  | 'muted'
  | 'accent'
  | 'download'
  | 'upload'
  | 'canvas'
  | 'surface'
  | 'inset'
  | 'tint'
  | 'primary'
  | 'onPrimary'
  | 'rail'
  | 'onRail'
  | 'railMuted'
  | 'railAccent'
  | 'border'
  | 'ring'
  | 'good'
type ThemeMetric =
  | 'download'
  | 'upload'
  | 'connections'
  | 'memory'
  | 'status'
  | 'mode'
  | 'profile'
  | 'core'
  | 'downloadTotal'
  | 'uploadTotal'
type ThemeSlot =
  | 'brand'
  | 'modes'
  | 'power'
  | 'subscription'
  | 'switches'
  | 'status'
  | 'title'
  | 'commands'
  | 'pin'
  | 'sidebar'
  | 'profile'
  | 'traffic'
  | 'controls'
  | 'check'
  | 'restart'
  | 'reload'
  | 'engine'
  | 'segments'
  | 'network'
  | 'currentRoute'
  | 'routes'
  | 'node'
  | 'exit'
  | 'services'
  | 'quota'
  | 'themes'
/**
 * 内置服务探测标识。主题仅可指定内置服务的默认展示顺序；
 * 用户在应用「服务状态」面板中添加的自定义服务会按用户的排序偏好自动呈现。
 */
type ThemeService =
  | 'chatgpt'
  | 'claude'
  | 'discord'
  | 'bilibili'
  | 'google'
  | 'github'
  | 'youtube'
  | 'gemini'
  | 'antigravity'
  | 'netflix'
  | 'disney'
  | 'prime'
  | 'spotify'
  | 'tiktok'
interface ThemeCounterOptions {
  label?: string
  tone?: ThemeTone
  bg?: ThemeTone
  bgAlpha?: number
  border?: ThemeTone
  radius?: number
  padding?: number
  glass?: ThemeGlassStyle
  hoverAlpha?: number
  showIcon?: boolean
  showTotal?: boolean
  showChart?: boolean
  chartStyle?: ThemePlot
  chartHeight?: number
}

interface ThemeServiceLayout {
  items?: readonly ThemeService[]
  limit?: number
  columns?: 1 | 2 | 3 | 4
  showIp?: boolean
  showRegion?: boolean
  showIcon?: boolean
  showHeader?: boolean
  showStatus?: boolean
  title?: string
  gap?: number
  iconSize?: number
  fontSize?: number
  cardBg?: ThemeTone
  cardBgAlpha?: number
  cardBorder?: ThemeTone
  cardRadius?: number
  cardPadding?: number
  cardGlass?: ThemeGlassStyle
  hoverAlpha?: number
}
type ThemeToken =
  | 'background'
  | 'foreground'
  | 'card'
  | 'primary'
  | 'primary-foreground'
  | 'accent'
  | 'accent-foreground'
  | 'ring'
  | 'muted'
  | 'muted-foreground'
  | 'secondary'
  | 'border'
  | 'input'
  | 'positive'
  | 'destructive'
  | 'sidebar'
  | 'sidebar-foreground'
  | 'sidebar-accent'
  | 'sidebar-border'
  | 'sidebar-primary'
  | 'chart-1'
  | 'chart-2'
type ThemeColors = Partial<Record<ThemeToken, string>>
type ThemePlot =
  | 'lines'
  | 'pulse'
  | 'bars'
  | 'wave'
  | 'area'
  | 'uploadArea'
  | 'sunset'
  | 'matrix'
  | 'scope'
  | 'orbit'
  | 'ribbon'
  | 'mist'
  | ((pen: ThemePen) => void)
type ThemeChannel = 'download' | 'upload' | 'grid'
type ThemePoint = [x: number, y: number, scale?: number]
interface ThemePen {
  samples(baseline?: number, scale?: number): ThemePoint[]
  line(channel: ThemeChannel, points: ThemePoint[], width?: number, opacity?: number): void
  fill(channel: ThemeChannel, points: ThemePoint[], opacity?: number): void
}
interface ThemeWidget {
  readonly __widget: unique symbol
}
type ThemeWindowBackdrop = 'none' | 'window' | 'sidebar' | 'popover' | 'hud'
type ThemeBackdropMaterial =
  | 'titlebar'
  | 'selection'
  | 'menu'
  | 'popover'
  | 'sidebar'
  | 'headerView'
  | 'sheet'
  | 'windowBackground'
  | 'hudWindow'
  | 'fullScreenUI'
  | 'toolTip'
  | 'contentBackground'
  | 'underWindowBackground'
  | 'underPageBackground'
type ThemeBackdropBlending = 'withinWindow' | 'behindWindow'
type ThemeGlassStyle = 'regular' | 'clear' | 'regularInteractive'
interface ThemeBox {
  bg?: ThemeTone
  bgAlpha?: number
  border?: ThemeTone
  radius?: number
  padding?: number
  gap?: number
  width?: number
  widthPercent?: number
  height?: number
  grow?: boolean
  scroll?: boolean
  align?: 'start' | 'center' | 'end' | 'stretch'
  justify?: 'start' | 'center' | 'end' | 'between'
  backdrop?: ThemeBackdropMaterial
  backdropBlending?: ThemeBackdropBlending
  glass?: ThemeGlassStyle
  glassTint?: ThemeTone
}
interface ThemeGroup<Style extends ThemeBox = ThemeBox> {
  (...children: ThemeWidget[]): ThemeWidget
  (style: Style, ...children: ThemeWidget[]): ThemeWidget
}
interface ThemeNavOptions {
  /** 默认悬停显示，button 默认常显。键盘焦点提示独立绘制。 */
  ring?: 'none' | 'hover' | 'always' | 'selected'
  /** 0.5–6 逻辑像素，默认 2，button 默认 1。 */
  ringWidth?: number
  /** 0–64 的整数，pill 默认 14。 */
  radius?: number
  ringColor?: ThemeTone
  hoverRingColor?: ThemeTone
  hoverBg?: ThemeTone
  /** 0–1000 毫秒，0 表示立即切换。 */
  transitionMs?: number
}
interface ThemeUI {
  row: ThemeGroup
  stack: ThemeGroup
  card: ThemeGroup<ThemeBox & { to?: ThemeDestination }>
  section(options: { title: string; expanded?: boolean }, ...children: ThemeWidget[]): ThemeWidget
  preview(kind: ThemePreview): ThemeWidget
  setting(key: string): ThemeWidget
  navOrder(): ThemeWidget
  banner(artwork: 'sunset', content: ThemeWidget): ThemeWidget
  counter(
    key:
      'download' | 'upload' | 'connections' | 'uploadCard' | 'downloadCard' | 'connectionsInline',
    options?: ThemeCounterOptions
  ): ThemeWidget
  text(text: string, tone?: ThemeTone, size?: number, bold?: boolean): ThemeWidget
  value(key: ThemeMetric, tone?: ThemeTone, size?: number, bold?: boolean): ThemeWidget
  metric(key: ThemeMetric): ThemeWidget
  chart(style?: ThemePlot, height?: number, stretch?: boolean): ThemeWidget
  nav(
    page: ThemeDestination,
    style?: 'icon' | 'tab' | 'tile' | 'button' | 'pill' | 'sidebar',
    options?: ThemeNavOptions
  ): ThemeWidget
  slot(name: ThemeSlot): ThemeWidget
  slot(name: 'services', options: ThemeServiceLayout): ThemeWidget
  when(condition: ThemeCondition, yes: ThemeWidget, no: ThemeWidget): ThemeWidget
  spacer(): ThemeWidget
  page(): ThemeWidget
}
type NodeField = 'name' | 'state' | 'protocol'
interface ThemeContext {
  compact: boolean
  ui: ThemeUI
}
declare function defineTheme(plugin: {
  apiVersion: 1
  id: string
  name: string
  author: string
  version: string
  /** 主题商店封面，内嵌 PNG、JPEG 或 WebP，图片最大 512 KiB。 */
  cover?: `data:image/${'png' | 'jpeg' | 'jpg' | 'webp'};base64,${string}`
  chart?: ThemePlot
  fullBleed?: boolean
  dashboardScroll?: boolean
  systemAccent?: boolean
  windowBackdrop?: ThemeWindowBackdrop
  settingsPage?(items: ThemeSettingsItem[]): ThemeSettingsItem[]
  settings?: Record<string, { label: string; default: boolean }>
  pages?: Record<
    string,
    {
      title: string
      icon?: 'grid' | 'sliders' | 'bookmark' | 'layers'
      render(context: ThemeContext): ThemeWidget[]
    }
  >
  cssVars: { theme?: ThemeColors & { radius?: string }; light?: ThemeColors; dark?: ThemeColors }
  nodes?(context: ThemeContext): {
    columns: 1 | 2 | 3 | 4 | 5
    fields: [NodeField, NodeField, NodeField]
    solid?: boolean
  }
  shell?(context: ThemeContext): {
    top?: ThemeWidget[]
    sidebar?: ThemeWidget
    topBackdrop?: ThemeBackdropMaterial
    topGlass?: ThemeGlassStyle
    topBgAlpha?: number
    topBorder?: boolean
    topBar?: boolean
    body: ThemeWidget
    pages?: Partial<Record<Exclude<ThemePage, 'themes'>, ThemeWidget>>
  }
  dashboard?(context: ThemeContext): ThemeWidget[]
}): void
