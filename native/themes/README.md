# 编写 NSH 主题插件

主题是一个 UTF-8 的 `.js` 文件。用 JavaScript 组合窗口导航、自定义页面、概览、图表和节点行，Rust 负责原生渲染与交互。使用本目录的 [theme-api.d.ts](theme-api.d.ts) 和 [jsconfig.json](jsconfig.json) 可以在编辑器里获得代码补全。

## 试用和修改

1. 在「主题商店」中选择「日落橘猫」并点击下载图标，或复制 [sunset.theme.js](sunset.theme.js)。改用自己的 `id`、`name` 和 `author`。
2. 修改 `shell`、`pages`、`dashboard` 或 `nodes`。例如，将 `shell` 中的 `pages` 换成 `['overview', 'profiles', 'proxies', 'traffic', 'settings']`，再把 `dashboard` 中 `traffic` 和 `services` 的位置互换。
3. 在商店点「导入 JS 插件」，选择文件并预览。首次安装点「安装并使用」。想继续修改时按 Esc，编辑原文件后再次导入。
4. 更新已有主题时保留 `id`、修改 `version`，预览后点「更新并使用」。同 ID 的安装会替换旧内容，另存为不同的 ID 可以同时保留两个版本。请自己保留源文件。

预览时，顶部栏排序和主题自定义开关只影响预览，取消后会恢复。切换节点、启停内核和修改应用设置等操作会立即生效。若导航设计不合适，使用右上角的调色板图标或 `Ctrl+K`（macOS 用 `⌘K`）回到商店。

## 主题商店封面

在 `defineTheme({...})` 顶层添加可选的 `cover` 字段。商店会将图片等比缩放、居中裁切以填满卡片。省略该字段时，商店根据布局和图表自动生成预览。封面仅用于商店，不影响概览横幅。

封面使用内嵌的 Base64 Data URL，支持 PNG、JPG 和 WebP。每张图片编码前最多 512 KiB，宽高各不超过 2560 像素。建议使用 1200 × 450 的横图。文件路径和网络地址均不支持。

在图片所在目录运行以下命令，将输出的整行粘贴到 `defineTheme({` 下一行。将 `cover.webp` 替换为自己的图片文件名。

```sh
node -e 'const f=process.argv[1], t=f.split(".").pop().toLowerCase().replace(/^jpg$/, "jpeg"); console.log("cover: "+JSON.stringify("data:image/"+t+";base64,"+require("node:fs").readFileSync(f,"base64"))+",")' cover.webp
```

## 一个可直接导入的例子

这个例子把导航放到窗口底部，概览显示实时速度、下载曲线、开关和服务状态。宽窗口一行显示四项，紧凑窗口改用两列并隐藏 IP。

```js
/* global defineTheme */
defineTheme({
  apiVersion: 1,
  id: 'local.apricot',
  name: '杏色',
  author: '本地示例',
  version: '1.0.0',
  cssVars: {
    theme: { radius: '12px' },
    light: { primary: '#60203a', background: '#fff9f1', ring: '#d64e10' },
    dark: { primary: '#ffb489', background: '#21151a', ring: '#ff924e' }
  },
  shell({ ui }) {
    /** @type {ThemeNavOptions} */
    const nav = { ring: 'hover', ringWidth: 1, radius: 10, hoverBg: 'tint', transitionMs: 100 }
    return {
      top: [ui.slot('brand'), ui.spacer(), ui.slot('power')],
      body: ui.stack(
        { gap: 0 },
        ui.page(),
        ui.row(
          { bg: 'surface', padding: 10, justify: 'center' },
          ui.nav('overview', 'pill', nav),
          ui.nav('proxies', 'pill', nav),
          ui.nav('profiles', 'pill', nav),
          ui.nav('settings', 'pill', nav)
        )
      )
    }
  },
  dashboard({ ui, compact }) {
    return [
      ui.row(ui.counter('download'), ui.counter('upload'), ui.counter('connections')),
      ui.chart('area', compact ? 90 : 160),
      ui.card(ui.slot('segments'), ui.slot('network')),
      ui.slot('services', {
        items: ['github', 'youtube', 'chatgpt', 'claude', 'gemini', 'netflix'],
        limit: 4,
        columns: compact ? 2 : 4,
        showIp: !compact,
        showRegion: true,
        gap: compact ? 8 : 12
      })
    ]
  }
})
```

其他完整示例有[日落橘猫](sunset.theme.js)的全宽插画、节点与服务状态、[潮汐](tidal.theme.js)的自定义图表与分页面布局、[脉冲控制台](pulse.theme.js)的图标侧栏和右侧面板，以及[港湾](minimal.theme.js)的底部导航。第三方文件不需要在 Rust 中注册。

## API v1

| 入口                         | 用途                                                                                                                                                                                          |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cssVars`                    | 共用值放在 `theme` 中，`light` 和 `dark` 分别覆盖。两套外观都需要 `primary`，可以共用。`theme.radius` 接受 0–24 px。颜色使用 NSH 支持的格式，如 `#ff924e`。宿主会调整部分文字和控件的对比度。 |
| `shell({ ui, compact })`     | 返回 `{ top, body, pages }`。`top` 为可选的标题栏组件数组，`body` 为默认布局，`pages` 按页面名覆盖工作区，如 `{ proxies: ui.row(ui.page(), tools) }`。每个工作区恰好放一个 `ui.page()`。      |
| `dashboard({ ui, compact })` | 返回概览组件数组。设置顶层 `fullBleed: true` 可以由插件安排页面边距，适合通栏插画。                                                                                                           |
| `pages`                      | 按 ID 添加主题自己的页面，在顶部栏、卡片或命令面板中打开。                                                                                                                                    |
| `settingsPage(items)`        | 返回「应用设置」的项目列表，支持筛选、排序和添加页面入口。                                                                                                                                    |
| `settings`                   | 声明主题的布尔开关和默认值。                                                                                                                                                                  |
| `nodes({ compact })`         | 返回 `{ columns: 3, fields: ['state', 'name', 'protocol'], solid: false }`。列数 1–5，三个字段各一次。手动指定的列数优先。搜索、选点、测速和虚拟列表由宿主处理。                              |
| `chart`                      | 顶层默认图表。可以用 `'area'` 绘制下载速率，`'uploadArea'` 绘制上传速率，`'wave'` 绘制双曲线，或传入绘图函数。                                                                                |

自定义概览默认允许滚动。在主题顶层设置 `dashboardScroll: false` 可以固定概览，其他页面及弹窗仍可滚动。固定时，超出窗口的内容会被裁切，建议用 `grow: true` 填充剩余空间，并在小窗口和预览模式下检查布局。这个选项与 `fullBleed` 独立。

布局函数分别生成宽版和紧凑版。窗口宽度小于 1050 时采用紧凑版。全宽概览在可用高度不足 605 时也采用紧凑版。各入口均可省略，未定义的部分沿用原生布局。宿主始终保留命令面板、主题商店、弹窗、错误提示和撤销入口。

### 组件

- `ui.row`、`ui.stack`、`ui.card` 的第一个参数可以是样式对象，其余参数是子组件。支持 `gap`、`padding`、`radius`、`bg`、`border`、`align`、`justify`、`grow`、`width`、`widthPercent` 和 `height`。固定宽度与百分比宽度二选一。`ui.spacer()` 占据剩余空间。
- `ui.text` 放置静态文字，`ui.value`、`ui.metric`、`ui.counter` 显示实时值。`ui.when('running', yes, no)` 由宿主根据状态切换内容，也支持 `configured`、`dark`、`systemProxy`、`tun`。`ui.page()` 不能放进条件分支。
- `ui.counter('uploadCard')` 和 `ui.counter('downloadCard')` 分别显示实时速率、本次内核运行的累计流量及最近 60 个采样。每张卡占用一个图表名额。可在标题行使用 `ui.counter('connectionsInline')` 显示活动连接数。
- `ui.nav(page, style, options)` 生成可点击的导航，样式可选 `tab`（默认）、`pill`、`icon`、`tile`、`button`。第三个参数可选，控制[导航描边和悬停效果](#导航描边和悬停效果)。页面名、颜色和读数的完整列表见 [theme-api.d.ts](theme-api.d.ts)。
- `ui.banner('sunset', content)` 在概览中叠放内置风景插画与原生前景。每个布局最多一个横幅。目前只支持随应用提供的 `sunset` 插画，不接受路径、网址或外部资源。
- `ui.slot(name)` 嵌入原生操作区域。`engine` 控制内核，`segments` 切换模式，`network` 显示系统代理和虚拟网卡，`quota` 显示订阅及配额。`currentRoute` 和 `routes` 仅用于概览，按需读取手动选择组。规则模式使用第一个可见选择组，全局模式使用 `GLOBAL`。每个布局中同一个插槽只能出现一次。
- 概览还可以使用 3 个插槽。`node` 只读显示当前节点和内核状态，`exit` 显示出口地区、网络类型、六档风险评级和 IP，点击进入代理组。`services` 显示服务状态卡片和全部服务入口。`quota` 可以独立使用。
- 可见的 `exit` 和 `services` 会通过内核的混合端口检测固定的公开站点。主题无法指定检测网址或读取响应数据。预览、未启动或尚未监听时不发起检测。见[出口与服务检测](../README.md#出口与服务检测)。
- `ui.chart(style, height, stretch)` 选择图表、指定高度并决定是否占用额外空间。省略 `style` 时用顶层图表。

### 导航描边和悬停效果

每个导航项可单独配置，也可像上面的例子一样共用一份配置。例如，`ui.nav('profiles', 'pill', { ring: 'none', hoverBg: 'tint' })` 会让「订阅」在悬停时只显示底色。只传 `{ ring: 'none' }` 即可关闭胶囊按钮的悬停描边。键盘焦点提示独立保留。

| 选项                          | 用途                                                                                                                                    |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `ring`                        | `'none'` 隐藏，`'hover'` 悬停显示，`'selected'` 仅当前页面显示，`'always'` 常显。默认 `'hover'`，`button` 默认 `'always'`。             |
| `ringWidth`                   | 0.5–6 逻辑像素，默认 2，`button` 默认 1。                                                                                               |
| `radius`                      | 0–64 的整数，单位为逻辑像素。0 为直角。`pill` 默认 14，顶部栏的选中底色沿用当前项圆角。                                                 |
| `ringColor`、`hoverRingColor` | 描边颜色和悬停时的描边颜色。默认取主题的 `ring`，常显的 `button` 默认沿用原按钮边框色。悬停颜色省略时沿用描边颜色，仅在描边可见时生效。 |
| `hoverBg`                     | 悬停时的底色。已选中的导航保留选中底色。`button` 沿用普通按钮的悬停效果，可用 `'surface'` 取消底色变化。                                |
| `transitionMs`                | 悬停、按压等状态的过渡时长，0–1000 的整数，默认 125 毫秒，0 为立即切换。顶部栏的选中滑块使用独立动画。                                  |

颜色字段使用 `ThemeTone` 名称，例如 `'ring'`、`'border'`、`'accent'`、`'tint'`。深浅色的具体色值在 `cssVars` 中设置。要让常显描边在悬停时变色，可传 `{ ring: 'always', ringColor: 'border', hoverRingColor: 'ring' }`。

### 服务状态布局

`ui.slot('services')` 默认两列，依次显示 ChatGPT、Claude、Discord 和 Bilibili。第二个参数可以传入布局选项，示例见本页开头。每个概览布局只能放一个服务区域。建议全宽区域用四列，侧栏用一到两列。

| 选项                               | 用途                                                                                                                                                                                                                |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `items`                            | 指定 1–13 个服务的优先顺序，不能重复。未列出的服务按内置顺序排在后面。可选 `chatgpt`、`claude`、`discord`、`bilibili`、`google`、`github`、`youtube`、`gemini`、`netflix`、`disney`、`prime`、`spotify`、`tiktok`。 |
| `limit`                            | 概览展示前几项，范围为 1 到 `items` 的长度。省略时展示 `items` 中的全部服务。                                                                                                                                       |
| `columns`                          | 每行 1–4 项。末行未满时靠左对齐。                                                                                                                                                                                   |
| `showIp`、`showRegion`、`showIcon` | 默认均为 `true`。关闭 IP 时只显示地区，关闭地区时只显示 IP 或替代它的节点名。两项都关闭时省略第二行。                                                                                                               |
| `gap`、`iconSize`、`fontSize`      | 卡片间距 0–64、图标大小 12–40、卡片字号 10–24，单位为逻辑像素。省略时随窗口大小调整。                                                                                                                               |

「全部 → 排序与展示」可调整顺序。自定义顺序按主题保存，宽版和紧凑版共用，各自的展示数量仍由布局决定。「恢复默认顺序」会重新使用主题定义的顺序。

切换布局只补查缺少的服务。点击卡片或「全部」可查看完整的 13 项服务及其出口信息。隐藏字段只影响概览卡片，详情仍显示完整数据。

### 自定义曲线

绘图函数在导入时执行。`samples(baseline, scale)` 返回 60 个采样位置，每个点是 `[x, y, scale]`。`x`、`y` 取值 0–1，原点在左上角。纵坐标由宿主按 `y + scale × 归一化采样值` 计算，限制在图内。两个通道共用最高上下行速率作为分母。固定点可省略 `scale`。`grid` 通道只接受固定点。

```js
function draw({ samples, line, fill }) {
  const down = samples(0.65, -0.6)
  const up = samples(0.65, 0.3)
  fill('download', [[0, 0.65], ...down, [1, 0.65]], 0.25)
  line('download', down, 2)
  line('upload', up, 1.5)
}
```

在 `defineTheme` 对象里写 `chart: draw`，或对某个组件使用 `ui.chart(draw, 150)`。每个布局最多三个图表。单个自定义图表最多 48 条路径、1200 个点。

### 自定义页面、卡片和主题设置

顶层的 `pages` 可以给主题新增页面。每个页面提供标题和返回组件数组的 `render({ ui, compact })` 函数。`shell` 返回的 `pages` 只调整已有内置页面的外框。自定义页使用默认外框，标题和滚动由宿主提供，内容里不要再放 `ui.page()`。

以下示例新增「更多」和「主题设置」两页。只有「更多」放在顶部栏，另外一页从卡片进入。点击规则卡的任何位置都会打开原生规则页。也可以按 ⌘K 或 Ctrl+K 搜索自定义页面的标题或 ID。

```js
/* global defineTheme */
defineTheme({
  apiVersion: 1,
  id: 'local.tools',
  name: '工具箱',
  author: '本地示例',
  version: '1.0.0',
  cssVars: { light: { primary: '#73253b' }, dark: { primary: '#ffbd8c' } },
  shell({ ui }) {
    return {
      top: [
        ui.slot('brand'),
        ui.spacer(),
        ui.nav('overview', 'pill'),
        ui.nav('custom:more', 'pill'),
        ui.spacer()
      ],
      body: ui.page()
    }
  },
  settings: { details: { label: '显示规则摘录', default: true } },
  pages: {
    more: {
      title: '更多',
      render({ ui, compact }) {
        return [
          ui.row(
            { gap: compact ? 10 : 16, align: 'stretch' },
            ui.card(
              { grow: true, to: 'rules' },
              ui.when('setting:details', ui.preview('rules'), ui.text('查看分流条件与目标策略'))
            ),
            ui.card({ grow: true, to: 'custom:options' }, ui.preview('navigation'))
          )
        ]
      }
    },
    options: {
      title: '主题设置',
      icon: 'sliders',
      render({ ui }) {
        return [ui.card(ui.navOrder()), ui.card(ui.setting('details'))]
      }
    }
  }
})
```

- `ui.nav('custom:more', 'pill')` 和 `ui.card({ to: 'custom:more' }, …)` 用 `custom:` 前缀引用自定义页面，内置页直接用 `'rules'` 等页面名。从自定义页面点击卡片后，标题旁的返回按钮会逐级回到来源页。直接切换顶部栏入口会结束这段导航。
- 设置 `to` 后，宿主会绘制目标的图标、标题和箭头。至少传入一个展示组件。可以组合文字、读数、图表、预览和条件，卡片内不能再放导航、跳转卡、操作插槽、计数器或设置控件。需要独立按钮时，请用普通 `ui.card` 包住 `ui.nav` 等控件。
- `ui.preview('rules')` 显示已应用配置的摘录，最多三条，优先保留 `MATCH`。只检查前 32 条及末条，跳过复杂条件。实时开关和完整内容在规则页查看。`dns` 显示解析路径，`overrides` 显示覆写层数和数量，`proxy`、`tun`、`core`、`sniffer` 分别显示代理地址、拥塞控制、内核信息和嗅探设置，`navigation` 缩略显示顶部栏。实时流量卡可以像[日落橘猫](sunset.theme.js)一样组合 `ui.value` 与 `ui.chart`。
- `ui.card({ to: 'portrait' }, ui.preview('portrait'))` 添加「个人画像」卡片，显示称号、起飞次数和地区数。画像和足迹由宿主绘制，主题脚本无法读取统计数据。
- `ui.navOrder()` 只移动 `shell.top` 中直接放置的 `ui.nav`，品牌、间隔、窗口按钮和嵌套组件留在原位。需要至少两个不同的入口，同一布局不能有重复入口。宽窄布局共用排序，各自未声明的入口会跳过。可恢复主题作者的默认顺序。
- `ui.setting('details')` 生成开关，`ui.when('setting:details', 开启时组件, 关闭时组件)` 在宿主内选择分支。排序控件和每个开关在一个自定义页面中各限一次。使用中的主题会自动保存修改。预览期间只暂存这两类修改，点「使用主题」「安装并使用」或「更新并使用」才保存。
- 偏好按主题 ID 分开存储。更新主题时，请保留仍在使用的页面和设置 ID。已有排序会保留仍存在的入口，新入口追加到末尾。移除插件会清除其偏好。
- 每个主题可新增 12 个页面和 16 个布尔设置。两类 ID 都限 1–40 个英文字母、数字、短横线或下划线。页面标题最多 20 字，在同一主题内唯一，图标可选 `grid`（默认）、`sliders`、`bookmark`、`layers`。设置名最多 40 字。

### 调整「应用设置」

省略 `settingsPage` 时沿用原生设置页，默认包含「Tailscale 组网」。导入主题时，宿主把默认项目 ID 列表传入此函数，按返回顺序展示项目。函数只接收 ID，不能读取设置值。安装时保存返回的列表。若要跟随新版客户端的默认项目变化，可重新导入主题。

默认顺序为 `appearance`（外观）、`themes`（主题商店）、`launchAtLogin`、`autoStartCore`、`traySpeed`、`trafficLogger`、`autoCloseConnection`（含从属开关）、`mitm`、`tailscale`、`plugins`、`userAgents`、`updates`、`mcp`、`backup`、`about`。相邻的通用选项自动分组。还可以加入其他内置页（如 `dns`、`tun`）或已声明的自定义页（如 `custom:more`）。列表至少保留一项，不能重复或链接到 `settings` 自身。

例如，在 `defineTheme({...})` 中加入 `settingsPage(items) { return ['dns', ...items.filter((id) => id !== 'tailscale')] }`，即可置顶 DNS 并移除默认组网入口。再在「更多」的 `render` 中加入 `ui.card({ to: 'tailscale' }, ui.preview('tailscale'))`。卡片显示开关、设备类型和前置代理，点击进入原生设置页。完整示例见[日落橘猫](sunset.theme.js)。

## 运行和保存

只导入可信文件。导入时 QuickJS 运行脚本并生成布局数据。脚本没有 Node、文件、网络、订阅正文、系统代理接口或任意原生回调，交互通过宿主定义的组件完成。安装后只保存校验过的数据到 `themes.json`。重启、窗口缩放和实时流量更新都不会重新运行第三方脚本。

扣除封面 Data URL 后，单个源文件最多 128 KiB，生成的主题最多 64 KiB。QuickJS 设置 16 MiB 堆、256 KiB 栈和 250 ms 协作式中断。每个布局最多 96 个组件、8 层嵌套，每个容器最多 24 个子组件。主题库最多 64 个插件，含封面共计最多 2 MiB。校验未通过时保留原有主题。主题库损坏时应用临时回退到经典橙。

仓库内可运行 `nub run typecheck:themes` 检查示例类型，运行 `cargo test --locked --manifest-path native/Cargo.toml --lib theme` 检查插件解析和主题切换。
