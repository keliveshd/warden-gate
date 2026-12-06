# warden-gate 控制台 UI 设计规范 v1

适用页面：`/ui`（审批台）、`/ui/devices`、`/ui/login`、`/ui/init`、`/ui/reset`、
`/ui/authorize`、`/ui/setup`（向导）、`/approve` 结果页（notice / decide_error）。
实现载体：`rust/src/console.rs` 的 `pub(crate) const CSS`（唯一样式源）+ `shell()` 外壳，
`main.rs` 的 `ui()` / `devices_page()` 通过 `console::CSS` 复用。

## 1. 设计原则

| 项 | 取值 | 理由 |
| --- | --- | --- |
| 主色 | 靛蓝 `#6366f1`（深色）/ `#4f46e5`（浅色） | 现代 SaaS 通用语义色，深底对比度 6.1:1；与红/黄/绿语义色区分度高，避开"蓝色=链接"的歧义 |
| 语义色 | ok `#3ddc97` · warn `#f5c451` · danger `#ff7b72` | 只出现在徽章、倒计时、危险按钮上，永不作为大面积底色 |
| 字体 | `-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", Roboto, Helvetica, Arial, sans-serif` | 中文优先的系统栈，零字体下载，审批台 90% 在手机上打开 |
| 等宽 | `ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace` | topic / 请求 ID / 命令必须字形可辨 |
| 字号 | 正文 15px · 辅助 13.5px · 说明 12.5px · 徽章 11.5px · h1 18px | 手机端 15px 起步，避免 iOS 输入框缩放（<16px 会放大页面） |
| 间距 | 4px 基准：`--s1..--s6` = 4/8/12/16/24/32 | 卡片内 16、栈间距 12、区块间 24，节奏统一 |
| 圆角 | 8 / 12 / 16 / 999px | 按钮与输入 8，卡片 12，弹窗与外壳 16，徽章胶囊 |
| 阴影 | `--sh1` 1px 贴地 / `--sh2` 10px/30px 悬浮 | 深色主题只靠 1px 描边分层，阴影仅在弹窗与主卡片使用 |
| 层级 | 背景 `--bg` → 卡片 `--card` → 卡片内块 `--card-2` | 三级足够；不做重投影、不做玻璃拟态 |

所有 token 定义在 `:root`（深色）与 `html[data-theme=light]`（浅色），
另有一条 `@media (prefers-color-scheme: light)` 兜住禁用 JS 的浅色系统。

## 2. 组件规范

| 组件 | 类名 | 关键属性 |
| --- | --- | --- |
| 按钮·主 | `.btn` | `min-height:44px`、`padding:0 16px`、`background:var(--brand)`、`radius:8`、`font-weight:600` |
| 按钮·次 | `.btn.ghost` | 透明底 + `1px var(--line-2)`，hover 抬到 `--card-2` |
| 按钮·危险 | `.btn.danger` | `--danger-bg` 底 + `--danger-line` 边，hover 反转实心 |
| 按钮·幽灵/图标 | `.icon-btn` | 40×40 方形，仅描边，用于主题切换 |
| 按钮·通栏 | `.btn.block` | `width:100%`，登录/初始化主操作 |
| 输入 | `input` / `select` / `textarea` | `min-height:44px`、`background:var(--bg-2)`、`:focus` → `border-color:var(--brand)` + `box-shadow:0 0 0 3px var(--brand-soft)` |
| 字段 | `.field` | `<span>` 为 13px `--ink-2` 标签，块间距 12 |
| 卡片 | `.card` | `--card` 底、`1px --line`、`radius 16`、`padding 24`、`--sh2` |
| 请求卡 | `.req` | 左侧 3px 主色条（`::before`）、`padding 16`、标题 15/600 |
| 设备卡 | `.dev` / `.dev-head` / `.dev-body` / `.dev-meta` / `.dev-qr` / `.dev-acts` | flex 换行：头部名称 15/650 + 通道徽章 + 状态徽章；主体左 `dl` 式 `.kv` 元信息、右二维码列（`max-width:10rem`）；动作行按钮 40px 高 |
| 徽章 | `.badge` + `.ok` `.warn` `.err` `.brand` | 胶囊、11.5px、1px 同色半透明描边 + 12% 底色 |
| 空状态 | `.empty` | 1px 虚线、居中、必须含一句"下一步去哪"的 `.btn` |
| 结果页 | `.card` + `.result-icon` + `.badge` + `.actions` | 44px 圆形图标（✓ / ! / ✕ / ↻），底色/描边/前景全取语义 token；其后接 `.badge` 类别、h1 标题、`.sub` 原因、`.actions` 动作组，底部 `.footer-note` 收尾 |
| 提示条 | `.notice` + `.warn` | 左 3px 语义色边，说明"为什么现在不能做" |
| Toast | `.toast` | `--ok-bg` 底、`role=status`、`animation:wg-in .18s`、右上角关闭按钮由 JS 注入 |
| Dialog | `dialog` + `.acts` | 24px 内边距、`::backdrop` rgba(6,8,12,.62)、动作右对齐 |
| 倒计时 | `.left` | 胶囊、`tabular-nums`、warn 底；`.due` 切 danger；`data-exp` 由 tick 每秒改写 |
| 请求类型图标 | `.rtype` | 26px 方块、`--brand-soft` 底、`--brand` 前景，单字字形（钥/记/卡/身/秘），无色块噪声 |
| 动作组 | `.acts` | `flex` + `gap 8` + 换行；主操作 `flex:1 1 0`，移动端整行堆叠 |
| 步骤条 | `.steps` + `.step-dot` + `.on` | 4 段 3px 细条，已完成填主色 |
| 表格 | `.tbl` | 无外框、仅行分隔、表头 11.5px 大写字距 |
| 二维码 | `.qr` | 104px、白底、`image-rendering:pixelated`（必须保持深色码点白底，反向码扫不出） |

## 3. 交互规范

1. **焦点可见**：全局 `:focus-visible { outline:2px solid var(--brand); outline-offset:2px }`；
   输入框用 `box-shadow` 环，不用 `outline:none` 了事。
2. **触控目标 ≥44px**：所有 `.btn`/`input`/`select` 与移动端导航项；`.icon-btn` 40px +
   8px 视觉留白（等效 48 命中区）。
3. **键盘可达**：原生 `<dialog>` 的 `showModal()` 自带焦点陷阱与 `Esc` 关闭；`[data-close]`
   与 `#dlgok` 都是 `<button>`，Tab 顺序 取消 → 确认；确认按钮回车即触发。
4. **prefers-reduced-motion**：全局把 `animation/transition` 压到 0.001ms（保留状态变化）。
5. **主题**：默认跟随 `prefers-color-scheme`；手动切换写入 `localStorage["wg-theme"]`，
   与审批台共用同一 key，跨页保持一致；`<meta name=theme-color>` 同步。
6. **空态引导**：空态必须给"下一步"链接（去绑设备 / 去临时授权 / 下拉刷新），
   不出现只有"暂无数据"四个字的页面。
7. **结果页三段式**：发生了什么 → 为什么 → 现在点哪里；每个结果页至少一个主按钮。
8. **移动端优先**：断点 640px。≥640 用顶部横排导航；<640 导航降级为底部固定标签栏
   （`env(safe-area-inset-bottom)` 适配 iPhone 手势条），主内容区补 88px 下内边距。
9. **表单错误就近显示**：错误文案紧贴表单底部（`.err`），不弹 alert；重试保留已填内容。

## 4. 页面走查清单

| # | 页面 | 现状问题 | 改造点 | 优先级 |
| --- | --- | --- | --- | --- |
| 1 | 登录 `/ui/login` | 无品牌区、输入框靠内联 style 撑间距、错误文字与表单同色 | 品牌块 + `.field` 结构 + `.err` 语义色 + 通栏主按钮 | P0 |
| 2 | 登录 | 深浅色写死深色，浅色系统下刺眼 | 接入主题 token + 主题按钮 | P0 |
| 3 | 登录 | 安全网络拦截页只有一句"重试"链接 | 结果页样式 + `.btn` 主操作 + 为什么/怎么办两段 | P1 |
| 4 | 初始化 `/ui/init` | 三个字段无分组，密码规则只在 label 里 | 字段分组 + `minlength` 提示 + 通栏按钮 + 返回登录 | P0 |
| 5 | 复位 `/ui/reset` | 危险操作与普通表单同视觉，无风险提示 | `.notice warn` 风险条 + 危险按钮 + 备份说明上移 | P0 |
| 6 | 向导 `/ui/setup` | 整页写死深色、裸 radio、内联 hex 色 | 换 token 化样式表（深浅色跟随）+ 44px 触控 + `.modes`/`.opt` 分组；`.seg` 卡片单选与 `.kv` 摘要留待 P2 | P0 |
| 7 | 向导 | 测试连接/保存的反馈只是一行彩色文字 | 状态区加 `.badge` + 禁用态 + 重启轮询文案 | P1 |
| 8 | 审批台 `/ui` | 请求卡无类型图标、倒计时弱、按钮等宽抢视线 | 左侧状态色条 + 类型徽章 + 胶囊倒计时 + 主次按钮分明 | P0 |
| 9 | 审批台 | 空态只有两行灰字 | 空态加图标 + "去设备页开启推送"主按钮 | P0 |
| 10 | 审批台 | 最近记录表格在手机上横向溢出 | 640px 下隐藏"来源"列，改两行堆叠 | P1 |
| 11 | 审批台 | 导航挤在标题旁，手机上难点 | <640 降级为底部标签栏 | P1 |
| 12 | 设备页 `/ui/devices` | 4 列表格，手机上二维码被压扁 | 改设备卡：头部徽章 + 二维码/端点 + 动作行 | P0 |
| 13 | 设备页 | 二维码 5rem 偏小、无白边留白 | `.qr` 104px 白底 + 4px 内边距 | P1 |
| 14 | 设备页 | 绑定表单与说明混排 | 分节：ntfy 表单 / PWA 四步引导（`<ol>` 带序号） | P1 |
| 15 | 授权页 `/ui/authorize` | 独立 HTML，样式与其它页两套 | 收敛到 `shell()` + 共享 CSS | P0 |
| 16 | 授权页 | 危险/次要动作没有主次 | 主按钮"授权并解锁" + 幽灵"返回审批台" | P1 |
| 17 | 结果页 | 徽章内联 style 传色值，深浅色下对比不足 | `.result` 三段式 + `.badge` 语义类 | P0 |
| 18 | 结果页 | 过期/已拒绝/失败文案结构不一致 | 统一"标题 + 原因 + 请求 ID + 动作组" | P1 |
| 19 | 全站 | 无 `:focus-visible`，键盘用户看不到焦点 | 全局焦点环 | P0 |
| 20 | 全站 | 按钮高度 36–38px，手机上易点错 | 统一 44px | P0 |
| 21 | 全站 | 动画无 `prefers-reduced-motion` 兜底（仅 toast 有） | 全局降级规则 | P1 |
| 22 | 全站 | 深浅色各页实现不同（有的写死、有的跟随） | 单一 token 源 + 同一 localStorage key | P0 |
| 23 | 全站 | `.mono` 在长 topic 上溢出 | `word-break:break-all` + 复制提示 | P2 |
| 24 | 全站 | 表格无 hover/focus 反馈 | 行 hover 底色 | P2 |
| 25 | 审批台 | 推送面板藏进 `<details>`，首次用户找不到 | 未启用推送时展开并给主按钮 | P2 |

## 5. 实现状态（本轮）

已落地 P0 + P1 全部条目：`console.rs` 的 `CSS`/`THEME_JS` 成为唯一样式源，
`shell()`、`login_html`、`login_gate`、`setup_hint`、`init_page`、`reset_page`、
`authorize_page`、`notice_page`、重启页、`SETUP_TPL`，以及 `main.rs` 的 `ui()` 与
`devices_page()` 全部改为引用同一套 token 与组件类；三处 `<head>` 均加首屏主题引导脚本
（`localStorage["wg-theme"]` → `data-theme`），消除浅色系统下的深色闪屏。

仍未做（P2，独立排期）：主题按钮在认领后同步 `aria-label`；`.mono` 长文本复制按钮；
表格行 hover；推送面板首次自动展开；向导 `.seg`/`.kv` 结构升级。

不变式：所有 id / `data-*` / 表单字段名 / 跳转与状态码保持原样，`PUSH_JS` 与
`ui()` 内联脚本依赖的 DOM 契约（`#dlg`、`#dlgok`、`#dlgtitle`、`#dlgtext`、
`#pushbox`、`#pushdot`、`#pushstate`、`#pushhint`、`#pushacts`、`#toast`、
`#theme`、`.left[data-exp]`、`[data-act]`、`[data-close]`、`.dot.on/.off`）逐一保留。
