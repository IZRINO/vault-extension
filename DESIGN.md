---
name: Vault
description: 取件柜式的本地密码库界面
colors:
  door: "#cb431e"
  door-text: "#b23a18"
  on-door: "#fff"
  ground: "#f2f3ef"
  panel: "#fff"
  well: "#e7e9e3"
  line: "#d8dcd4"
  line-strong: "#879089"
  ink: "#1f2428"
  ink-secondary: "#4a5459"
  ink-muted: "#5f696e"
  primary: "#1f2428"
  primary-hover: "#343c42"
  on-primary: "#fff"
  got: "#0e7f52"
  lamp-on: "#8df5bf"
  lamp-off: "#ffd28a"
  warn-soft: "#fff1c9"
  danger: "#b3261e"
typography:
  display:
    fontFamily: 'Bahnschrift, "DIN Alternate", "Roboto Condensed", "Segoe UI", "Microsoft YaHei UI", sans-serif'
    fontSize: "1.25rem"
    fontWeight: 700
    lineHeight: 1
    letterSpacing: "0.04em"
  headline:
    fontFamily: '"Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", "PingFang SC", "Noto Sans CJK SC", system-ui, sans-serif'
    fontSize: "1.5rem"
    fontWeight: 700
    lineHeight: 1.3
  title:
    fontSize: "1.0625rem"
    fontWeight: 700
    lineHeight: 1.3
  body:
    fontFamily: '"Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", "PingFang SC", "Noto Sans CJK SC", system-ui, sans-serif'
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontSize: "0.8125rem"
    fontWeight: 600
    lineHeight: 1.5
rounded:
  code-cell: "4px"
  plate: "6px"
  control: "8px"
  dialog: "12px"
  pill: "99px"
spacing:
  action-gap: "8px"
  section-gap: "12px"
  gutter: "16px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    rounded: "{rounded.control}"
    padding: "0 14px"
  button-primary-hover:
    backgroundColor: "{colors.primary-hover}"
  button-secondary:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "0 14px"
  input:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    rounded: "{rounded.control}"
    padding: "9px 12px"
  filter-chip:
    backgroundColor: "{colors.well}"
    textColor: "{colors.ink-secondary}"
    rounded: "{rounded.pill}"
    padding: "0 12px"
  card:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.control}"
    padding: "14px"
  nav:
    backgroundColor: "{colors.panel}"
  code-cell:
    backgroundColor: "{colors.well}"
    textColor: "{colors.ink}"
    rounded: "{rounded.code-cell}"
    width: "22px"
    height: "30px"
---

# Design System · Vault

## Overview

**Creative North Star: "取件柜"**

喷塑钢板的浅灰底、白色格口和橙红柜门构成已经使用的界面。格口牌帮助辨认条目，右侧保留常用动作。锁定屏是一整面关着的柜门，解锁时收起一次。

同一套样式覆盖弹窗、侧栏和整页。YAML 记录浅色基准。实现使用 CSS 变量，并随系统切换明暗主题。[CSS 令牌](apps/extension/src/ui/styles/tokens.css) · [基础控件](apps/extension/src/ui/styles/base.css) · [外壳布局](apps/extension/src/ui/styles/shell.css) · [视图样式](apps/extension/src/ui/styles/views.css)

**Key Characteristics**

- 橙红外壳和克制的白色或深灰内容面。
- 等宽数字、固定取件码格和紧凑的凭证行。
- 文案、图形和颜色共同说明状态。

## Colors

### Primary

- **橙红柜门** `door` 用在顶栏与锁定屏，搭配 `on-door`。浅色内容面上的选中项用更深的 `door-text`。
- **石墨主按钮** `primary` 用于提交等主要操作，深色主题使用同名变量的浅色值。

### Secondary

- **取用绿** `got` 用于已复制反馈。锁定胶囊内用 `lamp-on` 与 `lamp-off` 配合「已解锁」和「已锁定」。
- **警示黄** `warn-soft` 用于需要关注的提醒。**故障红** `danger` 用于错误与危险动作，警示面与文字使用源样式的成对变量。

### Neutral

- `ground` 是柜体底色，`panel` 是条目和表单面，`well` 用于次级填充、筛选和码格。
- `ink`、`ink-secondary` 和 `ink-muted` 分别承载内容、辅助文字和提示。`line` 负责分隔，`line-strong` 负责可操作控件的轮廓。

**The State Label Rule.** 用文字交代状态和下一步，颜色用于辅助辨认。

## Typography

- 字标用较窄的数字字体族，20 px／700。动态码与恢复码使用 Bahnschrift 优先的数字字体，生成的密码使用 Cascadia Mono 优先的等宽字体。
- 解锁标题 24 px／700，内页标题 17 px／700。条目名 15 px／600，正文 14 px／400，表单标签 13 px／600，窄栏导航文字 12 px／600。
- 动态码使用等宽数字，更新时保持字宽与格口尺寸。

## Layout

- Popup 固定为 400×600。约 330 px 的侧栏与 Popup 都使用顶栏、可滚动内容、固定底部导航，内容横向留边 16 px。
- 非 Popup 从 760 px 起用 216 px 左导航，顶栏跨列。内容单列上限 680 px，搜索区上限 640 px。
- 359 px 及以下将双列表单折成一列。操作组按需换行，条目标题和副标题可省略长文字，筛选条可横向滚动。对话框为 `min(360px, calc(100vw - 32px))`，底部动作可换行。

## Elevation & Depth

- 用底色、内容面和细边线分层。条目、设置卡和生成结果用 `--shadow-1`。对话框、菜单、浮起的解锁面板和通知用 `--shadow-2`。
- 对话框使用 `--backdrop` 遮罩。收门动画只在当前页面刚解锁时出现，遵循系统减少动态效果设置。

## Shapes

- 格口牌是 40×40 px 的圆角方块，半径 6 px。按钮、字段、条目与卡片使用 8 px 圆角，锁定面板和对话框使用 12 px。
- 筛选和状态使用胶囊轮廓，验证码用独立的 22×30 px 格口和 4 px 圆角。

## Components

- **按钮**。常规高至少 40 px，紧凑型 34 px，锁定表单主要动作 46 px。石墨实底是主要动作，有边框的面色按钮是次要动作，图标按钮提供悬停文字与可读名称。
- **文本字段**。普通字段高至少 42 px，有明确标签。键盘焦点用 2 px 轮廓，橙红背景上的轮廓改为白色。
- **筛选**。胶囊高至少 32 px，默认是槽面，当前筛选用实底并带 `aria-pressed`。
- **条目和设置卡**。条目至少 60 px 高，按格口牌、名称与副标题、快捷动作排列。设置卡内边距 14 px，纵向间隔 12 px。
- **主导航**。宽度较小时四项均分，用顶部色线和橙红字说明位置。整页改用左侧列表，当前项用槽面和橙红字。
- **取件码格**。动态码的每一位都在固定格口中原位更新，恢复码和密码生成结果使用可整段选取的文本面。

## Do's and Don'ts

- Do 在 400×600 和约 330 px 两种窄视图里检查主要动作、键盘焦点和长中文文案。
- Do 复用主题变量、控件和简体中文动作名称。错误写出发生的事和下一步。
- Do 用同一组中性色面和圆角延伸现有界面。橙红用于外壳与当前位置。

## Assets & Provenance

- **Source Vector:** [scripts/vault-icon.svg](scripts/vault-icon.svg) (`481 B`, SHA-256 `8f9c092931f9e5450e0870d6832be4d4e49b3f22ec07a42d494a073f76e3f955`) — recreated on 2026-12-09 from the user-approved Swiss industrial parcel-locker icon design (`128×128` viewBox, transparent background) using DESIGN.md `#CB431E` (`door`) and `#FFFFFF` (`panel` / `on-door`) tokens.
- **Deterministic Build Script:** [scripts/build-icons.cjs](scripts/build-icons.cjs) — renders `scripts/vault-icon.svg` in headless Chromium/Edge (`omitBackground: true`, `deviceScaleFactor: 1`) at exact viewports and verifies PNG magic header + `IHDR` dimensions.
- **Unused Raster Removal:** Removed unused template asset `apps/extension/public/wxt.svg`. No third-party or unverified raster assets ship in the extension package.

| Shipping Raster | Dimensions | Byte Size | SHA-256 |
| --- | --- | ---: | --- |
| `apps/extension/public/icon/16.png` | `16×16` | `395 B` | `67ea9bfbbf51da30b667963ca36a87439019f0f94c400ce387b77ccdab4f6071` |
| `apps/extension/public/icon/32.png` | `32×32` | `657 B` | `88031f002a4e0f798988a32954f8f0b2355825e8ce3d7c17256460075218387c` |
| `apps/extension/public/icon/48.png` | `48×48` | `862 B` | `f71903373aca5151703adde42ef01459ec5616639d020cfd2afb806ad3d8a7dc` |
| `apps/extension/public/icon/96.png` | `96×96` | `1,736 B` | `9ddeec915cb97ca8795eb4e2d9a423e9956d3b7588e1dc18bda7ac6ab1cc851b` |
| `apps/extension/public/icon/128.png` | `128×128` | `2,191 B` | `49532d6f0b96351f8d83996a8e837611f70368e0653cd6156f6e660902891d18` |
