# Wave 2 · 本地候选与验收

2026-12-01。以 `ab09416` 为基线完成 Wave 1 的三项审计及 Wave 2 疑难表单与诊断。候选包 Manifest 版本为 `0.2.1`。 [执行规格](spec.md) · [实施切片](tickets.md) · [构建与回归入口](../../README.md)

| 构建项 | 记录 |
| --- | --- |
| 本机 ZIP | `test-results/wave-2/final/Vault-Wave-2-dd7d25ebf0dd-chrome-mv3.zip`，6,630,165 B，54 项 |
| ZIP SHA-256 | `dd7d25ebf0dd5b58bfdf56dca66b382dbdbb3e9f229a17023cbe9508bb1cee98` |
| 解压树 | `test-results/wave-2/final/unpacked`，SHA-256 `7cfce970d9343b3f16f6f6306515beb9f4db5f937715851e3f6be955a231c944` |
| 包内核心 WASM | `assets/background.wasm` 为 253,745 B，距 250 KiB 上限余 2,255 B |
| 权限 | Manifest 权限、主机授权、CSP 和网页可访问资源与 Wave 1 候选及 v0.2.1 正式包一致 |

## Wave 1 的三项审计

- `LOCKED_FILL_PORT` 在后台接入时拒绝非受信页面。`watchLocked` 复核会话意图和窗口，解锁后重新核对原文档和授权，续填只消费一次。 [锁库续填决策](../adr/0004-locked-fill-continuation.md) · [后台回归](../../apps/extension/src/browser-background.test.ts) · [原生续填回归](../../scripts/test-locked-fill.cjs)
- 「尚未备份」按当前库和当前网盘账号确认的覆盖计数判断。累计 10 处改动同时超出可写同步和本地确认备份的覆盖范围时重新提醒。探针、元数据检查、只读和失败均不推进可写覆盖。历史恢复在读回确认后记账，本轮未覆盖的并发编辑继续显示待传。 [备份证据决策](../adr/0005-cloud-copy-evidence.md) · [控制器回归](../../apps/extension/src/vault-controller.test.ts) · [首页回归](../../apps/extension/src/ui/VaultList.test.ts)
- `vault-mark` 在子框架收到原生菜单点击时提示打开「填充诊断」。顶层仍可启动点选。两种路径都纳入原生回归，并核对扩展实际收到的菜单事件及其结果。 [执行规格](spec.md) · [菜单回归](../../scripts/test-login-marks.cjs)

## Wave 2 功能

获焦输入框解除只读或切换为密码框后恢复填充入口。账号入口提供「仅填账号」，符合条件时可显式选择「填入并继续」。继续操作最多等待 5 秒，只向原表单中唯一符合条件的空密码框补填一次。表单或提交目标变更、换页、锁库、超时及写入后重挂载均停止补填。 [执行规格](spec.md)

「当前网站」的「填充诊断」按需检查当前标签，显示可确认的原因和对应动作。诊断消息不带账号、字段值或完整网址。 [执行规格](spec.md)

### 源码范围

| 路径 | 改动 |
| --- | --- |
| `apps/extension/entrypoints/`、`apps/extension/src/{autofill-*.ts,staged-login-dom.ts}` | 填充入口、分步授权、表单核对及诊断消息 |
| `apps/extension/src/{ui/,vault-controller.ts,sync/}` | 当前网站操作、备份提醒、已验证的同步覆盖 |
| `crates/vault-core/`、`scripts/test-wakeup*` | 按需读取账号和分步密码，诊断构建与冷恢复测点 |
| `scripts/test-wave-2.cjs`、`scripts/test-autofill.cjs`、`scripts/test-login-marks.cjs` | 疑难表单、操作步骤及原生菜单回归 |

## 回归结果

Edge `158.0.4370.45` 与 Helium `158.0.8127.88` 使用同一解压树、独立配置和合成凭证。下表中报告路径相对于本机 `test-results/wave-2/final/`。

| 检查 | 结果与报告 |
| --- | --- |
| Rust、Vitest、TypeScript、构建与打包 | Rust 100 项及 1 项 doctest 通过。Vitest 首轮 429 项通过，另 4 项用固定 SHA-256 的公开 Stratum 和 andOTP 夹具补跑通过。类型检查、构建和打包通过。`source-exit-codes.json`、`test-public-fixtures.log`、`build.json` |
| 疑难表单 | 两端各 21 项通过，覆盖晚挂载、动态属性、受控输入、影子树、分步授权及拒绝路径。`wave-2-forms.json` |
| 通用填充 | 首轮旧脚本停在改版后的操作步骤。适配「仅填账号」和网站设置折叠层后，两端通过，跨框架与六格验证码截图位于 `autofill-recheck/`。首轮日志为 `test-autofill.log` |
| 原生标记入口 | 首轮未出现点选界面，旧日志无法确认菜单分发。改用 Windows UI Automation 激活原生菜单并确认扩展收到事件后，两端通过。`native-recheck/login-marks-edge.json`、`native-recheck/login-marks-helium.json` |
| 烟雾、锁库续填、原生侧栏、数据安全 | 两端通过。`browser-smoke.json`、`locked-fill.json`、`sidepanel.json`、`test-data-safety.log` |
| 整包回环 | 首轮在 Helium 拉取已发布的历史恢复版本时锁库中断。触发源未查明。同包隔离复跑通过，覆盖只读恢复、首次可写、换账号、并发编辑和历史恢复。空闲整包上传和下载均为 0 B。`test-pack-sync.log`、`pack-recheck/pack-sync-loopback.json` |

### 界面审查

按 Impeccable 的适配和审查口径，在 Edge 无头浏览器中检查 400×600 Popup、330×600 侧栏和 840×650 完整标签页。三种尺寸的六个诊断状态共 18 项通过。每项用 Tab 与 Enter 展开、复查，9 项对应操作可用键盘触发，未见横向溢出、页面异常、控制台报错或请求失败。14 个 JS/CSS 响应与候选包逐字节一致，扩展消息由本地夹具返回。内置可见浏览器打开预览后报告 `BROWSER_SESSION_CLOSED`，未完成这次可见复验。原生菜单、Popup 与侧栏仍有上表的双端验收记录。

本机报告 `ui-recheck/diagnostic-layout.json`，截图 `ui-recheck/popup-no-match.png`、`ui-recheck/panel-embedded.png`、`ui-recheck/tab-disabled.png`。Impeccable `detect` 退出 0，16 条建议均在未改的标记点选器及既有样式中。检测原始输出为 `impeccable-detector.log`。[界面验收口径](spec.md#验收边界)

### 双轴代码审查

- Standards 复核端口来源、写入覆盖与构建隔离。普通构建和插桩构建各用独立工件，复建诊断扩展前后默认产物 108 个文件的摘要一致。两种构建的冷唤醒测试仍按相同的逐样本规则验收。
- Spec 复核同一表单、提交目标和授权的边界。补填前用原生接口查 form 地址和方法，拒绝提交按钮单独覆盖目标和有歧义的确认密码框。诊断重新展开时重查，旧文档的结果在同址重载时也会失效。复查未发现其他阻止本地候选交接的 P0/P1。 [执行规格](spec.md) · [疑难表单回归](../../scripts/test-wave-2.cjs)

### 冷唤醒

常规候选每端对单条目和千条库各采 10 个样本。Edge 和 Helium 的 WASM 冷恢复中位数，单条目分别为 92.75 ms 和 67.60 ms，千条分别为 103.80 ms 和 85.35 ms。两端均未达到每样本 `<5 ms` 的门槛。 [冷唤醒诊断](../cold-wake-diagnostics.md#wave-2)

## 签收

- #53 可补双端合成疑难表单、填充诊断、iframe 原生标记反馈及三项审计修复的证据。保留真实站点验收项，整票继续开放。[#53](https://github.com/IZRINO/vault-extension/issues/53)
- #51 H3 可附合成站点的列表、填充、保存更新及原生菜单证据。真实站点仍须用专用账号重复多步登录、保存和改密、右键及诊断，H3 待签。[#51 H3](https://github.com/IZRINO/vault-extension/issues/51)
- 整包同步证据来自双浏览器回环 WebDAV。#52 的真实 Koofr 与坚果云实测状态沿用原验收记录。[#52](https://github.com/IZRINO/vault-extension/issues/52)
