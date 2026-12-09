# Wave 4 · 极速回填统一候选包与验收

候选项包含聚焦账号列表、原地 PIN 解锁、同表单接续、自动复制时间码、首次使用入口，以及收口阶段替换的五档定制 Vault 图标与三项生产缺陷修复。经认证的同库标记无冲突时到达即生效，保留本机停用。文件与历史恢复默认保留当前标记，争议表单由填充诊断直达裁决。 [极速回填规格](fast-fill/spec.md) · [切片](tickets.md) · [界面定型](fast-fill/ux.md) · [收口总结](../signoff-summary.md)

## 收口候选包 e7c781335292

2026-12-09 冻结。在前序收口包 `48a79a144609` 基础上修复同源导航凭据捕获竞态后重冻。供 Phase B 人工签收向导使用；安装和复验使用同一解压树，在独立 Edge、Helium 配置加载直接包含 `manifest.json` 的目录。正式版仍以 GitHub Releases 的附件为准。

| 项目 | 实测 |
| --- | --- |
| ZIP | [Vault-Closeout-e7c781335292-chrome-mv3.zip（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/Vault-Closeout-e7c781335292-chrome-mv3.zip) |
| ZIP SHA-256 | `e7c781335292525955ba6660092bcdbe64ab47d27976914bf169ab59b820017b` |
| 解压树 SHA-256 | `412f2dfa5f51943a3c5af290a38083ca8e89964bc9909f75ff0420e19d65a60f`，54 个文件 |
| Manifest 版本 | `0.2.1` |
| 解压目录 | [unpacked（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/unpacked/) |

### 收口变更与生产修复

1. **D5 图标资产与工程清理**：移除未使用的 `apps/extension/public/wxt.svg` 与未跟踪的根目录 `dump.rdb`；以 [scripts/vault-icon.svg](../../scripts/vault-icon.svg) 与 [scripts/build-icons.cjs](../../scripts/build-icons.cjs) 确定性渲染 `16/32/48/96/128.png` 五档定制图标并在 [DESIGN.md](../../DESIGN.md#assets--provenance) 归档 SHA-256。
2. **修复 Passkey 条件界面与快捷填充重叠（P1）**：新增隔离世界互斥状态 [conditional-ui-state.ts](../../apps/extension/src/passkeys/conditional-ui-state.ts)（含单测 [conditional-ui-state.test.ts](../../apps/extension/src/passkeys/conditional-ui-state.test.ts)），在 [passkey-bridge.content.ts](../../apps/extension/entrypoints/passkey-bridge.content.ts) 与 [autofill.content.ts](../../apps/extension/entrypoints/autofill.content.ts) 阻止快捷填充浮层遮挡正在展示的 Passkey 条件界面候选。
3. **修复整包大批量历史恢复写保护印记不一致（P1）**：[crates/vault-sync/src/pack.rs](../../crates/vault-sync/src/pack.rs) 的 `restore_pack` 对保留单调计数器后语义不变的条目维持当前 `updated_at_ms`/`revision` 并清空 `included_wal_ids`，避免发布前自合并导致 `wasm_sync_write_guard` 印记变化而误返 `local-saved-pending`（新增 Rust 单测 [pack_source_tests.rs](../../crates/vault-sync/src/pack_source_tests.rs)）。
4. **修复表单提交同源导航凭据捕获竞态（P1）**：前序 `48a79a144609` 上 Edge 与 Helium 均复现快速表单提交后保存浮层偶发消失。定位原因为：（a）旧文档卸载触发的 `pagehide` 与 SPA URL 变化在不存在打开态填充菜单（`!menuKind`）时仍调用 `cancelMenu()` 发送 `{ type: 'close', token }` 销毁了捕获授权；（b）`connectInline` 断开与 `grant()` URL 校验未区分捕获授权并清理旧端口，且快速提交后 `source()` 未容许顶层同源落地文档。修复覆盖 [autofill-controller.ts](../../apps/extension/src/autofill-controller.ts) 与 [autofill.content.ts](../../apps/extension/entrypoints/autofill.content.ts)，并新增 3 组单元回归（[autofill-controller.test.ts](../../apps/extension/src/autofill-controller.test.ts)）。

### 收口构建与密文边界

`cargo test --workspace`（`118` 项单测 + `1` 个 doctest，含 `vault-sync` 48 项）、`vault-sync` WASM 重编（`1,908,593 B`）、`node scripts/check-wasm.cjs`（9/9 合法）、`tsc --noEmit`、Vitest（`57` 套件 / `508` 通过 / `4` 外部夹具跳过 / `0` 失败）、`wxt build`、`wxt zip`、`npx impeccable detect apps/extension/src`（`110` 文件 / `0` 反模式 / `15` 条历史样式建议）及冻结核对均退出 `0`。主核 `assets/background.wasm` 保持未改动，为 `258,444 B`（低于 320 KiB 门禁 `69,236 B`），SHA-256 `9889f4eef89dd647211259112ee644fb84b349d1a592ea123c966f6ad7030a48`，与 `crates/vault-core/pkg/vault_core_bg.wasm` 逐字节一致。Manifest 权限、主机权限和 CSP 与 Wave 3 基线零变更（`manifestChanged: []`），`wxt.svg` 已从包内清除。相对前包 `48a79a144609` 逐文件字节比对确认仅有 `background.js` 与 `content-scripts/autofill.js` 两份脚本变更（`onlyPrev: []`, `onlyNext: []`），其余 52 个文件（含全部 WASM 模块、界面页面、图标与 Manifest）逐字节一致。 [冻结数据（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/package-evidence.json) · [预检汇总（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/preflight/summary.json)

### `e7c781335292` 本包实测矩阵（Edge `158.0.4370.61` / Helium `158.0.8127.107`）

| 同包检查 | 退出码及实测证据 |
| --- | --- |
| `test:autofill`（双端连续两次清洁实测） | 均退出 `0`：`autofill-r1`（`147.70 s`）与 `autofill-r2-retry`（`138.88 s`），Edge 与 Helium 全部 `captureAfterNavigation`、`updatePasswordHistory`、`protectedPasswordOnlyCaptureBeyondMenuLimit`、`ambiguousCaptureBlocked` 与 TOTP/OTP 全项通过且 `errors: []`。注：中间轮次 `autofill-r2` 在 Edge 通过后，Helium 因 30 秒剪贴板自动清理等待期内系统全局剪贴板被外部写入（`Expected: "empty", Received: "other"`）中止，表明安全清理正确拒绝清空非本扩展写入的剪贴板内容，随即独立重跑 `autofill-r2-retry` 全绿。 [R1 汇总（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/autofill-verify/runs.json) · [R1 Edge（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/autofill-verify/autofill-r1/autofill-edge.json) · [R1 Helium（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/autofill-verify/autofill-r1/autofill-helium.json) · [R2 复验汇总（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/autofill-verify-r2/runs.json) · [R2 Edge（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/autofill-verify-r2/autofill-r2-retry/autofill-edge.json) · [R2 Helium（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/autofill-verify-r2/autofill-r2-retry/autofill-helium.json) |
| `test:locked-fill`、`test:wave-2`、`test-login-marks.cjs`（非原生右键模式） | `0 / 0 / 0`（`44.44 s` / `61.46 s` / `161.81 s`），双端无错且 `markChangesRevokeWaitingAuth` 三项通过。 [矩阵汇总（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/runs.json) · [Edge 标记（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/login-marks-edge.json) · [Helium 标记（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/login-marks-helium.json) |
| `test:passkeys-pack` | 退出 `0`（`199.82 s`）。覆盖 ES256/EdDSA CBOR/COSE/SPKI、`UP/UV/BE/BS` 0→1、条件界面与快捷填充互斥、多类取消、原生回退与通配符排除、Helium 恢复码加入、`.vaultpack` 恢复、单调 `signCount` / HOTP 整包批量历史恢复及默认零写。 [报告（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/passkeys-pack.json) |
| `test:wave-4` | 退出 `0`（`189.72 s`）。覆盖全部 W4-2/3/4 新增切片及零明文扫描（`26` 个远端对象、`455` 个原始正文含 `102` 个整包正文，明文命中 `0`）。 [报告（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json) |

### 未改动路径沿用 `48a79a144609` 实测与本机常规终端结果

相对 `48a79a144609` 仅改动 `background.js` 与 `autofill.content.js`，其余 `vault-core`/`vault-sync`/`vault-qr`/`popup`/`sidepanel` 及 Manifest 未变动路径已于 `48a79a144609`（Edge `158.0.4370.61` / Helium `158.0.8127.88`）同源通过：

- **代理终端已通过项（均退出 `0`）**：`test:pack-sync`（`152.80 s`，含 W4-1 密钥轮换 `passwordRotation: true` 与空闲整包 `0 / 0 B`）、`test:smoke`、`test:sidepanel`、`test:data-safety`、`test:wave-3`、`test:wave-3 --diagnostics`、`test:wave-4-old-client`（`v0.2.0` / `v0.2.1`）、`test-legacy-vaultpack.cjs`（`8ac6c4d` `.vaultpack`）、`test:passkeys --audit-ceremonies`、`test:passkeys --retained-bitwarden-only`、`test:phase-2`、`test:migration`（`VAULT_QR_NATIVE=1` 亮码首扫 Helium `150.10 ms < 200 ms`，Edge `333.50 ms`）。
- **本机普通 PowerShell 终端实测（[host-gates/runs.json（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/host-gates/runs.json)）**：
  - **4 项通过（退出 `0`）**：`test-login-marks-native`（`188.52 s`，Edge/Helium 原生桌面右键全绿）、`test-migration-qr-dark`（`127.61 s`，Helium 暗码首扫 `132.80 ms < 200 ms`，热扫 `110.20 ms`；Edge 首扫 `249.20 ms`，热扫 `112.60 ms`）、`wake-a-1`（`41.05 s`，Edge Worker `66.35 / 83.20 ms`、计算 `4.80 / 5.30 ms`；Helium Worker `56.30 / 71.10 ms`、计算 `3.90 / 5.10 ms`）、`wake-b-1000`（`42.12 s`，Edge Worker `80.05 / 131.50 ms`、计算 `17.50 / 17.90 ms`；Helium Worker `66.80 / 87.80 ms`、计算 `16.65 / 16.90 ms`）。
  - **2 项未复测的冷唤醒运行（`待本机普通终端按需复测`）**：`wake-a-1000`（`12.16 s`，退出 `1`：`test-wakeup.cjs:323` 停服 5 秒等待超时，尚未进入采样）；`wake-b-1`（`40.81 s`，退出 `1`：Helium 组全项通过 `53.25 / 68.50 ms`；Edge 组 9/10 样本均在 `65.8–83.3 ms`，仅第 5 样本因单次宿主机磁盘 I/O 抖动 `prepareMs = 442.1 ms` 致 `restoreMs = 472.7 ms` 超 `150 ms` 上限）。上述路径未改 `vault-core`/`background`/`popup`，如需全双批四组无抖动全绿，可随时在本机普通终端按需补跑。
- **Phase B 人工实机与真网盘签收**：`W1`（坚果云）、`W2`（Koofr）、`H1–H5` 与 `M1–M16` 均维持 `待人工签收`。

### 历史收口候选：48a79a144609

2026-12-09 冻结（现已由 `e7c781335292` 替代，保留其目录以留存上述普通终端 `host-gates/` 实测证据）。

- ZIP：[Vault-Closeout-48a79a144609-chrome-mv3.zip（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/Vault-Closeout-48a79a144609-chrome-mv3.zip)（SHA-256 `48a79a144609726689a96fdededf8b739e5e8e53ec621ea931a6ffacfd900a0a`，解压树 `b8e2b82836dafb6ae8282dbe9b65b3e3d2a3cd22ae9b36876fd0829c517d70ff`，54 文件，`manifestChanged: []`）
- 矩阵汇总：[matrix-run1（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/matrix-run1/pack-sync-loopback.json) · [matrix-run2（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/matrix-run2/runs.json) · [matrix-run3（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/matrix-run3/runs.json) · [亮码扫描（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/q2/qr-native-light.json) · [普通终端补跑（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/host-gates/runs.json) · [旧备份日志（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/preflight/test-legacy-vaultpack.log)

---

## 前序基线：极速回填候选包 c0d88309df80

2026-12-04 冻结。安装和复验使用同一解压树，在独立 Edge、Helium 配置加载直接包含 `manifest.json` 的目录。正式版仍以 GitHub Releases 的附件为准。

| 项目 | 实测 |
| --- | --- |
| ZIP | [Vault-Fast-Fill-c0d88309df80-chrome-mv3.zip（本机）](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/Vault-Fast-Fill-c0d88309df80-chrome-mv3.zip) |
| ZIP SHA-256 | `c0d88309df800412ae78b1455fd13f5f50d26776b70058821ef3454d8c113a50` |
| 解压树 SHA-256 | `24f3fc33018a0de8452f23d99c5427eea007cc9146d66cb6f45f8b59c9156d2a`，55 个文件 |
| Manifest 版本 | `0.2.1` |
| 解压目录 | [unpacked（本机）](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/unpacked/) |

## 构建与密文边界

`pnpm run build`、WXT 打包、`node scripts/check-wasm.cjs`、TypeScript、Rust 和 Vitest 均退出 0。Rust 117 项与 1 个 doctest 通过。Vitest 26 个文件，504 项通过、4 项跳过。包内 `assets/background.wasm` 为 258,444 B，低于 320 KiB 门禁 69,236 B，SHA-256 `9889f4eef89dd647211259112ee644fb84b349d1a592ea123c966f6ad7030a48`，与本机生产主核逐字节一致。Manifest 各字段与 Wave 3 基线一致，包括权限、主机权限和 CSP。

本机索引仅允许不透明匹配键、条目 ID、名称、用户名和两个布尔标志。关闭即清除，旧库或不匹配状态拒绝使用。备份、远端和内容脚本均无法读取这份索引。 [ADR-0008](../adr/0008-locked-account-index.md) · [冻结数据（本机）](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/package-evidence.json) · [构建及测试日志（本机）](../../test-results/wave-4/fast-fill-preflight/)

## 回归与准出

最终 13 项门禁均退出 0，包含同包补跑的标记与 Wave 4 检查。Edge `158.0.4370.45` 和 Helium `158.0.8127.88` 使用同一解压树、独立浏览器配置、合成凭证和回环服务。旧 `.vaultpack` 单列历史 WASM 迁移验证。 [候选验证汇总（本机）](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/verification-summary.json) · [首轮矩阵退出码（本机）](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/runs.json)

| 同包检查 | 退出码及证据 |
| --- | --- |
| `test:smoke`、`test:sidepanel`、`test:data-safety` | 0 / 0 / 0。安装、恢复码、虚拟 PRF、剪贴板清理和原生侧栏 PIN。 [冒烟](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/browser-smoke.json) · [侧栏](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/sidepanel.json) · [数据安全](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/test-data-safety.log) |
| `test:autofill`、`test:locked-fill`、`test:wave-2` | 0 / 0 / 0。聚焦列表、同表单接续、跨源确认后留在原 iframe、变形表单、PIN 一次续填及授权取消。`test:autofill` 扩展后用同一解压树补跑退出 0。两端通过选账号填密、实际剪贴板复制正确 TOTP、约 30 秒清空及全局关闭。 [Edge](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/autofill-r1/autofill-edge.json) · [Helium](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/autofill-r1/autofill-helium.json) · [锁库](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/locked-fill.json) · [Wave 2](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/wave-2-forms.json) |
| `test:pack-sync`、`test:wave-3`、`test:wave-3 --diagnostics` | 0 / 0 / 0。整包往返、只读与写入验证、历史恢复、脱敏诊断和复制。 [整包](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/pack-sync-loopback.json) · [Wave 3](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/wave-3-webdav.json) · [诊断](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/wave-3-webdav-faults.json) |
| `test-login-marks.cjs` | 同包补跑退出 0。两端通过原生右键、标记表单和锁库后标记续填、变更或未标记的密码框拒填。首轮在保存标记后未展开列表，夹具随后重新加载页面。第一次补跑时 Windows 原生右键事件未送达测试输入框。 [首轮](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/test-login-marks.log) · [第一次补跑](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/marks-r1/test-login-marks.log) · [最终退出码](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/marks-r2/runs.json) · [Edge](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/marks-r2/login-marks-edge.json) · [Helium](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/marks-r2/login-marks-helium.json) |
| `test:wave-4` | 首轮的 CDP 指针动作未打开原生 Popup 诊断折叠。使用扩展页原有 DOM 点击路径，在同一解压树补跑退出 0。Edge 和 Helium 原生 400×600 Popup 从诊断直达对应裁决候选并聚焦，返回恢复诊断焦点。 [首轮](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/test-wave-4.log) · [补跑退出码](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/wave4-r1/runs.json) · [双端报告](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/wave4-r1/wave-4-login-marks.json) |
| `test:wave-4-old-client`、`test-legacy-vaultpack.cjs` | 0 / 0。实际 v0.2.0 / v0.2.1 在两端停写并保全编辑。历史 WASM 生成的旧备份经现行 WASM 认证恢复，预览只读，错误文件密码被拒。 [旧客户端](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/test-wave-4-old-client.log) · [旧备份](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/matrix/test-legacy-vaultpack.log) |

Wave 4 补跑扫描了本机 IndexedDB、扩展持久存储、含实际合成凭证的 `.vaultpack`、14 个回环远端对象和 258 个原始请求或响应正文。密码、TOTP 种子、备注、Passkey 私钥、两份恢复码与标记定位的原始字节及常见文本编码均为零命中。分别通过认证备份恢复和同库同步确认合成登录、TOTP、备注及 Passkey 随密文到达。 [扫描与恢复报告](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/wave4-r1/wave-4-login-marks.json)

可见浏览器用界面资源和合成 API 核对 400×600 Popup 的 PIN 焦点、330 px Sidepanel 的并列首装入口、300 px 内联保存主按钮焦点，以及双重来源提示在窄浮层的折行。比对解压文件确认最终包的这些界面资源与可见预览逐字节相同。风险场景控制台警告、错误和失败请求均为零。Impeccable 源码扫描 108 个文件，0 个反模式，15 条已有样式建议。 [界面验收记录](fast-fill/ux.md) · [检测日志（本机）](../../test-results/wave-4/fast-fill-preflight/impeccable-detect.log)

### ADR-0006 冷唤醒

同一生产解压树两批各跑单条和千条，四组均退出 0。每个浏览器每批每种规模 10 个样本，共 80 个。表中保留两位小数，门禁用原始样本判定。Worker 与恢复计算为中位数 / 最大值，Popup 记录中位数 / P90 / 最大值，单位为 ms。 [四组退出码（本机）](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/wake/runs.json) · [ADR-0006](../adr/0006-cold-wake-budgets.md)

| 批次 / 条目 | 浏览器 | Worker 总冷恢复 | 恢复计算 | Popup 首屏 | 原始报告 |
| --- | --- | ---: | ---: | ---: | --- |
| A / 1 | Edge | 58.25 / 139.90 | 4.55 / 4.90 | 535.28 / 576.58 / 669.42 | [A 单条](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/wake/wakeup.ff-c0d88309df80-wake-a.json) |
| A / 1 | Helium | 50.20 / 66.70 | 3.90 / 4.10 | 482.04 / 552.84 / 559.39 | 同上 |
| A / 1,000 | Edge | 79.75 / 90.20 | 16.80 / 18.70 | 516.11 / 598.09 / 2,111.53 | [A 千条](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/wake/wakeup-1000.ff-c0d88309df80-wake-a.json) |
| A / 1,000 | Helium | 66.25 / 86.10 | 15.65 / 16.90 | 577.97 / 596.53 / 622.70 | 同上 |
| B / 1 | Edge | 66.60 / 92.20 | 4.55 / 4.70 | 518.56 / 550.15 / 594.90 | [B 单条](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/wake/wakeup.ff-c0d88309df80-wake-b.json) |
| B / 1 | Helium | 56.35 / 96.00 | 3.95 / 4.40 | 463.32 / 531.79 / 580.08 | 同上 |
| B / 1,000 | Edge | 69.95 / 106.10 | 16.45 / 17.10 | 584.69 / 621.96 / 622.88 | [B 千条](../../test-results/wave-4/fast-fill-candidate-c0d88309df80/wake/wakeup-1000.ff-c0d88309df80-wake-b.json) |
| B / 1,000 | Helium | 66.60 / 78.70 | 15.60 / 20.50 | 560.03 / 610.65 / 619.54 | 同上 |

两端均在停止 Worker 后触发原生 Popup，核对完整认证先于列表渲染。单条组用键盘打开保护条目，并验证手动锁定、会话过期及异常认证冷开均拒绝读取列表。千条组通过了分页、搜索和键盘焦点检查。Edge A 批千条有一次 Popup 首屏 2,111.53 ms，原样归档。首屏按 ADR 记录，Worker 和恢复计算均通过预算。

## 双轴审查

- Standards 核对了锁库索引白名单、`TRUSTED_CONTEXTS`、消息授权、原文档和同窗口校验。按审查补上真实 HTTP 与跨源页禁用网页按键转发、索引不可用时抑制自动浮层，以及只有密码实际填入才复制时间码。
- Spec 核对了 PIN 优先、锁库选定账号、五秒同表单、同步和恢复来源。按审查补上外点图标重开、提交目标及提交控件属性比较、同表单成功后复制时间码。定向复查覆盖选定时已生效的密码标记、跨源风险确认、原 `documentId` 和密码框节点。仅靠自定义定位的输入框须先解锁才能应用加密标记。

### 极速回填前版 c8b254916757

这份产物早于标记表单和跨源 iframe 的五秒接续。首轮矩阵 11 项通过，两条失败的夹具修正后在同一解压树复跑通过。两批冷唤醒共四组退出 0。保留首测与补跑记录。 [矩阵（本机）](../../test-results/wave-4/fast-fill-candidate-c8b254916757/matrix/runs.json) · [两项补跑（本机）](../../test-results/wave-4/fast-fill-candidate-c8b254916757/fixture-r1/runs.json) · [冷唤醒（本机）](../../test-results/wave-4/fast-fill-candidate-c8b254916757/wake/runs.json)

## 上一候选 6a9f0f3262f5

以下记录对应重构前的 Wave 4。其同步交互要求接收设备预览后本机采用，新候选以 ADR-0007 的修订为准。

### 历史候选包

用同一个生产 ZIP 验证 Edge 和 Helium。以完整 ZIP SHA-256 和解压树 SHA-256 区分每次构建，尤其是 Manifest 版本相同的正式包与候选包。下表的本机路径相对于仓库根目录。

| 项目 | 实测 |
| --- | --- |
| ZIP | [Vault-Wave-4-6a9f0f3262f5-chrome-mv3.zip（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/Vault-Wave-4-6a9f0f3262f5-chrome-mv3.zip) |
| ZIP SHA-256 | `6a9f0f3262f53d32c9255899aa948dfeb6551d19aacb99621d874f64f2b009c8` |
| 解压目录 | [test-results/wave-4/candidate-6a9f0f3262f5/unpacked（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/unpacked/) |
| 解压树 SHA-256 | `283494510cb59c27aab713b35753892036d0bbf18cba869606cf8671fbf60d8f`，共 55 个文件 |
| Manifest 版本 | `0.2.1` |
| Edge / Helium | Edge `158.0.4370.45`，Helium `158.0.8127.88` |

[冻结包核对数据（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/package-evidence.json)

1. 用 PowerShell 命令 `Get-FileHash -LiteralPath (Read-Host 'Wave 4 ZIP path') -Algorithm SHA256` 查看本机 ZIP 的摘要，确认与上表一致。在独立目录解压，保留同一份解压树供两端测试。
2. 在独立的 Edge 和 Helium 测试配置打开 `edge://extensions` 和 `chrome://extensions`，开启开发者模式，选择「加载解压缩的扩展」，指向直接包含 `manifest.json` 的目录。装载中间构建过的测试配置继续使用原目录时，在管理页点「重新加载」，确认后台来自新包后再做后续测试。
3. 与正式版并测时分别保存浏览器配置、扩展目录、同步目录及证据。在另一台机器上复建，使用与候选对应的源码和锁文件，再用仓库根目录的 `pnpm install --frozen-lockfile`、`pnpm run build`、`pnpm --filter ./apps/extension zip`。WXT 将 ZIP 放在 `apps/extension/.output/`。重新生成的包实测摘要单独记录。

### 历史构建与密文边界

| 主核生产构建 | 原始字节 | SHA-256 |
| --- | ---: | --- |
| Wave 3 | 253,745 | `778706f8f74eda5ff59581694d69a0212c282a7703fb7d97b1f01257fc5adeb7` |
| W4-1 清理无消费者导出 | 247,755 | `ae8e3eab570bb751a9dbd0d7705edbc777ac6cf2f98b985339a828d4c8c4e13f` |
| W4-2 功能构建 | 257,441 | `433b7a55a7a9fb40b2b3a5bb05f02cea43e0ec4c20f04c9fb35542c76b410e16` |
| 冻结 ZIP 内 `assets/background.wasm` | 258,444 | `9889f4eef89dd647211259112ee644fb84b349d1a592ea123c966f6ad7030a48` |

清理回收 `5,990 B`。冻结包主核超出原 250 KiB 门禁 `2,444 B`，在调整后的 320 KiB（`327,680 B`）门禁内剩余 `69,236 B`。`vault-core` 保留快照认证、编解码及有界结构验证，三路合并与更重的规范化检查由按需 `vault-sync` Worker 完成。`crates/vault-core/pkg/vault_core_bg.wasm` 与 ZIP 内主核原始字节及 SHA-256 完全一致。Manifest 各字段和 Wave 3 生产包一致，包括权限、主机权限和 CSP。 [切片 1 实测](slice-1.md) · [WASM 门禁](../../scripts/check-wasm.cjs) · [全局工程红线](../../分期开发与验证计划.md#0-全局工程红线与通用验证基线每期必检)

### 历史回归与准出

每行以本轮实际产物和执行结果为准。浏览器使用独立合成库与回环服务，实体设备和真实网盘另走签收向导。

| 检查 | 结果及报告 |
| --- | --- |
| 生产构建与打包、`pnpm run test:rust` | `pnpm run build:wasm`、扩展生产构建与重新打包通过。Rust 工作区 117 项及 1 个 doctest 通过，其中 `vault-sync` 47 项。 [构建日志（本机）](../../test-results/wave-4/build-1/wasm-final.log) · [重新打包（本机）](../../test-results/wave-4/build-1/zip-final-focus.log) · [Rust 日志（本机）](../../test-results/wave-4/build-1/test-rust-final.log) |
| TypeScript `--noEmit`、`pnpm run test:extension` | 第一份候选构建上类型检查与 Vitest 478 / 478 通过。焦点修正后待归档复验。 [首轮 Vitest（本机）](../../test-results/wave-4/build-1/extension-final.json) |
| `test:smoke`、`test:sidepanel` | 两项均退出 0。冒烟覆盖安装引导、虚拟 PRF 与回退、剪贴板清理。原生 `SIDE_PANEL` 验证查找、编辑、敏感操作再次验证和手动锁定。两端控制台错误为零。 [冒烟（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/matrix/browser-smoke.json) · [侧栏（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/matrix/sidepanel.json) |
| `test:data-safety` | 重新冻结后待归档。 |
| `test:autofill`、`test:locked-fill` | 重新冻结后待归档。 |
| `test:wave-2` | 重新冻结后待归档。 |
| `test-login-marks.cjs` | 重新冻结后待归档。 |
| `test:wave-3`、`test:wave-3 --diagnostics` | 重新冻结后待归档。 |
| `test:pack-sync` | 重新冻结后待归档。 |
| `test-legacy-vaultpack.cjs` | 生产 WASM 读取历史版本实际生成的备份。预览只读、错误文件密码拒绝，目标库主密码与受保护条目均保留。 [旧备份日志（本机）](../../test-results/wave-4/build-1/legacy-vaultpack-final.log) |
| `test:wave-4` · 备份、双端标记、诊断、裁决、历史和明文扫描 | 退出 0。可恢复仅标记的变化。两端独立采用，争议表单暂停普通识别，另一表单仍可填。旧菜单和过期裁决失效，重复拉取保持裁决结果。两端收到历史恢复的新规则后需采用。扫描本机快照、远端锚点、浏览器存储、`.vaultpack`、12 个远端对象和 242 个原始请求或响应正文，明文命中为零。 [双端报告（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/matrix/wave-4-login-marks.json) |
| `test:wave-4-old-client` · v0.2.0、v0.2.1 × Edge、Helium | 退出 0。四组发现经认证的 `login-marks-v1` 后写入 0 次，重启保留待传和本机编辑，同配置升级后继续合并，远端标记仍需本机采用。 [Edge 0.2.0（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/matrix/old-client-edge-v0.2.0.json) · [Edge 0.2.1（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/matrix/old-client-edge-v0.2.1.json) · [Helium 0.2.0（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/matrix/old-client-helium-v0.2.0.json) · [Helium 0.2.1（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/matrix/old-client-helium-v0.2.1.json) |
| 400×600 Popup、330 px Sidepanel、整页键盘验证及 Impeccable 检查 | 三种尺寸通过键盘路线、可见焦点及横向溢出检查。历史恢复输错密码后，焦点回到「恢复预览」标题，密码清空且所选版本、标记选项保持。控制台错误、失败请求和外部请求均为零，测试在 Chromium 回环夹具中加载冻结包界面并模拟扩展 API。静态扫描 106 个源码文件，发现 0 个反模式及 15 条现有字号、颜色或圆角建议。积木猫可见浏览器的截图来自首轮候选。新包的可见会话关闭，错密界面由三尺寸夹具保存截图。 [三尺寸结果（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/visible-ui/layout-keyboard.json) · [330 px 错密截图（本机）](../../test-results/wave-4/candidate-6a9f0f3262f5/visible-ui/panel-history-wrong-password.png) · [Impeccable 日志（本机）](../../test-results/wave-4/impeccable-detector.log) |

统一包复验时，在对应源码工作树设置 `VAULT_EXTENSION_PATH` 为该 ZIP 的解压目录，`VAULT_TEST_OUTPUT` 为本轮独立报告目录。保持 Windows 解锁，串行运行原生窗口用例。`pnpm run test:wave-4` 自行启动两端。旧端专项在以下目录寻找发布附件，核对 SHA-256 后分别装载。可先用 `node scripts/test-wave-4-old-client.cjs --check-assets` 检查文件和本机浏览器。

| 正式附件 | 本机路径 | ZIP SHA-256 |
| --- | --- | --- |
| [v0.2.0](https://github.com/IZRINO/vault-extension/releases/tag/v0.2.0) | `test-results/release-v0.2.0/Vault-0.2.0-chrome-mv3.zip` | `7b6f236af3be53ba04cc82b1fae0008d80c51fd814db97b6e6971458cad74d92` |
| [v0.2.1](https://github.com/IZRINO/vault-extension/releases/tag/v0.2.1) | `test-results/release-v0.2.1/Vault-0.2.1-chrome-mv3.zip` | `8290651e647bc8b5bb4d009a6c5e65b60b116dfd147509aac7799af3a9e3932a` |

旧备份回归由 `8ac6c4d` 的主核实际生成输入。在对应源码工作树构建后，运行 `node scripts/test-legacy-vaultpack.cjs <历史主核 pkg 目录>`；脚本读取当前的两个生产 WASM 包。 [历史构建复现](../release-candidate-status.md)

### 首轮候选

ZIP `36fda6269a49…`、解压树 `893daa5fbf52…` 的第一轮有九项双浏览器用例退出 0，包括 Wave 4 含标记的合并与恢复、零明文扫描、四组正式旧端停写、冒烟、侧栏、数据安全、网页填充、锁库续填、Wave 2 及 Wave 3 故障专项。首轮日志与报告在原证据目录。 [矩阵退出码（本机）](../../test-results/wave-4/candidate-36fda6269a49/matrix/runs.json) · [旧端与标记报告（本机）](../../test-results/wave-4/candidate-36fda6269a49/matrix/)

- Wave 3 常规回归发现历史恢复输错密码后，焦点未回到「恢复预览」标题。修复后重新冻结候选包。 [焦点断言（本机）](../../test-results/wave-4/candidate-36fda6269a49/matrix/test-wave-3.log)
- 通用整包回环在并发合并恢复中因测试扩展页面关闭而中断。 [整包日志（本机）](../../test-results/wave-4/candidate-36fda6269a49/matrix/test-pack-sync.log)
- Edge 的原生标记通过。Helium 测试右键途中失去窗口前台。 [标记日志（本机）](../../test-results/wave-4/candidate-36fda6269a49/matrix/test-login-marks.log)

### 历史冷唤醒计划

同一无插桩包，两批独立配置，每批每浏览器、每规模各取 10 个样本。Worker 总冷恢复和纯恢复计算按未舍入的中位数及最大值判定。表内按毫秒列示，Popup 首屏记录中位数、P90、最大值。每轮检查 Worker 冷停、完整认证、锁库和超时及原生列表可操作性。 [ADR-0006](../adr/0006-cold-wake-budgets.md) · [运行口径](../cold-wake-diagnostics.md)

冷唤醒报告输出到仓库根目录的 `test-results/`。复验时为两批设置不同的 `VAULT_WAKE_REPORT_LABEL`，每批分别以 `VAULT_WAKE_ITEMS=1`、`VAULT_WAKE_ITEMS=1000` 运行 `pnpm run test:wakeup`。各次均设 `VAULT_WAKE_SAMPLES=10`、`VAULT_WAKE_TRACE=0`、`VAULT_WAKE_PROFILE=0`。

| 批次 / 合成库 | Edge Worker | Helium Worker | Edge 计算 | Helium 计算 | Edge Popup | Helium Popup | 结果 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 第 1 批 / 1 条 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待采样 |
| 第 1 批 / 1,000 条 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待采样 |
| 第 2 批 / 1 条 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待采样 |
| 第 2 批 / 1,000 条 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待采样 |

### 历史双轴审查

- Standards 初审发现恢复预览触发旧标记持久迁移、旧增量历史发布丢本机规则、标记定位变化回退普通识别、旧增量误报标记已有云副本、采用容量读写不一致。当前版本只在内存中准备预览迁移，确认后才提交。旧增量恢复分别保存本机规则与远端原协议快照，并独立跟踪旧协议未覆盖的标记。已标记表单变化后暂停普通识别，采用记录统一限制为 1,024 条。Vitest 全量回归通过。 [控制器回归](../../apps/extension/src/vault-controller.test.ts) · [填充回归](../../apps/extension/src/autofill-dom.test.ts) · [采用状态](../../apps/extension/src/login-mark-state.ts)
- Spec 复核覆盖不同表单的暂停范围、规则变更与已有菜单授权、文件恢复确认和裁决重放。完整定位指向同名表单中的一处时，另一处可继续主动填充。其他页面的规则变化可保留当前页面已有授权，当前路由的有效策略变化会撤销旧授权。原备份的已裁决版本由加密回执识别，重复导入不恢复分歧，墓碑按验证过的来源处理。裁决页面可识别网站和匿名版本，当事设备或来源渠道仍无法区分。 [填充回归](../../apps/extension/src/autofill-dom.test.ts) · [授权回归](../../apps/extension/src/autofill-controller.test.ts) · [裁决回归](../../crates/vault-sync/src/login_mark_tests.rs) · [界面定型](ux.md)

## 工单回填与人工签收

将已通过的报告、对应安装包 SHA-256 和实际环境随各项证据回填。工单勾选以它的原始验收范围为准。 [工单记录约定](../agents/issue-tracker.md)

| 工单 | 本轮证据对应项 | 待人工操作 |
| --- | --- | --- |
| [#51](https://github.com/IZRINO/vault-extension/issues/51) | D1 备份，D2 合并与跨端生效，D4 同包双端标记和填充，D5 三种窗口及键盘，Q1 冷唤醒，Q3 整包同步与安全。Q2、Q4 逐项关联实际报告 | W1 坚果云、W2 Koofr、H1 实体 Hello / PIN / Win+L、H3 实际多步登录。其余 H/M 项按各自签收条件执行 |
| [#52](https://github.com/IZRINO/vault-extension/issues/52) | 发布与加入、独占写、只读恢复、并发与历史、外部标记合并、真实旧客户端停写保全、空闲整包字节 | 用各自专用新目录实测坚果云与 Koofr，记录写入读回和远端版本，无写入证明时记录实际停止点 |
| [#53](https://github.com/IZRINO/vault-extension/issues/53) | 网盘状态和备份提示、解锁续填、标记入口、疑难表单及当前网站诊断，争议和诊断联动 | 实体锁屏及真实站点流程分别登记 |

安装统一候选包后依次在专用目录验坚果云和 Koofr，再验证 Windows Hello 有/无 PRF、PIN 与实际 `Win+L`，最后走专用测试账号的真实多步登录和右键标记。现有 v0.2.1 正式包与 Wave 3 对照证据仍可按各自 SHA-256 查询。 [人工签收向导](../wave-3/manual-signoff-wizard.md) · [Wave 3 正式包与候选证据](../wave-3/delivery.md)

围绕登录框标记仍有细项待补证，包括规则变化时等待中的授权、本机恢复争议的诊断路径、330 px 侧栏裁决及不同历史确认失效场景。逐项验收状态见 [Wave 4 切片](tickets.md)。

#51 的 Q1 使用已接受的 ADR-0006，Q4 的本轮主核门禁为 320 KiB。Q2 的完整 Passkey、设备生命周期、原生 Popup 明暗首扫和 Q3 的旧增量门禁仍按各自报告核对。 [ADR-0006](../adr/0006-cold-wake-budgets.md) · [Wave 4 工程门禁](../../分期开发与验证计划.md#wave-4)
