# Wave 1 · 本地候选与验收

2026-12-01，基线 `49dcb59`（已发布 `v0.2.1` 之后的文档基线）。四项功能已实现，功能回归通过；冷唤醒的 WASM 时间门槛未达到，不能把本轮记为全部准出。候选不是正式发布，未据此勾选或关闭工单，未展开 Wave 2–4。

## 构建物

| 项目 | 结果 |
| --- | --- |
| 本机候选 ZIP | `test-results/wave-1/Vault-Wave-1-55afbebaf414-chrome-mv3.zip`，6,719,994 B；SHA-256 `10143b3e8557cd8c3590052928ddc5c620c82145890c395a8f112a5399fc74af` |
| 解压树 | `test-results/wave-1/candidate-55afbebaf414`；树 SHA-256 `55afbebaf41464ac4a22903482f53a3eceec2338cdf8d64edc91e72d9af86d1b`；ZIP 逐文件核对 54 项 |
| 核心 WASM | `crates/vault-core/pkg/vault_core_bg.wasm` 与包内 `assets/background.wasm` 均为 **250,848 B**，距 250 KiB（256,000 B）上限 5,152 B；SHA-256 `f34ff321aedc11e2ff5a825b9c83d1423afb90da40abcaf83a1fe081ba783116` |
| Manifest V3 | 对比 v0.2.1 正式 ZIP，必选权限、可选权限、主机范围、CSP、网页资源暴露及内容脚本注入范围均未扩张；未引入 Google 服务依赖 |

`pnpm run build` 已通过。末轮仅改 TypeScript/React、测试和文档，复用该次验证过的 WASM，重跑 WXT 后冻结 ZIP。本机构建清单 `build.json` 记录包内路径和摘要。构建物和原始证据都在 Git 忽略的 `test-results/` 中，不随提交分发。换机用同一源码重建，并记录新构建摘要，不把本候选当作正式 v0.2.1 安装包。

## 改动

| 切片 | 主要改动文件 |
| --- | --- |
| [01 网盘回显与工具栏](tickets/01-sync-surface.md) | `src/ui/{WebDav,Main,Settings}.tsx`、`src/sync/{connection,webdav,run}.ts`、`src/vault-controller.ts`、`entrypoints/background.ts`。后台统一派生同步胶囊、悬停和七种状态；按状态提供同步、重试、重测、写入验证或合并入口。已保存的地址和账号脱敏回显。同地址换账号要重新认证原库，不沿用旧 ETag 或同步回执；认证失败保留原连接。 |
| [02 云端证据与备份提醒](tickets/02-backup-evidence.md) | `src/ui/VaultList.tsx`、`src/vault-controller.ts`、`src/vault-storage.ts`、`src/vault-messages.ts`、`src/sync/{connection,bootstrap,run,pack-sync}.ts`。首次只读恢复显示云端密文副本，保留强提醒；同库同目标完成真实可写同步后收起。空闲检查不刷新副本时间，本地保存回执与应急恢复码独立。 |
| [03 会话锁定与续填](tickets/03-lock-and-resume.md) | `src/{vault-controller,vault-storage,autofill-controller,autofill-dom,autofill-messages,vault-messages}.ts`、`entrypoints/{background,autofill.content}.ts`、`src/{VaultTools,ui/Welcome,ui/Settings}.tsx`。新增可选策略，只取消空闲计时；旧默认不变。锁库不直填。主动操作优先打开原窗口侧栏，工具栏可兜底。解锁后复核原表单和授权，最多填一次，不提交。 |
| [04 登录框标记入口](tickets/04-mark-entry.md) | `src/ui/SiteSettings.tsx`、`src/{login-mark-dom,login-marking-controller}.ts`、`entrypoints/{background,autofill.content}.ts`。当前网站常驻入口及无匹配引导，复用已有点选；原生右键只对受信当前文档启动标记，不直接填值或扩权。标记仍仅存本机。 |
| 共用界面、验证、文档 | `src/ui/styles/{shell,views}.css`；`src/{autofill-controller,browser-background,vault-controller}.test.ts`、`src/sync/bootstrap.test.ts`；`scripts/` 的 Smoke、数据安全、填充、整包、二期、单次续填、原生工具栏及原生标记脚本和夹具；根 `package.json`、扩展 `package.json`、`DESIGN.md`、`.impeccable/design.json`、产品文档、计划、ADR 与四张本地任务。`crates/` 源码未改。 |

本表扩展内路径相对于 `apps/extension/`。工作树的逐文件清单可用 `git status --short` 核对，包括未跟踪的规格、文档和脚本。

## 测试结果

浏览器回归使用同一解压树，Edge `158.0.4370.45`、Helium `158.0.8127.88`，使用独立测试配置、合成凭证和回环 WebDAV，不接触用户密码库和真实网盘。下列原始报告文件名默认相对于本机证据目录 `test-results/wave-1/candidate-55afbebaf414-evidence/`。

| 检查 | 结果与证据 |
| --- | --- |
| `pnpm run test:rust` | 退出 0：100 项单元/集成测试，另 1 项 doctest；Rust 源码未变，沿用本轮已通过的结果。 |
| `pnpm run test:extension`、`tsc --noEmit` | 均退出 0；扩展套件为 22 文件、386 项。用 [公开夹具](../agents/authenticator-backup-fixtures.md)跑全量，无跳过。报告：`source-verification.json`。 |
| `test:smoke`、`test:data-safety`、`test:autofill`、`test:phase-2` | 双浏览器退出 0。覆盖熔断恢复、整库备份主密码、剪贴板超时及不误删后续复制。报告：`browser-exit-codes.json`、`browser-smoke.json`、`test-data-safety.log`、`test-autofill.log`。 |
| `test:pack-sync` | 双端回环退出 0。首次只读、首次可写、换账号、编辑中同步、合并、失败与熔断均通过。空闲整包上传/下载均 **0 B**，元数据仍有请求。报告：`pack-sync-loopback.json`。 |
| `test:sidepanel`、`test:locked-fill` | 双端退出 0。实际 `SIDE_PANEL` 的增改查、二次验证、取消复制和手动锁库通过。Worker 已停时，首次点击唤起原窗口侧栏，解锁后原密码框收到一次填充；取消、歧义拒绝、工具栏 PIN 兜底及整浏览器退出锁库通过。报告：`sidepanel.json`、`locked-fill.json`。 |
| 原生工具栏、`VAULT_NATIVE_MENU=1` 登录框标记 | 双端退出 0。固定图标和实际悬停共 14 张状态截图，冲突闪电和数字同屏。右键实际点选，并验证 Popup/侧栏入口、空匹配、取消和加密规则持久化。报告：`native-toolbar.json`、`login-marks-edge.json`、`login-marks-helium.json`。 |
| 原生 Popup · `--popup-only`、`--popup-retry` | 两次均退出 0。Edge 「已同步」显示与悬停相同的成功时间，「立即同步」仅发出 `GET`、`PROPFIND`。Helium 「等待同步」显示只读原因和成功时间，进入「验证写入能力」须输入当前主密码，未输入时仍只读且没有网盘请求。另在 Edge 验证回环 503 后显示红叉与失败原因，服务恢复后点「重试」，弹窗和工具栏均回到「已同步」，全程零远端写入。报告：`native-toolbar-popup.json`、`native-toolbar-popup-retry.json`。 |
| `test:wakeup` | **退出 1**。独占桌面重测完成每端 10 个单条目样本。WASM 恢复中位数：Edge **56.25 ms**、Helium **50.85 ms**，两端均未达每样本 `<5 ms`。原生 Popup 到列表 DOM 的中位数：**481.73 / 489.91 ms**，按现行口径仅记录。不是千条库验收，未放宽断言。报告：`test-results/wakeup.wave-1-55afbebaf414.json`。 |

复测时设置 `VAULT_EXTENSION_PATH` 指向冻结解压树，设置 `VAULT_TEST_OUTPUT` 指向独立证据目录。工具栏、侧栏、原生右键与冷开需要 Windows 桌面解锁，串行运行以免争抢焦点；冷唤醒报告用独立的 `VAULT_WAKE_REPORT_LABEL` 保存。原生工具栏可用 `node scripts/test-native-toolbar.cjs` 复跑，附加 `--popup-only` 或 `--popup-retry` 分别复跑上表两项 Popup 证据。

## 界面和双轴审查

- **Impeccable**：先做 Shape / Clarify，见[界面简报](interface-brief.md)。独立 Critique 首轮 28/40（快照留在本机 `.impeccable/critique/`），Audit 首轮 13/20；修正网盘主操作、编辑及重测焦点、备份标题、胶囊可读名和应急恢复按钮对比度。Adapt、Harden、Polish 后在 330×600、400×600、840×650 的明暗主题跑 **48 个布局组合、24 项定向交互**，无溢出、断言、控制台或请求错误；未重评分。恢复按钮的最低实测文字对比度为 5.81:1。可见浏览器使用候选资产及模拟扩展消息核对三种尺寸；工具栏和右键由原生回归另验。未在实体读屏器上签收，不把可读名称检查当成读屏器验收。报告：`impeccable-ui-audit.json`。
- **源码检测**：`npx impeccable detect apps/extension/src` 退出 0，97 个源码文件，0 个反模式、16 条既有建议项，无新增阻塞。报告：`impeccable-detector.json`。
- **Standards**：修复续填复核中取消失效、旧目标状态残留、元数据轮询误刷新副本时间、安全重试提示及同地址换账号仅凭目录列表的问题。末轮复核重点检查旧增量与整包的认证、封存和写入边界、ZIP 权限/CSP 及真实回环，未发现可证实的剩余 P0/P1。
- **Spec**：复核两个 ADR、四项任务及 #51/#53，修正首次证据误用上一账号缓存、换目录/换账号后的提醒、同版本重存的本地回执、冷 Worker 首击。正例与取消、换页、超时、锁定、歧义等负例分别验证。末轮未发现可证实的剩余 P0/P1；原生 Popup 的覆盖与工单边界见下节。

可见浏览器核对了 330×600、400×600、840×650 的首页及 400×600 只读网盘设置。在备份强提醒仍显示时可找到「标记登录框」；设置页同时显示脱敏连接、等待状态和写入验证入口。控制台与失败请求均为空，预览进程已停止。截图索引留在本机证据目录的 `visible-browser-captures.md`。

## 工单签收边界

- [#51](https://github.com/IZRINO/vault-extension/issues/51)（开放，核对时 0/32）：D3 可记录双端七种工具栏样式与悬停、上述三条原生 Popup 路径和设置页重测的证据；没有把七态在两端原生 Popup 逐项点完。D4 只记录本轮的原生工具栏、悬停、Popup 与本机标记，不勾整项；两端标记同步与对端主动填充属于 Wave 4。Q1 的千条库及冷恢复门槛、本轮未测的实体项仍开放。
- [#53](https://github.com/IZRINO/vault-extension/issues/53)：可签 Wave 1 的网盘回显/快捷同步、备份提醒、会话锁定/续填和标记入口。正文无逐项复选框；账号列表及疑难表单属 Wave 2，整票不关闭。
- **人工实机**：H1 仍需实体 Windows Hello 有/无 PRF（注册、断言、解锁、无 PRF 时 PIN 回退）和实际 Win+L。虚拟 PRF、模拟锁屏及 Smoke 剪贴板不代签实体分支或原生侧栏的 30 秒剪贴板计时。真实站点表单/Passkey、[真实 Koofr 建库与坚果云新版](https://github.com/IZRINO/vault-extension/issues/52)留各自的验收票；本候选回环不代签 v0.2.1 正式 ZIP。
