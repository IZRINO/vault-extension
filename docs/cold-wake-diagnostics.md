# 千条库原生 Popup 冷开补测

2026-11-20，本机 Windows。[T01](https://github.com/IZRINO/vault-extension/issues/1) 和 [T36](https://github.com/IZRINO/vault-extension/issues/36) 的补测，不替代[候选包的功能及准出记录](release-candidate-status.md)。

## ADR-0006 校准

2026-12-01 采用方案 2。使用 Wave 2 冻结生产树 `7cfce970d9343b3f16f6f6306515beb9f4db5f937715851e3f6be955a231c944`，Edge `158.0.4370.45`、Helium `158.0.8127.88`，用不同浏览器进程与隔离配置分别执行两批。首批为 Wave 2 的单条正式采样及千条完整复跑，第二批在修复原生 Popup 观测竞态后采得。每格 10 个样本，下表按中位数 / 最大值列出，单位为 ms。

| 批次 / 库 | Edge Worker | Helium Worker | Edge 计算 | Helium 计算 |
| --- | ---: | ---: | ---: | ---: |
| Wave 2 · 1 条 | 92.75 / 115.80 | 67.60 / 90.40 | 4.55 / 4.80 | 3.90 / 4.10 |
| Wave 2 · 1,000 条 | 103.80 / 116.00 | 85.35 / 121.40 | 16.50 / 17.00 | 16.55 / 17.60 |
| 第二批 · 1 条 | 95.25 / 112.10 | 74.20 / 104.20 | 4.65 / 5.10 | 3.90 / 4.20 |
| 第二批 · 1,000 条 | 103.10 / 155.90 | 102.55 / 240.00 | 16.55 / 17.60 | 16.50 / 25.50 |

第二批千条 Helium 的 240.00 ms 样本，后台入口和 WASM 就绪分别在 Worker 启动后 69.10 / 223.20 ms，恢复计算 16.00 ms。25.50 ms 的计算最大值来自同批另一次采样。额外完成的一次单条校准也纳入预算参考，计算最大值为 Edge 7.90 ms、Helium 6.20 ms。其他尝试在原生 Popup 未出现或目标提前关闭时中断，日志保存在 `test-results/wave-3/wake-baseline/`。

[ADR-0006](adr/0006-cold-wake-budgets.md)采用跨端统一上限。Worker 中位数和尾部预算分别留出约两成至三成波动空间，并取便于人工核对的整数。计算预算以单条中位数 4.75 ms、最大值 7.90 ms，千条中位数 16.55 ms、最大值 25.50 ms 为观测边界，尾部留约 14% 余量。量测脚本先写 JSON，再用原始计时判断中位数和最大值。各次数据分批报告。Popup 保留首屏及列表交互记录。

校准数据位于本机 `test-results/` 的 `wakeup.wave2-final-7cfce970.json`、`wakeup-1000.wave2-final-retry-7cfce970.json`、`wakeup.wave3-native-c-7cfce970.json`、`wakeup-1000.wave3-native-c-7cfce970.json` 和额外的 `wakeup.wave3-cal-b-7cfce970.json`。历史批次依当时的 `<5 ms` 脚本退出 `1`。

## Wave 3 候选验证

见[候选冷唤醒报告索引](wave-3/delivery.md#冷唤醒)。保持 Windows 桌面解锁、原生测试串行，使用 `VAULT_EXTENSION_PATH` 指定同一解压树。单条与千条单独执行 `pnpm run test:wakeup`，每次以 `VAULT_WAKE_ITEMS` 指定数量、`VAULT_WAKE_REPORT_LABEL` 区分批次。预算用原始值判断。取数中断时保留同批已取得的样本和失败原因，不用直接打开扩展标签页或再次触发工具栏补齐一个样本。原生 Popup 首屏仍只记录。

## 结案决定

2026-11-21，维护者接受当时的原生 Popup 冷启动表现，首屏耗时转为只记录。当轮保留 `<5 ms` 冷恢复指标。2026-12-01 起，现行恢复门禁见 [ADR-0006](adr/0006-cold-wake-budgets.md)。

[同机五方向、160 次测量](cold-start-five-directions-2026-11-21.md)中，复测原版首屏中位数为 Edge 384.06 ms、Helium 389.60 ms；领先方案分别只快 1.02 ms 和 0.39 ms，两轮快慢方向均反转。保留当前生产包，不合入实验方案。下文保留当时的目标和实测结果。

## Wave 2

2026-12-01，在 Windows 解锁桌面上，Edge `158.0.4370.45` 和 Helium `158.0.8127.88` 分别用独立测试配置加载[同一候选 ZIP](wave-2/delivery.md)的解压树 `7cfce970d9343b3f16f6f6306515beb9f4db5f937715851e3f6be955a231c944`。单条目和 1,000 条合成库每端各 10 个样本。每次确认 Worker 已停，以 CDP 触发原生工具栏动作。恢复计时从 Worker 的 `performance.timeOrigin` 开始，到认证后的会话装入并记录 `vault:session-restored` 结束。原生 Popup 从工具栏动作计到密码库列表 DOM 就绪。

| 合成库 | 浏览器 | 会话恢复最短 / 中位数 / 最长（ms） | 原生 Popup 列表中位数（ms） |
| --- | --- | ---: | ---: |
| 1 条 | Edge | 73.10 / 92.75 / 115.80 | 495.94 |
| 1 条 | Helium | 65.70 / 67.60 / 90.40 | 445.43 |
| 1,000 条 | Edge | 82.50 / 103.80 / 116.00 | 506.51 |
| 1,000 条 | Helium | 79.40 / 85.35 / 121.40 | 502.70 |

40 个样本均超过 `<5 ms`。单条目和千条复跑均保存 JSON 后因性能断言退出 `1`。千条首轮在等待 Worker 停止时超时，未采成该轮报告。千条复跑在实际扩展标签页另通过分页、屏外焦点、全库搜索和 Enter 打开条目。Wave 1 的 56.25 / 50.85 ms 来自另一构建和另一批样本，无法从两次读数分离代码、浏览器和系统负载的影响。

### 分段测量

独立插桩构建的解压树为 `43e4a74ec199451a954ed75a1c5f886c798ad7fb0f775f06ae84b6a2aef5dca7`，核心 WASM 254,334 B。下表为该构建每格 10 个样本的中位数，单位为 ms。存储读与 WASM 加载并行，各行的中位数不能相加还原总耗时。

| 测点 | Edge 1 条 | Helium 1 条 | Edge 1,000 条 | Helium 1,000 条 |
| --- | ---: | ---: | ---: | ---: |
| 工具栏动作 → Popup 导航 | 22.63 | 17.51 | 21.65 | 17.43 |
| Popup 导航 → 发出 `open` | 302.05 | 291.15 | 265.25 | 326.45 |
| Popup 发出 `open` → 后台收到 `open` | 73.55 | 60.50 | 80.15 | 59.40 |
| Worker 时间原点 → Vault 后台入口 | 25.85 | 25.20 | 25.55 | 24.55 |
| `storage.local/session` 设为 `TRUSTED_CONTEXTS` | 36.70 | 26.95 | 47.50 | 29.30 |
| 读取 `storage.session` | 14.30 | 4.25 | 18.10 | 4.65 |
| 读取本机设置 `storage.local` | 16.55 | 8.30 | 21.20 | 8.20 |
| 读取 IndexedDB 加密库 | 17.80 | 8.40 | 19.40 | 8.85 |
| 查询系统锁屏状态 `idle.queryState` | 1.90 | 1.15 | 5.90 | 1.25 |
| WASM 请求 → 响应头可用 | 16.25 | 7.15 | 14.55 | 6.60 |
| WASM 响应头可用 → 流式编译完成 | 3.65 | 3.20 | 3.50 | 3.75 |
| WASM 编译完成 → `initSync` 返回（实例化及其封装） | 0.50 | 0.40 | 0.50 | 0.35 |
| WASM 加载与存储读取、锁屏查询重叠 | 17.05 | 7.95 | 17.30 | 8.30 |
| 并行准备开始 → 以上输入与 WASM 就绪 | 18.70 | 8.95 | 23.95 | 8.90 |
| 恢复调用 → 完成（含跨 JS/WASM 边界） | 4.80 | 4.15 | 16.85 | 15.90 |
| └ 会话包装解开并认证 | 1.10 | 0.95 | 1.10 | 0.90 |
| └ 库头解析、密钥派生与一致性校验 | 2.20 | 1.90 | 2.15 | 1.95 |
| └ 快照 AEAD 解密及认证 | 0.00 | 0.00 | 3.10 | 3.00 |
| └ Zstd 解压 | 0.00 | 0.00 | 2.60 | 2.65 |
| └ 状态 MAC | 0.60 | 0.50 | 4.40 | 4.20 |
| └ MessagePack 解码 | 0.30 | 0.20 | 2.20 | 2.15 |
| └ 快照与会话校验 | 0.00 | 0.00 | 0.70 | 0.60 |
| Worker 时间原点 → 会话恢复完成 | 88.45 | 74.25 | 120.80 | 84.95 |
| 恢复完成 → `open` 响应准备完毕 | 3.65 | 11.45 | 11.45 | 13.40 |
| Popup 开始应用响应 → 列表 DOM 提交 | 54.65 | 58.00 | 89.75 | 93.80 |

`open` 跨进程的时段覆盖了部分 Worker 启动及消息调度。响应头到流式编译完成包含剩余的本地资源读取、编译及调度。两端均未取得该资源的 `responseEnd`，报告将响应体结束及独立编译尾段记为 `null`。夹具没有进入旧记录的远端锚点回查。`0.00` 表示该时段的中位数未跨过时钟分辨率。分段构建与候选包分别取样，插桩成本未经交错对照。

### Wave 2 当时提出的方案

1. **沿用现行指标，先测可达到的下限。** 用同机同浏览器、相同受信存储和 Worker 冷开动作做最小对照，再与生产候选交错采样，分离浏览器启动、存储授权及 I/O。只有最小路径确认有足够余量，才值得试验减少必要的 I/O 或认证、解压和解码开销，最后仍以生产候选的逐样本 `<5 ms` 签收。当前插桩中后台入口最短也是 24.00 ms，生产千条恢复调用最短为 15.60 ms，旧的最小 Worker 对照读齐存储最短为 6.50 ms。现有架构和机器上，局部 WASM 优化看不出能达标。
2. **提议用 ADR 拆分性能指标。** 保留生产包的 Worker 冷恢复与 Popup 可操作时间，分别按浏览器和单条、千条汇报中位数、尾部和最长值。将恢复计算单列为 `vault:restore-compute-start` → `vault:session-restored`，覆盖首次真实调用、跨边界拷贝和完整认证。若维护者仍希望保留 `<5 ms` 的内核目标，先明确它用于固定单条夹具，仍按样本验收，千条另设预算。先用至少两批独立样本建立冷恢复及千条预算，再由维护者确认阈值和通过规则。锁库、超时、完整认证、无预热和列表可操作性仍作独立的硬性校验。单条恢复计算在诊断包中最慢 5.10 / 6.10 ms，目前也不能报为通过。

Wave 2 测量时使用逐样本 `<5 ms` 断言。维护者随后选择方案 2，按 [ADR-0006](adr/0006-cold-wake-budgets.md) 执行。

### Wave 2 复现与报告

从仓库根目录构建，保留已生成的其他 WASM 包。诊断构建生成独立的核心和扩展目录。

```powershell
$env:VAULT_WAKE_PROFILE_DIR = Join-Path (Get-Location).Path 'test-results/wake-profile-local'
$coreOut = Join-Path $env:VAULT_WAKE_PROFILE_DIR 'core'
wasm-pack build crates/vault-core --target web --release --out-dir $coreOut -- --features wake-profile
if ($LASTEXITCODE -ne 0) { throw "Diagnostic WASM build failed: $LASTEXITCODE" }
$env:WXT_WAKE_PROFILE = '1'
$config = (Resolve-Path -LiteralPath 'scripts/test-wakeup-profile.wxt.ts').Path
pnpm --filter ./apps/extension build --config $config
if ($LASTEXITCODE -ne 0) { throw "Diagnostic extension build failed: $LASTEXITCODE" }
$env:VAULT_EXTENSION_PATH = Join-Path $env:VAULT_WAKE_PROFILE_DIR 'dist/chrome-mv3'
$env:VAULT_WAKE_PROFILE = '1'
$env:VAULT_WAKE_SAMPLES = '10'
$env:VAULT_WAKE_ITEMS = '1000'
$env:VAULT_WAKE_REPORT_LABEL = 'local-profile'
node scripts/test-wakeup.cjs
```

单条库设 `VAULT_WAKE_ITEMS=1`。测生产包时使 `VAULT_WAKE_PROFILE` 未设置，将 `VAULT_EXTENSION_PATH` 指向冻结的解压树，给报告单独标签。在解锁桌面上串行运行原生测试。

| 本机 `test-results/` 下的报告 | 构建与库大小 |
| --- | --- |
| `wakeup.wave2-final-7cfce970.json` | 候选，1 条 |
| `wakeup-1000.wave2-final-retry-7cfce970.json` | 候选，1,000 条 |
| `wakeup.wave2-profile-43e4a74e.json` | 独立插桩，1 条 |
| `wakeup-1000.wave2-profile-43e4a74e.json` | 独立插桩，1,000 条 |

## Ente 候选包同包复测

同一生产 ZIP `5a759f049e22`，解压树 SHA-256 `be27de5e5c29ca0b7265b4ed14fdef64dc70df75fe1096c69d627cf094f6c021`。Edge `158.0.4370.33`、Helium `157.0.8103.78` 各 10 次，每库 1,000 条合成凭证，使用解锁会话、停 Worker 后触发原生工具栏，同一计时口径。

| 浏览器 | 工具栏动作 → 列表 DOM（最短 / 中位数 / 最长） | WASM 恢复（最短 / 中位数 / 最长） |
| --- | --- | --- |
| Edge | 444.67 / 549.26 / 640.96 ms | 56.60 / 65.80 / 81.10 ms |
| Helium | 460.66 / 546.95 / 632.82 ms | 55.30 / 60.95 / 72.50 ms |

20 个样本均超过两项门槛；脚本保存 `test-results/wakeup-1000.rc-5a759f049e22.json` 后以性能断言退出。包内主 WASM 与 `8a016565deff` 逐字节相同，但这不是交错 A/B，不用不同批次的差值归因。未预热、绕过锁库或改门槛。

## WASM 恢复归因

从原候选 `3a2fa7b7d66f` 各 10 个冷开样本拆段，中位数如下。后台入口、准备入口和 WASM 就绪均从 Worker 时间原点累计，不能把 `wasm-loaded` 的时刻当成单独的编译耗时。

| 路径 | Edge | Helium |
| --- | ---: | ---: |
| 工具栏动作 → Popup 发出第一个 `open` | 377.45 ms | 363.70 ms |
| 工具栏动作 → Worker 时间原点 | 380.00 ms | 366.00 ms |
| Worker 时间原点 → 后台入口 | 17.15 ms | 17.00 ms |
| Worker 时间原点 → 开始准备恢复 | 39.35 ms | 43.85 ms |
| Worker 时间原点 → WASM 就绪 | 50.95 ms | 51.50 ms |
| `restore_from_session` 前后时标差 | 18.30 ms | 16.80 ms |

保留函数名的优化构建用于 CPU 采样，热点是 Zstd 解压，尤其是反向位读取；BLAKE3 和 XChaCha20 也占一部分。优化只改变满 8 字节时的读取方式，字不足仍补零。没有改压缩格式、解压上限、快照认证、锁库条件或 WASM 加载时机。回填读取窗口的试验没有额外收益，未保留。

Node `v26.13.1` 对照先在父进程生成一份千条合成库，再用同一密钥、包装、头和密文在**独立进程**交错采样，每臂 20 次。独立进程避免原版复用夹具生成时的 V8 编译结果。计时后核对每次恢复的完整摘要指纹。

| WASM | 初始化模块中位数 | 首次 `restore_from_session`（最短 / 中位数 / 最长） | 主核大小 |
| --- | ---: | ---: | ---: |
| 原候选同字节 | 1.215 ms | 16.707 / 17.098 / 17.491 ms | 255,677 B |
| 满字直接读取 | 1.212 ms | 15.751 / 16.171 / 18.660 ms | 255,662 B |

首次调用中位数缩短 **0.927 ms**，不表示每个样本都更快。另一轮禁用 V8 惰性编译，原版模块初始化中位数增加约 4.6 ms，首次调用变短，初始化加恢复仍约 17 ms；不能把编译前移当作恢复达标。以上都是独立诊断，不包含浏览器刚启动 Worker 时的调度、存储或原生 Popup，也不替代 `<5 ms` / `<50 ms` 门禁。原始 A/B 为 `test-results/restore-probe/paired-default.json`。

### 最小 Worker 存储对照

剥除 Vault 业务、WASM 与工具栏 Popup，在普通扩展页面发送消息，触发已停止的最小 MV3 Worker。等待 `TRUSTED_CONTEXTS` 设置完成，再并发读合成的 `storage.session`、`storage.local`、IndexedDB 与 `idle`。两浏览器各 10 次，从 Worker 时间原点计时：

| 浏览器 | 首行脚本最短 / 中位数 | 读齐最短 / 中位数 |
| --- | ---: | ---: |
| Edge `158.0.4370.33` | 4.30 / 4.55 ms | 6.90 / 7.15 ms |
| Helium `157.0.8103.78` | 4.10 / 4.45 ms | 6.50 / 6.95 ms |

这批样本的系统状态均为 `locked`。此对照只说明本机即使不做认证与解码，安全存储路径仍有数毫秒开销；它不是其他机器或解锁桌面的性能下限。新 ZIP `8a016565deff` 的解锁库冷开在准备夹具时因系统锁库中止，没有产生新样本。另用同一 ZIP 在当前锁定状态验证：重启 Worker 后两端都加载 WASM、清除合成会话、拒绝返回列表，没有认证恢复时标。此验证未制造实体锁屏动作，不替代现场验收。本机证据：`test-results/restore-probe/worker-floor-1795148290787.json`、`test-results/release-checks-8a016565deff/locked-desktop.json`。

## Vault 0.1.0 前一候选包冷开复测

生产 ZIP `3a2fa7b7d66f`。52 个解压文件逐字节与 ZIP 内文件一致，冷开脚本按路径和内容计算的树 SHA-256 为 `02388a5bba6880b74749ab31a4064a50a94f4a3717aac1e45e75e01e93a1278f`。Edge `158.0.4370.33`、Helium `157.0.8103.78` 各完成 10 个样本，每库 1,000 条合成凭证。

| 浏览器 | 从工具栏到列表 DOM（最短 / 中位数 / 最长） | WASM 恢复（最短 / 中位数 / 最长） |
| --- | --- | --- |
| Edge | 424.59 / 556.23 / 670.82 ms | 49.50 / 72.00 / 119.40 ms |
| Helium | 417.19 / 548.50 / 702.97 ms | 53.50 / 69.20 / 120.00 ms |

- 两端各 10 个样本均未达到 `<50 ms` Popup DOM 或 `<5 ms` WASM 恢复；命令保存报告后以性能断言退出。仅 Worker 时间原点之前的耗时中位数就是 380.00 / 366.00 ms，WASM 内部认证和解码中位数为 18.30 / 16.80 ms。
- 同机同版浏览器各 10 次无 Worker、无权限的最小 MV3 对照，原生工具栏动作到执行首脚本最短 265.62 / 255.84 ms，操作就绪最短 266.52 / 256.84 ms。这是 CDP 原生动作的测量，不是物理点击，也不是其他硬件上的下限。
- 修正测试夹具：只监听 `page` 目标事件可能漏报 Popup，改为直接查询浏览器目标；每个样本使用新的动作标签页，在停 Worker 前等待窗体稳定。每次确认 Worker 已停才触发原生工具栏动作，检查恢复时间及列表提交顺序。没有预热、改变计时起点或修改包内代码。
- 本机证据：`test-results/wakeup-1000.rc-3a2fa7b7d66f.json`、`test-results/wakeup-popup-floor-1795146360897.json`。复现时指向 `test-results/release-unpacked-3a2fa7b7d66f`，设置 `VAULT_WAKE_ITEMS=1000`、`VAULT_WAKE_SAMPLES=10`、`VAULT_WAKE_REPORT_LABEL=rc-3a2fa7b7d66f`，运行 `node scripts/test-wakeup.cjs`。

## 早期生产包复测

Edge `157.0.4341.60`、Helium `157.0.8103.78`。

- ZIP：`test-results/Vault-2026-11-20-0020ce897c36-chrome.zip`，5,986,049 B。SHA-256：`0020ce897c36ff7ae95efd0dae00db90f8e40398cb8d494ed8bf59c56458567c`。解压目录：`test-results/release-unpacked-0020ce897c36`；解压树摘要：`5ffd748de830b892786a5f7490f3afb827a38182cd03e5e63f5e3eff441b7e10`。主 WASM 未变，255,677 B。
- 1,000 条合成凭证；每次先停后台，再触发原生扩展工具栏动作，每浏览器 10 次。Popup 从动作计时到条目 DOM 提交，随后检查合成条目可见、启用且中心命中；WASM 从本次冷 Worker 时间原点计时到已认证快照恢复完成。额外记录双 `requestAnimationFrame`，它跨过一次绘制机会，不保证像素已经上屏，且不替代 DOM 门槛。
- TypeScript、Vitest 79 项、生产打包及同包双浏览器冒烟、二期、自动填充、迁移、数据安全、原生侧栏和 Passkey 回归通过。主 WASM 与前一候选字节相同。新增的锁库竞态测试验证：即使后台已计算出摘要，在续期尚未完成时锁库，也不会返回摘要。千条列表另在扩展标签页验证搜索、32 条分页、屏外条目聚焦、Enter 打开详情；不是实体键盘在原生 Popup 上的签收。
- 同包亮、暗码分别在新配置中测量，原生候选绘制 Edge 237.4 / 237.6 ms，Helium **108.0 / 124.1 ms**，后者符合 T03 的 `<200 ms`。Passkey 回归最初在 Helium 加载本机验证页时超时，服务端零请求；隔离对照发现 `localhost` 连接 `::1`。夹具分别监听 `::1` 和 `127.0.0.1` 后，真实浏览器跨端签名、备份恢复和虚拟认证器回退通过。不改生产权限、RP、原生回退或远端同步路径。

| 浏览器 | 从工具栏到列表 DOM（最短 / 中位数 / 最长） | 双帧中位数 | WASM 恢复（最短 / 中位数 / 最长） |
| --- | --- | --- | --- |
| Edge | 476.58 / 489.15 / 595.87 ms | 503.15 ms | 64.10 / 65.75 / 74.80 ms |
| Helium | 472.84 / 488.08 / 616.27 ms | 501.93 ms | 65.10 / 70.15 / 84.80 ms |

两项门槛在两浏览器均未通过。本组仅 WASM 内部认证和解码中位数就为 17.10 / 16.55 ms，从前端应用开库回复到 DOM 提交另需 93.35 / 96.85 ms。保留浏览器安全设置生效前仅并行编译静态 WASM、后台会话续期与摘要并行；不提前读取密钥，不绕过锁库检查。同步挂载 React、强制同步提交首条结果和列表布局隔离都未得到稳定收益，未保留。

## 对照与限制

- 无权限、无 Worker、只有 HTML 和极小外部脚本的 MV3 Popup，使用相同原生工具栏动作。各 10 次中，首条脚本执行最短 Edge **287.77 ms**、Helium **296.54 ms**；按钮绑定就绪最短 **288.47 / 297.44 ms**，以程序点击验证绑定。这不是物理点击，不代表其他设备或浏览器版本的普遍下限。
- Edge 独立启动对照：同一最小扩展和启动参数，每组 5 次，后置读取计时；不连接 Playwright 时首脚本最短 / 中位数 **187.27 / 209.02 ms**，另连 Playwright 时 **183.93 / 222.37 ms**。这不能证明完全没有自动化开销，但等待在不连接 Playwright 的组仍存在，自动附加不足以解释这次超时。
- 最终构建的 Edge 诊断轨迹中，一次样本从应用回复到列表 DOM 为 90.63 ms，最长的单段布局耗时 44.67 ms（`test-results/wakeup-1000.final-trace.json`）。这是单样本定位，不作门禁或提速证据。没有用骨架、预热、`status` 回复或改计时起点计作通过。

## 复现与本机证据

在根目录，以 `VAULT_EXTENSION_PATH` 指向上述解压树，设置 `VAULT_WAKE_ITEMS=1000`、`VAULT_WAKE_SAMPLES=10`、`VAULT_WAKE_REPORT_LABEL=cold-followup`，运行 `node scripts/test-wakeup.cjs`；解压路径和解压树 SHA-256 会记录于 `test-results/wakeup-1000.cold-followup.json`。`node scripts/probe-popup-floor.cjs` 生成带时间戳的无后台对照报告；本次文件为 `test-results/wakeup-popup-floor-1795112072342.json`。Edge 独立 A/B 的本机脚本是 `test-results/probe-popup-debugger-ab.cjs`，报告是 `test-results/wakeup-popup-debugger-ab-1795113649479.json`。这些是本机记录，不把浏览器临时配置或样本库提交到仓库。

在另一台电脑复测时，用最新 [候选包](release-candidate-status.md#当前候选包-010) 的解压目录替换 `VAULT_EXTENSION_PATH`，设 `VAULT_WAKE_ITEMS=1000`、`VAULT_WAKE_SAMPLES=10` 和一个新的 `VAULT_WAKE_REPORT_LABEL`，保持桌面解锁、不要切走浏览器窗口。如果浏览器安装路径与脚本默认值不同，设置 `VAULT_BROWSER_PATH` 为该浏览器可执行文件，分别运行 `node scripts/test-wakeup.cjs edge` 或 `node scripts/test-wakeup.cjs helium`，每次用不同的报告标签。脚本会先保存 JSON 再判定门槛，不会改用户现有库。

如只定位渲染慢段，设置 `VAULT_WAKE_TRACE=1` 并给一个独立报告标签；首样本会录制 Chromium 轨迹，只写耗时摘要，不作为准出测量。
