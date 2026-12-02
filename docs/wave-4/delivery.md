# Wave 4 · 统一候选包与验收

登录框标记及删除墓碑随加密 `.vaultpack` 和 #52 整包携带。文件恢复与历史恢复默认保留当前标记。外部规则新增或变更后，用户在对应网站预览并在本机采用。争议表单暂停普通登录识别和标记填充，「填充诊断」可打开对应裁决。本机采用按设备、密码库和规则内容绑定。旧增量库沿用原协议，规则仍随本地加密备份恢复。 [执行规格](spec.md) · [切片](tickets.md) · [界面定型](ux.md) · [ADR-0007](../adr/0007-login-mark-portability.md)

## 候选包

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

## 构建与密文边界

| 主核生产构建 | 原始字节 | SHA-256 |
| --- | ---: | --- |
| Wave 3 | 253,745 | `778706f8f74eda5ff59581694d69a0212c282a7703fb7d97b1f01257fc5adeb7` |
| W4-1 清理无消费者导出 | 247,755 | `ae8e3eab570bb751a9dbd0d7705edbc777ac6cf2f98b985339a828d4c8c4e13f` |
| W4-2 功能构建 | 257,441 | `433b7a55a7a9fb40b2b3a5bb05f02cea43e0ec4c20f04c9fb35542c76b410e16` |
| 冻结 ZIP 内 `assets/background.wasm` | 258,444 | `9889f4eef89dd647211259112ee644fb84b349d1a592ea123c966f6ad7030a48` |

清理回收 `5,990 B`。冻结包主核超出原 250 KiB 门禁 `2,444 B`，在调整后的 320 KiB（`327,680 B`）门禁内剩余 `69,236 B`。`vault-core` 保留快照认证、编解码及有界结构验证，三路合并与更重的规范化检查由按需 `vault-sync` Worker 完成。`crates/vault-core/pkg/vault_core_bg.wasm` 与 ZIP 内主核原始字节及 SHA-256 完全一致。Manifest 各字段和 Wave 3 生产包一致，包括权限、主机权限和 CSP。 [切片 1 实测](slice-1.md) · [WASM 门禁](../../scripts/check-wasm.cjs) · [全局工程红线](../../分期开发与验证计划.md#0-全局工程红线与通用验证基线每期必检)

## 回归与准出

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

### 冷唤醒

同一无插桩包，两批独立配置，每批每浏览器、每规模各取 10 个样本。Worker 总冷恢复和纯恢复计算按未舍入的中位数及最大值判定。表内按毫秒列示，Popup 首屏记录中位数、P90、最大值。每轮检查 Worker 冷停、完整认证、锁库和超时及原生列表可操作性。 [ADR-0006](../adr/0006-cold-wake-budgets.md) · [运行口径](../cold-wake-diagnostics.md)

冷唤醒报告输出到仓库根目录的 `test-results/`。复验时为两批设置不同的 `VAULT_WAKE_REPORT_LABEL`，每批分别以 `VAULT_WAKE_ITEMS=1`、`VAULT_WAKE_ITEMS=1000` 运行 `pnpm run test:wakeup`。各次均设 `VAULT_WAKE_SAMPLES=10`、`VAULT_WAKE_TRACE=0`、`VAULT_WAKE_PROFILE=0`。

| 批次 / 合成库 | Edge Worker | Helium Worker | Edge 计算 | Helium 计算 | Edge Popup | Helium Popup | 结果 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 第 1 批 / 1 条 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待采样 |
| 第 1 批 / 1,000 条 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待采样 |
| 第 2 批 / 1 条 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待采样 |
| 第 2 批 / 1,000 条 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待记录 | 待采样 |

## 双轴审查

- Standards 初审发现恢复预览触发旧标记持久迁移、旧增量历史发布丢本机规则、标记定位变化回退普通识别、旧增量误报标记已有云副本、采用容量读写不一致。当前版本只在内存中准备预览迁移，确认后才提交。旧增量恢复分别保存本机规则与远端原协议快照，并独立跟踪旧协议未覆盖的标记。已标记表单变化后暂停普通识别，采用记录统一限制为 1,024 条。Vitest 全量回归通过。 [控制器回归](../../apps/extension/src/vault-controller.test.ts) · [填充回归](../../apps/extension/src/autofill-dom.test.ts) · [采用状态](../../apps/extension/src/login-mark-state.ts)
- Spec 复核覆盖不同表单的暂停范围、规则变更与已有菜单授权、文件恢复确认和裁决重放。完整定位指向同名表单中的一处时，另一处可继续主动填充。其他页面的规则变化可保留当前页面已有授权，当前路由的有效策略变化会撤销旧授权。原备份的已裁决版本由加密回执识别，重复导入不恢复分歧，墓碑按验证过的来源处理。裁决页面可识别网站和匿名版本，当事设备或来源渠道仍无法区分。 [填充回归](../../apps/extension/src/autofill-dom.test.ts) · [授权回归](../../apps/extension/src/autofill-controller.test.ts) · [裁决回归](../../crates/vault-sync/src/login_mark_tests.rs) · [界面定型](ux.md)

## 工单回填与人工签收

将已通过的报告、对应安装包 SHA-256 和实际环境随各项证据回填。工单勾选以它的原始验收范围为准。 [工单记录约定](../agents/issue-tracker.md)

| 工单 | 本轮证据对应项 | 待人工操作 |
| --- | --- | --- |
| [#51](https://github.com/IZRINO/vault-extension/issues/51) | D1 备份，D2 合并与跨端采用，D4 同包双端标记和填充，D5 三种窗口及键盘，Q1 冷唤醒，Q3 整包同步与安全。Q2、Q4 逐项关联实际报告 | W1 坚果云、W2 Koofr、H1 实体 Hello / PIN / Win+L、H3 实际多步登录。其余 H/M 项按各自签收条件执行 |
| [#52](https://github.com/IZRINO/vault-extension/issues/52) | 发布与加入、独占写、只读恢复、并发与历史、外部标记合并、真实旧客户端停写保全、空闲整包字节 | 用各自专用新目录实测坚果云与 Koofr，记录写入读回和远端版本，无写入证明时记录实际停止点 |
| [#53](https://github.com/IZRINO/vault-extension/issues/53) | 网盘状态和备份提示、解锁续填、标记入口、疑难表单及当前网站诊断，争议和诊断联动 | 实体锁屏及真实站点流程分别登记 |

安装统一候选包后依次在专用目录验坚果云和 Koofr，再验证 Windows Hello 有/无 PRF、PIN 与实际 `Win+L`，最后走专用测试账号的真实多步登录和右键标记。现有 v0.2.1 正式包与 Wave 3 对照证据仍可按各自 SHA-256 查询。 [人工签收向导](../wave-3/manual-signoff-wizard.md) · [Wave 3 正式包与候选证据](../wave-3/delivery.md)

#51 的 Q1 使用已接受的 ADR-0006，Q4 的本轮主核门禁为 320 KiB。Q2 的完整 Passkey、设备生命周期、原生 Popup 明暗首扫和 Q3 的旧增量门禁仍按各自报告核对。 [ADR-0006](../adr/0006-cold-wake-budgets.md) · [Wave 4 工程门禁](../../分期开发与验证计划.md#wave-4)
