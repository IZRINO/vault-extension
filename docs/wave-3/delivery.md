# Wave 3 交付记录

2026-12-01，冻结候选 `Vault-Wave-3-bdefec6a5c54-chrome-mv3.zip`，Manifest 版本为 `0.2.1`。ZIP SHA-256 为 `bdefec6a5c546da9f77decbb7251671fef2b7b5e89c7ed4a81e300ccfee96003`，解压树 SHA-256 为 `ba2a5c81e17b06650fae14e567a084b6a165c42f3ea1df34c6c0f4a4c41a023e`，共 54 个文件。将 `VAULT_EXTENSION_PATH` 指向这份解压树复验。浏览器为 Edge `158.0.4370.45` 和 Helium `158.0.8127.88`。 [候选 ZIP（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/Vault-Wave-3-bdefec6a5c54-chrome-mv3.zip) · [包核对记录（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/package-evidence.json)

## 网盘诊断与历史

- 两端区分目录未创建、空目录、不完整和已有库。回环分别注入空读回、等长内容不符、标签缺失或偏弱、同名覆盖、服务拒绝独占移动，以及 401、403、429。写入验证失败时保留本机编辑，正式包和版本记录写入次数均为零。通过对照确认支持安全移动的服务可以启用写入。详情默认折叠，展开和复制所得文本都通过合成标记扫描。复制用例在页面内核对剪贴板 API 的输入。 [网盘设置报告（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/webdav/wave-3-webdav.json) · [故障分类报告（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/webdav-faults/wave-3-webdav-faults.json)
- 两端在 330 × 600 像素侧栏用键盘核对三个版本、设备来源和密码遮罩，错误主密码无法裁决。裁决先保存到本机，随后同步到对端。历史读取失败后可重试。仅本机恢复在确认时仍有 8 次读取，远端写入为零。选择发布时两端各新增一个版本，对端可以同步恢复结果。控制器用例另验本机已恢复、发布失败的状态。 [Edge 冲突截图（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/webdav/edge-conflict-330.png) · [Helium 历史截图（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/webdav/helium-history-330.png) · [双端脚本](../../scripts/test-wave-3.cjs) · [控制器用例](../../apps/extension/src/vault-controller.test.ts#L842)

可见浏览器里用合成回执复查了网盘提示、历史预览及冲突合并结果，检查期间未见控制台错误或失败请求。截图见本次交付对话。实际候选的窄栏截图和回环报告见上方。

## 回归与准出

| 检查 | 本轮证据 |
| --- | --- |
| 源码和打包 | 生产构建、打包、TypeScript 检查通过。Rust 100 项及 1 项 doctest 通过。使用已固定摘要的公开夹具，`pnpm run test:extension` 一次通过 455 项，无跳过。冷唤醒预算判定单测 4 项通过。Manifest 权限、站点权限和 CSP 与基线一致。主核为 **253,745 B**，不增体积，距 250 KiB 余 **2,255 B**。5 个导入、68 个导出的清单与基线一致，重建摘要不同，与本次生成的 `vault_core_bg.wasm` 一致。 [Rust（本机）](../../test-results/wave-3/test-rust.log) · [Vitest（本机）](../../test-results/wave-3/test-extension-pnpm.json) · [预算单测（本机）](../../test-results/wave-3/test-wake-budgets.log) · [WASM 盘点](wasm-headroom.md) |
| 原生侧栏、锁库与填充 | 两端原生侧栏增改查、二次验证、手动锁库通过。网页授权后解锁续填一次、PIN 回退、取消和歧义拒绝通过。备份提醒与恢复、跨框架来源确认和动态码等回归也通过。 [侧栏（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/matrix/sidepanel.json) · [锁库续填（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/matrix/locked-fill.json) · [数据安全（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/matrix/test-data-safety.log) · [填充（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/matrix/test-autofill.log) |
| Wave 2 疑难表单 | 首轮 Edge 重开诊断超时，Helium 通过。同包完整复跑两端各通过 21 项，含影子树内嵌页重开诊断。 [首轮（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/matrix/test-wave-2.log) · [复跑（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/matrix/wave-2-forms.json) |
| 候选整包与安装冒烟 | 两端均通过。整包覆盖中断续建和丢回执、并发、历史恢复、只读提醒及本机编辑保留。空闲时元数据上/下行 145 / 234 B，整包 0 / 0 B。冒烟验证安装引导、虚拟 PRF 与回退、剪贴板清除及替换保留。前次夹具因旧文案或外部剪贴板内容失败，原日志保留（外部内容已省略）。 [整包（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/matrix/pack-sync-loopback.json) · [冒烟（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/matrix/browser-smoke.json) · [Wave 2 锁库调查](pack-lock-diagnosis.md) |
| v0.2.1 正式 ZIP | SHA-256 `8290651e647bc8b5bb4d009a6c5e65b60b116dfd147509aac7799af3a9e3932a`，解压树 `1045d47e755d10c4ac9b49f4c3843848d85d4f6f7437dc388e3c7375fdcf0f26`。两端通用整包回环通过，空闲整包 0 / 0 B。标签夹具的[探针顺序断言](v0.2.1-proof-order.patch)与发布代码不一致，已按 `ab09416` 的同一处修正单独复验，未改正式包。 [正式回环（本机）](../../test-results/wave-3/v0.2.1-official/pack-sync-official.json) · [按版本记录](../agents/whole-pack-webdav.md#wave-3-evidence) |

正式包的 MOVE 专测首次在换包后续建失败。按发布步骤显式重载并确认新 Worker 后，两端通过：沿用旧待续包、拒绝同名覆盖、各端写入新版本，降回 v0.2.0 后无写入。仅修改临时测试副本，不改产品或原安全断言；初次未过的具体装载过程未确认。 [MOVE 证据（本机）](../../test-results/wave-3/v0.2.1-official/pack-move-reload-official.json) · [复验方法（本机）](../../test-results/wave-3/v0.2.1-official/tagged-fixtures-move-reload.md)

### 冷唤醒

当前采样脚本的 D、E 两批均通过。每批每浏览器、每规模各 10 个原生冷开样本，在独立测试配置中采集。表中 Worker、计算为中位数 / 最大值，Popup 为中位数 / P90 / 最大值，单位 ms。Popup 仅记录，且仍检查原生列表的分页、搜索、键盘打开，以及单条受保护条目的再次验证。单条另验手动锁库、超时和会话认证失败时均不返回列表。 [预算](../adr/0006-cold-wake-budgets.md) · [校准](../cold-wake-diagnostics.md#adr-0006-校准)

| 批次 / 库 | Edge Worker | Helium Worker | Edge 计算 | Helium 计算 | Edge Popup | Helium Popup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [D / 1](../../test-results/wave-3/candidate-bdefec6a5c54/wake/wakeup.wave3-bdefec6a5c54-d.json) | 52.75 / 77.10 | 47.25 / 53.80 | 4.45 / 4.70 | 3.80 / 4.40 | 492.66 / 512.91 / 537.00 | 493.93 / 530.92 / 538.46 |
| [D / 1,000](../../test-results/wave-3/candidate-bdefec6a5c54/wake/wakeup-1000.wave3-bdefec6a5c54-d.json) | 70.10 / 79.80 | 59.90 / 74.30 | 16.05 / 16.40 | 15.25 / 15.80 | 557.70 / 583.33 / 609.55 | 558.76 / 628.54 / 643.02 |
| [E / 1](../../test-results/wave-3/candidate-bdefec6a5c54/wake/wakeup.wave3-bdefec6a5c54-e.json) | 51.45 / 64.20 | 44.40 / 47.80 | 4.50 / 4.70 | 3.70 / 4.10 | 496.38 / 510.96 / 526.72 | 460.72 / 512.71 / 521.17 |
| [E / 1,000](../../test-results/wave-3/candidate-bdefec6a5c54/wake/wakeup-1000.wave3-bdefec6a5c54-e.json) | 65.25 / 91.90 | 60.00 / 66.70 | 16.00 / 17.70 | 15.30 / 15.90 | 553.73 / 575.99 / 578.33 | 544.01 / 563.33 / 585.05 |

早期 B 批也全通过。A 和 C 批的千条子批次在 Edge 第二个样本中断：A 发现原生目标但没有求值回执；C 收到命令确认后原目标不可用。两次退出 `1`，没有足够样本判定该批预算，未换窗口或重新触发来补记同一样本。C 保留了已取到的原始读数。 [原始批次与中断记录（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/wake/) · [D 退出码（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/wake/observation-recheck.json) · [E 退出码（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/wake/pnpm-recheck.json)

## Standards

历史预览动态播报只读和删除警告。发布待办使用结构化结果，备份提示使用用户可理解的文案。冷唤醒门禁检查原生列表分页、搜索和键盘打开，并识别插桩构建。Impeccable 对 103 个源码文件做正则扫描，报告 0 个反模式及 15 项颜色、字号或圆角建议。页面检查见上方的可见复查和实际候选运行记录。 [历史预览](../../apps/extension/src/ui/SyncHistory.tsx#L123) · [原生列表检查](../../scripts/test-wakeup.cjs#L184) · [界面规范](../../DESIGN.md) · [扫描日志（本机）](../../test-results/wave-3/impeccable-detector.log)

## Spec

本轮复查了旧增量库探针步骤、压缩响应声明长度、数值时间戳及 330 像素键盘路径。旧库验证可区分错误、当前和过期标签，脱敏报告记录声明与实收字节，回环覆盖诊断、裁决和两种历史恢复。坚果云及 Koofr 写入仍待各自现场取证。 [执行规格](spec.md) · [本地切片](tickets.md) · [诊断字段](../../apps/extension/src/sync/dav-diagnostics.ts)

候选包的专项回归可用 `pnpm run test:wave-3`，再加 `--diagnostics` 验证四种目录状态、读回、标签、同名保护和历史发布。应分别用 `VAULT_TEST_OUTPUT` 指定报告目录。回环和模拟系统解锁均不替代人工签收。

## 工单回填

- #51 可关联 Q1 的 ADR-0006 与两批冷开结果、Q3 的诊断、只读、冲突和历史，以及两包各自的回环报告。W1 坚果云、W2 Koofr、H1 实体 Hello 与锁屏、H3 真实多步登录各自待签。 [#51](https://github.com/IZRINO/vault-extension/issues/51) · [人工签收向导](manual-signoff-wizard.md)
- #52 可关联同目录探针、短读与版本标签分类、同名保护、熔断、只读恢复和历史发布。正式包及候选要分别填写摘要、浏览器版本和实测结果。 [#52](https://github.com/IZRINO/vault-extension/issues/52) · [同包验收表](../agents/whole-pack-webdav.md#wave-3-evidence)
- #53 可追加同包疑难表单、网页填充、锁库续填和备份安全的合成回归。保留各真实登录流程的验收项。 [#53](https://github.com/IZRINO/vault-extension/issues/53) · [Wave 2 交付](../wave-2/delivery.md)
