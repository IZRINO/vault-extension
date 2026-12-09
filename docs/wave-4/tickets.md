# Wave 4 本地切片

[执行规格](spec.md) · [极速回填切片](fast-fill/spec.md) · [交付与证据](delivery.md) · [ADR-0007](../adr/0007-login-mark-portability.md) · [#51](https://github.com/IZRINO/vault-extension/issues/51) · [#52](https://github.com/IZRINO/vault-extension/issues/52)

依赖只列直接前置。勾选项对应所链接的证据。当前收口候选为 `e7c781335292`（相对前序收口包 `48a79a144609` 仅更新两条填充脚本以修复同源导航捕获取消竞态；前序极速回填基线为 `c0d88309df80`）。 [产物与报告](delivery.md)

## W4-1 · 清理无消费者的主核导出

直接前置为无。交付一份减重的生产构建，用户仍能通过扩展恢复旧备份并使用现有解锁及数据安全入口。

- [x] 产物检查在现有主核上报出四个辅助导出与旧导入绑定，正常构建后确认这些根已移除，现役的导出和旧备份读取仍在。[构建证据](slice-1.md)
- [x] 旧版 WASM 实际导出的 `.vaultpack` 能用新版打开、预览、恢复，并通过目标库身份和错误密码检查。[历史写入与恢复](slice-1.md) · [收口复测](delivery.md#收口候选包-e7c781335292)
- [x] 同一构建在 Edge 和 Helium 通过冒烟和数据安全回归。冒烟覆盖 PIN 和恢复码重设主密码，数据安全覆盖备份取消和首装恢复。 [双端报告](delivery.md#收口候选包-e7c781335292)
- [x] 同包验证独立改密和远端密钥轮换。[整包密钥轮换报告（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/matrix-run1/pack-sync-loopback.json)
- [x] 记录清理前后主核原始字节、SHA-256、差值及包内外匹配。[主核产物对照](slice-1.md)

## W4-2 · 加密标记往返及可信共同版本合并

直接前置为 W4-1。合成规则和墓碑经本机快照、备份及回环整包认证往返，在独立设备上保全可合并修改和待裁决。

- [x] Rust 接口测试覆盖旧快照、旧备份和旧整包的读取，新规则及墓碑的有界往返、非法定位、非规范版本和篡改拒绝。 [Rust 日志（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/preflight/test-rust.log)
- [x] Rust 测试覆盖不同字段合并、异改、改删、同目标歧义、已裁决重放和墓碑。 [构建与测试报告](delivery.md#收口候选包-e7c781335292)
- [x] 双端合成整包回归覆盖重复拉取保留已裁决结果，以及标记删除传播。 [整包标记报告（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 浏览器离线重启后复验裁决与墓碑。[离线重启持久化报告（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 含规则版本声明必需能力。两个正式旧版在读到该记录后对已准备的待传包均停写，编辑保留并可在升级后继续合并。回归使用实际旧版产物。 [四组双端旧包证据（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/matrix-run2/test-wave-4-old-client.log)
- [x] 测量生产主核并按规格处理门禁，校验包内外原始字节与 SHA-256。 [冻结包构建核对](delivery.md#收口候选包-e7c781335292)

## W4-3 · 同库同步生效、授权撤销和争议诊断

直接前置为 W4-2。同库认证同步带来的无冲突规则默认生效。用户可在本机停用标记，可删除并同步墓碑。争议表单暂停填充，诊断直达裁决。 [同库标记切片](fast-fill/04-marks.md)

- [x] 控制器测试覆盖本机规则迁移中断后的恢复，同 ID 更新保留显式停用。 [控制器测试](../../apps/extension/src/vault-controller.test.ts)
- [x] 两端用已认证的无争议标记直接主动填充，本机停用不影响另一端。表单进入裁决时原菜单失效。 [整包标记报告（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 浏览器逐项验证标记变更或删除会撤销正在等待解锁或五秒续填的授权。[Edge 撤销报告（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/login-marks-edge.json) · [Helium 撤销报告（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/login-marks-helium.json) · [原生右键实测（本机）](../../test-results/wave-4/rc-closeout-48a79a144609/host-gates/runs.json) · [双端后台新增撤销（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 待采用或待裁决的规则不会用于填充。争议表单的普通登录识别同样暂停，可确认无关的表单能继续主动填充。 [双端回归（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 两端原生 Popup 从「填充诊断」直达同步争议候选，展开并聚焦，返回后恢复诊断操作焦点。 [双端回归（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 本机恢复产生争议后，复验从「填充诊断」直达该争议候选和返回焦点。[本机恢复争议诊断（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 330 px Sidepanel 首装布局和内联浮层已核对。双端浏览器覆盖所选账号、锁库边界、来源及原表单。 [界面与锁库报告](delivery.md#收口候选包-e7c781335292)
- [x] 330 px 侧栏复验争议候选布局和往返焦点。[330px 侧栏裁决焦点（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)

## W4-4 · 备份、整包裁决与历史恢复

直接前置为 W4-3。用户可在备份或历史预览中主动选用标记，在工作台解决冲突并在本机采用所选版本。

- [x] 文件和历史恢复默认保留标记。两条路径均验证差异与选项绑定。文件只有标记变化时也可提交。 [恢复证据（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 双端验证裁决后启用所选版本。历史发布后，恢复设备的变动待采用，对端认证收到后生效。保留删除由 Rust 加密接口回归覆盖。 [恢复与裁决证据（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 分别变更目标库、文件和历史版本，复验各自的过期恢复确认。浏览器复验工作台保留删除，以及带标记的仅本机历史恢复。[过期确认与工作台保留删除报告（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 统一候选复测本机快速账号索引的白名单，扫描本机、备份及网盘回环中的密码、验证码种子、备注、Passkey 私钥、恢复码和标记定位。Manifest、主机权限和 CSP 与基线一致。 [ADR-0008](../adr/0008-locked-account-index.md) · [扫描结果（本机）](../../test-results/wave-4/rc-closeout-e7c781335292/regression/wave-4-login-marks.json)
- [x] 同一生产 ZIP 的自动化门禁（含连续两轮双端 `test:autofill` 与整包 Passkey 回归）及 Impeccable 复核完成归档，普通终端原生右键、暗码首扫与冷唤醒单批结果亦已落地（两批剩余两组冷唤醒按需复测）。 [交付与实测结果](delivery.md#收口候选包-e7c781335292) · [人工签收向导](../wave-3/manual-signoff-wizard.md)
