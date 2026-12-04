# 02 · 聚焦列表、锁库账号索引与原地解锁

**交付**　点进登录框就能选账号。锁库时在输入框下方完成解锁并填写该账号。

**前置**　01 的解锁方式约定。

- [x] 双端验证上下键和回车、Esc、外点关闭及图标重开。 [锁库报告](../delivery.md#回归与准出)
- [x] 按 ADR-0008 验证索引字段白名单、开关和清除。单测覆盖后台重启和库状态失效，浏览器验证锁库摘要与内容脚本隔离。合成秘密扫描为零命中。 [索引测试](../../../apps/extension/src/locked-account-index.test.ts) · [控制器测试](../../../apps/extension/src/vault-controller.test.ts) · [扫描报告](../delivery.md#回归与准出)
- [x] 原地优先 PIN，主密码和可用的系统解锁入口保留。双端验证高敏条目再次验证。 [双端报告](../delivery.md#回归与准出)
- [x] 专用端口拒绝无关来源和文档。未解锁、切页、换表或授权撤销后拒绝填密，锁库选定账号并合法解锁后只填一次。 [授权测试](../../../apps/extension/src/autofill-controller.test.ts) · [锁库报告](../delivery.md#回归与准出)
- [ ] 实体内联系统解锁及内联恢复码入口按 H1 签收。 [人工签收向导](../../wave-3/manual-signoff-wizard.md)

仅靠自定义标记定位的字段须先在 Vault 解锁。标记定位由加密规则提供。 [ADR-0008](../../adr/0008-locked-account-index.md)
