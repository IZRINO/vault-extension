# 01 · PIN 优先与首次使用入口

**交付**　打开 Vault 或验证高敏条目即可输入 PIN。新安装可直接创建本地库或连接已有网盘。

**前置**　无。

- [x] 两端的 Popup、Sidepanel、整页和高敏验证默认聚焦已设 PIN，五次错误后回到主密码。控制器覆盖远端密钥更新须使用新主密码。 [同包解锁证据](../delivery.md#回归与准出) · [远端密钥测试](../../../apps/extension/src/vault-controller.test.ts)
- [x] 双端冒烟走通 Vault 的虚拟 PRF、主密码和恢复码入口。整库导出仅接受主密码。 [冒烟报告](../delivery.md#回归与准出) · [导出认证测试](../../../apps/extension/src/vault-controller.test.ts)
- [x] 400×600 Popup、330 px Sidepanel 和整页可操作。首装提供并列的本地创建和已有网盘入口，原有备份恢复在双端通过。 [界面与数据安全](../delivery.md#回归与准出)
- [ ] 实体 Hello 与实际锁屏按 H1 签收，独立改密和远端轮换按 W4-1 补证。 [签收向导](../../wave-3/manual-signoff-wizard.md#h1---windows-hellopin-与实际锁屏) · [W4 切片](../tickets.md)
