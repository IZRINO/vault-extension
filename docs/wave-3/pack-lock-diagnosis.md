# Helium 整包同步的历史恢复锁库

Wave 2 首轮中，Edge 完成可写历史恢复并发布新版本后，Helium 拉取时报「密码库已锁定，已停止 WebDAV 请求。」该错误出现在同步请求读取到已经中止的 Vault 会话信号时，信号由 `VaultController.lock()` 中止。首轮日志未记录锁库触发事件。同包的第一次隔离回环随后通过。[Wave 2 交付记录](../wave-2/delivery.md) · [首轮日志（本机）](../../test-results/wave-2/final/test-pack-sync.log) · [第一次隔离回环（本机）](../../test-results/wave-2/final/pack-recheck/pack-sync-loopback.json) · [请求中止检查](../../apps/extension/src/sync/connection.ts#L196) · [锁库入口](../../apps/extension/src/vault-controller.ts#L341)

控制器用例在同一截止时刻对照两条路径。`list` 刷新会话后，迟到的旧锁闹钟保留会话，整包同步完成。会话确实到期时，在途同步报出相同文案，首个根记录 GET 之后停止请求，已存锚点和加密文件保留。[控制器回归](../../apps/extension/src/vault-controller.test.ts#L1072)

## 第二次隔离回环

2026-12-01，Edge `158.0.4370.45` 和 Helium `158.0.8127.88` 使用真实窗口、独立临时配置和合成回环 WebDAV。冻结 Wave 2 解压树摘要为 `7cfce970d9343b3f16f6f6306515beb9f4db5f937715851e3f6be955a231c944`，对应 ZIP `dd7d25ebf0dd5b58bfdf56dca66b382dbdbb3e9f229a17023cbe9508bb1cee98`。[冻结产物记录](../wave-2/delivery.md)

- 完整回环退出 `0`，历史列表共 5 个版本。跨端 HOTP 计数保持连续，锁库前的待同步编辑仍保留。空闲整包上传和下载均为 0 B。[回环报告（本机）](../../test-results/wave-3/pack-lock-trace/round-2/pack-sync-loopback.json)
- Helium 在 Edge 发布后用 683 ms 拉取历史恢复版本。约 13 秒的观察窗口首尾系统状态均为 `idle`，锁闹钟距计划时刻分别为 899,492 ms 和 899,361 ms。记录到 Worker 为 `running`，期间没有收到 Worker 状态变更、锁闹钟、idle 状态变更或 Vault 锁库通知。[历史窗口跟踪（本机）](../../test-results/wave-3/pack-lock-trace/round-2/pack-lock-history-trace.json)

本轮未复现首轮中止，首轮触发源仍未知。

## 可选观测

设置 `VAULT_PACK_LOCK_TRACE=1` 后，脚本复用 Helium 的扩展标签页，从最后一次正常 `list` 前观察到历史检查结束或报错。页内监听 `chrome.idle.onStateChanged`、`chrome.alarms.onAlarm` 中的 `vault-lock` 和 `vault-event/locked` 消息。首尾各查询一次系统 idle 状态和锁闹钟。页面 CDP 会话从 `ServiceWorker.workerVersionUpdated` 筛出 Vault Worker 的 `runningStatus`，据停止和重新启动区分代次。`workerObserved` 表示收到了该 Worker 的运行状态。脚本保留原有同步调用顺序。[观测脚本](../../scripts/test-pack-sync.cjs#L401)

系统 `locked` 会触发锁库，闹钟发生后还需通过会话到期检查。`vault-locked` 表示控制器发出了锁库通知。若先观察到 Worker 停止和重启，可结合会话恢复入口检查该次锁库。页内事件与脚本阶段各用自己的相对毫秒计时，送达顺序只能辅助定位。跟踪 JSON 只含固定阶段、事件和状态枚举、相对时间与布尔值。[后台监听](../../apps/extension/entrypoints/background.ts#L160) · [闹钟和会话恢复](../../apps/extension/src/vault-controller.ts#L376)

```powershell
$env:VAULT_EXTENSION_PATH = (Resolve-Path 'test-results\wave-3\candidate-bdefec6a5c54\unpacked').Path
$env:VAULT_TEST_OUTPUT = 'test-results\wave-3\pack-lock-trace\new-run'
$env:VAULT_PACK_LOCK_TRACE = '1'
$env:VAULT_HEADED = '1'
node scripts/test-pack-sync.cjs
```
