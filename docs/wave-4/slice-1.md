# W4-1 · 主核导出清理验收

本机冻结包位于 `test-results/wave-4/slice-1/Vault-Wave-4-slice-1-chrome-mv3.zip`。Manifest 为 `0.2.1`，与清理前一致。ZIP 的 SHA-256 为 `177cc8f85fc48eb25b0909636a17cea5d1b13caccdd6287899b0f139eefb167f`。

| 主核生产构建 | 原始字节 | SHA-256 |
| --- | ---: | --- |
| 清理前 | 253,745 | `778706f8f74eda5ff59581694d69a0212c282a7703fb7d97b1f01257fc5adeb7` |
| W4-1 | 247,755 | `ae8e3eab570bb751a9dbd0d7705edbc777ac6cf2f98b985339a828d4c8c4e13f` |

主核减少 5,990 B，距 W4-1 的 250 KiB 门禁剩余 8,245 B。`vault_core_bg.wasm`、ZIP 内的 `assets/background.wasm` 和 KDF Worker 内联主核的原始字节与 SHA-256 一致。门禁检查四个无消费者辅助导出及旧 `.vaultpack` 导入函数和对应绑定已移除。现役 `vault-sync` 导入接口保留。证据见 `package-evidence.json` 和 `wasm-gate.log`。

- 旧备份回归用 SHA-256 为 `3f6c113fecf9beac80ad6cfb2568f52eb1c3e2b0050cf24df3c9b2036882b3d2` 的历史 WASM 实际生成 `.vaultpack`。新版只读预览通过，错误文件密码被拒绝，确认恢复后保留目标库主密码和受保护条目。证据见 `legacy-vaultpack.log`。
- Edge 和 Helium 使用同一解压候选通过数据安全回归。覆盖锁库后隐藏恢复工具包、状态请求偶发失败后继续恢复、回收站作用域、取消下载仍保留备份提醒、备份完成后仍保留随后编辑、新装设置恢复。两端记录的页面错误均为零。证据见 `data-safety.log` 和 `browser-exits.json`。浏览器 PIN 与密钥轮换的独立验收待补。
- Rust 工作区 101 项测试与 TypeScript 类型检查通过。Rust 已覆盖双重解包和主密码轮换。证据见 `test-rust.log` 和 `typecheck.log`。

日志和截图与冻结包同目录。[Wave 4 本地切片](tickets.md)
