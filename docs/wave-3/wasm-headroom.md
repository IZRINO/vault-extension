# Wave 4 主核 WASM 体积预检

## 冻结基线

Wave 2 冻结包 `test-results/wave-2/final/unpacked/assets/background.wasm` 实测 **253,745 B**，SHA-256 `a4cd8aa59aec0e4626028d7ed8be4f52a67a5e2894c56e3bddb77b64de491fb5`，下文以该模块做裁剪对照。Wave 3 生产包仍为 **253,745 B**，较上限无增长，重建后摘要不同，导入/导出清单一致。Wave 4 沿用仓库的 **250 KiB（256,000 B）** 硬门禁，还余 **2,255 B**。按解压后的原始字节计量。 [Wave 2 交付](../wave-2/delivery.md) · [Wave 3 包核对（本机）](../../test-results/wave-3/candidate-bdefec6a5c54/package-evidence.json) · [构建检查](../../scripts/check-wasm.cjs)

## 复用分步补填

沿用 `WasmVaultEngine.staged_login_password(id)` 作为后台最后一步的窄接口。Rust 用 `active_login` 查找当前解锁快照中的活动登录条目，仅对未删除且无需二次验证的登录返回密码。锁库由 `snapshot_ref` 拒绝，已删除、缺失、其他类型和保护条目得不到密码。`login_fill_data_json` 供后台读取账号、URI、二次验证标志和可选验证码类型。`list_summaries_json`、`login_match_uris_json`、填充候选、诊断及待填状态只沿用各自现有字段，密码、验证码种子和私钥不得写入这些中间数据。保护条目沿用现有二次验证流程。 [Rust 绑定](../../crates/vault-core/src/lib.rs#L497) · [会话检查](../../crates/vault-core/src/session.rs#L421) · [Wave 2 规格](../wave-2/spec.md)

复用入口是 `VaultController.deliverStagedPassword` 所在授权链。用户显式选择「填入并继续」，授权最多 5 秒。内容脚本先填账号，等待原表单中出现唯一、可见、可编辑的空密码框。后台重新对照活动标签、窗口、文档、来源、库 ID、密钥代数、账号、匹配 URI、站点开关及标记集合。读取前后均重新探测，发送限定到原文档，写入前再确认表单、提交目标和密码框。跨来源框架、已有标记的表单和需二次验证的条目不适用分步补填。HTTP 来源确认仍适用。锁库、导航、授权失效或完成后消费句柄。 [授权与探测](../../apps/extension/src/autofill-controller.ts#L272) · [后台取密码](../../apps/extension/src/vault-controller.ts#L199) · [原文档写入](../../apps/extension/entrypoints/autofill.content.ts#L514)

Wave 4 恢复或同步的规则先进入既有预览和启用流程，待裁决规则不参与填充。标记集合发生变化时按现有规则撤销旧授权。解锁续填继续使用 ADR-0004 的独立授权。 [Wave 4 计划](../../分期开发与验证计划.md#wave-4) · [解锁续填决策](../adr/0004-locked-fill-continuation.md)

## 已见产物与可裁剪导出

默认 release 使用 `opt-level = "z"`、LTO、单 codegen unit、`panic = "abort"` 以及 `wasm-opt -Oz --converge`。`wake-profile` 按特性开关单独构建。WXT 的 JavaScript 引用和 WASM 导出是两层入口。WASM 上的 `#[wasm_bindgen]` 导出在链接后仍可成为根，KDF Worker 对 `wasm_` 函数的动态分派也会保留整套 JavaScript 绑定。冻结包内 `kdf-worker.js` 内联的 WASM 为 **253,745 B**，解码后的 SHA-256 与主核相同。该 Worker 负责显式主密码、PIN、恢复、密钥轮换和 `.vaultpack` 导出等任务。 [Cargo release](../../Cargo.toml) · [主核配置](../../crates/vault-core/Cargo.toml) · [后台加载](../../apps/extension/src/vault-core.ts) · [KDF 派发](../../apps/extension/entrypoints/kdf-worker.ts)

冻结包中，离线体检入口 `wasm_audit_snapshot` 位于 `audit-worker.js` 的 WASM 内，`wasm_sync_import_pack` 位于 `sync-worker.js` 的 WASM 内。迁移解析、Ente、二维码、OTP 和 Passkey 有各自的按需入口。`background2.wasm` 为 **271,274 B**，与 `preferences-worker.js` 内联模块同哈希，用于网站偏好及整包加密相关的按需操作。`vault-audit`、`vault-sync`、`vault-preferences`、`vault-importers` 和 `vault-passkeys` 链接 `vault-core`，其冻结模块上仍可观察到下面的主核辅助根。主核仍有密码生成、强度评估、显式在线 HIBP、PRF 包装和 CSV 提交等现役入口。Rust 私有实现及 `pub mod` 内部代码是否保留取决于其他可达调用。 [按操作启动 Worker](../../apps/extension/entrypoints/offscreen/main.ts) · [整包偏好加载](../../apps/extension/src/sync/pack-crypto.ts) · [现役后台调用](../../apps/extension/src/vault-controller.ts)

四个辅助导出和旧版备份导入绑定在冻结主核导出表中可见。源码搜索未找到它们的显式产品调用。当前 `.vaultpack` 的预览和提交均走 `sync:import-pack`，受目标库证明、预览戳和确认提交约束。`wasm_export_vaultpack` 仍由当前导出入口调用，`sync_codec::import_vaultpack` 仍由同步模块读取旧文件，均需保留。 [辅助绑定](../../crates/vault-core/src/lib.rs#L709) · [旧导入绑定](../../crates/vault-core/src/lib.rs#L389) · [现役备份流程](../../apps/extension/src/vault-controller.ts#L2017) · [同步导入](../../crates/vault-sync/src/remote.rs#L535)

| 从冻结模块裁剪的导出 | 冻结导出记录 B | 对应函数体 B（含长度前缀） | 对照差额 B | 消失的函数数 |
| --- | ---: | ---: | ---: | ---: |
| `wasm_detect_card_brand` | 26 | 251 | 282 | 1 |
| `wasm_infer_default_uri_rule` | 31 | 251 | 287 | 1 |
| `wasm_blake3_digest_hex` | 26 | 263 | 294 | 1 |
| `wasm_inspect_head_metadata` | 30 | 698 | 733 | 1 |
| 上面四个一并裁剪 | 113 | 1,463 | **1,596** | 4 |
| `wasm_import_vaultpack_into_vault` 和 `WasmImportVaultpackOutput` 的析构及三个访问器 | 200 | 3,772 | **4,232** | 8 |
| 以上九个一并裁剪 | 313 | 5,235 | **5,828** | 12 |
| 现役 `wasmvaultengine_staged_login_password`，仅用于量级对照 | 41 | 610 | 666 | 1 |

冻结样本有 68 个导出、536 个已定义函数。直接字节来自 WASM 导出节与代码节。对照用 Binaryen `wasm-opt` 133 对原样本运行 `--remove-unused-module-elements`，重写后为 **254,045 B**。各分支只添加指定 `--remove-exports`，再执行相同移除未用元素的优化。Node `v26.14.0` 可编译全部结果，导出差集逐项核对。差额包括不可达函数、类型与二进制重编码的变化。旧导入的五个导出涉及八个函数，适合成组测量。上述差额仅用于排定源码实验顺序，发布体积以 Wave 4 的正常源码构建为准。

## Wave 4 预查顺序与门禁

1. **先做标记逻辑的最小快照往返。** 分步补填继续调用现有窄接口。主核只承担加密快照中规则必需的编码、校验与事务操作。整包的三路合并和裁决使用 `vault-sync`，网站规则的定位与授权使用扩展。首个最小切片就记录 WASM 原始字节、较冻结基线的差额与距 256,000 B 的余量。 [Wave 4 计划](../../分期开发与验证计划.md#wave-4)
2. **需要腾出空间时，先实构四个辅助根。** 复查 Rust、扩展、脚本和生成的 JavaScript 调用，清理无消费者的绑定。随后单独构建旧导入根与输出类型的移除，收紧 KDF 到已用操作。验收旧 `.vaultpack` 打开、预览无写入、新备份恢复、错误文件密码拒绝和目标库授权，覆盖主密码导出、PIN/主密码解锁、恢复码和改密。 [旧备份脚本](../../scripts/test-legacy-vaultpack.cjs) · [数据安全脚本](../../scripts/test-data-safety.cjs)
3. **空间仍不足时再试分包。** 用具名入口和独立构建划分后台会话与 KDF/备份功能，复用同一份 Rust 加密和格式实现。分别量主核、内联 Worker、ZIP 体积和各路径实际加载的模块。保护主核的会话认证、密钥擦除与按需加载边界。 [现有构建](../../package.json) · [解锁加载](../../apps/extension/src/vault-core.ts)
4. **生产包准出。** 正常执行 `pnpm run build:wasm`，检查 `WebAssembly.validate`。打同一 ZIP 后分别记录 `crates/vault-core/pkg/vault_core_bg.wasm` 与包内 `assets/background.wasm` 的字节数和 SHA-256，二者应一致且均 `≤ 256,000 B`。按 ADR-0006 用无插桩解压包录两端冷恢复。Edge 和 Helium 同包运行标记、整包和分步补填回归，覆盖锁库和超时、保护条目、站点关闭与切换、同址重载、换表单或提交目标、标记变更、裁决前尝试填充及重复调用。另验合成定位与凭证标记在本机持久层和远端对象中无明文。 [冷恢复预算](../adr/0006-cold-wake-budgets.md) · [分步补填回归](../../scripts/test-wave-2.cjs) · [标记回归](../../scripts/test-login-marks.cjs) · [整包回归](../../scripts/test-pack-sync.cjs)

### 裁剪对照复现

在仓库根目录运行。Windows 版 Binaryen 写标准输出时会转换换行，脚本还原字节并交给 Node 验证。

```powershell
@'
from pathlib import Path
from subprocess import run

frozen = Path('test-results/wave-2/final/unpacked/assets/background.wasm').resolve()
features = ['bulk-memory', 'sign-ext', 'mutable-globals', 'nontrapping-float-to-int',
            'reference-types', 'multivalue']
helpers = ['wasm_detect_card_brand', 'wasm_infer_default_uri_rule',
           'wasm_blake3_digest_hex', 'wasm_inspect_head_metadata']
legacy = ['wasm_import_vaultpack_into_vault', '__wbg_wasmimportvaultpackoutput_free',
          'wasmimportvaultpackoutput_head_bytes', 'wasmimportvaultpackoutput_imported_count',
          'wasmimportvaultpackoutput_snap_bytes']
for label, exports in [('control', []), ('helpers', helpers), ('legacy', legacy),
                       ('both', helpers + legacy), ('staged', ['wasmvaultengine_staged_login_password'])]:
    flags = []
    for name in exports:
        flags.extend(['--remove-exports', '--pass-arg=remove-exports@' + name])
    result = run(['wasm-opt', str(frozen), *['--enable-' + x for x in features], *flags,
                  '--remove-unused-module-elements', '-o', '-'], capture_output=True, check=True)
    binary = result.stdout.replace(b'\r\n', b'\n')
    check = 'new WebAssembly.Module(require(\'node:fs\').readFileSync(0))'
    run(['node', '-e', check], input=binary, check=True)
    print(label, len(binary))
'@ | python -
```
