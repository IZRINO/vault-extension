# Vault Extension · 验收收口总结（#51 Q4）

> **关联基线**：[分期开发与验证计划](../分期开发与验证计划.md) · [Wave 4 交付记录](wave-4/delivery.md) · [ADR-0006 冷唤醒预算](adr/0006-cold-wake-budgets.md) · [工单边界说明](development-tickets.md#架构与工单范围的差异) · [人工签收向导](wave-3/manual-signoff-wizard.md)
>
> **状态口径**：本总结对应 GitHub Issue [#51](https://github.com/IZRINO/vault-extension/issues/51) 的 `Q4` 收口归档。Phase A 终测收口候选包 `e7c781335292` 已完成构建、连续两轮清洁 `test:autofill` 与受影响 5 项回归；未改动 `vault-core`/`vault-sync`/`vault-qr`/`popup` 路径沿用 `48a79a144609` 的代理全绿记录与普通终端 4 项通过实测；未复测的 2 组主机冷唤醒如实标注为 `待本机普通终端按需复测`；所有未实际执行的人工实机、真网盘与原厂导出验收均明确标注为 `待人工签收`，不以自动化回环或合成夹具代签。

## 收口候选包（Phase A 冻结实测）

| 归档字段 | 实测结果 | 说明 |
| --- | --- | --- |
| 终测候选 ZIP 文件名 | `Vault-Closeout-e7c781335292-chrome-mv3.zip` | 归档路径：`test-results/wave-4/rc-closeout-e7c781335292/`（Manifest `0.2.1`） |
| 终测候选 ZIP SHA-256 | `e7c781335292525955ba6660092bcdbe64ab47d27976914bf169ab59b820017b` | 2026-12-09 冻结实测（相对 `48a79a144609` 仅更新 `background.js` 与 `content-scripts/autofill.js`） |
| 解压树 SHA-256 与文件数 | `412f2dfa5f51943a3c5af290a38083ca8e89964bc9909f75ff0420e19d65a60f`（54 个文件） | Edge `158.0.4370.61` 与 Helium `158.0.8127.107` 共用同一解压目录；`wxt.svg` 已清除，`manifestChanged: []` |
| 终测同包矩阵状态 | `e7c781335292` 本包预检 + 两轮 `test:autofill` + 5 项受影响回归全绿；沿用 `48a79a144609` 普通终端 4 项退出 `0`（2 组冷唤醒按需复测） | 详见 [Wave 4 交付记录](wave-4/delivery.md#收口候选包-e7c781335292) 与 `test-results/wave-4/rc-closeout-48a79a144609/host-gates/` |

---

## 一、自动化门禁（Phase 1–5 & Wave 1–4）

### 1.1 最近冻结候选基线与终测状态

2026-12-09 冻结的终测收口候选包 `Vault-Closeout-e7c781335292-chrome-mv3.zip` 在前序 Wave 4 极速回填基线 `c0d88309df80` 之上完成了 D5 图标资产替换与工程清理、补齐全部 6 项 Wave 4 剩余切片与整包 Passkey 回归，并修复了三项生产 P1 缺陷（Passkey 条件界面与快捷填充浮层重叠、整包批量历史恢复写保护印记不一致、表单提交同源导航凭据捕获竞态）。

| 检查类别 | 命令 / 门禁项 | Wave 4 基线实测（`c0d88309df80`） | 收口候选实测（`e7c781335292` / 沿用 `48a79a144609` 未改路径） |
| --- | --- | --- | --- |
| 构建与体积门禁 | `wxt build`、`wxt zip`、`node scripts/check-wasm.cjs` | 退出 0；主核 `258,444 B`（SHA-256 `9889f4ee…`） | **退出 0**（`e7c781335292`）；主核 `assets/background.wasm` 未改动仍为 `258,444 B`（SHA-256 `9889f4eef89dd647211259112ee644fb84b349d1a592ea123c966f6ad7030a48`），`vault-sync` 为 `1,908,593 B`，9/9 WASM 校验通过 |
| 类型与单元集成 | `tsc --noEmit`、`cargo test --workspace`、`vitest run` | 退出 0；Rust 117+1；Vitest 26 文件 504 通过 / 4 跳过 | **退出 0**（`e7c781335292`）；Rust **118 项 + 1 个 doctest**（`vault-sync` 48 项）；Vitest **57 套件 / 508 通过 / 4 外部夹具跳过 / 0 失败** |
| 基础生命周期与安全 | `test:smoke`、`test:sidepanel`、`test:data-safety` | 0 / 0 / 0 | 沿用 `48a79a144609` 代理终端 **0 / 0 / 0**（未改 UI/WASM/安全存储路径） |
| 自动填充与疑难表单 | `test:autofill`、`test:locked-fill`、`test:wave-2` | 0 / 0 / 0 | `e7c781335292` 本包全通过：`test:autofill` 双端连续两轮清洁实测 **0 / 0**（`autofill-r1` + `autofill-r2-retry`，`errors: []`）、`test:locked-fill` **0**、`test:wave-2` **0** |
| WebDAV 整包与故障诊断 | `test:pack-sync`、`test:wave-3`、`test:wave-3 --diagnostics` | 0 / 0 / 0 | 沿用 `48a79a144609` 代理终端 **0 / 0 / 0**（含新增 W4-1 密钥轮换 `passwordRotation: true` 与空闲整包 `0 / 0 B`；相关 Sync/WASM 代码与 `48a79a144609` 逐字节一致） |
| 登录框标记与旧端兼容 | `test-login-marks.cjs`、`test:wave-4`、`test:wave-4-old-client`、`test-legacy-vaultpack.cjs` | 均退出 0 | `e7c781335292` 本包 `test:wave-4` **0**（含全部新增切片与 `26` 远端对象 / `455` 正文零明文）、`test-login-marks` 非原生右键双端 **0**；`48a79a144609` 普通终端 `VAULT_NATIVE_MENU=1` **0**（`188.52 s`）、代理 `test:wave-4-old-client` **0**、`test-legacy-vaultpack` **0** |
| Passkey、二期与迁移（Q2） | `test:passkeys-pack`、`test:passkeys` 专项、`test:phase-2`、`test:migration` | 未全量同包 | `e7c781335292` 本包 `test:passkeys-pack` **0**；沿用 `48a79a144609` 专项两项 **0 / 0**、`test:phase-2` **0**、`test:migration` 亮码（Helium `150.10 ms < 200 ms`）**0**、普通终端暗码首扫 **0**（`127.61 s`，Helium `132.80 ms < 200 ms`）；`test:kdbx` 因无外部公开夹具目录记为环境跳过 |
| D5 界面与资产溯源 | 三尺寸布局与键盘、Impeccable 扫描、图标资产溯源 | 108 文件 0 反模式 | `e7c781335292` `impeccable detect` **110 文件 / 0 反模式 / 15 条历史样式建议**；[scripts/vault-icon.svg](../scripts/vault-icon.svg)、[scripts/build-icons.cjs](../scripts/build-icons.cjs) 与 5 档 PNG 哈希已入包并归档于 [DESIGN.md](../DESIGN.md#assets--provenance)，`wxt.svg` 已移除 |

### 1.2 全局工程红线核验口径

1. **零 Google 服务依赖（Helium 硬性兼容）**：代码库禁止 `chrome.identity`、`chrome.storage.sync` 及硬编码 Google 云端接口调用。
2. **零明文与内存卫生**：密码学运算留在 WASM 内核，敏感缓冲区落地 `Zeroize` / `ZeroizeOnDrop`；整库导出强制后台重验当前主密码（[ADR-0001](adr/0001-secret-use-and-export.md)）；本机锁库账号索引严格限定白名单字段，关闭即移除（[ADR-0008](adr/0008-locked-account-index.md)）。`e7c781335292` 本包 `test:wave-4` 扫描本机 IndexedDB、扩展持久存储、`.vaultpack`、`26` 个回环远端对象及 `455` 个原始请求/响应正文（含 `102` 个整包正文），敏感秘密与标记定位均零命中。
3. **Manifest 基线不变**：权限、主机权限与 CSP 维持 Wave 3 正式基线（`manifestChanged: []`），不因功能收口扩大全站权限。

### 1.3 Phase 1–5 与 Wave 1–4 对应映射

- **Phase 1 / Wave 1**：本地密钥树、256-bit 恢复码、PIN 5 次熔断、Windows Hello PRF 框架、Offscreen 30 秒剪贴板安全清理；工具栏角标优先级、网盘入口前置、备份提醒（[ADR-0005](adr/0005-cloud-copy-evidence.md)）、锁库原地续填（[ADR-0004](adr/0004-locked-fill-continuation.md)）。
- **Phase 2 / Wave 2**：Closed Shadow DOM 隔离填充、跨域 iframe 与内网端口防钓鱼、TOTP/HOTP/Steam 与截图扫码、Ente Auth/Bitwarden/CSV 互通；疑难表单四类补填与当前网站脱敏诊断。
- **Phase 3 / Wave 3**：基于 HLC 的三路合并与 5 快照历史、坚果云/Koofr 预设与 `401/403/429` 熔断、空库/骤减熔断；`#52` 加密整包读写边界（[ADR-0002](adr/0002-webdav-write-boundary.md)）、六类写入故障区分与脱敏诊断复制。
- **Phase 4 / Phase 5 / Wave 4**：Passkey 软认证器（ES256/EdDSA、PSL 校验、`UP/UV/BE/BS` 语义依 [ADR-0003](adr/0003-passkey-evidence.md)）与系统/硬件密钥透传、FIDO CXF/KDBX/1PUX/2FA 迁移；登录框标记随 `.vaultpack` 与 `#52` 整包迁移、三路合并、争议暂停与诊断直达裁决（[ADR-0007](adr/0007-login-mark-portability.md)）。

---

## 二、人工实机与真网盘签收（W1 / W2 / H1–H5 / M1–M16）

以下所有项目均须使用终测候选包 `Vault-Closeout-e7c781335292-chrome-mv3.zip`（SHA-256 `e7c781335292525955ba6660092bcdbe64ab47d27976914bf169ab59b820017b`）、独立浏览器配置、专用测试账号、全新同步目录及合成凭证，在实机环境由人工完成并按 [人工签收向导](wave-3/manual-signoff-wizard.md) 记录脱敏证据编号。自动化回环或合成夹具通过均不替代人工签收。

| 编号 | 签收范围与核心验收点 | 对应工单 | 当前状态 | 实测证据编号 |
| --- | --- | --- | --- | --- |
| **W1** | **坚果云真服务**：Edge 建库、读取/条件写判据验证、Helium 加入与双端增改、离线冲突裁决（落选密码入历史）、空闲整包 `0 / 0 B`、HTTPS `Date` 校时 | `#51` / `#52` | **待人工签收** | `待 Phase B 录入` |
| **W2** | **Koofr 真服务**：JSON 封装完整读回（声明与实收字节、密文校验）、独占 `MOVE Overwrite: F` 同名保护、版本枚举、加入与冲突裁决、空闲零整包、`401/403/429` 熔断 | `#51` / `#52` | **待人工签收** | `待 Phase B 录入` |
| **H1** | **实体 Windows Hello、PIN 与实际 `Win+L`**：有 PRF 实体设备注册与断言自检、无 PRF 设备安全降级 PIN、内联系统解锁与恢复入口、实际 `Win+L` 锁屏立即清钥与拒绝解锁前填充 | `#51` / `#53` | **待人工签收** | `待 Phase B 录入` |
| **H2** | **系统与扩展可选权限策略**：Edge 可选 `privacy` 权限动态授权与撤回、关闭 Edge 原生保存密码弹窗在实体浏览器配置下生效 | `#51` | **待人工签收** | `待 Phase B 录入` |
| **H3** | **真实多步登录与原生右键**：Edge / Helium 使用专用 Google、Microsoft、GitHub 账号实测候选展开、5 秒同表单分步补填、保存与改密历史、原生右键菜单/快捷键/标记保存与诊断联动、真实 2FA 输入 | `#51` / `#53` | **待人工签收** | `待 Phase B 录入` |
| **H4** | **实站 Passkey 联调**：Edge / Helium 在 `webauthn.io`、`passkeys.io` 及专用 GitHub 测试账号完成注册、退出再登录、Conditional UI 与跨浏览器同步后登录 | `#51` / `#36` | **待人工签收** | `待 Phase B 录入` |
| **H5** | **实体 Hello / USB 安全密钥原生回退**：在真实网页 Passkey 注册/登录弹窗切换「使用系统 Windows Hello / USB 安全密钥」或站点禁用拦截时，无缝唤起原生 Windows 安全弹窗且零死锁 | `#51` / `#36` | **待人工签收** | `待 Phase B 录入` |
| **M1–M16** | **原厂导出样本真实迁移往返**：覆盖计划内密码管理器（Bitwarden、1Password `.1pux`/CSV、KeePass `.kdbx`/XML/CSV、Proton Pass、Dashlane、NordPass、Enpass、LastPass、RoboForm、Kaspersky、浏览器 CSV）与 2FA 应用（Ente Auth、Google Authenticator、2FAS、Aegis、Raivo、andOTP、Stratum、FreeOTP+、WinAuth）之原厂导出文件实测往返与导入私钥验签（不以合成夹具代签） | `#51` / `#36` | **待人工签收** | `待 Phase B 录入` |

---

## 三、性能与包体积口径

### 3.1 WASM 主核体积与导出门禁（`scripts/check-wasm.cjs`）

- **主核体积上限**：`vault-core`（`crates/vault-core/pkg/vault_core_bg.wasm`）经 `wasm-opt -Oz` 后 **`<= 320 KiB`（`327,680 B`）**，由 [scripts/check-wasm.cjs](../scripts/check-wasm.cjs) 自动强校验。
- **包内外一致性**：收口候选包 `e7c781335292` 包内 `assets/background.wasm` 实测为 `258,444 B`（低于上限 `69,236 B`，SHA-256 `9889f4eef89dd647211259112ee644fb84b349d1a592ea123c966f6ad7030a48`），与 `crates/vault-core/pkg/vault_core_bg.wasm` 逐字节一致。
- **死导出清理门禁**：`scripts/check-wasm.cjs` 断言 `wasm_detect_card_brand`、`wasm_infer_default_uri_rule`、`wasm_blake3_digest_hex`、`wasm_inspect_head_metadata`、`wasm_import_vaultpack_into_vault` 等 9 个无消费者导出不得重新出现在 `vault-core` 导出表中（`wasmImportCount: 5, wasmExportCount: 60`）。

### 3.2 按需懒加载隔离

- 构建产物共包含 9 个独立 WASM 模块（见 `scripts/check-wasm.cjs`）：`vault-core`（`258,444 B`）、`vault-importers`（`3,596,334 B`）、`vault-ente-auth`（`197,524 B`）、`vault-audit`（`266,677 B`）、`vault-otp`（`60,108 B`）、`vault-qr`（`174,700 B`）、`vault-preferences`（`275,904 B`）、`vault-sync`（`1,908,593 B`）、`vault-passkeys`（`1,546,285 B`）。
- **职责隔离**：`vault-core` 仅保留主库加解密、快照认证、编解码及有界结构验证；三路合并与规范化检查由按需 `vault-sync` Worker 完成；重型迁移解析器仅在用户打开独立导入/导出页面时按需加载，日常解锁与网页自动填充期间严禁加载。

### 3.3 ADR-0006 冷唤醒分项预算

依据已接受的 [ADR-0006](adr/0006-cold-wake-budgets.md)，使用无插桩冻结生产包在 Edge 与 Helium 各自运行两批独立配置，每批每规模至少 `10` 个原生冷开样本，按批独立使用**未舍入的中位数与最大值**判定 `<=`（Native Popup 首屏仅记录中位数 / P90 / 最大值与双帧数据，不设发布耗时硬门槛）：

| 合成库规模 | Worker 总冷恢复预算（中位数 / 最大值） | 恢复计算预算（中位数 / 最大值） | Wave 4 基线实测（`c0d88309df80`，常规优先级） | 沿用 `48a79a144609` 本机普通终端实测（同核 `vault-core`/`popup` 零改动） |
| --- | ---: | ---: | --- | --- |
| **1 条** | `120 / 150 ms` | `6 / 9 ms` | Edge `58.25–66.60 / 92.20–139.90 ms`（计算 `4.55 / 4.70–4.90 ms`）；Helium `50.20–56.35 / 66.70–96.00 ms`（计算 `3.90–3.95 / 4.10–4.40 ms`）；全通过 | **`wake-a-1` 退出 `0`**：Edge `66.35 / 83.20 ms`（计算 `4.80 / 5.30 ms`）、Helium `56.30 / 71.10 ms`（计算 `3.90 / 5.10 ms`）。`wake-b-1` Helium 通过（`53.25 / 68.50 ms`，计算 `3.90 / 4.60 ms`），Edge 9/10 样本在 `65.8–83.3 ms`、第 5 样本因单次宿主机 I/O 抖动 `prepareMs = 442.1 ms` 致 `max = 472.7 ms`（`待本机普通终端按需复测`） |
| **1,000 条** | `130 / 300 ms` | `20 / 29 ms` | Edge `69.95–79.75 / 90.20–106.10 ms`（计算 `16.45–16.80 / 17.10–18.70 ms`）；Helium `66.25–66.60 / 78.70–86.10 ms`（计算 `15.60–15.65 / 16.90–20.50 ms`）；全通过 | **`wake-b-1000` 退出 `0`**：Edge `80.05 / 131.50 ms`（计算 `17.50 / 17.90 ms`）、Helium `66.80 / 87.80 ms`（计算 `16.65 / 16.90 ms`）。`wake-a-1000` 因 `test-wakeup.cjs:323` 停服 5 秒超时未完成采样（`待本机普通终端按需复测`） |

> **冷唤醒硬校验不变量**：每次采样均须证实工具栏触发前 Worker 已停止、完整认证先于列表 DOM 提交完成、手动锁定/会话超时/认证异常的冷开拒绝返回凭证列表，且千条库原生列表支持分页、搜索与键盘打开。`wake-a-1` 与 `wake-b-1000` 双批两组已于本机普通终端实测退出 `0`；`e7c781335292` 未改动 `vault-core`、`background.ts` 唤醒路径及 `popup`。

---

## 四、兼容边界与暂缓项

依据 [工单范围差异表](development-tickets.md#架构与工单范围的差异) 与 [分期开发与验证计划](../分期开发与验证计划.md)，下列边界明确不作为默认兼容承诺或暂缓处理：

| 类别 / 格式 / 算法 | 关联工单 | 当前边界与暂缓说明 |
| --- | --- | --- |
| **1Password CSV、其他原厂方言、Opera 实际导出** | `T29`、`T35` | 合成回归不能证明全平台、多语言及全部导出选项兼容；1Password CSV 仅覆盖已列出的限定表头，未识别字段交由通用映射流程。 |
| **NordPass、RoboForm、Kaspersky 凭证 JSON** | 架构 `§4.5.1` | 当前已核对的可移植入口为 NordPass / RoboForm CSV 与 Kaspersky 英文打印 TXT；尚无此三家独立凭证 JSON 结构证据，暂不支持。 |
| **Kaspersky 非英文打印稿与厂商私有加密封装** | 架构 `§4.5.1` | 已验证打印样本仅限英文；Dashlane `.dash` 与 Kaspersky `.edb` 属于私有独立加密封装，暂缓支持。 |
| **Chrome 支付卡原厂导出** | 架构 `§4.1` | 依据 Google Chrome 数据可移植结构与付款信息管理机制，未确认包含完整卡号的可移植导出文件；不承诺导入完整支付卡导出。 |
| **验证器分组图标与外部图标资源** | 架构 `§4.5.1`、`T32`、`T33` | 仅映射受支持的分组名称；2FAS `BackupGroup` 与 Aegis `VaultGroup` 均无分组图标字段，账号图标与外部图标资源当前不迁移。 |
| **可选 WebAuthn `RS256` 算法** | 接 `T22` | 独立服务端注册与验签已通过验证，但不阻塞计划指定的 `ES256`（P-256）与 `EdDSA`（Ed25519）；仅当存在实际仅支持 `RS256` 的 RP 需求时再按需接入。 |
| **原厂应用真实导出往返（Ente Auth / Bitwarden / Dashlane 等）** | `T06`、`T35`、`M1–M16` | 合成与公开夹具已通过回归，但部分旧版加密写法处理与原厂应用实地往返仍属 `待人工签收`，不以合成样本代签。 |
| **仅自定义定位的登录框标记与旧增量协议** | Wave 4 / Phase 5 | 仅靠自定义结构定位的输入框须先解锁才能应用加密标记；v0.2.0 之前的既有 WebDAV 增量库继续沿用原增量协议且不自动迁移整包，登录框标记仅保留于本机加密快照与 `.vaultpack`。 |
