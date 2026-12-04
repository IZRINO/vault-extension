# Wave 4 统一候选包 · 人工签收向导

先核对 Wave 4 统一候选包，再走 W1 坚果云、W2 Koofr、H1 实体解锁和 H3 真实多步登录。浏览器打开、网盘和站点登录、Windows Hello 和锁屏均由测试者操作。全程使用独立浏览器配置、专用测试账号和合成凭证。每个服务和每个 ZIP 各用自己的全新同步目录。保留自己正在使用的扩展、密码库和网盘文件。

每轮记日期、包版本、ZIP 完整 SHA-256、Edge 与 Helium 版本、各步骤结果和脱敏证据编号。浏览器版本可查 `edge://version` 或 `chrome://version` 页的版本字段。证据使用 `E001` 这样的编号。ZIP 路径、同步目录、账号和密码只在对应的本机工具或页面使用。证据只保留公开服务类别、固定状态、必要数值和脱敏引用。提交工单前人工复核，排除私密地址、账号、密码、PIN、恢复码、动态码、认证头、Cookie、原始 ETag、请求编号、响应正文、HAR 和明文导出。

PowerShell 5.1 可按阶段记录。默认依次显示候选包、W1、W2、H1、H3。正式旧包的对照可单独选 `-Stage Release`。`1` 为通过，`2` 为未通过，`3` 为跳过，回车为待测。结果写入 `test-results/manual-signoff/` 下的新 Markdown。按 `Ctrl+C` 中止后可保留现有记录，再用 `-Stage` 补测。证据编号可留空，技术详情和下文的细项表可另存。测试者复核脱敏后自行回填工单。

```powershell
.\scripts\manual-signoff-wizard.ps1 -Preview
.\scripts\manual-signoff-wizard.ps1
.\scripts\manual-signoff-wizard.ps1 -Stage W1
.\scripts\manual-signoff-wizard.ps1 -Stage Release
```

## Candidate - Wave 4 统一候选包

1. 极速回填候选为 `Vault-Fast-Fill-c0d88309df80-chrome-mv3.zip`，Manifest `0.2.1`。用 `Get-FileHash -LiteralPath (Read-Host 'Wave 4 ZIP path') -Algorithm SHA256` 核对完整摘要 `c0d88309df800412ae78b1455fd13f5f50d26776b70058821ef3454d8c113a50`。两端使用同一解压树，在独立测试配置的扩展管理页打开开发者模式，选「加载解压缩的扩展」，选择直接包含 `manifest.json` 的目录。 [候选包与解压树摘要](../wave-4/delivery.md#候选包)
2. 现有包在 Edge `158.0.4370.45` 和 Helium `158.0.8127.88` 上完成同包回归，13 项最终退出 0，ADR-0006 两批四组退出 0。核对本次使用的包，引用原报告。换机复验时，将 `VAULT_EXTENSION_PATH` 指向候选解压目录，`VAULT_TEST_OUTPUT` 指向本轮证据目录。桌面解锁后串行验证原地 PIN、密码只填一次、默认保留历史标记、同库同步无冲突直接生效、本机停用和诊断直达裁决。 [同包回归与报告](../wave-4/delivery.md#回归与准出)
3. 如需查旧端停写与升级保全，另用 `pnpm run test:wave-4-old-client` 的正式旧包报告。Wave 3 候选和 v0.2.1 正式版原有对照保存在独立章节。 [Wave 3 交付](delivery.md#回归与准出)

| 编号 | 操作 | 预期证据 |
| --- | --- | --- |
| Candidate-zip | 核对 Wave 4 ZIP | ZIP 完整 SHA-256、解压树摘要与版本 |
| Candidate-edge | Edge 用同一候选包回环 | 浏览器版本、报告编号及同步、标记、裁决结果 |
| Candidate-helium | Helium 用同一候选包回环 | 独立配置、同一解压树，报告编号及对应结果 |

## Release - v0.2.1 正式包

本节为旧版对照。v0.2.0 和 v0.2.1 的正式包已有各自的双浏览器整包回环。日常签收可直接选 Wave 4 统一候选包。 [v0.2.0 证据](../releases/v0.2.0.md) · [v0.2.1 证据](delivery.md#回归与准出)

1. 下载正式附件 `Vault-0.2.1-chrome-mv3.zip`，用 `Get-FileHash -LiteralPath '.\Vault-0.2.1-chrome-mv3.zip' -Algorithm SHA256` 核对 `8290651e647bc8b5bb4d009a6c5e65b60b116dfd147509aac7799af3a9e3932a`。不同则停止并核对下载来源。解压到独立目录。 [正式发布页](https://github.com/IZRINO/vault-extension/releases/tag/v0.2.1) · [安装 ZIP](https://github.com/IZRINO/vault-extension/releases/download/v0.2.1/Vault-0.2.1-chrome-mv3.zip) · [SHA256SUMS.txt](https://github.com/IZRINO/vault-extension/releases/download/v0.2.1/SHA256SUMS.txt)
2. 查[正式包通用回环结果](delivery.md#回归与准出)。需独立复验时，在当前仓库从 PowerShell 创建 `v0.2.1` 分离工作树。标签夹具在正式包读回之后才找探针；该版本是在上传前验证。先应用从 `ab09416` 移植的[单一断言修正](v0.2.1-proof-order.patch)，仍要求三目录验证和完整读回先于根记录发布。安装标签版本的依赖，再把 `VAULT_EXTENSION_PATH` 指向上一步解压后含 `manifest.json` 的目录。将示例路径换成本机实际位置。Windows 保持解锁，原生窗口脚本串行运行。完整报告写在该工作树的 `test-results/pack-sync-loopback.json`。

   ```powershell
   $proofOrderPatch = (Resolve-Path -LiteralPath 'docs\wave-3\v0.2.1-proof-order.patch').Path
   git worktree add --detach ..\vault-extension-v0.2.1 v0.2.1
   if ($LASTEXITCODE -ne 0) { throw "Could not create the release checkout ($LASTEXITCODE)" }
   $previousExtensionPath = $env:VAULT_EXTENSION_PATH
   Push-Location ..\vault-extension-v0.2.1
   try {
     git apply --check $proofOrderPatch
     if ($LASTEXITCODE -ne 0) { throw "Release fixture patch check failed ($LASTEXITCODE)" }
     git apply $proofOrderPatch
     if ($LASTEXITCODE -ne 0) { throw "Release fixture patch failed ($LASTEXITCODE)" }
     pnpm install --frozen-lockfile
     if ($LASTEXITCODE -ne 0) { throw "pnpm install failed ($LASTEXITCODE)" }
     $env:VAULT_EXTENSION_PATH = (Resolve-Path -LiteralPath 'C:\path\to\extracted-v0.2.1').Path
     pnpm run test:pack-sync
     if ($LASTEXITCODE -ne 0) { throw "Official ZIP loopback failed ($LASTEXITCODE)" }
   } finally {
     $env:VAULT_EXTENSION_PATH = $previousExtensionPath
     Pop-Location
   }
   ```

   比对报告中的 Edge 与 Helium 版本、实际解压树摘要，以及建库、加入、独立发布和合并、发布回执丢失后幂等恢复。记录空闲时版本元数据与整包的上下行字节数。仅需人工复查安装时，在 Edge 的 `edge://extensions`、Helium 的 `chrome://extensions` 开启开发者模式，选择「加载解压缩的扩展」，选含 `manifest.json` 的目录。 [v0.2.1 安装说明](../releases/v0.2.1.md)

| 编号 | 操作 | 预期证据 |
| --- | --- | --- |
| Release-zip | 核对正式 ZIP | 完整 SHA-256 与发布附件一致，Manifest 版本为 0.2.1 |
| Release-edge | Edge 正式包整包回环 | 版本、日志或报告编号，构建、回执恢复、并发和空闲通过 |
| Release-helium | Helium 正式包整包回环 | 同一解压树的独立配置结果及空闲字节 |

## W1 - 坚果云真服务

以下步骤也用于 W2。用前面核对过的 Wave 4 候选，两端加载同一份。为本轮使用全新的专用同步目录，记匿名编号即可。复验正式对照包时另开一套配置、目录和记录。应用专用密码只在 Vault 的网盘连接设置输入。 [写入边界](../adr/0002-webdav-write-boundary.md) · [验收工单 #52](https://github.com/IZRINO/vault-extension/issues/52)

1. 用 Edge 的首次引导「连接网盘」，或在已有合成库的「设置 → 网盘连接」选坚果云。填专用账号、应用专用密码与新同步目录名，点击「测试连接」（已创建本机库时为「测试并保存连接」）。目标目录为空或尚不存在均可进入建库。若发现现有库、不完整目录或账号错误，记下状态并停止写入。
2. 点击「验证写入并在网盘建库」，在 Vault 界面输入这轮合成库的主密码。记录完整加密包读回、标签强弱、同名写入保护、版本是否可独立枚举、最终 `pack-root.txt` 是否发布。候选包有「技术详情 → 复制脱敏诊断」时，先看最后一个成功步骤和首个未通过步骤。若已有专用库，只在其身份核验后使用「验证写入能力 → 验证并启用网盘写入」。写入受阻时，记下原文可确认的只读或暂停及失败环节，保留本机编辑和网盘文件。只读恢复仅在已有有效专用库时验证。出现 401 检查应用密码，403 核对授权目录，429 等限流结束后再测。
3. 开全新 Helium 配置，用同一 ZIP 和这一个测试目录测试连接。选择「验证已有网盘库」，用目标库的主密码或应急恢复码点「恢复到本机」。核对合成条目。若出现网站规则预览，按测试目的选择采用或跳过并确认结果。先核对该端显示只读，再验证写入。两端各传一项合成增改，点「立即同步」并核对对端变化与已同步状态。
4. 两端从同一已同步版本开始。等待当前同步结束，两端都离线后再编辑。分别修改同一合成登录条目的密码，另各改一项不同的内容，让测试库在各自本机先保存。恢复网络后同步，核对无关编辑合并、密码的两版进入待裁决。明确选择一版后两端再次同步，核对结果一致、落选合成密码留在该条目的「密码历史」。只记录历史是否存在。
5. 在两端无本地改动且远端基准不变时，分别点一次「立即同步」，或观察一次前台自动检查。空闲时整包必须 `0 / 0 B`。从可用的脱敏服务统计取证，或在扩展管理页检查测试实例的 Service Worker，打开开发者工具「网络」，清空记录后观察这一次同步。分别抄下版本元数据、整包、探针的请求及响应正文大小。证据缺失时标「未取得」。记录有效 HTTPS `Date` 样本是否显示时间偏差和「补偿时间验证码偏差」的状态，或说明没有可用样本。中断发布、回执丢失、限流和模拟异常响应使用同包回环取证。

| 编号 | 操作 | 预期证据 |
| --- | --- | --- |
| W1-connect | Edge 测试坚果云连接 | 目标目录状态及第一个失败环节 |
| W1-write | 核对坚果云写入判据 | 完整读回、条件/独占写入、原目标保持、版本枚举 |
| W1-create | Edge 确认建库 | 根记录发布及本机可见状态，或写明停止步骤 |
| W1-join | Helium 加入并双端增改 | 条目可用，只读到可写状态，以及双向送达 |
| W1-conflict | 并发修改和裁决 | 双端一致，落选密码存在于历史 |
| W1-idle | 测空闲实际字节 | 两端分别记版本元数据上下行、整包上下行 |
| W1-clock | 核对校时与只读状态 | HTTPS `Date` 状态及时间补偿结果，或无可用样本 |

## W2 - Koofr 真服务

用与坚果云独立的 Koofr 专用账号、应用专用密码和全新专用同步目录，Edge 建库、Helium 加入。在「服务商」选择 Koofr，其余按 W1 的操作顺序走。记录 Koofr 的 JSON 封装是否完整读回（声明和实收字节、密文校验）、采用的写入方法、同名目标是否受到保护，以及版本枚举和根记录发布状态。若使用独占移动，成功判据包括 `MOVE` 带 `Overwrite: F` 时拒绝替换已有目标（通常为 412）且原目标保持完整。依次记录加入、双端新增和并发裁决、空闲零整包、HTTPS 校时，以及有无只读或熔断。 [Koofr 证据与测试边界](../agents/whole-pack-webdav.md) · [#51 W1/W2](https://github.com/IZRINO/vault-extension/issues/51)

| 编号 | 操作 | 预期证据 |
| --- | --- | --- |
| W2-connect | Edge 测试 Koofr 连接 | 目录及连接状态 |
| W2-readback | 核对 JSON 整包完整读回 | 声明/实收字节，密文校验和标签形态 |
| W2-write | 核对 Koofr 写入判据 | 实际写法、同名保护、原目标保持、版本枚举 |
| W2-create | Edge 确认建库 | 根记录发布及状态，或写明停止步骤 |
| W2-join | Helium 加入并双端增改 | 条目可用，只读到可写状态以及双向送达 |
| W2-conflict | 并发修改和裁决 | 双端一致，落选密码存在于历史 |
| W2-idle | 测空闲实际字节 | 两端分别记版本元数据上下行、整包上下行 |
| W2-clock | 核对校时与熔断 | `Date`、补偿状态与实际只读/暂停、失败阶段 |

**W1/W2 证据页**可按下表逐项保存。用「跳过」标记前置失败后的未执行项，停止点对应真实步骤。技术详情只保留服务类别、协议、步骤、HTTP 方法及状态、固定错误分类、标签强弱、声明/实收字节、时间戳。若页面没有展示写法或细分类，就记未知。

| 证据编号 | 服务 / 步骤 | 包 SHA-256 / 浏览器版本 | 结果 / 失败步骤 / 固定状态 | 版本元数据上/下 B | 整包上/下 B |
| --- | --- | --- | --- | --- | --- |
| E001 | `nutstore` 或 `koofr` / 步骤名 | 本轮值 | 通过、未通过或跳过 | 未取得 | 未取得 |

## H1 - Windows Hello、PIN 与实际锁屏

在 Edge、Helium 分别使用该候选包和全新合成本机库。按设备记录 Windows 版本、浏览器版本与 PRF 分支。确认锁屏前本机工作已保存。 [H1 原清单](https://github.com/IZRINO/vault-extension/issues/51) · [锁库规则](../adr/0004-locked-fill-continuation.md)

1. **有 PRF 的实体设备。** 打开「设置 → 解锁与自动锁定 → 设置系统解锁」。在受信 Vault 界面完成验证和实体 Hello 的注册、断言自检，再手动锁库。分别在 Vault 和测试网页选中账号后的内联表单点击「使用系统解锁」，记录原生提示及本次是否解锁并填对账号。内联认证不可用时记录来源及 PIN 回退结果。
2. **无 PRF 的实体设备。** 同一路径尝试设置，记录自检及「未设置」状态。设置测试 PIN 并锁库，核对 Popup、侧栏与内联解锁默认聚焦 PIN。实体分支不可用时记录设备条件。
3. **内联系统解锁与恢复入口。** 用实际测试 HTTPS 页验证内联 PRF。涉及跨源嵌入时记录上层是否允许 WebAuthn 委派。回环与普通 HTTP 分开记录。点内联的恢复码入口，核对 Vault 在新标签打开恢复表单。取消后核对原网页仍未填入。
4. **实际 `Win+L`。** 在测试配置选「仅关闭浏览器时锁定」，打开合成列表并保持浏览器进程在运行。按 `Win+L`，确认 Windows 实际锁屏再解锁。回到原浏览器，Vault 必须显示锁定，条目不可用。尝试主动填充时应等待再次解锁，解锁后原授权才可续填。记录 OS 锁屏以及回桌面时的扩展状态，按原值恢复测试配置的自动锁定设置。

| 编号 | 操作 | 预期证据 |
| --- | --- | --- |
| H1-edge-prf | Edge 实体 Hello 有 PRF | 注册、断言自检、锁后解锁 |
| H1-helium-prf | Helium 实体 Hello 有 PRF | 注册、断言自检、锁后解锁 |
| H1-edge-no-prf | Edge 实体 Hello 无 PRF 与 PIN | 拒绝不安全包装、可回退 PIN |
| H1-helium-no-prf | Helium 实体 Hello 无 PRF 与 PIN | 拒绝不安全包装、可回退 PIN |
| H1-edge-inline | Edge 内联系统解锁与恢复入口 | 记录原生提示和填充结果或 PIN 回退，恢复新标签可用 |
| H1-helium-inline | Helium 内联系统解锁与恢复入口 | 记录原生提示和填充结果或 PIN 回退，恢复新标签可用 |
| H1-edge-lock | Edge 实际 Win+L | 返回桌面后仍锁定，候选摘要无密码，解锁前无填入 |
| H1-helium-lock | Helium 实际 Win+L | 返回桌面后仍锁定，候选摘要无密码，解锁前无填入 |

## H3 - 真实多步登录与原生右键

在 Edge、Helium 分别用专用 Google、Microsoft、GitHub 账号执行适用流程。保留同一候选的版本和 SHA-256。每站为保护测试账号只按其服务规则操作，遇到安全验证由测试者在网页上完成。浏览器使用仅供测试的库与配置。 [H3 原清单](https://github.com/IZRINO/vault-extension/issues/51) · [分步、安全和诊断规格](../wave-2/spec.md)

1. **账号选择。** 在登录页聚焦账号输入框，确认直接展开候选列表。选测试账号前字段保持原样。锁库时选账号后在浮层用 PIN 解锁，核对只填入所选项。遇跨源提示先取消一次核对字段，再按站点用途决定是否确认。
2. **分步。** 在账号列表点选，核对立即写入账号，再由测试者点击网站的下一步。若同源原表单在 5 秒内出现唯一合规空密码框，核对只补填一次。跨文档、新表单或另一来源的密码步骤聚焦后重新选账号。每步由测试者提交。记录实际流程和不适用的分支。
3. **保存、更新与历史。** 在站点上手动完成一次登录，按提示保存到测试库。随后按站点正式改密流程更新，明确选中原条目；核对登录可用、其他字段保留和密码历史出现一条。受保护条目要求再次验证，取消时检查网页无填充。
4. **浏览器原生入口。** 在真实输入框上右键，选择「使用 Vault 填充」。在扩展管理页的「键盘快捷键」查看 `填充当前登录框` 的绑定并实测。用原生「标记此登录框」进入顶层点选，先确认可取消，再在专用测试配置对适用表单点选并「保存标记」。刷新网页后检查标记仍在，主动触发填充并核对目标。若有适用的内嵌页，确认收到打开「填充诊断」的提示，检查页面未进入点选。核对「当前网站 → 填充诊断」的理由与对应动作，诊断期间输入框保持原样。遇到待裁决的标记时，核对「前往裁决」打开对应条目，返回后可重新检查。
5. **动态码。** 测试账号已有可用的动态码时，检查实际两步验证码输入（包括适用的分格与换码），确认只在新的显式操作后填入当前码。不记录验证码或种子。不适用时在该站的分项记录写明。

| 编号 | 操作 | 预期证据 |
| --- | --- | --- |
| H3-edge-google | Edge / Google 实站 | 逐项记录 1–5 的结果或不适用原因 |
| H3-helium-google | Helium / Google 实站 | 逐项记录 1–5 的结果或不适用原因 |
| H3-edge-microsoft | Edge / Microsoft 实站 | 逐项记录 1–5 的结果或不适用原因 |
| H3-helium-microsoft | Helium / Microsoft 实站 | 逐项记录 1–5 的结果或不适用原因 |
| H3-edge-github | Edge / GitHub 实站 | 逐项记录 1–5 的结果或不适用原因 |
| H3-helium-github | Helium / GitHub 实站 | 逐项记录 1–5 的结果或不适用原因 |

## 回填与勾选

- 将正式包回环、候选回环和真实服务结果按完整 SHA-256 各自记录。回填 #52 对应发布与加入、检查与收发、合并与历史、整包内容及发布门槛。保留只有可确认测试证据支持的勾选。 [#52](https://github.com/IZRINO/vault-extension/issues/52)
- #51 的 W1/W2 按真实服务逐一签收，写入失败时记录只读或暂停证据并保留未通过的写入项。Q3 关联同包回环、安全检查与协议适用项，旧增量 WAL、压实和体积仍引用其对应构建和报告。H1 按各设备分支与实际锁屏勾选。H3 附 Edge、Helium 各适用站点的分项结果；未测或未通过的硬件、站点或浏览器保留待签。 [#51](https://github.com/IZRINO/vault-extension/issues/51)
- #53 可追加同一候选的实际锁定、续填、原生标记、账号列表和「填充诊断」结果。关联工单时沿用同一个脱敏证据编号。 [#53](https://github.com/IZRINO/vault-extension/issues/53)
