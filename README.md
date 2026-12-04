# Vault Extension

Vault 是一款用于 Microsoft Edge 和 Helium 的密码管理扩展。密码库加密保存在本机，用主密码解锁，不需要注册账号。

## 主要功能

- **保管凭证**：本机加密保存网站登录、支付卡、身份与地址、开发者密钥。
- **登录网站**：在登录框旁选择账号填入用户名和密码，或用通行密钥（Passkey）登录。Vault 可提示保存新账号或更新密码；仅仅打开网页不会填入密码。认不出表单时，可在「密码库 → 当前网站 → 标记登录框」点选输入框。
- **生成两步验证码**：扫描网页上的二维码，或手动添加验证器。支持 TOTP、HOTP 和 Steam Guard。
- **迁入或带走数据**：浏览器 CSV、Bitwarden、KeePass、Ente Auth 等可先预览，确认后才导入。也可按目标格式导出，例如 Bitwarden JSON 或通用 CSV；不是每种格式都能带走所有字段。
- **备份与同步**：可单独导出加密备份文件。也可连接自己的 WebDAV 网盘，在「设置 → 网盘连接」点「立即同步」。新建的远端库默认同步加密整包（Koofr 用 JSON 封装密文），已有增量库沿用原协议，不会自动迁移。

`v0.2.1` 正式版的登录框标记仅在本机使用。`v0.2.0` 和 `v0.2.1` 的正式 ZIP 已分别完成 Edge、Helium 的整包回环。真实 Koofr 建库、坚果云新版、实体 Windows Hello、真实网站表单和 Passkey 仍分别待签收。 [v0.2.1 正式版](https://github.com/IZRINO/vault-extension/releases/tag/v0.2.1) · [网盘验证记录](docs/agents/whole-pack-webdav.md) · [验收总览 #51](https://github.com/IZRINO/vault-extension/issues/51)

## 安装正式版

1. 从 [GitHub Releases](https://github.com/IZRINO/vault-extension/releases/latest) 下载附件中以 `-chrome-mv3.zip` 结尾的安装包，解压到准备长期保留的目录。不要下载 GitHub 自动生成的 `Source code`。
2. 在 Edge 打开 `edge://extensions`，或在 Helium 打开 `chrome://extensions`。开启「开发者模式」，点击「加载解压缩的扩展」，选择刚解压的目录（能直接看到 `manifest.json`）。
3. 首次打开 Vault，选择「暂不配置，创建本地密码库」；已有 `.vaultpack` 备份则选择「从本地备份恢复」。

**恢复码不是备份。** 建库时请离线保存应急恢复码。它能重设主密码，但不包含库中的条目。卸载扩展或清理浏览器数据前，请在「设置 → 备份与恢复」导出 `.vaultpack`，并保管好备份文件的密码。

从旧版升级时，请先备份，不要卸载原扩展。将新包解压到原扩展目录后，在扩展管理页点击「重新加载」。使用同一 WebDAV 密码库的设备建议一起升级。

## 从源码构建

准备 Git、Node.js（项目使用 26.x 验证）、pnpm 12.19.0、Rust（通过 `rustup` 安装）和 `wasm-pack`，然后运行：

```sh
git clone https://github.com/IZRINO/vault-extension.git
cd vault-extension
rustup target add wasm32-unknown-unknown
pnpm install --frozen-lockfile
pnpm run build
```

按上面的安装步骤加载 `apps/extension/.output/chrome-mv3`。[v0.2.1 升级说明](docs/releases/v0.2.1.md) · [整包同步与网盘验证记录](docs/agents/whole-pack-webdav.md) · [v0.1.0 工单与验收记录](docs/issue-alignment-audit-2026-11-26.md)

## 开发与反馈

构建后可用 `pnpm run dev` 启动开发模式。`pnpm run test:rust` 运行 Rust 工作区测试，`pnpm run test:extension` 运行扩展的 Vitest 测试。

Playwright 浏览器回归入口放在 `scripts/*.cjs`，相关夹具也与脚本同目录，`tests/e2e/` 目前只有 `.gitkeep`。构建后从仓库根目录按需运行 `pnpm run test:smoke`、`pnpm run test:autofill`、`pnpm run test:data-safety`、`pnpm run test:pack-sync`、`pnpm run test:wave-4`、`pnpm run test:wave-4-old-client`、`pnpm run test:passkeys` 等命令。 [完整命令列表](package.json)

极速回填在聚焦登录框时展开账号列表。选定账号后可留在浮层用本机 PIN 解锁并填入。锁库列表的本机账号摘要可在「设置 → 解锁与自动锁定」关闭并清除，回填后自动复制时间验证码也可单独关闭。仅靠自定义标记识别的字段须先在 Vault 解锁。首次使用可直接创建本地库或连接已有网盘。

Wave 4 本地候选在加密备份和 WebDAV 整包中携带登录框标记。同一库经认证同步的无冲突标记到达即生效，本机可单独停用。争议表单暂停填充，可从「当前网站 → 填充诊断」打开裁决。文件和历史恢复默认保留当前标记。

本地候选 `c0d88309df80` 已通过同包 Edge 和 Helium 回归及 ADR-0006 四组冷唤醒。实体 Hello、实际锁屏、真实网盘和多步登录按向导签收。 [候选包与双浏览器回归](docs/wave-4/delivery.md) · [人工签收向导](docs/wave-3/manual-signoff-wizard.md)

前几波的同包验证按各自构建保留。 [Wave 1 锁库续填与同步状态](docs/wave-1/delivery.md) · [Wave 2 疑难表单与诊断](docs/wave-2/delivery.md) · [Wave 3 网盘诊断](docs/wave-3/delivery.md)

[技术架构](密码管理器浏览器插件-技术架构与选型文档.md) · [开发计划](分期开发与验证计划.md) · [反馈问题](https://github.com/IZRINO/vault-extension/issues) · [MIT 许可证](LICENSE)
