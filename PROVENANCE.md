# 附件来源与可溯源声明（Provenance）

本仓库所有源码与 Release 附件均严格公开来源、构建元数据与 SHA-256 校验链，拒绝任何来源不明的二进制或静默远程执行。

## 1. 插件自身源码与 Release 附件

- **仓库**：`https://github.com/k08255-lxm/agy-powertools-mods-delete-guard`
- **发布页**：`https://github.com/k08255-lxm/agy-powertools-mods-delete-guard/releases`
- **许可证**：Apache-2.0（详见 `LICENSE`）

每个正式 Release 均包含以下透明资产：

| 附件名 | 用途 | 体积 | 校验方式 |
| :--- | :--- | :--- | :--- |
| `agy-powertools-mods-delete-guard-vX.Y.Z-source.zip` | 纯源码更新包（不含 136 MB 原生引擎，用于侧栏极速升级并复用本地已校验二进制） | `< 50 KiB` | `SHA256SUMS.txt` + GitHub Release API `digest` |
| `agy-powertools-mods-delete-guard-vX.Y.Z-win-x64.zip` | Windows x64 完整即用包（含已校验的 `native/ag-guardian-host.exe`） | `~45 MiB` | `SHA256SUMS.txt` + GitHub Release API `digest` |
| `ag-guardian-host-win-x64.zip` | 原生审查引擎压缩包（供 `install.ps1` 或二进制升级时按 `native/SOURCE.json` 校验拉取） | `~45 MiB` | `SHA256SUMS.txt` + `native/SOURCE.json` `binarySha256` |
| `SHA256SUMS.txt` | 以上全部附件与解压后 `native/ag-guardian-host.exe` 的 SHA-256 校验清单 | `< 1 KiB` | 发布时自动生成并随 Release 公开 |

## 2. 内置审查引擎 `native/ag-guardian-host.exe` 精确溯源

由于该二进制超过 Git 单文件 100 MB 限制，它**不进入 Git 提交历史**，仅作为 GitHub Release 资产分发，且在本插件内**未经任何修改原样复用**：

- **上游发布仓库**：[`CarlosZ16420/gravity-guardian`](https://github.com/CarlosZ16420/gravity-guardian)
- **上游 Release 标签**：[`v0.6.12`](https://github.com/CarlosZ16420/gravity-guardian/releases/tag/v0.6.12)
- **底层源码仓库**：[`openai/codex`](https://github.com/openai/codex)
- **上游源码 Commit**：`3d86e43b075adeba2193ec5c22ac92f55afd82e6`
- **协议版本**：`ag-guardian-v5`
- **目标平台**：`x86_64-pc-windows-msvc`
- **编译器**：`rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- **上游构建时间**：`2026-12-15T13:03:22.7222172Z`
- **精确 SHA-256**：`b51376502c3786584fd86d3c32470dd03cf00c7874dc7b931543f72cca76ef4a`
- **随包附带的原始清单与许可**：
  - `native/SOURCE.json`（完整构建选项与源码文件 SHA-256 清单）
  - `native/UPSTREAM-LICENSE`（Apache-2.0）
  - `native/UPSTREAM-NOTICE`

## 3. 一键手动核验命令（PowerShell）

核验本机安装的审查引擎是否与上游 `SOURCE.json` 完全一致：

```powershell
$p = "$HOME\.gemini\config\plugins\agy-powertools-mods-delete-guard\native"
$actual = (Get-FileHash "$p\ag-guardian-host.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
$expected = (Get-Content "$p\SOURCE.json" -Raw | ConvertFrom-Json).binarySha256.ToLowerInvariant()
Write-Host "Actual  : $actual"
Write-Host "Expected: $expected"
Write-Host "Match   : $($actual -eq $expected)"
```

你也可以直接对比 `CarlosZ16420/gravity-guardian` 官方 `v0.6.12` Release 包内的 `ag-guardian-host.exe` 哈希，结果完全一致。

### 可验证构建证明（GitHub Actions + SLSA Attestation）

从 `v1.0.3` 起，所有 Release 附件均由公开工作流 [`.github/workflows/release.yml`](.github/workflows/release.yml) 在 GitHub 托管 `windows-latest` runner 上自动构建与校验：
- 在 CI 上直接从 `CarlosZ16420/gravity-guardian` 官方 `v0.6.12` Release 拉取 `gravity-guardian-0.6.12-lite-windows-x64.zip` 与 `checksums.sha256`，校验归档哈希（`44604d36617d9b0669fad34a013e7386014d80a4df0f2c03de182ac47768eb9c`）及提取后的 `ag-guardian-host.exe` 哈希（`b51376502c3786584fd86d3c32470dd03cf00c7874dc7b931543f72cca76ef4a`）；
- 使用 `actions/attest-build-provenance@v2` 为所有附件签发官方 SLSA 构建溯源证明，任何人均可运行以下命令独立验证：

```powershell
gh attestation verify <下载的附件路径> --repo k08255-lxm/agy-powertools-mods-delete-guard
```

## 4. 侧栏更新器的透明约束

1. **平时零网络请求**：仅在用户手动点击「检查更新」时访问 `https://api.github.com/repos/k08255-lxm/agy-powertools-mods-delete-guard/releases/latest`。
2. **显式点击才下载**：绝不后台静默更新或覆盖文件。
3. **固定来源白名单**：仅允许从 `https://github.com/k08255-lxm/agy-powertools-mods-delete-guard/releases/download/<tag>/` 下载，拒绝跨仓库、HTTP、查询参数或路径穿越。
4. **双重校验**：同时校验 `SHA256SUMS.txt` 与 GitHub Release API `digest`；解压后额外核验 `plugin.json`、`native/SOURCE.json` 与 `ag-guardian-host.exe` 的 SHA-256。
5. **不执行远程脚本**：仅用防 Zip Slip 逻辑安全解压替换白名单目录，绝不运行下载包内的 `install.ps1` 或其他脚本；保留 `plugin_data/` 配置与日志，替换失败自动回滚。
