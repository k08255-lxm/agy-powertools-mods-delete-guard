# Delete Guard (Powertools Mod)

[中文说明](#中文说明) | [English](#english)

---

## 中文说明

`agy-powertools-mods-delete-guard` 是一个遵循 [Agy Powertools Companion Plugins](https://github.com/WhiteBr1ck/agy-powertools/blob/main/docs/COMPANION_PLUGINS.md) 规范的社区伴生插件，专为 **Antigravity 2.0 Turbo 模式** 下的命令防误删设计。

### 核心特性

1. **非删除命令零延迟直通，不覆盖原生 `ask` / `deny`**：
   - `PreToolUse` 钩子仅匹配命令执行类工具（`run_command`、`mcp_agy-fast_fast_run_checks`、`mcp_agy-fast_fast_apply_edits`），读写文件与检索工具完全不触发。
   - 非删除命令在 `<15ms` 内直接返回普通 `{"decision":"allow"}`；**绝不输出 `permissionOverrides` 或 `auto_approve`**，完整保留 Antigravity 原生 `ask` / `deny` 规则。
2. **Layer 1 — 高危递归删除硬熔断（默认开启，可独立开关）**：
   - 本地零 Token 词法检测（1:1 移植自 [CarlosZ16420/gravity-guardian](https://github.com/CarlosZ16420/gravity-guardian) 的 `DestructiveCommandGuard`，并补充 POSIX `rm -rf` 与 `~` 主目录保护）：
     - `cmd /c` / `cmd /k` 下的 `rd` / `rmdir` / `del` / `erase /s` 跨 Shell 递归删除
     - 动态变量或表达式路径的递归删除（如 `Remove-Item $dir -Recurse`、`rm -rf "$path"`）
     - 盘符根目录、UNC 共享根目录、`/`、`\`、`~` 主目录及直接 `\*` 通配符递归删除
   - 命中即直接返回 `deny` 阻断，并提示改用明确字面量绝对路径。
3. **Layer 2 — 涉及删除一律交审查模型（默认开启，可独立开关）**：
   - 覆盖硬熔断之外的所有删除操作：`Remove-Item`、`rm`、`ri`、`del`、`erase`、`rd`、`rmdir`、`cmd /c del|rd`、`git clean -f`、`git rm`（排除 `--cached`）、`robocopy /mir|/purge`、Python `shutil.rmtree`/`os.remove`、Node `fs.rmSync`/`rimraf`、`.NET [IO.File/Directory]::Delete`、`find -delete`、`unlink`/`shred`、`pwsh -Command` / `bash -c` 子 Shell 删除（自动跳过 `-WhatIf`、`--dry-run`、注释与普通字符串）。
   - 调用自包含的 Codex Native Guardian 审查引擎（`native/ag-guardian-host.exe`，复用 `~/.codex` 登录态，支持子代理继承父会话用户指令）：
     - **模型放行**：返回普通 `allow`（沿用 Antigravity 原生规则）
     - **模型拒绝 / 审查不可用 + 无人值守关闭（默认）**：返回 `force_ask`，**弹出人工确认**
     - **模型拒绝 / 审查不可用 + 无人值守开启**：返回 `deny`，**直接拒绝不弹窗**
4. **内置 Sidecar 侧栏控制面板**：
   - 侧栏支持实时开关（硬熔断 / 涉及删除审查 / 无人值守模式）、选择审查模型与 `effort`、检测 `~/.codex` 凭证状态、命令规则静态试测、拦截日志查看、内置审查引擎溯源展示，以及**手动检查更新与双重 SHA-256 校验安装**（平时零联网、不静默更新、不执行远程脚本，二进制未变自动复用本地文件）。

### 安装方式（Windows x64）

#### 方式 A：下载完整安装包（推荐）
1. 前往 [Releases](https://github.com/k08255-lxm/agy-powertools-mods-delete-guard/releases) 下载 `agy-powertools-mods-delete-guard-v1.0.6-win-x64.zip`。
2. 解压后运行其中的 `.\install.ps1`（或直接解压至 `~/.gemini/config/plugins/agy-powertools-mods-delete-guard/`）。
3. 重启或刷新 Antigravity，在插件页或 **Powertools -> 设置 -> 高级功能 -> 插件的插件** 中启用。

#### 方式 B：从源码安装
```powershell
git clone https://github.com/k08255-lxm/agy-powertools-mods-delete-guard.git
cd agy-powertools-mods-delete-guard
.\install.ps1
```
> 说明：`install.ps1` 仅在用户显式执行安装时检查本地 `native/ag-guardian-host.exe`；若缺失，会优先复用本地已校验的同哈希文件，否则从本仓库固定 Release 下载并强制校验与 `native/SOURCE.json` 一致的 SHA-256。运行时绝不静默下载任何远程文件。若仅使用 Layer 1 本地硬熔断，可传入 `-SkipBinaryDownload`。

### 运行边界与安全透明声明

- **插件目录**：`~/.gemini/config/plugins/agy-powertools-mods-delete-guard/`（独立伴生目录，绝不修改 `agy-powertools/`、Antigravity `app.asar` 或 `~/.gemini/config/config.json`）。
- **私有数据目录**：`~/.gemini/antigravity/plugin_data/agy-powertools-mods-delete-guard/`（仅写入 `config.json`、`logs/events.jsonl`、`runtime.json` 与 `guardian-workspace/`）。
- **只读路径**：
  - 当前会话（及子代理父会话）的 `transcript.jsonl`（仅在触发 Layer 2 删除审查时读取用户授权指令）。
  - `~/.codex/`（仅由内置 `native/ag-guardian-host.exe` 复用你现有的 Codex 认证；本插件不读取或导出系统钥匙串、OAuth Refresh Token 或其他插件凭据）。
- **外部网络请求**：
  - 删除审查：仅在触发 Layer 2 删除审查（或主动点击认证检测）时，通过内置 `native/ag-guardian-host.exe` 按 `~/.codex` 配置向 Codex 审查接口发起请求；非删除命令与 Layer 1 硬熔断零网络请求。
  - 手动更新（默认零请求）：仅在侧栏手动点击 **「检查更新」** 时访问 `https://api.github.com/repos/k08255-lxm/agy-powertools-mods-delete-guard/releases/latest`；仅在用户再次点击 **「校验并安装」** 时从固定白名单 `https://github.com/k08255-lxm/agy-powertools-mods-delete-guard/releases/download/<tag>/` 下载，并强制校验 `SHA256SUMS.txt` 与 GitHub Release API `digest`；绝不执行下载包内的脚本，失败自动回滚。
- **附件来源与可溯源声明**：完整来源、构建信息与本地一键核验命令见 [PROVENANCE.md](PROVENANCE.md)。
- **注册的扩展点**：
  - `hooks.json`：`PreToolUse`（仅匹配 `run_command|mcp_agy-fast_fast_run_checks|mcp_agy-fast_fast_apply_edits`）
  - `sidecars/guard/sidecar.json`：仅监听 `127.0.0.1` 且校验 `ANTIGRAVITY_SIDECAR_UI_TOKEN` 的侧栏 Web UI（零 `innerHTML`/`eval`）
  - `skills/delete-guard/SKILL.md`：聊天快捷控制技能

### 完整卸载

```powershell
# 保留配置与日志
.\uninstall.ps1
# 或连同私有配置与日志一并清除
.\uninstall.ps1 -PurgeData
```
或手动删除 `~/.gemini/config/plugins/agy-powertools-mods-delete-guard/` 与（可选）`~/.gemini/antigravity/plugin_data/agy-powertools-mods-delete-guard/`。

---

## English

`agy-powertools-mods-delete-guard` is an independently maintained **Agy Powertools Companion Plugin** that adds two-layer delete command protection for **Antigravity 2.0 Turbo mode** without overriding Antigravity's native `ask` / `deny` rules.

### Highlights

- **Zero-overhead passthrough for non-deletes**: `PreToolUse` only matches `run_command`, `mcp_agy-fast_fast_run_checks`, and `mcp_agy-fast_fast_apply_edits`. Non-delete commands return plain `{"decision":"allow"}` in `<15ms` and never emit `permissionOverrides`.
- **Layer 1 — Hard Destructive Recursive-Delete Fuse** (`enableDestructiveFuse`, default `true`): Pure local zero-token lexical guard (ported from `CarlosZ16420/gravity-guardian`'s `DestructiveCommandGuard`, plus POSIX `rm -rf` and `~` home-root checks) blocking `cmd /c rd|rmdir|del|erase /s`, dynamic-variable recursive deletes, and drive/UNC/root/`~` recursive deletes.
- **Layer 2 — Codex Model Review on Any Delete** (`reviewOnAnyDelete`, default `true`): Routes all remaining delete operations (`Remove-Item`/`rm`/`del`/`rd`, `cmd /c del`, `git clean -f`, `git rm` excluding `--cached`, `robocopy /mir|/purge`, Python/Node/.NET file deletes, subshell delete wrappers) to the bundled `ag-guardian-host.exe` (reusing `~/.codex` auth, with parent transcript inheritance for subagents):
  - Model allows -> plain `allow` (preserves native `ask`/`deny`)
  - Model denies / unavailable + `unattendedMode = false` (default) -> `force_ask` (prompts human confirmation)
  - Model denies / unavailable + `unattendedMode = true` -> `deny` (blocks directly without prompting)
- **Built-in Sidecar Web UI**: Toggle switches, model/effort picker, `~/.codex` auth check, dry-run rule tester, and recent audit logs (strictly safe DOM APIs, zero `innerHTML`/`eval`, Antigravity theme CSS variables).

### Security & Transparency Disclosure

- Never patches `app.asar`, never modifies `agy-powertools/`, never reads OS keyrings or exports OAuth/refresh tokens, and never silently downloads unverified code at runtime.
- Writes state only inside `~/.gemini/antigravity/plugin_data/agy-powertools-mods-delete-guard/`.
- Reads session `transcript.jsonl` read-only during Layer 2 delete reviews and relies on existing `~/.codex` login via `native/ag-guardian-host.exe` (verified against SHA-256 in `native/SOURCE.json`).
- Clean uninstall via `.\uninstall.ps1 -PurgeData` or removing the plugin and `plugin_data` folders.

### License & Attribution

Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) and `native/UPSTREAM-NOTICE` for upstream attributions (`CarlosZ16420/gravity-guardian` and `openai/codex`).
