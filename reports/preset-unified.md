# unified 预设：标准 + PTC 融合（2026-11-20）

## 结论
已启用一个自定义预设 `unified`，它**完整包含 standard 的全部 24 个 plugin row**，并额外挂上
`tool-executor-ptc`（即 `run_code` 程序化工具面）。新的会话默认走 `unified`。

## 组成
- 基底：asar 内 `presets/standard.patch.yml`（7286 B）原样复制，只改身份字段：
  `- id: preset-unified` / `config.id: unified` / `name: 'Unified (standard + PTC)'` / `order: 7`。
- 插入：在 `present` 之前新增 `- id: tool-executor-ptc / name: '@deepseek-ai/dsh-tool-executor-ptc'`。
- 保留 standard 原有的一切：`tool-office`、`tool-fs`、`tool-fs-search`、`tool-jobs`、`tool-schedule`、
  `skill-filesystem`（含 `customSkillDirs` 指向随包 skills）、`tool-plugin-manager`（动态表达式原样）、
  `agent-instructions`、`compaction`、`planning` 等。

## 让 dsh-ops 的 ops_* 也挂到 unified 上
dsh-ops 只自动增强五个内置 id（`MODE_IDS = ['minimal','standard','ptc','ops-ptc','cordis']`）；
自定义 id 必须走 integration 注册表：

```yaml
- id: dsh-ops
  name: dsh-ops
  config:
    # …原有 global/minimal/standard/ptc/ops-ptc/cordis/discovery/resultCache/panel/tui/disk 原样重述…
    presets:
      unified:
        options:
          preset: unified
          enabled: true
          profile: native
          files: true
          shell: true
          presentation: native
          discovery: true
          residentTools: true
          hidePwsh: true
          replaceOfficial: true
          promptPolicy: true
          required: false
          denyCredentialReads: true
          allowSystemShellFallback: false
          allowedTools: [inspect_local_file, grep, glob, replace, write_file, edit_file, diff,
                          stat, copy, move, remove, read_files, read_table, read_docx, read_pdf, result]
          alwaysLoaded: []
```

`allowedTools` 只接受 `NATIVE_FILE_TOOLS`（16 项）；`batch` 是 PTC 专有能力，写进去会
`ValidationError: allowedTools contains an unavailable capability: "batch"`。

## 运行时证据（探针实例，克隆 profile）
- `POST /api/agentPresets/list` → `default = unified`
- `POST /api/session/create` → `agentPreset = unified`
- 会话 `session-75b4861e-…` 的 `tool/call`：模型直接调用 `run_code`，在 `run_code` 内
  `tools.ops_bash({...})` → `exitCode: 0`、`stdout: "8905 …\n145\n"`。
  即 **run_code 与 ops_\* 同时可用**。
- 同一会话内 `tools.ops_stat` 返回 `PUBLICATION_GRANT_UNAVAILABLE`（既有缺陷，与预设无关；
  同样的调用在 standard 会话里也一样被拒）。

## 权衡（重要）
加了 `tool-executor-ptc` 后，会话里的工具呈现变成 **PTC**：对外只暴露 `run_code`，
其余能力（ops_* / 官方文件工具 / office / 委派 / 计划）都以 `tools.*` API 在 `run_code` 内可达。
这是 PTC 的定义，也是「更强」的来源（可批处理、少往返）；但不再有「直接点名调用 `ops_stat`」的形态。
若不想要这一点，`standard` 本身已经带完整 ops_* 面，无需 `unified`。

## 生效与回滚
- 只影响**新会话**。当前会话仍按其 header 记录的 preset 运行。
- patch 文件 `~/.dsh/profiles/desktop/cordis.patch.yml` 由 HMR 监听（`awaitWriteFinish`），
  保存后热重载；若 GUI 未拾取，重启 DSH。
- 回滚：`cp cordis.patch.yml.bak-pre-unified-20261120-191207 cordis.patch.yml`（29 281 B，回到「只有 standard、无 unified」）；
  或 `cp cordis.patch.yml.bak-pre-opsint-193321 cordis.patch.yml`（37 358 B，回到「有 preset-unified 但 dsh-ops 未接」）。

## 校验脚本
```powershell
$env:ELECTRON_RUN_AS_NODE='1'
& "C:\Users\20484\AppData\Local\Programs\DeepSeek Harness\DeepSeek Harness.exe" `
  "C:/Users/20484/AppData/Local/Temp/check.mjs"   # loadOverlayPatches → entries / warnings
```
实测：`entries: 16 | warnings: (none)`、`dsh-ops rows: 1 | presets keys: ["unified"]`、
`unified opts preset: unified | allowedTools: 16`、`registry: {"default":"standard","selectedDefault":"unified"}`、
`preset-unified rows: 24`。
