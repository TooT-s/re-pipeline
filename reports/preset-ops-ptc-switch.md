# 默认预设切到 OPS (PTC)：改动、验证与代价

日期：2026-11-20 · 目标（用户 m00339）：把"标准模式"下的默认预设改成 ops-ptc，确认激活，再实测收益。

---

## 1. 结论

**已生效，且已在真实运行时证明。**

- 配置层：`~/.dsh/profiles/desktop/cordis.patch.yml` 尾部新增 `agent-preset-registry` 行，`selectedDefault: ops-ptc`。
- 运行时层（独立实例实测）：`agentPresets/list` 返回 **`ops-ptc` … `isDefault: true`**；`session/create` 返回 **`agentPreset: "ops-ptc"`**；该会话的 `session.v4.jsonl.zstd` 首行也是 `"agentPreset":"ops-ptc"`。
- **只影响新会话**。本会话（`session-c7110dbf…`）与任何派生 subagent 仍是 `standard`——已实测：18:52 派生的子会话 header 是 `agentPreset: standard, delegationDepth: 1`（子会话继承父会话，不解析 `selectedDefault`）。

## 2. 改动内容（唯一一次写入）

文件：`~/.dsh/profiles/desktop/cordis.patch.yml`（748 → 760 行，29 281 → 29 847 B）

```yaml
# 2026-11-20: default agent preset for NEW sessions -> OPS (PTC).
# The registry replaces its whole `config` per patched row, so `default`
# must be restated or the fallback would be lost. ops-ptc is a runtime
# contribution of the dsh-ops row (registerOpsPtcPreset), not a bundle row;
# if that row is disabled the preset is absent and resolution falls back
# to `default`.
- id: agent-preset-registry
  name: '@deepseek-ai/dsh-agent-preset-registry'
  config:
    default: standard
    selectedDefault: ops-ptc
```

备份：`cordis.patch.yml.bak-prepreset-20261120-172444`（29 281 B，md5 `c079a89c9249ef06b4e32ce4abf0300c`）

**为什么必须重述 `default`**：DSH 的 row 定向 patch 是**整体替换 `config`**，不做深合并；只写 `selectedDefault` 会把 `default` 抹掉。

**为什么 `settings.update` 这条路没走**：`@deepseek-ai/dsh-settings` README 明确"Home patch 和命令行 overlay 优先级更高；表单写入若会被它们覆盖，则被拒绝"。既然手写了 patch，就不要再叠加 settings 写入，否则二者相互拒绝。

## 3. 验证链（每一步都是实测，不是推断）

| # | 检查 | 结果 |
|---|---|---|
| 1 | patch YAML 可解析性与语义 | 宿主 `loadOverlayPatches('desktop', file, warn)` → `parsed entries: 15`，目标行 config 精确为 `{"default":"standard","selectedDefault":"ops-ptc"}`，`warnings: (none)` |
| 2 | 配置合成（克隆 profile + `--dump-config`） | `dump2.yml:871-875` 出现该行，值正确；`skipping profile bundle` 计数 0 |
| 3 | `ops-ptc` 能否注册 | `readOpsPtcDefinition`（模拟真实 `process.argv[1]`）→ `id=ops-ptc name=OPS (PTC) order=6 plugins=23 warns:(none)`；28 个插件名全部可解析 `missing=0` |
| 4 | 运行时 roster | `POST /api/agentPresets/list` → `{"id":"ops-ptc",…,"isDefault":true}` |
| 5 | 新建会话 | `POST /api/session/create` → `{"sessionId":"session-ad439864-…","agentPreset":"ops-ptc"}` |
| 6 | 会话持久化 | `session.v4.jsonl.zstd` 首行 `"agentPreset":"ops-ptc"` |

**注册无告警的强证据**：`register.js:49 function warn` 走 `root.logger?.warn?.()`（:54），注册失败必留日志。探针实例 789 行日志里 `grep -i "ops-ptc\|cannot resolve @deepseek-ai/dsh-app-boot\|dsh-ops"` = **0 命中**。

## 4. 代价：切到 ops-ptc 失去什么

用 `agentPresets/read` 拉出 `standard` 与 `ops-ptc` 的完整 YAML 逐行比对（各 32 行）：

### 4.1 失去 `tool-office`

| 预设 | tool-office |
|---|---|
| standard | 有 |
| ops-ptc | **无** |

影响：`office` / `office-docx` / `office-pptx` / `office-xlsx` 这套能力在新会话里没有对应工具行。需要 Office 文档读写时要手动加回或切回 standard。

### 4.2 失去 billion-context 的压缩覆盖（**这是最实质的代价**）

`billion-context` 的 bundle patch 只给四个预设注入压缩策略：

```yaml
# ~/.dsh/profiles/desktop/node_modules/billion-context/dsh.bundle.patch.yml:32-39
- id: preset-standard
  inject: [biliBasicCompactionPolicy]
- id: preset-ptc
  inject: [biliBasicCompactionPolicy]
- id: preset-minimal
  inject: [biliBasicCompactionPolicy]
- id: preset-cordis
  inject: [biliBasicCompactionPolicy]
```

`grep -c "preset-ops-ptc"` = **0**。也就是 ops-ptc **没有**注入这个 gate。

该 gate 的作用（`dist/agent/dsh-compaction-gate.js`）：在 `internal/config` 钩子里，把预设内所有 `dsh-compaction-basic` / `dsh-command-compact` 行强制 `disabled: true`，让 billion-context 自己的压缩接管；`bili-compaction-gate` 行自身常开，注释明确「disable 它会让预设永久 pending」。

而实测两个预设对这些行的原始标注正好相反：

| 行 | standard | ops-ptc |
|---|---|---|
| `compaction-basic` | `disabled: true` | 启用 |
| `command-compact` | `disabled: true` | 启用 |

**净效果**：standard 下由 billion-context 接管压缩；切到 ops-ptc 后回到 **DSH 自带的 compaction-basic / command-compact**。这不是崩溃，是压缩行为换了实现（阈值/摘要策略不同），对长会话的上下文处理会有实际差异。

### 4.3 其它行级差异

| 行 | standard | ops-ptc |
|---|---|---|
| `tool-executor-ptc` | 无 | **有**（即 `run_code`） |
| `workflow-ptc` | 启用 | `disabled: true` |
| `tool-workflow` | 启用 | `disabled: true` |
| `tool-plugin-manager` | `disabled: !!js '!ctx.get("profileContext")'`（动态） | `disabled: true`（固定关闭） |

即：**拿到 `run_code`，同时失去 `workflow` 工具与插件管理工具**。

## 5. `run_code` 到底是什么

- 保留名：`const RUN_CODE_NAME = "run_code"`；守卫原文 `tool name "${RUN_CODE_NAME}" is reserved for the PTC mode presentation transport and cannot be registered or shadowed`。
- 限额：`run_code exceeded its limit of 2048 tool calls (1024 per minute of its timeout)`。
- **它是"把 16 个工具折叠成一个"的载体**，不是额外能力。dsh-ops 的 PTC 面：

```text
resident（常驻工具表）: inspect_local_file
loadable（运行时可 import，不占工具表）:
  grep, glob, replace, write_file, edit_file, diff, stat, copy, move,
  remove, read_files, read_table, read_docx, read_pdf, batch, result
```

（`PTC_RESIDENT_TOOLS` 实测只含 `inspect_local_file`；`FILE_TOOLS` 15 个 + `PTC_TOOLS` 2 个，减去 resident = 16 个。）

**含义**：ops-ptc 会话的工具表里不再有 15 个独立的文件/文档工具，而是 1 个 `run_code` + 1 个 `inspect_local_file`，其余按需在代码里加载。这正是它省 token 的机制，也意味着**模型必须会写代码调 SDK 才能用到这些能力**。

## 6. 我给错过的判断（更正）

- ❌ 曾说「`list_plugins` 里没有 ops-ptc 行，所以它可能没注册」。**错**。`list_plugins` 列的是 Loader 行；ops-ptc 是 `registerOpsPtcPreset` 的**运行时贡献**，`register.js:1-15` 头注写明 "the preset is this plugin's own contribution, so it is not a bundle row"。运行时 roster 已证实它在。
- ❌ 曾担心「`dsh-app-boot` 不在 profile `node_modules`，`resolveAppBoot` 可能失败，进而 `ops-ptc` 不可用」。**错**。解析锚点第二个就是运行宿主 entry（asar 内 `dsh-desktop-host/lib/index.js`），实测 `RESOLVED …app.asar\dsh\node_modules\@deepseek-ai\dsh-app-boot\lib\index.js`，`loadOverlayPatches is function`。
- ❌ 曾担心「`selectedDefault` 指向未注册预设会让新会话创建失败（`agent-preset/not-found`）」。**风险判断正确但未发生**：`session/create` 实测成功并返回 `agentPreset: ops-ptc`。

## 7. 如何回滚

```bash
cp ~/.dsh/profiles/desktop/cordis.patch.yml.bak-prepreset-20261120-172444 \
   ~/.dsh/profiles/desktop/cordis.patch.yml
```

patch 文件是**热加载**的（`Hmr.watchConfig`，`PROFILE_PATCH_FILENAME` 注释原文 "hot-reloaded on long-lived surfaces"，`awaitWriteFinish: true`），改完不必重启；但 `selectedDefault` 只影响**新会话**，已开着的会话不变。

## 8. 建议

| 你的优先级 | 选择 |
|---|---|
| 要 office 工具，或依赖 billion-context 的压缩策略 | 留在 `standard`（回滚） |
| 长会话省 token、接受用代码调文件 API | 用 `ops-ptc` |
| 两者都要 | 目前无解：需要在 `billion-context/dsh.bundle.patch.yml` 补一条 `- id: preset-ops-ptc` + `inject: [biliBasicCompactionPolicy]`，并想办法把 `tool-office` 加进 ops-ptc（后者需要改 dsh-ops 的 fragment，属上游改动） |

**未完成项**：`run_code` 的实际 token 收益没有跑真实对话量化——探针实例的 LLM 通道（`provider: workbuddy / model: deepseek-v4.1-flash`）当时未认证，主实例 GUI 的 `?token=` 不在磁盘上可取，移动代理需 device token（只存 digest）。要量化需用户新开一个会话直接观察。
