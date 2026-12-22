---
name: pipeline-verify
description: "Run the six-layer pipeline's layer 1 (edit-time) and layer 2 (pre-commit) hard gates and report pass/fail with evidence. Use after editing files, before git commit, when a gate failed and you need to know which command to re-run, or when asked to 自检 / 跑闸门 / 提交前检查 / verify my change."
---

# pipeline-verify — 层 1–2 硬闸执行器

执行本仓库 `AGENTS.md` §6.2 定义的层 1、层 2 硬闸。**这个技能只做执行与报告，不做判断替代**：闸门过就是过，不过就是不过，不允许用「看起来没问题」替代命令退出码。

## 铁律

1. **只看退出码**。不解析外部工具的输出格式（`AGENTS.md` §6.7 第 6 条）——升级工具后解析器会静默失效，而退出码不会。
2. **禁止降级**：不许删检查项、放宽阈值、`|| true`、加 `# noqa` / `# type: ignore` / `eslint-disable` 掩盖新问题、把失败测试标 skip 当通过。
3. **未生效要如实说**。闸门没装或不可用，写「未生效 + 原因」，不许当成已通过（§6.2 末条）。
4. 失败必须**修复后重跑**，不许只报一次失败就继续。

## 输入

一个文件列表，或一个目录。默认 = 本次会话改动过的文件：

```powershell
git -C "<repo>" status --porcelain
```

## 层 1：编辑时检查（按后缀分发）

本仓库实测的能力边界（2026-12-22 测，勿凭印象改）：

| 后缀 | 命令 | 状态 |
|---|---|---|
| `.py` | `D:/python.exe -m py_compile <file>` | 生效 |
| `.js` `.cjs` `.mjs` | `node --check <file>` | 生效 |
| `.ts` | — | **未生效**：仓库无 `tsc`，且 `node --check` 对合法 TS 也报 SyntaxError（假红）。装了 `tsc` 才启用 `tsc --noEmit` |
| `.json` | `node -e "JSON.parse(require('fs').readFileSync(process.argv[1],'utf8'))" <file>` | 生效 |

逐个文件跑，收集**失败清单**（文件路径 + 退出码 + 首行错误信息）。全部退出码 0 才算层 1 通过。

批量兜底（可选，慢）：

```powershell
D:/python.exe -m compileall -q <dir>
```

## 层 2：提交前检查

```powershell
pre-commit run --files <files>      # 只跑指定文件
pre-commit run --all-files          # 全量
semgrep --config .semgrep.yml --error
```

- `pre-commit` 检查：尾随空白、文件末尾换行、`.py` 语法。
- `semgrep` 规则占位：`.semgrep.yml` 为空或只有注释时，**语义上等于未启用规则硬化**，报告里写「semgrep 规则未硬化」，不要写成「semgrep 通过」。
- 沙箱内 hook 异常（git hook 被文件 sandbox 限制）时，按工具 7 的兼容规则：改用 `pre-commit run --files` 直接跑（不经 git hook），并把「沙箱内 git hook 不可用」记入报告。

## 输出格式（固定，便于上层判断）

```
层1 逐文件
  <path>  exit=<n>  <首行错误 或 "ok">
层1 结论: PASS | FAIL(<k> 个文件) | 未生效(<后缀>: 原因)
层2 pre-commit: PASS | FAIL(<k> 个 hook) | 未生效(原因)
层2 semgrep:    PASS | FAIL | 未生效(原因)
总判定: PASS | FAIL
证据等级: exhaustive | bounded(<边界>) | sampled(<样本量>)
```

**总判定只有层 1 与层 2 都 PASS 才是 PASS。** 任一 FAIL 即 FAIL，不允许「另一个过了所以算过」（§6.5 同一原则下沉到层 1–2）。

## 失败后怎么办

1. 不猜修复 —— 报 bug / 测试失败 / 意外行为先走 `systematic-debugging`。
2. 修好后**重跑该层全部**，不只重跑失败的那个文件（同层其他文件可能被连带影响）。
3. 修不动就停下报告，不许绕过。

## 与 hook 的关系

`PostToolUse` hook（`~/.dsh/hooks.json`，由 `@deepseek-ai/dsh-hooks-claude-code` 插件桥接——**不是** Oh My DSH；2026-12-22 实测该插件已在 profile 里，`fiberPhase` 需重启后才为 `active`）在每次 Edit/Write 后自动跑同一套层 1 命令并把 stderr 回喂会话 —— 本技能是**手动补齐与批量兜底**，两者用同一批命令，不要写成两套判据。

hook 不可用时（重启前、或插件未加载），这一层就退回手动跑。**手动跑过不等于 hook 生效**：`AGENTS.md` §6.4 要求判据「故意违反一次、确认被拦下」才算生效，hook 同理——写一个坏 `.py` 看它是否真的回喂报错。
