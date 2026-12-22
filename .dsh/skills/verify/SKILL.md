---
name: verify
description: 跑层 1（编辑时）+ 层 2（提交前）硬闸全套，失败即修，全过才继续。当用户输入 /verify、要求自检、提交前检查，或一轮改动做完需要确认能过闸时使用。
---

# /verify — 层 1 + 层 2 硬闸全套

这是 `pipeline-verify` 的 slash 入口别名。执行时加载并遵循 `pipeline-verify` 技能正文。

对当前改动文件（或用户点名范围）执行：

1. **层 1**：按后缀分发
   - `.py` → `D:/python.exe -m py_compile <f>`
   - `.js/.mjs/.cjs` → `node --check <f>`
   - `.json` → `python -c "import json;json.load(open(f))"`
   - 其它后缀跳过并说明
2. **层 2**：`pre-commit run --files <改动文件>`
3. **规则轴**：`semgrep --config .semgrep.yml --error`（未安装则记「未生效」，不得当通过）

失败按「修 → 重跑」循环，直到全绿或明确报告修不动的原因。
结束时输出：跑了哪些命令、退出码、验证等级（exhaustive/bounded/sampled）。

禁止：`--no-verify`、`|| true`、把失败标 skip、放宽阈值、删检查项。
