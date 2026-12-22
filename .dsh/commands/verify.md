---
description: 跑层 1（编辑时）+ 层 2（提交前）硬闸全套，失败即修，全过才继续
---

# /verify — 层 1 + 层 2 硬闸全套

调用 `pipeline-verify` 技能。对 `$ARGUMENTS`（缺省 = 本轮改动文件）执行：

1. **层 1**：按后缀分发
   - `.py` → `D:/python.exe -m py_compile <f>`
   - `.js/.mjs/.cjs` → `node --check <f>`
   - `.json` → `python -c "json.load(open(f))"`
   - 其它后缀跳过并说明
2. **层 2**：`pre-commit run --files <改动文件>`
3. **规则轴**：`semgrep --config .semgrep.yml --error`（未安装则记「未生效」，不得当通过）

失败按「修 → 重跑」循环，直到全绿或明确报告修不动的原因。
结束时输出：跑了哪些命令、退出码、验证等级（exhaustive/bounded/sampled）。

禁止：`--no-verify`、`|| true`、把失败标 skip、放宽阈值、删检查项。
