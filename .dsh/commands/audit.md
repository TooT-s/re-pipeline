---
description: 层 5 周期审计——ocr scan 存量扫描 + mutation 存活突变 + LAWS 回顾材料 + ledger stale 检查
---

# /audit — 层 5 周期审计

调用 `audit` 技能。范围：`$ARGUMENTS`（缺省 = 全仓库）。

四件事，逐项跑并如实标注未生效：

1. **存量扫描** `ocr scan`（未配 key 则记「未生效」，不得写成通过）
2. **变异测试** —— 本仓库主语言是 Python，工具为 `mutmut 3.10.0`
   - 固定入口（唯一权威，别再手写 mutmut 命令）：
     ```powershell
     D:/python.exe scripts/mutation_report.py            # 人读：击杀率 + 存活体分类
     D:/python.exe scripts/mutation_report.py --json      # 机器读
     D:/python.exe scripts/mutation_report.py --check     # 基线回归：低于基线 exit 1
     ```
   - 当前基线 `verify/mutation-baseline.json` = **89.2%（357/400）**。
     基线**只能**由 `--write-baseline` 更新，且必须先在报告里说明
     「击杀率提升是有意为之」——否则等于偷偷把闸门降低，属 §6.7-3。
   - 存活体分类必须逐条归因（`STR_CASE` / `STR_WRAPPED` / `STR_LITERAL` /
     `CODE`），不得只报一个总数。2026-12-23 实测 43 个存活体中 42 个是
     诊断字符串类等价变异、1 个经穷举证明等价。
   - 退 3 = 没有变异结果（没跑过 mutmut，或输出格式变了）。
     **不得**把它读成「全绿」。
   - 耗时参考：855 变异体约 7.4 分钟。运行昂贵，只在 /audit 与升级前后跑。
3. **LAWS 回顾材料** —— 若有 `LAWS.bend`，整理成人工可判的材料交我；无则记「按需暂缓」
4. **ledger stale 检查** —— `D:/python.exe scripts/ledger.py check`
   - 输出 `current / stale / missing` 三态计数
   - stale 的规则**不算数**，必须重新验证后 `seal` 才恢复

报告要求：每项写明命令、退出码、验证等级（exhaustive/bounded/sampled）、未生效项单列。
不得把 SKIP 写成 PASS。

挂周期：周/月一次；不进提交闸门（运行昂贵）。
