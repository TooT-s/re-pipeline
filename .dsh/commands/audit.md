---
description: 层 5 周期审计——ocr scan 存量扫描 + mutation 存活突变 + LAWS 回顾材料 + ledger stale 检查
---

# /audit — 层 5 周期审计

调用 `audit` 技能。范围：`$ARGUMENTS`（缺省 = 全仓库）。

四件事，逐项跑并如实标注未生效：

1. **存量扫描** `ocr scan`（未配 key 则记「未生效」，不得写成通过）
2. **变异测试** —— 本仓库主语言是 Python，工具为 `mutmut`
   - 未安装 → 记「未生效」
   - 已安装 → 选一个模块跑，输出**存活突变列表**（存活 = 测试没抓到，说明该处测试是摆设）
3. **LAWS 回顾材料** —— 若有 `LAWS.bend`，整理成人工可判的材料交我；无则记「按需暂缓」
4. **ledger stale 检查** —— `D:/python.exe scripts/ledger.py check`
   - 输出 `current / stale / missing` 三态计数
   - stale 的规则**不算数**，必须重新验证后 `seal` 才恢复

报告要求：每项写明命令、退出码、验证等级（exhaustive/bounded/sampled）、未生效项单列。
不得把 SKIP 写成 PASS。

挂周期：周/月一次；不进提交闸门（运行昂贵）。
