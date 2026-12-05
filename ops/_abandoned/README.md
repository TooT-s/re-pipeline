# ops/_abandoned

这些脚本是 **2026-12-05/06 那轮「全量审计」尝试的产物**，审计已在
2026-12-06 被用户明确叫停（见 AGENTS.md 的转向记录）。

留在这里而不是删掉的原因：里面有几个可复用的探测手法 ——

| 文件 | 值得留下的手法 |
|---|---|
| `asar_scan.py` | 最小 ASAR 读取器 + 关键词扫描（`.asar` 是单文件不是目录） |
| `carve_all.py` / `carve_bundle*.py` | 从 `.bun` 段里切出 code/text run |
| `extract_zstd.py` / `index_zstd.py` | 抽出 zstd 压缩帧并分类 |
| `extract_funcs.py` | 花括号匹配抽完整函数体 |
| `job_pdata.py` / `job_reach.py` | 用 `.pdata` 定函数边界（比符号表可靠） |
| `coverage_truth.py` | 逐 token 定位它「实际活在哪里」 |
| `defect_no_floor.py` | 「预算没有下限」这类缺陷的证法 |

**它们不是工具链的一部分**，不被 `cli_backends.py` 注册、不被任何 gate 覆盖。
要复用请把手法抄出来，不要把文件搬回 `ops/` 顶层 —— 顶层现在是 49 个
已注册驱动的目录，混进未注册脚本会让 `selfcheck` 和文档都失真。
