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

## 已知的、无害的误判（2026-12-08）

`extract_zstd.py:54-57` 用 `out[:80]` 的可打印率 > 0.9 判 text/binary：

```python
head = out[:80]
printable = sum(1 for x in head if 32 <= x < 127) / max(1, len(head))
kind = 'text' if printable > 0.9 else 'binary'
```

**UTF-16LE 文本必被判成 `binary`。** 实测可打印率恰好 **0.500** ——
每 2 字节有一个 0x00，这个数是结构决定的，与 0.9 的距离无法靠调参跨越。
`.NET` 的语言级字符串正是 UTF-16LE 主场（见
[`reports/`](../../reports/) 里 floss .NET 能力缺口那条）。

为什么无害：`head` 就是全部被判对象（问的是「这 80 字节像不像文本」），
`kind` 只进 `report` 的 `kinds:` 计数与 `largest:` 排序，从未支撑关于整个
`out` 的断言；本文件无 `assert`、不进信封、不进 `cli_backends.py`。

**边界（triage-hard 2026-12-08 定）**：豁免判据是「**不产生判定**」，
不是「在 `_abandoned/` 里」。一旦这里出现 `def reason(rc, tail)` 那种产出
verdict 的字，它与活跃代码的缺陷等价，只是没人调用 —— 那时
`tmp/gate_taplmatch.py` 的 P3 会报出它，P6 就是这条边界的变异测试。

**若有人要把这个 `kind` 复用到别处**：先补 UTF-16 探测
（`b"\x00"` 占比 > 0.3 时按 `utf-16-le` 重算可打印率），否则会把 `.NET`
的字符串全判成 binary。
