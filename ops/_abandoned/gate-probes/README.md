# gate-probes —— 标定过程中用过的临时代码

这些不是判据，是**推导判据时的一次性脚本**：算 rA/bpm 的几种口径、扫覆盖域分母、
试探 Evidence 的边界。留档的理由只有一个 —— 让「某个阈值/分母是这么定出来的」
可以被复核，而不是只留下一句注释。

**不要直接运行它们。** 它们多数把结果 print 到 stdout 供人眼看，没有断言、
没有阳性对照、路径硬编码。真正的判据在 `tmp/gate_*.py`（已入库）。

## 值得知道的两条

- `_c4_new.py` / `_calib*.py` 是覆盖域分母的三次重算。第一版用了自算的
  `random_reference` 去验证 gate 的 `random_reference`，是**循环论证** ——
  结论看似完美（1.00×），实际什么都没验。教训写在
  `reports/coverage-denominator-refutation.md`。
- `_calib_alldex.py` / `_calib_dens2.py` 是 rA/bpm 三种口径（逐 dex / m>=1000 /
  只取首 dex）的分歧来源。三个极值全来自极小的副 dex（m_ids=3/5/30），
  固定 112 字节头与 zip 最低开销主导了比值。真正的阈值声明在
  `ops/jadx-batch.py:179-185`。
