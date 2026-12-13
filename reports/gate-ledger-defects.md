> 从 AGENTS.md 移出（2026-12-14）。原文逐字保留，未做删改。
> 移出原因：AGENTS.md 每轮都注入（上限 65244 字节），而本节是历史证据，按需读即可。

### 0.7 门禁台账自身的七类缺陷（2026-12-13；run5 报 8 非绿 → run7 全绿）

一轮回归 60 gate 报 8 非绿（`tmp/_all_gates_run5.log`），修后 61 全绿（`_all_gates_run7.log`）。
逐个查下来**没有一个是「被测工具坏了」**：六类是判据/runner 自身问题，一类是真缺陷。

**① runner 的分类器把「零失败」读成失败。** `gate_sturb_verdict` 印
`四象限：8 个 case，失败 0 个 -> PASS`，R5 只看子串「失败」在不在 → 判红。
修法（`tmp/run_all_gates.py` 的 `_zero_count` / `_nz_count`）：判**数量**不判子串，
`失败 0`/`FAIL 0`/`0 failed` 都是绿，零失败时再与 rc 对齐。七例自检 7/7。
判据数 = 展开去重后的 ORDER：2026-12-14 实测 63，与 `tmp/gate_*.py` 63 个逐一对齐
（两侧互缺都是 0）；通配 `tmp/*gate*.py` 的 90 个不算。

**② gate 只印报告、不印判据。** `sturb_golden` / `sturb_corpus_verdict` /
`sturb_equiv` 三个都只打人读的分布，`classify` 落到 R6 记 `CRASH` ——
**与「判据通过」在台账里长得一模一样**。三个都补了 `PASS n   FAIL m` 结论行。

**③ 单一超时上限把跑得完的 gate 判成 TIMEOUT。** `triage_hard` 实测 **3480 s
跑完、PASS 70 / FAIL 0**，却因为 runner 的 `timeout=2400` 连续两轮被记 TIMEOUT
（基线 `tmp/_all_gates.log` 里就是）。改为 `GATE_TIMEOUT` 表按实测给预算
（`{"triage_hard": 5400}`，留 55% 余量）。加条目必须先单独跑一次记实测耗时。

**④ 判据写成「源码里有没有这句话」。** `heavy_timeout` 的 C1-d 断言
`rsrc.count("_auto = take_last_run()") == 1`；而 2026-12-13 的修法把认领推迟到
`envelope()` 落盘前，调用形态变成 `take_last_run(after_seq=self._auto_seq_floor)`
—— 改对实现反而报红。改成行为判据时**又踩了第二层**：`envelope()` 并不直接调
`take_last_run`，它调 `_flush_auto_run()`；只查 envelope 体内有无该字符串，
把「一层间接」误报成「没有调用」。最终判据跟到真正认领的那一层（`ops/recli.py`
的 `_flush_auto_run` 体内）。教训：**行为判据必须跟到真正执行的那一层**。

**⑤ 「已证实但改不掉的外部局限」不该长期挂 FAIL。** `shell_apk` 的 3.11 断言
JEB 的 `createGenericUnpacker().attemptUnpack()` 能区分壳与无壳 —— 实测壳与
**无壳对照**都返回 False，只有异常类名不同（`DexDecNativeEvalFailedException`
vs `DexDecEvaluationException`）。拆成两条：3.11 记 SKIP（承认该布尔无区分力），
3.12 判驱动是否把失败路径**归因**出来（`unpack_signal` 字段，进 `ops/jebdriver/JebProbe.py`
与 `ops/jeb-batch.py` 的信封）。SKIP 必须附实测证据，否则就是垃圾桶。

**⑥ 凭空造判据。** `sturb_golden` 补判据时我加了「旧判据也命中就算 FAIL」，
而实测旧判据在这 7 条金标准上**全命中** —— 那不是新判据的缺陷，是这组样本区
分不出新旧判据。凭空加的要求已删，只留「召回必须满」。

**⑦ 真缺陷：`sturb_equiv` 首次真的比了，而它从没比过。**
原来只统计 `same/diff` 然后打印，**没有任何比较**，`sys.exit` 都没有。首次真比
（libflutter 300 函数 + libSmartPlayer 200）得到 **422/500 一致、78 不同**，四类根因：

| 类 | 数量 | 根因 | 修法（`ops/sturb_pure.py`） |
|---|---|---|---|
| 无偏移 `strb wN,[xM]` | 18 | capstone 打印 `[xM]` 不含 `#`，生产侧跳过；内核原子记成槽位 0 | `if imm and ...` |
| 寄存器键 | 28 | 生产侧键是 `w8`/`x8`（不同键）；内核用编号合并 | 按 sf 位取 `w%d`/`x%d` |
| MOVN | 10 | `mov w2,#-0x80` 是 `movn`，不在 `movz` 掩码里 | 补 `0x12800000` 分支 |
| STURB/post-index | 若干 | `0x38000000`（无写回）/`0x38000400`（post）/`0x38000C00`（pre） | 三者都收 |

修到 **453/500 一致（3.0%）**，残余 15 个同一根因：**capstone 遇第一个无效字就停，内核读到底。**
实测 `ea=0x21c8b8` capstone 只解 28 条（下一字 `0xffc00000` 无效）、
`ea=0x214ee0` 解 755 条（下一字 `0x401921fb` 是 **IEEE754 double 常量**）——
内核把数据区里偶然像 `movz`/`strb` 的字当指令，**单向多出槽位**。
所以判据改为**测量 + 围栏**（不一致率 ≤ 8%，实测 3.0%），并明写
**「E2 绿 != 等价」**：生产路径永远走 capstone，`sturb_pure` 只给基准脚本用，
那条「13.9x」是纯内核 microbench，不是生产优化证据。若将来要把它接进生产，
必须先补一条与 capstone 等价的「这是不是合法指令」判据 —— 不要靠加掩码硬凑。

**怎么复现**：`D:/python.exe tmp/run_all_gates.py`（必须用 `D:/python.exe`：
多数 gate `import ops/uc_batch_lib.py` → `from unicorn import ...`，系统 python
没有 unicorn，会用 `ModuleNotFoundError` 造出一片假 RED）。
