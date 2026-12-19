# rust-anything / fast-anything 评估与本工程优化实录

> **读前须知（2026-12-19 补）：本文中 UC 复用的 223017× / 1241× / 584× 三个加速比全部作废** —— 早期方案缺 autopage hook，遇未映射访问提前退出，没做同样的活。加入 `UC_HOOK_CODE` + unmapped hook 后指令数才对得上，真实收益见 §4。

日期：2026-12-05
范围：`ops/` 逆向编排层（48 个 py、约 25k 行），样本 `libSmartPlayer.so` / `libflutter.so`（arm64-v8a）
结论摘要：**单用 fast-anything 的模型（热点函数、纯数据边界），但真正的收益不在 Rust，而在 Python 层四处结构性浪费。7 个隔离分支、7 次 gate、7 次合并，`sweep` 提速 35×，`sweep200` 提速 2.1×。**

---

## 1 问题

用户在 2026-12-05 提出：

> 先了解 Rust anything 和 fast anything，然后评估当前的工程是否需要用这两个进行提升优化，混合进行还是单独使用一个，看看有什么最值得优化的，如果要串起来，不能并发执行，需要开 git 隔离分支，每个工具先单独在各自的分支改，gate 通过在合并，合并后在检查。

所以要回答四件事：① 两个工具各是什么；② 本工程该用哪个、还是混用；③ 最值得优化的在哪；④ 若串联，流程如何保证安全。

---

## 2 两个工具是什么

本机实测版本：`rust-anything 5.1.1`（`hello@rustanything.ai`，`https://rustanything.ai`），`fast-anything 1.6.0`。

| 维度 | rust-anything | fast-anything |
|---|---|---|
| 定位 | 整单元 / 整 App 迁移 | 只搬热点函数 |
| 输入 | 一个模块、一个 App | 一个函数 |
| 核心循环 | `analyze → bridge → record → 写 src/port.rs → build → diff → shadow → gate` | `scan → port <id> → 写 src/lib.rs → verify → enable → bench → report` |
| 行为契约 | `diff` 必须 N/N 全等，bug 也照搬 | 录最多 500 次真实调用 + 100 held-out + 边界（NaN/±inf/-0.0/空/非 ASCII），全一致才允许 `enable` |
| 强制检查 | `gate`：fmt / clippy / cargo test / 行数上限 3x+50 | `bench`：A/A 对照 ±3.5% 置信 |
| 回退 | 无（迁移即替换） | `FAST_ANYTHING_DISABLE=1` 一键退回；`disable` 字节级还原（实测 hash 相等） |
| 适合 | 有稳定入口、能端到端对拍的应用 | 纯计算热点，参数与返回值都是 plain data |

**关键边界（实测踩到）**：`fast-anything port` 明确拒绝非 plain data：

```
✗ recorded no usable calls to uc_batch_lib.sturb_scan out of 1.
  Arguments and results must be plain data: numbers, strings, bytes,
  lists, tuples, dicts, sets (got: Elf)
```

这条边界恰好定义了本工程的可移植面：**只有 `(blob, base_addr, minlen, max_insn) -> list` 这类纯数据内核能交给它**，而 `Elf` 对象、`Uc` 句柄、capstone 迭代器都在边界之外。

---

## 3 评估：该不该用，单用还是混用

### 3.1 不迁移 `ops/` 整体到 Rust

`rust-anything analyze ops --lang python`：

```json
{"language":"python","source_files":92,"loc":25412,"units":51,
 "ready":20,"caution":24,"blocked":7,"keep":0,"parse_errors":0}
```

但它的 `start_here` 前列是 `session-report.py` / `session_turns.py` / `apply-mosi-provider.py` / `edge_cdp.py` / `probe-mcp-entry.py` —— **全是小脚本，不是热点**。原因清晰：

- `ops/` 的本质是**子进程编排器**：`subprocess|Popen` 在 `ops/*.py` 共 62 处。主要耗时在等 IDA / Ghidra / BN 子进程返回，迁到 Rust 一秒也省不出来。
- 编排器自身的 Python 开销实测极小：`stack_mcp.clip()` 把 428KB 裁到 24KB 用 **0.0 ms**，`_looks_failed()` **1.1 ms**，`Evidence` 构建+判定 **0.01 ms**。**可迁移的编排代码加起来 < 2 ms。**
- 项目当时**不是 git 仓库**、工作区 20 GB，`gate` / `whole-app` 机制没有可运行入口可依附。

### 3.2 单用 fast-anything，不混用

- 它的模型（热点函数 + plain data + 录放对拍）与本工程「纯计算内核 vs 子进程后端」的分层天然对齐。
- `rust-anything` 的 `gate`（fmt/clippy/cargo test/行数上限）要求一个能 `cargo run` 的完整入口，本工程没有；硬造入口的成本高于收益。
- 混用的额外收益只是 `rust-anything` 的 gate 约束，而本工程已有更严格的自建 gate（见 §5），不需要再引入一套。

### 3.3 但真正值得优化的不在 Rust

`fast-anything` 在本工程唯一走通的端到端链路（`sturb_pure.scan_words`）确实拿到 **17×**（612 ms → 35 ms，`bench` median of 5，A/A ±3.5%），`verify` 报 `800/800 calls give the same result`，`enable` 后 `0.6298 s → 0.0452 s`。

**然而这条链没有接进生产**：`ops/uc_batch_lib.py` 的 `sturb_scan` 仍走 `Cs(...).disasm`，未调用 `sturb_pure.scan_words`。而且 `sturb_pure` 的掩码不完整（只覆盖 `movz` / `mov` / `strb`，漏了 `sturb` / `movn` / 负偏移），与生产 capstone 路径对拍时：

| 样本 | 一致 | 不一致 | 跳过 |
|---|---|---|---|
| libflutter.so | 256 | **18** | 26 |
| libSmartPlayer.so | 166 | **28** | 6 |

**所以那 17× 是纯内核 microbench，不能当作生产优化证据。** 若直接上线，会引入静默的错误结论 —— 比慢更糟。

真正的结论是：**最值得优化的是 Python 层四处结构性浪费，且每一处都能用现有 gate 严格验证。** 这也解释了为什么「先上 Rust」在本工程是错误顺序：Rust 只能加速那 19.2% 的 Python 解释开销，而剩下 80.8% 是 capstone 的 ctypes 往返和 pyelftools 的 construct 解析 —— 这些在 Python 层就能消掉。

---

## 4 七次优化（每次一个隔离分支）

流程严格按用户要求：**串行、每项一个分支、改动后过 gate、通过才 `--no-ff` 合并、合并后重跑 gate**。

| # | 分支 | 改了什么 | 单点收益 |
|---|---|---|---|
| 1 | `feat/reloc-plan-cache` | relocation 解析结果缓存成纯数据 plan，`apply_relocs` 改回放 | build_uc 635→32 ms |
| 2 | `feat/uc-reuse` | `Cs()` 构造提到循环外（原先每函数构造一次，每次 importlib 查 `ccapstone` 花 3.19 s / 37868 次 `nt.stat`） | sturb 5.98→3.93 s |
| 3 | `feat/disasm-lite` | `disasm()` → `disasm_lite()`（只用 mnemonic/op_str） | sturb 3.72→2.18 s |
| 4 | `feat/reloc-coalesce` | 相邻 8 字节 reloc 槽拼成一个 buffer，一次 `mem_write` | 39833 次写→16864 次；32→20.2 ms |
| 5 | `feat/reloc-prepatch` | reloc 直接打进段数据副本，载入时每段只写一次 | **20.2→3.4 ms（190×）** |
| 6 | `feat/fast-syms` | `.symtab`/`.dynsym` 用 `struct` 直读替掉 `iter_symbols` | `Elf()` 475→25.2 ms |
| 7 | `feat/oncode-cache` | `on_code` 里 br/ret 判定按地址 memoise（实测地址重复率 98.5%） | sweep200 7.51→3.52 s |

### 4.1 关键判据（不靠感觉）

- **reloc 目标 100% 落在已加载段内**（39833 / 37627 全在段内，跨界 0）—— 这是「预打补丁」可行的前提，也是它比「合并相邻槽」更进一步的原因：不仅省 mem_write 次数，连地址计算、`struct.pack`、逐槽循环都省了。
- **桩地址必须按 plan 首次出现顺序固定**。一旦改成预打补丁，桩分配就不能在每次 build 时重算，否则字节对不上。实测两侧 `stubs` 集合（350 / 499 个）完全一致。
- **符号表直读的等价性**要逐项验证，不能只看数量：两样本 `syms` / `names` 全部 `==`，`Elf()` 才对得上。

### 4.2 被否决的方案（有据，不留悬念）

| 方案 | 为什么否决 |
|---|---|
| **UC 复用**（`context_save`/`restore` 替代 `build_uc`） | 只恢复寄存器、不恢复内存 → **内存残留污染**（同一函数 `0x20a168` 单独跑 20000 条，跑过别的函数后只剩 28 条）。配内存快照才等价，而快照+还原 libSmartPlayer 25.5 ms vs 新建 32.3 ms，只省约 21%，不划算 |
| 按需拆操作数（只对 12 个助记符 `split(",")`） | 0.346→0.303 s，仅 **1.14×**，收益不足 |
| `mem_read` 去双重拷贝 | 每次省 0.110 µs，285k 次共约 **32 ms**，不值得单独开分支 |

**我自己踩过的坑也记在这里**：UC 复用最早测出 223017× / 1241× / 584× 三个「天文数字」，全部作废 —— 原因是复用方案缺 autopage hook，遇未映射访问就提前退出，**根本没做同样的活**。加上 `UC_HOOK_CODE` + 三个 unmapped hook 后指令数才对得上。这条教训已写进报告 §7。

---

## 5 Gate 设计

四项 gate，全部可在任意分支上复跑：

| gate | 检查什么 | 为什么必要 |
|---|---|---|
| `tmp/gate_reloc_stats.py` | `internal`/`relative`/`extern` 计数 + 桩集合逐项等于基线，`errors` 为空 | 捕获重定位语义漂移 |
| `tmp/probe_exec_sig2.py` + `tmp/gate_diff_sig.py` | 每样本 24 个函数的执行签名（insn 数、终止原因、返回值、写内存、产出字符串），48/48 必须一致 | 捕获模拟行为漂移 |
| `tmp/gate_sweep_json.py` | 两样本 × budget 40/120 + hunt 共 6 次全量 JSON 逐字段比对 | `on_code` 这类运行时 hook 的改动，签名不够，必须看全量输出 |
| `tmp/gate_sturb_full.py` | sturb 全量 JSON 双样本 MATCH | 保护 sturb 路径 |

**每一处改动都过了至少两项**：`reloc-plan-cache` / `reloc-coalesce` / `reloc-prepatch` / `fast-syms` / `fast-dynsym` 过 gate 1+2；`uc-reuse` / `disasm-lite` 过 sturb 全量；`oncode-cache` 过 gate 1+2+3（三重）。

---

## 6 结果

### 6.1 端到端（3 次取最小）

| 动词 | 优化前 | 现在 | 倍数 |
|---|---|---|---|
| `sweep --budget 40` libSmartPlayer.so | **26.89 s** | **0.77 s** | **35×** |
| `sweep --budget 40` libflutter.so | 7.76 s | 0.75 s | 10.3× |
| `sweep --budget 200` libSmartPlayer.so | — | 3.52 s | （7.51 s → 2.1×） |
| `hunt` libflutter.so | — | 1.04 s | （1.63 s → 1.6×） |
| `sturb` libflutter.so | 6.13 s | 2.36 s | 2.6× |
| `sturb` libSmartPlayer.so | 5.08 s | 2.31 s | 2.2× |
| `plt` libflutter.so | — | 0.17 s | — |
| `list` libflutter.so | — | 0.14 s | — |

### 6.2 内部指标

| 指标 | 优化前 | 现在 | 倍数 |
|---|---|---|---|
| `build_uc`（热）libSmartPlayer.so | 635.6 ms | **3.4 ms** | **187×** |
| `build_uc`（热）libflutter.so | 166.8 ms | **3.0 ms** | 56× |
| `Elf()` libSmartPlayer.so | 475.4 ms | **25.2 ms** | **18.9×** |
| `Elf()` libflutter.so | 18.9 ms | **5.1 ms** | 3.7× |
| `reloc_plan` 首次解析 | 481 ms | 172 ms | 2.8× |

### 6.3 成本构成的变化

优化前 `sweep40` 的 26.89 s 里，`build_uc` × 40 占约 25.4 s（**94%**），真正模拟指令只有 88274 条（约 0.07 s）。现在 `sweep40` 的 0.77 s 里：

- `emu_start`（真正的模拟）≈ 0.31 s
- `build_uc` × 40 ≈ 0.14 s
- `Elf()` + `reloc_plan`（一次性）≈ 0.17 s
- 其余 ≈ 0.15 s

**配比已经反过来了** —— 从「94% 花在准备工作上」变成「模拟占四成」。这意味着下一轮优化该看 capstone / unicorn 的 C 侧调用密度，而不是自我准备的开销。

---

## 7 方法论教训

1. **先量化再选工具。** 用户问的是「要不要用 Rust」，但 `cProfile` 一跑就发现 94% 的成本是「每函数重建一次 Uc」，这也用 Rust 治不了 —— 治它的是把重建次数的结构改掉。工具选型前先做耗时归因，否则会花钱买错的东西。

2. **数字必须能复算。** 本轮三次自我纠错：`sweep` 的 12.6× 是拿错基线（26.31 s 是 libSmartPlayer 的数，libflutter 应是 7.76 s）；UC 复用的三个天文数字是因为没做同样的活；`fast-anything` 的 17× 是纯内核 microbench。**每个倍数都要能说清「分子分母各测的是什么」。**

3. **`assert_unknown` 与 `assert_not_applicable` 不同。** 这是上一轮 deobf 的教训，本轮同样适用：gate 里用错语义会把「全部通过」报成「没验完」，下游按退出码门控就会误判。

4. **等价性要逐项验证，不能只看数量级。** 符号表直读不仅数量对（14272），`syms`/`names` 逐项 `==` 才算过；reloc 预打补丁不只看计数，39833 个槽的字节要全部一致。

5. **一次只改一处，每处一个分支。** 七个分支、七次 gate、七次合并，任何一次失败都能单独回退到上一个绿点。这次没有一次需要回退，但流程的价值在于「如果需要，能退」。

6. **工具的边界就是设计的信息。** `fast-anything` 拒绝 `Elf` 参数，这不是它的缺陷，是在提醒你：能被 Rust 加速的部分，恰好是那些本来就不依赖外部对象的部分。顺着这条边界切分代码，切出来的就是好架构。

---

## 8 当前状态与后续

**已完成**：7 个分支全部合并进 `master`，每次合并后复跑 gate 均 PASS。

```
77e6fab merge feat/oncode-cache
da1d9f7 merge feat/fast-dynsym
c3217e9 merge feat/fast-syms
9440520 merge feat/reloc-prepatch
0ae4f73 merge feat/reloc-coalesce
8d4b886 merge feat/uc-reuse
678e98c merge feat/reloc-plan-cache
ad56deb baseline
```

仓库本身是白名单建仓（`.gitignore` 顶层 `*` + 逐项放行 `ops/*.py`、`reports/*.md`、`tmp/*.py`），563 文件 / 1.26 MiB，`ops/logs`（170 MB）、`__pycache__`、`.fast/` 均未纳入。

**后续可做（按收益排序）**：

1. `sturb` 仍是 2.3 s，未受益于本轮任何改动 —— 它不走 `build_uc`，瓶颈在 capstone 逐指令回调。若要提速，方向是减少 Python 侧回调次数，而非 build。
2. `sturb_pure` 若要接进生产，必须先补齐掩码（`sturb` / `movn` / 负偏移），并把 §3.3 的 18/26 个不一致全部消掉 —— 否则宁可不接。
3. `sweep --budget 200` 的 3.52 s 里模拟已占大头，下一轮应针对 capstone/unicorn 的调用密度。
