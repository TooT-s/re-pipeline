# 函数表幻觉：3 个后端给出 3 个「确定」的函数总数，其中 65% 是凭空造的

2026-12-07 · 样本：`ACE-BASE.sys`（腾讯 ACE 反作弊内核驱动，4125432 B，
sha256 `5a88dbe617bc8f1a8b87d9b9f1221cafe24fbc26bcf87cb93db1afb3351040da`）

## 一句话

对同一个 PE 内核驱动，三个后端分别报 **3348 / 3545 / 9487** 个函数，
**全部** `verdict=pass`、`truncated=false`。用 PE 的 `.pdata`（链接器写入的
权威函数边界）核对后发现：BN 报的 9487 个里有 **6143 个（64.8%）既不在
`.pdata` 里、也从未被任何真实 call 指向** —— 其中 6000 个落在一段熵 7.4
的加密数据里。消费者只看 `total` 会把幻觉当事实。

## 为什么这个样本能暴露问题

`ACE-BASE.sys` 有一个非标准命名的可执行段：**`.tvm0`（2976 KB）**，
TVM = Tencent Virtual Machine。它的前 128 字节是带长度前缀的结构化容器，
夹着明文调试路径：

```
216d64623d160000001f000000 21736565643d95edbc69000000 00
44 65 62 75 67 5c 41 43 45 2d 42 41 53 45 2e 73 79 73
= "Debug\ACE-BASE.sys.private_dbg0t"
```

段熵分布：

| 段 | 大小 | 熵 | 说明 |
|---|---|---|---|
| `.text` | 688 KB | 5.647 | 正常 x86 代码（通常 6.0–6.5） |
| `.tvm0` 前 768 KB | — | **7.455 / 7.418 / 7.417** | 加密 |
| `.tvm0` 中段 | — | 6.0–6.2 | 可能是压缩或混淆代码 |
| `.tvm0` 末段 | — | 4.828（44.5% 零） | 表/对齐填充 |

**关键：`.pdata` 的 2737 条 RUNTIME_FUNCTION 全部落在
`0x140001000..0x14039302a`，覆盖 `.tvm0`（`0x140398000..0x140680000`）
的条目数 = 0。**

也就是说按 PE 契约，`.tvm0` 里没有一条编译器登记的函数。但 `.tvm0`
里确实有真代码：在 2737 个权威函数体内反汇编得到 12725 条 call/jmp，
其中 **264 条的目标落进 `.tvm0`**（264 个不同目标）。

## 三个后端的实测

| 后端 | total | 有 `.pdata` | 是 call 目标 | **孤儿** | 孤儿占比 | 孤儿所在段 |
|---|---|---|---|---|---|---|
| ghidra | 3348 | 2699 | 2508 | 56 | **1.7%** | `.text` 41, `.tvm0` 15 |
| ida | 3545 | 2730 | 2470 | 260 | **7.3%** | `.tvm0` 191, `.text` 69 |
| bn | 9487 | 2731 | 2508 | **6163** | **65.0%** | `.tvm0` **6010**, `.text` 153 |

（"孤儿" = 既不在 `.pdata` 里、也不是任何真实 call/jmp 的目标）

函数按段分布：

```
ghidra n=3348  {'.text': 3033, '.tvm0': 279, 'PAGE': 34, 'INIT': 2}
ida    n=3545  {'.text': 3092, '.tvm0': 417, 'PAGE': 34, 'INIT': 2}
bn     n=9487  {'.text': 3177, '.tvm0': 6274, 'PAGE': 34, 'INIT': 2}
```

**`.text` 三个后端高度一致（3033 / 3092 / 3177），差异全在 `.tvm0`：
279 / 417 / 6274 —— 差 22.5 倍。**

## BN 的 6274 个是什么：对加密数据的解码猜测

```
真实 call/jmp 落进 .tvm0 的不同目标 = 264
BN 在 .tvm0 报 6274 个 → 只有 264 个被真实调用 = 4.2%
相邻入口间距 top5: [(3,97), (6,70), (9,53), (8,46), (7,46)]
  间距==1 有 23 个，间距<=4 有 181 个
size: min=1 中位=30 max=13665
```

入口反汇编（capstone，x86-64）：

```
0x1403980bd: 43 14 88        adc al, 0x88
             83 a2 16 a4 bf ab 50   and dword ptr [rdx-0x54405bea], 0x50
0x140398152: 05 dc fd 20 1b   add eax, 0x1b20fddc
             67 5f             pop rdi
             ab                stosd dword ptr [rdi], eax
0x14039820f: d1 0a             ror dword ptr [rdx], 1
             d1 14 4c          rcl dword ptr [rsp + rcx*2]
             cf                iretd
```

**相邻"函数"入口间距 1–3 字节、入口指令是 `iretd`/`stosd`/`pop rdi`。
这不是反汇编，这是在对随机数据做无意义的解码猜测。**

## 反过来看：ghidra 的 279 个反而最准

```
后端在 .tvm0 报的函数，被真实 call 引用的比例：
  ghidra 279 个，被 call 引用 264 (94.6%)
  ida    417 个，被 call 引用 226 (54.2%)
  bn    6274 个，被 call 引用 264 (4.2%)
```

ghidra 只报了 279 个，其中 264 个真的是被调用的入口 —— **少报但准**。
BN 报了 6274 个，只命中同样那 264 个 —— **多报 23 倍，全是噪声**。

## 修复

### 1. 三个驱动加段归属（`ops/ghidra-batch.py` / `ops/ida-batch.py` / `ops/bn-batch.py`）

`funcs` 每一行现在带 `section`，`payload` 带 `by_section`：

```
ghidra: by_section={'.text':3033,'PAGE':34,'INIT':2,'.tvm0':279}
ida   : by_section={'.text':471,'.plt':92,'extern':39}     (ELF 样本)
bn    : by_section={'<segment: 0x140398000-0x140680000, r-x>':6274, ...}
```

单靠 `total` 会掩盖「某个可执行段基本没扫」。拆到段上，消费者立刻能
看出 `.tvm0` 只认出 279 个而不是全程序 3348 个。

### 2. 聚合器加 `.pdata` 交叉核对（`ops/cli_backends.py`）

`cli_call` 在 `verb == "funcs"` 且调用方显式传 `audit: true` 时，
独立算一遍（默认关 —— 见下）：

```json
"funcs_audit": {
  "applied": true,
  "pdata_functions": 2737,
  "call_targets": 5896,
  "rows": 9487,
  "registered": 2731,
  "orphan": 6143,
  "orphan_pct": 64.8,
  "suspect": true,
  "orphan_by_section": {".tvm0": 6000, ".text": 143},
  "basis": ".pdata RUNTIME_FUNCTION OR real call/jmp target"
}
```

- `suspect` 阈值 **15%**：ghidra 1.7% / ida 7.3% 属正常识别差异，BN 的 65% 才是结构性问题。
- 非 PE / 无 `.pdata` → `applied=false` + `reason`，**绝不** `suspect=true`
  （"不适用"不能伪装成"有问题"）。
- **默认关**，因为反汇编 `.pdata` 每个权威函数体取 call 目标要 3.9–5.3 秒
  （`putty.exe` 2430 个函数 3.86 s / `ACE-BASE.sys` 2737 个 5.28 s），
  而 `funcs` 本身对小样本只要几百毫秒 —— 10 倍代价换一个多数样本用不上的
  检查。`by_section` 常开且零成本，足以看出「某个段被报了很多函数」；
  审计回答的是更尖锐的「那些函数到底存不存在」。
- `audit` 是聚合器自己的开关，**不能透传给驱动** —— 第一版没在
  `_argv_for` 的 schema 白名单里放行，`audit: true` 被当非法参数拒掉，
  实测 bn funcs 跑 97.12 s 后三个判据全红（`applied=None`），
  看上去像审计本身坏了。
- 纯 ASCII 的 `basis`：这个字段要穿过 `cli_backends._decode`（utf-8 → cp936 → latin-1），
  中文和 `∪` 会被打坏成 mojibake（实测第一版就是这样坏的）。

## 三个被我自己的测量方式弄错、已排除的假线索

这部分和结论一样重要 —— 三条都曾看起来"确凿"。

**1. 逐字节扫 `e8`/`e9` 找 call 目标 → 7607 个目标，覆盖率只有 41.5%。**
假：4.3 MB 可执行数据里随机字节撞上 `0xE8` 的概率约 1/256。

**2. capstone 线性反汇编每个函数体统计 call 目标 → ghidra"内部不自洽 47.9%"。**
假：6186 个"未报目标"里 **6036 个是函数体内漂移后的错位解码**，真无覆盖只 150（1.2%）。
实证：`0x140001cee` 被反复当目标，实际字节 `48 83 7c 24 48 00` = `cmp qword ptr [rsp+0x48], 0`，
是正常指令。**逐函数线性反汇编不能用作 call 图 ground truth。**

**3. `only_ida=247` 里 126 个是 `nullsub_`、119 个是 `sub_` 碎片，只有 5 个被真实 call 指向；
`only_gh=50` 里 41 个（82%）被真实 call 指向 → 起初推理成"IDA 漏了 41 个"。**
最终被 `.pdata` 推翻：**IDA 只漏 7 个，ghidra 漏 38 个**。方向完全相反。

## 门禁

`tmp/gate_funcs_pdata_audit.py` **16/16 PASS**：

| 编号 | 判据 |
|---|---|
| P1 | 真实样本上 bn `suspect=true`、ghidra `suspect=false`（同时验"抓得到"和"不误伤"） |
| P3 / P3b | ELF 上 `applied=false` 且**不** `suspect=true`（"不适用"≠"有问题"） |
| P4 | `orphan_pct` 能从 `orphan/rows` 重算 |
| P5 | `basis` 纯 ASCII（要穿 `_decode`） |
| P6 | 阈值标定：1.7% / 7.3% / 14.9% → false，15.0% / 64.8% → true |
| P7 | 真实数据下 bn 孤儿数 ≥ ghidra 的 10 倍（实测 153.6×） |

| P8 / P8b | 默认关：不传 `audit` 时无 `funcs_audit` 字段；审计自身 6.17 s |

**阴性对照**：摘掉 audit → 6 PASS / 3 FAIL（P1×2 + P3 全红）。
证明 P1 不是因为"恰好都对"。

**回归**：17 个既有 gate 全绿 —— `gate_caps_contract` 15/15、
`gate_caps_rest` 11/11、`gate_caps_xref_family` 11/11、
`gate_caps_nonpaged` 20/20、`gate_mlil_truth` 10/10、`gate_jadx_caps` 21/21、
`gate_decode` 6/6、`gate_decode_parity` 6/6、`gate_note_run` 4/4、
`gate_proc_tree` 7/7、`gate_timeout_evidence` 8/8、
`gate_limit_effective` 35/35、`gate_xrefs_limit` 10/10、
`gate_bn_readside_limit` 35/35、`gate_hunt_hit_criteria` 13/13、
`gate_ghidra_readside_caps` 30/30（单跑约 50 分钟）。

## 还发现但未修的

- `cli-bn` 的段名取不到，回落成 `<segment: 0x140398000-0x140680000, r-x>`。
  BN 6.0.10601 的 `bv.segments` 是 **list 不是 dict**（`ops/bn-batch.py:257-261`
  的注释已写），且 `get_segment_at` 在本环境返回 None。现在走 `_pairs()` 建索引，
  段名仍拿到 `str(segment)`，需要找到 BN 的段名属性（可能是 `bv.get_sections_at`）。
- `cli-ghidra disasm` 的 schema 里同时有 `target`/`address`，驱动只认 `target`，
  传 `--address` 报 `disasm 需要 <name|0xaddr>`、`exit=3`。
- `.tvm0` 中段（熵 6.0–6.2，768 KB–3 MB）可能是被压缩/混淆的**真代码**，
  264 个可验证入口无法覆盖这一段。这需要单独的动态分析，不是静态函数表能解决的。
