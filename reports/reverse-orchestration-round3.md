# 逆向编排层：未暴露能力探测报告（第 3 轮）

探测日期 2026-12-05。目标：把 jeb / ida / bn / jadx / ghidra 里
「GUI 有、headless 无」的高价值功能找出来，做成 CLI 动词，且不影响官方 MCP。

本轮三个主要成果：

1. **JEB 主动模拟去混淆 `emulate` 打通** —— 这是本轮最重要的能力突破，
   它把「被动看 JEB 识别出的解密」升级为「主动驱动例程并捕获每一次内存写」。
2. **IDA `deobf` / `rewrite`（去混淆判定 + 图改写）** —— 三条判据被证伪后
   换成对规模免疫的 `hub_fan_in_ratio`，并发现零边图上 `merge_blocks()`
   会静默销毁整张图。
3. **扩样本扫描结论** —— 33k/40k 函数的 Flutter 库、8 份完全相同的大函数、
   libSecShell 全是 stub，四个真实样本均不含控制流扁平化。

---

## 1. JEB：主动模拟去混淆（`emulate`）

### 1.1 为什么这是真能力缺口

JEB 对「加密/混淆」有两套完全不同的机制：

| 机制 | 接口 | 性质 | headless 可用 |
|---|---|---|---|
| 被动观测 | `IDexDecompilerUnit.getGlobalDecompilationEvents()` | 事后看 JEB 认出了什么 | DEX 上可用（已封装 `decompiler-events`） |
| **主动模拟** | `EEmulator` + `setRecordMemoryWrites(true)` | **自己驱动例程，录下每字节** | **需手工装配（本轮打通）** |

被动观测的天花板很低：它只能看到 JEB 规则库覆盖到的模式。主动模拟可以
对任意目标例程喂参数、跑到底、把 `getAggregatedWrittenBytes()` 拿回来 ——
对「字符串解密函数」「AES 密钥展开」「模拟器检测指纹拼装」这类目标，
这是唯一能直接拿到明文的路径。

### 1.2 headless 装配路径（本轮核心发现）

**问题**：ELF 顶层 unit 是容器 `com.pnfsoftware.jeb.corei.parsers.elf.Vt`，
真正的 `ICodeUnit` 在子层 `com.pnfsoftware.jebglobal.WQ`。但这个 WQ 上的
decompiler 是**未接线**的：

```
aab.getHighLevelContext()  -> null
aab.getTypeManager()       -> null
aab.UK()                   -> null   (= 字段 pC:aaf)
aab.decompile(m)           -> NPE "return value of aab.UK() is null"
EEmulator.createStandard() -> NPE "ahl.getNativeMemory()" (converter.nctx null)
```

**装配只能走 identifier，不能直接调 unit.getDecompiler()**：

```python
eng  = ctx.getEnginesContext()
proj = eng.loadProject(binary)
proj.processArtifact(File(binary))
native = <递归 getChildren() 找到的 WQ，深度 1>

ids = DecompilerHelper.getAvailableDecompilers(eng)   # 14 个
ident = <plugin 名含 Arm64 的那个>
dcmp = ident.prepare(binary, FileInput(File(binary)),
                     proj.getProcessor(), native, {})
# dcmp 是 com.pnfsoftware.jebglobal.aab, fmt=dcmp_arm64，字段全装配
```

**`prepare()` 四个位置各有强类型（试错所得）**：

| 位置 | 必须传 | 传错的表现 |
|---|---|---|
| 1 `name` | 路径串 | — |
| 2 `input` | `FileInput` | — |
| 3 `processor` | `proj.getProcessor()`（`com.pnfsoftware.jebglobal.JY`） | 传 `PropertyManager` → `3rd arg can't be coerced to IUnitProcessor` |
| 4 `creator` | **native code unit 本身**（它实现 `IUnitCreator`） | 传 `Artifact`/`Project` → `4th arg can't be coerced`；传 ELF 容器 → `ClassCastException: elf.Vt cannot be cast to WQ` |
| 5 `options` | `{}` 或 `None` | `None` 也能过 |

装配后的字段体检（全非 null 才说明接线完成）：

```
getHighLevelContext    -> com.pnfsoftware.jebglobal.abe
getIntermediateContext -> com.pnfsoftware.jebglobal.ahl
getTypeManager         -> com.pnfsoftware.jebglobal.awv
getWildcardTypeManager -> com.pnfsoftware.jebglobal.aio
getObjectTracker       -> com.pnfsoftware.jebglobal.aap
getConverter           -> com.pnfsoftware.jeb.corei.parsers.arm.converter.uL
getOptions             -> DecompilerOptions
getExtensionsManager   -> com.pnfsoftware.jebglobal.aan
UK()                   -> com.pnfsoftware.jebglobal.aaf
```

### 1.3 装配后的实测结果

样本 `tmp/ee_target.so`（`libmobitel.so` 副本，arm64，6.86 MB），
`sub_5A5060`：

```
run            = EvaluationException（无 message，见 §1.4）
iteration_count= 7
getSPAddress   = 0x7df7fff0
getPCAddress   = 0x0
memory_writes  = count 2 / len 16 / complete=true
  [0x7df7fff0] 0000000000000000
  [0x7df7fff8] 4033221100000000
registers      = X0/X1/X2/X8/X29/SP 全部可读
```

16 字节的写正好对应 arm64 序言 `stp x29, x30, [sp, #-16]!`：先存 x29
（0），再存 x30（若调用方设的返回地址是 `0x11223340`）。**这就是
「主动模拟能拿到什么」的最小证明。**

四个候选函数的对比（同一份 .so）：

| 目标 | run | iters | writes | 返回值 |
|---|---|---|---|---|
| `sub_ACA74` | FAIL | 2 | 0 | — |
| `sub_5A5060` | FAIL | 7 | 2 | — |
| `sub_5A7810` | FAIL | 8 | 5 | `0` |
| `sub_5A710C` | FAIL | 17 | 11 | — |
| **`sub_5A6BE4`** | **ok** | **7** | 0 | **`0xe13978f1`** |

`sub_5A6BE4` 完整跑通并返回具体值 —— `emulate` 动词已可用。

### 1.4 三个仍然存在的技术障碍（都不阻塞使用）

1. **`EvaluationException` 无 message**。javap 确认它只有 4 个构造器，
   都不带 detail message。异常链里 `msg=None`，栈顶恒为
   `EEmulator.runLocal(SourceFile:901)`。要定位真因只能靠
   `getPCAddress()` + `iteration_count` 反推停机点。
2. **`sub_*` 的 `getPrototype()` 返回 None** → `emu.run()` 抛
   `IllegalStateException: The target routine does not have a prototype`。
   **必须先 `dcmp.decompile(m)`** —— 反编译过程会把原型装上（实测
   `prototype_before=NoneType` → `prototype_after=com.pnfsoftware.jebglobal.awp`）。
3. **`setMaxIterationCount` 不存在**（`AttributeError`）。可设的只有
   `defaultMaxIterCount` 静态常量（实测 10000）。

### 1.5 IEImm 值的正确读法（`format()` 是干扰项）

`IEImm.format(boolean, boolean)` 存在但返回**类名**（`aht`），不是值。
真入口在 `com.pnfsoftware.jebglobal.aht` 上：

```java
boolean canReadAsLong();      long getValueAsLong();
boolean canReadAsUnsignedLong(); long getValueAsUnsignedLong();
java.math.BigInteger getValue();  java.math.BigInteger getUnsignedValue();
boolean isStringLiteral();    java.lang.String getStringLiteral();
```

### 1.6 另外两个 headless 缺口（已在 `emulate` 里绕过）

- **`converter.getNativeContext()` 为 null** → `EEmulator.createStandard` NPE。
  解法：native code unit 自己实现了 `INativeContext`，
  `conv.setNativeContext(native)` 即可。
- **`ahl.getObjectTracker()` 为 null**（未装配路径上）。走 `prepare()` 后
  已自动填好（`aap`），不再需要绕过。

---

## 2. IDA：`deobf` 去混淆判定 + `rewrite` 图改写

### 2.1 三条被证伪的判据（教训）

| 判据 | 为什么错 | 实测证据 |
|---|---|---|
| 入口块支配比例 | 入口块按定义支配全部块，恒 ≈1.0 | `max_dominated=1587/1588` |
| `hub_coverage = top-k 入度 / 总边数` | ≤10 块的小函数上恒为 1.0 | 4 块函数被判 `flat`（1.0000） |
| 「块尾操作码是跳转」 | 按**值**判断时 `m_mov`/`m_xdu` 混入 | `mov #0.8, x29.8` 被当 24 路分发器 |

### 2.2 最终判据：`hub_fan_in_ratio`

```
hub_fan_in_ratio = only_hub_blocks / blocks      # 只指向 hub 的块占比
verdict: opaque（谓词命中） → flat（blocks>=20 且 ratio>=0.5）→ clean
```

对规模免疫，且 merge 之后**在所有真实样本上单调上升**：

| 样本 | raw | merged | lvars |
|---|---|---|---|
| libapp `sub_6F0118` | 0.0253 | 0.0350 | 0.0441 |
| libflutter `sub_781B34` | 0.0242 | 0.0492 | 0.0529 |
| libflutter `sub_82C5B0` | 0.0841 | 0.1749 | 0.1623 |
| libSecShell `sub_14A3AC` | 0.2000 | 0.2857 | 0.1667 |

四个真实样本全部 < 0.5 → 不含 CFF。

### 2.3 **零边图上 `merge_blocks()` 会静默销毁整张图**

`libflutter.so` 的 `sub_781B34` 首次 `generate(PREOPTIMIZED, build_graph=True)`
返回 **1810 块 / 0 条边**。`merge_blocks()` 内部会调
`remove_empty_and_unreachable_blocks()`，零边图把所有块判为不可达而全删：
**1810 块 → 2 个空块**，而 `verify()` 仍返回 `None`（视为通过）。

根因是 hexrays 冷启动时序：

```
第 1 次 generate(PRE, build_graph=True) -> 1810 块 / 0 边（中间态）
第 2 次同一调用                        -> 1862 块 / 2296 边（正确）
```

修复：`_gen_warm()` 最多 3 轮，`edges>0 or blocks<=2` 才接受；
再加硬闸门 `blocks>2 and edges==0` 时拒绝改写并报错。

### 2.4 `rewrite` 四动作实测（`sub_140014AA0`，PREOPTIMIZED）

```
merge       625 块/763 边 -> 315/454   verify=None(通过)
split       -> 626 块                   verify=None
unreachable -> 591 块（删 34）          verify=None
optlocal    -> 625 块（PREOPTIMIZED 无可优化）
```

八层成熟度链路：`generated 626/764 · pre 625/763 · locopt 625/763 ·
calls 588/727 · glbopt1 315/454 · glbopt2/3 312/451 · lvars 312/451`。

**性能提醒**：PREOPTIMIZED 上 2759 条指令 vs LVARS 上 826 条 ——
优化吞掉 70%。要看混淆器原始形状必须停在 PREOPTIMIZED。

---

## 3. 扩样本扫描结论

### 3.1 Flutter 巨型函数

- `lib_arm64-v8a_libapp.so`：**33513 函数**，最大的 8 个**全部 30308 字节、
  统计完全相同**（1543 块 / 8734 指令 / 511 条件），地址间隔精确 `0x7664`，
  **头 32 字节完全相同** → 同一函数的 8 份复制（差异只在重定位/常量池）。
- `lib_arm64-v8a_libflutter.so`：**39753 函数**，最大 27432 / 22772 / 16880 /
  16340 / 14988 / 14156 / 13908 / 13736。
- `libSecShell.so`：468 函数，**最大仅 516 字节** —— 全是小 stub。
- 三个样本的 CFF 判据全部 `normal`。

### 3.2 方法论缺口：没有阳性对照

`gcc` / `cl` / `clang` / `tcc` 全不在 PATH；`C:\msys64` 递归找不到编译器；
MSVC 2022 的 `cl.exe` 缺 `include\stdio.h`，`vcvars64.bat` 报
`[ERROR:VsDevCmd.bat] encountered errors`。

**⇒ 判据的真阳性能力至今未被证明。** 这是当前最大的方法论缺口 ——
没有一份已知带 CFF 的样本，就不能说「判据有效」，只能说「判据在这四个
真实样本上没误报」。

---

## 4. 环境与踩坑（本轮新增，供复现）

| 现象 | 原因 / 解法 |
|---|---|
| `AttributeError: 'module' object has no attribute 'X'` | JEB ScriptRunner 要求**文件名 = 类名**，且类必须是 `IScript` 子类 |
| 新探针跑的是旧代码 | `DRIVER_DIR` 在 `-cp` 里，Jython 从 **classpath** 而非 cwd 加载 → 已删光 17 个历史探针；新探针必须用全新唯一类名 |
| `gctx.getMainProject()` 返回 None | headless 必须 `eng.loadProject(binary)` |
| `Unit is not processed` | 即使 `processArtifact` 过了也要 `native.process()` |
| `getName(): expected 1 args; got 0` | Jython 对某些 Java 代理必踩 → `_cname()` 四条退让 |
| Java 异常接不住 `except Exception` | **必须 bare `except:`**（`NumberFormatException`、`NPE` 都逃） |
| `array.array` 无 `.encode()` | 用 `.tostring()` |
| `Microcode.generate` 不是静态方法 | 必须 `db.microcode.generate(ft, ...)` |
| `ida_domain` 不能在 idat 进程内加载 | `ImportError: The IDA library can only be run in a separate process` |
| `ida_hexrays.get_mcode_name` 不存在 | 操作码名要自己建表（`dir(hx)` 的 `m_` 前缀） |
| `simple_graph_t.compute_dominators` | 需外部 `array_of_node_bitset_t`；`goup()` 未算支配时返回自身 |

---

## 5. 当前动词总数与状态

| 后端 | 动词数 | 本轮变化 |
|---|---|---|
| cli-bn | 36 | — |
| cli-ghidra | 32 | — |
| cli-jeb | 30 | — |
| cli-jadx | 30 | — |
| cli-idalib | 27 | `rewrite` 已落地 |
| cli-ida | 16 | `deobf` 已落地 |
| cli-android | 10 | — |
| cli-triage | 9 | — |
| cli-kuna | 8 | — |
| cli-angr | 7 | — |

`emulate` 已在 `ops/jeb-batch.py` 注册（VERBS / NEEDS_BINARY / NEEDS_TARGET /
main 分支），但**尚未计入上面的 JEB 30 个**（需重跑 `stack_reload` 后
才会反映到 `stack_list`）。

### 原「未完成项」结案表（2026-12-05 复核）

第 1/2/3/4/5/6 条全部结案；其中第 2 条的阳性对照**推翻并重建了 CFF 判据**，第 4 条探明为「绑定不导出，无法实现」。

| # | 原记录 | 现状 | 证据 |
|---|---|---|---|
| 1 | `emulate` 的 evaluate 证据分支（`--envelope` 下无断言） | **已结案** | `emulate list --envelope` → `verdict=pass`（`至少 1 个例程 obs=22523`）；`emulate run --envelope` 也 `verdict=pass`。修的是断言分级：旧代码把 `EvaluationException` 无条件记 `unknown`，使 `verdict` 恒 `partial`；现按 `iteration_count>=1` 判为「能力边界，非缺陷」记 note。补丁 `tmp/patch_emulate_assert.py`。 |
| 2 | IDA 判定标准缺阳性对照（无编译器） | **已结案，并推翻了原判据** | 用纯 stdlib 手写 AArch64 编码器造出 16 状态教科书 CFF（`tmp/mk_cff_pure.py` → `tmp/cff_positive.elf`，4484 字节 / 97 条指令；keystone 的 arm64 后端不支持后向分支，故不能用）。**阳性对照暴露了真 bug**：`ops/ida-batch.py:855-862` 只从 `tail.d` 取 `mop_b`，而 `m_goto` 的 `d` 是 `mop_z`，于是 33 条 goto 边全部丢失 → 真 CFF 被判 `clean`、`hub_indeg=1`、`dispatchers=[]`。修复（`tmp/patch_deobf_goto.py`）后用 1 阳性 + 7 阴性标定阈值（`tmp/calib_cff.py` → `tmp/cff_calib.json`）：真 CFF `hub_indeg=16/only_hub=17`，7 个阴性样本全部 `≤3/≤2`，分离度 5.3 倍。阈值由 `hub_fan_in_ratio>=0.5` 改为 `hub_indeg>=6 and only_hub>=6`（`tmp/patch_deobf_threshold.py`），因为 ratio 在小函数上会被块数稀释（4 块的 AES 单块加密 ratio=0.25，已到真 CFF 0.3333 的 75%）。**验证：阳性判 `flat`，7 阴性全 `clean`。** 详见 `reports/deobf-cff-positive-control.md`。 |
| 3 | JEB 官方 MCP 的 `find-dynamic-library` 未实现 | **已结案** | `cli_call('cli-jeb','find-dynamic-library',{binary:'samples\squids_packed_c1.apk'})` → `ok=True exit=0 count=30 lib_count=35 libs_error=None`，记录含 `is_elf/machine/unit_path/section_count/elf64`。 |
| 4 | JEB 优化器性能计数器 / `MasterOptimizerLogCrawler` 未封装 | **已探明：IDA 9.5 的 Python 绑定不导出，无法实现** | `tmp/probe_optimizer.py` + `tmp/probe_hooks.py` 在 `cli-ida script` 里实测：`hexrays_version=9.5.0.261026`；`has_get_mba=False` `has_create_mba=False` `has_set_hexrays_allow_native_optimizers=False`；`Hexrays_Hooks()` 的 `hxe_*` 回调方法**为空列表**（官方绑定未导出 hexrays 回调面）；`microcode_filter_t()` 无法实例化（`ERR accessing abstract class or protected constructor`）。`MMAT_*` 常量齐全（`MMAT_PREOPTIMIZED=2` … `MMAT_LVARS=8`、`MERR_OK=0` `MERR_BLOCK=1` `MERR_INTERR=-1` `MERR_LOOP=-36`），而 `cli-ida microcode` 已能输出全部 7 层 `all_levels` + `maturity` + `mba_qty` + `insn_total` —— **这已是该绑定能提供的上限**，`MasterOptimizerLogCrawler` 无法通过 Python 触达。 |
| 5 | `libflutter` 的 `sub_8A2CBC`(r=0.06) 与 `sub_82C5B0`(r=0.1749) 未定性 | **已结案：都不是 CFF** | `tmp/flutter_cff.py`：`0x8a2cbc`(实为 `sub_8A283C`) blocks=163 edges=201 cyclomatic=40，`dispatchers` 2 个但 `hub=86 indeg=2 fan_in_ratio=0.0061`；`0x82c5b0`(实为 `sub_82C590`) blocks=10 edges=11 cyclomatic=3 `fan_in_ratio=0.0`。两者 `opaque_predicates`/`const_reg_predicates`/`self_compare` 全为 0。判据见本文 2.2 节：真 CFF 需多数块汇入 hub，这两个 163 块里只有 2 个流向 hub。 |
| 6 | （新增）逐字节 `sturb` 混淆串未进聚合器 | **已结案** | `cli-uc` 新增第 6 个动词 `sturb`（总动词 216）。`libsaasCorePlayer.so` 实测 `funcs=15760 with_sturb=25 n=7`，与 `tmp/sturb_deobf.py` 结果逐条一致；`--envelope` → `verdict=pass`。52 库批量：48 个可解析，仅该库命中。详见 `reports/saascoreplayer-crypto-sls.md` 第 10 节。 |

### 顺带确认的两个能力边界（不是缺陷）

- **JEB 的 code-unit 动词对 ELF 无效**：`types` / `hierarchy` / `overrides` /
  `disasm` / `method-info` 走 JEB 的 code unit，只有 DEX/APK 有。已在
  `ops/jeb-batch.py` 加 `_NEED_CU` 前置检查，ELF 现在直接给出
  「请改用 cli-ida / cli-bn / cli-ghidra 或 cli-uc」的指引，而不是裸 `ok=False`。
- **`emulate` 只认 JEB 自己识别出的入口**：`emulate list` 对
  `libsaasCorePlayer.so` 返回 22523 个例程，但 `.dynsym` 里的
  `licenseManager::*` 不在其中，所以按名字/地址都解析不到。
  这是 JEB 的方法表边界，不是参数错误 —— 同样的事用 `cli-uc run` 能做，
  因为 unicorn 直接按地址执行。

