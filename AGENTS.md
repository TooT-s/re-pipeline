# AGENTS.md — workspace rules for AI agents

## 0. 先读这一节：这是逆向工程工作区

**这个工作区的主题是逆向工程，不是普通写代码。** 分布在磁盘根目录的项目里，
`.apk` / `.so` / `.exe` / `.dex` / `.i64` 才是主要素材；`ops/` 是驱动层，`corpus/`
是样本库。**在写任何脚本之前**，先看下面这两条命令能不能用——大概率能，
而且比你自己拼命令行快一个数量级。

### 0.1 一条命令看到全部后端

```powershell
# MCP 侧（推荐）：11 个后端 / 216 个动词，0.3 秒内省，不 spawn 任何进程
stack_list({})                              # 后端清单
stack_list({ backend: "cli-ida" })          # 某后端的元数据
stack_help({ backend: "cli-uc", tool: "sturb" })   # 该工具的 inputSchema —— 先 help 再 call，别猜
stack_call({ backend: "cli-uc", tool: "sturb",
             args: { binary: "<so>", min_len: 8 } })
stack_chain({ steps: [
  { backend: "cli-ida",  tool: "funcs",      args: { binary: "<exe>" } },
  { backend: "cli-ida",  tool: "decompile",  args: { binary: "<exe>", target: "0x401000" } },
] })                                        # 顺序多步，遇错即停
```

等价 CLI（脚本里用，或在 MCP 未启动时）——**注意文件名是下划线 `cli_backends.py`**：

```powershell
python ops/cli_backends.py list                       # 全部后端 -> 动词
python ops/cli_backends.py list -v                    # 带上驱动名 / 超时 / 备注
python ops/cli_backends.py schema cli-uc sturb        # 该动词的 JSON Schema
python ops/cli_backends.py call cli-uc list '{"binary":"<so>","limit":3}'
python ops/cli_backends.py call cli-uc sturb '{"binary":"<so>","min_len":8}' --envelope
python ops/cli_backends.py selfcheck                  # 注册表 vs 驱动源码一致性
```

### 0.2 后端清单（这才是本工作区的真正工具面）

| MCP 后端 | 驱动 | 动词 | 什么时候用 |
|---|---|---|---|
| `cli-ida` | `ida-batch.py` | 18 | IDA GUI 已连（8737）：反编译、xref、microcode、ctree、lvars、deobf、patch |
| `cli-idalib` | `ida-lib.py` | 28 | **headless IDA**（不用开 GUI），含 disasm/insns/operands/flowchart |
| `cli-ghidra` | `ghidra-batch.py` | 32 | Ghidra：funcs/methods/search/decompile/IR/datatypes/bookmark |
| `cli-bn` | `bn-batch.py` | 36 | Binary Ninja：ssa/mlil/cfg/stack-layout/calling-conv/defuse/expr |
| `cli-jeb` | `jeb-batch.py` | 32 | JEB：dex 反编译、emulate、find-dynamic-library、unpack |
| `cli-jadx` | `jadx-batch.py` | 30 | jadx：smali/resources/components/nodes-at/method-detail |
| `cli-kuna` | `kuna-batch.py` | 8 | Kuna：轻量 decompile |
| `cli-triage` | `triage-batch.py` | 9 | **入口必跑**：capa/floss/die/yara/goresym/de4dot/apk |
| `cli-android` | `android-batch.py` | 10 | adb：decode/build/sign/devices/frida-ps |
| `cli-angr` | `angr-batch.py` | 7 | 符号执行 |
| `cli-uc` | `uc-batch.py` | 6 | **unicorn 模拟**：`list`/`run`/`sweep`/`hunt`/`plt`/`sturb` |

**为什么值得用（实测，不是设计承诺）**：`cli_call` 返回**结构化 JSON**
（`{ok, verdict, exit, json, stdout, stderr_tail, argv}`），不用你 `json.loads` 一段
字符串；参数经 schema 校验，拼错立刻报 `does not take 'xxx'; accepted: ...`；
`--envelope` 给出 pass/partial/fail 判据。同一次 `sturb` 调用走 MCP **2.51 秒**，
而手工比参数、处理输出编码、解析 JSON 通常要 5-10 轮工具调用。

**`stack_list({})` 的 `note` 字段是血泪教训，别跳过它。** 每个后端的坑都写在里面，
下面是最容易踩的几条（2026-12-06 实测抄录）：

- `cli-idalib`：**所有动词先 stage_copy**，因为 IDA MCP 占着样本时 idalib 打不开；
  写动词默认 dry-run，必须 `--apply` 才落盘。
- `cli-triage`：`floss` 的 vivisect 后端**非确定性崩溃**（同一 notepad.exe 连跑三次
  → `0xC0000005` / 0 / 0），已内置 `--retries 3`，全崩才算 unknown；
  `floss` 的 `--only` 必须写在 sample **之后**（`nargs='+'` 会吞掉路径）；
  `de4dot` 对非 .NET 会抛异常且 rc 是 4e9 级无符号，应判 `applicable=false`；
  `capa` 对本机样本常 0 命中，**0 命中是结论不是失败**。
- `cli-kuna`：**不要打开项目**，SLEIGH 规格编进二进制；函数名不存在是
  `rc=1 + 合法 JSON(unknown)`，不是失败；`strings` 默认 `--termination nul`，
  否则 `.text` 机器码会混进字符串列表。
- `cli-android`：`build` 产物**必然未签名**（apktool 不签名），`verify` 报
  `applicable=false` 是结论；`adb devices` 空列表 = 模拟器没开，记 not-applicable；
  `frida-ls-devices` 无设备时会**挂死**（实测 >60 s），硬超时 20 s 记 unknown。
- `cli-jadx`：**CLI 层按产物判 verdict，不信 exit code**（84 class errors、exit 1、
  却产出 5169 个文件）；`rename-variable` 用两遍法。
- `cli-bn`：`xrefs` 与 `refs-from` **形状不对称**（前者给 `ReferenceSource`，
  后者给裸 `int`）；~4 ms/函数（12.6 s 加载之后）。
- `cli-jeb`：真反编译路径是 `decompileClass(sig, DecompilationContext)` +
  `getDecompiledClassText(sig)`。
- `cli-uc`：存在的理由是 **JEB 的 EEmulator 跑不了 arm64 的
  `mrs xN, tpidr_el0`**（stack canary 序言），报 `eval() fails: untranslated
  instruction @ <ea>`；系统 unicorn 能正确执行。它会自动把未重定位的 PLT 外部调用
  （`br x17`）当返回 0，并自动补未映射读页。
- `cli-angr`：必须用 `angr-venv` 解释器。

**`stack_chain` 遇错即停**，适合「上一步的输出决定下一步参数」的场景。不要用它跑
互不依赖的任务——那种情况应该并行调 `stack_call`。

### 0.3 样本库：不要用单个样本下结论

```powershell
python ops/samples-batch.py index                  # F-Droid 索引（走清华镜像，6 秒 / 79MB）
python ops/samples-batch.py plan --abi arm64-v8a --native-only --limit 20
python ops/samples-batch.py fetch                  # 按 plan 下载，逐个 sha256 校验，断点续传
python ops/samples-batch.py so                     # 从 APK 抽 arm64 .so → corpus/native/arm64-v8a/
python ops/samples-batch.py exe                    # PE 样本（MSVC/MinGW/.NET/NSIS 各一种特征）
python ops/samples-batch.py stat                   # 盘点（离线）
python ops/samples-batch.py verify                 # 重算全部 sha256，抓篡改/损坏
```

已建库状态见 §0.5。**新样本先 `verify` 再用**——判据建立在被替换的二进制上是最贵的错误。

### 0.4 逆向纪律（都是这个工作区用血换来的）

1. **判据要有阳性对照**。阴性结论的价值上限 = 判据的阳性验证强度。没造出对照之前，
   「工具说不是 X」和「工具坏了」在证据上**完全等价**——2026-12-05 就是这样发现
   `ida-batch.py` 的 `m_goto` 只取了 `mop_z`、33 条边全丢却一路输出 `verdict: clean`。
2. **一个 bug 可以整段失效而不留痕迹**。块数、边数、圈复杂度都能是合理数字，
   而结论全错。看判据的**输入量**（`verdict_basis`），不要只看结论。
3. **阈值必须标定**。同一个时期凭感觉定的阈值和写坏的统计会互相自洽，谁都发现不了对方。
4. **先 triage 再深入**：`cli-triage` 的 `capa`/`floss`/`die`/`yara` 决定值不值得花时间，
   别一上来就 `decompile` 整个 bin。
5. **`--envelope` 是判据，不是日志**：`pass`/`partial`/`fail` 决定下游能不能按退出码门控。
   `assert_unknown`（前提没建立）与 `assert_not_applicable`（结构上不适用）**不能混用**，
   混用会把「判据完全成立」误读成「没验完」。
6. **改 `ops/` 前先 `git init` 的白名单仓库**（工作区 20GB 不能整仓纳入，
   见 `.gitignore`）。改动走「开分支 → 单独改 → gate 通过 → 合并」，
   gate 必须是**输出比对**，不是「没报错就算过」。

### 0.5 现状（2026-12-06 04:25）

样本库已建成并压测过一轮：

| 桶 | 数量 | 体积 | 校验 |
|---|---|---|---|
| `corpus/android/` APK | 60 | 490.5 MB | sha256 全通过 |
| `corpus/windows/` 真 PE | **2** | **3.3 MB** | sha256 全通过 |
| `corpus/windows/` 分发包 ZIP | 3 | 493.7 MB | sha256 全通过 |
| `corpus/native/arm64-v8a/` .so | 138 | 81.0 MB | 138/138 是 aarch64 |

- 来源：F-Droid（清华 TUNA 镜像，5094 应用 / 2996 含 native code）+ 5 个公开
  下载条目（其中 2 个是真 PE：7z2408-x64.exe / putty.exe；另 3 个是**分发包
  ZIP**：notepad++-portable.zip / SysinternalsSuite.zip / PowerShell-7.4.6-win-x64.zip）。
- **`stat` 于 2026-12-08 改为按真实 magic 分桶（commit `9271b12`）**：原实现完全
  信任 `manifest.items[*].kind`，而 `cmd_exe` 对 PE_SAMPLES 5 条一律写
  `"kind": "pe"` —— 于是报 `pe n=5 / 497.1 MB`，真相是 **2 / 3.3 MB**：计数虚高
  2.5x、体积虚高 **149.3x**。现在新增 `_magic_kind()`（magic 优先，扩展名只在
  zip 内区分 apk；`MZ` 必须叠 `PE\0\0`@e_lfanew 才算 pe，否则 `mz-stub`），并把
  「声明与真实不符」作为 `declared_wrong` 字段 + `assert_note` **持续报出来**。
  gate `tmp/gate_magic_kind.py` **PASS 31 / FAIL 0**，六分支各有人造阳性对照
  （库里只覆盖 pe/zip 两支，apk/so/mz-stub/other 零样本 —— 不造对照，
  「它认得 apk」就是未验证的声明）。
- **`cmd_exe` 仍写 `"kind": "pe"`**（历史 manifest 已按此归档，改它会让 `verify`
  的 65 条对不上）；分发包的 `kind` 留到下次重跑 `fetch` 时修，`declared_wrong`
  会一直把这件事报出来。
  `corpus/manifest.json` 是真账（65 条），已纳入 git；二进制不入 git，靠它复现。
- **压测结论见 [reports/sample-stress-findings.md](reports/sample-stress-findings.md)**：
  138 个真实 .so 翻出 1 个真缺陷（空符号表被当成 error，已修 → `fix/hunt-empty-candidates`），
  并证明 **`hunt` 的命中判据在本库上误报率 100%**（唯一 hit 来自 `mersenne_twister_engine`，
  伪随机数被报成"藏着明文"）。
- **`hunt` 的命中判据已修（2026-12-07，commit `533cd01`），而且是两头都坏**：
  判据太松（`strs` 非空就算命中，minlen=4 每 MB 约 7400 个假阳性）**并且**
  收集太窄（`on_write` 只看单次 store，`strb` 逐字节写 size=1 < minlen=4，
  逐字节拼出的明文永远收不到 —— 那正是 sturb 混淆的形态）。现在用
  `_sturb_score`（词表/URL/语言结构三选一，`--hunt-min-score` 默认 3）判命中，
  并把写入区间合并后整体重读。全库复测：命中 1 个，是 libsodium 的
  `expand 32-byte k`（Salsa20 sigma 常量，真串）；被拒 64 个唯一串全部 0 分。
  **报告里「换 seed 跑两遍」的建议是错的**——unicorn 确定性，两次运行完全一样。
  阳性对照是人造样本 `tmp/hunt_positive.so`（`tmp/make_hunt_positive.py` 用
  struct 手拼 arm64 ELF，无 NDK 也能造），33 次 `strb` 拼出已知明文。
  用它的输出前先读 [reports/sample-stress-findings.md](reports/sample-stress-findings.md) §8。
- `sturb` 已全库压测并**修好判据**（→ `fix/sturb-score`，已合并）：原来只数一份 44 词硬编码
  词表，阳性对照证明 `SELECT password FROM ...` 100% 正确还原却被丢弃（score=1 < min_score=3）。
  现改为「词表 | URL 方案名 | 语言结构」三选一 + 解码结果不得含 `\x00`。
  四段 gate 全 PASS：自造 25 条 24/25、**金标准 7/7**（`libsaasCorePlayer.so` 上报告人工确认过
  的 7 条密文，delta 与长度逐条吻合）、全库误报 **1 个唯一串**（`OuSy[w_zavcx`，跨 2 库 ×
  2 个 minlen = 4 行）、138 库扫描面逐样本不变。
  诚实边界：**判据修好后 corpus 138 库上并没有多检出真串**（全库 n=2，两条都是同一误报串
  `OuSy[w_zavcx`）——逐字节 `sturb` 是对 `libsaasCorePlayer` 定向使用的手法，不是编译器共性。
- `sturb` 的 **envelope 判据**也已修（→ `fix/sturb-verdict`，已合并）：原来 137/138 个库报
  `verdict=fail` / `exit=1`，因为「解出至少 1 条字符串」对阴性样本恒 fail —— 而「这个库没有
  这类混淆」是**正确结论**。现按前提分档：无槽位 / 无连续段 / 无 `ldrb->sub` 环 都判
  `not_applicable`；有环但默认 delta 未命中判 `unknown`（partial/exit 2，诚实的不确定）；
  加 `--sturb-exhaustive` 穷举 256 个 delta 仍 0 命中才降为 `not_applicable`（**证明不存在**）。
  138 库分布：`fail/rc1` ×137 → **`pass/rc0` ×126 + `partial/rc2` ×12**；金标准仍 7/7。
  三个量不要混：`funcs_with_sturb`（含零散槽位，历史指标，改了会让基线失效）、
  `funcs_with_runs`（其中存在连续段的那部分，只有它进解码）、`n_delta`（有解密环，是嫌疑
  不充分 —— 12 个 partial 穷举 256 delta 后真漏判 0 个，`ldrb->sub` 在 base64/CRC/哈希里遍地都是）。
- `ops/` 49 个已注册 .py；`uc-batch` 实测：`sweep --budget 40` **26.89 s → 0.77 s**，
  `build_uc` **635 ms → 3.4 ms**。已放弃的审计脚本收在 `ops/_abandoned/`（只入库 README）。
- 已知未做：`sturb_scan` 对「完全 strip 且无 `.eh_frame`」的库静默返回 `funcs=0/n=0`
  （本库 138 个里 0 例，是理论情形而非已观测缺陷）；**PE 侧只跑了 `die`，而且是 2 个
  真 PE**（`7z2408-x64.exe` / `putty.exe`）—— 原措辞「5 个 PE 只跑了 `die`」是错的，
  那 5 条里有 3 条是分发包 ZIP，见本节上面的 magic 分桶。
  （`hunt` 的命中判据已于 2026-12-07 修好，见上。）
- **60 个 APK 的 dex/Java 侧已于 2026-12-08 压测并修好一个真缺陷**（commit `2f43474`，
  分支 `fix/dex-legal-bytes`）。`_dex_headers` 原写 `legal = hsize + d_size`，漏掉
  `data_off - hsize` 那一整段 ID 表，于是 `appended_bytes = zip_size - legal` 把
  **正常 APK 的 ID 表**当成「壳追加上去的加密载荷」：
  - 72/72 个 corpus dex 同时满足 `naive != decl` **且** `true == decl`（答案唯一）
  - 修前 60/60 无壳 APK 都印「另外 N MB 是壳追加上去的」，虚报合计 **48.8 MB**
  - 判别力反而变好：正常样本 `rA` 从 0.671–0.875 变成**恰好 1.000**，壳 0.0676
    → 分离度 10.9x → **14.8x**；壳样本改后仍 `fail`（没漏判）
  - gate `tmp/gate_dex_legal.py` **PASS 20 FAIL 0**；全量回归 60/60 `rA=1.000`、
    `appended=0`，`biz=0` 恰好 7 个（与驱动注释逐字吻合）
  - 新增 `ids_bytes` 字段把 ID 表单独暴露，证据里能区分「ID 表」与「真追加」
  - 修这个缺陷时我自己又犯了两个错，都留档在 commit message 里：语义方向判反
    （把壳的签名 `legal < decl` 判成 unknown）、`mode="eq"` 该写 `"equal"`
    （`_compare` 落到兜底 False，被 record 的矛盾守卫抓成 fail）

### 0.6 格式家族碰撞（2026-12-13）：`cli-bn` 在 zip 容器上曾「解析成功但对象错了」

新增 gate `tmp/gate_format_family_collision.py`（**PASS 7 / FAIL 0 / NOTE 1**）堵了一个
跨家族的缝隙：`.so` 侧的 `gate_backend_collision.py` 只比 ida/idalib/ghidra/bn 的 funcs，
APK 侧的 `gate_apk_collision.py` 只比 jeb/jadx 的类表，于是「native 前端被喂进 zip 容器」
两侧都没人管。

实测（`app.smallthingz.reverb_10.apk`，2 226 148 B，magic=`PK\x03\x04`）：

```
cli-ghidra   format="Android APK"           fn=14997   by_section={"method_bytecode": 14997}
cli-idalib   format="APK Android Package"   fn=14997   by_section={"CODE": 14997}
cli-bn       view="Mapped" arch="x86"       fn=488     by_section={"<segment: 0x0-0x21f7e4, r-x>": 488}
```

Ghidra 与 IDA 各自走 **DEX 加载器**（段名是加载器自己起的），两家独立内核报同一个数字。
`cli-bn` 把 zip 当裸二进制猜成 x86，报 488 个「函数」、24575 条「字符串」，
信封仍是 `verdict=pass`（断言只有一句「函数数 >= 1」）。

**真值只能来自独立实现。** `method_ids_size=18447` 是「被引用的方法总数」（含外部库），
不是函数体数；手写 `class_data_item` 解析器本轮**错了三次**，每次都给出「看起来合理」的
数字（`string_ids_off` 写成 `0x38`——那是 size，off 在 `0x3C`；把 `method_idx_diff` 当
绝对值——dex 里是差分累积；修正后又叠加重复）。真值用 **androguard 4.1.4**
（`D:/python.exe`）：`total methods=15307`、**`methods w/ code=14997`** —— 与 ghidra/idalib
**逐位相同**。差 310 是 `code_off==0` 的 abstract/native，没有函数体就没有函数。
**「两家数字相同」不是判据**（可以一起错），「两家 == androguard 独立计数」才是。

**已修**（`ops/bn-batch.py`）：新增 `_container_kind(path)`（magic 判 image/archive/other）
与 `build_payload(..., binary=None)` 里的 `container` / `not_an_image` 标注；
`evaluate()` 的 `mode=="info"` 分支在 `payload["not_an_image"]` 存在时改判
`assert_not_applicable("作为可执行映像解析")` + `cap(0,0)`，不再让「非零计数」冒充
「结构成立」。修后同一 APK：`container={"kind":"archive","detail":"zip container (magic 504b0304)"}`，
断言 `mode="not-applicable"`，与真 ELF 上的 `view=ELF arch=aarch64` 形成阴性对照。

**踩过的坑**：第一次修把 `target` 当路径传进去，而 `target` 是**第二个位置参数**
（decompile 的函数名 / script 的脚本路径），对 info/funcs 是空串 —— `_container_kind("")`
报 `read failed: No such file or directory: ''`，缺陷原地不动。真路径在 `args.binary`。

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

## 1. Code & documentation search: route it, never dump it

Two local engines are mounted. Pick **one** per question — the router beats asking both
(§1.1: the union costs 2× tokens for one extra hit).

- **XERJ** (`xerj` MCP, `http://127.0.0.1:9200`) — ES-compatible index, definition-first
  lexical ranking, structured DSL, durable across sessions. Covers what is autoindexed
  (§2).
- **semble** (`mcp__semble__search` / `mcp__semble__find_related`) — tree-sitter chunks +
  static code embeddings + BM25/RRF, then a code-aware re-rank. Indexes any path on
  demand (~3 s for 280 files, cached per session), so it also reaches folders XERJ never
  indexed.

| Need | Use | Not |
|---|---|---|
| "Which code implements X", plain words, unfamiliar tree | `mcp__semble__search` (`query` + `repo`) | grep across the tree |
| What does symbol `foo` look like (go-to-definition) | `xerj_def` | `grep "foo"` |
| Other implementations / callers / tests of a known anchor | `mcp__semble__find_related` (`file_path`+`line`) | manual reading |
| Value/name match, or a tree XERJ has not indexed | `xerj_search` (plain query, `index: *-docs`) | grep |
| Many IDs/questions at once | `xerj_batch_search` | looped greps |
| Structured filter (field=value, date range) | `xerj_search` with `query_dsl` | grep + manual filtering |
| What fields exist in an index | `xerj_map` | guessing column names |
| Memory across sessions | `xerj_memory_store` / `xerj_memory_recall` | re-reading everything |
| Exact literal / regex, or the file is already open | `grep` tool, then `read` | another search engine |
| More than ~20 lines of output | 先 `\| wc -l` / `\| head`；只读才 `ctx_execute`（§4） | 把原始结果整段倒出来 |

Rules of thumb:

- **One engine, then read.** Both return `file:line`; open the file and read that region.
  Do not re-run the same query on the other engine "to be safe" — that is the union
  strategy, which measured 2× the tokens for a single extra hit.
- **semble is the first call for unfamiliar code**; `xerj_def` is the first call when the
  symbol name is already known — known-symbol questions are where XERJ wins outright.
- **grep is still correct** for an exact literal/regex, a file you already have open, or
  code changed since the last index (neither engine sees uncommitted edits until it
  reindexes).
- XERJ hits carry `path:match_line` — cite as `file:line`. semble returns `file_path` +
  `start_line`/`end_line`; cite the same way, and treat its `score` as relative within one
  response only (~0.01–0.02, not a probability).
- Index names follow the autoindex prefix: pass an `index` pattern (`*-docs`, `plugs-*`);
  the default `ax-*` matches nothing here. An `index_stale` hint means re-run
  `xerj autoindex <folder>` before concluding something is missing.

### 1.1 Measured division of labour (n=17, `plugs` corpus, k=10)

From `reports/semble-vs-xerj-bench.md` — quote these, do not re-derive by feel:

| Engine | hit@1 | hit@5 | hit@10 | median tokens | latency |
|---|---|---|---|---|---|
| semble | 12/17 | 14/17 | 16/17 | 1 984 | 1.6 s CLI (~2 ms warm) |
| `xerj_search` | 9/17 | 14/17 | 15/17 | 5 733 | 0.59 s |
| union of both | 12/17 | 15/17 | 16/17 | 7 538 | — |
| grep + read | 12/17 | — | — | 32 518 | 5 rounds |

- Natural language: semble wins rank 1 (3/8 vs 0/8) at a quarter of the tokens.
- Known symbol: `xerj_def` wins (9/9 at rank 1, 1 714 tokens).
- **`xerj_semantic_search` is not usable on this node**: `xerj_map` reports
  `semantic_text` coverage 0.005 (14 of 2 849 records), so that arm silently degrades to
  lexical + definition boost. Use `xerj_search` there; send true semantics to semble.
- semble `content` default is `code`. With `all`, docs and config reach the top 5
  (observed `docs/02-Usage.md`, `conf/001-settings.json`) without changing rank 1; even
  with `code` a stray `.json` can appear. Pass `content: "all"` only when hunting prose.

semble install notes (all three failures were real):

- The MCP server is `semble` **with no subcommand** — `cli.py` dispatches only
  `search|clear|find-related|file-types|savings|install|uninstall`, and `semble mcp`
  fails with `unrecognized arguments: mcp`. It is registered in `~/.claude.json`
  `mcpServers` and picked up live by the overall-mcp scanner (no DSH restart).
- `HF_ENDPOINT=https://hf-mirror.com` is required in its env: `huggingface.co` is
  unreachable here and the server checks the model repo at startup.
- It needs the `semble[mcp]` extras (starlette/uvicorn/sse-starlette/mcp), else it exits
  with `MCP dependencies are not installed`.

## 1A. GitHub: always `ops/gh-batch.py`, never the built-in plugins

**This is not a preference, it is the only route.** `dsh-github-repo-search` is disabled
and `dsh-free-search`'s `github` platform is removed from the profile
(`~/.dsh/profiles/desktop/cordis.patch.yml`, `web-search-free.config.platforms`), so
`platform_search(platform="github")` no longer answers. Do not re-enable either one to
"just look something up".

| Task | Command |
|---|---|
| Search repos (any size, past the 1000 cap) | `python ops/gh-batch.py crawl "<query>" --index-dir tmp/gh-idx` |
| One page, when 100 results are genuinely enough | `python ops/gh-batch.py search "<query>" --per-page 100` |
| Look at a query string before spending requests | `python ops/gh-batch.py plan "<query>" --pages 3` |
| Repo metadata + README | `python ops/gh-batch.py fetch owner/name` |
| Pull source (git, auto codeload fallback) | `python ops/gh-batch.py clone owner/name[@ref] --dest tmp/repos` |
| Many repos at once | `python ops/gh-batch.py clone "a/one,b/two c/three@v1.2.0" --archive-only` |
| Code / issues / commits | same verbs with `--kind code` / `issues` / `commits` |
| Quota state | `python ops/gh-batch.py rate` |
| Where the token comes from (never prints it) | `python ops/gh-batch.py token --envelope` |
| Extend / stat / list an existing index | `python ops/gh-batch.py index --index-dir tmp/gh-idx` |
| Merge a JSONL you already have into an index | `python ops/gh-batch.py index --rows-from rows.jsonl --index-dir tmp/gh-idx` |
| See the exact query string a crawl would send | `python ops/gh-batch.py query "<query>" --pages 3` |

`index` 一个动词三种入参：`--rows-from` 并入文件、`--index-dir` 增量更新、
无入参则读 `DEFAULT_INDEX` 做统计。`rate` 看配额，`token` 只看**来源与指纹**，
两者都不打印密钥。

### 1A.0 MCP 入口（`mcp__gh__*`，6 个工具）

同一个内核还有第二种调用形态：`ops/gh-mcp.py` 把它包成 stdio MCP server，注册在
`~/.claude.json` 的 `mcpServers.gh`（`overall_mcp_scan` 实时发现，无需重启 DSH）。
**必须用 `D:\python.exe`** —— 系统 python 没有 `mcp` 包（实测 `ModuleNotFoundError`），
而 `gh-batch.py` 本身纯 stdlib，两个解释器都能跑。

| 工具 | 对应 CLI | 什么时候用它而不是 CLI |
|---|---|---|
| `gh_plan` | `plan` | 纯本地估算窗口/请求数，零网络。最安全，先探路。 |
| `gh_search` | `search` | 要结构化返回（rows 已归一、默认截断自曝）时 |
| `gh_crawl` | `crawl` | 同上；**但要先算时间**（见下） |
| `gh_clone` | `clone` | 要 `status/via/files/caveats` 逐仓库结果时 |
| `gh_fetch` | `fetch` | 要看 README 但不想落盘 |
| `gh_rate` | `rate` | 查配额。**别循环调**，看 `retry_after_ms` |

外壳只做参数翻译 + 结果归一化，一条判定逻辑都没搬（阈值/退避/窗口二分仍在
`gh_batch_lib`）。所以 **`verdict` 与 `stop_reason` 是 CLI 的原判**，不是外壳算的：
真机验证 `gh_fetch` 不存在的仓库 → `verdict=partial exit=2`，因为 404 既可能是
「仓库不存在」也可能是「私有库没权限」，CLI 判 `unknown` 是对的。

**MCP 客户端的超时比 crawl 短。** 实测 `language:python --min-stars 5000` 收到
2382 个唯一仓库、25 个窗口、0 次截断，**耗时 131.4 秒**；同样的调用走 MCP 会被
客户端自己的请求超时掐断（`Error: Request timed out`）。所以：

- 小爬取（十几秒内，如 `language:zig --min-stars 9000` → 0.9 s / 5 条）走 MCP 没问题；
- 大爬取先 `gh_plan` 看 `eta_seconds`，超过约 60 秒就用 **CLI + 后台 job**
  （`ops_bash` 的 `run_in_background`，再 `job_output` 收），别指望 MCP 扛住。

判据：`tmp/gate_gh_mcp.py`（PASS 35 / FAIL 0，不碰网络）与
`tmp/mut/run_mutants_gh_mcp.py`（KILLED 7 / SURVIVED 0）。后者有两个变异体第一轮
存活，处置不同，别当成一回事：`false-becomes-flag` 是**等价变异**（去掉
`or val is False` 后 `False` 仍走 `isinstance(val,bool)` 分支、`if val:` 为假而不追加；
实测 9 种取值 0 差异）→ 换成针对 bool 分支的变异；`drop-stderr` 是 **gate 的真缺口**
（只在空 stdout 路径验 stderr，正常路径 case 全是 `stderr=""`）→ 补判据后杀掉。

Always add `--envelope` when a script will read the result: it prints
`{verdict, payload, envelope}` and `payload.stop_reason` distinguishes
`complete` from `quota` / `secondary_limit` / `transport` / `capped` — never report a
crawl as complete without checking it. Add `--print-rows` or `--out FILE` to see rows
(otherwise only counts come back).

Skill (read before a non-trivial run): `github-batch-search-crawl` in
`~/.dsh/skills/github-batch-search-crawl/`.

### 1A.1 Mainland-China network: assume it fails intermittently

Measured on this box. The raw measurements live in the source, next to the constants
they justify, and the full narrative is in the skill's own reference
(`~/.dsh/skills/github-batch-search-crawl/references/gh-crawl-internals.md` —
§4 for 403-vs-transport classification, §5 for truncation/`TransportError`, §8.2 for
the three misleading artefacts that once made "git is broken" look like a network fact).
Read them there rather than trusting this summary:

| Fact | Where the evidence is |
|---|---|
| IP-level intermittent blocking, interleaved A/B table | [ops/gh_batch_lib.py:447-461](ops/gh_batch_lib.py#L447-L461) |
| Transport retries + `per_page` degradation | [ops/gh_batch_lib.py:437-445](ops/gh_batch_lib.py#L437-L445) |
| gzip 7.8× measurement (ok=4/断=2 → ok=6/断=0) | [ops/gh_batch_lib.py:1064-1069](ops/gh_batch_lib.py#L1064-L1069) |
| `--archive-only` 存在的原因（TLS 层被重置） | [ops/gh-batch.py:595-604](ops/gh-batch.py#L595-L604) |

Treat every rule below as a fact, not a hedge:

- **`github.com`/`api.github.com` close for minutes at a time.** curl (Schannel) and
  python urllib were refused *and* recovered together in an interleaved A/B, so this is
  source-IP blocking, not TLS fingerprinting and not client-specific. No client setting
  fixes it; only waiting crosses the window.
- **`git clone` against GitHub is usable but not reliable.** After the 404 fix it was
  12/12 clean, then hit `Failed to connect to github.com:443 after 21109 ms`. For a batch,
  pass `--archive-only` (codeload tar.gz) — it skips git's long hang and fails fast.
- **Big search pages truncate.** A ~555 KB `per_page=100` response aborted mid-body about
  50 % of the time (`IncompleteRead`). The lib retries, then degrades `per_page`
  (100 → 50 → 25) and records `truncations[].degraded_to`; a `stop_reason: transport` at
  `per_page=25` means the window really is closed, so wait rather than retry.
- **Do not loop on `rate` or `403`.** `payload.retry_after_ms` is the only honest wait.
- Fetching a single file: prefer
  `https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>` or the codeload tarball
  over the HTML page (HTML search is 10 results/page, 4–6.8 s, and 404s past page 100).

### 1A.2 Answers the CLI can lie about (cold audit 2026-12-11, all five fixed)

A cold read-only audit (`RUN-20261211T090142Z-e6f29e`) found five ways `gh-batch.py`
reported something it had not actually established. Each was verified independently
before fixing, and each now has a gate assertion **plus** a mutant that fails the gate
when the fix is reverted. Do not "simplify" any of these back:

- **`Authorization` is stripped on cross-origin redirect** by `_CrossHostAuthStrip`,
  which compares the `(scheme, hostname, port)` triple. stdlib copies headers put in
  `headers[...]` onto the 302 target, so the token used to reach any host the redirect
  named. Compare the **triple**: comparing only `hostname` lets `127.0.0.1:10395 →
  :10396` through (measured). The token stays in `headers[...]`, not
  `add_unredirected_header` — the latter is not copied on *any* redirect, including a
  same-origin missing-slash 301, which turns a leak into a silent 404 on private repos.
- **One outbound seam: `open_request(req, timeout=)`.** Every HTTP call goes through it
  (`_opener()` + `build_opener`, never `install_opener`). Patching `urlopen` in a test
  cannot see redirect behaviour — that is exactly how the leak survived 356 checks.
  Assert on the seam or on a real two-port local server, never on a `urlopen` stub.
- **`incomplete_results` is never silently dropped.** GitHub flags a search response as
  partial; `search` and `crawl` both fold it into `stop_reason="incomplete"`. Fold it
  **before** the payload dict is built, or the report still says `complete`.
- **`--ref` is honoured by `fetch` and `clone`**, and `clone` writes it back into the
  repo spec (`sp["ref"] = ref`) so the git path and the codeload fallback pull the same
  snapshot. Verified end-to-end: `clone ... --ref v14.0.0` lands `package.json`
  `version = 14.0.0`.
- **`stop_reason` is derived from structured fields, never from message substrings.**
  `QuotaStop` carries `action`/`status` and exposes `is_rate_limit` and `stop_reason`
  (`quota` / `secondary_limit` / `upstream` / `invalid` / `notfound` / `fail`). The old
  `"限流" in str(exc)` guess was wrong in all three directions tested — a 5xx storm
  reported as rate limiting, and real throttling reported as invalid.
- `_TERMINAL_STOPS` is the only interrupt set in `bisect_crawl`; adding a new
  `stop_reason` value without adding it there makes a crawl spin through every
  remaining window after a fatal error.

Reproduce the whole thing with `python tmp/gate_gh_batch.py` (currently **PASS 455 /
FAIL 0**) and `python tmp/mut/run_mutants2.py` (every mutant must be KILLED; currently
**17/17**). A mutant
that keeps surviving is not a gap in the suite — the last one turned out to be dead
code (`unredirected_hdrs.pop`, unreachable because stdlib never copies that dict
across a redirect); find out which it is before adding assertions.

**2026-12-13 补**：`tmp/mut/run_mutants.py` 的 `tar-drop-dotdot` 与 `extract-no-inside`
长期 SURVIVED，查明**不是缺口而是样本分不出两层闸**：`safe_extract_tar` 有两条互不覆盖
的越界闸（① 字面 `..` 检查、② 落点 `_inside(target)` realpath 归一后比较），而原来的四条
阴性对照（`myrepo-main/../evil.txt` 等）**两道都命中**，删掉任一条另一道还在兜。补两个各自
恰好只命中一道的场景才形成判别力：

- `r/a/../b.txt` —— 含 `..`（① 拒），归一后仍在 `<dest>/r/b.txt`（② 放行）
- 目标目录里**预置**一条指向外部的软链 `esc`，成员写 `r/esc/pwn.txt` —— 路径无 `..`
  （① 放行），realpath 落在目标外（② 拒）

第二条必须真造软链；Windows 建不出来时记 **SKIP 而不是 PASS**（没造出前提就声称拦住了
是假绿）。两条补完 → gate **PASS 428 / FAIL 0**，`run_mutants.py` **KILLED 7 / SURVIVED 0**。

**2026-12-14：`rate` 动词报「读到了配额」却说自己没验完。** `cmd_rate` 成功分支只记了
`assert_note`（凭据轨迹、配额摘要），而 `Evidence.only_notes()` 的设计是「整条信封只剩
note 型断言 = 什么都没真验」→ `verdict()` 降 `partial`、`exit 2`。实测 `rate --envelope`
在 HTTP 200、search 30/30、7 条断言全 pass 的情况下输出 `verdict: partial`。这是**判据
缺失**而不是判据过严：成功路径本来就有真值可判（HTTP 必须 200；`search.limit` 必须 > 0）。
修法 = 补两条真断言（`record(..., mode="equal")` + `assert_count(rl["limit"], 1, ...)`），
配额耗尽时补 `assert_unknown`（前提成立、可用性未建立 → partial 是对的）。真机验后
8 条断言、`verdict: pass`、exit 0。

`cmd_rate` 是**离线可测**的：`ops/gh-batch.py:126 build_transport(args, ev)` 是唯一的
出网接缝，monkeypatch 它注入一个只实现 `json(path, allow_cache=True)` 的假对象即可。
gate 里四个 case 分别覆盖 200+完整配额→pass、200+空 resources→fail、200+配额耗尽→
partial、403→partial；四个变异体（去掉 HTTP 断言／配额断言退化成 note／耗尽不判
unknown／读不到也记成功）各自打掉**不同的** case，所以是有判别力而不是整体碰巧变红。
注意两个 API 细节：`Evidence.verdict` 与 `exit_code` 都是 **`@property` 不是方法**
（写 `ev.verdict()` 会得到 `TypeError: 'str' object is not callable`）；`gh-batch.py`
靠 `from recli import Evidence` 才使 `m.Evidence` 可用（`gh_batch_lib` 里没有）。

**2026-12-14：`token` 是 `rate` 的孪生缺陷**（同一个 `only_notes()` 机制）。
`cmd_token` 把来源与指纹 `len/prefix/fp` 全记成 `assert_note`，真值都在 payload 里，
信封却只剩 note 型断言 → 实测 `found=true
source=dsh:overall-mcp/github-auth.json fp=295efdbabe2f` 仍报 `partial`/exit 2。
修法：命中时 `assert_count(fp["len"], 1, ...)` + `assert_nonempty(fp["prefix"], ...)`，
全 miss 时 `assert_unknown("凭据存在", ...)`。gate 里**双向**验（有→pass/exit 0；
强制全 miss→partial/exit 2），只测一边等于没测。**形状**：`assert_note` 恒 pass，
凡「读到了真值」都必须落成断言，否则成功会被报成没验完。

**2026-12-14：文案不许指向走不通的路。** 两处文案把人指向不存在的入口：
`ops/gh-batch.py:406` 的 hint 写 `merge --rows-from`（`merge` 不是动词，真动词是
`index`）；模块 docstring 写 `index --dir D`（真 flag 是 `--index-dir`）。两处
**零断言覆盖**，435 条判据全绿也照样漏。判据必须扫**字符串 token**（`tokenize`，
天然排除注释并覆盖跨行 docstring）—— 按引号正则扫会整段漏掉三引号 docstring，
第二处正藏在那里。两条互补，缺一不可：

- `_dead_refs`（动词）：只当携带的 flag 确实是我方时，才要求前面的词是动词 ——
  `git clone --branch` 因此被自然跳过，无需白名单。
- `_flag_typos`（flag）：**行首**是我方动词的行，其上每个 `--flag` 必须真实。
  `index --dir D` 只能靠这条抓到（`--dir` 不是我方的，第一条会整条放过）。

四条对照：`merge --rows-from`、`index --dir` 必须抓到；`crawl --index-dir`、
`git clone --branch` 必须不报。各配一个变异体把坏文案放回去 —— gate 必须变红，
否则判据只是「碰巧没命中」。

## 2. Index inventory & how to search it

Indexed per-folder on 2026-11-17, one index per folder (`<prefix>-*`). When calling
`xerj_search`/`xerj_def`, pass an `index` pattern — the default `ax-*` matches nothing
here. Useful patterns:

- All code/prose datasets: index `*-docs` (covers bn-extract-docs, jeb-out-docs,
  re-docs, plugs-docs, ops-docs, skill-merge-*-docs, frax-docs, ida-tests-docs, …)
- Reverse-engineering type headers: `bn-extract-docs` (49k records: BN platform types,
  jni.h, clang headers)
- Frida/hook evidence: `frax-*`; decompiled Java: `jeb-out-docs`; RE notes: `re-docs`
- Ops/evidence logs: `ops-*`; agent skills source: `skill-merge-*-docs`
- Inspect what exists anytime with `xerj_map` (index pattern `*-docs` or `*`).

Never indexed (too big / low value): workspace root dumps, `17sui`, `reqable_re`,
`jeb`, `bn_personal`, `intehub`. To add one later, run one folder per command with its
own prefix: `xerj autoindex "C:\Users\20484\Documents\Default Project\<dir>" --prefix <name>`.
Re-running the same command re-indexes only changed files (incremental).

## 3. Local services

- XERJ node: `http://127.0.0.1:9200` (ES-compat; also native REST 8080, gRPC 8081). Binary
  `C:\Users\20484\.xerj\bin\xerj.exe`, data dir `C:\Users\20484\xerj-data`. It runs
  `--insecure` (no auth) on loopback only — never expose it beyond localhost; this is a
  single-user machine.
- **Starting/probing it**: the Startup-folder script `xerj-node.cmd` no longer starts the
  binary directly — it calls `C:\Users\20484\.xerj\xerj-watchdog.ps1`, which is the single
  copy of the logic (health probe → stale-lock handling → zombie kill → start → wait for
  health). A scheduled task `XERJ Node Watchdog` re-runs the same script every minute
  (single-instance: `MultipleInstances = IgnoreNew`) so a node that dies mid-session
  recovers without a reboot. Both exits are silent when the node is healthy; the log is
  `C:\Users\20484\.xerj\watchdog.log` (bounded, ~1500 lines). Both entry points launch
  through `C:\Users\20484\.xerj\xerj-watchdog-hidden.vbs` (`wscript.exe //nologo` with
  `Run(..., 0, ...)`): a task whose action is `powershell.exe` gets a console, which made
  a black box flash once a minute (reported 2026-11-20 03:17). Keep the indirection — do
  not point the task back at PowerShell directly.
- **`xerj mcp` is a client, not a node**: every MCP connection spawns `xerj.exe mcp`, a
  stdio proxy that listens on nothing. Kill it and that client's xerj tools die (it
  respawns on demand). So identify nodes by `--data-dir` on the command line, **never by
  process name** — a name-based sweep killed the live proxy once a minute until 2026-11-20
  03:13. The health probe inside the watchdog is likewise retried (3×, 2 s apart): one
  false negative is enough to spawn a rival node that then waits forever on the data dir.
- **Probe `/_cluster/health`, never `/`** — the root path drops the connection (curl
  reports `000`), which reads as "node is down" when it is fine.
- **Liveness invariant**: a live node holds `node.lock` *exclusively*, so the file cannot
  even be read while it runs; a stale lock left by a killed node stays readable, and a new
  node can sit forever waiting on it (CPU ≈ 0, no listener — indistinguishable from dead).
  Measured 2026-11-20. So: `Stop-Process -Force` on a node ⇒ delete
  `C:\Users\20484\xerj-data\node.lock` (+ `.pid`) before starting a replacement, or just
  run the watchdog, which does exactly that.
- context-mode: DSH bundle `@local/context-mode-mcp` at
  `C:\Users\20484\Documents\Default Project\plugins\context-mode-mcp`, launching
  `node C:\Users\20484\AppData\Roaming\npm\node_modules\context-mode\cli.mjs server --agent codex`.
  Per-project index DB lives in `~/.context-mode`.

## 3B. 两层上下文工具：billion-context 管历史，context-mode 管输出

两者看起来都能「处理大输出」，所以模型很容易把 `ctx_execute` 当成 `ops_bash` 的替代，或对同一份
内容先压缩再折叠。它们管的是**不同层**，而且 DSH 上的实际形态与各自 README 描述并不一致。

| | **billion-context 0.1.219** | **context-mode 2.2.14** |
|---|---|---|
| 压缩对象 | **对话历史**：已进上下文的消息与工具结果 | **还没产生**的命令输出 |
| 时机/手段 | 事后折叠成摘要：`compress` / `decompress` / `search_context` / `acp_status`（分层，可逆） | 事前在子进程里算完只回一行：`ctx_execute` / `ctx_batch` / `ctx_index` / `ctx_search` / `ctx_resume` / `ctx_stats` / `ctx_doctor` / `ctx_upgrade` / `ctx_purge` |
| 恢复 | `decompress` 逐档还原原文；`search_context` 关键词定位块 | `ctx_search` 全文在本地索引；`ctx_resume` 跨轮状态 |
| 代价 | fold 让折叠点之后的前缀缓存失效：当轮**一次性重付** ΔC₁，之后每轮按缩短后的历史计费 | **原始输出**不进上下文（stdout 答案仍进）；执行路径不在 DSH 权限预设内（§4） |
| 落盘 | `~/.local/share/billion-context/sessions/index.db` —— 2026-12-12 22:23 实测 1.07 GiB / 836 sessions / 219 915 messages / 1 303 blocks（**此库随会话在线增长，几十秒就变，别当恒定值**；同目录旁 `~/.local/state/billion-context/` 只有 `bili.log`） | `~/.context-mode/projects/<id>/context.db` —— 实测 391 MB / 883 sources / 41 994 chunks |

**bili 的代价是前缀重付。** `dist/chunks/bili-GMQIBOHH.js:263`："Every compress call invalidates the
upstream prefix cache from the fold point on, so every later turn re-pays the history after that point"。
所以 fold = **一次性买断 + 之后按更短前缀计费**；判据不是「有没有重付」，而是这次重付能否在
**剩下的轮数**里摊平（`n*`）。

**DSH 上 bili 是宿主压缩器的替代品，不是补充。** patch 把 `compaction-basic` 顶层置 `auto: false`、
`command-compact` 置 `disabled: true`（`~/.dsh/profiles/desktop/node_modules/billion-context/dsh.bundle.patch.yml:26-39`，
恢复办法写在 `:29-37` 的注释里），并用 `biliBasicCompactionPolicy` 注入
`preset-standard|preset-ptc|preset-minimal|preset-cordis` **四个** preset。**本机实际跑的是
`preset-unified`**（`~/.dsh/profiles/desktop/cordis.patch.yml:603`），不在注入名单里 —— 它的嵌套
`compaction-basic` / `command-compact` / `tool-result-pruner`（同文件 `:682`、`:757`、`:758-763`）
原文都活着，靠运行期 overlay（`registerCompactionDisable`，`dist/chunks/bili-NO2DZWOB.js`）关掉。
所以「宿主自动压缩确实关着」成立，「每个 Web preset 都被注入」不成立。

**截断有两个来源，都不能当例行守卫指望。** bili 的 `guardrails.maxOutputBytes`（默认 50 000）与
`guardrails.repetition` **只管 pi/omp 插件**（`~/.dsh/profiles/desktop/node_modules/billion-context/docs/configuration.zh-CN.md:203-204`
原文带此限定），DSH 车道上没有这一层。**DSH 自带 spill 层**：`maxInlineTokens: 12500`，超限时保留头尾、
把完整结果落成 `dsh-spill-*` 文件并回一个指针（本会话见过 `(Omitted … Full result stored at: …)`）——
所以「大输出原样进上下文」是错的。bili 的 `compress.emergencyThresholdPercent`（默认 `"95%"`，必须
≥ `maxContextLimit` 75%）属**代理内核**：≥75% 每轮注入 nudge（`maxContextLimit` **不是硬上限**，
`configuration.zh-CN.md:1468`）；≥95% 强制 nudge **并对那条超大工具输出**紧急截断（`:290`），被截的
那一条不可 `decompress`，历史消息本身不由这条机制删除。

**context-mode 在 DSH 上没有 hook，自动节省接近零。** `plugins/context-mode-mcp/docs/DETAIL.md:11-16`
原文 "no hook is installed here…automatic token savings are close to zero"；`ctx_doctor` 的 D3 报的是
**codex 宿主配置**不匹配（`Fix: context-mode setup --agents codex`），不是 MCP 不通（D6 PASS），
D11 显示它跑在 Git Bash（`D:\Git\bin\bash.exe`）。`ctx_*` 的收益完全取决于模型自己伸不伸手。

**顺序规则：**

1. **先判膨胀在哪一层**：历史已堆十几万 token → bili；马上要跑一条吐 500 行的命令 → 先砍量，必要时
   `ctx_execute`。**mid-task 不要自行折叠**：当前子任务在读的段落要保持可见，折叠发生在「已被消费」
   之后；例行 nudge 只是建议，只有 95% 的紧急 nudge 才必须折。
2. **同一份内容只走一条通道。** `ctx_execute` 省「新内容」（原始输出根本不进上下文），`compress` 省
   「已进上下文的历史」——**两笔账，别混**，但不必二选一：先把输出砍小、之后再把这些轮折进摘要，不为
   同一段内容额外付费（fold 的重付是**折叠点之后剩余前缀**的一次性重写，与那条命令输出多长无关）；
   真正的浪费是同一件事重复劳动，或把原始输出整段倒进 `ops_bash` 再指望 `ctx_execute` 白捡。
3. **破坏性操作 / 要写文件 / 要审批 / workspace 之外 → `ops_bash` 或 `pwsh`**，永不 `ctx_execute`。
4. **已进上下文的内容只能交给 bili**；`ctx_*` 对历史无能为力，bili 对还没跑的命令无能为力；而
   `ctx_execute` 只受它自己的 workspace-root 检查约束，语义与 DSH 不同，不能互为替代。

**验证（习惯要可检验）：** bili 侧 `acp_status` 看块台账（est-view vs billed 的 ratio），`acp_cache`
看钱（hit rate / `compress re-pay` / 未归因 miss / 每次 fold 的 breakeven 与 `n*`）——**任何具体数字都
只是单次采样**（本会话隔十分钟两次调用就给出 62 requests/5 folds 与 18 requests/2 folds 两套数，连 gap
方向都能反过来），别抄数字、要判就现调。fold 的账是 `净 ≈ S×k − ΔC₁`（S=省下的摘要长度、k=之后还剩
几轮、ΔC₁=折叠点之后重付的整段前缀），`acp_cache` 直接给 `n*`＝回本轮数。两条推论才可复现：**攒着不折
也在花钱**（折之前每轮按全价重付，所以「已被消费」就该折，等下去只是多付 S×t 轮）；**但别折小刀口**
（S 太小时 `n*` 会超过剩余轮数，本会话见过 S=33.7K 而 `n*`>50）。判据是 `n*`，不是「折了没有」。
ctx 侧 `ctx_stats` 看省下多少字节、`ctx_doctor` 看 MCP 那一半是否真通（D3 报 hook 缺失是预期）。
两者都不产生「自动正确行为」：bili 只在 75%/95% 压力带提醒，ctx 完全靠模型自己选——本节价值全在
**选择顺序**，不在工具本身。

## 4. 大输出：先砍量，再按「谁在管」选通道

`ctx_*` 只解决一件事：让 500 行日志不要变成 500 行上下文。**它不是通用 shell。** 两层分工
（bili 管历史、ctx 管输出）见 §3B。三条执行通道选错的代价不是慢，而是把命令送出了 DSH 的策略范围：

| 通道 | 实际引擎 | 谁在管 | 用在哪 |
|---|---|---|---|
| `ops_bash` | dsh-ops → niubash（`niu.exe`，BASH 5.3.20） | 宿主 sandbox / approvals / 后台 job | **workspace 内一切 shell 活，默认走这里**（§5） |
| `pwsh` | PowerShell 7.6.6 | 同上 | Windows 原生语义：cmdlet、注册表、服务、COM |
| `ctx_execute` | **Git Bash 5.3.15**（`/usr/bin/bash`），自带子进程 | **无**——不受 DSH 权限预设与文件 sandbox 约束 | 只用于「只读计算 + 压缩输出」 |

铁律：**破坏性操作、应当触发审批的操作、workspace 之外的操作，一律不进 `ctx_execute`**，否则
DSH 的策略根本没机会生效。三条通道**不是同一个 shell**（2026-12-12 实测）：`ctx_execute` 里 `jq`
缺失、`rg` 落在 `/c/Tools`，工作目录是 `~/.dsh/profiles/desktop` **不是** workspace（用绝对路径或
先 `cd`）；它的上一层起在 `cmd.exe` 之上，但交给命令的是 **Git Bash 5.3.15**（`$0=/usr/bin/bash`，
`MSYSTEM=MINGW64`），所以下面的路径规则说的是 Git Bash。

**静默改写的准确归属**（2026-12-12 五次对照，别把两件事并成一条）：

| 行为 | niubash（`ops_bash`） | Git Bash（`ctx_execute`） |
|---|---|---|
| 位置操作数 `/etc/passwd` | `…\winuxcmd\etc\passwd` | `D:/Git/etc/passwd` |
| `--flag=value` 的值 | **不改写** | **改写**（`--out=/etc/y`→`--out=D:/Git/etc/y`） |
| `awk '/x/{…}'` 用 **MSYS gawk** | 正常 | 正常 |
| `awk '/x/{…}'` 用 **winuxcmd 原生 `awk.exe`** | 正常 | `/x/`→`X:/` → `syntax error` |

关键区分：**awk 被破坏不是 Git Bash 的问题，而是「MSYS argv 转换」撞上「winuxcmd 原生 exe」的跨工具链
错误。** 唯一触发条件是**在 Git Bash 里 exec 到 winuxcmd 的 `awk.exe`**
（`~/.dsh/dsh-ops/shells/niubash-prepared/<hash>/winuxcmd/usr/bin/awk.exe`），它把 `'/x/{…}'` 当路径
改写。所以判据是**解析到哪个 awk**：2026-12-12 22:22 复测 `ctx_execute` 的 `command -v awk` 就是
`/usr/bin/awk`（`PATH` 首段 `/mingw64/bin:/usr/bin`），默认探针 `awk '/x/{…}'` 连跑三次全 `OK_default`
——之前那次崩是 PATH 里 winuxcmd 排在前面，不是默认行为。三种修法都验证过：改用 `/usr/bin/awk`、
`MSYS2_ARG_CONV_EXCL='*'`（`OK_excl`）、`bash -lc`。niubash 自己的 `awk.exe` 由它直接 exec，不经
MSYS 转换；反过来**在 `ops_bash` 里显式调 Git Bash 的 `bash.exe` 再跑 awk 才会崩**——这就是 §5
「别嵌套」的具体代价之一。`--flag=value` 那行归属无疑（四组对照：`ops_bash` 直跑未改写；`ctx_execute`
与 `ops_bash` 里再套 `bash.exe` 被改写）。同一句命令两边结果可以不同，**不要拿 `ctx_execute` 的输出
当作 `ops_bash` 的事实**。

Trigger——命中任意一条就**先砍量**（`| wc -l`、`| head`、`Select-Object -First N`）；纯只读且输出本身
就是负担时，才交给 `ctx_execute`：结果会打印 >20 行（日志、测试/构建输出、递归列表、生成代码、大
JSON/CSV、抓来的页面）；只需要一个计数/求和/top-N/「X 到底出现没有」；文件大到 `Read` 拒绝整读——用
`file=` 只打印真正需要的切片。

| Need | Use | Not |
|---|---|---|
| count/sum/filter/find in >20 lines，且只读 | `ctx_execute`，只打印答案 | 把原始输出整段倒出来 |
| 同样的统计，但要写文件/要审批/workspace 外 | `ops_bash` 或 `pwsh`（先 `\| wc -l`、`\| head`） | `ctx_execute` |
| 几条命令 + 几个问题一次问完 | `ctx_batch` | 一连串分开的调用 |
| 找回被大结果切掉的片段 | `ctx_search` | 重跑命令 |
| 反复查阅的参考资料 | `ctx_index` 一次，之后 `ctx_search` | 每轮重读文件 |
| 跨轮携带决策/状态 | `ctx_resume` | 从零重推 |
| 证明省了多少 | `ctx_stats` | 相信 README |
| 自检安装 | `ctx_doctor` | 猜为什么工具不在 |
| 删除已索引数据 | `ctx_purge`（破坏性，先问） | — |

- **Print the answer, not the evidence.** 打一行的脚本胜过打 300 行的 grep。输出可能大就设 `intent`：
  匹配段落回来、全文留在本地索引里供 `ctx_search`。语言按任务选：`shell` 管道一行、`python` 解析/算术、
  `javascript`/`typescript` 处理 JSON。
- **Security boundary — 本节存在的理由。** `ctx_execute` 自带子进程，**不在** DSH 权限预设与文件
  sandbox 之内，只接受「只读或幂等、且在 workspace 内」的计算；破坏性/需审批/workspace 外 → `ops_bash`、
  `pwsh` 或 DSH terminal session。`bash` 不是独立挂载的工具，但 `ops_bash` 本身就是 bash（niubash，见 §5）
  ——把「bash 没挂载」读成「只能走 `ctx_execute`」正是绕道的来源。
- **`Read` 拒绝非 UTF-8 字节**（`invalid UTF-8 text` 是错误不是截断，`ctx_execute(file=…)` 同样撞墙）：
  用 `iconv -f GBK -t UTF-8`，或在子进程里 `open(p,'rb').read().decode('utf-8','replace')`。
- **`.asar` 是一个文件不是目录**：`cd` 报 `Not a directory`，`rg -a` 在 NUL 串附近什么也不返回，所以
  「grep 没找到」什么都不能证明。按字节偏移读（`re.finditer` 后 `data[n-450:n+450].replace(b"\x00", b" ")`），
  偏移必须是 int（否则 `int() argument must be a string, a bytes-like object or a number`）。
- 若 `ctx_*` 全缺：MCP server 没起——确认
  `C:\Users\20484\AppData\Roaming\npm\node_modules\context-mode\cli.mjs` 存在，且
  `plugins/context-mode-mcp/cordis.patch.yml` 里的解释器是 Node ≥ 24.15。
- `--agent codex` 是必需而非装饰：没有 agent id 服务器对每次调用都回 `Error: Project source --agent is
  missing.`。DSH 没有自己的 id，故用 `codex` 取其 CLI-agent 语义；hook 那一半从未安装也未被使用——只有
  MCP 工具是活的。

## 5. Shell habits: `ops_bash` first, `pwsh` only for Windows-native

实测 2026-12-12（从 `ops_bash` 内部计时，n=8×3 轮，**报范围不报点值**）。
**`ops_bash` 已经不是 Git Bash**：它的引擎是 dsh-ops 的 niubash（`niu.exe`，BASH 5.3.20，
winuxcmd 工具链），所以下面这条整体结论与 2026-11-20 那版相反：

| 路径 | 每次（三轮区间） |
|---|---|
| `git` **直接**在 `ops_bash` 里跑 | **32–93 ms** |
| 同一条命令再套一层 `bash -lc` | 131–306 ms（≈4–5x） |
| 同一条命令改用 `pwsh -NoProfile -NonInteractive -Command` | 329–550 ms（≈10x） |

区间不是误差，是真实抖动（同一脚本连跑三轮：native `32/65/40`、`bash -lc` `134/131/213`、
pwsh `341/360/329`）。**要引用就报量级和比例，别抄绝对毫秒。**

结论：**不要为了"用 bash"再嵌一层 bash，也不要为了跑 `git`/`node`/`python` 去换 pwsh。**
在 `ops_bash` 里直接写命令就是最快的路径；`pwsh` 只留给真正的 Windows 原生语义
（cmdlet、注册表、服务、COM）。

- **默认 `ops_bash`**：workspace 内的 shell 活（git / node / python / xerj / jadx / jeb /
  管道 / 循环 / heredoc）都在这里直接写。它的 POSIX 语义比 Git Bash 严格更好：
  36/39 探针通过，且**不会**改写 `--flag=value` 的值
  （见 [reports/shell-engine-comparison.md](reports/shell-engine-comparison.md) §2.1–2.2）。
  `awk` 程序文本的差异见 §4 那张表——**那是跨工具链的 exec 差异，不是 shell 差异**，
  别简化成「niubash 的 awk 更好」。
- **niubash 的路径改写比 MSYS 窄，但不是没有**（2026-12-12 实测同一条命令跑两边）：
  `python -c ... /etc/passwd --out=/etc/y --path=/a/b` →
  - `ops_bash`（niubash）：`…\winuxcmd\etc\passwd`、`--out=/etc/y`（**未改写**）、`--path=/a/b`（未改写）
  - `ctx_execute`（Git Bash）：`D:/Git/etc/passwd`、`--out=D:/Git/etc/y`、`--path=A:/b`

  即：**位置操作数两边都被映射到各自的虚拟根**（只是根不同），而**只有 Git Bash 还会改写
  `--flag=value` 里的值**——后者是 `MSYS2_ARG_CONV_EXCL='*'` 存在的原因，niubash 不需要。
  niubash 的 `/usr`、`/etc`、`/opt`、`/var` 是**它自己的**虚拟根（映射到
  `~/.dsh/dsh-ops/shells/niubash-prepared/<hash>/winuxcmd/`），不是 Git 的。要真实盘符
  就用 `/c`、`/d`。
- **`/proc` 两边答案相反，且 `test -e` 会骗你**（2026-12-12 各复测两次）。
  niubash（`ops_bash`）：`ls -d /proc` → `No such file or directory`；
  `cat /proc/self/cmdline` → `niu: line 1: cat: /proc/self/cmdline: No such file or directory`；
  但 `test -e /proc/self/cmdline` 返回**真**——假阳性。Git Bash（`ctx_execute`）里反过来：
  `ls -d /proc` 成功、`wc -l < /proc/self/status` → 17，**而原生 `python` 的
  `os.path.isdir('/proc')` → `False`**——MSYS 的 `/proc` 只对 MSYS 编译的程序可见。
  两处都是同一条规律（虚拟根只对本工具链生效），**别交叉引用结论**。
  判存在性要看 `ls`/`cat`/`stat` 的实际返回值，不要只看 `test -e`（`[ -f ]` 同理）；
  2026-12-05 那版报告写的"不存在"仍然成立。
- **`jq` 在 `ops_bash` 里不在 PATH**（`command -v jq` → 空），`bash -lc` 才把 `D:\jq`
  带进来。`rg` 同理落在 niubash 自己的 `winuxcmd/usr/bin/`。需要它们时用绝对路径或
  `bash -lc`，不要假设 PATH 与 Git Bash 一致。
- **`LC_CTYPE` 仍未设置**（实测 `lc=unset`），所以 `${#中文}` = **6**（按字节）、
  `${v:0:1}` 是乱码。修法见
  [reports/shell-engine-comparison.md](reports/shell-engine-comparison.md) §4 第 3 条：
  在**启动 DSH 的环境**里设 `LC_CTYPE=C.UTF-8`（不是 `LC_ALL=C`），一行即可。
  在那之前，任何 CJK 长度/截断计算都不要用 `${#v}` / `${v:0:n}`，用 python。
- **别在 `ops_bash` 里再套一层 Git Bash**：显式调用 `bash.exe` 会把 Git Bash 那套
  argv 改写（含 `--flag=value` 的值）重新引入，还要多付一次解释器启动（量级见上表）。
  要用就写明是哪一层，别假设两层规则相同。
- **Non-ASCII output needs an explicit encoding.** `cmd` echo round-trips, but native
  Python printing Chinese through a pipe mojibakes — identically under both shells —
  until `PYTHONIOENCODING=utf-8` is set. Route non-ASCII output through that env var or a
  file, never a bare pipe. Any character the GBK code page lacks (e.g. `\u01c6`) is worse
  than mojibake: `UnicodeEncodeError: 'gbk' codec can't encode character` kills the call.
  进程内的等价做法（`ctx_execute` / `python -c` 里都适用）：开头
  `sys.stdout.reconfigure(encoding='utf-8')`，或干脆写文件再读。
- **Exit codes**: `ops_bash` 传播正确（未知命令 127、`false`→1、`sh -c 'exit 42'`→42）；
  `pwsh` 里缺失命令塌缩成 1，所以 pwsh 下的"exit code 1"不能当作程序跑过的证据。
- **Do not compare counts across shells.** Same tree: `find . -name "*.md" -type f` =
  24 369, `find -iname` = 24 370, `Get-ChildItem -Recurse -File -Filter *.md` = 24 380 —
  case sensitivity, symlink/reparse entries, directories. Align the predicate first.
- **No policy dividend:** 工作区 guard 的 `SHELL_TOOLS` 只登记了 `['bash', 'pwsh']`
  （[v3/out/plugin/index.js:129](v3/out/plugin/index.js#L129)），**不包含 `ops_bash`**，
  但这不代表 `ops_bash` 没有策略——它的 sandbox / approvals / job 管控在 dsh-ops 驱动层
  自己实现（`ops/bash` 的返回里带 `[cwd: resolvedFrom=…]`、`effectState`、`retry` 就是
  那一层）。换了引擎，换的只是 shell 实现，不是审批链。真正的越界风险在 `ctx_execute`（§4）。
- **旧基准脚本已不可用**：`reports/shell-interop-bench.ps1`、
  `reports/shell-compat-probe.sh`、`reports/shell-quality-probe.sh` 现在全是
  **`.WNCRY` 加密样本**（WannaCry 分析残留），`pwsh -File reports/shell-interop-bench.ps1`
  会直接报文件不存在。要重测就照 [reports/shell-engine-comparison.md](reports/shell-engine-comparison.md)
  的探针方法重写，不要引用不存在的路径。
