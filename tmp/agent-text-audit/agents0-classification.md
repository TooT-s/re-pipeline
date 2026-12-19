# AGENTS.md §0 — agent-text classification

Source: `C:\Users\20484\Documents\Default Project\AGENTS.md`, section 0 (L3–L166, ends before L167 `## 1. Code & documentation search`).
104 atomic statements extracted (definition of atomic here: each bullet, table row, code-block command, and each distinct sentence/rule inside multi-sentence bullets). `quote` is a verbatim excerpt (≤160 chars; long statements may be represented by their leading clause, with the full `lines` range shown). Pipes inside table-row quotes are escaped as `\|` for Markdown.

## 0. (intro, L3–L8)

| ID | Lines | Quote | Class | Evidence | Mechanism |
|---|---|---|---|---|---|
| 0-1 | L5 | `**这个工作区的主题是逆向工程，不是普通写代码。**` | keep-minimal | Orientation/priority, not machine-readable data. Workspace has 60 APK + 138 .so in corpus/ and 11 drivers in ops/ (verified); no command emits this judgement. | 这个工作区做逆向工程：.apk/.so/.exe 等二进制是主素材，优先用现成后端而不是自己拼命令行。 |
| 0-2 | L5-L7 | `` `.apk` / `.so` / `.exe` / `.dex` / `.i64` 才是主要素材；`ops/` 是驱动层，`corpus/` `` | keep-minimal | ops/ and corpus/ exist; corpus has 60 .apk and 138 .so (find counts); the layer roles are conceptual orientation, not emitted by code. | 素材是 .apk/.so/.exe/.dex/.i64；ops/ 是驱动层，corpus/ 是样本库。 |
| 0-3 | L7-L8 | `**在写任何脚本之前**，先看下面这两条命令能不能用——大概率能，` | keep-minimal | Priority/'why'. Drivers and verbs exist (11 backends/216 verbs; samples-batch 7 verbs), but the '快一个数量级' claim was not re-benchmarked (inconclusive). | 写脚本前先看 ops/ 的现成后端；它通常比自拼命令行快一个数量级。 |

## 0.1 一条命令看到全部后端 (L10–L33)

| ID | Lines | Quote | Class | Evidence | Mechanism |
|---|---|---|---|---|---|
| 0.1-1 | L13 | `# MCP 侧（推荐）：11 个后端 / 216 个动词，0.3 秒内省，不 spawn 任何进程` | delete-dup | `ops/cli_backends.py list` -> 11 backends, 216 verbs (exact per-backend counts match §0.2). Live `mcp__restack__stack_list {}` returned 22 keys = 11 cli-* + 11 other MCP backends (jeb/jadx/decx/r2/x64dbg/bn/bnbridge/retools/reaudit/ida/burp), so '11 个后端' covers only the CLI subset. ops/stack_mcp.py:799-820 confirms default stack_list does not spawn (started:false, CLI names from registry). 0.3s not timed for MCP; cli_backends import+count took 0.016s. | none; data emitted by `ops/cli_backends.py list`; if kept, say '11 个 CLI 后端 / 216 个动词' |
| 0.1-2 | L14 | `stack_list({})` | delete-dup | Tool exists: ops/stack_mcp.py:470 (name="stack_list"); live call returned registry with 22 backends, no spawn. | none; tool schema/description at ops/stack_mcp.py:10-14 |
| 0.1-3 | L15 | `stack_list({ backend: "cli-ida" })` | delete-dup | backend cli-ida exists in cli_backends (18 verbs) and stack_list; live stack_list output includes it with tools=18. | none; backend metadata emitted by stack_list / list -v |
| 0.1-4 | L16 | `stack_help({ backend: "cli-uc", tool: "sturb" })` | delete-dup | Tool exists (ops/stack_mcp.py:491); cli-uc sturb exists (cli_backends list: 6 verbs incl sturb). | none; stack_help returns the inputSchema |
| 0.1-5 | L16 | `先 help 再 call，别猜` | enforce | ops/cli_backends.py:814 raises `does not take %r; accepted: %s`; cli schema validation rejects unknown args; stack_help returns the schema (ops/stack_mcp.py:848-856). | existing: ops/cli_backends.py _argv_for schema validation (line 814) + cli_schema; no agent rule needed |
| 0.1-6 | L17-L18 | `stack_call({ backend: "cli-uc", tool: "sturb",` | delete-dup | Tool exists (ops/stack_mcp.py:504); cli-uc sturb exists; `ops/cli_backends.py schema cli-uc sturb` accepts binary and min_len. | none; schema emitted by `ops/cli_backends.py schema cli-uc sturb` |
| 0.1-7 | L19-L22 | `stack_chain({ steps: [` | delete-dup | Tool exists (ops/stack_mcp.py:519); cli-ida funcs/decompile exist; ops/stack_mcp.py:888 sets `stop = a.get("stop_on_error", True)` confirming '遇错即停' default. | none; tool description in ops/stack_mcp.py:14 and default stop_on_error=True at line 888 |
| 0.1-8 | L25 | `注意文件名是下划线 `cli_backends.py`` | delete-dup | ops/cli_backends.py exists (69673 B); no ops/cli-backends.py; every command below already spells the real path. | none; the filename is in the commands and on disk |
| 0.1-9 | L28 | `python ops/cli_backends.py list` | delete-dup | Executed: outputs JSON mapping of 11 backends to 216 verb names; `--help` documents subcommand list. | none; CLI self-documents (`--help`) |
| 0.1-10 | L29 | `python ops/cli_backends.py list -v` | delete-dup | Executed: emits driver, timeout, note, verbs for all 11 backends. (Two notes have stale internal counts: cli-ida note says '16 verbs' vs 18; cli-idalib says '27 verbs' vs 28.) | none; CLI self-documents |
| 0.1-11 | L30 | `python ops/cli_backends.py schema cli-uc sturb` | delete-dup | Executed without args: prints JSON Schema with properties binary/min_len/limit/etc.; cli-uc sturb exists. | none; CLI self-documents |
| 0.1-12 | L31 | `python ops/cli_backends.py call cli-uc list '{"binary":"<so>","limit":3}'` | delete-dup | `call` subcommand exists (--help); cli-uc list verb exists; schema accepts binary/limit. | none; CLI self-documents |
| 0.1-13 | L32 | `python ops/cli_backends.py call cli-uc sturb '{"binary":"<so>","min_len":8}' --envelope` | delete-dup | `--envelope` is supported (ops/cli_backends.py:556 flag metadata, :1347 parses it into args['envelope']); cli-uc sturb exists; schema accepts binary/min_len. | none; CLI self-documents |
| 0.1-14 | L33 | `python ops/cli_backends.py selfcheck` | delete-dup | `--help` lists selfcheck; executed: 11 backends, 11 consistent, 0 flags missing in driver (flags_in_driver_but_undeclared ['--action'] for cli-ida). | none; CLI self-documents |

## 0.2 后端清单 (L35–L87)

| ID | Lines | Quote | Class | Evidence | Mechanism |
|---|---|---|---|---|---|
| 0.2-1 | L38 | `\| MCP 后端 \| 驱动 \| 动词 \| 什么时候用 \|` | delete-dup | Header only; columns mirror fields emitted by `list -v` (driver, verbs, note). | none |
| 0.2-2 | L40 | `\| `cli-ida` \| `ida-batch.py` \| 18 \| IDA GUI 已连（8737）：反编译、xref、microcode、ctree、lvars、deobf、patch \|` | delete-dup | list -v: driver ida-batch.py, 18 verbs (matches). STALE: ops/ida-batch.py docstring is 'headless IDA 驱动' and find_idat() uses idat.exe/idat64.exe; cli_backends note says 'idat headless'; no '8737' in ops/ida-batch.py; 8737 appears only as a listed DOWN port in ops/cli_backends.py:8. A separate `ida` (official ida-mcp http) backend exists in stack_list. | none; driver/verb data emitted by list -v; fix '8737' wording |
| 0.2-3 | L41 | `\| `cli-idalib` \| `ida-lib.py` \| 28 \| **headless IDA**（不用开 GUI），含 disasm/insns/operands/flowchart \|` | delete-dup | list -v: driver ida-lib.py, 28 verbs; verbs include disasm/insns/operands/flowchart; ops/ida-lib.py docstring 'idalib in-process'. | none; emitted by list -v |
| 0.2-4 | L42 | `\| `cli-ghidra` \| `ghidra-batch.py` \| 32 \| Ghidra：funcs/methods/search/decompile/IR/datatypes/bookmark \|` | delete-dup | list -v: driver ghidra-batch.py, 32 verbs; verbs include funcs/methods/search/decompile/ir/datatypes/bookmark. | none; emitted by list -v |
| 0.2-5 | L43 | `\| `cli-bn` \| `bn-batch.py` \| 36 \| Binary Ninja：ssa/mlil/cfg/stack-layout/calling-conv/defuse/expr \|` | delete-dup | list -v: driver bn-batch.py, 36 verbs; verbs include ssa/mlil/cfg/stack-layout/calling-conv/defuse/expr. | none; emitted by list -v |
| 0.2-6 | L44 | `\| `cli-jeb` \| `jeb-batch.py` \| 32 \| JEB：dex 反编译、emulate、find-dynamic-library、unpack \|` | delete-dup | list -v: driver jeb-batch.py, 32 verbs; verbs include decompile/emulate/find-dynamic-library/unpack. | none; emitted by list -v |
| 0.2-7 | L45 | `\| `cli-jadx` \| `jadx-batch.py` \| 30 \| jadx：smali/resources/components/nodes-at/method-detail \|` | delete-dup | list -v: driver jadx-batch.py, 30 verbs; verbs include smali/resources/components/nodes-at/method-detail. | none; emitted by list -v |
| 0.2-8 | L46 | `\| `cli-kuna` \| `kuna-batch.py` \| 8 \| Kuna：轻量 decompile \|` | delete-dup | list -v: driver kuna-batch.py, 8 verbs; decompile present. | none; emitted by list -v |
| 0.2-9 | L47 | `\| `cli-triage` \| `triage-batch.py` \| 9 \| **入口必跑**：capa/floss/die/yara/goresym/de4dot/apk \|` | delete-dup | list -v: driver triage-batch.py, 9 verbs; capa/floss/die/yara/goresym/de4dot/apk all present. | none; data emitted by list -v ('入口必跑' is a priority; keep separately if wanted) |
| 0.2-10 | L48 | `\| `cli-android` \| `android-batch.py` \| 10 \| adb：decode/build/sign/devices/frida-ps \|` | delete-dup | list -v: driver android-batch.py, 10 verbs; decode/build/sign/devices/frida-ps present. | none; emitted by list -v |
| 0.2-11 | L49 | `\| `cli-angr` \| `angr-batch.py` \| 7 \| 符号执行 \|` | delete-dup | list -v: driver angr-batch.py, 7 verbs; note says 唯一能符号执行/约束求解的引擎. | none; emitted by list -v |
| 0.2-12 | L50 | `\| `cli-uc` \| `uc-batch.py` \| 6 \| **unicorn 模拟**：`list`/`run`/`sweep`/`hunt`/`plt`/`sturb` \|` | delete-dup | list -v: driver uc-batch.py, 6 verbs; verbs exactly list/run/sweep/hunt/plt/sturb. | none; emitted by list -v |
| 0.2-13 | L52-L55 | `**为什么值得用（实测，不是设计承诺）**：`cli_call` 返回**结构化 JSON**` | delete-dup | ops/cli_backends.py:1008-1028 cli_call returns exactly {ok, verdict, exit, json, stdout, stderr_tail, argv}; line 814 emits `does not take ...; accepted: ...`; cli_call recognizes flat envelope verdict pass/fail/partial (~lines 964-1005). | none; behavior/code in ops/cli_backends.py |
| 0.2-14 | L55-L56 | `同一次 `sturb` 调用走 MCP **2.51 秒**，` | keep-minimal | Measured anecdote; no stored benchmark found; not re-run (would spawn backend; inconclusive). | 同一次调用走 MCP 比手工拼参数少 5-10 轮工具调用。 |
| 0.2-15 | L58-L59 | `**`stack_list({})` 的 `note` 字段是血泪教训，别跳过它。**` | keep-minimal | stack_list returns note for all 22 backends; list -v prints notes. Caveat: cli-ida note says '16 verbs' but array has 18; cli-idalib note says '27 verbs' but array has 28. | 先看 `stack_list` 的 `note` 字段（每个后端的坑都在里面）。 |
| 0.2-16 | L61-L62 | `**所有动词先 stage_copy**` | enforce | ops/ida-lib.py:1946-1953: comment '一律在 staging 副本上跑' then `work_bin = recli.stage_copy(args.binary, staging)`; line 103 says DB-writing verbs need staging copy and never touch original. | existing: ops/ida-lib.py main() unconditional stage_copy (line 1953) |
| 0.2-17 | L62 | `写动词默认 dry-run，必须 `--apply` 才落盘。` | enforce | ops/ida-lib.py:1893-1894 `--apply` action=store_true default False; dry-run payload notes at lines 1174 and 1249; only staging is written (line 1953). | existing: ops/ida-lib.py --apply gate (default dry-run) |
| 0.2-18 | L63-L64 | `已内置 `--retries 3`，全崩才算 unknown；` | enforce | ops/triage-batch.py:105 `def run_with_retry(argv, timeout=1800, retries=3)`; line 2317 `--retries` default=3; lines 719-734 assert_unknown after all attempts crash; docstring lines 99-104 documents vivisect 0xC0000005/0/0. | existing: ops/triage-batch.py run_with_retry(retries=3) + --retries default |
| 0.2-19 | L65 | `` `floss` 的 `--only` 必须写在 sample **之后** `` | enforce | ops/triage-batch.py:658-667 cmd_floss appends args.binary first, then --only; comment explains nargs='+' swallows path. | existing: ops/triage-batch.py cmd_floss builds argv sample-before---only |
| 0.2-20 | L66 | `` `de4dot` 对非 .NET 会抛异常且 rc 是 4e9 级无符号，应判 `applicable=false`； `` | enforce | ops/triage-batch.py:2004-2032 classifies CLR header; not_dotnet -> ev.assert_not_applicable(...) and payload['applicable']=False (lines 2028-2032); docstring lines 15-17. | existing: ops/triage-batch.py cmd_de4dot CLR-header classification |
| 0.2-21 | L67 | `` `capa` 对本机样本常 0 命中，**0 命中是结论不是失败**。 `` | enforce | ops/triage-batch.py:516 `ev.assert_note("capa 命中的规则数(0 是合法结论)", ...)`; docstring lines 10-11 says capa empty capabilities is a conclusion. | existing: ops/triage-batch.py cmd_capa assert_note (0 hits legal) |
| 0.2-22 | L68-L69 | `**不要打开项目**，SLEIGH 规格编进二进制；` | keep-minimal | ops/kuna-batch.py has 8 verbs (version/info/functions/decompile/batch/strings/xrefs/raw), none opens a project; cli_backends note records the rationale (0.30s vs Ghidra 38.3s). | `cli-kuna` 不用打开项目，SLEIGH 规格已编进二进制。 |
| 0.2-23 | L68-L69 | `` `rc=1 + 合法 JSON(unknown)`，不是失败； `` | enforce | ops/kuna-batch.py docstring lines 18-19 '函数名不存在 → rc=1,但 stdout 里是合法 JSON ... unknown,不是驱动失败'; lines 241-244 ev.assert_unknown("目标函数可解析", ...). | existing: ops/kuna-batch.py cmd_decompile assert_unknown path (lines 241-244) |
| 0.2-24 | L69-L70 | `` `strings` 默认 `--termination nul`， `` | enforce | ops/kuna-batch.py:526 argparse `--termination` default="nul"; cmd_strings passes `--termination args.termination` at line 372; docstring lines 364-369. | existing: ops/kuna-batch.py argparse default 'nul' (line 526) |
| 0.2-25 | L71-L72 | `` `build` 产物**必然未签名**（apktool 不签名），`verify` 报 `` | enforce | ops/android-batch.py:196-215 cmd_build only runs `apktool b ... -o out` and checks file exists/size>0 (no signing step); cmd_verify lines 276-279 sets ev.assert_not_applicable + payload['applicable']=False when not verified. | existing: ops/android-batch.py cmd_build (no sign) + cmd_verify assert_not_applicable (lines 276-279) |
| 0.2-26 | L72 | `` `adb devices` 空列表 = 模拟器没开，记 not-applicable； `` | enforce | ops/android-batch.py:307-312 cmd_devices: if no devs -> ev.assert_not_applicable("adb 在线设备", "空列表（模拟器/真机未连接）"). | existing: ops/android-batch.py cmd_devices empty-list not-applicable (lines 307-312) |
| 0.2-27 | L73 | `` `frida-ls-devices` 无设备时会**挂死**（实测 >60 s），硬超时 20 s 记 unknown。 `` | enforce | ops/android-batch.py:99 `FRIDA_TIMEOUT = 20`; line 316 run_backend([fp,'-U'], timeout=FRIDA_TIMEOUT); lines 323-327 assert_unknown on timeout; docstring lines 13-14. | existing: ops/android-batch.py FRIDA_TIMEOUT=20 + assert_unknown (lines 99,316,323-327) |
| 0.2-28 | L74-L75 | `**CLI 层按产物判 verdict，不信 exit code**` | enforce | ops/jadx-batch.py docstring lines 11-12 (5169 .java outputs, 84 class failures, exit 1); line 1015 '退出码只作记录: jadx 有产物时分失败也返回 1'; cli_backends note confirms. | existing: ops/jadx-batch.py artifact-based verdict (docstring lines 11-12, line 1015) |
| 0.2-29 | L75 | `` `rename-variable` 用两遍法。 `` | delete-dup | Restates ops/cli_backends.py:368 note ('rename-variable 用两遍法(code data 必须早于 load()), 单遍 reloadCodeData 无效'). In ops/jadxdriver/JadxProbe.java the variable rename path (lines 1026-1053) calls pushRename + one d.reloadCodeData(); only one d.load() found (line 1319). Two-pass logic could NOT be confirmed in source (inconclusive). | none; note data in cli_backends.py:368 (verify/fix note) |
| 0.2-30 | L76-L77 | `` `xrefs` 与 `refs-from` **形状不对称** `` | enforce | ops/bn-batch.py:2172-2174 comments `get_code_refs(ea) -> ReferenceSource`, `get_code_refs_from(ea) -> 纯整数地址列表(不对称!)`; line 2246 handles bare int; cli_backends note repeats it. | proposed: normalize refs-from output to ReferenceSource in ops/bn-batch.py + schema/test; currently asymmetric (bn-batch.py:2246) |
| 0.2-31 | L77 | `~4 ms/函数（12.6 s 加载之后）。` | delete-dup | ops/bn-batch.py docstring line 13 '500 个函数 HLIL 全量反编译 1.99 s (边际 4 ms/函数)'; cli_backends note '~4 ms/function marginal after a 12.6 s load'. | none; note/code docstring |
| 0.2-32 | L78-L79 | `` 真反编译路径是 `decompileClass(sig, DecompilationContext)` + `` | delete-dup | Implemented in ops/jebdriver/JebProbe.py:690,695 (`dc.decompileClass(sig, cctx)` then `dc.getDecompiledClassText(sig)`) and lines 1110-1111; cli_backends note. | none; code in ops/jebdriver/JebProbe.py |
| 0.2-33 | L80-L82 | `存在的理由是 **JEB 的 EEmulator 跑不了 arm64 的` | keep-minimal | Why/rationale; cli_backends note at ops/cli_backends.py:132-133 records the exact `eval() fails: untranslated instruction @ <ea>` error and unicorn comparison; ops/uc_batch_lib.py implements emulation. | `cli-uc` 存在是因为 JEB EEmulator 跑不了 arm64 的 `mrs xN, tpidr_el0`（系统 unicorn 能）。 |
| 0.2-34 | L82-L83 | `` （`br x17`）当返回 0，并自动补未映射读页。 `` | delete-dup | ops/uc_batch_lib.py:776-782 handles PLT stub `br xN` with GOT target 0 -> return 0; lines 859-893 autopage hook maps unmapped read/write/fetch pages up to max_autopages=2048; cli_backends note. | none; behavior in ops/uc_batch_lib.py |
| 0.2-35 | L84 | `` `cli-angr`：必须用 `angr-venv` 解释器。 `` | enforce | ops/angr-batch.py docstring lines 28-29; lines 73-76 comment '调用方用别的解释器敲这个脚本时, 驱动自己换过去' with ANGR_PY default C:\Users\20484\tools\angr-venv\Scripts\python.exe. | existing: ops/angr-batch.py auto re-exec into angr-venv interpreter (lines 73-76) |
| 0.2-36 | L86 | `**`stack_chain` 遇错即停**` | delete-dup | ops/stack_mcp.py:888 `stop = a.get("stop_on_error", True)`; loop breaks on failure (lines 892+). | none; default stop_on_error=True in stack_mcp.py |
| 0.2-37 | L86-L87 | `适合「上一步的输出决定下一步参数」的场景。` | keep-minimal | Usage judgement; neither stack_mcp nor a test encodes when to choose chain vs parallel. | 上一步输出决定下一步参数时才用 `stack_chain`。 |
| 0.2-38 | L86-L87 | `互不依赖的任务——那种情况应该并行调 `stack_call`。` | keep-minimal | Priority/lesson; no check can infer task independence. | 互不依赖的任务并行调 `stack_call`，不要用 `stack_chain`。 |

## 0.3 样本库 (L89–L101)

| ID | Lines | Quote | Class | Evidence | Mechanism |
|---|---|---|---|---|---|
| 0.3-1 | L92 | `python ops/samples-batch.py index` | delete-dup | VERBS in ops/samples-batch.py includes index; MIRRORS[0] is mirrors.tuna.tsinghua.edu.cn/fdroid/repo/; docstring lines 34-36 record 6.1 s / 79 MB index. | none; CLI self-documents (--help) + code docstring |
| 0.3-2 | L93 | `python ops/samples-batch.py plan --abi arm64-v8a --native-only --limit 20` | delete-dup | plan verb in VERBS; argparse accepts --abi (default arm64-v8a), --native-only, --limit. | none; CLI self-documents |
| 0.3-3 | L94 | `python ops/samples-batch.py fetch` | delete-dup | fetch verb in VERBS; _download uses .part + Range resume + sha256 verify per docstring lines 38-44 and code _download. | none; CLI self-documents |
| 0.3-4 | L95 | `python ops/samples-batch.py so` | delete-dup | so verb in VERBS; line 41 docstring corpus/native/<abi>/; cmd_so line 531. | none; CLI self-documents |
| 0.3-5 | L96 | `python ops/samples-batch.py exe` | delete-dup | exe verb in VERBS; PE_SAMPLES tuple has 5 entries with MSVC/MinGW/.NET/NSIS comments (ops/samples-batch.py). | none; CLI self-documents |
| 0.3-6 | L97 | `python ops/samples-batch.py stat` | delete-dup | stat verb in VERBS; cmd_stat line 619 docstring '纯离线盘点...按 magic 判类型'. | none; CLI self-documents |
| 0.3-7 | L98 | `python ops/samples-batch.py verify` | delete-dup | verify verb in VERBS; module docstring lines 46-47 'verify 对库里每个样本跑 sha256 比对，报告损坏'. | none; CLI self-documents |
| 0.3-8 | L101 | `已建库状态见 §0.5。` | delete-dup | Section 0.5 exists in AGENTS.md (lines 126-136) with the state table. | none |
| 0.3-9 | L101 | `**新样本先 `verify` 再用**` | enforce | fetch checks sha256 at download (_download, docstring constraint 2); verify verb exists; no automatic verify-before-use on so/stat (not enforced at use time). | proposed: ops/samples-batch.py auto-verify manifest hash on `so`/`stat`/use or fail closed |

## 0.4 逆向纪律 (L103–L124)

| ID | Lines | Quote | Class | Evidence | Mechanism |
|---|---|---|---|---|---|
| 0.4-1 | L105 | `**判据要有阳性对照**。阴性结论的价值上限 = 判据的阳性验证强度。` | keep-minimal | Methodological lesson; no single check enforces positive controls across all gates (inconclusive whether every gate has one). | 判据必须有阳性对照：没有对照，「工具说不是 X」与「工具坏了」等价。 |
| 0.4-2 | L106-L107 | `` `ida-batch.py` 的 `m_goto` 只取了 `mop_z`、33 条边全丢却一路输出 `verdict: clean`。 `` | keep-minimal | Historical example from 2026-12-05; not re-verified in this audit (ops/ida-batch.py exists). | `ida-batch.py` 的 `m_goto` 只取 `mop_z`、丢 33 条边却报 `verdict: clean`，就是缺阳性对照。 |
| 0.4-3 | L108 | `**对照造不出来时，改代码让它可以被造出来。**` | enforce | Partially existing: tmp/gate_auto_update_newfeatures.mjs:526 injects `{ readDescription: () => '到处都有描述' }` and line 560 asserts /deps\?\.readDescription/; no general rule/lint enforces injectability for all gates. | proposed: require injectable deps seam + mutation test (SURVIVED->KILLED) for each gate; existing example gate_auto_update_newfeatures.mjs:526,560 |
| 0.4-4 | L108-L112 | `删掉整条闸门，11 条断言依然全绿（变异体 SURVIVED）。` | keep-minimal | Historical evidence (2026-12-14); gate file comment at tmp/gate_auto_update_newfeatures.mjs:525 mentions SURVIVED; the 11 assertions were not re-run here. | 删掉闸门仍全绿（变异体 SURVIVED）＝判据无效。 |
| 0.4-5 | L112-L113 | `**可注入性本身是判据的一部分**，所以门禁里有一条断言就盯着` | enforce | Confirmed: tmp/gate_auto_update_newfeatures.mjs:560 `/deps\?\.readDescription/.test(body), 'not injectable'`; line 504 uses INV.localToolDescription; line 526 injects readDescription. | existing: tmp/gate_auto_update_newfeatures.mjs:560 assertion |
| 0.4-6 | L114 | `**一个 bug 可以整段失效而不留痕迹**。块数、边数、圈复杂度都能是合理数字，` | keep-minimal | Lesson/priority; `verdict_basis` found only in ops/ida-batch.py among ops/*.py (grep), so not universally emitted (inconclusive). | 一个 bug 可以整段失效：看判据的输入量（`verdict_basis`），不要只看结论。 |
| 0.4-7 | L116 | `**阈值必须标定**。同一个时期凭感觉定的阈值和写坏的统计会互相自洽，谁都发现不了对方。` | keep-minimal | Methodological lesson; gates such as gate_manifest_check calibration exist but no general check enforces threshold calibration. | 阈值必须标定：凭感觉的阈值和坏统计会互相自洽。 |
| 0.4-8 | L117-L118 | `**先 triage 再深入**` | keep-minimal | Priority/lesson; cli-triage has capa/floss/die/yara verbs (verified) but nothing enforces triage-before-decompile. | 先跑 `cli-triage`（capa/floss/die/yara）再决定是否全量 `decompile`。 |
| 0.4-9 | L119 | `` **`--envelope` 是判据，不是日志** `` | enforce | Existing: drivers map envelope verdict to exit codes (e.g. ops/triage-batch.py:46 '0 pass / 1 fail / 2 partial\|unknown / 3 用法错'); ops/cli_backends.py cli_call parses flat/nested envelope verdict (looks_like_envelope, ~lines 968-1005). | existing: recli.Evidence envelope + ops/cli_backends.py cli_call verdict parsing |
| 0.4-10 | L120-L121 | `` `assert_unknown`（前提没建立）与 `assert_not_applicable`（结构上不适用）**不能混用** `` | enforce | Existing gates: tmp/gate_envelope_semantics.py (22692 B) and tmp/gate_envelope_mutations.py (13766 B) exist, and both are in run_all_gates ORDER (listed by --list). | existing: tmp/gate_envelope_semantics.py + tmp/gate_envelope_mutations.py |
| 0.4-11 | L122-L123 | `` **改 `ops/` 前先 `git init` 的白名单仓库** `` | enforce | Git repo exists (git rev-parse true); .gitignore lines 74-85 whitelist corpus/manifest.json/plan.json/README.md/hard-manifest.json; git ls-files corpus returns only 4 metadata files (binaries excluded); no hooks installed (.git/hooks contains only *.sample). | existing .gitignore whitelist + git repo; proposed pre-commit/guard check (none installed) |
| 0.4-12 | L123 | `改动走「开分支 → 单独改 → gate 通过 → 合并」` | enforce | Workflow rule; no enforcement exists: .git/hooks has only .sample files; no CI config check performed (inconclusive beyond hooks). | proposed: git pre-commit/pre-push hook or CI job requiring gate pass on branch |
| 0.4-13 | L124 | `gate 必须是**输出比对**，不是「没报错就算过」。` | enforce | Rule not enforced by tmp/gate_manifest_check.py (checks C1-C8: deps/desc/cost/order/tier/count/deps-real/AGENTS size); no output-comparison meta-check found. | proposed: gate_manifest_check meta-assertion / mutation gate requiring output-comparison assertions |

## 0.5 样本库现状 (L126–L136)

| ID | Lines | Quote | Class | Evidence | Mechanism |
|---|---|---|---|---|---|
| 0.5-1 | L128-L129 | `\| 桶 \| 数量 \| 体积 \|` | delete-dup | Header only; values are data emitted by corpus/manifest.json and disk counts. | none |
| 0.5-2 | L130 | `\| `corpus/android/` APK \| 60 \| 490.5 MB \|` | delete-dup | corpus/manifest.json items: 60 kind=apk, bytes=490537073 = 490.5 MB (decimal); find corpus/android -name '*.apk' = 60. | none; corpus/manifest.json + `samples-batch.py stat` |
| 0.5-3 | L131 | `\| `corpus/windows/` 真 PE / 分发包 ZIP \| 2 / 3 \| 3.3 / 493.7 MB \|` | delete-dup | manifest: 5 kind=pe; 2 .exe = 3330280 B = 3.3 MB; 3 .zip = 493729341 B = 493.7 MB; disk corpus/windows = 5 files. | none; corpus/manifest.json + `samples-batch.py stat` |
| 0.5-4 | L132 | `\| `corpus/native/arm64-v8a/` .so \| 138 \| 81.0 MB \|` | delete-dup | Disk: 138 files, 81041184 B = 81.0 MB decimal (not in manifest's 65 items; manifest covers apk+pe only). | none; `samples-batch.py stat` / disk |
| 0.5-5 | L134 | `` 真账是 `corpus/manifest.json`（65 条，已入 git；二进制不入 git，靠它复现）。 `` | delete-dup | corpus/manifest.json items=65; git ls-files corpus/manifest.json tracked; .gitignore lines 77-85 excludes /corpus/* except 4 metadata files; git ls-files corpus = 4 files only. | none; manifest + git index |
| 0.5-6 | L135 | `` **新样本先 `verify` 再用** `` | enforce | Same rule repeated from §0.3 L101; fetch verifies sha256 at download, verify verb recomputes; no automatic use-time verify. | proposed: samples-batch auto-verify before `so`/use; duplicate of 0.3-9 |
| 0.5-7 | L136 | `` `stat` 按**真实 magic** 分桶（2026-12-08 起），`declared_wrong` 会持续报「声明与真实不符」。 `` | delete-dup | ops/samples-batch.py:581 _magic_kind; cmd_stat lines 619-678 computes declared_wrong and assert_note; reports/sample-library-state.md records commit 9271b12 on 2026-12-08. | none; code behavior in ops/samples-batch.py |

## 0.6 格式家族碰撞 (L138–L142)

| ID | Lines | Quote | Class | Evidence | Mechanism |
|---|---|---|---|---|---|
| 0.6-1 | L140-L141 | `**真值只能来自独立实现。**` | keep-minimal | Principle/lesson; reports/format-family-collision.md records androguard 4.1.4 as the independent truth (method w/ code=14997 matching ghidra/idalib). | 真值只能来自独立实现：两家相同不算数，两家 == 第三实现才算。 |
| 0.6-2 | L141 | `` `cli-bn` 曾把 zip 容器当裸 x86 解析并报 `verdict=pass`； `` | keep-minimal | Historical incident; reports/format-family-collision.md documents fn=488, arch=x86 and verdict=pass on an APK. | `cli-bn` 曾把 zip 容器当成 x86 解析却报 `verdict=pass`。 |
| 0.6-3 | L142 | `` 现在 `ops/bn-batch.py` 有 `_container_kind()`，非映像输入判 `not-applicable`。 `` | delete-dup | ops/bn-batch.py:484 def _container_kind; lines 545/550 set container/not_an_image; lines 2657-2659 ev.assert_not_applicable("作为可执行映像解析", ...); gate tmp/gate_format_family_collision.py exists. | none; code in ops/bn-batch.py + tmp/gate_format_family_collision.py |

## 0.7 门禁 (L144–L165)

| ID | Lines | Quote | Class | Evidence | Mechanism |
|---|---|---|---|---|---|
| 0.7-1 | L146-L147 | `68 条全量实测 **11912 秒（199 分钟）**，前 15 条占 89.1%，` | delete-dup | tmp/gates.json: count=70, entries=70, total_cost=11935.3 (198.9 min), by_tier fast=33/medium=23/slow=14; top-15 share=87.3% (computed); fast total 127.2s = 1.07% of total (~1.1%). STALE on 68/11912/89.1%. | none; data emitted by tmp/gates.json + `run_all_gates.py --list` |
| 0.7-2 | L147 | `每次全量 = 3.3 小时换不来更多信息。` | keep-minimal | Judgement/why; derived from gates.json total_cost 11935.3s = 198.9 min ≈ 3.3h. | 每次全量 = 3.3 小时换不来更多信息。 |
| 0.7-3 | L149 | `\| 命令 \| 跑什么 \| 耗时 \|` | delete-dup | Header only; rows mirror `run_all_gates.py --list` output. | none |
| 0.7-4 | L151 | `` \| `D:/python.exe tmp/run_all_gates.py` \| **默认**：fast 档 32 条 \| **约 2 分钟** \| `` | delete-dup | `run_all_gates.py --list` prints default: fast 33 条 (2.1 分钟), 另有 37 条中/慢/未知; gates.json fast=33. STALE: 32 -> 33 ('约 2 分钟' still ~2.1 min). | none; `run_all_gates.py --list` |
| 0.7-5 | L152 | `` \| `D:/python.exe tmp/run_all_gates.py --changed` \| 只跑 deps 与 git 改动相交的 \| 秒级~分钟级 \| `` | delete-dup | ops/tmp run_all_gates.py --changed implemented (lines 268,285-385: selects gates whose deps intersect git-changed files; no changes falls back to fast). | none; `run_all_gates.py --changed` self-documents |
| 0.7-6 | L153 | `` \| `D:/python.exe tmp/run_all_gates.py --only a,b` \| 点名 \| 视情况 \| `` | delete-dup | --only implemented (lines 272, 343-346, unknown names reported). | none; runner self-documents |
| 0.7-7 | L154 | `` \| `D:/python.exe tmp/run_all_gates.py --tier medium` \| 中档 22 条 \| 约 45 分钟 \| `` | delete-dup | `run_all_gates.py --tier medium --list` prints 23 条, 预计 26.4 分钟; gates.json medium=23, sum cost 1583.9s. STALE: 22 -> 23 and 45 -> ~26 min. | none; runner --list |
| 0.7-8 | L155 | `` \| `D:/python.exe tmp/run_all_gates.py --full` \| 全量 68 条 \| **约 199 分钟** \| `` | delete-dup | `run_all_gates.py --full --list` prints 70 条, 预计 198.9 分钟; gates.json count=70 total_cost=11935.3 (198.9 min). STALE: 68 -> 70 ('199 分钟' still accurate). | none; runner --list |
| 0.7-9 | L157 | `**每次提交后必须跑默认（2 分钟）**` | enforce | No enforcement: .git/hooks has only *.sample files; run_all_gates supports default selection; no pre-commit/post-commit hook or CI config found. | proposed: git post-commit/pre-push hook or CI running default gates |
| 0.7-10 | L157-L158 | `` 改到哪些 `ops/*.py` 就 `--changed` 补中/慢档； `` | delete-dup | `run_all_gates.py --changed` already intersects deps with git changes (lines 285-385); gate deps recorded in tmp/gates.json and validated by gate_manifest_check C1/C7. | none; `run_all_gates.py --changed` implements it |
| 0.7-11 | L158 | `` 发版或动 runner/manifest 才 `--full`。 `` | enforce | Policy only; no release/CI hook found (no .git/hooks installed; no CI config verified). | proposed: release checklist / CI job for --full |
| 0.7-12 | L158-L159 | `**未执行的不是绿** —— runner 会明写` | delete-dup | ops/tmp run_all_gates.py:684 prints `本轮 GREEN %d 条，未执行 %d 条（%s）—— 未执行的不是绿。`; line 686 prints 未执行清单. | none; runner output already states it (run_all_gates.py:684) |
| 0.7-13 | L161 | `` gate 的描述不在本文档里，在 **`tmp/gates.json`**（机器可读：tier / cost / deps / desc）。 `` | delete-dup | tmp/gates.json has 70 gate entries, each with tier/cost/deps/desc (sample: aggregator_bytes {cost:10.6,deps:[ops/cli_backends.py],desc:...,tier:'fast'}). | none; tmp/gates.json |
| 0.7-14 | L162 | `` 查某条守什么：`D:/python.exe tmp/build_gate_manifest.py`（重算）或直接读 json。 `` | delete-dup | tmp/build_gate_manifest.py exists; it regenerates tmp/gates.json (ast.get_docstring for desc + _all_gates_run7.log costs + MANUAL_COST), no subprocess calls; '重算' is accurate but it writes the whole json rather than querying one gate. | none; read tmp/gates.json directly; build_gate_manifest.py regenerates |
| 0.7-15 | L163-L164 | `` **加 gate 的规则**：必须有 `deps`、有 docstring、有实测耗时，且总数 <= 72； `` | enforce | Existing: tmp/gate_manifest_check.py BUDGET=72 (line 39), C1 deps (106-107), C2 desc (109-110; desc sourced from docstring via build_gate_manifest ast.get_docstring lines 185-186 + problems '没有 docstring 一句话描述'), C3 cost (112-114), C6 count<=BUDGET (150-151); ran: PASS 9 FAIL 0 with 70/72. | existing: tmp/gate_manifest_check.py C1/C2/C3/C6 + tmp/build_gate_manifest.py docstring extraction |
| 0.7-16 | L164 | `` `tmp/gate_manifest_check.py` 会把不合规的判红 `` | enforce | Executed: PASS 9 FAIL 0 (C1-C8 all pass, 70/72 gates, AGENTS.md 38982 B <= 48KB); code checks C1-C8 lines 106-168. | existing: tmp/gate_manifest_check.py |
| 0.7-17 | L164-L165 | `收益只由加的人享受，所以必须先删再增。` | keep-minimal | Rationale/why; C6 BUDGET=72 in gate_manifest_check enforces the count cap, but the incentive argument is subjective. | 加 gate 的边际成本由所有人承担，所以必须先删再增。 |

## Summary

**Counts per class (104 statements total):**

| Class | Statements | Quote chars (evidence proxy) | Share |
|---|---:|---:|---:|
| delete-dup | 57 | 2961 | 64.8% |
| enforce | 28 | 952 | 20.8% |
| keep-minimal | 19 | 654 | 14.3% |
| **Total** | **104** | **4567** | **100% (99.9% rounded)** |

**Per-subsection counts:**

| Section | Total | delete-dup | enforce | keep-minimal |
|---|---:|---:|---:|---:|
| 0 (intro) | 3 | 0 | 0 | 3 |
| 0.1 | 14 | 13 | 1 | 0 |
| 0.2 | 38 | 18 | 14 | 6 |
| 0.3 | 9 | 8 | 1 | 0 |
| 0.4 | 13 | 0 | 7 | 6 |
| 0.5 | 7 | 6 | 1 | 0 |
| 0.6 | 3 | 1 | 0 | 2 |
| 0.7 | 17 | 11 | 4 | 2 |
| **Total** | **104** | **57** | **28** | **19** |

**Approximate byte accounting method:** each statement's `quote` (verbatim, ≤160 chars, Unicode code points) was measured with Python `len(r["quote"])` and summed ×1.0 (ASCII=1, CJK=1, no UTF-8 byte multiplier, no formatting overhead). This counts only the quoted excerpt per statement, not full multi-sentence bullets or Markdown syntax. Totals: delete-dup 2961; enforce 952; keep-minimal 654; all 4567.

## Factually stale statements (referenced file/command/number no longer matches reality)

1. **§0.2, L40 (`cli-ida` row): "IDA GUI 已连（8737）"** — Evidence: `ops/ida-batch.py` docstring calls itself "headless IDA 驱动" and `find_idat()` launches `idat.exe`/`idat64.exe`; `ops/cli_backends.py list -v` note says "idat headless"; the string `8737` does not occur in `ops/ida-batch.py` — it appears only in `ops/cli_backends.py:8` as a DOWN port. The actual MCP backend named `ida` (official ida-mcp, HTTP) is separate and is not part of the 11 `cli-*` drivers.
2. **§0.7, L146: "68 条"** — `tmp/gates.json` has `count: 70` and 70 gate entries; `run_all_gates.py --full --list` prints 70 gates. (Should be 70.)
3. **§0.7, L146: "11912 秒"** — `tmp/gates.json` sums `total_cost` to 11935.3 s (~198.9 min). The later "199 分钟" is still accurate.
4. **§0.7, L147: "前 15 条占 89.1%"** — recomputing top-15 costs from `tmp/gates.json` gives 87.3% of 11935.3 s.
5. **§0.7, L147:L151/L163: "32 条 fast 档"** — `tmp/gates.json` `by_tier.fast = 33`; `run_all_gates.py --list` prints default fast = 33 条 (2.1 分钟). Fast-sum quote share is 127.2 s = 1.07% (~1.1%, still consistent).
6. **§0.7, L154: "--tier medium ... 中档 22 条 ... 约 45 分钟"** — `run_all_gates.py --tier medium --list` prints 23 条 and 预计 26.4 分钟; `tmp/gates.json` `by_tier.medium = 23`, cost sum 1583.9 s.
7. **§0.7, L155: "--full ... 全量 68 条"** — should be 70 条 (`tmp/gates.json` count=70; `--full --list`: 70 条, 198.9 分钟; the 199-minute figure remains accurate).
8. **§0.1, L13: "11 个后端 / 216 个动词"** — true only for the CLI subset (`ops/cli_backends.py list` = 11 CLI backends / 216 verbs). A live `stack_list({})` call on the MCP server returns **22** backends (11 `cli-*` + 11 non-CLI MCP backends: jeb, jadx, decx, r2, x64dbg, bn, bnbridge, retools, reaudit, ida, burp). The "0.3 秒内省，不 spawn 任何进程" behaviour was confirmed from source (ops/stack_mcp.py:799-820), not timed independently.
9. **Inconclusive / not asserted stale (recorded as evidence, not counted):** `ops/cli_backends.py list -v` notes for `cli-ida` ("16 verbs") and `cli-idalib` ("27 verbs") disagree with their actual verb arrays (18 and 28); the §0.2 `cli-jadx` claim "`rename-variable` 用两遍法" is present only in the cli_backends note (line 368) and could not be confirmed in `ops/jadxdriver/JadxProbe.java` (single pushRename + reloadCodeData path at lines 1026-1053; one `d.load()` at 1319). Also §0.2's "2.51 秒" MCP timing and the ">60 s" frida hang were not re-measured here (running them would spawn backends).
