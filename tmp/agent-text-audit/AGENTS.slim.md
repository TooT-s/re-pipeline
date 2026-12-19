# AGENTS.md

<!-- Slimmed from the classified original. Only `keep-minimal` statements survive;
     `delete-dup` was removed because code/tool-schema/--help already emits it, and
     `enforce` was removed because a machine already refuses the wrong action.
     Provenance: tmp/agent-text-audit/SLIM-REPORT.md -->


<!-- section 0 -->
- 这个工作区做逆向工程：.apk/.so/.exe 等二进制是主素材，优先用现成后端而不是自己拼命令行。
- 素材是 .apk/.so/.exe/.dex/.i64；ops/ 是驱动层，corpus/ 是样本库。
- 写脚本前先看 ops/ 的现成后端；它通常比自拼命令行快一个数量级。

<!-- section 0.2 -->
- 同一次调用走 MCP 比手工拼参数少 5-10 轮工具调用。
- 先看 `stack_list` 的 `note` 字段（每个后端的坑都在里面）。
- `cli-kuna` 不用打开项目，SLEIGH 规格已编进二进制。
- 已知产品缺陷：`refs-from` 返回裸 int，`xrefs` 返回 ReferenceSource，形状不对称（`ops/bn-batch.py:2246`）。尚无归一化实现，也没有判据。
- `cli-uc` 存在是因为 JEB EEmulator 跑不了 arm64 的 `mrs xN, tpidr_el0`（系统 unicorn 能）。
- 上一步输出决定下一步参数时才用 `stack_chain`。
- 互不依赖的任务并行调 `stack_call`，不要用 `stack_chain`。

<!-- section 0.3 -->
- 已知未被强制：`ops/samples-batch.py` 的 `cmd_so` 不校验 sha256。`tmp/gate_corpus_integrity.py` 现在会查出篡改，但 `so` 本身仍不 fail-closed。

<!-- section 0.4 -->
- 判据必须有阳性对照：没有对照，「工具说不是 X」与「工具坏了」等价。
- 尚无强制：没有任何 meta-assertion 要求判据必须做输出比对。`gate_manifest_check` 只查台账五项齐全，不查断言形态。
- `ida-batch.py` 的 `m_goto` 只取 `mop_z`、丢 33 条边却报 `verdict: clean`，就是缺阳性对照。
- 尚无强制：没有机制要求每条判据都有可注入的 seam 与变异测试。个别判据做到了，但那靠自觉。
- 删掉闸门仍全绿（变异体 SURVIVED）＝判据无效。
- 一个 bug 可以整段失效：看判据的输入量（`verdict_basis`），不要只看结论。
- 阈值必须标定：凭感觉的阈值和坏统计会互相自洽。
- 先跑 `cli-triage`（capa/floss/die/yara）再决定是否全量 `decompile`。

<!-- section 0.5 -->
- 同上（与 §0.3 重复）：先 `verify` 这一条目前靠人，`cmd_so` 不校验。
- 0.5 样本库现状（详情见 [reports/sample-library-state.md](reports/sample-library-state.md)）
- 0.6 格式家族碰撞（详情见 [reports/format-family-collision.md](reports/format-family-collision.md)）
- 0.7 门禁：按需跑，不要每次全量（详见 [reports/gate-ledger-defects.md](reports/gate-ledger-defects.md)）

<!-- section 0.6 -->
- 真值只能来自独立实现：两家相同不算数，两家 == 第三实现才算。
- `cli-bn` 曾把 zip 容器当成 x86 解析却报 `verdict=pass`。

<!-- section 0.7 -->
- 改到哪些 `ops/*.py` 就 `--changed` 补中/慢档；
- gate 的描述不在本文档里，在 **`tmp/gates.json`**（机器可读：tier / cost / deps / desc）。
- 查某条守什么：`D:/python.exe tmp/build_gate_manifest.py`（重算）或直接读 json。
- 台账自检：`D:/python.exe tmp/gate_manifest_check.py`（不合规会判红）。
- 加 gate 的边际成本由所有人承担，所以必须先删再增。
- 每次全量 = 3.3 小时换不来更多信息。
| `D:/python.exe tmp/run_all_gates.py` | **默认**：fast 档 32 条 | **约 2 分钟** |
| `D:/python.exe tmp/run_all_gates.py --changed` | 只跑 deps 与 git 改动相交的 | 秒级~分钟级 |
| `D:/python.exe tmp/run_all_gates.py --only a,b` | 点名 | 视情况 |
| `D:/python.exe tmp/run_all_gates.py --tier medium` | 中档 22 条 | 约 45 分钟 |
| `D:/python.exe tmp/run_all_gates.py --full` | 全量 68 条 | **约 199 分钟** |

<!-- section 1 -->
- One engine per question; open the cited file:line instead of pasting bulk output.
- Exact literal/regex, or a file you already have open: grep tool, then read — no index needed.
- 引擎分工（实测 n=17, k=10）：自然语言检索 → semble（rank1 3/8 vs 0/8，token 约 1/4）；已知符号 → `xerj_def`（9/9 rank1）。并集只多 1 个命中却要 2 倍 token。完整实测：[reports/semble-vs-xerj-bench.md](reports/semble-vs-xerj-bench.md)。

<!-- section 1A -->
- GitHub work goes through `ops/gh-batch.py`; the built-in plugins are gone (see below).
- There is no alternative route: the plugin/platform that used to answer is gone.
- gh-batch.py imports only stdlib plus local `ops/` modules, so either interpreter runs it.
- MCP clients time out well under a minute; run any crawl whose `eta_seconds` exceeds ~60 s as a background CLI job." Cite a measurement or drop the 2382/25/131.4 s numbers.
- Crawls that finish in seconds are fine over MCP." Drop the unverified sample.
- `gh_plan` prints `eta_seconds`; above ~60 s use the CLI as a background job (`run_in_background` + `job_output`), not the MCP tool.
- Two mutants first survived: the bool one was equivalent (retargeted); `drop-stderr` was a real gate gap (now covered)." Keep the lesson, drop the run narrative.
- Do not re-add the `github` platform or dsh-github-repo-search.
- A crawl is complete only when `payload.stop_reason == "complete"`.
- Keep as-is; it is a section header, not a rule.
- Blocking is IP-level and intermittent: no client setting fixes it; wait for the window." Cite the report inline.
- `stop_reason=transport` at per_page=25 means the window closed — wait, do not retry.
- Keep as-is; it is a section header.
- These five behaviours are pinned by gates; changing them means changing the gate first.
- gh-batch 的五处谎报及其判据见 [reports/gh-batch-lie-fixes.md](reports/gh-batch-lie-fixes.md)。
- 大陆网络为何随时会断：[reports/gh-network-in-mainland-china.md](reports/gh-network-in-mainland-china.md)。

<!-- section 2 -->
- Most datasets are `<prefix>-docs`; `*-docs` matches them all." The enumeration is illustrative; `xerj_map` is the authoritative list.
- `bn-extract-docs`: BN type/signature library + clang headers (~50k records)." Content hints are orientation no tool emits.
- `frax-*` = Frida/hook runs, `jeb-out-docs` = decompiled Java, `re-docs` = RE notes." Index-to-topic mapping is not derivable from index names.
- `ops-*` = ops/evidence logs, `skill-merge-*-docs` = agent-skill sources.
- Deliberately not indexed: 17sui, reqable_re, bare `jeb`, bn_personal, intehub, workspace root dumps." A negative-space list is emitted nowhere.

<!-- section 3 -->
- Keep task → vbs → ps1; a task whose action is powershell.exe flashes a console window on every run." Drop the incident narrative.
- It is spawned per client connection, so killing it drops only that client's xerj tools until it respawns.
- A fresh node can wedge silently on a stale lock (no CPU, no listener) — hence the watchdog's 150 s boot grace and wedged-kill branch.
- log at `C:\Users\20484\.xerj\watchdog.log`; trims to the last 1500 lines once it passes 200 KB." Resolve the size/trim conflation.

<!-- section 3B -->
- Two context layers; full version in [context-tool-layers.md](reports/context-tool-layers.md)." The pointer is the entire value.
- Keep as-is — one line, and no tool description contrasts the two layers.
- Rewrite the ctx half as a pointer ("ctx path bypasses DSH policy — see §4") and keep the bili cache-invalidation clause, which exists only in dist.
- History already large → fold with bili; about to run a 500-line command → cut volume first, then ctx_execute.
- Never fold mid-task; fold a range only once the current subtask is done reading it.
- Judge with acp_cache's breakeven-turns figure: folding loses money when it exceeds the turns remaining." Keep the pointer; drop the unverified `n*` glyph.
- They save different accounts — ctx_execute the not-yet-produced output, compress the already-in-context history; not either/or.

<!-- section 4 -->
- Keep: 大输出分流（§4 目录）
- ctx_execute 只做只读计算并压缩输出。
- ctx_execute 里没有 jq。
- ctx_execute 的 rg 是 /c/Tools/ripgrep/rg。
- ctx_execute 的 cwd 是 ~/.dsh/profiles/desktop，要用绝对路径或先 cd。
- ctx_execute 由 cmd.exe 之上的一层启动。
- 静默改写要分两条归因。
- 位置操作数在两边各映射到自己的虚拟根（niubash: winuxcmd\，Git Bash: D:/Git/）。
- ctx_* 只用于只读计算并压缩输出，不是通用 shell。
- 只有 Git Bash 改写 --flag=value 的值；niubash 不改。
- 默认解析到的 awk 在两边都正常。
- Git Bash exec 到 winuxcmd awk.exe 时程序文本被当路径改写。
- 破坏来自 MSYS argv 转换 x winuxcmd 原生 exe，不是 Git Bash 本身。
- 只有 Git Bash 解析到 winuxcmd 的 awk.exe 时才会崩。
- 判据 = command -v awk 指向哪个 awk。
- /usr/bin/awk、MSYS2_ARG_CONV_EXCL='*'、bash -lc 三种修法都有效。
- 只有嵌套 bash 继承了 winuxcmd PATH 时 awk 才崩（-lc 不崩，-c 崩）。
- --flag=value 只在 Git Bash 层被改写，niubash 层不改。
- ctx_execute 的输出不能当 ops_bash 的事实。
- 选错通道 = 命令脱离 DSH 策略范围，不只是慢。
- 按任务选语言：shell 管道、python 解析、javascript 处理 JSON。
- ctx_execute 不受 DSH 权限预设与文件 sandbox 管辖。
- ops_bash 就是 bash；bash 未挂载不等于只能走 ctx_execute。
- 用 python 的 decode('utf-8','replace')；iconv 只在 ctx_execute 里有
- .asar 是文件；cd 报 Not a directory，按字节偏移读。
- 在 asar 里按 finditer 的偏移取 data[n-450:n+450] 并清 NUL。
- ctx_* 全缺先查 MCP server 是否起来。
- ctx MCP server 启动时自报 NODE_MIN 24.15.0，不需要抄进文档
- 只用 context-mode 的 MCP 工具，hook 那半没装。
- workspace 内 shell 活默认走 ops_bash。
- ctx_execute 不受 DSH 权限预设/文件 sandbox 约束。

<!-- section 5 -->
- Keep: shell 习惯小节标题
- niubash 36/39 探针通过且不改写 --flag=value。
- awk 差异是跨工具链 exec 差异，不是 shell 差异。
- niubash 也改写位置操作数，只是不改 --flag=value；真实盘符用 /c、/d。
- 同一条命令两边 argv 对照。
- 位置操作数两边都映射；只有 Git Bash 改写 --flag=value。
- /usr /etc /opt /var 是 niubash 虚拟根；真实盘符用 /c、/d。
- niubash 里 /proc 不存在。
- 标注测量来源与报范围而非点值。
- test -e 在 niubash 里对 /proc 会假阳性。
- Git Bash 的 /proc 只对 MSYS 程序可见。
- 虚拟根只对本工具链生效，别交叉引用。
- jq 不在 niubash PATH；需要时用绝对路径或 bash -lc。
- LC_CTYPE 未设，CJK 长度按字节。
- 设 LC_CTYPE=C.UTF-8 即可修复 CJK 长度。
- CJK 长度/截断用 python，不用 ${#v}。
- 别在 ops_bash 里套 Git Bash：argv 改写回来还多付启动。
- 非 ASCII 输出要显式编码：设 PYTHONIOENCODING=utf-8 或写文件。
- GBK 编不出的字符会直接抛 UnicodeEncodeError 终止调用。
- 用 sys.stdout.reconfigure(encoding='utf-8') 或写文件（注意 /tmp 不是同一路径）。
- ops_bash 退出码透传正确。
- pwsh 下缺失命令也是 1，不能当程序跑过的证据。
- 跨 shell 不比计数：先把谓词对齐。
- SHELL_TOOLS 只有 bash/pwsh，不含 ops_bash。
- 协议在 dsh-ops 驱动层，不在工作区 guard 里。
- 三个旧基准脚本都不在了，别引用其路径。
- 照 shell-engine-comparison.md 的探针方法重写。
- 本条结论取代 2026-11-20 版。
- 直接跑 git 是三条路径里最省的。
- 套一层 bash -lc 慢 2-5x。
- 换 pwsh 慢一个量级。
- 报量级与比例，不抄绝对毫秒。
- 别为了用 bash 再嵌 bash，别为跑 git/node/python 换 pwsh。

