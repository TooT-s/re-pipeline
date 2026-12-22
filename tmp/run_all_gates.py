#!/usr/bin/env python3
"""按顺序跑所有 gate，记 rc + 结论分类，输出汇总表。不修改任何被测文件。

2026-12-12 修：原实现只看 rc，于是两类假绿被当成通过：
  1) **全段 SKIP** —— `gate_yara_rules.py` 曾在样本不在场时打印
     `PASS  (4 skipped)` 并 exit 0。rc=0 但**一条判据都没执行**，
     而它的自检变异体因此"未被杀"。判据的价值上限 = 阳性验证强度，
     SKIP 掉的判据强度是 0，不能算绿。
  2) **汇总行被 tail 截断** —— 只看最后 12 行里第一个含 PASS/FAIL 的字串，
     有些 gate 的总结在更上面，抓到的是某一段的 PASS。
现在：完整输出里数 PASS/FAIL/SKIP 令牌，并单独识别汇总行；
      新增状态列 GREEN / RED / SKIP-ONLY / TIMEOUT / CRASH。
"""
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.path.join(ROOT, "tmp", "gate_logs")
os.makedirs(LOG, exist_ok=True)
PY = sys.executable

# 解释器不是「随便哪个 python 都行」：`gate_cached_builduc.py` 与
# `gate_hunt_hit_criteria.py` 都 import `ops/uc_batch_lib.py` → `from unicorn
# import ...`，而 **只有 D:/python.exe 装了 unicorn 2.1.4 + capstone 5.0.7**。
# 用 sys.executable（3.10 / 3.13 都可能）跑，它们必然
# `ModuleNotFoundError: No module named 'unicorn'` → rc=1 → RED，
# 而真相是「解释器选错」，不是 gate 失败。2026-12-13 实测。
# 这两个 gate 在 GATE_PY 里单独指定，其余仍用 sys.executable。
GATE_PY = {
    "cached_builduc": r"D:/python.exe",
    "hunt_hit_criteria": r"D:/python.exe",
    # sweep_json 的 PY = sys.executable，它用**调用自己的解释器**去跑
    # ops/uc-batch.py 的子进程；而 uc_batch_lib 需要 unicorn，只有
    # D:/python.exe 有。用 sys.executable 调它 → 每个 case 都是
    # {"__error__":"ModuleNotFoundError: No module named 'unicorn'"} → 6/6 DIFF。
    # 2026-12-13 实测：这个 gate 的「失败」有两次都是解释器选错，不是被测对象错。
    "sweep_json": r"D:/python.exe",
    # ── 2026-12-16 补：上表原来只列了 3 条，而**实际有 7 条 gate 会
    # `import ops/uc_batch_lib.py`（→ `from unicorn import ...`）**。
    # 另外 4 条（reloc_stats / sturb_score / sturb_golden / sturb_equiv）
    # 靠运气：reloc_stats 恰好没在模块顶层用到 unicorn 符号所以能跑，
    # 另 3 条直接 ModuleNotFoundError。
    # 实测：`python tmp/gate_sturb_golden.py` → 顶层 `import uc_batch_lib as L`
    # → `File "ops\uc_batch_lib.py", line 28, in <module> from unicorn import (`
    # → rc=1。而 `D:/python.exe tmp/gate_sturb_golden.py` → PASS 8 / FAIL 0。
    # 默认 fast 档跑批里这三条因此长期显示 **CRASH**（不是 RED，因为没结论行），
    # 报表上看起来像「判据没跑」，实际是解释器选错。**未执行的不是绿，
    # CRASH 的也不是红** —— 这两种都不该混进「本轮 GREEN n 条」的分母里装点门面。
    "reloc_stats": r"D:/python.exe",
    "sturb_score": r"D:/python.exe",
    "sturb_golden": r"D:/python.exe",
    "sturb_equiv": r"D:/python.exe",
    # gh_mcp 是另一类：它 import `ops/gh-mcp.py` 外层，而那个外壳
    # `import mcp`（stdio MCP SDK）。系统 python 没装 mcp → 每次都是
    # `[gh-mcp] mcp 导入失败(第 1 次):ModuleNotFoundError: No module named 'mcp'`
    # 且 gate 停在 [A]，rc=1 → CRASH。D:/python.exe 装了 mcp，rc=0 全绿。
    "gh_mcp": r"D:/python.exe",
}

# 需要**命令行参数**的 gate。裸跑会走 default 分支并崩（sweep_json 的
# `with open(arg)` 在 arg=None 时 TypeError；它的 docstring 要求
# `diff <base.json>`）。2026-12-13 全量跑批里它就是这样报 CRASH 的 ——
# 那是调用方式错，不是被测对象错。
#
# 基线 tmp/sweep_base.json 已于 2026-12-13 重设（旧版存为
# tmp/sweep_base_20261205.json）。旧基线是 2026-12-05 的，早于两次**有意的**
# 判据改进，因此永远对不上：
#   1. `_sturb_score`（commit 533cd01）：命中从「strs 非空」改为「得分 >= 3」。
#      旧基线里那 5 条 hit（r28c / mq8, / #Ik^ / *IHa / 8SWC）在新判据下
#      **全部得 0 分** —— 它们是模拟中从加密块捡出的噪声，不是明文。
#   2. on_write 区间合并：逐字节 strb 拼出的明文这才收得到，sweep 的
#      hit_rows 因此从 [] 变成 7 条（libSmartPlayer.so|--budget 40）。
# 两处都是改进，不是回归。重设基线后 6/6 MATCH，且**两次运行完全一致**
# （unicorn 确定性）—— 这正说明新基线捕获的是真实状态而非抖动。
GATE_ARGS = {
    "sweep_json": ["diff", "tmp/sweep_base.json"],
}

# 每 gate 墙钟预算，单位秒。默认 2400。
#
# 为什么需要这张表：单一上限会把**跑得完的 gate 判成 TIMEOUT**，而 TIMEOUT
# 在台账里与「判据失败」无法区分。2026-12-13 实测 `triage_hard` 3480s 跑完、
# PASS 70 / FAIL 0，却在基线 `tmp/_all_gates.log` 与 `run5` 里**连续两轮**
# 被记成 TIMEOUT（各 2400.1s / 2400.0s）—— 一个从不被看红的 gate 等于不存在。
#
# 别再写成「三次」：`run4` 的日志里 `triage_hard` 出现 **0 次**，那是一次
# 24 个 gate 的局部跑批，根本没走到它。计数要按日志里的实际行数，不是印象。
#
# 加新条目之前**必须先单独跑一次并记下实测耗时**，不要凭感觉给数
# （AGENTS.md §0.4.3：阈值必须标定）。
GATE_TIMEOUT = {
    "triage_hard": 5400,        # 实测 3480s（PASS 70 / FAIL 0），留 55% 余量
}

# 顺序：轻 -> 重
ORDER = """
decode_selfcheck de4dot_selfcheck note_run_selfcheck proc_tree_selfcheck
re_discover_selfcheck sturb_verdict_selfcheck yara_selfcheck caps_contract
backend_collision apk_collision
decode_parity magic_kind reloc_stats diff_sig aggregator_bytes callees_caps
caps_nonpaged caps_rest caps_xref_family filter_total funcs_coverage
funcs_pdata_audit limit_effective mlil_truth xrefs_limit timeout_evidence
sweep_json capa_rules_shape capa_selfcheck yara_rules
de4dot_argv taplmatch bn_readside_limit ghidra_readside_caps jadx_caps
decode envelope_semantics envelope_mutations dex_legal
auto_update_probe_isolation
coverage_denominator proc_tree note_run re_discover sturb_score sturb_verdict
sturb_corpus_verdict sturb_golden sturb_equiv sturb_full
ghidra_hard heavy_timeout shell_apk triage_hard jeb_disasm
""".split()

# 2026-12-13 补登：盘上一直有、ORDER 里一直没有的三个 gate。
# 每一个都先手工跑通并记下结论再登记 —— 往列表里加个名字不等于覆盖，
# 前两次尝试就是被解释器坑了：它们 import `ops/uc_batch_lib.py` →
# `from unicorn import ...`，只有 D:/python.exe 有 unicorn，
# 用 sys.executable 跑必然 ModuleNotFoundError → rc=1 → 假 RED。
# 2026-12-19：已知红、但**必须留着**的判据。它们在 `--changed` 与默认档里不参与门控
# （否则一个真实缺口会把所有人的提交堵死），但 `--only` 点名可以跑，且台账里必须有记录 ——
# 悄悄不登记，是这个缺口长期没人看见的原因。
OPTIONAL_GATES = [
    # 2026-12-21 复核后仅剩这一条。它在**本机当前状态下已转绿**（290 个技能，0 条超
    # 500 字符，0 条触发条件落在截断之后）。之所以仍留在这里而不是进 ORDER：它判的是
    # ~/.agents/skills 与 ~/.dsh/skills 下的用户安装技能（多数来自市场），不在本仓库里，
    # 任何人装一个新技能都可能把它变红，让别人的提交替市场的描述缺陷买单。
    # 绿了也要留档，因为它守的是一个会静默复发的缺陷：描述超长只会让触发句看不见，
    # 不会有任何报错。
    "skill_description",
]

# 2026-12-21 复核结果，留档以免下次又把已绿的当红的：
#   corpus_integrity  → PASS 6/0，已转正进 ORDER
#   task_spec_vs_gate → PASS 6/0，已转正进 ORDER
# 复核方法：直接跑 gate 取**真实退出码**。第一次我用
#   `gate.py 2>&1 | tail -6; echo rc=$?`
# 取到的是 tail 的退出码（恒 0），于是把「GATE FAIL」误读成绿。取退出码时
# 不能让管道在中间 —— 这正是本仓库 §0.4「判据必须有阳性对照」的同类错误。

ORDER += [
    "cached_builduc",      # D:/python.exe；对照 20/20 一致
    "hunt_hit_criteria",   # D:/python.exe；13 passed 0 failed
    "gh_batch",            # PASS 422 / FAIL 0
    "aggregator_collision",  # cli_call 通道 == 直跑 argv 通道（11 后端）
    "gh_mcp",              # PASS 35 / FAIL 0；变异体 KILLED 7 / SURVIVED 0
    "runner_classify",     # PASS 14 / FAIL 0；变异体 zero-substring 被杀
    "manifest_check",      # PASS 7 / FAIL 0；守 gates.json 自身（防增殖）
    # 2026-12-19：把 AGENTS.md §0.4/§0.7 里三条「声称已机械化、实际没人管」的规则落成判据。
    # 它们是 W1 必须在分支上、W2 默认档可跑、W3 --full 只在改 runner/manifest 时用。
    # 阳性对照：detach HEAD 后 W1 立刻判红（已实测 exit 1）。
    "workflow_discipline", # PASS 6 / FAIL 0
    # 2026-12-19：把「声称已强制、实则无人管」这个反复出现的失败形态本身变成判据。
    # 它读分类台账，拒绝任何「标 enforce 却不指出可核对产物」的行；阳性对照用 R45 之前的
    # 真实台账（5 条 proposed:）验证过会变红。
    "claim_discipline",    # PASS 3 / FAIL 0
    # 2026-12-19：撤回必须开场可见。7 份报告把「上一版结论被推翻」埋在 2–17KB 处，
    # 而 dsh-crash-multisession-rca §2.3 甚至推翻了**另一份报告**的结论、那份自身无标记。
    "report_retraction",   # PASS 3 / FAIL 0（补了 7 条读前须知之后）
    # 2026-12-19：delete-dup 声称「事实由某份报告产出」时，那份报告必须仍有指针可达 ——
    # 否则事实和指针会一起被删（R71 的循环删除）。实测：回退到修前台账时 E2 立刻报出
    # 10 条 semble-vs-xerj-bench 的循环依赖。
    "ledger_emitter",      # PASS 5 / FAIL 0
    # 2026-12-20：精简稿不得夹带分类批注 / 自认重复 / 被拍平的表格或标题层级。
    # 起因是一次近失：替换后系统把新文件注入回本会话，才第一次读到它 —— 而当时所有既有判据
    # 都是绿的。当前草稿**故意保持红**，因为那三类缺陷还没修。
    "slim_artifact",       # 见 reports/agents-slim-not-shippable.md
    # 2026-12-20：文档里写的「全量 N 条 / fast 档 N 条 / N 分钟」必须与台账一致。
    # 实测两份文档都写着 68 条 / 32 条，而台账是 78 / 41 —— 数字是手抄的，没人看守。
    "count_claims",        # PASS 7 / FAIL 0
    # 2026-12-20：精简稿不仅要「形状对」，还要「读得懂」。起因是一次带完整流程的替换：
    # 4 条判据全绿、11 项事实齐全、自动回滚就位，换成后被读者一眼看出 §0.1 的示例全没了、
    # 15 条 bullet 只剩标题、§0.5 成了空节、表头是我造的「项1|项2|项3」。已回滚。
    "slim_content",        # 见 reports/agents-slim-content-loss.md
    # 2026-12-20：交付物必须说明它对应哪一条裁定。起因：R1 裁定「采用 C」（432 字节），
    # 而实际交付的是 12,596 字节、按分类证据重写的版本 —— 两者都让文件变短，读起来像同一件事。
    # 没有任何判据会问「你的交付对应哪条裁定」。见 reports/verdict-vs-delivery-mismatch.md
    "delivery_provenance", # PASS 4 / FAIL 0


    # 2026-12-19：AGENTS.md 引用的每个路径都必须存在。本轮手工发现 4 处死引用
    # （.WNCRY 三个脚本根本不存在、shell-bench.txt 不存在），这类缺陷 100% 可机器判定。
    # 白名单里的「已知缺失」会被 D3 反查：文件一旦回来却还在名单里，也会判红。
    "doc_references",      # PASS 4 / FAIL 0
]

# 2026-12-14：`gh_mcp` 是 `tmp/` 下唯一「盘上有、ORDER 里没有」的 gate。
#
# 它堵的是 `ops/gh-mcp.py` 这层外壳 —— 参数翻译 + 结果归一化，一条判定逻辑都
# 没搬（阈值/退避/窗口二分仍在 gh_batch_lib），所以 `verdict`/`stop_reason`
# 是 CLI 的原判而不是外壳算的。外壳出错的方式是**静默改写**：`exit=1 +
# verdict=fail` 被当成 `ok=True` 的错误、`stop_reason` 被折叠、`True` 发成裸
# flag、`rows_truncated` 不报、usage 退出码被当成崩溃、正常路径的 stderr 被吞。
# 六种都属于「结论还在，语义已经变了」，没有判据就没人看得见。
#
# 前提：`tmp/mut/run_mutants_gh_mcp.py` 在 2026-12-14 之前**一次都没打出过结论**
# —— 它 `print` 一个从 `decode("utf-8","replace")` 来的 `\ufffd`，在中国区
# Windows 的 GBK stdout 上直接 UnicodeEncodeError，死在 KILLED 汇总行之前。
# 已修（子进程 PYTHONIOENCODING=utf-8 + 本进程 reconfigure），现测 KILLED 7 /
# SURVIVED 0。**别只看 AGENTS.md 里那行数字，要能自己跑出来。**

# `gate_sturb_full.py --selfcheck`：2026-12-13 新加。
#
# 这个 gate 原来拿 `json.dumps(a) == json.dumps(b)` 比整份快照，把「核心结论
# 回归」与「判据改进新增了观测字段」压成同一个 DIFF —— 于是它从 commit a34c7ff
# 之后**永远红**，而且没有任何方式证明它还能抓到回归。
#
# 第一次修完做变异测试时踩了个坑，值得单独写下来：我把变异写进
# `tmp/sturb_*.json` 再跑 gate，M3/M4 都没被抓到 —— 因为 gate 自己会先重跑驱动
# **覆写**那两个文件，变异在比较之前就没了。判据的变异体测不到判据，等于没测。
#
# 所以把取数与比对拆成 `compare(ref, cur)` 纯函数，另开 `--selfcheck`
# 直接喂合成快照（不跑 jadx/uc、不碰磁盘）。四个变异体必须全被杀：
# 核心字段改值 / found 多一条 / 塞未登记新字段 / cur 缺核心字段。
#
# runner 的路径模型是 `tmp/gate_<name>.py`，所以这里要的是一个独立入口
# `tmp/gate_sturb_full_selfcheck.py`（转发到 `--selfcheck`），
# 而不是给 `sturb_full` 加 args —— 后者会让真正的比对段在列表里消失。
ORDER += ["sturb_full_selfcheck"]

# 2026-12-13：五路 CLI 碰撞（ida / idalib / bn / ghidra / jeb / jadx）。
#
# 为什么不是给 `backend_collision` / `apk_collision` 加参数：那两条是**按输入族**
# 切的，各管一摊，合起来恰好漏掉「某一路在自己做不了的输入上承认做不到」。
# 实测 `cli-ida classes` 在 APK 上 `ok=False verdict=fail` —— 不适用被报成失败，
# 而只比数字的 gate 永远看不见它（它没有数字，会被 SKIP）。
#
# 判据是真值对齐，不是两家互比：
#   ELF: ida==idalib 逐位、ida.plt==ghidra.plt、bn==ida−extern、残差按段可解释
#   APK: jeb class_count == androguard dex class_defs（独立实现，见 §0.6 教训）
# 真值快照 tmp/_truth_apk_class_defs.json 由 androguard 4.1.4 冻结。
ORDER += ["five_way_collision"]

# 2026-12-13：AGENTS.md §0.6 记录的那条门禁一直没有入库 —— 它是 61 个 gate 里
# 唯一一个「写完、跑绿、却没被 runner 调用」的。没入库的 gate 等于不存在的 gate：
# 它不会在回归里红，也就不会阻止任何人把 §0.6 的修复改回去。
#
# 它堵的是跨家族缝隙：`backend_collision` 只比 .so 侧、`apk_collision` 只比 APK 侧，
# 于是「native 前端被喂进 zip 容器」两边都不管。实测 cli-bn 把 APK 当裸二进制猜成
# x86，报 488 个函数 / 24575 条字符串而信封仍是 verdict=pass。修后 bn 标
# container={"kind":"archive"} + assert_not_applicable。
ORDER += ["format_family_collision"]

# 2026-12-15：billion-context 的「旧目标永久 binding」缺陷。病灶在插件的默认
# prompt pack 里（`those objectives remain binding until ...`），与任何 MCP 无关 ——
# 实测 42/42 个出网请求的 system[0] 都是这一句，且首条 user 消息被
# `rebuildMessages` 的 firstUserPinEnd 逐字 pin 住永不折叠，两条通道叠加就是
# 「换了话题模型还在做最初那件事」。
#
# 判据本体是 `.mjs`（必须 import 生产的 dist chunk 才算数），本文件是转发入口，
# 与本仓 `gate_sturb_full_selfcheck` 同一模式。阳性对照盯的是 default/lean 两个
# 内置包仍在带病 —— 若哪天它们也变干净了，说明测的不再是那个病灶，判据要重写
# 而不是变绿。
ORDER += ["bili_objective_ttl"]

# 2026-12-16：dsh-auto-update 的三套判据本体是 `.mjs`（要 import 生产的
# `lib/*.js` 与编译前的 client 模块），原来只有 .mjs、没有 .py 入口 ——
# 于是 1247 条断言**从未进入 ORDER、也从未进过 gates.json**，任何一次
# 「全量跑门禁」都不执行它们。三条 .py 是转发入口（与 gate_bili_objective_ttl
# 同一模式），耗时是实测：199s / 62s / 0.1s —— 前两条是 medium 档，所以默认
# （fast 档）仍不会跑，但 `--tier medium` 与 `--full` 现在能覆盖到它们。
ORDER += ["auto_update", "auto_update_ui", "auto_update_newfeatures"]

# 2026-12-16：另外两条 .mjs 门禁**根本没有 .py 入口**，因此从未被任何一次
# 跑门禁执行过 —— 它们的红/绿从来不存在于任何台账。
#   gate_skill_source.mjs   (62 条)  内容比对档，曾被 fixture 里的 `path:'p'`
#     撞上 2026-12-14 新加的「basename 必须等于 SKILL.md」结构闸而假红 5 条；
#     同一支里还有一条更隐蔽的**判据过期**：它断言全 404 应当 `unreachable`，
#     而生产代码在 2026-12-12 就把「全 404」改判 `all-gone`（事实，不是未知）。
#     两条都修好，并补了网络抛错的阳性对照（否则「什么都报 all-gone」也能过）。
#   gate_version_readers.mjs (60 条) 六个本地版本读取器，含 .NET 版本文本
#     "10,0,1026,32716" 之类的阴性对照。
# 实测耗时：skill_source **22.9s**（它真的去读本机 ~/.claude/skills 下
# 那个 21KB 的 SKILL.md 并跑两次内容比对）、version_readers 0.5s。
# 前者越过 fast 档的 20s 门限 → medium；后者 fast。**这一档是实测定的，
# 不是按「看起来快」猜的** —— C5 会拿 cost 与 tier 对账，猜错就判红。
ORDER += ["skill_source", "version_readers"]

# 2026-12-21 补登：探针自身必须自证的通用门禁。
#
# 由来：packer-matrix 调研里出现过 6 次测量/解析错误，每次都产出了**看起来
# 合理但含义错误**的数字 —— 读 `end` 而工具给 `size`（84 行全 real=0）、
# 用 find_functions 而 Ghidra 只在 get_functions 里给 size、只数行数不验证
# 行的含义（把误报率 50% 的工具排第一）。全都是静默失败。
#
# ops/probe_guard.py 把这些失败变成响的；本 gate 负责不让那个库腐烂：
# A 自检三项历史 bug 必被抓、B 真实二进制上错字段被拒/对字段被收（阳性对照）、
# C/D 两个变异体必须让自检从 3/3 掉到 2/3（证明判据有牙）、E 未变异必须绿。
#
# 实测耗时约 30s（含两次变异体重跑），故登记在 fast 档。
ORDER += ["probe_guard"]

# 2026-12-21 复核 OPTIONAL_GATES 的三条：实测两个已转绿，一个仍是真红。
#
# corpus_integrity  → 实跑 PASS 6/0（62 个文件 sha256 实算、138 个 .so 可追溯、
#                     并有阴性/阳性对照）。当初登记为红是因为 3 个分发包 ZIP
#                     只在 manifest 里、盘上没有；现在那三条已退役，缺口闭合。
# task_spec_vs_gate → 实跑 PASS 6/0（T3 契约术语在判据头部与可见规格一致，
#                     并带合成规格的正/负对照）。当初的种子文档冲突已和解。
#
# 这两条不再是"已知红"，按 §0.7 的规则必须先删再增 —— 所以从
# OPTIONAL_GATES 移出，正式进 ORDER；否则它们既不在门控里、台账也要单独解释。
#
# skill_description 在 2026-12-21 曾转绿（当时 290 个技能，0 超长，0 隐藏触发；
# 273 条描述被就地改写成触发句在前，正文逐字节保持不变，原件在 .tmp/skill-backup/）。
# **2026-12-23 复核已转红**：装 100x-engineer-skill 后技能数 290 → 310，
# 新增的 3 条描述超 500 字符（unslop-text 839 / 100x 700 / 100x-grind 550），
# 实跑 `D:/python.exe tmp/gate_skill_description.py` → FAIL T1+T2。
# 这 3 条都是 `~/.agents/skills/` 下指向 `node_modules\100x-engineer-skill\` 的软链，
# 改本地软链无效（npm update 会覆盖），只能改上游或在这里标明豁免。
# 它仍留在 OPTIONAL_GATES，理由是**判据对象不在本仓库**（它读用户安装的市场技能），
# 不是因为它绿——现在它是红的，谁要跑全量必须先看到这行。
ORDER += ["corpus_integrity", "task_spec_vs_gate"]

# ── 按需选择 ────────────────────────────────────────────────────────────────
# 全量 63 条实测 **11651 秒（194 分钟）**，其中前 15 条占 89.1%，27 条 <=20s
# 的合计只占 1.1%。所以「每次都全量」不是更安全，而是更不可能被真的执行 ——
# 一个跑不动的套件等于不存在（AGENTS.md §0.7 ③ 同一类错误）。
#
# 默认只跑 **fast 档（<=20s，29 条，约 2 分钟）**；慢档要么用 --full 显式要，
# 要么用 --changed 按改动映射。**但选择必须留痕**：从不执行的 gate 会腐烂，
# 所以每条 gate 的最近执行时间记在 tmp/gate_runs.json，--stale-days 把
# 「太久没跑」的报出来（默认 14 天，只警告不判红 —— 它说的是台账陈旧，不是判据失败）。
ARGS = sys.argv[1:]
MANIFEST_PATH = os.path.join(ROOT, "tmp", "gates.json")


def _arg(flag, default=None):
    """取 --flag 的值。**后面紧跟另一个 --flag 时不算值** —— 否则
    `--changed --list` 会让 git 收到 `git diff --name-only --list`，
    调用静默失败 → 改动集为空 → 退回 fast 档，然后「看起来正常」。
    实测踩过：这就是 --changed 一开始只选 2 条的原因。"""
    for i, a in enumerate(ARGS):
        if a == flag:
            if i + 1 < len(ARGS) and not ARGS[i + 1].startswith("--"):
                return ARGS[i + 1]
            return default
        if a.startswith(flag + "="):
            return a.split("=", 1)[1]
    return default


def _flag_present(flag):
    return flag in ARGS or any(a.startswith(flag + "=") for a in ARGS)


def load_manifest():
    if not os.path.isfile(MANIFEST_PATH):
        return {}
    try:
        return json.load(open(MANIFEST_PATH, encoding="utf-8"))["gates"]
    except Exception:
        return {}


MANIFEST = load_manifest()

MODE = "fast"                     # 默认：只跑快档
if _flag_present("--full"):
    MODE = "full"
if _flag_present("--changed"):
    MODE = "changed"
if _flag_present("--tier"):
    MODE = "tier"
ONLY = _arg("--only")

selection_note = ""


def _tier_of(g):
    return (MANIFEST.get(g) or {}).get("tier", "unknown")


def _deps_of(g):
    return set((MANIFEST.get(g) or {}).get("deps") or [])


# --changed 的噪声边界：`tmp/` 下随时有几百个未跟踪的运行产物（本次实测 385 个 `??`），
# 把它们算进「改动」会让 `--changed` 退化成「永远选中一堆不相干的 gate」。
# 所以未跟踪文件**只在它本身就是 gate 或清单**时才计入；
# 已跟踪的修改不受此限（那是真的改了源）。
_TRACKED_ONLY_DIRS = ("tmp/",)

# 一个「静默失败」的改动收集器有多坏，这里有过实测：本函数第三段曾经写成
#   subprocess.run(["ls-files", "--others", "--exclude-standard"], ...)
# —— **少了 "git" 前缀**，于是每次都抛 FileNotFoundError，被下面那句
# `except Exception: pass` 吃掉。后果不是报错，而是「未跟踪的新文件从未进入
# 改动集」这件事从 2026-11 起一直成立、且从没有任何迹象：
#   · `--changed` 只看见 git 已跟踪文件的修改；
#   · 而本工作区的白名单 .gitignore 让绝大多数生产文件在**首次 add 之前
#     全是未跟踪** —— 也就是说，新写的插件、新加的 gate，改了不会被选中。
# 2026-12-16 实测：`_git_changed("HEAD")` 返回 4 个文件，而真实未跟踪候选有 471 个。
# 判负与掐死在证据上等价（AGENTS.md §0.4 第 1 条）—— 所以这里**不再吞异常**：
# 收集失败要能被看见，宁可让 --changed 报错，也不要让它安静地少选。
_GIT_ERRORS = []


def _git(*args):
    """跑一条 git 子命令并返回 stdout 行集；失败时记录到 _GIT_ERRORS 并返回空。

    不再用裸 `except Exception: pass`：静默的上界就是「永远不知道它没跑」。
    """
    try:
        r = subprocess.run(["git"] + list(args), cwd=ROOT, capture_output=True,
                           text=True, encoding="utf-8", errors="replace",
                           timeout=60)
        if r.returncode != 0:
            _GIT_ERRORS.append("git %s -> rc=%d %s"
                               % (" ".join(args), r.returncode,
                                  (r.stderr or "").strip()[:120]))
            return []
        return [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()]
    except Exception as exc:                       # 解释器起不来、超时、git 不在 PATH
        _GIT_ERRORS.append("git %s -> %s: %s"
                           % (" ".join(args), type(exc).__name__, exc))
        return []


def _git_changed(ref):
    """改动集：已跟踪的修改 + 暂存 + 相关目录下未跟踪的新文件。"""
    files = set()
    files |= set(_git("diff", "--name-only", ref))
    files |= set(_git("diff", "--cached", "--name-only"))
    for ln in _git("ls-files", "--others", "--exclude-standard"):
        if ln.startswith(_TRACKED_ONLY_DIRS) and not (
                ln.startswith("tmp/gate_") or ln in ("tmp/gates.json",)):
            continue     # tmp/ 下的运行产物不是改动
        files.add(ln)
    return files


if ONLY:
    picked = [g.strip() for g in ONLY.split(",") if g.strip()]
    # R44b: --only must accept OPTIONAL_GATES too. Otherwise a gate registered as optional is
    # unreachable by name as well as by --changed, and the list is decorative.
    unknown = [g for g in picked if g not in set(ORDER) | set(OPTIONAL_GATES)]
    if unknown:
        print("--only 里有 ORDER 不认识的 gate：%s" % unknown, flush=True)
        sys.exit(2)
    # R44c: SELECTED was built from ORDER only, so an optional gate passed by name was validated
    # as known and then dropped — the run reported "选择结果为空 … 不要当作通过" (correctly refusing
    # to call it a pass, but never actually running the gate). Build from both lists, keeping
    # ORDER's order first.
    SELECTED = [g for g in list(ORDER) + list(OPTIONAL_GATES) if g in set(picked)]
    selection_note = "--only %s" % ONLY
elif MODE == "full":
    SELECTED = list(ORDER)
    selection_note = "--full（全部 %d 条，实测约 %.0f 分钟）" % (len(ORDER), 11651 / 60)
elif MODE == "tier":
    want = _arg("--tier", "fast")
    SELECTED = [g for g in ORDER if _tier_of(g) == want]
    selection_note = "--tier %s" % want
elif MODE == "changed":
    ref = _arg("--changed", "HEAD")
    if ref == "":
        ref = "HEAD"
    touched = _git_changed(ref)
    if _GIT_ERRORS:
        # 收集不全 ≠ 没有改动。退回 fast 档会让人以为「改动与门禁无关」，
        # 所以必须把失败原因打在选择说明之前。
        print("⚠ 改动集收集有失败项（结果可能不全，不要当作「无改动」）：",
              flush=True)
        for e in _GIT_ERRORS[:6]:
            print("    " + e, flush=True)
        print("", flush=True)
    if not touched:
        SELECTED = [g for g in ORDER if _tier_of(g) == "fast"]
        selection_note = "--changed：无改动，退回 fast 档"
    else:
        # 依赖相交就选；依赖为空的 gate 无法判定，**保守地跑掉**
        # —— 「因为它没声明依赖所以跳过」会让门禁静默失效。
        SELECTED, orph = [], []
        for g in ORDER:
            d = _deps_of(g)
            if not d:
                orph.append(g)
                SELECTED.append(g)
            elif d & touched:
                SELECTED.append(g)
            elif ("tmp/gate_%s.py" % g) in touched:
                # 改门禁自己也要跑它 —— 改坏了判据却没人重跑，是最常见的一种腐烂。
                SELECTED.append(g)
        SELECTED += [g for g in orph if g not in SELECTED]
        selection_note = ("--changed=%s：改动 %d 个文件，选中 %d 条"
                          "（其中 %d 条无 deps 声明，保守全跑）"
                          % (ref, len(touched), len(SELECTED), len(orph)))
else:
    SELECTED = [g for g in ORDER if _tier_of(g) == "fast"]
    slow_n = sum(1 for g in ORDER if _tier_of(g) != "fast")
    selection_note = ("默认 fast 档（<=20s）%d 条；另外 %d 条中/慢档未跑 —— "
                      "要全量用 --full，要按改动用 --changed" % (len(SELECTED), slow_n))

if not SELECTED:
    print("选择结果为空（%s）—— 什么都没跑，不要当作通过。" % selection_note, flush=True)
    sys.exit(2)

seen, todo = set(), []
missing = []
for g in SELECTED:
    if g in seen:
        continue
    seen.add(g)
    p = os.path.join(ROOT, "tmp", "gate_%s.py" % g)
    if os.path.isfile(p):
        todo.append((g, p))
    else:
        missing.append(g)

print("选择方式：%s" % selection_note, flush=True)

if _flag_present("--list"):
    print("\n--list：只列选择结果，不执行。%d 条（预计 %.1f 分钟）："
          % (len(todo), sum((MANIFEST.get(g) or {}).get("cost") or 0
                            for g, _ in todo) / 60), flush=True)
    for g, _ in todo:
        m = MANIFEST.get(g) or {}
        print("  %-26s %-7s %7.1fs  %s"
              % (g, m.get("tier", "?"), m.get("cost") or 0,
                 (m.get("desc") or "")[:60]), flush=True)
    sys.exit(0)
print("", flush=True)
if missing:
    print("ORDER 里列了但文件不存在（不参与本轮）：%s\n" % missing, flush=True)

# 陈旧检查：只警告，不判红 —— 它说的是「台账很久没更新」，不是「判据失败」。
RUNS_PATH = os.path.join(ROOT, "tmp", "gate_runs.json")
try:
    RUNS = json.load(open(RUNS_PATH, encoding="utf-8"))
except Exception:
    RUNS = {}
STALE_DAYS = float(_arg("--stale-days", "14"))
if STALE_DAYS > 0:
    now = time.time()
    stale = []
    for g in ORDER:
        last = RUNS.get(g)
        if last is None:
            stale.append((g, None))
        elif now - last > STALE_DAYS * 86400:
            stale.append((g, (now - last) / 86400))
    if stale:
        print("陈旧门禁（%d 天没执行过，共 %d 条）—— 从不被跑红的 gate 等于不存在："
              % (int(STALE_DAYS), len(stale)), flush=True)
        never = [g for g, a in stale if a is None]
        print("  %s%s" % (", ".join(g for g, a in stale[:6] if a is not None),
                          "…" if len(stale) > 6 else ""), flush=True)
        if never:
            print("  从未执行过 %d 条（首次运行后会填上）：%s%s"
                  % (len(never), ", ".join(never[:6]),
                     "…" if len(never) > 6 else ""), flush=True)
        print("  明细：`--list --stale-days 0` 关掉本段，"
              "或读 tmp/gate_runs.json", flush=True)
        print("", flush=True)


# ── 结论分类 ────────────────────────────────────────────────────────────────
# 为什么不能只看 rc、也不能数全文的 PASS/FAIL 令牌：
#
#   * 只看 rc 会把 `PASS (4 skipped)` 当绿 —— 一条判据都没执行。
#   * 数全文 FAIL 令牌会把 **自检** 打成红：自检的输出来自「故意退化成旧形态
#     的变异副本」，副本里那几行 FAIL 是被期望的，原文以 6 个空格缩进引用。
#     2026-12-12 实测 `gate_de4dot_selfcheck.py` rc=0，末尾明写
#     「PASS  三个变异全部符合预期」，而全文里有 3 行缩进的 `FAIL` ——
#     按令牌计数就误报 RED。
#
# 所以按**从强到弱**判，并且默认方向永远是 RED（不确定不算绿）：
#   R1 自检明确说自己没抓到（未被杀 / 未被正确处理 / -> **不符**）   → RED
#   R2 出现 `PASS n ... FAIL m` 汇总行                                  → 用数字
#   R3 出现 `GATE n = PASS|FAIL|SKIP`                                   → 取最后一个
#   R4 出现 `自检通过 / 全部符合预期 / 全部通过 / 三(个)?变异(体)?(全部|均)`
#      这类正面结语（且没有 R1 命中）                                    → GREEN
#   R5 第一列（不缩进）最后一个含判定词的行                             → 按词判
#   R6 一条判定都没有                                                    → RED
def classify(rc, out):
    """返回 (status, verdict_line)。status ∈ GREEN/RED/SKIP-ONLY/TIMEOUT/CRASH。"""
    lines = [l.rstrip() for l in out.splitlines()]
    col0 = [l.strip() for l in lines if l and not l[0].isspace()]

    def last(pat, seq):
        hit = None
        for s in seq:
            if pat.search(s):
                hit = s
        return hit

    if rc == "TIMEOUT":
        return "TIMEOUT", "超时（2400s）"

    # R1：自检自陈没抓到变异
    bad_self = last(re.compile(r"未被杀|未被正确处理|未被捕获|不够格|\*\*不符\*\*"),
                    lines)
    if bad_self:
        return "RED", bad_self[:110]

    # R2：带数字的汇总行
    # 三种已被实测使用的形态都要认（少认一种就是一次假 RED）：
    #   "PASS 28  FAIL 0  SKIP 3"          gate_magic_kind.py
    #   "11 passed, 0 failed, 2 skipped"   gate_caps_nonpaged.py
    #   "11/11 passed, 0 failed"           gate_caps_rest.py
    #   "GATE FAIL  pass=616 fail=2"       gate_auto_update.mjs（小写！）
    #
    # **大小写必须忽略**（2026-12-16 实测）：.mjs 那几条判据印的是小写
    # `pass=` / `fail=`，而这里原来只认大写。后果不是「少认一种绿形态」，
    # 而是把真 RED 判成 **CRASH** —— 报「没有可判定的结论行（rc=1）」。
    # 这正是本仓库明令禁止的语义混淆：CRASH 是「判据没跑」，RED 是
    # 「判据跑了且不通过」。实测 `gate_auto_update` 上了变异体后
    # （真 `GATE FAIL pass=616 fail=2` + rc=1）在 runner 里显示 CRASH，
    # 于是「我改坏了东西」与「环境坏了」在报表上完全等价。
    #
    # re.I 不会放宽判定：既有四种绿形态仍逐字匹配（实测 4/4 命中），
    # 只有大小写被放行。R3 / R5 同病，一并加 re.I。
    FLAGS = re.IGNORECASE
    m = None
    for s in col0:
        mm = re.search(r"PASS\s*[:=]?\s*(\d+).*?FAIL\s*[:=]?\s*(\d+)", s, FLAGS) or \
             re.search(r"(\d+)(?:/\s*\d+)?\s+passed\s*[,;]?\s*"
                       r"(\d+)\s+failed", s, FLAGS)
        if mm:
            m = (s, int(mm.group(1)), int(mm.group(2)))
    if m:
        s, np_, nf = m
        if rc not in (0, "0"):
            return "RED", "%s (rc=%s)" % (s[:96], rc)
        if nf > 0:
            return "RED", s[:110]
        if np_ == 0:
            return "SKIP-ONLY", s[:110]
        return "GREEN", s[:110]

    # R3：GATE n = X
    # re.I 同 R2：`.mjs` 判据印的是 `GATE FAIL  pass=...`（大写 GATE/FAIL 但小写
    # pass/fail），而 R3 只管 GATE 后面的标记，所以这里本来就是大写命中 ——
    # 加 re.I 是为了让 `gate fail` 这种写法也不被漏判，不改变既有行为。
    g = last(re.compile(r"GATE\s*\d*\s*=\s*(PASS|FAIL|SKIP)", FLAGS), col0)
    if g:
        u = g.upper()
        if "FAIL" in u:
            return "RED", g[:110]
        if "SKIP" in u:
            return "SKIP-ONLY", g[:110]
        return ("GREEN" if rc in (0, "0") else "RED"), g[:110]

    # R4：正面结语
    good = last(re.compile(r"自检通过|全部符合预期|全部正确|全部通过|"
                           r"三(个|项)?变异(体)?(全部|均)|四段判据都能抓到|"
                           r"四项全部通过|全部 GREEN"), lines)
    if good and rc in (0, "0"):
        return "GREEN", good[:110]

    # R5：第一列最后一个判定行
    #
    # 这里有一个**通用陷阱**（2026-12-13 实测 gate_sturb_verdict）：
    #   四象限：8 个 case，失败 0 个 -> PASS
    # 含「失败」二字，但意思是零失败。原来的实现只看子串在不在，于是把它判红。
    # 判据必须是**数量**，不是子串：`失败 0` / `0 个失败` / `FAIL 0` 都是绿。
    # 同一句话里既有「失败 0」又有 PASS 时更明确，先认它。
    # 同样加 re.I：`.mjs` 判据的失败项列表形如 `fail=2`，大写匹配不到。
    def _zero_count(s):
        """句中所有「失败/FAIL」都紧跟 0 时返回 True（即零失败）。"""
        hits = list(re.finditer(r"(?:失败|FAIL)\s*[:=]?\s*(\d+)", s, FLAGS))
        if not hits:
            return False
        return all(int(h.group(1)) == 0 for h in hits)

    def _nz_count(s):
        """句中出现的第一个非零失败数，没有则 None。"""
        for h in re.finditer(r"(?:失败|FAIL)\s*[:=]?\s*(\d+)", s, FLAGS):
            if int(h.group(1)) != 0:
                return int(h.group(1))
        return None

    v = last(re.compile(r"PASS|FAIL|SKIP|通过|失败", FLAGS), col0)
    if v:
        u = v.upper()
        if "FAIL" in u or "失败" in v:
            nz = _nz_count(v)
            if nz is not None:
                return "RED", v[:110]
            if _zero_count(v):
                # 零失败：与 rc 一致才算绿（rc 非零说明退出码另有话说）
                return ("GREEN" if rc in (0, "0") else "RED"), v[:110]
        if "SKIP" in u and "PASS" not in u:
            return "SKIP-ONLY", v[:110]
        if "PASS" in u or "通过" in v:
            return ("GREEN" if rc in (0, "0") else "RED"), v[:110]

    # R6：什么都没判出来 —— 不算绿
    return "CRASH", "没有可判定的结论行（rc=%s）" % rc


rows = []
for name, path in todo:
    t0 = time.time()
    # 每 gate 预算 —— 单一 2400s 上限是错的：
    #   `triage_hard` 实测 **3480s 跑完且 PASS 70 / FAIL 0**，却因为超过
    #   2400s 被记成 TIMEOUT。基线 `tmp/_all_gates.log` 里它同样是 TIMEOUT，
    #   于是这个假红被固化了整整一轮 —— 一个跑得完的 gate 被判成没跑完，
    #   与「判据失败」在台账里长得一样（AGENTS.md §0.4.2 同一类错误）。
    # 预算按**实测**给，且只对已知慢的 gate 放宽；其余仍是 2400s。
    # 预算按**实测**给：固定 2400 会把「跑得完但慢」判成 TIMEOUT，
    # 而 TIMEOUT 与「判据失败」在台账里长得一样。实测的三倍留出机器抖动。
    measured = (MANIFEST.get(name) or {}).get("cost")
    if name in GATE_TIMEOUT:
        budget = GATE_TIMEOUT[name]
    elif measured:
        budget = max(120.0, float(measured) * 3.0)
    else:
        budget = 2400
    try:
        r = subprocess.run([GATE_PY.get(name, PY), path]
                           + GATE_ARGS.get(name, []),
                           capture_output=True,
                           text=True,
                           encoding="utf-8", errors="replace",
                           env=dict(os.environ, PYTHONIOENCODING="utf-8"),
                           cwd=ROOT, timeout=budget)
        rc, out = r.returncode, (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired as e:
        rc = "TIMEOUT"
        eo = e.stdout or ""
        if isinstance(eo, bytes):
            eo = eo.decode("utf-8", "replace")
        out = eo
    dt = time.time() - t0
    with open(os.path.join(LOG, "g_%s.log" % name), "w", encoding="utf-8") as f:
        f.write(out)
    status, verdict = classify(rc, out)
    if rc == "TIMEOUT":
        verdict = "超时（%ds 预算；实测改预算前请先单独跑一次）" % budget
    rows.append((name, rc, dt, status, verdict))
    # 逐条落盘「最近一次执行时间」—— 中途崩了也不丢已经跑过的部分。
    try:
        RUNS[name] = time.time()
        with open(RUNS_PATH, "w", encoding="utf-8", newline="\n") as f:
            json.dump(RUNS, f, ensure_ascii=False, indent=1, sort_keys=True)
    except Exception:
        pass
    print("%-26s rc=%-8s %6.1fs  %-9s %s" % (name, rc, dt, status, verdict),
          flush=True)

print("\n" + "=" * 110, flush=True)
print("%-26s %-8s %8s  %-9s %s" % ("GATE", "rc", "sec", "STATUS", "tail"),
      flush=True)
for n, rc, dt, st, v in rows:
    print("%-26s %-8s %8.1f  %-9s %s" % (n, rc, dt, st, v), flush=True)

bad = [r for r in rows if r[3] != "GREEN"]
green = len(rows) - len(bad)
print("\n跑完 %d 个：GREEN %d / 非绿 %d" % (len(rows), green, len(bad)), flush=True)
if bad:
    print("非绿清单：", flush=True)
    for n, rc, dt, st, v in bad:
        print("  %-26s %-9s %s" % (n, st, v), flush=True)
    sys.exit(1)

# ORDER 里列了但文件不在场，**不能只打一行就放过**。
#
# 2026-12-14 实测：ORDER 的 61 个条目里有 **9 个从未 `git add`**
# （`sturb_verdict_selfcheck` / `backend_collision` / `apk_collision` /
#  `aggregator_bytes` / `callees_caps` / `sturb_score` / `sturb_verdict` /
#  `jeb_disasm` / `aggregator_collision`）—— 它们在本机盘上都存在、在 run7 里
# 全 GREEN，所以本机永远看不见这个问题。而 `.gitignore` 的 `/tmp/*` 配合
# `!/tmp/*.py` 只覆盖**顶层** `tmp/*.py`，子目录内容本来就不进；这 9 个是
# 顶层文件，规则放行了、只是没人 add。
#
# 后果不是「少跑一个」而是**假绿**：全新 clone 上 `missing` 只打印一行
# 「不参与本轮」，然后 52 个全绿 → 「全部 GREEN」→ exit 0。回归套件宣称覆盖
# 61 条判据，实际只覆盖 52 条，且没有任何信号。
#
# 所以把「文件不在场」与「判据失败」同样对待成非绿（AGENTS.md §0.4：不确定
# 不算绿；§0.7 ③ 同一类：一个从不被看红的 gate 等于不存在）。
if missing:
    print("\nORDER 里列了但文件不在场：%d 个 —— 这些判据本轮完全没执行，"
          "按非绿处理" % len(missing), flush=True)
    for g in missing:
        print("  缺文件  %-26s tmp/gate_%s.py" % (g, g), flush=True)
    print("  若这些 gate 只在本地存在，先 `git add` 再重跑：没入库的 gate "
          "在别人的 clone 上等于不存在。", flush=True)
    sys.exit(1)

not_run = [g for g in ORDER if g not in {r[0] for r in rows} and g not in missing]
if not_run:
    print("本轮 GREEN %d 条，未执行 %d 条（%s）—— 未执行的不是绿。"
          % (len(rows), len(not_run), selection_note), flush=True)
    print("  未执行清单：%s" % ", ".join(not_run[:40]), flush=True)
    if len(not_run) > 40:
        print("  …另有 %d 条" % (len(not_run) - 40), flush=True)
else:
    print("全部 GREEN（%d 个全部在场并执行）" % len(rows), flush=True)
