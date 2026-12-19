# -*- coding: utf-8 -*-
"""Build INVENTORY.md: every agent-facing text (bytes), resident-vs-on-demand split,
and the statement-level classification of AGENTS.md (the only always-resident doc).

Categories (user's three-way scheme):
  1-dup    duplicates code / types / tool output / live registry  -> delete (keep a 1-line pointer)
  2-mech   enforceable by lint / compiler / typed API / test / env / hook -> convert, then delete
  3-judg   irreducible judgment                                   -> keep, minimal wording
  3-hist   incident narrative / measurement history               -> move to reports/ (on-demand), not resident
Reads tmp/agent-text-audit/inventory.json; writes tmp/agent-text-audit/INVENTORY.md.
"""
import json, os, re, collections, datetime, sys
sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
MAIN = os.path.abspath(os.path.join(HERE, "..", ".."))
inv = json.load(open(os.path.join(HERE, "inventory.json"), encoding="utf-8"))
ag = open(os.path.join(MAIN, "AGENTS.md"), encoding="utf-8").read()
AG_LINES = ag.count("\n") + 1
AG_BYTES = len(ag.encode("utf-8"))

# ---------- AGENTS.md statement classification (line ranges of the 538-line file) ----------
# (start, end, gist, category, action)
STMTS = [
    (1, 8, "标题 + §0 导言：逆向工作区主题、先看两条命令", "3-judg", "保留 2 行：工作区主题 + 指向 ops/cli_backends.py / stack_*"),
    (10, 33, "§0.1 stack_* / cli_backends.py 调用示例", "1-dup", "删除；工具自描述（stack_help / --help）"),
    (36, 50, "§0.2 后端表：11 后端 + 驱动 + 动词数 + 用途", "1-dup", "删除；stack_list({}) / `cli_backends.py list -v` 实时给出（表与注册表逐项核对一致，但需人工同步）"),
    (52, 56, "为什么用 cli_call：结构化 JSON、schema 校验、2.51 s vs 5-10 轮", "3-hist", "测量叙事移到 reports；保留 1 行「优先 stack_call：schema 校验 + 结构化 JSON」"),
    (58, 84, "stack_list note 字段抄录：8 条后端坑", "1-dup", "删除；stack_list().note 已含全部 8 条（关键词逐条核对：stage_copy/floss retries/frida/rename-variable/ReferenceSource/decompileClass/tpidr/angr-venv 均在 note 里）"),
    (86, 87, "stack_chain 遇错即停、独立任务并行 stack_call", "1-dup", "删除；工具描述原文"),
    (89, 101, "§0.3 samples-batch 七条命令 + 新样本先 verify", "1-dup/2-mech", "命令表删除（--help）；「先 verify」→ 门禁 samples_verify（manifest 全量 sha256 复算）后删除"),
    (103, 113, "§0.4-1 判据要有阳性对照（含 12-05 m_goto / 12-14 readDescription 两段事故叙事）", "3-judg+3-hist", "事故叙事移到 reports/gate-ledger-defects.md；保留 1 行「阴性结论价值 ≤ 阳性对照强度；可注入性是判据的一部分」"),
    (114, 115, "§0.4-2 一个 bug 可整段失效：看 verdict_basis 不看结论", "3-judg", "保留 1 行"),
    (116, 116, "§0.4-3 阈值必须标定", "3-judg", "保留 1 行"),
    (117, 118, "§0.4-4 先 triage 再深入", "3-judg", "保留 1 行"),
    (119, 121, "§0.4-5 --envelope 是判据；assert_unknown 与 assert_not_applicable 不混用", "2-mech/3-judg", "前者已是库行为（信封退出码）；后者属写 gate 的判断 → 由 detector-verdict-gate-discipline 技能承载，AGENTS.md 保留 0 行"),
    (122, 124, "§0.4-6 改 ops/ 的白名单 git 流程；gate 必须是输出比对", "2-mech+3-judg", "「开分支→gate 通过→合并」→ pre-commit/CI hook 跑 fast 档后删除；「输出比对」保留半行"),
    (126, 135, "§0.5 样本库现状表 + manifest 说明 + verify 重复", "1-dup", "删除；`samples-batch.py stat` 实时给出"),
    (138, 142, "§0.6 格式家族碰撞：真值只能来自独立实现；bn-batch _container_kind", "3-judg+1-dup", "保留 1 行「真值只能来自独立实现」；代码事实删除"),
    (144, 158, "§0.7 门禁成本数字 + 五条 runner 命令表", "1-dup/3-judg", "命令表删除（--help）；保留 2 行：提交后跑默认 fast（≈2 min）；--full 仅发版（≈199 min）；未执行的不是绿"),
    (161, 165, "gates.json 台账说明 + 加 gate 规则（deps/docstring/耗时/≤72）", "2-mech", "已由 tmp/gate_manifest_check.py 强制 → 删除"),
    (167, 207, "§1 搜索路由：两引擎介绍 + 10 行 Need/Use/Not 表 + rules of thumb", "3-judg+1-dup+2-mech", "表与介绍删除（工具自描述）；「同一问题只问一个引擎」→ hook：同一步同时调 xerj_* 与 mcp__semble__* 即告警；保留 3 行路由判断（自然语言→semble；已知符号→xerj_def；字面量→grep；index 用 *-docs）"),
    (210, 221, "§1.1 实测分工表（hit@1/5/10、中位 token）", "3-hist", "删除；数据在 reports/semble-vs-xerj-bench.md，结论已在 §1 的 3 行里"),
    (223, 248, "§1A GitHub 只走 gh-batch + 12 行动词表", "1-dup+3-judg", "动词表删除（--help 列出同样 9 个动词，已核对）；保留 2 行：内置 github 搜索已在 profile 里禁用，GitHub 一律 ops/gh-batch.py"),
    (250, 283, "§1A.0 gh MCP 6 工具表 + 超时叙事 + gate 计数 + 变异体故事", "1-dup+3-hist+2-mech", "删除；「>60 s 的 crawl 走 CLI+后台」→ gh_crawl 工具自行算 eta 并拒绝（机制）后删除"),
    (286, 292, "脚本读结果必加 --envelope；stop_reason 四种值", "2-mech", "库在 stdout 非 tty 时默认输出信封 → 删除"),
    (295, 301, "§1A.1 大陆网络四条", "1-dup+3-judg", "前三条已是库行为（100→50→25 退化、stop_reason transport、archive-only）；保留 1 行「别循环调 rate/403，按 retry_after_ms 等」"),
    (303, 314, "§1A.2 gh-batch 曾谎报的五件事", "1-dup", "删除；每条都有 gate 断言 + 变异体（tmp/gate_gh_batch.py 455/0），文字是代码的影子"),
    (316, 333, "§2 索引清单与 never-indexed 列表", "1-dup", "删除；xerj_map 实时给出；保留 1 行「index 传 *-docs，默认 ax-* 匹配不到」"),
    (335, 369, "§3 本地服务：XERJ watchdog 全套叙事、node.lock 不变量、context-mode 路径", "2-mech+3-hist+1-dup", "watchdog 脚本已实现健康探测/锁清理/隐藏窗口；叙事删除；保留 1 行「xerj mcp 是客户端不是节点，别按进程名杀」；context-mode 路径在 cordis.patch.yml"),
    (371, 385, "§3B 两层上下文工具对照表 + 4 条顺序规则", "3-judg+1-dup", "表删除（工具自描述）；4 条顺序规则压成 3 行保留（mid-task 不自行折叠 / 破坏性不进 ctx_execute / 两笔账别重复付）"),
    (387, 459, "§4 大输出：三通道表、路径改写对照表、awk 归属、/proc、trigger、ctx 工具表、asar、非 UTF-8", "3-hist+1-dup+3-judg", "改写/awk/proc 对照移到 reports/shell-engine-comparison.md（已存在）；ctx 工具表删除；保留 3 行：>20 行先砍量再 ctx_execute；ctx_execute 不在沙箱内，只读/幂等/工作区内；.asar 按字节偏移读"),
    (461, 537, "§5 Shell 习惯：计时表、ops_bash 优先、niubash 改写、/proc、jq PATH、LC_CTYPE、编码、退出码、跨 shell 计数、SHELL_TOOLS、WNCRY 旧脚本", "3-hist+2-mech+3-judg", "计时表与改写叙事移到 reports；LC_CTYPE / PYTHONIOENCODING / jq PATH → 在 DSH 启动环境里设置（机制）后删除；保留 4 行：ops_bash 直跑不嵌 bash、pwsh 只给 Windows 原生语义；真实盘符用 /c /d；test -e 会假阳性；pwsh 缺命令退出码塌缩成 1"),
]

def stmt_lines():
    return sum(e - s + 1 for s, e, *_ in STMTS)

def bytes_of(s, e):
    ls = ag.split("\n")
    return sum(len(l.encode("utf-8")) + 1 for l in ls[s - 1:e])

def keep_factor(cat):
    """share of the block's bytes that survives reduction, by category mix"""
    if cat == "3-judg": return 0.5
    if cat.startswith("1-dup") or cat.startswith("2-mech"):
        return 0.3 if "3-judg" in cat else 0.05
    if cat.startswith("3-hist"):
        return 0.3 if "3-judg" in cat else 0.0
    return 0.4


for st in STMTS:
    s_, e_, gist, cat, act = st
    assert e_ >= s_ and s_ >= 1 and e_ <= AG_LINES, st

# ---------- files ----------
files = inv["files"]
by_kind = collections.defaultdict(lambda: [0, 0])
for f in files:
    by_kind[f["kind"]][0] += 1; by_kind[f["kind"]][1] += f["bytes"]
# workspace-authored skills = the 29 under ~/.dsh/skills; market = under .agents/.claude/.codex
skills = {}
for s in inv["skills"]:
    n = s["name"]
    if n not in skills or "dsh\\skills" in s["root"]:
        skills[n] = s
ws_skills = sorted([s for s in skills.values() if "\\.dsh\\skills" in s["root"]], key=lambda s: -s["skill_md_bytes"])
mk_skills = sorted([s for s in skills.values() if "\\.dsh\\skills" not in s["root"]], key=lambda s: -s["skill_md_bytes"])
catalog_chars = sum(int(s.get("desc_chars") or 0) for s in skills.values())

out = []
w = out.append
w(f"# Agent-facing text inventory — {datetime.datetime.now():%Y-%m-%d %H:%M}\n")
w(f"Workspace: `{MAIN}`  ·  source data: `tmp/agent-text-audit/inventory.json` ({inv['generated_at']})\n")
w("## 0. What is actually resident in the context window\n")
w("| Resident text | Size | Notes |")
w("|---|---|---|")
w(f"| `AGENTS.md` (injected verbatim into the system prompt of every session) | {AG_BYTES:,} B / {AG_LINES} lines / ~{AG_BYTES//4:,} tok | the only doc that is always resident |")
w(f"| Skill catalog (name + description of every skill, injected by `skill-filesystem`) | {catalog_chars:,} chars ≈ {catalog_chars//3:,} tok for {len(skills)} skills | {len(ws_skills)} workspace-authored + {len(mk_skills)} market; descriptions only, bodies on demand |")
tot_md = sum(f["bytes"] for f in files if f["kind"] != "root_rules")
w(f"| Everything else (`reports/`, `ops/**/*.md`, `tmp/**/*.md`, `plugins/**/*.md`) | {tot_md:,} B across {sum(1 for f in files if f['kind']!='root_rules')} files | **on demand only** — nothing injects it; an agent pays for it only if it opens the file |")
w("")
w("So the only text whose cost is unconditional is AGENTS.md + the catalog descriptions. Skill bodies and all\n"
  "reports are paid per open; their cost is an *access* question (does the agent find and open it when needed?),\n"
  "not a residency question. The ablation therefore treats AGENTS.md (resident) and skills (catalog-resident,\n"
  "body-on-demand) separately from reports (fully on-demand).\n")

w("## 1. Files (bytes, tokens ≈ bytes/4)\n")
for k, (n, b) in sorted(by_kind.items(), key=lambda x: -x[1][1]):
    w(f"### {k} — {n} files, {b:,} B\n")
    w("| bytes | tok | path |")
    w("|---|---|---|")
    for f in sorted([f for f in files if f["kind"] == k], key=lambda f: -f["bytes"]):
        p = os.path.relpath(f["path"], MAIN).replace("\\", "/")
        w(f"| {f['bytes']:,} | {f['tokens_est']:,} | `{p}` |")
    w("")

w("## 2. Skills\n")
w(f"Catalog rows are what every session pays. Bodies (SKILL.md + bundled files) are paid only when a skill is loaded.\n")
w(f"### 2.1 Workspace-authored ({len(ws_skills)}) — `~/.dsh/skills/`\n")
w("| skill | SKILL.md B | body B | files | desc chars |")
w("|---|---|---|---|---|")
for s in ws_skills:
    w(f"| `{s['name']}` | {s['skill_md_bytes']:,} | {s['dir_bytes']:,} | {s['files']} | {s['desc_chars']} |")
w("")
w(f"### 2.2 Market / third-party ({len(mk_skills)}) — `.agents` / `.claude` / `.codex` roots (same names in each)\n")
w("| skill | SKILL.md B | body B | desc chars |")
w("|---|---|---|---|")
for s in mk_skills:
    w(f"| `{s['name']}` | {s['skill_md_bytes']:,} | {s['dir_bytes']:,} | {s['desc_chars']} |")
w("")

w("## 3. AGENTS.md — statement-level classification (538 lines)\n")
w("| lines | B | gist | category | disposition |")
w("|---|---|---|---|---|")
keep_bytes = 0
for s, e, gist, cat, act in STMTS:
    b = bytes_of(s, e); keep_bytes += int(b * keep_factor(cat))
    w(f"| {s}–{e} | {b:,} | {gist} | {cat} | {act} |")
w("")
agg = collections.Counter()
for s, e, gist, cat, act in STMTS:
    b = bytes_of(s, e)
    agg["dup" if "1-dup" in cat or cat.startswith("1-dup") else ("mech" if "2-mech" in cat else "judg")] += b
w(f"Totals: {AG_BYTES:,} B in {len(STMTS)} blocks. Primary disposition by bytes: "
  + ", ".join(f"{k} {v:,} B" for k, v in agg.most_common())
  + f". Estimated residual after reduction (keep-factors applied): ≈{keep_bytes:,} B "
  f"({keep_bytes*100//AG_BYTES}% of today). Classification lines: {stmt_lines()} / {AG_LINES}.\n")
w("### 3.1 Drift evidence (AGENTS.md vs live sources, measured 2026-12-19 01:03)\n")
w("- Backends: AGENTS.md §0.2 verb counts = live registry for all 11 backends (no drift today) — but the same facts are\n"
  "  one `stack_list({})` away, and §0.2's pitfall copy (L58–84) is a *second* copy of `stack_list().note` (all 8 present there).\n"
  "- Gates: AGENTS.md says **68 gates / 32 fast / 22 medium**; `tmp/gates.json` now holds **70 / 33 fast / 23 medium / 14 slow** → the prose is already stale.\n"
  "- gh-batch: all 9 verbs in §1A exist in `--help` (no drift), i.e. the table is a hand-copy of `--help`.\n")
w("### 3.2 Enforcement mechanisms proposed (category 2 → code), each with its acceptance test\n")
w("| prose rule (lines) | mechanism | acceptance |")
w("|---|---|---|")
w("| L89–101 «新样本先 verify» | gate `samples_verify` = `ops/samples-batch.py verify` (fast tier, ~10 s) | mutate one corpus byte → RED; restore → GREEN |")
w("| L122–124 «开分支→gate→合并» | `.git/hooks/pre-commit` running `tmp/run_all_gates.py --changed` (installed by `ops/install_hooks.py`) | hook present + executable; bypass attempt without `--no-verify` impossible |")
w("| L161–165 add-gate rules | already `tmp/gate_manifest_check.py` (RED on missing deps/docstring/cost or >72) | existing gate; nothing to add |")
w("| L195–197 «don't query both engines» | hook: a step calling both `xerj_*` and `mcp__semble__*` gets a one-line nudge | synthetic double-call → nudge fired; single engine → silent |")
w("| L276 «crawl >60 s → CLI+background» | `gh_crawl` MCP tool computes `eta_seconds` and refuses >60 with the CLI command in the error | eta 131 s → refused; eta 0.9 s → runs |")
w("| L286–292 «always --envelope» | `gh_batch_lib` emits the envelope whenever stdout is not a TTY | piped call → JSON envelope; TTY → human text |")
w("| L508–512 LC_CTYPE, L516–522 PYTHONIOENCODING, L505–506 jq PATH | set in the DSH launch environment (user-level env vars) | `ops_bash` probe: `lc=C.UTF-8`, `${#中文}`=2, `command -v jq` non-empty, python prints CJK through a pipe |")
w("| L335–365 XERJ watchdog rules | already implemented in `C:\\Users\\20484\\.xerj\\xerj-watchdog.ps1` | scheduled task exists; health probe path is `/_cluster/health` |")
w("")
open(os.path.join(HERE, "INVENTORY.md"), "w", encoding="utf-8", newline="\n").write("\n".join(out))
print(f"wrote INVENTORY.md ({len(out)} lines); AGENTS.md {AG_BYTES} B; residual ≈{keep_bytes} B; catalog {catalog_chars} chars / {len(skills)} skills")
