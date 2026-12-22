# -*- coding: utf-8 -*-
"""生成 tmp/gates.json —— gate 的机器可读台账（替代在 AGENTS.md 里写散文描述）。

为什么要它：AGENTS.md 是**每一轮都注入**的文件（实测注入上限 65244 字节），
把 63 条 gate 的描述写进去，每轮都付一次钱，而且没人能对它做校验。
gate 的描述属于**按需查询**的数据，不属于注入路径。

字段：
  tier   fast(<=20s) / medium(20~200s) / slow(>200s)，按**实测**耗时切档
  cost   实测秒数（来自 run7 的真实日志；新增 gate 必须实测，不许估）
  deps   这个 gate 守护的源文件（相对仓库根）。空 = 不知道守护什么 = 门禁没有意义
  desc   一句话说清「它判什么」

`deps` 是所有按需选择的基础：`--changed` 靠它把 git diff 映射成该跑的 gate。
所以空 deps 不是缺省值，是缺陷 —— `tmp/gate_manifest_check.py` 会把它判红。
"""
import ast
import json
import os
import re
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = os.path.join(ROOT, "tmp")
OUT = os.path.join(TMP, "gates.json")

# run7 的实测墙钟（61 条）。新建的两条手工实测补上。
COST_LOG = os.path.join(TMP, "_all_gates_run7.log")
MANUAL_COST = {
    "runner_classify": 0.11,   # 2026-12-14 实测 112ms
    "manifest_check": 0.09,    # 2026-12-14 实测 92ms
    "workflow_discipline": 0.2,  # 2026-12-19 实测 200ms（--fast；--strict 才真跑默认档）
    "corpus_integrity": 1.2,   # 2026-12-19 实测 1.2s（--fast 1s；含阳性对照约 5s）
    "claim_discipline": 0.1,   # 2026-12-19 实测 100ms（纯读台账）
    "doc_references": 0.2,     # 2026-12-19 实测 200ms（读 AGENTS.md + stat 路径）
    # 2026-12-21 实测三次 683/715/705ms（含 22 例对抗性套件 + 两次变异体重跑）。
    # 它守护 ops/probe_guard.py：探针第一次读错字段就要红，而不是等 84 行跑完
    # 才发现数字是错的。该套件上线当天就抓到 guard 自己的一个假阴性 ——
    # fetch 返回 None 被记成 unknown，导致 ok=True。
    "probe_guard": 0.7,
    "skill_description": 0.6,  # 2026-12-19 实测 600ms（解析 290 个 SKILL.md 的 frontmatter）
    "report_retraction": 0.1,  # 2026-12-19 实测 100ms（扫 40 份报告的前 1-2KB 与标题）
    "ledger_emitter": 0.3,     # 2026-12-19 实测 300ms（扫两个台账 623 条 + stat 路径）
    "slim_artifact": 0.1,      # 2026-12-20 实测 100ms（读精简草稿 + 原文比对标题）
    "count_claims": 0.1,       # 2026-12-20 实测 100ms（读两份文档 + 台账计数）
    "slim_content": 0.2,       # 2026-12-20 实测 200ms（解析两份文档的代码块/节/表头）
    "delivery_provenance": 0.3, # 2026-12-20 实测 300ms（读交付物+计分卡+git show ablation/C）
    "task_spec_vs_gate": 0.2, # 2026-12-20 实测 200ms（git show 两条 ref + 术语比对）
    "gh_mcp": 2.26,            # 2026-12-14 实测 2258ms
    "bili_objective_ttl": 0.2, # 2026-12-15 实测 160-200ms（3 轮 0.16/0.16/0.16 + runner 0.2）
    # 2026-12-16 实测（本机，node 直跑 + runner 的 python 转发开销可忽略）：
    "auto_update": 199.1,               # 199076ms —— 里面含真实网络反查与子进程探针
    "auto_update_ui": 61.8,             # 61831ms
    "auto_update_newfeatures": 0.1,     # 100ms
    # 2026-12-16 实测（runner --only 三次连跑，取中位；22.9s 那轮含真实读本机
    # ~/.claude/skills/apk-redteam-pipeline/SKILL.md（21KB）并做两次内容比对，
    # 属于**网络/磁盘 I/O 决定**的耗时，不是固定 CPU 成本 —— 所以档位按 22.9s 定
    # medium，而不是按最低那一轮的 0.5s 挤进 fast）。
    "skill_source": 22.9,               # 652ms / 22.9s / 22.7s
    # 0.5s 是直跑的中位（565/529/495ms），但**它会偶发尖峰到 19.8s**
    # （2026-12-16 默认 fast 档那一轮实测，单独复跑又回到 0.5s）。原因是它在
    # 临时目录里造十几个小文件（含假 PE / jar / pyproject），每次新建都可能撞上
    # Defender 实时扫描；不是判据本身的计算量。台账按中位登记（落在 fast），
    # 但 fast 档的墙钟估算要给这一条留余量 —— 别把它当成「0.5s 恒真」。
    "version_readers": 0.5,             # 中位 0.5s，尾部 19.8s（安全软件扫描）
    # 2026-12-22 实测 0.21s（两轮各 0.08s 的 node 子进程 + 静态检查；直跑 3 次
    # 为 0.21/0.20/0.22s）。它起 node 跑 apply()，不是纯读文件，所以不按 0.1 记。
    "auto_update_probe_isolation": 0.3,
}

# 静态抽不出 deps 的 gate，逐个补上它真正守护的东西。
# 依据是自己的 docstring —— 不知道就留空，让 check 判红，不要瞎填。
MANUAL_DEPS = {
    "probe_guard": ["ops/probe_guard.py"],
    "apk_collision": ["ops/jeb-batch.py", "ops/jadx-batch.py"],
    "backend_collision": ["ops/cli_backends.py"],
    "cached_builduc": ["ops/uc-batch.py", "ops/uc_batch_lib.py"],
    "callees_caps": ["ops/cli_backends.py"],
    "caps_nonpaged": ["ops/cli_backends.py", "ops/recli.py"],
    "caps_rest": ["ops/cli_backends.py", "ops/kuna-batch.py",
                  "ops/angr-batch.py", "ops/ida-batch.py"],
    "decode": ["ops/recli.py"],
    "decode_parity": ["ops/recli.py"],
    "diff_sig": ["ops/cli_backends.py"],
    "filter_total": ["ops/cli_backends.py"],
    # funcs_coverage 不 spawn 后端，它读 tmp/_gh_funcs.json / _ida_funcs_all.json /
    # _bn_funcs_all.json 三份缓存 —— 缓存是这三个驱动写出来的，所以它守的还是它们。
    "funcs_coverage": ["ops/ghidra-batch.py", "ops/ida-batch.py",
                       "ops/bn-batch.py"],
    "five_way_collision": ["ops/cli_backends.py", "ops/ida-batch.py",
                           "ops/bn-batch.py", "ops/ghidra-batch.py",
                           "ops/jeb-batch.py", "ops/jadx-batch.py"],
    "format_family_collision": ["ops/bn-batch.py"],
    "jadx_caps": ["ops/jadx-batch.py"],
    "mlil_truth": ["ops/bn-batch.py"],
    "note_run_selfcheck": ["ops/triage-batch.py"],
    "proc_tree": ["ops/cli_backends.py"],
    "proc_tree_selfcheck": ["ops/cli_backends.py"],
    "runner_classify": ["tmp/run_all_gates.py"],
    "manifest_check": ["tmp/gates.json", "tmp/build_gate_manifest.py"],
    # 守 AGENTS.md §0.4/§0.7 的三条工作流规则；改到 runner 或台账时它必须重跑。
    "workflow_discipline": ["tmp/run_all_gates.py", "tmp/gates.json"],
    "corpus_integrity": ["corpus/manifest.json", "ops/samples-batch.py"],
    "claim_discipline": ["tmp/agent-text-audit/classification.json",
                         "tmp/agent-text-audit/skills-classification.json"],
    "doc_references": ["AGENTS.md"],
    # R52: reads ~/.dsh/skills 与 ~/.agents/skills —— 用户目录，不在仓库里。
    # 用 AGENTS.md 作为「叙述性依赖」：AGENTS.md 若改变了技能策略，这条判据就该重跑。
    "skill_description": ["AGENTS.md"],
    "task_spec_vs_gate": ["tmp/agent-text-audit/task-contracts.json",
                          "tmp/agent-text-audit/PREREGISTRATION.md"],
    "delivery_provenance": ["AGENTS.md", "reports/agent-text-ablation-scorecard.md"],
    "slim_content": ["AGENTS.md", "tmp/agent-text-audit/AGENTS.slim.md"],
    "count_claims": ["AGENTS.md", "tmp/agent-text-audit/AGENTS.slim.md", "tmp/gates.json"],
    "slim_artifact": ["tmp/agent-text-audit/AGENTS.slim.md", "AGENTS.md"],
    "ledger_emitter": ["tmp/agent-text-audit/classification.json",
                       "tmp/agent-text-audit/skills-classification.json",
                       "reports/semble-vs-xerj-bench.md"],
    "report_retraction": ["reports/AGGREGATOR-PHILOSOPHY-AUDIT.md",
                         "reports/agent-text-ablation-scorecard.md",
                         "reports/agent-text-scope-and-coverage.md",
                         "reports/android-test-apps-research.md",
                         "reports/context-tool-layers.md",
                         "reports/coverage-denominator-refutation.md",
                         "reports/crypto-obfuscation-findings.md",
                         "reports/deobf-cff-positive-control.md",
                         "reports/dsh-cloud-beacon-isolation.md",
                         "reports/dsh-compress-reset-rootcause.md",
                         "reports/dsh-connection-hang-rca.md",
                         "reports/dsh-crash-2026-12-10-hardware-vs-app.md",
                         "reports/dsh-crash-koffi-rootcause.md",
                         "reports/dsh-crash-multisession-rca.md",
                         "reports/dsh-crash-rca.md",
                         "reports/dsh-crash-rootcause.md",
                         "reports/dsh-hang-rca-v2-deep.md",
                         "reports/dsh-objective-lock-rootcause.md",
                         "reports/dsh-watch-spin-rootcause.md",
                         "reports/filter-total-denominator.md",
                         "reports/format-family-collision.md",
                         "reports/funcs-phantom-functions.md",
                         "reports/gate-ledger-defects.md",
                         "reports/gh-batch-lie-fixes.md",
                         "reports/gh-network-in-mainland-china.md",
                         "reports/preset-five-way-benchmark.md",
                         "reports/preset-ops-ptc-switch.md",
                         "reports/preset-standard-vs-unified.md",
                         "reports/preset-unified.md",
                         "reports/reports-classification.md",
                         "reports/reverse-orchestration-round3.md",
                         "reports/rust-anything-evaluation.md",
                         "reports/saascoreplayer-crypto-sls.md",
                         "reports/sample-library-state.md",
                         "reports/sample-stress-findings.md",
                         "reports/semble-vs-xerj-bench.md",
                         "reports/semble-vs-xerj-division.md",
                         "reports/shell-bench.md",
                         "reports/shell-engine-comparison.md",
                         "reports/skill-catalog-truncation.md"],

    "sturb_equiv": ["ops/sturb_pure.py", "ops/uc_batch_lib.py"],
    "sturb_full_selfcheck": ["ops/uc_batch_lib.py"],
    "sturb_score": ["ops/uc_batch_lib.py"],
    "xrefs_limit": ["ops/ghidra-batch.py", "ops/ida-batch.py"],
    # 判据本体是 .mjs（要 import 生产的 dist chunk），.py 只是转发入口；
    # 它读的 ~/.config / node_modules 在仓库外，不能写进 deps ——
    # `--changed` 靠 git diff 映射，仓库外路径永远命中不了。
    "bili_objective_ttl": ["tmp/gate_bili_objective_ttl.mjs",
                           "tmp/gate_bili_objective_ttl.py"],
    # 同 bili_objective_ttl：本体是 .mjs，.py 只是转发入口。deps 必须把 .mjs
    # 与它真正守护的三个生产文件都列上 —— 只列 .mjs 的话，改了 lib/*.js
    # 不会让 `--changed` 命中这几条。
    # 2026-12-16：这三条原先只列了「最主要的」两个生产文件，而实测
    # `gate_auto_update.mjs` 里 `import` / `readFileSync` 的插件文件是 11 个。
    # 后果不是少一条判据，而是 `--changed` 把真实的关联改动判成无关：
    # 当天改了 `index.js`（find-source 的 deadline），`--changed` 选不中这条 gate。
    # 现在按「门禁实际读了哪些文件」逐条列全，宁可多跑也不要漏跑。
    "auto_update": ["tmp/gate_auto_update.mjs", "tmp/gate_auto_update.py",
                    "plugins/dsh-auto-update/index.js",
                    "plugins/dsh-auto-update/client.js",
                    "plugins/dsh-auto-update/lib/actions.js",
                    "plugins/dsh-auto-update/lib/audit-job.js",
                    "plugins/dsh-auto-update/lib/collection-repos.js",
                    "plugins/dsh-auto-update/lib/inplace-git.js",
                    "plugins/dsh-auto-update/lib/inventory.js",
                    "plugins/dsh-auto-update/lib/probe.js",
                    "plugins/dsh-auto-update/lib/skill-source.js",
                    "plugins/dsh-auto-update/lib/skillhub.js",
                    "plugins/dsh-auto-update/lib/update.js",
                    # 2026-12-16：`gate_auto_update.mjs` 第 45 节 `await import()`
                    # 了这个模块（自研判据的权威实现）。不登记它，改 self-made.js
                    # 不会让 `--changed` 选中本条 gate —— 又是「改了不跑」。
                    "plugins/dsh-auto-update/lib/self-made.js"],
    # 2026-12-16：这两条原先**根本没有 .py 入口**，所以从未进 ORDER / gates.json
    # —— 62 + 60 条断言的红/绿从来不存在于任何台账（`gate_manifest_check` 的 C4
    # 只扫 *.py，看不见 .mjs）。补了转发器之后登记在这里，deps 按它们实际 import
    # 的生产文件列（skill_source 只 import skill-source.js；version_readers
    # import probe.js 里的六个版本读取器）。
    "skill_source": ["tmp/gate_skill_source.mjs", "tmp/gate_skill_source.py",
                     "plugins/dsh-auto-update/lib/skill-source.js"],
    "version_readers": ["tmp/gate_version_readers.mjs",
                        "tmp/gate_version_readers.py",
                        "plugins/dsh-auto-update/lib/probe.js"],
    "auto_update_ui": ["tmp/gate_auto_update_ui.mjs", "tmp/gate_auto_update_ui.py",
                       "plugins/dsh-auto-update/package.json",
                       "plugins/dsh-auto-update/index.js",
                       "plugins/dsh-auto-update/client.js",
                       "plugins/dsh-auto-update/lib/actions.js",
                       "plugins/dsh-auto-update/lib/bridge.js",
                       "plugins/dsh-auto-update/lib/config.js",
                       "plugins/dsh-auto-update/lib/skill-source.js",
                       "plugins/dsh-auto-update/lib/update.js",
                       "plugins/dsh-auto-update/lib/web-source.js"],
    "auto_update_newfeatures": ["tmp/gate_auto_update_newfeatures.mjs",
                                "tmp/gate_auto_update_newfeatures.py",
                                "plugins/dsh-auto-update/client.js",
                                "plugins/dsh-auto-update/lib/actions.js",
                                "plugins/dsh-auto-update/lib/bridge.js",
                                "plugins/dsh-auto-update/lib/categorize.js",
                                "plugins/dsh-auto-update/lib/inventory.js",
                                "plugins/dsh-auto-update/lib/market-source.js",
                                "plugins/dsh-auto-update/lib/update.js"],
    # 探针隔离判据守的是 index.js（探针落点与 origin）与 smoke.mjs（必须重定向）。
    # 它不读 lib/* —— 所以不要照抄 auto_update 那一大串，否则 --changed 会给一个
    # 无关的 lib 改动多跑一次 node 子进程。
    "auto_update_probe_isolation": ["tmp/gate_auto_update_probe_isolation.py",
                                    "plugins/dsh-auto-update/index.js",
                                    "plugins/dsh-auto-update/smoke.mjs"],
}

# 这些 gate 判的不是某个 ops 文件，而是「runner 自己」或「台账本身」。
# 任何改动都必须跑它们，与改了哪个文件无关。
RUNNER_LEVEL = {"runner_classify", "manifest_check"}


def read_costs():
    cost = dict(MANUAL_COST)
    if os.path.isfile(COST_LOG):
        for line in open(COST_LOG, encoding="utf-8", errors="replace"):
            m = re.match(r"^([a-z0-9_]+)\s+rc=(\S+)\s+([\d.]+)s", line)
            if m:
                cost[m.group(1)] = float(m.group(3))
    return cost


def order_of():
    """从 runner 源码里取 ORDER —— 单一事实来源，不另抄一份。"""
    src = open(os.path.join(TMP, "run_all_gates.py"), encoding="utf-8").read()
    order = re.search(r'^ORDER = """(.*?)"""\.split\(\)', src, re.S | re.M)
    names = order.group(1).split()
    for m in re.finditer(r"^ORDER \+= \[(.*?)\]", src, re.S | re.M):
        names += re.findall(r'"([a-z0-9_]+)"', m.group(1))
    for m in re.finditer(r"^ORDER \+= \[\"([a-z0-9_]+)\"\]", src, re.M):
        names.append(m.group(1))
    seen, out = set(), []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def probe(name):
    path = os.path.join(TMP, "gate_%s.py" % name)
    if not os.path.isfile(path):
        return None
    src = open(path, encoding="utf-8", errors="replace").read()
    try:
        doc = ast.get_docstring(ast.parse(src)) or ""
        desc = next((l.strip() for l in doc.splitlines() if l.strip()), "")
    except SyntaxError:
        desc = ""
    deps = set(re.findall(r"(ops/[\w\-]+\.py)", src))
    deps |= {"ops/%s.py" % d for d in re.findall(r"([\w\-]+-batch)\.py", src)}
    deps |= set(MANUAL_DEPS.get(name, []))
    if name in RUNNER_LEVEL:
        deps.add("tmp/run_all_gates.py")
    return {"desc": desc[:160], "deps": sorted(d for d in deps
                                               if os.path.isfile(os.path.join(ROOT, d)))}


def tier(cost):
    if cost is None:
        return "unknown"
    if cost <= 20:
        return "fast"
    if cost <= 200:
        return "medium"
    return "slow"


def main():
    costs = read_costs()
    order = order_of()
    disk = sorted(f[5:-3] for f in os.listdir(TMP)
                  if f.startswith("gate_") and f.endswith(".py"))
    entries, problems = {}, []
    for name in sorted(set(order) | set(disk)):
        p = probe(name)
        if p is None:
            problems.append("%s: ORDER 里有、盘上无文件" % name)
            continue
        c = costs.get(name)
        entries[name] = {"tier": tier(c), "cost": c,
                         "deps": p["deps"], "desc": p["desc"]}
        if name not in order:
            problems.append("%s: 盘上有、ORDER 里没登记" % name)
        if not p["deps"]:
            problems.append("%s: 没有 deps —— 不知道守什么" % name)
        if not p["desc"]:
            problems.append("%s: 没有 docstring 一句话描述" % name)
        if c is None:
            problems.append("%s: 没有实测耗时" % name)
    meta = {
        "generated_by": "tmp/build_gate_manifest.py",
        "tiers": {"fast": "<=20s", "medium": "20~200s", "slow": ">200s"},
        "count": len(entries),
        "by_tier": {t: sum(1 for v in entries.values() if v["tier"] == t)
                    for t in ("fast", "medium", "slow", "unknown")},
        "total_cost": round(sum(v["cost"] or 0 for v in entries.values()), 1),
        "gates": entries,
    }
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(meta, f, ensure_ascii=False, indent=1, sort_keys=True)
        f.write("\n")
    print("写出 %s：%d 条 / %.0fs / %s" % (
        os.path.relpath(OUT, ROOT), len(entries),
        meta["total_cost"], meta["by_tier"]))
    if problems:
        print("\n待处理（这些就是 gate_manifest_check 会判红的）:")
        for p in problems:
            print("  " + p)
        return 1
    print("无问题：ORDER / 盘上 / deps / 描述 / 耗时 五项齐全")
    return 0


if __name__ == "__main__":
    sys.exit(main())
