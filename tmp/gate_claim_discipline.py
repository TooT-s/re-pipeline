#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_claim_discipline.py — a claim of enforcement must name the thing that enforces it.

Why this gate exists (R46): this whole audit kept finding the same failure shape, and it was
never an agent being lazy. It was prose ASSERTING a mechanism that did not exist:

  - AGENTS.md §1/§1A routed to semble and mcp__gh__*, tools that are `disabled: true`
  - §1A documented `{verdict, payload, envelope}`, a shape the CLI does not emit
  - §3 called watchdog.log "~1500 lines" when it is 111 (1500 is the trim tail)
  - §3 said the root path drops the connection; curl returned 200 three times
  - 5 `enforce` rows whose mechanism field literally read `proposed:`
  - the classification pass itself twice marked things enforced when nothing enforced them

Writing another paragraph saying "always verify your claims" would be the same disease. So the
rule becomes a check. It scans the claim LEDGER and refuses any row that claims enforcement
without naming a checkable artifact.

What counts as naming one: a path with an extension (.py/.mjs/.js/.json/.yml), a line reference
(:NN), a quoted command, or a measured result (PASS n / FAIL n / rc=n / exit n).

usage: gate_claim_discipline.py [--file PATH]
exit: 0 clean, 1 violation, 2 the ledger is missing (unknown, not pass)
"""
import io
import json
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
DEFAULT_LEDGER = os.path.join(ROOT, "tmp", "agent-text-audit", "classification.json")

# a mechanism must name something you can go and run or open
ARTIFACT = re.compile(
    r"("
    r"[\w./\\-]+\.(py|mjs|js|json|yml|yaml|md)\b"   # a file
    r"|:\d+"                                        # a line reference
    r"|`[^`]+`"                                     # a quoted command/symbol
    r"|\b(PASS|FAIL)\s+\d+"                         # a measured assertion count
    r"|\brc=\d+"                                    # an exit code
    r"|\bexit\s+\d+"
    r")"
)

# These phrases mean "nobody enforces this". They are ALLOWED as long as the row is not
# classified `enforce` — the point is not to forbid honest gaps, it is to stop honest gaps from
# wearing the label of enforcement.
SELF_ADMITTING = re.compile(
    r"(proposed\s*:|尚无强制|未被强制|已知未被强制|没有机制|靠自觉|已知产品缺陷|no mechanism|unenforced)",
    re.I,
)


def main():
    # R54: this gate read ONE ledger (AGENTS.md's). The skills ledger was added later and would
    # have escaped the same discipline entirely — a gate whose scope silently stops at the file
    # it was born with is how half the workspace stays unchecked.
    if "--file" in sys.argv:
        paths = [sys.argv[sys.argv.index("--file") + 1]]
    else:
        paths = [DEFAULT_LEDGER,
                 os.path.join(ROOT, "tmp", "agent-text-audit", "skills-classification.json")]
        paths = [p for p in paths if os.path.exists(p)]

    rows = []
    for path in paths:
        if not os.path.exists(path):
            print(f"  SKIP  台账不存在: {path}")
            continue
        try:
            d = json.load(io.open(path, encoding="utf-8"))
        except Exception as e:
            print(f"  FAIL  台账不可解析 {path}: {e}")
            print("GATE FAIL  pass=0 fail=1 skip=0")
            return 1
        if not isinstance(d, list):
            print(f"  FAIL  台账不是数组: {path}")
            print("GATE FAIL  pass=0 fail=1 skip=0")
            return 1
        print(f"  读入 {len(d)} 条 <- {os.path.basename(path)}")
        rows += d
    if not rows:
        print("  SKIP  没有任何台账")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2

    pass_n = fail_n = 0
    bad = []
    contradicted = []
    checked = 0

    for r in rows:
        if not isinstance(r, dict):
            continue
        cls = r.get("class")
        mech = str(r.get("mechanism") or "")
        ev = str(r.get("evidence") or "")
        blob = mech + " " + ev
        if cls == "enforce":
            checked += 1
            if not ARTIFACT.search(blob):
                bad.append((r.get("id"), r.get("section"), mech[:70]))
            if SELF_ADMITTING.search(mech):
                # the row says "this is not enforced" AND is classified enforce: a contradiction
                contradicted.append((r.get("id"), mech[:70]))

    print(f"  扫描 {len(rows)} 条陈述，其中 `enforce` 声明 {checked} 条")

    if bad:
        for i, s, m in bad[:10]:
            print(f"  FAIL  {i} (§{s}) 声称强制但没指出任何可核对的产物: {m}")
        fail_n += 1
    else:
        print(f"  PASS  每条 enforce 都指向了可核对的产物（文件/行/命令/实测计数）")
        pass_n += 1

    if contradicted:
        for i, m in contradicted[:10]:
            print(f"  FAIL  {i} 标为 enforce 但机制字段自认未强制: {m}")
        fail_n += 1
    else:
        print("  PASS  没有「标为 enforce 却自认 proposed/尚无强制」的自相矛盾行")
        pass_n += 1

    # positive control: the checker must fire on a synthetic violating row
    probe = {"id": "__ctl__", "section": "0", "class": "enforce",
             "mechanism": "proposed: someone should add a check someday", "evidence": ""}
    fired = bool(not ARTIFACT.search(probe["mechanism"] + probe["evidence"])
                 and SELF_ADMITTING.search(probe["mechanism"]))
    if fired:
        print("  PASS  阳性对照：一条只有 proposed: 的 enforce 行会被判红")
        pass_n += 1
    else:
        print("  FAIL  阳性对照未触发 —— 判据是空的")
        fail_n += 1

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
