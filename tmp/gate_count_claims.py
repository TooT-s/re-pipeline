#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_count_claims.py — a count stated in the docs must match the ledger it describes.

Why this gate exists (measured 2026-12-20). AGENTS.md §0.7 and the slim draft both state:

    68 条全量实测 11912 秒 / fast 档 32 条 / 全量 68 条

The ledger says **78 gates, 41 in the fast tier**. The numbers were true when written and have
been false for a while. Nothing caught it, because a number in prose has no emitter — it is a
hand-maintained copy of a machine-readable fact, which is exactly the `delete-dup` class this
audit is about. But unlike most duplicates, this one is fully machine-checkable, so it becomes
a gate instead of a paragraph telling people to keep it updated.

Checks:
  N1 every "全量 N 条" claim equals ledger.count
  N2 every "fast 档 N 条" claim equals ledger.by_tier.fast
  N3 every "全量约 N 分钟" claim is within 15% of total_cost/60

usage: gate_count_claims.py [--file PATH ...]
exit: 0 consistent, 1 mismatch, 2 no ledger
"""
import io
import json
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
LEDGER = os.path.join(ROOT, "tmp", "gates.json")
# R118: only the file in force. The parked draft is a build artifact; once it has been shipped,
# AGENTS.md is that content and the draft is a stale copy — checking it fails on a file nobody uses.
#
# 2026-12-22 实测：原先用「len(draft) < len(AGENTS.md)」当「草稿仍是候选」的判据，
# 是个**脆弱启发式**——它只在 AGENTS.md 不比草稿短时才生效。当时两者恰好都是
# 12596 字节，相等 → 跳过；给 AGENTS.md 加 65 字节（把 83 改成 84）之后，
# 这条规则翻成 True，于是一份早已交付、数字冻结在 44/81 的副本被拉进检查，
# 凭空造出 2 条 FAIL。用「谁更新」代替「谁更短」：草稿若已被 AGENTS.md
# 追平或更旧，就已经不是候选，与字节数无关。
DOCS = [os.path.join(ROOT, "AGENTS.md")]
_DRAFT = os.path.join(ROOT, "tmp", "agent-text-audit", "AGENTS.slim.md")
if os.path.exists(_DRAFT) and os.path.exists(DOCS[0]):
    try:
        _a = io.open(_DRAFT, encoding="utf-8").read()
        _b = io.open(DOCS[0], encoding="utf-8").read()
        # still a candidate (not yet shipped) -> check it too.
        # 「未交付」只能由内容决定，不能由长度或 mtime 决定：
        # 唯一的确定信号是 AGENTS.md 里还留着 slim 的出处标记，说明它已被采用。
        _SHIPPED_MARK = "Slimmed from the classified original"
        _draft_is_live = _SHIPPED_MARK not in _b
        if _draft_is_live and _a.strip() != _b.strip():
            DOCS.append(_DRAFT)
    except Exception:
        pass

# how each count is phrased in the docs. Two orders occur:
#   "全量 78 条"        (noun first)      "78 条全量实测"  (number first)
#   "fast 档 42 条"     (noun first)      "42 条 fast 档"  (number first)
# An earlier version knew only the noun-first form and passed "78 条全量实测" — plainly wrong.
COUNT_ALL = [re.compile(r"全量\s*(\d{1,3})\s*条"),
             re.compile(r"(?<![\d.])(\d{1,3})\s*条全量")]
COUNT_FAST = [re.compile(r"fast\s*档\s*(\d{1,3})\s*条"),
              re.compile(r"(?<![\d.])(\d{1,3})\s*条\s*fast\s*档")]
COUNT_MIN = re.compile(r"全量(?!总耗时)[^。\n]{0,24}?(\d{1,3})\s*分钟")
# R97: "全量总耗时 <= 240 分钟" is a BUDGET, not a measurement — excluded above.


def main():
    files = list(DOCS)
    if "--file" in sys.argv:
        files = [sys.argv[sys.argv.index("--file") + 1]]
    if not os.path.exists(LEDGER):
        print(f"  SKIP  台账不存在: {LEDGER}")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2
    g = json.load(io.open(LEDGER, encoding="utf-8"))
    n_all = g.get("count")
    n_fast = (g.get("by_tier") or {}).get("fast")
    mins = round((g.get("total_cost") or 0) / 60)

    pass_n = fail_n = 0
    checked = 0
    for f in files:
        if not os.path.exists(f):
            continue
        text = io.open(f, encoding="utf-8", errors="replace").read()
        name = os.path.basename(f)
        for rx in COUNT_ALL:
            for m in rx.finditer(text):
                checked += 1
                got = int(m.group(1))
                if got != n_all:
                    print(f"  FAIL  N1 {name}: 声称「{m.group(0).strip()}」，台账是 {n_all}")
                    fail_n += 1
                else:
                    pass_n += 1
        for rx in COUNT_FAST:
            for m in rx.finditer(text):
                checked += 1
                got = int(m.group(1))
                if got != n_fast:
                    print(f"  FAIL  N2 {name}: 声称「{m.group(0).strip()}」，台账是 {n_fast}")
                    fail_n += 1
                else:
                    pass_n += 1
        for m in COUNT_MIN.finditer(text):
            checked += 1
            mn = int(m.group(1))
            if abs(mn - mins) > max(3, mins * 0.15):
                print(f"  FAIL  N3 {name}: 声称「{m.group(0).strip()}」，台账是 {mins} 分钟")
                fail_n += 1
            else:
                pass_n += 1

    if checked == 0:
        print("  SKIP  两处文档都没有可核对的计数声明")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 0
    if fail_n == 0:
        print(f"  PASS  {checked} 处计数声明与台账一致（{n_all} 条 / fast {n_fast} / {mins} 分钟）")

    # ---- positive control: a claim that is off by one must be caught -----------------
    probe = f"全量 {n_all + 1} 条"
    fires = any(int(m.group(1)) != n_all for rx in COUNT_ALL for m in rx.finditer(probe))
    print(f"  {'PASS' if fires else 'FAIL'}  阳性对照：与台账差 1 条的声明会被抓到")
    pass_n += fires
    fail_n += (not fires)

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
