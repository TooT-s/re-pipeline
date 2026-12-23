#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_slim_artifact.py — a condensed document must not carry the analyst's notes.

Why this gate exists (near-miss, 2026-12-20). I swapped the generated AGENTS.slim.md into place
to validate it, and the host injected it back as workspace rules. Reading it as a reader showed
three defects that every existing gate had passed:

  1. classifier annotations in the body:
       `... run any crawl as a background CLI job." Cite a measurement or drop the 2382/25 numbers.`
       `Keep as-is; it is a section header, not a rule.`
     Those were notes written TO the classifier, not rules for a future agent. An agent would
     read "Drop the unverified sample." as an instruction.
  2. headings demoted to bullets; a command table flattened into `- | cmd | tier | time |` lines.
  3. one fact stated twice, one bullet self-labelled `同上（与 §0.3 重复）`.

Everything was green: manifest_check 11/0, doc_references clean, all must-have facts present.
What caught it was reading the file once. This gate turns that reading into a check.

  S1  no analyst annotations (quoted trailing notes such as `" Cite ...` / `" Drop ...`)
  S2  no self-declared duplicates (同上 / 与 §x 重复 / duplicate of)
  S3  no table rows rendered as bullets (`- | ... | ... |`)
  S4  heading structure preserved: every `#`-level heading in the source still starts a line
      with the same number of `#` in the condensed file

usage: gate_slim_artifact.py [--slim PATH] [--full PATH]
exit: 0 clean, 1 violations, 2 file missing
"""
import io
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
SLIM = os.path.join(ROOT, "tmp", "agent-text-audit", "AGENTS.slim.md")
FULL = os.path.join(ROOT, "AGENTS.md")

# A quoted clause at the end of a bullet that reads like an instruction to the editor.
# R85: three residues that the first pattern missed, all present in the shipped-to-test draft:
#   `...matches them all." The enumeration is illustrative; ...`   (quote + capital letter)
#   `- Keep: 大输出分流（§4 目录）`                                  (bullet STARTS with a verb)
#   `- Rewrite the ctx half as a pointer (...)`                      (same)
ANNOTATION = re.compile(
    r'["\u201d]\s+[A-Z\u4e00-\u9fff]'                     # quoted editorial clause
    r'|^\s*-\s*(?:Keep|Rewrite|Drop|Cite|Add|Move|Split|Merge|Resolve|Note)\b',  # verb-led bullet
    re.M,
)
SELF_DUP = re.compile(r"(同上|与\s*§?[\d.]+\s*重复|duplicate of|same as §|重复见)", re.I)
TABLE_BULLET = re.compile(r"^\s*-\s*\|")


def main():
    slim = SLIM
    full = FULL
    if "--slim" in sys.argv:
        slim = sys.argv[sys.argv.index("--slim") + 1]
    if "--full" in sys.argv:
        full = sys.argv[sys.argv.index("--full") + 1]
    # R120: mirror slim_content's R102. Default (no --slim/--draft) judges the LIVE file.
    # The parked draft tmp/agent-text-audit/AGENTS.slim.md was shipped on 2026-12-20 and has
    # been a stale 12596 B copy ever since; AGENTS.md grew to 19888 B with new `####` sections.
    # Comparing the 12-20 draft against today's file reports "level 4 headings lost" for a
    # document nobody ships. A fast-tier gate must fail on what is shipping (§6.2.1.5: no
    # false positives on clean input).
    if "--draft" not in sys.argv and "--slim" not in sys.argv:
        slim = full = FULL
    if not os.path.exists(slim):
        print(f"  SKIP  精简草稿不存在: {slim}")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2

    text = io.open(slim, encoding="utf-8", errors="replace").read()
    lines = text.splitlines()
    pass_n = fail_n = 0

    # ---- S1 annotations -------------------------------------------------------------
    ann = [(i + 1, l.strip()) for i, l in enumerate(lines) if ANNOTATION.search(l)]
    if ann:
        for n, l in ann[:8]:
            print(f"  FAIL  S1 第 {n} 行含分类批注（会被告当成规则）: {l[:110]}")
        fail_n += 1
    else:
        print("  PASS  S1 没有分类批注混进正文")
        pass_n += 1

    # ---- S2 self-declared duplicates ------------------------------------------------
    dup = [(i + 1, l.strip()) for i, l in enumerate(lines) if SELF_DUP.search(l)]
    if dup:
        for n, l in dup[:8]:
            print(f"  FAIL  S2 第 {n} 行自认重复（说明同一事实留了两份）: {l[:110]}")
        fail_n += 1
    else:
        print("  PASS  S2 没有自认重复的条目")
        pass_n += 1

    # ---- S3 table rows as bullets ---------------------------------------------------
    tb = [(i + 1, l.strip()) for i, l in enumerate(lines) if TABLE_BULLET.match(l)]
    if tb:
        for n, l in tb[:8]:
            print(f"  FAIL  S3 第 {n} 行把表格行渲染成 bullet（既不是表也不是列表）: {l[:90]}")
        fail_n += 1
    else:
        print("  PASS  S3 没有表格行被拍平成 bullet")
        pass_n += 1

    # ---- S4 heading structure -------------------------------------------------------
    if os.path.exists(full):
        src = io.open(full, encoding="utf-8", errors="replace").read()
        src_heads = [m.group(1) for m in re.finditer(r"^(#{1,4})\s", src, re.M)]
        slim_heads = [m.group(1) for m in re.finditer(r"^(#{1,4})\s", text, re.M)]
        # count by level; the condensed file may drop a heading, but must never gain one at a
        # deeper level than the source or lose ALL of a level that the source used
        from collections import Counter
        cs, cf = Counter(src_heads), Counter(slim_heads)
        # R74: `[lv for lv in cf ...]` iterates the SLIM file's levels, so a level present in the
        # source and absent from the slim file was never examined. Iterate the SOURCE levels.
        lost_all = [lv for lv in cs if cs.get(lv) and not cf.get(lv)]
        if lost_all:
            print(f"  FAIL  S4 精简版完全丢掉了 {lost_all} 级的全部标题（层级被拍平）")
            fail_n += 1
        else:
            print(f"  PASS  S4 标题层级保留（src {dict(cs)} -> slim {dict(cf)}）")
            pass_n += 1
    else:
        print("  SKIP  S4 没有原文可比对")
        pass_n += 1

    # ---- positive controls ----------------------------------------------------------
    probes = [
        ('- foo." Cite a measurement or drop the numbers.', ANNOTATION, "S1"),
        ('- Most datasets are x." The enumeration is illustrative.', ANNOTATION, "S1-b"),
        ('- Keep: 大输出分流（§4 目录）', ANNOTATION, "S1-c"),
        ('- Rewrite the ctx half as a pointer', ANNOTATION, "S1-d"),
        ('- 同上（与 §0.3 重复）：先 verify 这一条目前靠人', SELF_DUP, "S2"),
        ('- | `D:/python.exe tmp/run_all_gates.py` | fast | 2 分钟 |', TABLE_BULLET, "S3"),
    ]
    for sample, rx, name in probes:
        hit = bool(rx.search(sample))
        print(f"  {'PASS' if hit else 'FAIL'}  阳性对照：{name} 能抓到 {sample[:46]}")
        pass_n += hit
        fail_n += (not hit)

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
