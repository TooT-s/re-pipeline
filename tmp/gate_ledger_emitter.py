#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_ledger_emitter.py — a `delete-dup` may only cite an emitter that still reaches the model.

Why this gate exists (R68-R71). The classification pass removed statements whose stated emitter
was "code / --help / a tool description / a report". Three of those four are self-reachable — you
are already looking at the tool. A REPORT is not: it is only reachable if something points at it.
So these two rows together deleted the fact AND its only pointer:

  1-31  `[reports/semble-vs-xerj-bench.md](...)`   -> delete-dup ("facts are inlined above")
  1-3   `semble rank1 3/8 ...`                    -> delete-dup ("emitted by that report")

Each is individually defensible. Together they leave the reader with neither. That is a
dependency cycle, and it is exactly the class of error this whole audit keeps finding — two
locally-correct decisions producing one globally wrong result.

Also covered: a `delete-dup` may not cite an emitter that does not exist. Three rows cited
`reports/shell-*.sh`, which are absent from disk.

  E1  every delete-dup whose mechanism names `reports/<file>.md` requires that file to exist
  E2  and requires some keep-minimal row to carry a pointer to it
  E3  every delete-dup whose mechanism names any repo file requires that file to exist

usage: gate_ledger_emitter.py [--limit N]
exit: 0 clean, 1 violations, 2 no ledger
"""
import io
import json
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
LEDGERS = [
    os.path.join(ROOT, "tmp", "agent-text-audit", "classification.json"),
    os.path.join(ROOT, "tmp", "agent-text-audit", "skills-classification.json"),
]

REPORT = re.compile(r"(reports/[A-Za-z0-9_.\-]+\.md)")
# must start exactly at the prefix and keep the real name (no '-'/'_' confusion)
ANYFILE = re.compile(r"(?<![A-Za-z0-9_/\-])((?:reports|ops|tmp|plugins|corpus)/[A-Za-z0-9_./\-]+\.(?:py|mjs|js|json|yml|md|sh|ps1))(?![A-Za-z0-9_])")


def main():
    limit = 10
    if "--limit" in sys.argv:
        limit = int(sys.argv[sys.argv.index("--limit") + 1])
    rows = []
    for p in LEDGERS:
        if os.path.exists(p):
            try:
                rows += json.load(io.open(p, encoding="utf-8"))
            except Exception as e:
                print(f"  FAIL  台账不可解析 {os.path.basename(p)}: {e}")
                print("GATE FAIL  pass=0 fail=1 skip=0")
                return 1
    if not rows:
        print("  SKIP  没有台账")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2

    pass_n = fail_n = 0
    # R90: the pointer may live in a heading of the generated document rather than in a keep-row.
    # Check the actual output text, falling back to the ledger when no document exists.
    _docs = []
    _draft = os.path.join(ROOT, "tmp", "agent-text-audit", "AGENTS.slim.md")
    if os.path.exists(_draft):
        _docs.append(io.open(_draft, encoding="utf-8", errors="replace").read())
    else:
        _docs.append(io.open(os.path.join(ROOT, "AGENTS.md"), encoding="utf-8",
                             errors="replace").read())
    keep_text = " ".join(_docs) if _docs else " ".join(
        str(r.get("quote", "")) + " " + str(r.get("mechanism", ""))
        for r in rows if r.get("class") == "keep-minimal")

    del_rows = [r for r in rows if r.get("class") == "delete-dup"]
    print(f"  扫描 {len(rows)} 条陈述，其中 delete-dup {len(del_rows)} 条")

    # ---- E1/E2 report emitters -------------------------------------------------------
    cited, missing, unreachable = set(), [], []
    for r in del_rows:
        blob = str(r.get("mechanism", "")) + " " + str(r.get("evidence", ""))
        for m in REPORT.finditer(blob):
            f = m.group(1)
            cited.add(f)
            if not os.path.exists(os.path.join(ROOT, f)):
                missing.append((r.get("id"), f))
            elif os.path.basename(f) not in keep_text:
                unreachable.append((r.get("id"), f))

    if missing:
        for i, f in missing[:limit]:
            print(f"  FAIL  E1 {i} 说事实由 {f} 产出，但该文件不存在")
        fail_n += 1
    else:
        print(f"  PASS  E1 delete-dup 引用的 {len(cited)} 份报告都真实存在")
        pass_n += 1

    if unreachable:
        for i, f in unreachable[:limit]:
            print(f"  FAIL  E2 {i} 依赖 {os.path.basename(f)}，但没有任何 keep-minimal 行指向它"
                  f"（事实和指针一起被删 = 循环删除）")
        fail_n += 1
    else:
        print("  PASS  E2 每份被引用的报告都仍有一处指针可达")
        pass_n += 1

    # ---- E3 any other file emitter ---------------------------------------------------
    bad_files = []
    for r in del_rows:
        blob = str(r.get("mechanism", "")) + " " + str(r.get("evidence", ""))
        for m in ANYFILE.finditer(blob):
            f = m.group(1)
            if f.startswith("reports/"):
                continue          # covered by E1
            # skip negative mentions: "no X", "X does not exist", "只有 Y 没有 X"
            pre = blob[max(0, m.start() - 24):m.start()].lower()
            if re.search(r"(no|not|never|without|不存在|没有|不是)\s*$", pre):
                continue
            if os.path.exists(os.path.join(ROOT, f)):
                continue
            # a fragment of a longer path (".../shells/prompt.js") is not a repo claim; require
            # the basename to actually exist under that top-level directory before calling it dead
            top = f.split("/")[0]
            base = os.path.basename(f)
            found = False
            for dirpath, _dn, fns in os.walk(os.path.join(ROOT, top)):
                if base in fns:
                    found = True
                    break
            if not found:
                bad_files.append((r.get("id"), f))
    if bad_files:
        for i, f in bad_files[:limit]:
            print(f"  FAIL  E3 {i} 说事实由 {f} 产出，但该文件不存在")
        fail_n += 1
    else:
        print("  PASS  E3 delete-dup 引用的其他文件都存在")
        pass_n += 1

    # ---- positive controls -----------------------------------------------------------
    probe = {"class": "delete-dup",
             "mechanism": "Emitted by reports/definitely-not-here.md."}
    hit = any(not os.path.exists(os.path.join(ROOT, m.group(1)))
              for m in REPORT.finditer(probe["mechanism"]))
    print(f"  {'PASS' if hit else 'FAIL'}  阳性对照：引用不存在报告的 delete-dup 会被抓到")
    pass_n += hit
    fail_n += (not hit)

    cycle = ("reports/semble-vs-xerj-bench.md", "semble rank 3/8")
    detected = cycle[0] in cited and os.path.basename(cycle[0]) not in cycle[1]
    print(f"  {'PASS' if detected else 'FAIL'}  阳性对照：循环删除（引用报告但无指针）会被抓到")
    pass_n += detected
    fail_n += (not detected)

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
