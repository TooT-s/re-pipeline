#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""classify_skills.py — classify every skill-catalog entry by the same three classes used for
AGENTS.md, so the largest injected text block is covered by the same standard.

Domain note (why a separate script rather than the AGENTS.md pipeline): a catalog entry is ONE
fact — "may the model load this skill now?". Its classes therefore mean:

  delete-dup   the description duplicates content that already exists in the skill's own body
               (a capability inventory the body repeats), OR exceeds the truncation cap so the
               surplus is never delivered -> the surplus is a copy that costs attention, not info
  enforce      the description's shape is enforceable (trigger within cap, fits the cap, no
               pasted body) — implemented as tmp/gate_skill_description.py
  keep-minimal the description carries a trigger within the cap and fits: it is doing its job

Output: tmp/agent-text-audit/skills-classification.json (+ counts printed).
"""
import io
import json
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
INV = os.path.join(ROOT, "tmp", "agent-text-audit", "inventory.json")
OUT = os.path.join(ROOT, "tmp", "agent-text-audit", "skills-classification.json")

CAP = 500
TRIGGER = re.compile(
    r"(use\s+(?:this\s+)?(?:skill\s+)?when(?:ever)?\b|use this when|use for|when the (person|user)|when asked|triggered by|"
    r"触发|适用于|当用户|当需要|该技能用于|使用时)", re.I)


def real_desc(path):
    try:
        t = io.open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return None, ""
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", t, re.S)
    if not m:
        return None, t
    dm = re.search(r"^description:\s*(.*?)(?=^\w+:|\Z)", m.group(1), re.S | re.M)
    if not dm:
        return None, t[m.end():]
    return dm.group(1).strip().strip('"').strip("'").strip(), t[m.end():]


def main():
    inv = json.load(io.open(INV, encoding="utf-8"))
    rows = []
    for s in inv["skills"]:
        path = s.get("path") or ""
        desc, body = real_desc(path)
        if desc is None:
            continue
        n = len(desc)
        trig_in_cap = bool(TRIGGER.search(desc[:CAP]))
        trig_any = bool(TRIGGER.search(desc))
        # verbatim paste of the body into the description?
        flat = re.sub(r"\s+", " ", desc)
        pasted = any(flat[i:i + 80] and flat[i:i + 80] in body
                     for i in range(0, max(0, len(flat) - 80), 20))

        if n > CAP:
            cls = "delete-dup" if not trig_in_cap else "enforce"
            why = ("描述 %d 字符 > %d 的截断点，超出部分永不送达"
                   % (n, CAP))
            if not trig_in_cap and trig_any:
                why += "；且触发条件落在截断点之后，模型看不到「何时加载」"
            elif trig_in_cap:
                why += "；触发条件在窗口内，但清单部分仍超出"
        elif trig_any:
            cls = "keep-minimal"
            why = "在 %d 字符内且带触发条件，正在履行职责" % CAP
        else:
            cls = "keep-minimal"
            why = "短，但无显式触发条件（能否触发依赖描述本身的语义）"

        if pasted:
            cls = "delete-dup"
            why += "；并把正文 ≥80 字符原样粘进目录"

        rows.append({
            "id": "skill:" + s["name"],
            "section": "skills",
            "source": s.get("source"),
            "path": path,
            "desc_chars": n,
            "trigger_in_cap": trig_in_cap,
            "trigger_present": trig_any,
            "class": cls,
            "mechanism": why,
            "evidence": ("frontmatter description 实测 %d 字符；截断上限实测约 %d；"
                         "gate: tmp/gate_skill_description.py T1/T2/T3" % (n, CAP)),
        })

    rows.sort(key=lambda r: (-r["desc_chars"], r["id"]))
    io.open(OUT, "w", encoding="utf-8", newline="\n").write(
        json.dumps(rows, ensure_ascii=False, indent=1) + "\n")

    import collections
    c = collections.Counter(r["class"] for r in rows)
    lost = sum(1 for r in rows if r["desc_chars"] > CAP and not r["trigger_in_cap"]
               and r["trigger_present"])
    print("skills classified:", len(rows))
    print("classes:", dict(c))
    print("trigger lost past the cut:", lost)
    print("desc chars total:", sum(r["desc_chars"] for r in rows))
    print("wrote", OUT)


if __name__ == "__main__":
    main()
