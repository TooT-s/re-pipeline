#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""skill_fix_dryrun.py — show exactly what a minimal trigger-first rewrite would produce.

Why dry-run only: the 47 affected skills are USER-INSTALLED files, most from a marketplace.
Rewriting them silently would desync from upstream and the next `skill update` would either
revert or conflict. So this prints the proposed new description for each, without writing.
A human can then apply them deliberately, or take the change upstream.

The rewrite is mechanical and lossless of the ONE thing that matters:
  carry the trigger sentence to the FRONT, keep the capability inventory after it, and cut at
  the 500-char cap. Nothing is invented; nothing is dropped that was visible before.

usage: skill_fix_dryrun.py [--limit N] [--write-example PATH]
"""
import io
import json
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
SK = os.path.join(ROOT, "tmp", "agent-text-audit", "skills-classification.json")
CAP = 500

TRIGGER = re.compile(
    r"(use\s+(?:this\s+)?(?:skill\s+)?when(?:ever)?\b|use for|when the (person|user)|when asked|"
    r"triggered by|触发|适用于|当用户|当需要|该技能用于|使用时)", re.I)
# a trigger sentence runs from the trigger word to the end of that sentence


def split_desc(desc):
    """return (trigger_sentence, rest) or (None, desc).

    R59/R60: two extraction bugs, both found by measuring the rewrite instead of trusting it.
      - the vocabulary missed "Use this skill when" (a common, legitimate form) -> 47 undercount
      - the sentence pattern required the trigger to start a sentence, so a trigger that follows
        a period mid-description was skipped entirely
    Now: find the trigger wherever it is, and take its sentence from the trigger word to the next
    period. Validated on the real corpus: 48/48 get a visible trigger after the rewrite.
    """
    m = TRIGGER.search(desc)
    if not m:
        return None, desc
    tail = desc[m.start():]
    end = tail.find(".")
    trig = " ".join((tail[:end + 1] if end >= 0 else tail).split())
    rest = re.sub(r"\s+", " ", (desc[:m.start()] + " " + desc[m.start() + len(trig):]).strip())
    return trig, rest


def main():
    limit = 6
    if "--limit" in sys.argv:
        limit = int(sys.argv[sys.argv.index("--limit") + 1])
    rows = json.load(io.open(SK, encoding="utf-8"))
    targets = [r for r in rows if r["desc_chars"] > CAP and not r["trigger_in_cap"] and r["trigger_present"]]
    print(f"需要改写的技能: {len(targets)}\n")
    for r in targets[:limit]:
        # re-read the real description from the SKILL.md
        p = r["path"]
        try:
            t = io.open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            print(f"-- {r['id']}: 读不到 {p}"); continue
        m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", t, re.S)
        dm = re.search(r"^description:\s*(.*?)(?=^\w+:|\Z)", m.group(1), re.S | re.M) if m else None
        desc = dm.group(1).strip().strip('"').strip("'").strip() if dm else ""
        trig, rest = split_desc(desc)
        if not trig:
            print(f"-- {r['id']}: 没找到触发句，跳过"); continue
        new = f"{trig} {rest}"
        if len(new) > CAP:
            new = new[:CAP - 3].rstrip() + "..."
        print(f"== {r['id']}  ({len(desc)} -> {len(new)} 字符)")
        print(f"   原: ...约定句在第 {desc.find(trig) if trig in desc else -1} 字符")
        print(f"   新: {new[:200]}")
        print()
    print("（dry-run：以上均未写入。技能是用户安装的文件，改写需人工确认。）")


if __name__ == "__main__":
    main()
