#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""skill_fix_emit.py — emit an APPLICABLE patch for the 48 trigger-lost skills, without applying it.

The dry-run proved the rewrite works (48/48 keep a visible trigger). This turns that into
something the user can actually act on: a unified diff against each SKILL.md, plus a JSON map of
old->new descriptions. Nothing is written into ~/.dsh/skills.

Why a patch and not an in-place edit: these are user-installed skills, mostly marketplace
packages. Editing them silently desyncs from upstream and the next `skill update` either
reverts the fix or conflicts. A patch is reviewable, reversible, and can be sent upstream.

usage: skill_fix_emit.py [--out DIR]
"""
import io
import json
import os
import re
import sys
import difflib

ROOT = r"C:\Users\20484\Documents\Default Project"
SK = os.path.join(ROOT, "tmp", "agent-text-audit", "skills-classification.json")
CAP = 500

TRIGGER = re.compile(
    r"(use\s+(?:this\s+)?(?:skill\s+)?when(?:ever)?\b|use for|when the (person|user)|when asked|"
    r"triggered by|触发|适用于|当用户|当需要|该技能用于|使用时)", re.I)


def extract_trigger(desc):
    m = TRIGGER.search(desc)
    if not m:
        return None, desc
    tail = desc[m.start():]
    end = tail.find(".")
    trig = " ".join((tail[:end + 1] if end >= 0 else tail).split())
    rest = re.sub(r"\s+", " ", (desc[:m.start()] + " " + desc[m.start() + len(trig):]).strip())
    return trig, rest


def main():
    out = os.path.join(ROOT, "tmp", "agent-text-audit", "skill-patches")
    if "--out" in sys.argv:
        out = sys.argv[sys.argv.index("--out") + 1]
    os.makedirs(out, exist_ok=True)

    rows = json.load(io.open(SK, encoding="utf-8"))
    targets = [r for r in rows
               if r["desc_chars"] > CAP and not r["trigger_in_cap"] and r["trigger_present"]]
    mapping, patched = {}, 0
    diff_lines = []
    for r in targets:
        p = r["path"]
        try:
            t = io.open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", t, re.S)
        if not m:
            continue
        fm = m.group(1)
        dm = re.search(r"^(description:\s*)(.*?)(?=^\w+:|\Z)", fm, re.S | re.M)
        if not dm:
            continue
        raw = dm.group(2).strip()
        quote = raw[:1] if raw[:1] in "\"'" else ""
        desc = raw.strip("\"'")
        # R65: `new` is built from `desc` (unquoted), but an earlier version measured `raw`.
        # Keep every length decision on the unquoted value, and add the quotes back only when
        # writing. That is what makes len(value) <= CAP mean what it says.
        trig, rest = extract_trigger(desc)
        if not trig:
            continue
        new = f"{trig} {rest}".strip()
        # R61: truncate against the FINAL length (including the '...'), and keep a 2-char margin:
        # three descriptions landed at 502-507 because the intermediate string was measured
        # rather than the one actually written.
        LIMIT = CAP - 2
        if len(new) > LIMIT:
            new = new[:LIMIT - 3].rstrip() + "..."
        if quote:
            new_q = quote + new + quote
        else:
            new_q = json.dumps(new, ensure_ascii=False)
        # R62: the value actually written is the JSON-encoded one, and escaping (\" for the many
        # double quotes inside these descriptions) makes it LONGER than the plain string measured
        # above. Three files landed at 502-507 for that reason. Re-measure what is written.
        # R63: json.loads() returns the UNESCAPED string, so it always equalled `new` and the loop
        # never fired. The catalog is built from the PARSED value, so the length that matters is
        # the parsed one -- but the escaping only matters for the file's byte form. What actually
        # overshot was my own LIMIT arithmetic: `new[:LIMIT-3].rstrip() + "...">` yields
        # len<=LIMIT, yet three files came out at 502-507, i.e. `rest` was re-expanded later.
        # Simplest correct form: build the final parsed value and assert its length directly.
        while True:
            trial = (quote + new + quote) if quote else json.dumps(new, ensure_ascii=False)
            parsed = trial.strip(quote) if quote else json.loads(trial)
            if len(parsed) <= CAP - 2 or len(new) <= 40:
                break
            new = new[:-4].rstrip()
        new_q = (quote + new + quote) if quote else json.dumps(new, ensure_ascii=False)
        if len(new) > CAP - 2:
            print(f"  WARN 仍超长：{os.path.basename(os.path.dirname(p))} = {len(new)}")
        new_fm = fm[:dm.start(2)] + " " + new_q + "\n" + fm[dm.end(2):]
        new_t = t[:m.start(1)] + new_fm + t[m.end(1):]
        if new_t == t:
            continue
        name = os.path.basename(os.path.dirname(p))
        mapping[name] = {"path": p, "old_chars": len(desc), "new_chars": len(new),
                         "old": desc, "new": new}
        diff_lines += list(difflib.unified_diff(
            t.splitlines(keepends=True), new_t.splitlines(keepends=True),
            fromfile=f"a/{name}/SKILL.md", tofile=f"b/{name}/SKILL.md"))
        # also drop a per-skill replacement file next to the patch, ready to copy in
        io.open(os.path.join(out, name + ".SKILL.md"), "w", encoding="utf-8", newline="\n").write(new_t)
        patched += 1

    io.open(os.path.join(out, "ALL.patch"), "w", encoding="utf-8", newline="\n").write("".join(diff_lines))
    io.open(os.path.join(out, "descriptions.json"), "w", encoding="utf-8", newline="\n").write(
        json.dumps(mapping, ensure_ascii=False, indent=1) + "\n")
    print(f"emit {patched} 个技能的可应用改写 -> {out}")
    print(f"  ALL.patch           （git apply / patch -p1 可直接用）")
    print(f"  <name>.SKILL.md     （逐个替换用）")
    print(f"  descriptions.json   （old -> new 对照）")
    print("  注意：未写入 ~/.dsh/skills。技能是用户安装的，改原件会与上游脱钩。")


if __name__ == "__main__":
    main()
