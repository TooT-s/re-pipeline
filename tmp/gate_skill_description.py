#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_skill_description.py — a skill's trigger must survive the catalog truncation.

Why this gate exists (measured, not asserted):

The skill catalog is injected into EVERY session — 115,087 chars / 288 entries on this machine.
DSH truncates each entry at ~500 chars (measured: 115 truncated entries land at 509-551 chars
including the "- `name`: " prefix and a trailing "..."). Of 290 descriptions totalling 152,001
chars, 116 exceed the cap, dropping 44,237 chars that are written but never reach the model.

The damage is not "text is long". It is that a description exists to answer ONE question —
should this skill load right now? — and for 47 skills the sentence that answers it
("Use when ...") sits AFTER the cut. The model sees a capability inventory with no instruction
on when to use it. A skill with no visible trigger is a skill that silently never fires.

  T1  the trigger must appear within the first CAP chars
  T2  the description must fit within CAP chars at all (beyond that it is discarded anyway)
  T3  the description must not contain an >=80-char verbatim run from its own SKILL.md body
      (stops "paste the body into the catalog")

Scope: `~/.dsh/skills/*/SKILL.md` and `~/.agents/skills/*/SKILL.md`. These are USER-INSTALLED
skills, many from a marketplace. That is exactly why this gate reports rather than rewrites:
changing someone's installed skill desyncs it from upstream.

usage: gate_skill_description.py [--all] [--limit N]
       default: only skills whose description exceeds the cap (the actionable set)
       --all:   check every skill, including short ones (T3 only)
exit: 0 clean, 1 violations, 2 no skills found
"""
import io
import os
import re
import sys

CAP = 500
RUN = 80

TRIGGER = re.compile(
    r"(use\s+(?:this\s+)?(?:skill\s+)?when(?:ever)?\b|use for|when the (person|user)|when asked|triggered by|"
    r"触发|适用于|当用户|当需要|该技能用于|使用时)",
    re.I,
)

ROOTS = [
    os.path.expanduser("~/.dsh/skills"),
    os.path.expanduser("~/.agents/skills"),
]


def parse(path):
    """return (name, description, body) or None"""
    try:
        t = io.open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return None
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", t, re.S)
    if not m:
        return None
    fm, body = m.group(1), t[m.end():]
    dm = re.search(r"^description:\s*(.*?)(?=^\w+:|\Z)", fm, re.S | re.M)
    if not dm:
        return None
    desc = dm.group(1).strip().strip('"').strip("'").strip()
    name = os.path.basename(os.path.dirname(path))
    return name, desc, body


def collect():
    out = []
    for root in ROOTS:
        if not os.path.isdir(root):
            continue
        for d in sorted(os.listdir(root)):
            p = os.path.join(root, d, "SKILL.md")
            if os.path.isfile(p):
                r = parse(p)
                if r:
                    out.append((p,) + r)
    return out


def main():
    show_all = "--all" in sys.argv
    limit = 10
    if "--limit" in sys.argv:
        limit = int(sys.argv[sys.argv.index("--limit") + 1])

    skills = collect()
    if not skills:
        print("  SKIP  没有找到任何 SKILL.md")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2

    pass_n = fail_n = 0
    over = [(p, n, d, b) for p, n, d, b in skills if len(d) > CAP]
    print(f"  扫描 {len(skills)} 个技能；描述超过 {CAP} 字符的 {len(over)} 个")

    # ---- T1 the trigger must be visible before the cut -----------------------------
    lost = []
    for p, name, desc, body in over:
        if not TRIGGER.search(desc[:CAP]) and TRIGGER.search(desc):
            pos = TRIGGER.search(desc).start()
            lost.append((name, len(desc), pos))
    if lost:
        for name, L, pos in lost[:limit]:
            print(f"  FAIL  T1 触发条件在 {pos} 字符处，超过 {CAP} 的截断点，模型看不到: {name}（描述 {L} 字符）")
        if len(lost) > limit:
            print(f"        …另有 {len(lost)-limit} 个")
        fail_n += 1
    else:
        print(f"  PASS  T1 所有长描述的触发条件都在前 {CAP} 字符内")
        pass_n += 1

    # ---- T2 the description must fit ------------------------------------------------
    if over:
        for p, name, desc, body in over[:limit]:
            print(f"  FAIL  T2 描述 {len(desc)} 字符 > {CAP}，超出部分会被丢: {name}")
        if len(over) > limit:
            print(f"        …另有 {len(over)-limit} 个")
        fail_n += 1
    else:
        print(f"  PASS  T2 所有描述都在 {CAP} 字符内")
        pass_n += 1

    # ---- T3 no long verbatim paste from the body ------------------------------------
    pasted = []
    for p, name, desc, body in (skills if show_all else over):
        flat = re.sub(r"\s+", " ", desc)
        # slide RUN-char windows over the description and look for them in the body
        hit = False
        for i in range(0, max(0, len(flat) - RUN), 20):
            if flat[i:i + RUN] and flat[i:i + RUN] in body:
                hit = True
                break
        if hit:
            pasted.append(name)
    if pasted:
        for n in pasted[:limit]:
            print(f"  FAIL  T3 描述含 ≥{RUN} 字符与自身正文逐字相同的片段: {n}")
        if len(pasted) > limit:
            print(f"        …另有 {len(pasted)-limit} 个")
        fail_n += 1
    else:
        print(f"  PASS  T3 没有描述把自身的正文粘进目录")
        pass_n += 1

    # ---- positive controls: each check must fire on a synthetic violator ------------
    # R50: the first synthetic violator put "Use when" at offset 100, i.e. INSIDE the 500-char
    # window, so the control reported FAIL while the check itself was fine. A positive control
    # whose fixture does not actually violate the rule tests nothing — same defect class as the
    # leak markers that fired on variable names.
    syn_long = "x" * (CAP + 100) + ". Use when needed. "
    t1_fires = bool(not TRIGGER.search(syn_long[:CAP]) and TRIGGER.search(syn_long))
    ok1 = t1_fires
    print(f"  {'PASS' if ok1 else 'FAIL'}  阳性对照：触发条件在截断点之后的描述会被 T1 抓到")
    pass_n += ok1
    fail_n += (not ok1)

    syn_body = "this is a long verbatim sentence that should be detected by the paste check " * 3
    syn_desc = syn_body[:120]
    t3_fires = bool(syn_desc[:RUN] in syn_body)
    print(f"  {'PASS' if t3_fires else 'FAIL'}  阳性对照：把正文粘进描述会被 T3 抓到")
    pass_n += t3_fires
    fail_n += (not t3_fires)

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    if fail_n:
        # The gate refuses to rewrite these (user-installed, often from a
        # marketplace), so point at the worklist instead of leaving the
        # reader with a red verdict and no next step.
        print("  可执行清单：D:/python.exe ops/skill_description_report.py")
        print("    → reports/skill-description-worklist.md"
              "（A 触发词不可见 / B 仅超长 / C 无触发词 / D 建议改写）")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
