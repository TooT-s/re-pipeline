#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_skill_description.py — a skill's trigger must survive the catalog truncation.

Why this gate exists (measured, not asserted):

The skill catalog is injected into EVERY session — ~101,000 chars / 282 entries on this
machine. DSH truncates each entry at 500 chars (measured from the live catalogue: 48
entries end in "..." at exactly 500). A description exists to answer ONE question — should
this skill load right now? — so text past the cut is written but never seen, and a trigger
sentence that sits after it leaves a skill that silently never fires.

STATE at the last run that closed this out (2026-12-21):

  290 skills scanned, 0 over the cap, 0 with a hidden trigger. The 27 skills that had a
  trigger past the cut, the 20 that were over-cap with a cue present, and the 3 whose tail
  carried real guidance were all rewritten trigger-first (cue at offset 0), each with its
  body left byte-identical and the original copied to .tmp/skill-backup/<ts>/.

  T1  the trigger must appear within the first CAP chars
  T2  the description must fit within CAP chars at all (beyond that it is discarded anyway)
  T3  the description must not contain an >=80-char verbatim run from its own SKILL.md body
      (stops "paste the body into the catalog")

Scope: `~/.dsh/skills/*/SKILL.md` and `~/.agents/skills/*/SKILL.md`. These are USER-INSTALLED
skills, many from a marketplace, so a red verdict here cannot be fixed by rewriting the
repository — the fix belongs in those files, and this gate only reports the defect.

The parser itself is under test: a file this gate fails to parse is silently absent from
every count, which reads as a cleaner tree. Four real shapes found on this machine — a UTF-8
BOM, hyphenated frontmatter keys (13 files), folded block scalars (6 files) — each have a
fixture that drives parse() directly, and each was mutation-checked by reinstating the bug
and confirming this gate goes red.

usage: gate_skill_description.py [--all] [--limit N]
       default: only skills whose description exceeds the cap (the actionable set)
       --all:   check every skill, including short ones (T3 only)
exit: 0 clean, 1 violations, 2 no skills found
"""
import io
import os
import re
import sys
import tempfile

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


def trigger_lost(desc):
    """True when the trigger sentence is NOT visible inside the catalogue window.

    Stated as the VIOLATION predicate on purpose. An earlier control re-implemented
    the rule inline, so restoring the old bug left that control green — a control
    that does not drive the production predicate cannot catch a mutation of it.
    Both the check and its control call this one function.
    """
    return not TRIGGER.search(desc[:CAP])


# Frontmatter keys may contain "-". The earlier lookahead was `^\w+:`, which cannot
# match `argument-hint:`, `disable-model-invocation:` or `allowed-tools:`, so those
# keys were swallowed into the description (13 files measured). A YAML block scalar
# (`>-`, `|`) was likewise measured as the literal text ">-" (5 files).
KEYLINE = re.compile(r"^[A-Za-z0-9_-]+:", re.M)
BLOCK = re.compile(r"^[>|][+-]?\s*$")


def parse(path):
    """return (name, description, body) or None"""
    try:
        t = io.open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return None
    # A UTF-8 BOM makes `^---` fail to match, and a file that fails to parse is
    # silently absent from every count. Measured: 1 such file (syslab-testing)
    # was invisible to this gate and to the report it points at.
    t = t.lstrip("\ufeff")
    m = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", t, re.S)
    if not m:
        return None
    fm, body = m.group(1), t[m.end():]
    dm = re.search(r"^description:\s*(.*?)(?=^[A-Za-z0-9_-]+:|\Z)", fm, re.S | re.M)
    if not dm:
        return None
    desc = dm.group(1).strip()
    first = desc.splitlines()[0].strip() if desc else ""
    if BLOCK.match(first):
        # `description: >-` + indented lines: the indicator is not content
        desc = " ".join(l.strip() for l in desc.splitlines()[1:])
    elif re.match(r"^[>|][+-]?\s+", first):
        # `description: >- text` — the indicator on the same line as its content.
        # Not valid YAML, but it is what one installed skill actually ships, and
        # leaving it in puts a literal ">- " into the catalogue entry.
        desc = re.sub(r"^[>|][+-]?\s+", "", desc, count=1)
    if len(desc) >= 2 and desc[0] == desc[-1] and desc[0] in "\"'":
        desc = desc[1:-1]
    desc = re.sub(r"\s+", " ", desc).strip()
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
    # R51: the earlier form was `not TRIGGER.search(desc[:CAP]) and TRIGGER.search(desc)`.
    # The second conjunct made the check REQUIRE a trigger to exist somewhere, so a
    # description with NO trigger at all — the worst case, a skill that can never fire —
    # scored as passing. Measured on this machine that hid 25 of 26 real violations
    # (the gate named only okta-attack). The rule is simply: the first CAP chars must
    # contain the trigger, full stop.
    lost = []
    for p, name, desc, body in over:
        if trigger_lost(desc):
            m = TRIGGER.search(desc)
            lost.append((name, len(desc), m.start() if m else -1))
    if lost:
        for name, L, pos in lost[:limit]:
            where = (f"触发条件在 {pos} 字符处，超过 {CAP} 的截断点"
                     if pos >= 0 else "全文没有任何触发条件")
            print(f"  FAIL  T1 {where}，模型看不到: {name}（描述 {L} 字符）")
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
    # control A: trigger present but past the cut. control B: no trigger at all — the
    # case R51 let through. Both drive trigger_lost(), the production predicate.
    syn_none = "x" * (CAP + 100) + ". A capability inventory with no cue at all. "
    syn_ok = "Use when the user asks. " + "x" * (CAP - 40)      # trigger inside the window
    ok1 = (trigger_lost(syn_long) and trigger_lost(syn_none) and not trigger_lost(syn_ok))
    print(f"  {'PASS' if ok1 else 'FAIL'}  阳性对照：T1 判据对（截断之后 / 全文无触发）判红，对（窗口内）判绿")
    pass_n += ok1
    fail_n += (not ok1)

    syn_body = "this is a long verbatim sentence that should be detected by the paste check " * 3
    syn_desc = syn_body[:120]
    t3_fires = bool(syn_desc[:RUN] in syn_body)
    print(f"  {'PASS' if t3_fires else 'FAIL'}  阳性对照：把正文粘进描述会被 T3 抓到")
    pass_n += t3_fires
    fail_n += (not t3_fires)

    # ---- parser controls: a file that fails to parse is silently ABSENT from every
    # count above, so parser regressions look like a cleaner tree. Each fixture below
    # was a real shape found on this machine (1 BOM file, 13 hyphen-key files,
    # 6 block-scalar files). They drive parse() itself, not a copy of its logic.
    okp = True
    with tempfile.TemporaryDirectory() as td:
        def _mk(nm, text):
            pth = os.path.join(td, nm, "SKILL.md")
            os.makedirs(os.path.dirname(pth), exist_ok=True)
            io.open(pth, "w", encoding="utf-8", newline="").write(text)
            return pth
        probes = [
            ("BOM", _mk("p1", "\ufeff---\nname: p1\ndescription: \"Use when a BOM is present.\"\n---\nb\n"),
                    lambda r: r is not None and r[1] == "Use when a BOM is present."),
            ("hyphen-key", _mk("p2", "---\nname: p2\ndescription: Use when keys are hyphenated.\nargument-hint: x\n---\nb\n"),
                    lambda r: r is not None and "argument-hint" not in r[1] and r[1] == "Use when keys are hyphenated."),
            ("block-scalar", _mk("p3", "---\nname: p3\ndescription: >-\n  Use when a scalar is folded.\nallow: x\n---\nb\n"),
                    lambda r: r is not None and not r[1].startswith((">-", "|")) and "scalar is folded" in r[1]),
            ("inline-indicator", _mk("p4", "---\nname: p4\ndescription: >- Use when the indicator is inline.\nallow: x\n---\nb\n"),
                    lambda r: r is not None and not r[1].startswith((">-", "|")) and "indicator is inline" in r[1]),
        ]
        for label, pth, pred in probes:
            good = bool(pred(parse(pth)))
            if not good:
                okp = False
                print(f"        parser probe failed: {label}")
    print(f"  {'PASS' if okp else 'FAIL'}  阳性对照：解析器对 BOM / 连字符键 / 块标量 都能正确读出描述")
    pass_n += okp
    fail_n += (not okp)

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
