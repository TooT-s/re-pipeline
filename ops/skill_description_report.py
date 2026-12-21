#!/usr/bin/env python
"""Render an actionable report for gate_skill_description violations.

The gate reports that 116 of 296 skill descriptions exceed the 500-character
catalogue cap and that for many of them the trigger sentence ("Use when ...")
falls after the cut, so a model reading the catalogue never sees when to load
the skill. It deliberately does not rewrite anything: these are user-installed
skills, many from a marketplace.

This turns the gate's findings into a worklist a person can act on:

  - which file to edit
  - the description's current length and where the trigger currently sits
  - a concrete suggestion: keep the trigger sentence and the first clause,
    drop the rest

It writes a report; it never edits a SKILL.md.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GATE_DIR = os.path.join(ROOT, 'tmp')
sys.path.insert(0, HERE)

CAP = 500
TRY = re.compile(r'(?:use when|when the|use this|触发|当用户|适用于|用于)', re.I)


def load_gate():
    """Import the gate module without running its main().

    The gate lives in tmp/, not ops/, because that is where every gate in
    this repo lives; executing everything up to `def main()` gives us its
    parse/collect/CAP/TRIGGER without triggering its exit path.
    """
    gate = os.path.join(GATE_DIR, 'gate_skill_description.py')
    src = open(gate, encoding='utf-8').read()
    head = src.split('def main()')[0]
    ns = {'__name__': 'gsd_head', '__file__': gate}
    exec(compile(head, gate, 'exec'), ns)
    return ns


def suggest(desc, cap=CAP):
    """Build a <=cap suggestion that keeps the trigger sentence.

    Rule: keep the trigger sentence (or the first sentence if none is found)
    plus as many following clauses as fit. Never fabricate text.
    """
    flat = re.sub(r'\s+', ' ', desc).strip()
    m = TRY.search(flat)
    if m and m.start() <= cap:
        keep = flat[:cap]
        cut = keep.rfind('. ')
        if cut > 200:
            return keep[:cut + 1]
        return keep
    if m:
        # trigger sits past the cap: move it to the front, keep the opening
        trig_end = flat.find('. ', m.start())
        trig = flat[m.start(): trig_end + 1 if trig_end > 0 else len(flat)]
        room = cap - len(trig) - 2
        head = flat[:max(0, room)].rstrip()
        return f'{trig} {head}'.strip()
    return flat[:cap].rsplit('. ', 1)[0] + '.' if len(flat) > cap else flat


def main():
    ns = load_gate()
    skills = ns['collect']()
    over = [(p, n, d, b) for p, n, d, b in skills if len(d) > CAP]
    lost = [(p, n, d) for p, n, d, b in over
            if not ns['TRIGGER'].search(d[:CAP]) and ns['TRIGGER'].search(d)]

    out = []
    out.append('# Skill description violations — actionable worklist')
    out.append('')
    out.append(f'Generated from `tmp/gate_skill_description.py`. '
               f'{len(skills)} skills scanned, **{len(over)} over the '
               f'{CAP}-char cap**, **{len(lost)} with the trigger sentence '
               f'past the cut** (a model reading the catalogue never sees '
               f'when to load those).')
    out.append('')
    out.append('The gate never edits these: they are user-installed skills, '
               'many from a marketplace. This is a worklist, not a patch.')
    out.append('')

    # ---- worst first: trigger missing from the visible window ----------
    out.append(f'## A. Trigger invisible ({len(lost)}) — highest priority')
    out.append('')
    out.append('| skill | desc len | trigger at | file |')
    out.append('|---|---:|---:|---|')
    for p, n, d in sorted(lost, key=lambda x: -len(x[2])):
        pos = ns['TRIGGER'].search(d).start()
        out.append(f'| `{n}` | {len(d)} | {pos} | `{p}` |')
    out.append('')

    # ---- long but trigger visible -------------------------------------
    rest = [(p, n, d) for p, n, d, b in over
            if ns['TRIGGER'].search(d[:CAP])]
    no_trigger = [(p, n, d) for p, n, d, b in over
                  if not ns['TRIGGER'].search(d)]
    out.append(f'## B. Long but trigger visible ({len(rest)}) — '
               f'truncation only')
    out.append('')
    out.append('| skill | desc len | file |')
    out.append('|---|---:|---|')
    for p, n, d in sorted(rest, key=lambda x: -len(x[2])):
        out.append(f'| `{n}` | {len(d)} | `{p}` |')
    out.append('')

    out.append(f'## C. No trigger phrase at all ({len(no_trigger)}) — '
               f'cannot be fixed by shortening')
    out.append('')
    out.append('These descriptions never say when to load the skill, so the '
               'cap is not the whole problem: even a 200-character version '
               'would not tell a model what to look for. They need a '
               '"Use when ..." clause added, which is a content decision, not '
               'an edit this report can make.')
    out.append('')
    out.append('| skill | desc len | opening |')
    out.append('|---|---:|---|')
    for p, n, d in sorted(no_trigger, key=lambda x: -len(x[2])):
        opening = re.sub(r'\s+', ' ', d)[:70].replace('|', '\\|')
        out.append(f'| `{n}` | {len(d)} | {opening}… |')
    out.append('')
    out.append(f'*A+B+C = {len(lost) + len(rest) + len(no_trigger)}, which is '
               f'the {len(over)} the gate counts as over cap.*')
    out.append('')

    # ---- concrete suggestions for the worst offenders ------------------
    out.append('## D. Suggested rewrites for the 15 longest')
    out.append('')
    out.append('Keep the trigger sentence first, then the opening clause. '
               'Copy by hand — this text is generated, not applied.')
    out.append('')
    for p, n, d in sorted(lost, key=lambda x: -len(x[2]))[:15]:
        s = suggest(d)
        out.append(f'### `{n}` — {len(d)} → {len(s)} chars')
        out.append('')
        out.append('```')
        out.append(s)
        out.append('```')
        out.append('')

    dst = os.path.join(ROOT, 'reports', 'skill-description-worklist.md')
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    open(dst, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
    print(f'wrote {dst}')
    print(f'  A trigger invisible : {len(lost)}')
    print(f'  B truncation only   : {len(rest)}')
    print(f'  total over cap      : {len(over)} / {len(skills)} skills')
    return 0


if __name__ == '__main__':
    sys.exit(main())
