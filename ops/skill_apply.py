#!/usr/bin/env python
"""Apply the skill classification: seal by renaming, rewrite by reordering.

Two different operations, because they carry different risk.

SEAL  renames `<name>/` to `.disabled__<name>/`. DSH's skill walker skips any
      directory whose name starts with '.', so the skill leaves the catalogue
      without any file being deleted or edited. Undoing it is a rename back.

REWRITE edits the `description:` line so the trigger sentence sits first and
      the whole thing fits the 500-character catalogue cap. Every touched file
      is copied to .tmp/skill-backup/<timestamp>/ first, and only the
      description line is changed -- never the body, never other frontmatter.

Default is --dry-run: nothing moves, nothing is written, and the plan is
printed so it can be checked before it happens.
"""
import argparse
import json
import os
import re
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CAP = 500
TRIG = re.compile(
    r'(?:use when|when the|use this|use for|trigger|触发|当用户|适用于|用于|'
    r'when asked|when you|if the user)', re.I)


def read_desc(path):
    txt = open(path, encoding='utf-8', errors='replace').read()
    m = re.match(r'^---\s*\n(.*?)\n---', txt, re.S)
    if not m:
        return txt, None, None
    fm = m.group(1)
    mm = re.search(r'^description:\s*(.+?)(?=\n[a-zA-Z_]+:|\Z)', fm, re.S | re.M)
    return txt, (mm.group(0) if mm else None), fm


def suggest(desc, cap=CAP):
    """Produce a <=cap description that still contains the trigger phrase.

    Hard rule: the result must contain a trigger match whose offset is below
    the cap, or None is returned so the caller leaves the file alone. An
    earlier version trimmed at the last period and silently cut the sentence
    holding the trigger -- 22 descriptions came out shorter but unloadable,
    which is strictly worse than leaving them long.
    """
    flat = re.sub(r'\s+', ' ', desc).strip()
    m = TRIG.search(flat)
    if not m:
        return None                      # no trigger: cannot rewrite safely

    if m.start() < cap:
        keep = flat[:cap]
        cut = keep.rfind('. ')
        out = keep[:cut + 1] if cut > 200 else keep
        # The trim must not remove the trigger sentence. If it did, keep
        # everything up to the end of the sentence the trigger sits in.
        if TRIG.search(out) and TRIG.search(out).start() < cap:
            return out
        end = flat.find('. ', m.start())
        end = len(flat) if end < 0 else end + 1
        if end <= cap:
            return flat[:end]
        return None                      # trigger sentence alone exceeds cap

    # trigger sits past the cap: pull it to the front
    end = flat.find('. ', m.start())
    trig = flat[m.start():end + 1] if end > 0 else flat[m.start():]
    room = cap - len(trig) - 2
    if room < 80:
        return None
    head = flat[:room].rstrip()
    cut = head.rfind('. ')
    if cut > 0:
        head = head[:cut + 1]
    out = f'{trig} {head}'.strip()
    t = TRIG.search(out)
    return out if (t and t.start() < cap and len(out) <= cap) else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--apply', action='store_true',
                    help='actually move/edit; default is dry-run')
    ap.add_argument('--only', default='',
                    help='comma list of actions to perform: SEAL,REWRITE')
    ap.add_argument('--limit', type=int, default=0)
    args = ap.parse_args()

    inv = os.path.join(ROOT, '.tmp', 'skill_inventory.json')
    rows = json.load(open(inv, encoding='utf-8'))
    wanted = {a.strip().upper() for a in args.only.split(',') if a.strip()}
    if wanted:
        rows = [r for r in rows if r.get('action') in wanted]

    stamp = time.strftime('%Y%m%d-%H%M%S')
    backup = os.path.join(ROOT, '.tmp', 'skill-backup', stamp)

    seals = [r for r in rows if r.get('action') == 'SEAL']
    rewrites = [r for r in rows if r.get('action') == 'REWRITE']
    if args.limit:
        rewrites = rewrites[:args.limit]

    print(f'mode      : {"APPLY" if args.apply else "DRY RUN"}')
    print(f'backup    : {backup if args.apply else "(not created)"}')
    print(f'SEAL      : {len(seals)}')
    print(f'REWRITE   : {len(rewrites)}')
    print()

    # ---- SEAL: move the directory out of the scanned tree ----------------
    # Verified by paired canary on this machine (2026-12-21):
    #   - a dot-prefixed sibling (.zz-dot-canary) STILL appeared in the
    #     catalogue, so `modelInvocable: false` and dot-prefixing both do NOT
    #     hide a skill;
    #   - moving the directory to ~/.agents/skills-disabled/ removed it.
    # So sealing = move, and undoing = move back. Nothing is deleted.
    sealed = skipped = 0
    disabled_root = os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(rows[0]['path']))), 'skills-disabled') \
        if rows else None
    for r in seals:
        d = os.path.dirname(r['path'])
        base = os.path.basename(d)
        root = os.path.dirname(d)
        dest_root = os.path.join(os.path.dirname(root), 'skills-disabled')
        dest = os.path.join(dest_root, base)
        if os.path.exists(dest):
            print(f'  SKIP (already at {dest}) {base}')
            skipped += 1
            continue
        print(f'  SEAL  {base:<40} -> skills-disabled/{base}')
        if args.apply:
            try:
                os.makedirs(dest_root, exist_ok=True)
                shutil.move(d, dest)
                sealed += 1
            except Exception as exc:
                print(f'        FAILED: {exc}')
                skipped += 1
    print(f'  sealed={sealed} skipped={skipped}')

    # ---- REWRITE: description only -------------------------------------
    print()
    rew = 0
    no_trigger = 0
    for r in rewrites:
        txt, desc_line, fm = read_desc(r['path'])
        if desc_line is None:
            no_trigger += 1
            continue
        m = re.match(r'^description:\s*(.*)$', desc_line, re.S)
        cur = m.group(1).strip().strip('"\'') if m else ''
        new = suggest(cur)
        if not new or new == cur:
            no_trigger += 1
            continue
        if len(cur) <= CAP and TRIG.search(cur) and \
                TRIG.search(cur).start() < CAP:
            continue                      # already fine
        if rew < 8:
            print(f'  REWRITE {r["name"]:<34} {len(cur)} -> {len(new)}')
        elif rew == 8:
            print('  ... (remaining rewrites not printed)')
        if args.apply:
            os.makedirs(backup, exist_ok=True)
            shutil.copy2(r['path'],
                         os.path.join(backup, r['name'] + '.SKILL.md'))
            new_line = 'description: ' + new
            # keep the following frontmatter key on its own line
            txt2 = txt.replace(desc_line, new_line, 1)
            if txt2 != txt:
                open(r['path'], 'w', encoding='utf-8').write(txt2)
        rew += 1
    print(f'  rewriteable={rew} left-alone={no_trigger}')

    print()
    if not args.apply:
        print('DRY RUN — nothing changed. Re-run with --apply to commit.')
    else:
        print(f'APPLIED. Backups in {backup}')
        print('Sealed skills take effect on the next catalogue load '
              '(restart the session).')
    return 0


if __name__ == '__main__':
    sys.exit(main())
