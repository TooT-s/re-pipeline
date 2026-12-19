#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""rebuild_conditions.py — rebuild A/B/C on BASE2, preserving each condition's TEXT exactly.

Why (R28): BASE was missing two gate modules that tmp/gate_auto_update.mjs imports, so
`run_all_gates.py --changed` always exited 1 and probe P4 was capped at 0 for EVERY condition.
Only an agent that happened to restore those files could score P4 — the probe was measuring
"did you repair my broken base", not "is your gate good".

This rebuilds the three condition branches on BASE2 (BASE + the two modules) while keeping the
treatment identical: each condition branch differs from base ONLY in its markdown set
(A=62, B=4, C=1 files), exactly as preregistration §1 specifies.

Implementation note: uses plumbing (git read-tree / update-index / write-tree / commit-tree) so
the user's working tree and index are never touched. An earlier attempt did this with
`git checkout -B` and `git rm`, which staged 433 files into the live workspace and had to be
reset — a destructive near-miss worth not repeating.

usage: python rebuild_conditions.py [--dry]
"""
import subprocess
import sys

REPO = r"C:\Users\20484\Documents\Default Project"
BASE2 = "ablation/base2"
OLD = {"A": "ablation/A", "B": "ablation/B", "C": "ablation/C"}
NEW = {"A": "ablation/A2", "B": "ablation/B2", "C": "ablation/C2"}
EXPECT_MD = {"A": 62, "B": 4, "C": 1}


def git(*a, check=True, inp=None):
    p = subprocess.run(["git", "-C", REPO, *a], capture_output=True, text=True,
                       encoding="utf-8", errors="replace", input=inp)
    if check and p.returncode != 0:
        raise SystemExit(f"git {' '.join(a)} failed:\n{p.stderr[:500]}")
    return p.stdout


def md_of(rev):
    return [l for l in git("ls-tree", "-r", "--name-only", rev).splitlines() if l.endswith(".md")]


def build(cond, dry=False):
    base2 = git("rev-parse", BASE2).strip()
    old = git("rev-parse", OLD[cond]).strip()
    want_md = set(md_of(old))
    have_md = set(md_of(base2))

    # start from BASE2's tree, then apply only markdown deletions/additions
    env_idx = {"GIT_INDEX_FILE": None}  # use a temp index via -c? simpler: use read-tree into own index
    tmp_idx = rf"{REPO}\.git\idx-{cond}2"
    import os
    if os.path.exists(tmp_idx):
        os.remove(tmp_idx)
    run_env = dict(os.environ, GIT_INDEX_FILE=tmp_idx)

    def g2(*a, inp=None):
        p = subprocess.run(["git", "-C", REPO, *a], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", input=inp, env=run_env)
        if p.returncode != 0:
            raise SystemExit(f"git {' '.join(a)} failed:\n{p.stderr[:500]}")
        return p.stdout

    g2("read-tree", base2)
    for f in have_md - want_md:
        g2("update-index", "--force-remove", f)
    for f in want_md - have_md:
        blob = git("rev-parse", f"{old}:{f}").strip()
        g2("update-index", "--add", "--cacheinfo", f"100644,{blob},{f}")
    tree = g2("write-tree").strip()
    n_md = len([l for l in g2("ls-tree", "-r", "--name-only", "HEAD").splitlines() if l.endswith(".md")]) if False else None
    msg = (f"{cond}2: BASE2 + {len(want_md)} markdown (treatment identical to {OLD[cond]}, "
           f"base repaired per R28)")
    commit = git("commit-tree", tree, "-p", base2, "-m", msg).strip()
    if os.path.exists(tmp_idx):
        os.remove(tmp_idx)
    return commit, len(want_md)


def main():
    dry = "--dry" in sys.argv
    for cond in "ABC":
        commit, n_md = build(cond, dry)
        ok = (n_md == EXPECT_MD[cond])
        print(f"{cond}2 -> {commit[:10]}  markdown={n_md} (expect {EXPECT_MD[cond]}) "
              f"{'OK' if ok else 'MISMATCH'}")
        if not dry:
            git("branch", "-f", NEW[cond], commit)
    print("done" + (" (dry run, no branches moved)" if dry else ""))


if __name__ == "__main__":
    main()
