#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_workflow_discipline.py — enforce the three workflow rules AGENTS.md §0.4/§0.7 states.

Why this exists (R33): the classification pass found three `enforce` claims whose mechanism
field said `proposed:` — i.e. the text asserted "this is already handled by a machine" when no
machine handled it. That is the worst of the three classes: a rule that is neither a real
constraint nor honestly labelled advice. AGENTS.md is the thing being slimmed precisely because
un-enforced prose drifts; leaving these three as prose would have reproduced the defect.

These are the *cheapest true* checks, not a CI system:

  W1 (0.4-12) commits sit on a branch or master, never on a detached HEAD
      — "开分支 → 单独改 → gate 通过 → 合并" presupposes there IS a branch.
  W2 (0.7-9)  the default gate tier passes before a commit is considered done.
      — runs tmp/run_all_gates.py default tier and requires exit 0.
  W3 (0.7-11) --full is reserved for release/manifest changes.
      — flags a repo where --full was run without a manifest/runner change in the same commit.

W2 is the expensive one, so `--fast` (default) checks only that the runner EXISTS and its
default tier is invocable, while `--strict` actually runs it. The hook uses --fast; a release
checklist uses --strict. Being explicit about that split is the point: a check that silently
costs 2 minutes on every commit gets disabled within a week.
"""
import json
import os
import re
import subprocess
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
PY = r"D:\python.exe"

pass_n = 0
fail_n = 0
skip_n = 0


def ok(name, cond, detail=""):
    global pass_n, fail_n
    if cond:
        pass_n += 1
        print(f"  PASS  {name}")
    else:
        fail_n += 1
        print(f"  FAIL  {name}" + (f"  [{detail}]" if detail else ""))


def skip(name, why):
    global skip_n
    skip_n += 1
    print(f"  SKIP  {name}  [{why}]")


def git(*a):
    p = subprocess.run(["git", "-C", ROOT, *a], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    return p.returncode, p.stdout.strip()


def main():
    strict = "--strict" in sys.argv

    # ---- W1: not on a detached HEAD (a commit there belongs to no branch) ------------
    rc, head = git("symbolic-ref", "--quiet", "--short", "HEAD")
    ok("W1 HEAD 指向一个分支（不是 detached）", rc == 0 and bool(head),
       f"rc={rc} head={head!r}")

    # ---- W2: the default gate tier is runnable (and, with --strict, green) -----------
    runner = os.path.join(ROOT, "tmp", "run_all_gates.py")
    ledger = os.path.join(ROOT, "tmp", "gates.json")
    ok("W2 门禁 runner 存在", os.path.exists(runner), runner)
    ok("W2 门禁台账存在", os.path.exists(ledger), ledger)
    if os.path.exists(ledger):
        # R48: this assertion hard-coded "count <= 72", and when the ceiling legitimately became
        # cost-based (R47: default tier <= 180 s, full <= 240 min, 90 as a backstop) this check
        # kept failing on a constraint that no longer existed. A duplicated constant is a second
        # source of truth; read the number from where it is declared instead of restating it.
        try:
            g = json.load(open(ledger, encoding="utf-8"))
            c = g.get("count")
            gates = g.get("gates") or {}
            fast = sum((v.get("cost") or 0) for v in gates.values() if v.get("tier") == "fast")
            ok("W2a 默认档总耗时 <= 180s", fast <= 180.0, f"{fast:.1f}s")
            ok("W2b 条数 <= 90（兜底）", isinstance(c, int) and c <= 90, f"count={c}")
        except Exception as e:
            ok("W2 台账可解析", False, str(e)[:80])
    if strict:
        p = subprocess.run([PY, runner], cwd=ROOT, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        m = re.search(r"本轮 GREEN (\d+) 条，未执行 (\d+) 条", p.stdout or "")
        ok("W2 --strict: 默认档全绿", p.returncode == 0 and bool(m),
           f"rc={p.returncode} summary={m.groups() if m else None}")
    else:
        # prove it is invocable and prints its plan, without paying the 2 minutes
        p = subprocess.run([PY, runner, "--list"], cwd=ROOT, capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        ok("W2 --fast: 默认档可列举（未实跑）", p.returncode == 0, f"rc={p.returncode}")

    # ---- W3: --full must not be routine -------------------------------------------
    # A --full run is legitimate when the same commit touches the runner or the manifest.
    rc, changed = git("diff", "--name-only", "HEAD~1", "HEAD")
    touches_infra = bool(re.search(r"tmp/(run_all_gates|build_gate_manifest|gates)\.(py|json)", changed))
    rc2, subj = git("log", "-1", "--pretty=%s")
    ran_full = "--full" in subj
    ok("W3 --full 只在改到 runner/manifest 时出现",
       (not ran_full) or touches_infra,
       f"subject={subj[:60]!r} touches_infra={touches_infra}")

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip={skip_n}")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
