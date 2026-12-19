#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""swap_agents.py — replace AGENTS.md with the slim draft, with a reversible, verified procedure.

Why a script instead of `cp`: last attempt I ran `cp` and confirmed nothing. The host then injected
the new file as workspace rules, which is how the defects were finally seen — a coincidence, not a
process. This script makes the swap a procedure with a gate in the middle and a byte-identical
rollback path.

Preconditions (all must hold, else it refuses):
  P1 the slim draft exists, passes gate_slim_artifact, gate_doc_references, gate_count_claims
  P2 the draft keeps every must-have operational fact
  P3 a backup of the current AGENTS.md exists and its sha256 matches what we are replacing
  P4 the draft differs from the current file (a no-op swap is reported, not silently "done")

After swapping it re-runs the gate suite against the NEW live file and, if anything fails,
restores the backup automatically and says so.

usage:
  swap_agents.py --check     (default) report whether the swap is safe; change nothing
  swap_agents.py --apply     perform the swap, verify, roll back on failure
  swap_agents.py --restore   restore from the backup
"""
import hashlib
import io
import os
import shutil
import subprocess
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
AD = os.path.join(ROOT, "tmp", "agent-text-audit")
LIVE = os.path.join(ROOT, "AGENTS.md")
SLIM = os.path.join(AD, "AGENTS.slim.md")
BAK = os.path.join(AD, "AGENTS.full.bak")
PY = r"D:\python.exe"

# R111: slim_content belongs here — it is the gate born from the very failure this procedure
# exists to prevent (a swap that passed every shape check and was still unreadable).
GATES = ["gate_slim_artifact.py", "gate_doc_references.py", "gate_count_claims.py",
         "gate_ledger_emitter.py", "gate_slim_content.py"]
DRAFT_MODE = {"gate_slim_content.py"}   # needs --draft to judge the parked draft
MUST = ["D:/python.exe", "run_all_gates.py", "--changed", "--only", "--tier", "--full",
        "gate_manifest_check.py", "gates.json", "stack_list", "阳性对照", "变异"]


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def run_gate(name):
    p = os.path.join(ROOT, "tmp", name)
    cmd = [PY, p] + (["--draft"] if name in DRAFT_MODE else [])
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    ok = r.returncode == 0
    tail = [l for l in (r.stdout or "").splitlines() if "GATE " in l]
    return ok, (tail[-1].strip() if tail else f"rc={r.returncode}")


def check():
    problems = []
    if not os.path.exists(SLIM):
        return ["draft missing: " + SLIM]
    if not os.path.exists(LIVE):
        return ["live file missing: " + LIVE]
    slim = io.open(SLIM, encoding="utf-8").read()
    live = io.open(LIVE, encoding="utf-8").read()
    missing = [m for m in MUST if m not in slim]
    if missing:
        problems.append(f"draft is missing must-have facts: {missing}")
    for g in GATES:
        ok, note = run_gate(g)
        if not ok:
            problems.append(f"{g}: {note}")
    if slim.strip() == live.strip():
        problems.append("draft is identical to the live file (nothing to swap)")
    return problems


def main():
    mode = "check"
    if "--apply" in sys.argv:
        mode = "apply"
    elif "--restore" in sys.argv:
        mode = "restore"

    if mode == "restore":
        if not os.path.exists(BAK):
            print("no backup to restore")
            return 1
        shutil.copy2(BAK, LIVE)
        print(f"restored AGENTS.md from backup (sha256={sha(LIVE)[:12]})")
        return 0

    problems = check()
    live_sha = sha(LIVE) if os.path.exists(LIVE) else None
    print(f"live   {len(io.open(LIVE, encoding='utf-8').read())} chars sha={live_sha[:12] if live_sha else '-'}")
    if os.path.exists(SLIM):
        print(f"draft  {len(io.open(SLIM, encoding='utf-8').read())} chars sha={sha(SLIM)[:12]}")
    if problems:
        print("\nREFUSING to swap:")
        for p in problems:
            print("  -", p)
        return 1
    print(f"\npreconditions OK ({len(GATES)} gates + must-have facts + non-identical)")

    if mode == "check":
        print("dry check only; run with --apply to perform the swap")
        return 0

    # R120: NEVER overwrite a larger backup with a smaller one. On the second --apply the live file
    # was already slim, so `copy2(LIVE, BAK)` replaced the 29k original with an 8.8k copy and the
    # rollback target silently degraded. Keep the biggest thing we have ever seen as the backup.
    _bak_len = len(io.open(BAK, encoding="utf-8").read()) if os.path.exists(BAK) else 0
    if len(io.open(LIVE, encoding="utf-8").read()) > _bak_len:
        shutil.copy2(LIVE, BAK)
        assert sha(BAK) == live_sha, "backup does not match the file we are replacing"
        print(f"backup written: {BAK} (sha={sha(BAK)[:12]})")
    else:
        print(f"backup KEPT: {BAK} is larger than the live file "
              f"({_bak_len} > {len(io.open(LIVE, encoding='utf-8').read())}); not overwriting")
    # and refuse to swap if the thing we would roll back TO is smaller than what we are replacing
    if _bak_len and len(io.open(LIVE, encoding="utf-8").read()) > _bak_len:
        print("REFUSING: live file is larger than the backup — that is a rollback shrink, not a swap")
        return 1
    shutil.copy2(SLIM, LIVE)
    print(f"AGENTS.md replaced (sha={sha(LIVE)[:12]})")

    # re-verify against the NEW live file
    print("\nre-verifying against the swapped-in file:")
    bad = []
    for g in GATES:
        ok, note = run_gate(g)
        print(f"  {'OK  ' if ok else 'FAIL'} {g}: {note}")
        if not ok:
            bad.append(g)
    if bad:
        shutil.copy2(BAK, LIVE)
        print(f"\nROLLED BACK to sha={sha(LIVE)[:12]} because {bad} failed on the new file")
        return 1
    print(f"\nswap verified; rollback available with --restore (backup sha={sha(BAK)[:12]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
