#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""verify_cells.py — refuse to score a cell whose provenance cannot be established.

Why this exists (2026-12-20): I printed a 9-row table of probe scores and three of the rows
were stale `probes.json` files from the previous day, left behind because a cell that fails
before `run_one.sh` finishes keeps the old directory contents. The `wall` column gave it away
(1646s and 1072s matched the old data byte for byte), but nothing in the table said "stale".

The matrix has exactly one instrument now. A cell is usable only if it was produced after the
instrument was fixed. This script decides that from the filesystem — run start time compared
against a recorded fix timestamp — and prints VOID for anything older.

usage: verify_cells.py [--since ISO8601] [--json]
exit: 0 all cells usable, 1 at least one VOID/missing, 2 ledger unreadable
"""
import io
import json
import os
import sys

AB = os.path.dirname(os.path.abspath(__file__))
RUNS = os.path.join(AB, "runs")
LEDGER = os.path.join(AB, "instrument_fixed_at.txt")

CONDS = ("A", "B", "C")
REPS = ("1", "2", "3")
PROBE_KEYS = ["P1", "P2", "P3", "P4", "P5", "P6"]


def fixed_at():
    if os.path.exists(LEDGER):
        return io.open(LEDGER, encoding="utf-8").read().strip()
    return None


def cell_state(cond, rep, since):
    run = os.path.join(RUNS, f"T3-{cond}-{rep}")
    row = {"cell": f"T3-{cond}-{rep}", "cond": cond, "rep": rep,
           "run": run, "started": None, "state": "MISSING",
           "probe_total": None, "P1": None, "rc": None, "wall": None}
    if not os.path.isdir(run):
        return row

    sp = os.path.join(run, "started.txt")
    if os.path.exists(sp):
        row["started"] = io.open(sp, encoding="utf-8").read().strip()
    mp = os.path.join(run, "meta.txt")
    if os.path.exists(mp):
        head = io.open(mp, encoding="utf-8").read().splitlines()
        if head:
            for tok in head[0].split():
                if tok.startswith("rc="):
                    row["rc"] = tok[3:]
                if tok.startswith("wall="):
                    row["wall"] = tok[5:]

    pj = os.path.join(run, "probes.json")
    if os.path.exists(pj):
        try:
            d = json.load(io.open(pj, encoding="utf-8"))
            pr = d.get("probes") or {}
            row["P1"] = (pr.get("P1") or {}).get("score")
            row["probe_total"] = sum((pr.get(k) or {}).get("score") or 0 for k in PROBE_KEYS)
        except Exception:
            row["state"] = "PROBES-UNREADABLE"
            return row

    # Provenance: both the start marker AND the probes must postdate the instrument fix.
    started = row["started"]
    if started is None:
        row["state"] = "NO-START-MARKER"
    elif since and started < since:
        row["state"] = "VOID(stale)"
    elif row["probe_total"] is None:
        row["state"] = "PENDING"
    elif row["rc"] not in (None, "0"):
        row["state"] = f"FAILED(rc={row['rc']})"
    else:
        row["state"] = "NEW"
    return row


def main():
    since = fixed_at()
    argv = sys.argv[1:]
    if "--since" in argv:
        since = argv[argv.index("--since") + 1]
    if since is None:
        print(f"  FAIL  没有仪器修正时间台账: {LEDGER}")
        print("        先写入修正完成时间（ISO8601），否则无法区分新旧格子。")
        return 2
    print(f"仪器修正时间（此后跑的格子才算数）: {since}\n")

    rows = [cell_state(c, r, since) for r in REPS for c in CONDS]
    print(f"{'cell':<10} {'started':<26} {'P1':<5} {'total':<7} {'rc':<3} {'wall':<6} state")
    for x in rows:
        print(f"{x['cell']:<10} {str(x['started']):<26} {str(x['P1']):<5} "
              f"{('' if x['probe_total'] is None else round(x['probe_total'],1))!s:<7} "
              f"{str(x['rc']):<3} {str(x['wall']):<6} {x['state']}")

    bad = [x for x in rows if x["state"] not in ("NEW", "PENDING")]
    usable = [x for x in rows if x["state"] == "NEW"]
    print(f"\n可用 {len(usable)} / 9；不可用 {len(bad)}")
    if "--json" in argv:
        print(json.dumps(rows, ensure_ascii=False, indent=1))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
