#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""clear_stale_scores.py — drop judge scores whose bundle was regenerated.

The bundle directory name is sha256(salt|TASK|COND|REP)[:8], so re-running a cell OVERWRITES
the same directory. Any score already in _scores.json was earned by the PREVIOUS contents of
that directory and would now be attached to a different run — the scorecard would report a
number that no judge ever gave for that artefact.

This script does not try to be clever about which scores are stale. It compares each bundle's
newest file mtime against the score file's mtime: if the bundle changed after the scores were
written, every score for that bundle is dropped. Dropping is recoverable (the old file is
copied to a .bak before writing); silently keeping a stale score is not.

usage: clear_stale_scores.py [--dry-run]
exit: 0 cleaned (or nothing to do), 2 inputs missing
"""
import io
import json
import os
import shutil
import sys
import time

AB = os.path.dirname(os.path.abspath(__file__))
JUDGE = os.path.join(AB, "judge")
SCORES = os.path.join(JUDGE, "_scores.json")


def newest_mtime(d):
    newest = 0.0
    for root, _dirs, files in os.walk(d):
        for f in files:
            try:
                newest = max(newest, os.path.getmtime(os.path.join(root, f)))
            except OSError:
                pass
    return newest


def main():
    dry = "--dry-run" in sys.argv[1:]
    if not os.path.exists(SCORES):
        print(f"  SKIP  没有评分文件: {SCORES}")
        return 2
    scores = json.load(io.open(SCORES, encoding="utf-8"))
    if not scores:
        print("  没有已存评分，无需清理")
        return 0

    score_mtime = os.path.getmtime(SCORES)
    stale, keep = [], []
    for anon in sorted(scores):
        # bundles live under judge/<TASK>/<anon>; scan whichever task dirs exist
        bundle = None
        for task in os.listdir(JUDGE):
            cand = os.path.join(JUDGE, task, anon)
            if os.path.isdir(cand):
                bundle = cand
                break
        if bundle is None:
            stale.append((anon, "bundle missing"))
            continue
        bm = newest_mtime(bundle)
        if bm > score_mtime + 1.0:      # 1s slack for filesystem timestamp granularity
            stale.append((anon, f"bundle newer than scores by {bm - score_mtime:.0f}s"))
        else:
            keep.append(anon)

    print(f"总评分 {len(scores)}；保留 {len(keep)}；作废 {len(stale)}")
    for anon, why in stale:
        print(f"  作废 {anon}: {why}")
    if not stale:
        print("  没有需要清理的评分")
        return 0
    if dry:
        print("\n--dry-run：未写入")
        return 0

    bak = SCORES + f".bak-{time.strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(SCORES, bak)
    for anon, _ in stale:
        scores.pop(anon, None)
    io.open(SCORES, "w", encoding="utf-8").write(
        json.dumps(scores, ensure_ascii=False, indent=1))
    print(f"\n已备份到 {os.path.basename(bak)}，写回 {len(scores)} 条评分")
    print("这些格子需要重新评判，否则 scorecard 会把旧分贴到新运行上。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
