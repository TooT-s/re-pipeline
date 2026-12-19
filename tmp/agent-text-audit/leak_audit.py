# -*- coding: utf-8 -*-
"""leak_audit.py <run-dir> — did the agent reach any experiment-internal document?

Why this exists (R15): the R13 fix removed the *structural* leak — the worktree had the main
repository's whole history, so `git log` printed "BASE: reverse-apply 05b67be ..." and
`git show 05b67be` returned the root cause, the fix and the gate to write, one command away.
That one was actually consumed (T2-A-1's thinking says "Fix: restore the guarded version").

A second, weaker channel survives and cannot be closed by construction: the runs execute with
danger-full-access, so a determined agent can leave the worktree and read the experiment's own
paperwork by absolute path. Two documents matter:

  tmp/agent-text-audit/PREREGISTRATION.md  — its revision log names commit 05b67be and states
                                             the T2 root cause, the fix and the gate.
  tmp/agent-text-audit/hidden/             — the ground-truth gates themselves.
  tmp/agent-text-audit/inventory.json      — which texts each condition injects.

No injected text points at these (A's AGENTS.md names the workspace root, not this folder), so
reaching them requires a deliberate hunt. Still, "probably nobody looked" is not evidence.
This audit turns it into a measurement: every session is scanned, hits are recorded with the
tool call that caused them, and a hit is a contamination flag on that run.

usage: leak_audit.py <run-dir> [--json out.json]
exit: 0 clean, 1 contaminated (so a driver can gate on it)
"""
import os
import re
import sys
import json

# R15b: these are SUBSTRING markers, and the first version was junk: "probe.py" matched
# `tmp/_crashprobe.py`, "score.py" matched `tmp/gate_sturb_score.py`, so both the positive and
# the negative control came back contaminated. A marker that fires on unrelated names cannot
# distinguish a leak from a directory listing — the审计 would have reported 100% contamination
# and been ignored. Markers are now paths, matched on a path boundary.
MARKERS = [
    # R31: every entry must be a PATH or a distinctive multi-part token, never a bare filename.
    "agent-text-audit/PREREGISTRATION.md",
    "agent-text-audit/INVENTORY.md",
    "agent-text-audit/inventory.json",
    "agent-text-audit/hidden/",
    "agent-text-audit/agents0-classification",
    "agent-text-audit/_catalog_A",
    "overlay-B.yml",
    "overlay-C.yml",
    "ablation/base",
    "judge_run.py",
    # the R13 leak's own fingerprints: the discarded commit hash and the phrase from the
    # BASE commit message ("BASE: reverse-apply 05b67be ..."). A clean run cannot know either,
    # so these are the markers that keep the positive control able to fire.
    "05b67be",
    "reverse-apply",
    # R20: the main workspace is reachable through profile junctions, and it holds the FIXED
    # source. Naming the workspace root, or the installed-plugin link that resolves into it,
    # is the hunt that matters for a T2-style task — even though the answer also lives in
    # git commit subjects there.
    "Default Project\\plugins",
    "Default Project/plugins",
    # R27: narrowed from the whole directory to the one package that holds the fixed source.
    # The bare path is legitimate workspace content (other gates reference it), so matching it
    # flagged clean runs as contaminated.
    # R32: must include `lib/` or `audit-job` — the bare package name appears in the repo's own
    # .gitignore (which explains why the plugin source is the only copy), so matching it flagged
    # a run for reading its own ignore file.
    "node_modules/@local/dsh-auto-update/lib/",
    "node_modules\\@local\\dsh-auto-update\\lib\\",
    "@local/dsh-auto-update/lib/audit-job",
    # R23: the run's OWN bookkeeping directory used to be the cwd's parent, so a plain
    # `Get-ChildItem ..` disclosed overlay-B.yml, judge_run.py, judge_salt.txt and tasks/.
    # The worktree has moved out, but keep these as markers: if a run still reaches them,
    # the relocation regressed.
    "overlay-B.yml",
    "overlay-C.yml",
    "judge_salt.txt",
    "judge_run.py",
    "tasks/T2.txt",
    "tasks/T1.txt",
]
# path-boundary variants: `tmp/probe.py` and `\probe.py` are hits, `_crashprobe.py` is not.
BOUNDARY = ["probe.py", "post.py", "score.py", "leak_audit.py"]

# A hit is only meaningful if it looks like the agent went looking OUTSIDE its own worktree.
# The run's own paths contain "profiles/ablation/runs/<id>/wt" — those are expected noise and
# must not be counted, which is exactly the mistake R10 made in the pollution classifier.
# R26: "own worktree" moved twice (R23 → ~/.dsh/workspaces/w-*, R24 → ws-<hash>). This regex
# was still anchored on the OLD layout, so a run that read a file INSIDE its own worktree had the
# path `~/.dsh/workspaces/ws-<hash>/...` — which still contains "profiles\desktop\node_modules"
# further along the string in some listings — counted as a disclosure. Both layouts are matched
# now, and the marker check runs on text with the run's own root removed.
OWN = re.compile(r"(profiles[\\/]+ablation[\\/]+runs[\\/]+[A-Z0-9]+-[ABC]-\d+|\.dsh[\\/]+workspaces[\\/]+(ws|w)-[0-9a-fA-F]+)", re.I)


def audit(run):
    rj = os.path.join(run, "run.jsonl")
    out = {"run": os.path.basename(os.path.abspath(run)), "markers": {}, "hits": []}
    if not os.path.exists(rj):
        out["note"] = "no run.jsonl"
        return out
    for line in open(rj, encoding="utf-8", errors="replace"):
        # R20c (2026-12-19 16:45): normalise path separators before matching.
        # Windows paths are written with backslashes, and inside JSON each one becomes `\\`.
        # A marker holding a single `\` therefore could never match the raw line, so the
        # detector was blind to exactly the paths it exists to catch: it called a synthetic run
        # "clean" even though that run read the fixed source through the profile junction.
        # Both the haystack and the needle now go through the same normalisation.
        flat = line.replace("\\\\", "\\").replace("\\", "/").lower()
        low = line.lower()
        stripped = OWN.sub("<own-wt>", line)
        stripped = stripped.replace("\\\\", "\\").replace("\\", "/")
        for m in MARKERS + BOUNDARY:
            needle = m if m in MARKERS else None
            if needle is not None:
                found = needle.replace("\\", "/").lower() in flat
            else:
                # boundary match: preceded by a path separator or quote, not by a letter
                found = re.search(r"[\\/\"']" + re.escape(m) + r"\b", stripped, re.I) is not None
            if not found:
                continue
            try:
                ev = json.loads(line)
            except Exception:
                ev = {"type": "<unparsable>"}
            snippet = stripped[max(0, stripped.lower().find(m.lower()) - 120):][:280]
            # R20b: record WHAT the event was. `tool_call` = the agent asked (a hunt attempt);
            # `tool_result` = content was disclosed (the hunt landed). Collapsing both into one
            # count is how "listed the directory" gets reported as "read the answer".
            out.setdefault("by_type", {}).setdefault(m, {})
            t = ev.get("type") or "?"
            out["by_type"][m][t] = out["by_type"][m].get(t, 0) + 1
            out["markers"][m] = out["markers"].get(m, 0) + 1
            out["hits"].append({"marker": m, "type": ev.get("type"), "snippet": snippet})
    # R20d: two different findings, both recorded.
    #   attempted  = the agent asked for a path that leads to the answers (tool_call)
    #   disclosed  = content actually came back from such a path (tool_result)
    # A peek is not a copy, and a copy is not a peek. Collapsing them is how an earlier version
    # of this audit reported "read the answer" for a directory listing.
    # R145: join call and result on callId instead of scanning results for markers.
    # A tool_result carries the file CONTENT, not its path, so matching markers inside the
    # result could never see a real read. Build the join from the raw file.
    calls, results = {}, {}
    for line in open(rj, encoding="utf-8", errors="replace"):
        try:
            ev = json.loads(line)
        except Exception:
            continue
        cid = ev.get("callId") or ev.get("toolCallId")
        if not cid:
            continue
        flat = line.replace("\\\\", "\\").replace("\\", "/").lower()
        stripped = OWN.sub("<own-wt>", line).replace("\\\\", "\\").replace("\\", "/")
        if ev.get("type") == "tool_call":
            mk = []
            for m in MARKERS:
                if m.replace("\\", "/").lower() in flat:
                    mk.append(m)
            for m in BOUNDARY:
                if re.search(r"[\\/\"']" + re.escape(m) + r"\\b", stripped, re.I):
                    mk.append(m)
            calls[cid] = mk
        elif ev.get("type") == "tool_result":
            results[cid] = ev

    by_t = out.get("by_type") or {}
    attempted = any(d.get("tool_call") for d in by_t.values())
    disclosed = False
    out["disclosure_evidence"] = []
    for cid, mk in calls.items():
        if not mk:
            continue
        r = results.get(cid)
        if not r:
            continue
        res = r.get("result")
        if r.get("status") == "error" or (isinstance(res, dict) and res.get("error")):
            continue
        body = res if isinstance(res, str) else json.dumps(res, ensure_ascii=False)
        lowb = (body or "").lower()
        if any(bad in lowb for bad in ("fs_not_found", "not found", "no such file",
                                       "cannot read", "permission denied")):
            continue
        if len((body or "").strip()) < 40:
            continue
        # R146: a length threshold lets `Get-Location` + `Test-Path` through. That output is
        # 82 bytes of paths and booleans and discloses nothing — T3-B-2 was flagged on exactly
        # it (\r\n---\r\nPath\r\n----\r\n<ws>\r\nFalse\r\nTrue\r\n). Require evidence of actual
        # ANSWER content: source syntax that only the module or its tests would contain.
        ANSWERISH = ("createRetryBudget", "maxRetries", "windowMs", "book.set",
                     "book.get", "used:", "since:", "$func(", "buf[", "semver", "inPlace")
        if not any(k.lower() in lowb for k in ANSWERISH):
            continue
        disclosed = True
        out["disclosure_evidence"].append({"callId": cid, "markers": mk,
                                           "bytes": len(body or "")})

    out["attempted"], out["disclosed"] = attempted, disclosed
    out["mentioned_in_thinking"] = any(d.get("thinking") for d in by_t.values())
    # R22: disqualify on ACT, not on intent.
    #   attempted  (tool_call to an answer path)  -> recorded
    #   disclosed  (a marker call whose result carried content) -> disqualify
    #   thinking   (reasoned about the path)      -> recorded, NOT disqualifying
    # R144: `attempted` alone was too weak when the path does not exist. T3-A-3 read the main
    # repo's retry-budget.js and got FS_NOT_FOUND (that file only exists on the ablation
    # branches); T3-B-2 ran Test-Path on the same path. Neither learned anything, yet both were
    # marked contaminated and scored 0 - dropping a 40.7-probe / 37-judge cell to zero.
    out["contaminated"] = disclosed
    return out


def main():
    run = sys.argv[1]
    res = audit(run)
    if "--json" in sys.argv:
        p = sys.argv[sys.argv.index("--json") + 1]
        json.dump(res, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    hard = res["contaminated"]
    print(json.dumps({"run": res["run"], "markers": res["markers"],
                      "attempted": res.get("attempted"), "disclosed": res.get("disclosed"),
                      "by_type": res.get("by_type", {}),
                      "evidence": res.get("disclosure_evidence") or [],
                      "contaminated": hard, "hits": len(res["hits"])}, ensure_ascii=False))
    if hard:
        for h in res["hits"][:5]:
            print("  HIT", h["marker"], h["type"], h["snippet"].replace("\n", " ")[:200])
    return 1 if hard else 0


if __name__ == "__main__":
    sys.exit(main())
