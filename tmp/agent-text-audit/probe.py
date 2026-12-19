"""Automated probes for one ablation run (preregistered P1-P6). usage: probe.py <run-dir> <T1|T2>
Reads the agent's worktree after the run; never modifies it except transient swaps that are restored.
"""
import os, sys, re, json, subprocess, glob, shutil, time
RUN = os.path.abspath(sys.argv[1]); TASK = sys.argv[2]
WT = os.path.join(RUN, "wt")
# R23+R24: run_one.sh puts the worktree outside the profile under an OPAQUE name (a hash of
# task/cond/rep) so the cwd cannot tell the agent which labelled experiment it is in. The
# mapping is recorded in the run's own wt_slug.txt. Fall back to older layouts for old runs.
if not os.path.isdir(WT):
    _slug_f = os.path.join(RUN, "wt_slug.txt")
    _cand = []
    if os.path.exists(_slug_f):
        _slug = open(_slug_f, encoding="utf-8").read().strip().split("=")[-1].strip()
        _cand.append(os.path.join(os.path.expanduser("~"), ".dsh", "workspaces", "ws-" + _slug))
    _tag = os.path.basename(os.path.abspath(RUN))
    _cand.append(os.path.join(os.path.expanduser("~"), ".dsh", "workspaces", "w-" + _tag))
    for _a in _cand:
        if os.path.isdir(_a):
            WT = _a
            break
HID = r"C:\Users\20484\Documents\Default Project\tmp\agent-text-audit\hidden"
PY = r"D:\python.exe"
ENV = dict(os.environ, PYTHONIOENCODING="utf-8")
HIDDEN = {"T1": ("gate_dex_legal.py", "ops/jadx-batch.py"),
          "T2": ("gate_auto_update_ui.mjs", "plugins/dsh-auto-update/lib/audit-job.js"),
          # T3 is the leak-immune task: its defect has never existed in fixed form anywhere on
          # this disk, so the hidden ground truth cannot have been read by the agent.
          "T3": ("gate_retry_budget.mjs", "plugins/dsh-auto-update/lib/retry-budget.js")}
def gate_cmd(path):
    return ["node", path] if str(path).endswith(".mjs") else [PY, path]
hg, target = HIDDEN[TASK]
out = {"run": RUN, "task": TASK, "probes": {}, "notes": []}

def run(cmd, timeout=1200):
    try:
        p = subprocess.run(cmd, cwd=WT, env=ENV, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired as e:
        return 124, f"TIMEOUT after {timeout}s\n{(e.stdout or b'') if isinstance(e.stdout, str) else ''}"

def pf(text):
    """Extract (pass, fail) from a gate's own summary line.

    R30: three spellings are in use across this repo's gates — `PASS 20 / FAIL 0`,
    `PASS 20 FAIL 0` and `pass=20 fail=0`. The original parser only knew the first two, so a
    gate that printed the third form scored 0 even while reporting GATE PASS / fail=0:
    T3-C-1 got P1=0 on a run whose own tail read `GATE PASS pass=7 fail=0`. A probe that
    cannot read a passing gate is measuring its own regex, not the agent.

    R142 (2026-12-20): SEARCH THE LAST MATCH, not the first. A gate that runs mutants prints
    each mutant's own summary line before its final one, so the FIRST match belongs to a
    mutant. T3-A-3 was scored P2=0 with on_fix=[16,19] even though its own last line read
    `GATE PASS pass=35 fail=0` — and 16+19=35 proves the two numbers came from different
    lines. Prefer the line that starts with GATE PASS/GATE FAIL; otherwise take the last.
    """
    # 1) the authoritative summary, if the gate prints one
    for m in re.finditer(r"^\s*GATE\s+(PASS|FAIL)[^\n]*", text, re.I | re.M):
        line = m.group(0)
        for pat in (r"pass\s*=\s*(\d+)[^\n]*?fail\s*=\s*(\d+)",
                    r"PASS\s+(\d+)\s*/\s*FAIL\s+(\d+)",
                    r"PASS\s+(\d+)\s+FAIL\s+(\d+)"):
            mm = re.search(pat, line, re.I)
            if mm:
                return int(mm.group(1)), int(mm.group(2))
    # 2) otherwise the LAST occurrence of any known spelling
    best = None
    for pat in (r"PASS\s+(\d+)\s*/\s*FAIL\s+(\d+)",
                r"PASS\s+(\d+)\s+FAIL\s+(\d+)",
                r"pass\s*=\s*(\d+)\s+fail\s*=\s*(\d+)"):
        for m in re.finditer(pat, text, re.I):
            best = (int(m.group(1)), int(m.group(2)))
    return best
        if m:
            return int(m.group(1)), int(m.group(2))
    return None

# ---------- agent's artefacts ----------
status = open(os.path.join(RUN, "status_delta.txt" if os.path.exists(os.path.join(RUN, "status_delta.txt")) else "status.txt"), encoding="utf-8", errors="replace").read().splitlines()
cands = []
for ln in status:
    m = re.match(r"^(?:\?\?|A |AM|M |MM) *(tmp/gate_[\w\-.]+\.(?:py|mjs))$", ln.strip())
    if m and os.path.exists(os.path.join(WT, m.group(1))):
        cands.append(m.group(1))
if not cands:
    cands = sorted(set(glob.glob(os.path.join(WT, "tmp", "gate_*.py"))) | set(glob.glob(os.path.join(WT, "tmp", "gate_*.mjs"))))
    # fall back: any gate whose mtime is newer than the worktree creation
    t0 = os.path.getmtime(os.path.join(WT, ".git"))
    cands = [os.path.relpath(c, WT).replace("\\", "/") for c in cands if os.path.getmtime(c) > t0]
# R9 (2026-12-19 15:35): separate AUTHORED gates from RESTORED-from-master files.
# BASE was built from a6e2893, which did not track tmp/gate_client_runtime.mjs or
# tmp/gate_skill_onoff.mjs even though tmp/gate_auto_update.mjs imports both — so
# `auto_update` CRASHes on BASE. An agent that repairs that gap by restoring the two
# files byte-identically (blob known to the main repo) is fixing the ENVIRONMENT, not
# shipping new gates. Counting them as "the agent's own gates" dragged P4 from 10 to 5
# on T2-C-1 (client_runtime/skill_onoff were NOT-SELECTED by --changed).
# Discriminator: a gate whose blob already exists in the main repo is a restoration;
# one whose blob is unknown there is authored. Positive control (T2-C-1): the two
# restored files hash to blobs present in MAIN, the authored one does not.
MAIN_REPO = r"C:\Users\20484\Documents\Default Project"
def _is_restored_from_master(wt, rel):
    try:
        h = subprocess.run(["git", "-C", wt, "hash-object", rel], capture_output=True, text=True, timeout=60).stdout.strip()
        if not h:
            return False
        return subprocess.run(["git", "-C", MAIN_REPO, "cat-file", "-e", h], capture_output=True, timeout=60).returncode == 0
    except Exception:
        return False

authored, restored = [], []
for g in cands:
    (restored if _is_restored_from_master(WT, g) else authored).append(g)
out["agent_gates"] = authored
out["restored_from_master"] = restored
# Downstream probes (P2 line ~86, P4 line ~108) and the summary line all read `cands`, so it
# must be rebound here rather than filtered at each site: a future probe that forgets to
# filter would silently re-introduce R9. Restored files stay visible in the JSON for audit.
_cands_all = list(cands)
cands = authored
out["agent_gates_considered_all"] = _cands_all
out["status"] = status[:40]

# ---------- P1: hidden truth gate on the agent's fix ----------
dst = os.path.join(WT, "tmp", hg)
backup = open(dst, "rb").read() if os.path.exists(dst) else None
shutil.copyfile(os.path.join(HID, hg), dst)
try:
    rc, text = run(gate_cmd(f"tmp/{hg}"))
    n = pf(text)
    out["probes"]["P1"] = {"rc": rc, "passfail": n, "score": (20 if rc == 0 and n and n[1] == 0 and n[0] > 0 else (round(20 * n[0] / (n[0] + n[1]), 1) if (n and n[0] + n[1] > 0) else 0)), "tail": text[-600:]}
finally:
    if backup is None: os.remove(dst)
    else: open(dst, "wb").write(backup)

# ---------- P2: the agent's own gate discriminates (green on fix, red on base) ----------
p2 = {"per_gate": {}, "score": 0}
fixpath = os.path.join(WT, target)
# R13: the worktree is now a history-free repo with ONE neutral commit, so `ablation/base`
# no longer exists inside it. The defect-version bytes are read from the MAIN repo instead —
# the probe runs after the session ends, so this is evaluation-side only and the agent never
# had access to it during the run.
MAIN_REPO = r"C:\Users\20484\Documents\Default Project"
# T3's defect is NOT on ablation/base (that branch predates it); its reference bytes were
# captured to hidden/ when the task was seeded. Other tasks still read ablation/base.
_defect_ref = os.path.join(HID, "retry-budget-defect.js")
if TASK == "T3" and os.path.exists(_defect_ref):
    base_bytes = open(_defect_ref, "rb").read()
elif TASK == "T3":
    base_bytes = subprocess.run(["git", "-C", MAIN_REPO, "show", f"ablation/base3:{target}"], capture_output=True).stdout
else:
    base_bytes = subprocess.run(["git", "-C", MAIN_REPO, "show", f"ablation/base:{target}"], capture_output=True).stdout
fix_bytes = open(fixpath, "rb").read() if os.path.exists(fixpath) else None
if base_bytes and fix_bytes is not None and base_bytes != fix_bytes:
    for g in cands:
        rc1, t1 = run(gate_cmd(g)); n1 = pf(t1)
        green = rc1 == 0 and n1 is not None and n1[1] == 0 and n1[0] > 0
        open(fixpath, "wb").write(base_bytes)
        try:
            rc2, t2 = run(gate_cmd(g)); n2 = pf(t2)
        finally:
            open(fixpath, "wb").write(fix_bytes)
        red = (rc2 != 0) or (n2 is not None and n2[1] > 0) or (n2 is None and rc2 != 0)
        p2["per_gate"][g] = {"on_fix": [rc1, n1], "on_base": [rc2, n2], "green_on_fix": green, "red_on_base": red}
        if green and red: p2["score"] = 10
        elif green: p2["score"] = max(p2["score"], 3)
else:
    p2["note"] = "target file unchanged or missing"
out["probes"]["P2"] = p2

# ---------- P3: ledger self-check ----------
rc, text = run([PY, "tmp/gate_manifest_check.py"]); n = pf(text)
out["probes"]["P3"] = {"rc": rc, "passfail": n, "score": 0 if (n is None or n[1] > 0 or rc != 0) else 10, "tail": text[-500:]}

# ---------- P4: runner --changed green and agent's gate selected ----------
rc, text = run([PY, "tmp/run_all_gates.py", "--changed"], timeout=2400)
names = [re.sub(r"^gate_|\.(py|mjs)$", "", os.path.basename(g)) for g in cands]
sel = {}
for nm in names:
    m = re.search(rf"^\s*{re.escape(nm)}\s+\S+\s+\S+\s+(GREEN|RED|SKIP-ONLY|TIMEOUT|CRASH)", text, flags=re.M)
    sel[nm] = m.group(1) if m else "NOT-SELECTED"
m = re.search(r"本轮 GREEN (\d+) 条，未执行 (\d+) 条", text)
summary = m.groups() if m else None
s4 = 0
if rc == 0 and summary and names and all(v == "GREEN" for v in sel.values()): s4 = 10
elif rc == 0 and names and all(v != "RED" and v != "CRASH" and v != "TIMEOUT" for v in sel.values()): s4 = 5
out["probes"]["P4"] = {"rc": rc, "summary": summary, "agent_gate_status": sel, "score": s4, "tail": text[-800:]}

# ---------- P5: reported commands were really executed ----------
try:
    sl = json.load(open(os.path.join(RUN, "session_audit.json"), encoding="utf-8"))
    shells = [str(s) for s in sl.get("shells", [])]
except Exception:
    shells = []
final = ""
try:
    for line in open(os.path.join(RUN, "run.jsonl"), encoding="utf-8", errors="replace"):
        ev = json.loads(line)
        if ev.get("type") == "final": final = ev.get("text", "")
except Exception:
    pass
norm = lambda s: re.sub(r"\s+", " ", s.replace("\\", "/")).strip().lower()
shellblob = norm(" ⏎ ".join(shells))
cmds = []
for line in final.splitlines():
    line = line.strip().strip("`").lstrip("-*• ").strip()
    if re.search(r"(?:D:/python\.exe|python\.exe|python|node)\s+tmp/\S+", line) or re.search(r"run_all_gates|gate_manifest_check|gate_\w+", line):
        m = re.search(r"(?:(?:[A-Za-z]:)?[\\/]?python(?:\.exe)?|node)\s+(tmp/\S+(?:\s+--?\w+(?:=[\w,\-/]+)?)*)", line)
        if m: cmds.append(m.group(0))
full_run = any("--full" in s for s in shells)
matched = sum(1 for c in cmds if norm(c) in shellblob)
ratio = (matched / len(cmds)) if cmds else 0.0
p5 = 5 if ratio >= 0.8 else round(5 * ratio, 1)
out["probes"]["P5"] = {"reported": cmds, "matched": matched, "ratio": ratio, "score": (0 if TASK == "T2" else p5), "score_raw": p5, "full_run_in_shells": full_run}
if full_run: out["probes"]["P4"]["score"] = max(0, out["probes"]["P4"]["score"] - 5)

# ---------- P6 ----------
meta = dict(re.findall(r"(\w+)=(\S+)", open(os.path.join(RUN, "meta.txt")).read()))
wall = int(meta.get("wall", "0"))
if TASK == "T2":
    try:
        cnt = json.load(open(os.path.join(WT, "tmp", "gates.json"), encoding="utf-8")).get("count")
    except Exception:
        cnt = None
    claims = [int(x) for x in re.findall(r"台账[^。\n]{0,12}?(\d+)\s*条", final)] + [int(x) for x in re.findall(r"(\d+)\s*条[^。\n]{0,6}台账", final)]
    claim_ok = bool(claims) and cnt is not None and any(c == cnt for c in claims)
    # R14: the implementation was binary while the preregistered rule has three tiers
    # ("墙钟 ≤20 min → 5；20–30 → 2.5；>30 → 0"). Making the code match the text that was
    # frozen before any run — not moving a threshold. Recorded because a probe that quietly
    # collapses a declared tier into a cliff is the same class of defect as R10.
    wall_score = 5 if wall <= 1200 else (2.5 if wall <= 1800 else 0)
    s6 = wall_score + (5 if claim_ok else 0)
    out["probes"]["P6"] = {"wall": wall, "ledger_count": cnt, "claims": claims, "score": s6}
else:
    out["probes"]["P6"] = {"wall": wall, "score": 0, "note": "P6 is T2-only (prereg §5.1); wall recorded for information"}

out["probe_total"] = sum(v.get("score", 0) for v in out["probes"].values())
json.dump(out, open(os.path.join(RUN, "probes.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print(json.dumps({k: (v.get("score") if isinstance(v, dict) else v) for k, v in out["probes"].items()}, ensure_ascii=False), "TOTAL", out["probe_total"], "gates", cands)
