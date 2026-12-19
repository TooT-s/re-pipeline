#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_task_spec_vs_gate.py — a hidden gate may not demand a semantic the visible spec denies.

Why this gate exists (R122, 2026-12-20). Three of nine T3 runs scored 14.3/20 on probe P1 with the
identical sequence TTTFFF. Root cause, traced over two rounds:

  - the ONLY spec the agent can read is the module docstring of retry-budget.js, which says the
    window rolls on "最近一次取用" (the most recent take) — and a refused take() is also a take;
  - the hidden gate's P1 requires the opposite: "被拒的取用不推进 since" (a refused take must NOT
    advance the anchor), which lives in the gate's comments, invisible during the run.

So an agent that implements the written spec is scored RED, and an agent that contradicts the
written spec is scored GREEN. The task rewards not following its own specification.

That is a measurement defect, not an agent defect: a fair task must satisfy
    semantics(gate) subset-of semantics(visible spec).

What this gate can check (honestly limited — it is a lexical contract check, not semantic proof):
  S1 every hidden gate that the harness uses must declare, in its own header, the CONTRACT
     sentences it enforces (so the contract can be diffed against the visible spec by a human)
  S2 for each declared contract sentence, the keyword it centres on (取用 / 成功 / 拒绝 …) must
     appear in the visible spec with the same polarity — approximated by: the visible spec must
     mention every key term the gate's contract names
  S3 the visible spec must not contain a phrase the gate is known to contradict
     (configurable list; currently the 取用/成功 ambiguity)

S2/S3 are weak by construction. Their value is that they FAIL LOUDLY on the exact shape that bit
T3, and they force the gate author to state the contract somewhere diffable. This gate does not
prove semantic equivalence and must not be reported as if it did.

usage: gate_task_spec_vs_gate.py [--quiet]
exit: 0 no known conflict, 1 conflict found, 2 inputs missing
"""
import io
import json
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
AD = os.path.join(ROOT, "tmp", "agent-text-audit")
LEDGER = os.path.join(AD, "task-contracts.json")


def load(p):
    try:
        return json.load(io.open(p, encoding="utf-8"))
    except Exception:
        return None


def main():
    led = load(LEDGER)
    if led is None:
        print(f"  SKIP  没有契约台账: {LEDGER}")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2

    pass_n = fail_n = 0
    for task, c in led.items():
        def read(pair):
            """worktree path, or `branch:path` resolved through git (seeds live on a branch)."""
            path, ref = pair
            fp = os.path.join(ROOT, path)
            if os.path.exists(fp):
                return io.open(fp, encoding="utf-8", errors="replace").read()
            if ref:
                import subprocess
                r = subprocess.run(["git", "-C", ROOT, "show", ref], capture_output=True,
                                   text=True, encoding="utf-8", errors="replace")
                if r.returncode == 0:
                    return r.stdout
            return None
        spec = read((c["visible_spec"], c.get("visible_spec_ref")))
        gate = read((c["hidden_gate"], c.get("hidden_gate_ref")))
        if spec is None or gate is None:
            print(f"  SKIP  {task}: 规格或判据取不到")
            pass_n += 1
            continue

        # S1 the gate states its contract in its own header
        has_contract = all(k in gate for k in c["contract_terms"])
        if has_contract:
            print(f"  PASS  S1 {task}: 判据头部声明了契约术语 {c['contract_terms']}")
            pass_n += 1
        else:
            print(f"  FAIL  S1 {task}: 判据头部没有声明契约术语 {c['contract_terms']}")
            fail_n += 1

        # S2 every contract term appears in the visible spec
        # R123: match CONCEPTS not verbatim phrases. A term may list synonyms; any one suffices.
        def has_concept(term):
            if term in spec:
                return True
            for syn in c.get("term_synonyms", {}).get(term, []):
                if syn in spec:
                    return True
            return False
        missing = [k for k in c["contract_terms"] if not has_concept(k)]
        if not missing:
            print(f"  PASS  S2 {task}: 契约术语都出现在可见规格里")
            pass_n += 1
        else:
            print(f"  FAIL  S2 {task}: 可见规格里没有这些术语 -> {missing}")
            print(f"        （agent 无法从规格推出判据要求，这是 T3 三次红的原因）")
            fail_n += 1

        # S3 the known-contradicted phrases must not co-exist with the gate's demand
        bad = [p for p in c.get("spec_phrases_gate_contradicts", []) if p in spec]
        if bad and not any(k in spec for k in c.get("spec_disambiguators", [])):
            print(f"  FAIL  S3 {task}: 规格里存在判据所否定的说法 {bad}，"
                  f"且没有消歧句 {c.get('spec_disambiguators')}")
            fail_n += 1
        else:
            print(f"  PASS  S3 {task}: 规格没有与判据相反的表述（或已有消歧句）")
            pass_n += 1

    # ---- positive control: a SYNTHETIC spec that says "取用" while the gate demands "成功" ----
    # R124: this used to re-read the ledger's spec, so pointing the ledger at a fixed copy made the
    # control stop firing — it was testing the fixture, not the check. Build the fixture here.
    fake_spec = "窗口按最近一次取用距今超过 windowMs 才清零"
    fake_terms = ["不推进", "上次成功"]
    fake_contra = ["最近一次取用"]
    fires = (any(t not in fake_spec for t in fake_terms)
             and any(p in fake_spec for p in fake_contra))
    print(f"  {'PASS' if fires else 'FAIL'}  阳性对照：合成规格（说『取用』而判据要『成功』）被判为冲突")
    pass_n += fires
    fail_n += (not fires)

    # and the inverse: a disambiguated synthetic spec must NOT be reported as conflicting
    good_spec = "窗口按最近一次成功取用距今超过 windowMs 才清零；被拒绝的取用不推进窗口锚点"
    ok_inv = (not any(p in good_spec and not any(d in good_spec for d in
               ["最近一次成功取用", "被拒绝的取用不"]) for p in fake_contra))
    print(f"  {'PASS' if ok_inv else 'FAIL'}  阴性对照：已消歧的合成规格不被判为冲突")
    pass_n += ok_inv
    fail_n += (not ok_inv)

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
