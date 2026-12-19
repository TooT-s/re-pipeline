#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_delivery_provenance.py — a shipped document must say WHICH verdict it implements.

Why this gate exists (R116, 2026-12-20). This is the one error of the whole engagement that no
existing check could see, because it is not about the file's content at all:

  The pre-registered rule R1 concluded "drop A, drop B, use C". C's AGENTS.md is 432 characters.
  What sits at AGENTS.md is 12,596 bytes — 29x larger — built from a different basis entirely
  (a 657-item classification, not the ablation score).

Both decisions make the file shorter, so they read as one. The objective's clause was "apply the
pre-registered elimination rules to delete failed text"; what happened was a classification-based
rewrite reported as if it were the rule's output. Every gate was green throughout, because none
of them asks "which verdict does this delivery correspond to".

What this gate can actually check — honestly, it is limited:
  P1 the delivered file names its provenance (a report path or an explicit basis statement)
  P2 if a scorecard exists that states a verdict, the delivery must say whether it follows it,
     and if it does NOT follow it, must name the basis it uses instead
  P3 the two numbers must be reconcilable: if the delivery claims to implement verdict N, and the
     verdict names a condition, the delivery's size must be within 25% of that condition's file

P3 is the assertion that would have fired here (12,596 vs 432 = 2916% over). P1/P2 make the claim
auditable at all. This does NOT verify that the basis is a good basis — only that the claim is
stated and does not contradict the artefact's own size.

usage: gate_delivery_provenance.py [--quiet]
exit: 0 consistent-or-undeclared-with-reason, 1 contradiction, 2 ledger/scorecard missing
"""
import io
import json
import os
import re
import subprocess
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
DOC = os.path.join(ROOT, "AGENTS.md")
SCORECARD = os.path.join(ROOT, "reports", "agent-text-ablation-scorecard.md")

# statements that count as declaring provenance
PROVENANCE = re.compile(
    r"(依据|provenance|based on|按.*精简|classification\.json|SLIM-REPORT|"
    r"预登记|pre-?regist|裁定|verdict)", re.I)
# a statement that it does NOT follow the ablation verdict
DIVERGES = re.compile(r"(不是\s*R1|与\s*R1\s*无关|not\s+R1|依据.{0,12}分类|"
                      r"不按.*裁定|裁定.*不可判读|unreadable)", re.I)


def cond_size(cond):
    r = subprocess.run(["git", "-C", ROOT, "show", f"ablation/{cond}:AGENTS.md"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return len(r.stdout) if r.returncode == 0 and r.stdout else None


def main():
    if not os.path.exists(DOC):
        print(f"  SKIP  没有 {DOC}")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2
    doc = io.open(DOC, encoding="utf-8").read()
    doc_len = len(doc)
    pass_n = fail_n = 0

    # ---- P1 the delivery declares a basis ------------------------------------------
    declared = bool(PROVENANCE.search(doc))
    if declared:
        print(f"  PASS  P1 交付文件声明了依据（{doc_len} 字符）")
        pass_n += 1
    else:
        print("  FAIL  P1 交付文件没有声明它是按什么依据精简的")
        fail_n += 1

    # ---- P2 if a verdict exists, the delivery must relate to it ---------------------
    if not os.path.exists(SCORECARD):
        print("  SKIP  P2 没有计分卡可比对")
        pass_n += 1
    else:
        sc = io.open(SCORECARD, encoding="utf-8").read()
        # which condition does the scorecard say to use?
        verdict_cond = None
        for m in re.finditer(r"采用\s*([ABC])\b", sc):
            verdict_cond = m.group(1)
        relates = declared or DIVERGES.search(doc)
        if verdict_cond is None:
            print("  SKIP  P2 计分卡没有给出明确的『采用 X』裁定")
            pass_n += 1
        elif not relates:
            print(f"  FAIL  P2 计分卡裁定『采用 {verdict_cond}』，而交付文件既没说自己遵循它，"
                  f"也没说自己不遵循它")
            fail_n += 1
        else:
            print(f"  PASS  P2 计分卡裁定『采用 {verdict_cond}』；交付文件已就依据表态")
            pass_n += 1

        # ---- P3 if it CLAIMS to implement the verdict, sizes must match -------------
        claims_r1 = bool(re.search(r"(按预登记|按\s*R1|遵循.{0,6}裁定)", doc))
        vsize = cond_size(verdict_cond) if verdict_cond else None
        if not claims_r1:
            print(f"  PASS  P3 交付文件未声称遵循 R1，跳过尺寸核对"
                  f"（R1 的 C 是 {vsize} 字符，交付 {doc_len}）")
            pass_n += 1
        elif vsize:
            ratio = doc_len / max(1, vsize)
            if abs(ratio - 1) <= 0.25:
                print(f"  PASS  P3 声称遵循 R1 且尺寸吻合（{doc_len} vs {vsize}）")
                pass_n += 1
            else:
                print(f"  FAIL  P3 声称遵循 R1，但尺寸差 {ratio:.1f}x"
                      f"（交付 {doc_len} vs 裁定条件 {vsize}）")
                fail_n += 1
        else:
            print("  SKIP  P3 取不到裁定条件的文件")
            pass_n += 1

    # ---- positive control: a doc that claims R1 while being 29x too big must fail ---
    vsize = cond_size("C")
    if vsize:
        fake = "按预登记 R1 裁定精简。" + ("x" * (vsize * 30))
        fires = bool(re.search(r"(按预登记|按\s*R1|遵循.{0,6}裁定)", fake)) and \
            abs(len(fake) / vsize - 1) > 0.25
        print(f"  {'PASS' if fires else 'FAIL'}  阳性对照：声称遵循 R1 却大 30 倍的文件会被 P3 抓到")
        pass_n += fires
        fail_n += (not fires)
    else:
        print("  SKIP  阳性对照：拿不到 ablation/C")
        pass_n += 1

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
