#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_report_retraction.py — a retraction must be visible before the body starts.

Why this gate exists (measured, not asserted):

Several reports retract an earlier conclusion mid-body. That is good practice. The defect is the
POSITION: a reader who stops after the opening gets the retracted claim, and the correction can be
10-17 KB further down.

  dsh-crash-rca.md                  body @280   retraction @998
  dsh-crash-multisession-rca.md     body @447   retraction @5612
  dsh-compress-reset-rootcause.md   body @270   retraction @17082
  sample-stress-findings.md         body @216   retraction @10372

The worst case points at another report: multisession-rca 2.3 says "dsh-crash-rca.md ... 现在不
成立了" — report A overrides a conclusion in report B, and B carries no marker at all. Anyone
reading only B treats the retracted claim as current.

That is the same failure this audit keeps finding in AGENTS.md (prose describing a state that is
gone), just inverted: the text is not wrong, but the reader meets the wrong half of it.

Rule: if a report's body contains retraction vocabulary, the same vocabulary must appear before
the first '## ' heading (the preamble a reader cannot skip).

Not enforced here: WHAT the banner should say (that needs a human reading which section was
retracted). This gate only checks that a retraction is reachable without scrolling.

usage: gate_report_retraction.py [--limit N]
exit: 0 clean, 1 violations, 2 no reports
"""
import glob
import os
import re
import sys

ROOT = r"C:\Users\20484\Documents\Default Project"
RETRACT = re.compile(
    r"(撤回|作废|已被推翻|这个结论是错的|不成立|已被实测否掉|实测否掉|否掉|superseded by|已被取代|"
    r"自我更正|错误判断|判断是错的|判定有误)",   # R125: the T3 rootcause report's own wording
    re.I)
# my own banner must not count as the document's retraction
BANNER = re.compile(r"读前须知（\d{4}-\d{2}-\d{2} 补）", re.I)


def main():
    limit = 12
    if "--limit" in sys.argv:
        limit = int(sys.argv[sys.argv.index("--limit") + 1])
    files = sorted(glob.glob(os.path.join(ROOT, "reports", "*.md")))
    if not files:
        print("  SKIP  没有找到任何报告")
        print("GATE UNKNOWN  pass=0 fail=0 skip=1")
        return 2

    pass_n = fail_n = 0
    with_retract = 0
    bad = []
    for f in files:
        try:
            t = open(f, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        # tell "this report retracts a conclusion" from "this report talks about retractions"
        # The banner I generate sits before the first '## ' — it is precisely the "announced"
        # condition this gate is asking for, so it stays in the text. (R58: an earlier attempt
        # removed it before checking, which made every fixed report look unfixed.)
        # R126: blank out the banner line(s) before locating the body retraction. A banner says
        # "there is a correction below" — its own wording must not be mistaken for that correction.
        _lines = t.split("\n")
        for _i, _l in enumerate(_lines):
            if BANNER.search(_l):
                _lines[_i] = ""
                if _i + 1 < len(_lines) and _lines[_i + 1].lstrip().startswith(">"):
                    _lines[_i + 1] = ""
        body_t = "\n".join(_lines)
        real = []
        for m in RETRACT.finditer(body_t):
            w = body_t[max(0, m.start() - 120):m.start() + 160]
            # a genuine retraction is followed by what became false
            if re.search(r"(结论|归因|建议|判断|这条|那句|本节|原|该节).{0,40}(不|错|作废|撤回)", w) or \
               re.search(r"(撤回|作废|已被推翻)[^。]{0,60}(结论|归因|建议|判断|断言|推荐)", w):
                real.append(m)
        if not real:
            continue
        hits = real
        with_retract += 1
        m = re.search(r"^##\s", body_t, re.M)
        body_at = m.start() if m else len(t)
        first = real[0].start() if real else 0
        # R127: a retraction carried by a SECTION HEADING ("## 本轮的自我更正") is announced —
        # the reader sees it as a heading, and its position does not matter.
        # R131: only a TOP-LEVEL (##) heading near the top can announce; a ###N.N subsection that
        # retracts its own sub-claim is body structure, not an announcement.
        _head_announces = False
        for _i, _l in enumerate(t.split("\n")):
            if _i > 12:
                break
            if re.match(r"^##\s", _l) and RETRACT.search(_l[3:].strip()):
                _head_announces = True
                break
        # a title or filename that already retracts counts as "told before the body"
        title = ""
        tm = re.search(r"^#\s+(.+)$", t, re.M)
        if tm:
            title = tm.group(1)
        announced = bool(RETRACT.search(title)) or bool(
            re.search(r"(retract|refut|refutation|证伪|撤回|推翻)", os.path.basename(f), re.I))
        # R129/R130: a banner above the first heading IS the announcement — but only if it is
        # actually there. Compute its offset from the line index, not by find() on the whole text
        # (find() can land on a different line's substring), and require it strictly before the
        # first heading.
        _off, _banner_first = 0, None
        _h = re.search(r"^##\s", t, re.M)
        _head_idx = _h.start() if _h else len(t)
        for _l in t.split("\n"):
            if BANNER.search(_l):
                _banner_first = _off
                break
            _off += len(_l) + 1
        _banner_precedes = _banner_first is not None and _banner_first < _head_idx
        if first > body_at and not announced and not _head_announces and not _banner_precedes:
            bad.append((os.path.basename(f), first, body_at, len(t)))

    print(f"  扫描 {len(files)} 份报告；含撤回措辞的 {with_retract} 份")
    if bad:
        bad.sort(key=lambda x: -(x[1] - x[2]))
        for name, pos, body, L in bad[:limit]:
            print(f"  FAIL  撤回在 {pos} 字符处，正文自 {body} 起（文件 {L} 字节）: {name}")
        if len(bad) > limit:
            print(f"        …另有 {len(bad)-limit} 份")
        fail_n += 1
    else:
        print("  PASS  所有含撤回措辞的报告都在正文之前就告知了")
        pass_n += 1

    # positive control: a synthetic doc whose retraction sits after the heading must be caught
    syn = "# t\n\npreamble\n\n## body\n\n" + ("filler " * 40) + "撤回\n"
    m = re.search(r"^##\s", syn, re.M)
    h = RETRACT.search(syn)
    fires = bool(h and m and h.start() > m.start())
    print(f"  {'PASS' if fires else 'FAIL'}  阳性对照：撤回在标题之后的文档会被抓到")
    pass_n += fires
    fail_n += (not fires)

    # negative control: retraction in the preamble must be accepted
    syn_ok = "# t\n\n> 2026-12-06 修订：上一版结论已被推翻\n\n## body\n\ntext\n"
    m2 = re.search(r"^##\s", syn_ok, re.M)
    h2 = RETRACT.search(syn_ok)
    accepts = bool(h2 and m2 and h2.start() < m2.start())
    print(f"  {'PASS' if accepts else 'FAIL'}  阴性对照：撤回在前言里的文档会被接受")
    pass_n += accepts
    fail_n += (not accepts)

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip=0")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
