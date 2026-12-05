# -*- coding: utf-8 -*-
"""修 sturb_scan 里 _sturb_runs 的返回形状不一致。"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "ops", "uc_batch_lib.py")

OLD = '''        for base_off, raw in _sturb_runs(slots, minlen):
            best = None
            for d in cands:
                t = _sturb_decode(raw, d)
                sc = _sturb_score(t)
                if best is None or sc > best[0]:
                    best = (sc, d, t)
            sc, d, txt = best
            if sc >= min_score:
                found.append({"ea": fmt_addr(a), "off": fmt_addr(base_off),
                              "n": len(raw), "score": sc, "delta": d,
                              "text": txt})
'''

NEW = '''        for raw in _sturb_runs(slots, minlen):
            best = None
            for d in cands:
                t = _sturb_decode(raw, d)
                sc = _sturb_score(t)
                if best is None or sc > best[0]:
                    best = (sc, d, t)
            sc, d, txt = best
            if sc >= min_score:
                found.append({"ea": fmt_addr(a), "n": len(raw), "score": sc,
                              "delta": d, "text": txt})
'''


def main():
    s = io.open(P, encoding="utf-8").read()
    if "for raw in _sturb_runs(slots, minlen):" in s:
        print("already fixed")
        return
    if OLD not in s:
        raise SystemExit("anchor not found")
    s = s.replace(OLD, NEW, 1)
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("fixed, len=%d" % os.path.getsize(P))


if __name__ == "__main__":
    main()
