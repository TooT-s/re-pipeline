# -*- coding: utf-8 -*-
"""给 deobf 的 envelope 加上「判据可核对」断言。

现状：断言只说「扁平化分发块 N 个」，看不出判据是否真的被触发。
阳性对照那一轮暴露的问题正是「输出看起来全部正常、结论却错」，
所以这里把判据的输入量和阈值都摊到断言里，让 envelope 自身可被审视。
"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "ops", "ida-batch.py")

OLD = '''            ev.assert_note("扁平化分发块", len(payload.get("dispatchers") or []))
            ev.cap({"level_scan": scan, "verdict": payload.get("verdict"),
                    "tail_hist": payload.get("tail_hist")})
'''

NEW = '''            ev.assert_note("扁平化分发块", len(payload.get("dispatchers") or []))
            # 判据可核对：把阈值和实际输入量都摊出来，避免"输出全正常、
            # 结论却错"这种静默失效（2026-12-05 阳性对照踩过）。
            basis = payload.get("verdict_basis") or {}
            if basis:
                ev.assert_note(
                    "CFF 判据",
                    "verdict=%s | blocks=%s hub_indeg=%s only_hub=%s | 要求 %s"
                    % (payload.get("verdict"), payload.get("block_count"),
                       basis.get("hub_indeg"), basis.get("only_hub_blocks"),
                       basis.get("requirement")))
                cal = basis.get("calibrated_against") or {}
                if cal:
                    ev.assert_note("判据标定依据", cal.get("positive", "")[:90])
            ev.cap({"level_scan": scan, "verdict": payload.get("verdict"),
                    "tail_hist": payload.get("tail_hist"),
                    "verdict_basis": basis})
'''


def main():
    s = io.open(P, encoding="utf-8").read()
    if "CFF 判据" in s and "判据标定依据" in s:
        print("already patched")
        return
    if OLD not in s:
        raise SystemExit("anchor not found")
    s = s.replace(OLD, NEW, 1)
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("patched, len=%d" % os.path.getsize(P))


if __name__ == "__main__":
    main()
