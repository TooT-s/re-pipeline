# -*- coding: utf-8 -*-
"""调查 merge_blocks 后 blocks=0 的失败案例。"""
import io
import json
import os
import sys
import warnings

warnings.filterwarnings("ignore")
sys.path.insert(0, r"D:\Lib\site-packages")

import idapro  # noqa: F401
idapro.enable_console_messages(False)
from ida_domain import microcode as mc  # noqa: E402
import ida_domain  # noqa: E402

TARGET = sys.argv[1]
EA = int(sys.argv[2], 16)

db = ida_domain.Database.open(TARGET, save_on_close=False)
out = {"ea": hex(EA)}
try:
    funcs = list(db.functions.get_all())
    f = None
    for cand in funcs:
        if cand.start_ea == EA:
            f = cand
            break
    if f is None:
        print("function not found")
        raise SystemExit(1)
    out["name"] = db.functions.get_name(f)
    out["size"] = f.end_ea - f.start_ea

    arr = db.microcode.generate(f, maturity=mc.MicroMaturity.PREOPTIMIZED,
                                build_graph=True)

    def probe(tag):
        d = {}
        for kw in (False, True):
            try:
                d["skip=%s" % kw] = len(list(arr.blocks(skip_sentinels=kw)))
            except Exception as exc:
                d["skip=%s" % kw] = "%s: %s" % (type(exc).__name__, exc)
        d["block_count_attr"] = getattr(arr, "block_count", "n/a")
        try:
            d["raw_mba_blocks"] = arr.raw_mba.qty
        except Exception as exc:
            d["raw_mba_blocks"] = repr(exc)[:80]
        try:
            d["entry_block"] = arr.entry_block.serial
        except Exception as exc:
            d["entry_block"] = repr(exc)[:80]
        out[tag] = d
        return d

    probe("before")
    # 逐步做, 每步都 probe
    steps = []
    try:
        r = arr.merge_blocks()
        steps.append({"step": "merge_blocks", "ret": str(r)})
    except Exception as exc:
        steps.append({"step": "merge_blocks", "error": repr(exc)[:200]})
    probe("after_merge")
    try:
        arr.build_graph()
        steps.append({"step": "build_graph", "ok": True})
    except Exception as exc:
        steps.append({"step": "build_graph", "error": repr(exc)[:200]})
    probe("after_build")
    try:
        v = arr.verify()
        steps.append({"step": "verify", "ret": str(v)})
    except Exception as exc:
        steps.append({"step": "verify", "error": repr(exc)[:300]})
    out["steps"] = steps

    # 若 blocks 为空, 看 raw_mba 到底还剩什么
    try:
        n = arr.raw_mba.qty
        raw = []
        for i in range(min(n, 8)):
            b = arr.raw_mba.get_mblock(i)
            raw.append({"serial": int(b.serial), "start": int(b.start),
                        "end": int(b.end), "nsucc": len(list(b.succset)),
                        "npred": len(list(b.predset)),
                        "head_none": b.head is None})
        out["raw_blocks_sample"] = raw
    except Exception as exc:
        out["raw_blocks_error"] = repr(exc)[:200]

    # 再看 LVARS 层同函数是否正常
    try:
        a2 = db.microcode.generate(f, maturity=mc.MicroMaturity.LVARS,
                                   build_graph=True)
        out["lvars"] = {"blocks": len(list(a2.blocks(skip_sentinels=True))),
                        "raw_qty": a2.raw_mba.qty}
    except Exception as exc:
        out["lvars_error"] = repr(exc)[:200]
finally:
    db.close()

print(json.dumps(out, ensure_ascii=False, indent=1))
