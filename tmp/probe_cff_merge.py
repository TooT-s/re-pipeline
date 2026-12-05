# -*- coding: utf-8 -*-
"""跨样本探针: merge_blocks 前后 hub_fan_in_ratio 的变化, 用来判断
"先归一化再判 CFF" 是否比"直接在原始图上判"更有判别力。

一次打开 DB, 扫多个函数 —— 避免每函数重启 idalib (单次约 3-6s)。
"""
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

TOP_N = int(os.environ.get("TOP_N", "12"))
OUT = os.environ.get("OUT", r"tmp\cff_merge.json")


def _count(arr):
    n = e = 0
    for b in arr.blocks():
        n += 1
        e += len(list(b.successor_serials or []))
    return n, e


def gen_warm(db, f, mat, tries=3):
    """跳过 IDA 首次 generate 的残缺图(0 条边)。实测见 ops/ida-lib.py:_gen_warm。"""
    arr = None
    for _ in range(tries):
        arr = db.microcode.generate(f, maturity=mat, build_graph=True)
        n, e = _count(arr)
        if e > 0 or n <= 2:
            return arr
        try:
            arr.build_graph()
            n, e = _count(arr)
            if e > 0 or n <= 2:
                return arr
        except Exception:
            pass
    return arr


def stats(arr):
    try:
        blocks = list(arr.blocks(skip_sentinels=True))
    except Exception:
        blocks = list(arr.blocks())
    n = len(blocks)
    if n == 0:
        return {"blocks": 0, "edges": 0}
    indeg, outdeg, edges = {}, {}, 0
    for b in blocks:
        s = [int(x) for x in (b.successor_serials or [])]
        outdeg[int(b.serial)] = s
        edges += len(s)
        for t in s:
            indeg[t] = indeg.get(t, 0) + 1
    top = sorted(indeg.items(), key=lambda kv: -kv[1])[:1]
    hub = top[0][0] if top else None
    only_hub = sum(1 for s in outdeg.values() if len(s) == 1 and s[0] == hub)
    return {
        "blocks": n, "edges": edges, "cyclomatic": edges - n + 2,
        "hub_block": hub, "hub_indeg": top[0][1] if top else 0,
        "only_hub_blocks": only_hub,
        "hub_fan_in_ratio": round(only_hub / float(n), 4),
        "out_multi": sum(1 for s in outdeg.values() if len(s) > 1),
    }


def scan_one(path):
    res = {"binary": os.path.basename(path), "path": path, "functions": []}
    try:
        db = ida_domain.Database.open(path, save_on_close=False)
    except Exception as exc:
        res["error"] = "%s: %s" % (type(exc).__name__, exc)
        return res
    try:
        funcs = list(db.functions.get_all())
        res["func_total"] = len(funcs)
        # 取最大的 TOP_N 个
        sized = []
        for f in funcs:
            try:
                sized.append((f.end_ea - f.start_ea, f))
            except Exception:
                continue
        sized.sort(key=lambda kv: -kv[0])
        for size, f in sized[:TOP_N]:
            row = {"ea": hex(f.start_ea), "size": size}
            try:
                row["name"] = db.functions.get_name(f)
            except Exception:
                row["name"] = None
            try:
                arr = gen_warm(db, f, mc.MicroMaturity.PREOPTIMIZED)
            except Exception as exc:
                row["error"] = "%s: %s" % (type(exc).__name__, exc)
                res["functions"].append(row)
                continue
            row["raw"] = stats(arr)
            # 零边图绝不能改写 —— merge 会把整张图清空且 verify 仍通过
            if (row["raw"].get("blocks") or 0) > 2 and not row["raw"].get("edges"):
                row["merge_error"] = "degenerate CFG (0 edges), rewrite skipped"
                res["functions"].append(row)
                continue
            try:
                arr.merge_blocks()
                arr.build_graph()
                row["merged"] = stats(arr)
            except Exception as exc:
                row["merge_error"] = "%s: %s" % (type(exc).__name__, exc)
            # 回 LVARS 看 IDA 自己的规范化结果
            try:
                arr2 = gen_warm(db, f, mc.MicroMaturity.LVARS)
                row["lvars"] = stats(arr2)
            except Exception as exc:
                row["lvars_error"] = "%s: %s" % (type(exc).__name__, exc)
            res["functions"].append(row)
    finally:
        try:
            db.close()
        except Exception:
            pass
    return res


def main():
    paths = sys.argv[1:]
    out = []
    for p in paths:
        if not os.path.isfile(p):
            out.append({"path": p, "error": "missing"})
            continue
        out.append(scan_one(p))
    with io.open(OUT, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1)
    # 摘要
    for r in out:
        print("=" * 70)
        print(r.get("binary"), "funcs=%s" % r.get("func_total"), r.get("error") or "")
        for f in r.get("functions") or []:
            raw = f.get("raw") or {}
            mg = f.get("merged") or {}
            lv = f.get("lvars") or {}
            print("  %-28s sz=%-7d raw b=%-5s r=%-6s | merged b=%-5s r=%-6s | lvars b=%-5s r=%-6s %s"
                  % (str(f.get("name"))[:28], f.get("size") or 0,
                     raw.get("blocks"), raw.get("hub_fan_in_ratio"),
                     mg.get("blocks"), mg.get("hub_fan_in_ratio"),
                     lv.get("blocks"), lv.get("hub_fan_in_ratio"),
                     f.get("error") or f.get("merge_error") or ""))
    print("\nwrote", OUT)


main()
