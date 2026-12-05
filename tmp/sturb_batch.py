# -*- coding: utf-8 -*-
"""对所有样本 .so 跑 sturb 混淆串扫描。"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from sturb_deobf import scan  # noqa: E402


def collect():
    files = []
    for root in (r"frax", r"samples", r"tmp\unpack"):
        if not os.path.isdir(root):
            continue
        for dp, _dn, fn in os.walk(root):
            for f in fn:
                if f.endswith(".so") or f.endswith(".so.1"):
                    p = os.path.join(dp, f)
                    files.append((os.path.getsize(p), p))
    files.sort(reverse=True)
    return files


def main():
    out = []
    for i, (sz, p) in enumerate(collect()):
        try:
            r = scan(p)
        except Exception as ex:
            out.append({"so": p, "size": sz,
                        "error": "%s: %s" % (type(ex).__name__, ex)})
            print("[%02d] ERR  %-58s %s" % (i, os.path.basename(p)[:58], ex))
            continue
        out.append({"so": p, "size": sz, "funcs": r["funcs"],
                    "with_sturb": r["funcs_with_sturb"],
                    "n": r["n"], "found": r["found"]})
        print("[%02d] %-58s funcs=%-6d sturb=%-4d hits=%d"
              % (i, os.path.basename(p)[:58], r["funcs"],
                 r["funcs_with_sturb"], r["n"]))
        for f in r["found"][:3]:
            print("       d=%-3d %r" % (f["delta"], f["text"][:100]))
        sys.stdout.flush()
    json.dump(out, open(r"tmp\sturb_batch.json", "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print("wrote tmp\\sturb_batch.json  files=%d" % len(out))


if __name__ == "__main__":
    main()
