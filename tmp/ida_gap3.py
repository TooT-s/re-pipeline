# -*- coding: utf-8 -*-
import json, io
API = json.load(io.open(r"tmp\ida_domain_api.json", encoding="utf-8"))
subs = API.get("subs") or {}
for s in ("names","strings","types","xrefs","instructions","operands",
          "comments","segments","entries","imports","bytes","heads",
          "microcode","pseudocode","flowchart","database"):
    d = subs.get(s) or {}
    if "_err" in d:
        print("### %-12s ERR %s" % (s, d["_err"])); continue
    funcs = [k for k, v in d.items() if isinstance(v, dict) and "_func" in v]
    classes = {k: v for k, v in d.items() if isinstance(v, dict) and v.get("_class")}
    print("### %-12s funcs=%-2d classes=%d" % (s, len(funcs), len(classes)))
    if funcs:
        print("   funcs:", ", ".join(funcs))
    for cn, cv in list(classes.items())[:4]:
        ms = sorted((cv.get("_methods") or {}).keys())
        if len(ms) > 40: ms = ms[:40]
        print("   %s(%d): %s" % (cn, len(cv.get("_methods") or {}), ", ".join(ms)))
