# -*- coding: utf-8 -*-
import json, urllib.request, sys, io

def call(tool, args, st=[0]):
    st[0]+=1
    body={"jsonrpc":"2.0","id":st[0],"method":"tools/call",
          "params":{"name":tool,"arguments":args}}
    req=urllib.request.Request("http://127.0.0.1:8737/mcp",
        data=json.dumps(body).encode(),
        headers={"Content-Type":"application/json",
                 "Accept":"application/json, text/event-stream"})
    raw=urllib.request.urlopen(req,timeout=300).read().decode("utf-8","replace")
    for line in raw.splitlines():
        line=line.strip()
        if line.startswith("data:"): raw=line[5:].strip(); break
    return json.loads(raw)

CODE = r'''
import json, inspect, ida_domain
SUB = ["base","bytes","comments","entries","flowchart","functions","heads",
       "imports","instructions","microcode","names","operands","pseudocode",
       "segments","strings","types","xrefs","database"]
res = {}
for s in SUB:
    try:
        m = getattr(ida_domain, s)
    except Exception as e:
        res[s] = "ERR " + str(e)[:50]; continue
    items = {}
    for n in sorted(dir(m)):
        if n.startswith("_"): continue
        o = getattr(m, n)
        if inspect.isclass(o):
            # 类: 列方法签名
            ms = {}
            for mn in sorted(dir(o)):
                if mn.startswith("_"): continue
                mo = getattr(o, mn)
                if callable(mo):
                    try:
                        ms[mn] = str(inspect.signature(mo))[:120]
                    except Exception:
                        ms[mn] = "()"
            items[n] = {"_kind": "class", "members": ms}
        elif callable(o):
            try:
                items[n] = {"_kind": "func", "sig": str(inspect.signature(o))[:160]}
            except Exception:
                items[n] = {"_kind": "func", "sig": "?"}
    res[s] = items
print(json.dumps(res))
'''
out = call("execute_python", {"code": CODE})
raw = (out.get("result",{}).get("structuredContent") or {}).get("stdout") or ""
try:
    res = json.loads(raw)
except Exception:
    print("RAW:", raw[:1200]); sys.exit(1)
io.open(r"tmp\ida_api_full.json","w",encoding="utf-8").write(json.dumps(res, indent=1, ensure_ascii=False))
tot_f = tot_c = 0
for s, items in res.items():
    if isinstance(items, str): print("%-12s %s" % (s, items)); continue
    fc = sum(1 for v in items.values() if isinstance(v, dict) and v.get("_kind")=="func")
    cc = sum(1 for v in items.values() if isinstance(v, dict) and v.get("_kind")=="class")
    tot_f += fc; tot_c += cc
    print("%-12s funcs=%-3d classes=%-2d  %s" % (s, fc, cc,
          ", ".join(k for k in list(items)[:6])))
print("\nTOTAL funcs=%d classes=%d" % (tot_f, tot_c))
