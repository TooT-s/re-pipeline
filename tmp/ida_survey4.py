# -*- coding: utf-8 -*-
import json, urllib.request, sys, io

def call(tool, args, st=[0]):
    st[0] += 1
    body = {"jsonrpc":"2.0","id":st[0],"method":"tools/call",
            "params":{"name":tool,"arguments":args}}
    req = urllib.request.Request("http://127.0.0.1:8737/mcp",
        data=json.dumps(body).encode(),
        headers={"Content-Type":"application/json",
                 "Accept":"application/json, text/event-stream"})
    raw = urllib.request.urlopen(req, timeout=300).read().decode("utf-8","replace")
    for line in raw.splitlines():
        line=line.strip()
        if line.startswith("data:"): raw=line[5:].strip(); break
    return json.loads(raw)

CODE = r'''
import json, ida_domain
res = {}
res["_top"] = sorted(a for a in dir(ida_domain) if not a.startswith("_"))
# 逐个子模块找 Function/String/Xref 类
for sub in res["_top"]:
    try:
        m = getattr(ida_domain, sub)
        names = sorted(a for a in dir(m) if not a.startswith("_"))
    except Exception:
        continue
    hits = [n for n in names if n in ("Function", "String", "Xref",
            "Instruction", "BasicBlock", "Type", "EntryPoint", "FunctionCall",
            "FunctionChunk", "Segment", "Struct", "Enum")]
    if hits:
        res[sub] = hits
print(json.dumps(res))
'''
out = call("execute_python", {"code": CODE})
sc = out.get("result", {}).get("structuredContent") or {}
raw = sc.get("stdout") or ""
try:
    res = json.loads(raw)
except Exception:
    print("RAW:", raw[:1500]); sys.exit(1)
for k, v in res.items():
    print("%-16s %s" % (k, ", ".join(v) if isinstance(v, list) else v))
io.open(r"tmp\ida_mods.json","w",encoding="utf-8").write(json.dumps(res, indent=1))
