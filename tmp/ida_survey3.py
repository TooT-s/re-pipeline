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
        line = line.strip()
        if line.startswith("data:"):
            raw = line[5:].strip(); break
    return json.loads(raw)

CODE = r'''
import json
res = {}
for cls in ("Function", "Database", "FunctionChunk", "String", "Xref",
            "Instruction", "FunctionCall", "BasicBlock", "Type", "EntryPoint",
            "idautils", "ida_funcs", "ida_bytes", "ida_name", "ida_typeinf",
            "ida_segment", "ida_entry", "ida_nalt", "ida_ua"):
    try:
        obj = ida_domain
        for part in cls.split("."):
            obj = getattr(obj, part)
        res[cls] = sorted(a for a in dir(obj) if not a.startswith("_"))
    except Exception as e:
        res[cls] = ["ERR " + str(e)[:60]]
print(json.dumps(res))
'''
out = call("execute_python", {"code": CODE})
sc = out.get("result", {}).get("structuredContent") or {}
raw = sc.get("stdout") or ""
try:
    res = json.loads(raw)
except Exception:
    print("RAW:", raw[:800]); sys.exit(1)
for k, v in res.items():
    print("%-14s %3d  %s" % (k, len(v), ", ".join(v[:18])))
io.open(r"tmp\ida_api.json","w",encoding="utf-8").write(json.dumps(res, indent=1))
