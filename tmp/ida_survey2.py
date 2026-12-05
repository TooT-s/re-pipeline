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
def api(cls, name):
    try:
        c = getattr(ida_domain, cls)
        return sorted(a for a in dir(c) if not a.startswith("_"))
    except Exception as e:
        return ["ERR " + str(e)]

for cls in ("Function", "Database", "FunctionChunk", "String", "Xref",
            "Instruction", "FunctionCall", "BasicBlock", "Type", "EntryPoint"):
    res[cls] = api("", cls)
print(json.dumps(res, indent=0))
'''
out = call("execute_python", {"code": CODE})
sc = out.get("result", {})
txt = json.dumps(sc, ensure_ascii=False)
io.open(r"tmp\ida_api.json","w",encoding="utf-8").write(txt)
print(txt[:2500])
