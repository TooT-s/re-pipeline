# -*- coding: utf-8 -*-
"""通过 ida MCP 的 execute_python 清点 ida_domain 的 Function/Database API。"""
import json, urllib.request, sys, io

def call(name, args, id_=[0]):
    id_[0] += 1
    body = {"jsonrpc": "2.0", "id": id_[0], "method": "tools/call",
            "params": {"name": name, "arguments": args}}
    req = urllib.request.Request("http://127.0.0.1:8737/mcp",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream"})
    r = urllib.request.urlopen(req, timeout=180)
    raw = r.read().decode("utf-8", "replace")
    # SSE 形态可能带 "data: " 前缀
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            raw = line[5:].strip()
            break
    return json.loads(raw)

dbs = call("list_databases", {})
print("DBS:", json.dumps(dbs.get("result", {}).get("structuredContent")
                          or dbs.get("result"), ensure_ascii=False)[:400])
