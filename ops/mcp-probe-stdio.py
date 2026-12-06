#!/usr/bin/env python3
"""Minimal MCP stdio probe: initialize + tools/list, print serverInfo and tool names."""

try:
    from _utf8 import pin_utf8 as _pin_utf8
except ImportError:  # 以模块方式导入时 ops/ 不在 sys.path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from _utf8 import pin_utf8 as _pin_utf8
_pin_utf8()

import json
import subprocess
import sys
import threading
import time


def probe(cmd, timeout=45):
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    responses = {}

    def reader():
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if isinstance(msg, dict) and "id" in msg:
                responses[msg["id"]] = msg

    th = threading.Thread(target=reader, daemon=True)
    th.start()

    def send(obj):
        proc.stdin.write(json.dumps(obj) + "\n")
        proc.stdin.flush()

    def wait(rid, tmo):
        end = time.time() + tmo
        while time.time() < end:
            if rid in responses:
                return responses[rid]
            time.sleep(0.1)
        return None

    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "probe", "version": "1.0"},
        },
    }
    try:
        send(init)
        r1 = wait(1, timeout)
        if not r1:
            return {"ok": False, "err": "no initialize response", "stderr": read_err(proc)}
        info = r1.get("result", {}).get("serverInfo", {})
        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        # tools/list 是**分页**的：2026-11-05 实测 r2mcp 把 43 个工具分成 2 页，
        # 只读第一页会报成 32 个 / 14.3 KB（低报 11 个工具、8 KB schema）。
        # 所以必须跟着 nextCursor 翻到底 —— 这个探针是整条栈的测量基准，低估会污染所有结论。
        rid, cursor, pages, raw_tools, names = 2, None, 0, [], []
        while True:
            params = {"cursor": cursor} if cursor else {}
            send({"jsonrpc": "2.0", "id": rid, "method": "tools/list", "params": params})
            r = wait(rid, timeout)
            if not r:
                break
            result = r.get("result", {}) or {}
            part = result.get("tools", []) or []
            raw_tools.extend(part)
            names.extend(t.get("name") for t in part)
            pages += 1
            cursor = result.get("nextCursor")
            rid += 1
            if not cursor or pages > 20:
                break
        raw_schema = json.dumps(raw_tools, ensure_ascii=False)
        return {
            "ok": True,
            "serverInfo": info,
            "protocol": r1.get("result", {}).get("protocolVersion"),
            "pages": pages,
            "toolCount": len(names),
            "schemaBytes": len(raw_schema.encode("utf-8")),
            "schemaKB": round(len(raw_schema.encode("utf-8")) / 1024, 1),
            "tools": names,
        }
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=8)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def read_err(proc):
    try:
        proc.terminate()
        _, err = proc.communicate(timeout=5)
        return (err or "")[:1500]
    except Exception:
        return ""


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print("usage: mcp-probe-stdio.py <command> [args...]")
        sys.exit(2)
    res = probe(args)
    print(json.dumps(res, ensure_ascii=False, indent=2))
