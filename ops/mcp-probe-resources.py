#!/usr/bin/env python3
"""MCP stdio probe #2: initialize, then resources/list + resources/templates/list."""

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


def probe(cmd, timeout=40):
    proc = subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace", bufsize=1,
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

    threading.Thread(target=reader, daemon=True).start()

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

    out = {}
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "probe2", "version": "1"}}})
        r1 = wait(1, timeout)
        if not r1:
            return {"ok": False, "err": "no initialize"}
        out["serverInfo"] = r1.get("result", {}).get("serverInfo", {})
        out["capabilities"] = r1.get("result", {}).get("capabilities", {})
        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        send({"jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {}})
        r2 = wait(2, timeout)
        out["resources"] = [r.get("uri") for r in (r2 or {}).get("result", {}).get("resources", [])]
        out["resources_error"] = (r2 or {}).get("error")
        send({"jsonrpc": "2.0", "id": 3, "method": "resources/templates/list", "params": {}})
        r3 = wait(3, timeout)
        out["templates"] = [t.get("uriTemplate") for t in (r3 or {}).get("result", {}).get("resourceTemplates", [])]
        out["templates_error"] = (r3 or {}).get("error")
        out["ok"] = True
        return out
    finally:
        try:
            proc.terminate(); proc.wait(timeout=8)
        except Exception:
            try: proc.kill()
            except Exception: pass


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print("usage: mcp-probe-resources.py <command> [args...]")
        sys.exit(2)
    print(json.dumps(probe(args), ensure_ascii=False, indent=2))
