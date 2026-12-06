#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
通用 stdio MCP 调用器 —— initialize + notifications/initialized + tools/call,打印结果 JSON。

为什么需要它:
  `mcp-probe-stdio.py` 只做握手与 tools/list,验证不了"工具真跑一次会返回什么"。
  跨入口等价性(CLI 与 MCP 对同一目标产出是否一致)需要真调一次工具,
  而 MCP 是 stdio、不是 HTTP,没法用 Invoke-WebRequest 打。

用法:
    python ops\\mcp-call.py <server-cmd> [server-args...] -- <tool> [args-json]

  例:
    D:\\python.exe ops\\mcp-call.py D:\\python.exe ops\\re-mcp.py \\
        -- re_triage '{"path":"C:\\\\x\\\\a.exe"}'

输出:
    成功 → 工具返回的 JSON(优先解析 content[0].text 里的 JSON,否则原样数组)
    失败 → {"ok":false,"error":...} 且退出码 1

退出码:0 成功 / 1 工具报错 / 2 用法错 / 3 握手失败
"""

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


def call(cmd, tool, arguments, timeout=300):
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
                continue          # 非 JSON 行:不是我们的（日志漏出会在这里显形）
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
            if proc.poll() is not None:
                return None
            time.sleep(0.05)
        return None

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "mcp-call", "version": "1"},
        }})
        if not wait(1, 30):
            return {"ok": False, "error": "no initialize response", "stage": "handshake"}, 3

        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": tool, "arguments": arguments,
        }})
        resp = wait(2, timeout)
        if resp is None:
            return {"ok": False, "error": "no tools/call response", "stage": "timeout"}, 1

        if "error" in resp:
            return {"ok": False, "error": resp["error"], "stage": "rpc"}, 1

        result = resp.get("result", {})
        if result.get("isError"):
            return {"ok": False, "error": result, "stage": "tool"}, 1

        # 优先取 content[0].text 里的 JSON（我们的 server 就是这么回的）
        content = result.get("content") or []
        if content and isinstance(content[0], dict):
            text = content[0].get("text")
            if isinstance(text, str):
                try:
                    return json.loads(text), 0
                except Exception:
                    return {"ok": True, "text": text}, 0
        return result, 0
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=8)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def main(argv):
    if "--" not in argv:
        print(__doc__)
        return 2
    split = argv.index("--")
    server = argv[:split]
    rest = argv[split + 1:]
    if not server or not rest:
        print("用法: mcp-call.py <cmd> [args...] -- <tool> [args-json]", file=sys.stderr)
        return 2

    tool = rest[0]
    raw = rest[1] if len(rest) > 1 else "{}"
    # '@<file>' 从文件读参数 JSON —— 绕开 Windows 命令行引号地狱(PowerShell 传参时
    # 嵌套引号极易被吃掉)。用例里一律走这条。
    if raw.startswith("@"):
        path = raw[1:]
        try:
            with open(path, encoding="utf-8") as fh:
                arguments = json.load(fh)
        except Exception as exc:
            print("读取 args 文件失败 %s: %s" % (path, exc), file=sys.stderr)
            return 2
    else:
        try:
            arguments = json.loads(raw)
        except Exception as exc:
            print("args 不是合法 JSON: %s" % exc, file=sys.stderr)
            return 2

    payload, code = call(server, tool, arguments)
    print(json.dumps(payload, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
