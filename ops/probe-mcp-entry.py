#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""probe-mcp-entry.py —— 用一条真实握手验证某个 MCP server 条目能否启动。

为什么单独一个脚本：本次核查发现 registry.json 里 5 个条目的 args 丢失
（cmd 是 cmd / java / uv 这类通用启动器，args 空就等于启动一个交互式 shell，
把 stdin 的 JSON 当命令执行）。补 args 之前必须先证明"这串参数真能起服务"，
否则只是把一个坏条目换成一个看起来更长的坏条目。

两种传输都要认。registry 里 24 条有 6 条是 streamable-http（jadx-mcp /
ghidra / jeb / ida / algorithm-aide），它们没有 command 也没有 args ——
早先版本只处理 stdio，对这类条目会在 list2cmdline 里
`TypeError: expected str, bytes or os.PathLike object, not NoneType`
崩掉，把"这条本来就没法用 stdio 启动"伪装成一个脚本 bug。
现在按 transport 分流：http 走 POST + Accept: application/json, text/event-stream，
回复可能是 SSE（`event: message` / `data: {...}`）也可能是裸 JSON，两种都解析。

用法：
    python ops/probe-mcp-entry.py --cmd cmd --args '["/c","node","x.js"]'
    python ops/probe-mcp-entry.py --from-claude blitzstrike
    python ops/probe-mcp-entry.py --from-registry blitzstrike
    python ops/probe-mcp-entry.py --url http://127.0.0.1:9425/mcp

退出码：0 = tools/list 拿到工具；1 = 起不来 / 工具数为 0；2 = 用法错
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

INIT = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2024-11-05", "capabilities": {},
               "clientInfo": {"name": "probe", "version": "0"}},
}
READY = {"jsonrpc": "2.0", "method": "notifications/initialized"}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}


def payload() -> bytes:
    return "".join(json.dumps(o) + "\n" for o in (INIT, READY, LIST)).encode()


def _iter_json_objects(text: str):
    """从 stdio 原始输出里挑 JSON 对象。

    stdio 与 SSE 的差别只在包装：SSE 每行是 `data: {...}`，stdio 是裸行。
    统一剥掉 `data:` 前缀再 json.loads，两种形状都能吃。
    """
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            line = line[5:].strip()
        if not line.startswith("{"):
            continue
        try:
            yield json.loads(line)
        except ValueError:
            continue


def load_entry(path: str, name: str) -> dict:
    d = json.load(open(path, encoding="utf-8"))
    if isinstance(d.get("servers"), list):                 # registry.json
        for s in d["servers"]:
            if s.get("name") == name:
                return {"command": s.get("command"), "args": s.get("args") or [],
                        "env": s.get("env") or {}, "url": s.get("url"),
                        "transport": s.get("transport") or "stdio"}
    for s in (d.get("mcpServers") or {}).items():           # .claude.json
        if s[0] == name:
            return {"command": s[1].get("command"), "args": s[1].get("args") or [],
                    "env": s[1].get("env") or {}, "url": s[1].get("url"),
                    "transport": s[1].get("type") or "stdio"}
    raise KeyError("%s 不在这里: %s" % (name, path))


def _report(names, note=""):
    if names:
        print("OK  %d tools: %s%s" % (
            len(names), ", ".join(n for n in names[:12]),
            " ..." if len(names) > 12 else ""))
        return 0
    # 能连上但 0 个工具 —— 服务活着、依赖没起来。这不是"参数错"，
    # 报成 OK 会让 backfill 把坏条目当好的写回，所以必须是 1 但说清楚。
    print("FAIL listens but 0 tools" + (" (%s)" % note if note else ""))
    return 1


def probe_stdio(command, args, env_extra, timeout) -> int:
    if not command:
        print("FAIL transport=stdio 但 command 为空（条目本身不完整）")
        return 1
    cmd = [command] + list(args or [])
    env = dict(os.environ)
    env.update(env_extra or {})
    try:
        pr = subprocess.run(cmd, input=payload(), capture_output=True,
                            timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        print("TIMEOUT %ss: %s" % (timeout, " ".join(cmd)[:120]))
        return 1
    except FileNotFoundError as exc:
        print("MISSING executable: %s" % exc)
        return 1

    names = []
    for msg in _iter_json_objects(pr.stdout.decode("utf-8", "replace")):
        if msg.get("id") == 2 and "result" in msg:
            names = [t.get("name") for t in msg["result"].get("tools") or []]
    if names:
        return _report(names)
    err = pr.stderr.decode("utf-8", "replace").strip().splitlines()
    print("FAIL exit=%s stdout=%dB" % (pr.returncode, len(pr.stdout)))
    for line in err[-4:]:
        print("   stderr:", line[:200])
    return 1


def _post(url, body, session=None, timeout=30):
    data = json.dumps(body).encode()
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if session:
        headers["Mcp-Session-Id"] = session
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.headers, r.read().decode("utf-8", "replace")


def probe_http(url, timeout) -> int:
    if not url:
        print("FAIL transport=http 但 url 为空（条目本身不完整）")
        return 1
    try:
        hdrs, _ = _post(url, INIT, timeout=timeout)
    except urllib.error.HTTPError as exc:
        print("FAIL %s HTTP %s: %s" % (url, exc.code, exc.reason))
        return 1
    except Exception as exc:                       # 连不上 / DNS / 拒绝
        print("FAIL %s %s: %s" % (url, type(exc).__name__, str(exc)[:120]))
        return 1
    # 服务端可能在建会话时回 Mcp-Session-Id，后续请求必须带回去。
    session = hdrs.get("Mcp-Session-Id") or hdrs.get("mcp-session-id")
    try:
        _post(url, READY, session=session, timeout=timeout)
    except Exception:
        pass                                       # 通知没回包是正常的
    try:
        _, body = _post(url, LIST, session=session, timeout=timeout)
    except urllib.error.HTTPError as exc:
        print("FAIL %s tools/list HTTP %s: %s" % (url, exc.code, exc.reason))
        return 1
    except Exception as exc:
        print("FAIL %s tools/list %s: %s" % (url, type(exc).__name__, str(exc)[:120]))
        return 1

    names = []
    for msg in _iter_json_objects(body):
        if msg.get("id") == 2 and "result" in msg:
            names = [t.get("name") for t in msg["result"].get("tools") or []]
    return _report(names, note=url)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cmd")
    ap.add_argument("--args", help="JSON 数组字符串")
    ap.add_argument("--url", help="streamable-http 端点")
    ap.add_argument("--from-claude")
    ap.add_argument("--from-registry")
    ap.add_argument("--timeout", type=int, default=45)
    a = ap.parse_args()

    if a.from_claude or a.from_registry:
        name = a.from_claude or a.from_registry
        path = (os.path.expanduser("~/.claude.json") if a.from_claude
                else os.path.expanduser("~/.dsh/overall-mcp/registry.json"))
        e = load_entry(path, name)
        # transport 优先：url 存在就走 http，即使 transport 字段缺失。
        if (e.get("transport") or "").startswith(("streamable", "http", "sse")) or e.get("url"):
            return probe_http(e["url"], a.timeout)
        return probe_stdio(e["command"], e["args"], e["env"], a.timeout)
    if a.url:
        return probe_http(a.url, a.timeout)
    if a.cmd:
        return probe_stdio(a.cmd, json.loads(a.args or "[]"), {}, a.timeout)
    print("需要 --cmd/--args、--url，或 --from-claude/--from-registry NAME")
    return 2


if __name__ == "__main__":
    sys.exit(main())
