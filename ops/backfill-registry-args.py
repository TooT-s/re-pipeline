#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""backfill-registry-args.py —— 从 .claude.json 回填 registry.json 丢失的 args。

背景（2026-12-04 实测）
----------------------
registry.json 里 5 个条目的 `args` 为空，而它们指向 `.claude.json` 时参数是完整的。
`cmd` 是通用启动器（cmd / java / uv），args 空就等于启动一个交互式 shell，
把 stdin 送进来的 JSON-RPC 当成 shell 命令 —— 表现出来是"声明了却调不通"。

为什么不能只看 args 是否为空
----------------------------
radare2 / reaudit / semble / jd-mcp-duo / pyghidra-mcp / ilspy-mcp 的 `cmd`
本身就是完整可执行体，args 空也能正常握手。**空 args 不是判据**，
判据是"这串 cmd+args 能不能真的跑出一个 MCP 服务"。所以本脚本先 probe，
只有 probe 通过（或被显式 --force 接受）的条目才写回。

用法
----
    python ops/backfill-registry-args.py --dry-run     # 只报告，不写
    python ops/backfill-registry-args.py               # 探测通过的才写
    python ops/backfill-registry-args.py --only burp --force

退出码：0 = 无需改动或全部成功；1 = 有条目回填后仍不可用；2 = 用法错
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

REG = os.path.expanduser("~/.dsh/overall-mcp/registry.json")
CLAUDE = os.path.expanduser("~/.claude.json")

INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "probe", "version": "0"}}}
READY = {"jsonrpc": "2.0", "method": "notifications/initialized"}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}


def probe(command, args, env_extra, timeout=45):
    """返回 (ok, tool_count, detail)。ok=True 仅当 tools/list 真回了工具。"""
    cmd = [command] + list(args or [])
    env = dict(os.environ)
    env.update(env_extra or {})
    data = "".join(json.dumps(o) + "\n" for o in (INIT, READY, LIST)).encode()
    try:
        pr = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return False, 0, f"timeout {timeout}s"
    except FileNotFoundError as exc:
        return False, 0, f"missing executable: {exc}"
    n = None
    for line in pr.stdout.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("id") == 2 and "result" in msg:
            n = len(msg["result"].get("tools") or [])
    if n is None:
        return False, 0, f"no tools/list reply (exit={pr.returncode})"
    # 关键：回了 tools/list 但工具数为 0，说明服务起来了、依赖后端没起
    # （burp 就是这样：serverInfo=burp-suite 1.0 但 tools=[]）。
    # 这**不是参数问题**，不能靠回填修 —— 报成 degraded 而不是 ok。
    return (n > 0), n, ("ok" if n else "listens but 0 tools (dependency not running)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--force", action="store_true",
                    help="即使 probe 没拿到工具也写回（仅用于 0 工具但确实监听的条目）")
    ap.add_argument("--timeout", type=int, default=45)
    a = ap.parse_args()

    reg = json.load(open(REG, encoding="utf-8"))
    claude = json.load(open(CLAUDE, encoding="utf-8")).get("mcpServers") or {}
    servers = reg.get("servers") or []

    todo = []
    for s in servers:
        name = s.get("name")
        if a.only and name not in a.only:
            continue
        if s.get("args"):
            continue                                    # 已有 args，不动
        ref = claude.get(name)
        if not ref or not ref.get("args"):
            continue                                    # 源头也没有，无从回填
        if ref.get("command") != s.get("command"):
            print(f"SKIP {name}: command 不同 "
                  f"(registry={s.get('command')!r} claude={ref.get('command')!r})")
            continue
        todo.append((s, ref))

    if not todo:
        print("没有需要回填的条目。")
        return 0

    changed, bad = [], []
    for s, ref in todo:
        name = s["name"]
        ok, n, detail = probe(s.get("command"), ref["args"], ref.get("env"), a.timeout)
        flag = "OK " if ok else ("0TOOL" if "0 tools" in detail else "FAIL ")
        print(f"{flag} {name:16s} args={json.dumps(ref['args'], ensure_ascii=False)[:70]}"
              f"  -> {detail}")
        if not ok and not (a.force and "0 tools" in detail):
            bad.append((name, detail))
            continue
        s["args"] = list(ref["args"])
        if ref.get("env"):
            merged = dict(s.get("env") or {})
            merged.update(ref["env"])
            s["env"] = merged
        changed.append(name)

    if not changed:
        print("\n没有条目通过探测，registry 未改动。")
        return 1 if bad else 0

    print(f"\n将回填 {len(changed)} 个: {', '.join(changed)}")
    if a.dry_run:
        print("(--dry-run，未写盘)")
        return 0 if not bad else 1

    bak = f"{REG}.bak-args-{time.strftime('%Y%m%d-%H%M%S')}"
    shutil.copy2(REG, bak)
    tmp = REG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(reg, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, REG)
    print(f"已写回。备份: {os.path.basename(bak)}")
    if bad:
        print("\n以下条目回填后仍不可用（可能是依赖后端未运行）：")
        for name, detail in bad:
            print(f"  {name}: {detail}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
