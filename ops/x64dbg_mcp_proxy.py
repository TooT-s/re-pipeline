#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ops/x64dbg_mcp_proxy.py —— x64dbg MCP 的瘦身代理（stdio → stdio）。

为什么：`x64dbg-automate` 的 server.py 直连是 **60 工具 / 40.7 KB schema**
（2026-11-05 实测，占本机 MCP schema 总量 53%），而日常真正用的是
内存读写、反汇编、寄存器、断点、步进、跑/停那十几条。

做法（与 `ops/bn_mcp_proxy.py` 同一套路数，只是后端是 stdio 而非 HTTP）：

    1. 工具面收窄到 15 条高频工具，**名字与原生完全一致**（`mcp__x64dbg__read_memory` 不变）
    2. 后端只起一次、常驻一条 MCP 会话；断了下次调用自动重连
    3. 去掉每条的 `outputSchema`（60 条全带，占 20% 体积；结果本来就是文本）
    4. 结果截断（默认 24000 字符，可 per-call 覆盖），**截断必须自曝**
    5. 只读缓存只给"真静态"的三条（见 CACHEABLE），且 **键里含 max_chars**
       —— BN 那次踩的坑（小 max_chars 的截断版被大 max_chars 复用）不重演
    6. 逃生舱 `dbg_call(tool, args)` 可调用全部 60 个原生工具，schema 只有三个字段

**故意不缓存 read_memory / get_register / disassemble**：调试器里内存每毫秒都在变，
用缓存换 schema 是拿正确性换带宽。这里只省 schema，不省"看到的字节"。

注册（DSH cordis.patch.yml，serverName 保持 x64dbg，工具名不变）：

    transport: stdio
    command: D:\\python.exe
    args: ["...\\ops\\x64dbg_mcp_proxy.py"]
    env:
      X64DBG_PATH: ...\\x64dbg.exe      # 后端需要，代理会原样透传
      DBG_MAX_CHARS: "24000"
      DBG_CACHE_TTL: "15"

环境变量：
    DBG_BACKEND_PY    默认 C:\\Users\\20484\\tools\\x64dbg-automate\\Scripts\\python.exe
    DBG_BACKEND_SRV   默认 C:\\Users\\20484\\tools\\x64dbg-mcp\\server.py
    DBG_MAX_CHARS     默认 24000
    DBG_CACHE_TTL     默认 15（秒，0 = 关缓存）
    DBG_CALL_TIMEOUT  默认 120（秒，单次调用的上限）
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
import traceback

import mcp.types as types
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server import Server
from mcp.server.stdio import stdio_server

BACKEND_PY = os.environ.get(
    "DBG_BACKEND_PY",
    r"C:\Users\20484\tools\x64dbg-automate\Scripts\python.exe",
)
BACKEND_SRV = os.environ.get(
    "DBG_BACKEND_SRV",
    r"C:\Users\20484\tools\x64dbg-mcp\server.py",
)
MAX_CHARS = int(os.environ.get("DBG_MAX_CHARS", "24000"))
CACHE_TTL = float(os.environ.get("DBG_CACHE_TTL", "15"))
CALL_TIMEOUT = float(os.environ.get("DBG_CALL_TIMEOUT", "120"))

# 高频面：名字与 x64dbg-automate 原生工具一一对应，语义不翻译、不做二次封装
HOT = [
    # 会话
    "start_session", "connect_to_session", "list_sessions", "get_debugger_status",
    # 断点
    "set_breakpoint", "list_breakpoints",
    # 执行控制
    "go", "pause", "step_over",
    # 状态读写
    "get_register", "read_memory", "write_memory",
    # 分析与求值
    "disassemble", "eval_expression",
    # 万能入口：x64dbg 自己的命令（含插件命令）
    "execute_command",
]

# 只有这三条"真静态"，缓存 15 s 不会骗人
CACHEABLE = {"list_sessions", "get_debugger_status", "list_breakpoints"}

# 写操作（或任何不在 HOT 里的原生调用）→ 缓存整体失效
WRITE_HINT = {
    "start_session", "connect_to_session", "go", "pause", "step_over",
    "set_breakpoint", "write_memory", "execute_command",
}

DBG_CALL = types.Tool(
    name="dbg_call",
    description="逃生舱：直接调用 x64dbg 原生的任意工具（共 60 个）。"
                "dbg_call(tool='list') 返回全部工具名。参数原样透传给后端。",
    inputSchema={
        "type": "object",
        "properties": {
            "tool": {"type": "string", "description": "原生工具名，例如 trace_into / dbg_run_batch / get_memory_map"},
            "args": {"type": "object", "description": "该工具的参数对象（原样透传）"},
            "max_chars": {"type": "integer", "description": "本次返回的截断上限"},
        },
        "required": ["tool"],
        "additionalProperties": False,
    },
)


def log(msg: str) -> None:
    print(f"[x64dbg-proxy] {msg}", file=sys.stderr, flush=True)


def clip(text: str, limit: int) -> str:
    if limit <= 0 or len(text) <= limit:
        return text
    head = text[: limit * 3 // 4]
    tail = text[-(limit // 4):]
    return (
        head
        + f"\n... [capped {limit} of {len(text)} chars; re-call with max_chars={len(text)} for the rest] ...\n"
        + tail
    )


class Backend:
    """独占一条 stdio 后端的常驻会话。

    两个约束（和 bn 代理同一个根因）：

    1. 前端的 stdio server 自己跑一个 anyio task group；把后端客户端会话嵌在里面，
       回包会到不了 stdout（调用完成但回复被吞）。
    2. anyio 的 cancel scope 必须由进入它的同一个 task 退出，所以会话不能散在
       每次调用的协程里。→ 独立线程 + 独立 loop + 单 worker 持有会话。
    """

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._queue: asyncio.Queue | None = None
        self._ready = threading.Event()
        self._cache: dict[str, tuple[float, str]] = {}
        self._thread = threading.Thread(target=self._run_loop, name="x64dbg-mcp-loop", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5)

    # ---------- 线程内 ----------
    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.create_task(self._worker())
        self._loop.run_forever()

    async def _worker(self) -> None:
        self._queue = asyncio.Queue()
        self._ready.set()
        session = None
        cm = None
        while True:
            tool, args, limit, fut = await self._queue.get()
            try:
                if session is None:
                    params = StdioServerParameters(
                        command=BACKEND_PY,
                        args=[BACKEND_SRV],
                        env=os.environ.copy(),      # X64DBG_PATH 等必须原样带给后端
                    )
                    cm = stdio_client(params)
                    streams = await cm.__aenter__()
                    read, write = streams[0], streams[1]
                    session = ClientSession(read, write)
                    await session.__aenter__()
                    await session.initialize()
                    log("backend session established")

                if tool == "__list__":
                    # 分页防御：x64dbg 当前 1 页（60 个），但 r2mcp 就是 2 页 ——
                    # 只读第一页会静默少工具，这里跟 nextCursor 翻完。
                    tools, cursor = [], None
                    while True:
                        res = (await session.list_tools(cursor=cursor)) if cursor \
                            else await session.list_tools()
                        tools.extend(res.tools)
                        cursor = getattr(res, "nextCursor", None)
                        if not cursor or len(tools) > 500:
                            break
                    fut.set_result(tools)
                    continue

                res = await session.call_tool(tool, args)
                text = "\n".join(
                    b.text for b in (res.content or []) if getattr(b, "text", None)
                ) or "(empty result)"
                if getattr(res, "isError", False):
                    text = "ERROR: " + text
                fut.set_result(clip(text, limit))
            except Exception as exc:                        # noqa: BLE001
                had_session = session is not None
                # 区分"后端进程死了/连接断了"与"后端活着但报错"（与 r2 代理同一判据）
                # 2026-11-05 实测：DSH 侧代理抛的是 McpError，类型名不是 ClosedResourceError，
                # 只有 str(exc) 里带 —— 只看类型名会误归成 backend 并给出反向提示。
                gone = (
                    type(exc).__name__ in ("ClosedResourceError", "BrokenResourceError",
                                           "EndOfStream", "ConnectionError")
                    or "ClosedResourceError" in str(exc)
                    or "BrokenResourceError" in str(exc)
                    or "Connection closed" in str(exc)
                )
                log(f"{tool} failed: {type(exc).__name__}: {exc}")
                try:
                    if session is not None:
                        await session.__aexit__(None, None, None)
                    if cm is not None:
                        await cm.__aexit__(None, None, None)
                except Exception:                           # noqa: BLE001
                    pass
                session, cm = None, None
                if not fut.done():
                    fut.set_result(json.dumps(
                        {"ok": False,
                         "stage": "backend-gone" if gone else "backend",
                         "tool": tool,
                         "error": f"{type(exc).__name__}: {exc}",
                         "hint": ("后端进程已退出 / 连接断开；下一次调用会自动重连" if gone
                                  else "x64dbg 没起（下一次调用会拉起并重连）" if not had_session
                                  else "后端返回了错误（参数或状态问题），看 error 字段；"
                                       "别当成 x64dbg 没起")},
                        ensure_ascii=False, indent=1))

    # ---------- 线程外（stdio handler 用） ----------
    def _submit(self, tool: str, args: dict, limit: int, timeout: float):
        import concurrent.futures
        fut: concurrent.futures.Future = concurrent.futures.Future()
        self._loop.call_soon_threadsafe(self._queue.put_nowait, (tool, args, limit, fut))
        return fut.result(timeout=timeout)

    def _key(self, tool: str, args: dict, limit: int) -> str:
        # limit 进键：裁剪在入缓存之前，否则小的截断版会被大的复用（bn 代理 2026-11-05 的教训）
        return tool + "|" + json.dumps(args, sort_keys=True, ensure_ascii=False) + "|" + str(limit)

    def call_sync(self, tool: str, args: dict | None = None,
                  max_chars: int | None = None) -> str:
        args = args or {}
        limit = MAX_CHARS if max_chars is None else int(max_chars)
        key = self._key(tool, args, limit)

        if tool in CACHEABLE and CACHE_TTL > 0:
            hit = self._cache.get(key)
            if hit and time.time() - hit[0] < CACHE_TTL:
                return hit[1]
        elif tool in WRITE_HINT or tool not in CACHEABLE:
            self._cache.clear()

        text = self._submit(tool, args, limit, CALL_TIMEOUT)
        if tool in CACHEABLE and CACHE_TTL > 0:
            self._cache[key] = (time.time(), text)
        return text

    def native_tools(self) -> list:
        try:
            res = self._submit("__list__", {}, 0, 60)
            return res if isinstance(res, list) else []
        except Exception as exc:                            # noqa: BLE001
            log(f"tools/list failed: {exc}")
            return []


backend = Backend()
app = Server("x64dbg-proxy", version="1.0.0")

_tools_cache: list[types.Tool] | None = None


def _narrow(native: list) -> list[types.Tool]:
    """按 HOT 白名单裁剪，并去掉 outputSchema（结果本来就是文本）。"""
    want = {n: i for i, n in enumerate(HOT)}
    picked = []
    for t in native:
        if t.name not in want:
            continue
        try:
            picked.append(types.Tool(
                name=t.name,
                description=t.description,
                inputSchema=t.inputSchema,
                outputSchema=None,
            ))
        except Exception:                                   # noqa: BLE001
            picked.append(t)
    picked.sort(key=lambda t: want.get(t.name, 999))
    picked.append(DBG_CALL)
    return picked


@app.list_tools()
async def _list_tools():
    global _tools_cache
    if _tools_cache is None:
        native = await asyncio.to_thread(backend.native_tools)
        if not native:
            # 后端还没起：先给出逃生舱，别让整个工具面消失
            log("native tools unavailable; serving dbg_call only")
            return [DBG_CALL]
        _tools_cache = _narrow(native)
        log(f"narrowed {len(native)} native tools -> {len(_tools_cache)}")
    return _tools_cache


@app.call_tool(validate_input=False)
async def _call_tool(name: str, arguments):
    a = arguments or {}
    try:
        if name == "dbg_call":
            target = (a.get("tool") or "").strip()
            if not target:
                raise ValueError("tool is required")
            if target == "list":
                native = await asyncio.to_thread(backend.native_tools)
                text = json.dumps(sorted(t.name for t in native), ensure_ascii=False, indent=1)
            else:
                text = await asyncio.to_thread(
                    backend.call_sync, target, a.get("args") or {}, a.get("max_chars"))
        elif name in HOT:
            text = await asyncio.to_thread(backend.call_sync, name, a, a.get("max_chars"))
        else:
            text = json.dumps({"ok": False, "stage": "proxy",
                               "error": f"unknown tool: {name}; use dbg_call for the other 45 native tools"},
                              ensure_ascii=False)
    except Exception as exc:                                # noqa: BLE001
        text = json.dumps({"ok": False, "stage": "proxy", "tool": name,
                           "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False)
    return [types.TextContent(type="text", text=text)]


async def _main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    log(f"starting; backend={BACKEND_SRV} max_chars={MAX_CHARS} ttl={CACHE_TTL}")
    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        pass
    except Exception:                                       # noqa: BLE001
        traceback.print_exc()
        sys.exit(1)
