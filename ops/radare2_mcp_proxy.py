#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ops/radare2_mcp_proxy.py —— radare2 MCP 的瘦身代理（stdio → stdio）。

为什么：`r2mcp.exe` 直连是 **43 工具 / 18.0 KB**（2026-11-05 分页实测；
注意它把工具分 **2 页**，只读第一页会误报成 32 个 / 14.3 KB），是本机 schema 的第二大项。
43 条里大半是 `list_*` 枚举，日常真正按"分析→反编译→看交叉引用"用到的只有十几条。

做法：与 `ops/x64dbg_mcp_proxy.py` 同一骨架（前端 stdio、后端 stdio、单 worker 持会话）：
  1. 工具面收窄到 14 条高频工具，**名字与原生完全一致**
  2. 去掉每条 `outputSchema`（结果本来就是文本）
  3. 结果截断（默认 24000 字符，可 per-call 覆盖），截断自曝
  4. 逃生舱 `r2_call(tool, args)` 覆盖全部 43 个原生工具
  5. **默认不做读缓存**（见下）

为什么这里不缓存：r2 是**有状态**的（`open_file` → `analyze` → 查询），
一次 `analyze` 会让所有 `list_*` 结果作废。给这种会话加"15 秒缓存"换不到什么
（r2mcp 本身就在同一条 r2 会话里跑，重复调用本来就毫秒级），却会喂出
"刚 analyze 完还看到旧函数表"的假数据。所以 R2_CACHE_TTL 默认 **0**，
真需要时再显式开（键里含 max_chars，避免 bn 代理那个坑）。

注册（DSH cordis.patch.yml，serverName 保持 radare2，工具名不变）：

    transport: stdio
    command: D:\\python.exe
    args: ["...\\ops\\radare2_mcp_proxy.py"]

环境变量：
    R2_MCP_EXE     默认 C:\\Users\\20484\\tools\\r2mcp\\r2mcp.exe
    R2_MAX_CHARS   默认 24000
    R2_CACHE_TTL   默认 0（秒，0 = 关）
    R2_CALL_TIMEOUT 默认 120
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

BACKEND_EXE = os.environ.get("R2_MCP_EXE", r"C:\Users\20484\tools\r2mcp\r2mcp.exe")
MAX_CHARS = int(os.environ.get("R2_MAX_CHARS", "24000"))
CACHE_TTL = float(os.environ.get("R2_CACHE_TTL", "0"))
CALL_TIMEOUT = float(os.environ.get("R2_CALL_TIMEOUT", "120"))

# 高频面：分析 → 反编译 → 交叉引用 → 字符串/导入导出 → 内存/搜索 → 改名与注释
HOT = [
    "open_file", "close_file", "analyze",
    "list_functions", "decompile_function", "disassemble_function",
    "xrefs_to", "list_strings", "list_imports", "list_exports",
    "hexdump", "search",
    "rename_function", "set_comment",
]

# 默认空：r2 会话有状态，缓存会喂旧数据（见文件头）
CACHEABLE: set[str] = set()

R2_CALL = types.Tool(
    name="r2_call",
    description="逃生舱：直接调用 radare2 原生的任意工具（共 43 个）。"
                "r2_call(tool='list') 返回全部工具名。参数原样透传给后端。",
    inputSchema={
        "type": "object",
        "properties": {
            "tool": {"type": "string",
                     "description": "原生工具名，例如 list_symbols / list_classes / show_info / use_decompiler"},
            "args": {"type": "object", "description": "该工具的参数对象（原样透传）"},
            "max_chars": {"type": "integer", "description": "本次返回的截断上限"},
        },
        "required": ["tool"],
        "additionalProperties": False,
    },
)


def log(msg: str) -> None:
    print(f"[r2-proxy] {msg}", file=sys.stderr, flush=True)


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
    """独占一条 stdio 后端（r2mcp）的常驻会话。

    与 x64dbg / BN 代理同一个约束：前端的 stdio server 有自己的 anyio task group，
    后端客户端会话不能嵌在里面（回包会被吞），且 cancel scope 必须由同一 task 退出
    → 独立线程 + 独立 loop + 单 worker 持会话。
    """

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._queue: asyncio.Queue | None = None
        self._ready = threading.Event()
        self._cache: dict[str, tuple[float, str]] = {}
        self._thread = threading.Thread(target=self._run_loop, name="r2-mcp-loop", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5)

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
                        command=BACKEND_EXE, args=[], env=os.environ.copy())
                    cm = stdio_client(params)
                    streams = await cm.__aenter__()
                    session = ClientSession(streams[0], streams[1])
                    await session.__aenter__()
                    await session.initialize()
                    log("backend session established")

                if tool == "__list__":
                    # r2mcp 的 tools/list 分 2 页（43 个）。只读一页会漏 11 个工具，
                    # 连 r2_call(list) 都会低报 —— 必须跟着 nextCursor 翻完。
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
                # 区分"后端进程死了/连接断了"与"后端活着但报错"：
                # 2026-11-05 实测，杀掉 r2mcp 后首次调用抛 ClosedResourceError，
                # 旧实现把它归成 stage=backend 并提示"别当成 r2 没起"——正好说反。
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
                         "hint": ("后端进程已退出 / 连接断开；下一次调用会自动重连（已实测）" if gone
                                  else "r2mcp 没起（下一次调用会拉起并重连）" if not had_session
                                  else "后端返回了错误（参数或状态问题），看 error 字段；"
                                       "别当成 r2 没起")},
                        ensure_ascii=False, indent=1))

    def _submit(self, tool: str, args: dict, limit: int, timeout: float):
        import concurrent.futures
        fut: concurrent.futures.Future = concurrent.futures.Future()
        self._loop.call_soon_threadsafe(self._queue.put_nowait, (tool, args, limit, fut))
        return fut.result(timeout=timeout)

    def _key(self, tool: str, args: dict, limit: int) -> str:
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
        else:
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
app = Server("radare2-proxy", version="1.0.0")
_tools_cache: list[types.Tool] | None = None


def _narrow(native: list) -> list[types.Tool]:
    want = {n: i for i, n in enumerate(HOT)}
    picked: list[types.Tool] = []
    for t in native:
        if t.name not in want:
            continue
        try:
            picked.append(types.Tool(name=t.name, description=t.description,
                                     inputSchema=t.inputSchema, outputSchema=None))
        except Exception:                                   # noqa: BLE001
            picked.append(t)
    picked.sort(key=lambda t: want.get(t.name, 999))
    picked.append(R2_CALL)
    return picked


@app.list_tools()
async def _list_tools():
    global _tools_cache
    if _tools_cache is None:
        native = await asyncio.to_thread(backend.native_tools)
        if not native:
            log("native tools unavailable; serving r2_call only")
            return [R2_CALL]
        _tools_cache = _narrow(native)
        log(f"narrowed {len(native)} native tools -> {len(_tools_cache)}")
    return _tools_cache


@app.call_tool(validate_input=False)
async def _call_tool(name: str, arguments):
    a = arguments or {}
    try:
        if name == "r2_call":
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
                               "error": f"unknown tool: {name}; use r2_call for the other 29 native tools"},
                              ensure_ascii=False)
    except Exception as exc:                                # noqa: BLE001
        text = json.dumps({"ok": False, "stage": "proxy", "tool": name,
                           "error": f"{type(exc).__name__}: {exc}"}, ensure_ascii=False)
    return [types.TextContent(type="text", text=text)]


async def _main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    log(f"starting; backend={BACKEND_EXE} max_chars={MAX_CHARS} ttl={CACHE_TTL}")
    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        pass
    except Exception:                                       # noqa: BLE001
        traceback.print_exc()
        sys.exit(1)
