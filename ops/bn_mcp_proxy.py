#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ops/bn_mcp_proxy.py —— Binary Ninja MCP 的瘦身代理（stdio → HTTP :24642）。

为什么：BN 6.0 自带的 MCP 直接暴露 **75 个工具、约 59 KB JSON Schema**（≈15K token），
每个请求都要为这份 schema 付费，而其中绝大多数是改类型、建 section、建 struct
这类低频写操作。DL 侧真正用得上的只有十来条。

这个代理做四件事（和 jeb_mcp_proxy.py 同一套路数）：

    1. 工具面收窄到 14 个（schema ≈ 5 KB），命名与原生一一对应，语义不丢
    2. 常驻一条 MCP 会话（initialize 一次），断线自动重连一次
    3. 结果截断（默认 24000 字符，可 per-call 覆盖）—— 反编译大函数不再灌满上下文
    4. 只读调用短缓存（默认 30 s），任何写操作清空缓存

逃生舱：`bn_call(tool, args)` 可以点名调用全部 75 个原生工具，schema 只有两个字段。
所以"瘦身"不损失任何能力，只是把频率低的工具挪到逃生舱后面。

注册（DSH cordis.patch.yml，serverName 保持 binaryninja，工具名不变）：

    transport: stdio
    command: D:\\python.exe
    args: ["...\\ops\\bn_mcp_proxy.py"]

环境变量：
    BN_MCP_URL        默认 http://127.0.0.1:24642/mcp
    BN_AUTOSTART      默认 1；BN 没起时拉起 binaryninja.exe 并等端口
    BN_MAX_CHARS      默认 24000
    BN_CACHE_TTL      默认 30（秒，0 = 关缓存）
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlparse

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from mcp.server import Server
import mcp.types as types

URL = os.environ.get("BN_MCP_URL", "http://127.0.0.1:24642/mcp")
AUTOSTART = os.environ.get("BN_AUTOSTART", "1") not in ("0", "false", "no")
MAX_CHARS = int(os.environ.get("BN_MAX_CHARS", "24000"))
CACHE_TTL = float(os.environ.get("BN_CACHE_TTL", "30"))
BN_EXE = os.environ.get(
    "BN_EXE",
    r"C:\Users\20484\Documents\Default Project\bn_personal\binaryninja.exe",
)

READ_ONLY = {
    "bn_open_item_list", "bn_binary_view_list", "bn_binary_view_triage",
    "bn_function_list", "bn_function_search", "bn_function_decompile",
    "bn_function_disassembly", "bn_function_il", "bn_function_info",
    "bn_function_callers", "bn_function_callees", "bn_function_xrefs_to",
    "bn_function_xrefs_from", "bn_string_list", "bn_symbol_list",
    "bn_memory_read", "bn_analysis_status",
}
WRITE_TOOLS = {
    "bn_open_item_open", "bn_open_item_save", "bn_open_item_close",
    "bn_comment_set", "bn_comment_delete", "bn_symbol_rename", "bn_symbol_define",
    "bn_function_prototype_set", "bn_type_define", "bn_variable_rename",
}


def log(msg: str) -> None:
    print(f"[bn-proxy] {msg}", file=sys.stderr, flush=True)


def clip(text: str, limit: int) -> str:
    if limit <= 0 or len(text) <= limit:
        return text
    head = text[: limit * 3 // 4]
    tail = text[-(limit // 4):]
    return (head + f"\n... [truncated {len(text) - limit} chars; "
                   f"re-call with max_chars={len(text)} for the rest] ...\n" + tail)


def port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=1.0):
            return True
    except OSError:
        return False


def maybe_start_bn() -> None:
    u = urlparse(URL)
    host, port = u.hostname or "127.0.0.1", u.port or 24642
    if port_open(host, port):
        return
    if not AUTOSTART or not os.path.exists(BN_EXE):
        raise RuntimeError(f"Binary Ninja MCP not reachable at {URL}")
    log(f"starting {BN_EXE}")
    subprocess.Popen([BN_EXE], cwd=os.path.dirname(BN_EXE),
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 120
    while time.time() < deadline:
        if port_open(host, port):
            log("BN MCP port is up")
            return
        time.sleep(2)
    raise RuntimeError("Binary Ninja did not open its MCP port within 120s")


class BnProxy:
    """Persistent BN MCP session owned by ONE dedicated task.

    Two constraints shape this design:

    1. The stdio server runs its own anyio task group. Nesting the HTTP client
       session inside it makes the JSON-RPC reply never reach stdout (the call
       completes, the reply is swallowed), so the client gets its own loop/thread.
    2. anyio's cancel scope must be exited by the same task that entered it, so
       the streamable-http context cannot be spread over per-call coroutines.
       A single worker task owns the session; callers hand it work through a
       queue and wait on a concurrent Future.
    """

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._queue: asyncio.Queue | None = None
        self._ready = threading.Event()
        self._cache: dict[str, tuple[float, str]] = {}
        self._thread = threading.Thread(target=self._run_loop, name="bn-mcp-loop", daemon=True)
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
                    await asyncio.get_running_loop().run_in_executor(None, maybe_start_bn)
                    cm = streamablehttp_client(
                        URL, timeout=float(os.environ.get("BN_HTTP_TIMEOUT", "300")))
                    read, write, _ = await cm.__aenter__()
                    session = ClientSession(read, write)
                    await session.__aenter__()
                    await session.initialize()
                if tool == "__list__":
                    res = await session.list_tools()
                    fut.set_result(sorted(t.name for t in res.tools))
                    continue
                res = await session.call_tool(tool, args)
                text = "\n".join(
                    block.text for block in (res.content or []) if getattr(block, "text", None)
                ) or "(empty result)"
                if getattr(res, "isError", False):
                    text = "ERROR: " + text
                fut.set_result(clip(text, limit))
            except Exception as exc:                        # noqa: BLE001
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
                        {"ok": False, "stage": "bridge", "tool": tool,
                         "error": f"{type(exc).__name__}: {exc}",
                         "hint": "BN 没起，或 MCP 会话已失效（下一次调用会重连）"},
                        ensure_ascii=False, indent=1))

    # ---------- sync façade used from the stdio handlers ----------
    def _key(self, tool: str, args: dict, limit: int) -> str:
        # limit 必须进键：裁剪发生在入缓存之前，否则小 max_chars 的截断版会在
        # TTL 内被大 max_chars 的调用复用（2026-11-05 实测：1000 → 24000 仍返回 1074 字符）
        return tool + "|" + json.dumps(args, sort_keys=True, ensure_ascii=False) + "|" + str(limit)

    def _cached(self, key: str) -> str | None:
        if CACHE_TTL <= 0:
            return None
        hit = self._cache.get(key)
        if hit and time.time() - hit[0] < CACHE_TTL:
            return hit[1]
        return None

    def invalidate(self) -> None:
        self._cache.clear()

    def _submit(self, tool: str, args: dict, limit: int, timeout: float):
        import concurrent.futures
        fut: concurrent.futures.Future = concurrent.futures.Future()
        self._loop.call_soon_threadsafe(self._queue.put_nowait, (tool, args, limit, fut))
        return fut.result(timeout=timeout)

    def call_sync(self, tool: str, args: dict | None = None,
                  max_chars: int | None = None) -> str:
        args = args or {}
        limit = MAX_CHARS if max_chars is None else max_chars
        key = self._key(tool, args, limit)
        cached = self._cached(key)
        if cached is not None:
            return cached
        text = self._submit(tool, args, limit, float(os.environ.get("BN_CALL_TIMEOUT", "240")))
        if tool in WRITE_TOOLS or tool not in READ_ONLY:
            self.invalidate()
        elif key:
            self._cache[key] = (time.time(), text)
        return text

    def native_names(self) -> list[str]:
        try:
            return self._submit("__list__", {}, 0, 60)
        except Exception as exc:                            # noqa: BLE001
            return [f"(unavailable: {exc})"]


proxy = BnProxy()


async def C(tool: str, args: dict | None = None, max_chars: int | None = None) -> str:
    """Handlers await this; the blocking session work happens off-loop."""
    return await asyncio.to_thread(proxy.call_sync, tool, args, max_chars)
app = Server("binaryninja-proxy", version="1.0.0")


def T(name: str, description: str, props: dict, required: list[str] | None = None) -> types.Tool:
    schema = {"type": "object", "properties": props, "additionalProperties": False}
    if required:
        schema["required"] = required
    return types.Tool(name=name, description=description, inputSchema=schema)


TOOLS = [
    T("bn_status", "BN 状态：打开的条目与二进制视图（文件名/架构/函数数）。新会话先调它。", {}),
    T("bn_open", "在 BN 里打开文件/数据库/项目并激活推荐的视图。",
      {"path": {"type": "string", "description": "绝对路径"},
       "kind": {"type": "string", "enum": ["auto", "file", "project"], "default": "auto"}},
      ["path"]),
    T("bn_list", "列出打开的条目与视图（含 view 句柄）。", {}),
    T("bn_triage", "当前视图的快速概览：入口、段、节、符号、函数、字符串计数。", {}),
    T("bn_functions", "函数列表；给 query 则按名字子串搜索。",
      {"query": {"type": "string", "description": "名字子串（不区分大小写）"},
       "limit": {"type": "integer", "default": 100}}),
    T("bn_decompile", "反编译一个函数为 Pseudo C（按 max_chars 截断）。",
      {"function": {"type": "string", "description": "函数起始地址或符号，如 0x140001300 或 main"},
       "limit": {"type": "integer", "default": 600},
       "max_chars": {"type": "integer", "description": "覆盖默认截断长度"}},
      ["function"]),
    T("bn_disasm", "反汇编一个函数（按 max_chars 截断）。",
      {"function": {"type": "string"},
       "limit": {"type": "integer", "default": 600},
       "max_chars": {"type": "integer"}},
      ["function"]),
    T("bn_il", "渲染一个函数的 IL。level=hlil|mlil|llil|lifted。",
      {"function": {"type": "string"},
       "level": {"type": "string", "enum": ["hlil", "mlil", "llil", "lifted"], "default": "hlil"},
       "limit": {"type": "integer", "default": 600},
       "max_chars": {"type": "integer"}},
      ["function"]),
    T("bn_xrefs", "调用关系：callers（谁调它）/ callees（它调谁）/ both。",
      {"function": {"type": "string"},
       "direction": {"type": "string", "enum": ["callers", "callees", "both"], "default": "callers"},
       "limit": {"type": "integer", "default": 200}},
      ["function"]),
    T("bn_strings", "当前视图的字符串；可给 query 过滤。",
      {"query": {"type": "string"}, "limit": {"type": "integer", "default": 200}}),
    T("bn_symbols", "符号列表；可给 query 过滤。",
      {"query": {"type": "string"}, "limit": {"type": "integer", "default": 200}}),
    T("bn_read", "按地址读字节（hex + base64）。length 最大 65536。",
      {"address": {"type": ["string", "integer"]}, "length": {"type": ["string", "integer"]}},
      ["address", "length"]),
    T("bn_comment", "在地址上写注释。",
      {"address": {"type": ["string", "integer"]}, "text": {"type": "string"}},
      ["address", "text"]),
    T("bn_rename", "重命名符号（函数/数据）。",
      {"address": {"type": ["string", "integer"]},
       "name": {"type": "string", "description": "新名字"}},
      ["address", "name"]),
    T("bn_call", "逃生舱：直接调用 BN 的任一原生工具（共 75 个，名字见 bn_call(tool='list')）。",
      {"tool": {"type": "string", "description": "原生工具名，例如 bn_type_list；'list' 返回全部名字"},
       "args": {"type": "object", "description": "原样参数对象"},
       "max_chars": {"type": "integer"}},
      ["tool"]),
]


@app.list_tools()
async def _list_tools():
    return TOOLS


async def _native_names() -> list[str]:
    try:
        return await asyncio.to_thread(proxy.native_names)
    except Exception as exc:                                # noqa: BLE001
        return [f"(unavailable: {exc})"]


@app.call_tool(validate_input=False)
async def _call_tool(name: str, arguments):
    a = arguments or {}

    if name == "bn_status":
        out = await C("bn_open_item_list", {})
        views = await C("bn_binary_view_list", {"limit": 50})
        text = out + "\n\n" + views

    elif name == "bn_list":
        items = await C("bn_open_item_list", {"limit": 50})
        views = await C("bn_binary_view_list", {"limit": 100})
        text = items + "\n\n" + views

    elif name == "bn_open":
        text = await C("bn_open_item_open",
                                {"path": a["path"], "kind": a.get("kind", "auto"), "setActive": True})
        proxy.invalidate()

    elif name == "bn_triage":
        text = await C("bn_binary_view_triage", {})

    elif name == "bn_functions":
        if a.get("query"):
            text = await C("bn_function_search",
                                    {"query": a["query"], "limit": int(a.get("limit", 100))})
        else:
            text = await C("bn_function_list", {"limit": int(a.get("limit", 100))})

    elif name == "bn_decompile":
        text = await C("bn_function_decompile",
                                {"function": a["function"], "limit": int(a.get("limit", 600))},
                                a.get("max_chars"))

    elif name == "bn_disasm":
        text = await C("bn_function_disassembly",
                                {"function": a["function"], "limit": int(a.get("limit", 600))},
                                a.get("max_chars"))

    elif name == "bn_il":
        text = await C("bn_function_il",
                                {"function": a["function"], "level": a.get("level", "hlil"),
                                 "limit": int(a.get("limit", 600))},
                                a.get("max_chars"))

    elif name == "bn_xrefs":
        direction = a.get("direction", "callers")
        limit = int(a.get("limit", 200))
        parts = []
        if direction in ("callers", "both"):
            parts.append("== callers ==\n" + await C(
                "bn_function_callers", {"function": a["function"], "limit": limit}))
        if direction in ("callees", "both"):
            parts.append("== callees ==\n" + await C(
                "bn_function_callees", {"function": a["function"], "limit": limit}))
        text = "\n\n".join(parts)

    elif name == "bn_strings":
        args = {"limit": int(a.get("limit", 200))}
        if a.get("query"):
            args["query"] = a["query"]
        text = await C("bn_string_list", args)

    elif name == "bn_symbols":
        args = {"limit": int(a.get("limit", 200))}
        if a.get("query"):
            args["query"] = a["query"]
        text = await C("bn_symbol_list", args)

    elif name == "bn_read":
        text = await C("bn_memory_read",
                                {"address": a["address"], "length": a["length"]})

    elif name == "bn_comment":
        text = await C("bn_comment_set",
                                {"comment": a["address"], "text": a["text"]})

    elif name == "bn_rename":
        text = await C("bn_symbol_rename",
                                {"symbol": a["address"], "newName": a["name"]})

    elif name == "bn_call":
        tool = a.get("tool", "")
        if tool == "list":
            names = await _native_names()
            text = json.dumps(names, ensure_ascii=False, indent=1)
        else:
            text = await C(tool, a.get("args") or {}, a.get("max_chars"))

    else:
        text = f"unknown tool: {name}"

    return [types.TextContent(type="text", text=text)]


async def _main():
    from mcp.server.stdio import stdio_server
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    log(f"starting; target={URL} autostart={AUTOSTART} max_chars={MAX_CHARS} ttl={CACHE_TTL}")
    asyncio.run(_main())

