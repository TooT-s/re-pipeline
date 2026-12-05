#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ops/bn_bridge_mcp.py —— 让 MCP 能调用 Binary Ninja 插件（stdio 外壳）。

链路：

    DSH / Claude / Codex  ──stdio MCP──▶  本文件  ──HTTP 127.0.0.1:24643──▶  BN 内的
    `bn_mcp_bridge` 插件（%APPDATA%\\Binary Ninja\\plugins\\bn_mcp_bridge）

为什么不是直连：BN 6.0 自带的 MCP（:24642）只暴露 75 个 bn_* 分析工具，
**没有**调用插件命令 / 执行 Python 的入口。插件命令住在 BN 进程里，
只能由 BN 自己跑，所以中间加一个桥。

权限模型：桥只监听 127.0.0.1，且要求 X-BN-Token；token 在
`%APPDATA%\\Binary Ninja\\bn_bridge_token.txt`（插件首次启动生成）。

工具：
    bn_status        版本 / 许可 / 打开的视图
    bn_commands      当前视图下可用的插件命令（名字 + 描述）
    bn_run_command   按名字执行一个插件命令（可带 address）
    bn_py            在 BN 进程里执行 Python，返回 stdout / result

退出语义：HTTP 不通 = ok:false, stage:"bridge"（BN 没起或桥插件没加载），
不是工具逻辑错误。stdout 只留给 JSON-RPC，日志一律 sys.stderr。
"""

import json
import os
import sys
import urllib.error
import urllib.request

BRIDGE = os.environ.get("BN_BRIDGE_URL", "http://127.0.0.1:24643")
TOKEN_PATH = os.environ.get(
    "BN_BRIDGE_TOKEN_FILE",
    os.path.join(os.environ.get("APPDATA", ""), "Binary Ninja", "bn_bridge_token.txt"),
)
TIMEOUT = float(os.environ.get("BN_BRIDGE_TIMEOUT", "120"))


def _token():
    try:
        with open(TOKEN_PATH, "r", encoding="ascii") as f:
            return f.read().strip()
    except OSError:
        return ""


def _call(path, payload=None):
    url = BRIDGE.rstrip("/") + path
    data = None
    headers = {"X-BN-Token": _token()}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers,
                                 method="POST" if payload is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except Exception:
            return {"ok": False, "stage": "bridge", "error": f"HTTP {exc.code}"}
    except Exception as exc:                            # noqa: BLE001
        return {"ok": False, "stage": "bridge",
                "error": f"{type(exc).__name__}: {exc}",
                "hint": "Binary Ninja 没起，或插件 bn_mcp_bridge 未加载"}


def _import_mcp():
    import mcp.types as types
    from mcp.server import Server
    from mcp.server.stdio import stdio_server
    return types, Server, stdio_server


types, Server, stdio_server = _import_mcp()

TOOLS = [
    types.Tool(
        name="bn_status",
        description="Binary Ninja 当前状态：版本、许可是否已验证、打开的视图列表。",
        inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
    ),
    types.Tool(
        name="bn_commands",
        description="列出当前视图下可用的 Binary Ninja 插件命令（名字与描述）。",
        inputSchema={"type": "object", "properties": {}, "additionalProperties": False},
    ),
    types.Tool(
        name="bn_run_command",
        description="按名字执行一个插件命令。名字取自 bn_commands；address 可选（十六进制字符串或整数）。",
        inputSchema={
            "type": "object",
            "properties": {
                "name": {"type": "string", "description": "插件命令名，例如 'Delink\\\\Export object files'"},
                "address": {"type": ["string", "integer"],
                            "description": "可选地址，命令需要 address 上下文时使用"},
            },
            "required": ["name"],
            "additionalProperties": False,
        },
    ),
    types.Tool(
        name="bn_py",
        description="在 Binary Ninja 进程里执行 Python 并返回 stdout。scope 里预置 bn（binaryninja）、"
                    "view（当前视图）、ctx（PluginCommandContext）。适合调用插件暴露的 Python API。",
        inputSchema={
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "要执行的 Python 代码（表达式或语句）"},
            },
            "required": ["code"],
            "additionalProperties": False,
        },
    ),
]

app = Server("bnbridge", version="0.1.0")


@app.list_tools()
async def _list_tools():
    return TOOLS


@app.call_tool(validate_input=False)
async def _call_tool(name: str, arguments):
    if name == "bn_status":
        out = _call("/status")
    elif name == "bn_commands":
        out = _call("/commands")
    elif name == "bn_run_command":
        out = _call("/command", {"name": arguments.get("name", ""),
                                 "address": arguments.get("address")})
    elif name == "bn_py":
        out = _call("/exec", {"code": arguments.get("code", "")})
    else:
        out = {"ok": False, "error": f"unknown tool: {name}"}
    return [types.TextContent(type="text", text=json.dumps(out, ensure_ascii=False, indent=1))]


async def _main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    import asyncio
    print("[bnbridge] stdio MCP ready", file=sys.stderr)
    asyncio.run(_main())
