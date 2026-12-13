#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ops/stack_mcp.py —— 逆向栈的**单一出口**（stdio MCP），给 DSH 用。

为什么要它
    现在 DSH 里注册了 8 个 MCP（jeb / r2 / x64dbg / bn / bnbridge / retools / reaudit …），
    常驻 schema 约 37 KB，而且每加一个后端就要改一次 cordis.patch.yml。
    这个聚合器把它们收成**一个**服务器、**四个**工具（schema ~2 KB）：

        stack_list(backend?)        列后端 / 列某后端的工具名（不含 schema）
        stack_help(backend, tool)   按需取某个工具的 inputSchema（懒加载正确用法）
        stack_call(backend, tool, args, max_chars?)
                                    转发一次调用
        stack_chain(steps[])        顺序执行多步（如 r2: open→analyze→list），遇错即停

    这正好符合本机 DSH 的硬约束（`tools/list` 只在激活时拉一次，不处理 list_changed）：
    工具面是**静态的 4 个**，能力靠参数展开，不靠动态注册。

后端（懒连接：第一次用到才连；**端口一律现发现，本文件不含端口常量**）
    jeb       http+discover    headless 或 GUI 托管，端口来自启动参数
    jadx      http+discover    jadx-mcp-server 桥
    decx      http+discover    jadx-gui JVM 内的 DECX MCP Server
    ida       http+discover    官方 Hex-Rays ida-mcp（idalib 形态）
    burp      stdio+discover   mcp-proxy-all.jar 把 Burp 的 legacy http+sse 桥成 stdio
    bn        stdio            ops/bn_mcp_proxy.py          （15）
    bnbridge  stdio            ops/bn_bridge_mcp.py         （4）
    r2        stdio            ops/radare2_mcp_proxy.py     （43）
    x64dbg    stdio            ops/x64dbg_mcp_proxy.py      （16，需 X64DBG_PATH）
    retools   stdio            ops/re-mcp.py                （5，证据台账/IDA 批处理）
    reaudit   stdio            re-audit-mcp.exe             （6，静态初筛）
    cli-*     cli              ops/cli_backends.py          （7 个后端，见那个文件）

    端口发现（ops/re_discover.py）：进程反查 + 命令行抠端口 + 真实 MCP 握手 +
    端口段兜底 + 重试。判活标准是 **MCP initialize 往返**，不是 TCP connect ——
    jadx-gui 的 25419/8791 都能连但不是 MCP。发现失败会给带诊断的错误，而不是
    "连接被拒绝"。

约定
    * 结果截断自曝：`... [capped N of M chars; re-call with max_chars=M]`
    * 失败返回 `{"ok": false, "stage": "backend|spawn|timeout|discover", "backend", "tool", "error"}`
    * stdout 只留 JSON-RPC，日志一律 stderr；子进程 stdin 断开（否则会读走协议字节）
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import datetime
import importlib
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

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", newline="\n")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

HERE = os.path.dirname(os.path.abspath(__file__))
PYW = os.environ.get("STACK_PY", r"D:\python.exe")
RE_AUDIT_MCP = r"C:\Users\20484\tools\re-venv\Scripts\re-audit-mcp.exe"
JAVA = os.environ.get("STACK_JAVA", r"C:\Users\20484\tools\jdk-21.0.12.1+1\bin\java.exe")
BURP_JAR = os.environ.get(
    "STACK_BURP_JAR", r"C:\Users\20484\tools\burp-mcp-server\libs\mcp-proxy-all.jar")
DEFAULT_MAX = int(os.environ.get("STACK_MAX_CHARS", "24000"))

BACKENDS: dict[str, dict] = {
    # ── HTTP 后端：端点一律交给 ops/re_discover.py，本文件**不写任何端口** ────
    #
    # 2026-12-03 的教训（用户当场指出）：JEB 不是"只有 8425 / 9425 两种形态"，
    # 它的端口是启动时给 JebMcpBoot 的参数，历史上还出现过 8425（见
    # jeb-tools/mcp-server.log 与 run-main.log 的 "MCP ready at ...:8425"），
    # 今天是 9425。同理 jadx 插件端口存在 Java 偏好里可被改、Burp 的扩展端口
    # 是 UI 里填的、BN 的两个端口来自设置。任何写死的端口早晚与现场不符 ——
    # 而写死的代价不是"慢"，是**后端明明活着却被报成没在监听**。
    #
    # 所以现在只声明「怎么找到它」（discover=<re_discover.SPECS 的键>），
    # 端口由 psutil 反查进程 + 命令行抠端口 + 真实 MCP 握手 + 重试得到。
    "jeb": {
        "kind": "http",
        "discover": "jeb",
        "timeout": 180,
        # 2026-12-12 实测更正：headless 就报 **32 个工具且含 open_project**，
        # 不再是旧文档写的「headless 27 / GUI 33」。JebMcpServer 用 bind 主机名
        # 是否回环决定注册那 5 个写工具，headless 绑 127.0.0.1 因此全都在。
        # 真正的分支是 **回环 vs 非回环**，不是 headless vs GUI —— 写端口和工具数
        # 之前先 `python jeb-tools/jeb.py --port <p> tools` 数一遍。
        "note": ("JEB MCP：实测 32 工具含 open_project（headless 与 GUI 同；真正分支是 "
                 "bind 是否回环而非启动形态）；端口由启动参数决定，自动发现"),
    },
    "jadx": {
        "kind": "http",
        "discover": "jadx_bridge",
        "timeout": 180,
        "note": "jadx-mcp-server 桥（--http）；插件本身在 jadx-gui 的 JVM 里，自动发现",
    },
    "decx": {
        "kind": "http",
        "discover": "decx",
        "timeout": 180,
        "note": "DECX MCP Server（jadx-gui JVM 内的另一套 Android 接口），自动发现",
    },
    "r2": {
        "kind": "stdio",
        "cmd": [PYW, os.path.join(HERE, "radare2_mcp_proxy.py")],
        "timeout": 120,
    },
    "x64dbg": {
        "kind": "stdio",
        "cmd": [PYW, os.path.join(HERE, "x64dbg_mcp_proxy.py")],
        "timeout": 120,
    },
    "bn": {
        "kind": "stdio",
        "cmd": [PYW, os.path.join(HERE, "bn_mcp_proxy.py")],
        "env": {"BN_AUTOSTART": "0"},
        # proxy 自己会去连 BN 原生 MCP；端点同样交给发现层
        "discover_dep": "bn",
        "timeout": 180,
    },
    "bnbridge": {
        "kind": "stdio",
        "cmd": [PYW, os.path.join(HERE, "bn_bridge_mcp.py")],
        "discover_dep": "bnbridge",
        "timeout": 120,
    },
    "retools": {
        "kind": "stdio",
        "cmd": [PYW, os.path.join(HERE, "re-mcp.py")],
        "timeout": 300,
    },
    "reaudit": {
        "kind": "stdio",
        "cmd": [RE_AUDIT_MCP],
        "timeout": 180,
    },
    # 官方 Hex-Rays ida-mcp：端点格式 http://{host}:{port}{path_prefix}/mcp，
    # 由插件决定；本机跑的是 idalib 形态（ida-mcp.exe http --port ...），端口可改。
    "ida": {
        "kind": "http",
        "discover": "ida",
        "timeout": 180,
        "note": "官方 Hex-Rays ida-mcp；idalib 形态无需 IDA GUI，端点自动发现",
    },
    # Burp：扩展是**旧式 HTTP+SSE**（GET / 收 event: endpoint → POST ?sessionId=…
    # 回 202 → 结果从同一条流回来），所以要走 mcp-proxy-all.jar 做 SSE→stdio 桥。
    # 端口在扩展设置里（UserConfig.json），自动发现。
    #
    # 但那个 jar 会把 kotlin-logging / log4j 的 INFO 行写进 **stdout**，而 stdio
    # 传输是行分隔 JSON-RPC —— 客户端 pydantic 一崩，整个后端的会话就死了
    # （实测：`Invalid JSON: expected value at line 1 column 1, input_value=
    # 'kotlin-logging: initiali...y: Slf4jLoggerFactory'`）。所以外面套
    # stdio_guard.py：只放行合法 JSON-RPC 行，其余转 stderr。
    "burp": {
        "kind": "stdio",
        "cmd": [PYW, os.path.join(HERE, "stdio_guard.py"), "--",
                JAVA, "-jar", BURP_JAR, "--sse-url", "{burp_sse}"],
        "discover_dep": "burp",
        "timeout": 180,
        "note": "Burp MCP 扩展（legacy http+sse）经 mcp-proxy-all.jar + stdio_guard 桥接",
    },
}
# CLI 后端（ops/cli_backends.py）—— 走一次性进程，不占常驻会话也不吃 schema。
# 理由见那个文件头：本机 8 个 RE 端口全 DOWN，CLI 是"真能干活"的那一层。
try:
    import cli_backends as _clib
except ImportError:                       # 作为包被 import 时的兜底
    sys.path.insert(0, HERE)
    import cli_backends as _clib

def _sync_cli_backends() -> None:
    """把 cli_backends.py 的最新内容同步进来（mtime 变更即 reload）。

    `import cli_backends` 是进程启动时的事, CLI_BACKENDS 会冻在那一刻。
    实测后果: stack_mcp 进程 02:13 起, 而各驱动的 verb 数在 04:32–05:16 才
    从 14 改到 29, 于是 `stack_list` 一直报旧数字 —— introspection 报过期事实
    比不报更坏(读方无从知道它过期了)。
    `cli_backends` 是纯数据模块(无全局副作用), reload 安全; CLI 子进程是
    一次性的, 每次调用重新 exec, 不受 reload 影响。
    """
    global _CLI_MTIME
    try:
        mtime = os.path.getmtime(_CLI_PATH)
    except OSError:
        return
    if _CLI_MTIME is not None and mtime <= _CLI_MTIME:
        return
    try:
        importlib.reload(_clib)
    except Exception as exc:                  # noqa: BLE001
        log(f"cli_backends reload failed: {type(exc).__name__}: {exc}")
        return
    _CLI_MTIME = mtime
    for _n, _spec in _clib.CLI_BACKENDS.items():
        _row = BACKENDS.get(_n)
        if _row is not None and _row.get("kind") == "cli":
            # 已存在的行只更新会变的两个字段, 不覆盖用户/默认给出的 timeout
            _row["note"] = _spec.get("note", "")
            _row["timeout"] = _spec.get("timeout", 1800)
        else:
            BACKENDS.setdefault(_n, {
                "kind": "cli",
                "timeout": _spec.get("timeout", 1800),
                "note": _spec.get("note", ""),
            })


_CLI_PATH = os.path.join(HERE, "cli_backends.py")
_CLI_MTIME = None
_sync_cli_backends()


def log(msg: str) -> None:
    print(f"[stack] {msg}", file=sys.stderr, flush=True)


def clip(text: str, limit: int) -> tuple[str, bool]:
    if limit <= 0 or len(text) <= limit:
        return text, False
    return (
        text[:limit]
        + f"\n... [capped {limit} of {len(text)} chars; re-call with max_chars={len(text)}] ..."
    ), True


class Worker:
    """每个后端一条常驻会话，跑在自己的线程 + 事件循环里。

    约束和几个代理一样：前端的 stdio server 有自己的 anyio task group，把后端客户端
    会话嵌进去会让回包到不了 stdout；anyio 的 cancel scope 也必须由进入它的同一 task 退出。
    """

    def __init__(self, name: str, spec: dict) -> None:
        self.name = name
        self.spec = spec
        self.port: int | None = None
        self.loop = asyncio.new_event_loop()
        self.queue: asyncio.Queue | None = None
        self.ready = threading.Event()
        self._sessions: dict | None = None
        self._tools: list | None = None
        threading.Thread(target=self._run, name=f"stack-{name}", daemon=True).start()
        self.ready.wait(5)

    # ---------- 线程内 ----------
    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.create_task(self._worker())
        self.loop.run_forever()

    @staticmethod
    def _probe(pc) -> bool:
        import socket as _s
        s = _s.socket(); s.settimeout(1.0)
        try:
            s.connect(tuple(pc))
            return True
        except OSError:
            return False
        finally:
            s.close()

    def _endpoint(self):
        """交给发现层找端点 —— 本文件不含任何端口常量。

        发现失败不抛异常：返回 None，由 _connect 变成一句**带诊断**的错误，
        而不是"连接被拒绝"。错误文本里会说清"哪个发现途径试过、怎么修"。
        """
        key = self.spec.get("discover") or self.spec.get("discover_dep")
        if not key:
            return None
        if getattr(self, "_ep_cache", None) is not None:
            return self._ep_cache
        try:
            import re_discover as _disc
        except ImportError:
            sys.path.insert(0, HERE)
            import re_discover as _disc
        ep = _disc.discover(key, attempts=int(self.spec.get("discover_attempts", 3)))
        if ep:
            self._ep_cache = ep
            self.port = ep.port
            log(f"{self.name}: endpoint {ep.url} via {ep.how}")
        return ep if ep else None

    def _cmd_with_endpoint(self, ep):
        """把 {burp_sse} 之类占位符换成发现到的端点（stdio 桥需要它）。"""
        cmd = list(self.spec["cmd"])
        if ep is None:
            return cmd
        base = ep.url.rstrip("/")
        out = []
        for part in cmd:
            if "{burp_sse}" in part:
                # mcp-proxy-all.jar 要的是 SSE 根地址，不带 /mcp 后缀
                part = part.replace("{burp_sse}", base)
            out.append(part)
        return out

    async def _connect(self):
        spec = self.spec
        ep = self._endpoint() if (spec.get("discover") or spec.get("discover_dep")) else None

        if spec["kind"] == "http":
            if ep is None:
                spec_mod = sys.modules.get("re_discover")
                note = ""
                try:
                    note = spec_mod.SPECS.get(spec.get("discover"), {}).get("note", "")
                except Exception:                            # noqa: BLE001
                    pass
                raise RuntimeError(
                    f"{self.name}: 自动发现失败（进程反查 + 端口段扫描 + 重试都试过了）。"
                    f"{note} 修复：先起后端，或设环境变量 "
                    f"{(spec.get('discover') or '').upper()}_MCP_URL 直接指定端点。")
            from mcp.client.streamable_http import streamablehttp_client
            cm = streamablehttp_client(ep.url)
        else:
            if spec.get("discover_dep") and ep is None:
                raise RuntimeError(
                    f"{self.name}: 依赖的后端没被发现（{spec.get('discover_dep')}），"
                    f"stdio 桥无法拼出 --sse-url。修复：{spec.get('note','')}")
            env = os.environ.copy()
            env.update(spec.get("env") or {})
            env["PYTHONUTF8"] = "1"
            argv = self._cmd_with_endpoint(ep)
            params = StdioServerParameters(command=argv[0], args=argv[1:], env=env)
            cm = stdio_client(params)
        # 审计 F-02: __aenter__ 成功之后、return 之前任何一步抛异常,
        # 旧实现会让 cm/session 既没进 __aexit__ 也没被 close -> 每次重试
        # 泄漏一个孤儿进程(stdio 形态下就是子进程永不退出)。
        # 自己兜住: 失败时把已建立的部分按相反顺序拆掉再原样抛。
        streams = await cm.__aenter__()
        entered_cm = True
        session = None
        try:
            read, write = streams[0], streams[1]
            # read_timeout_seconds 必须在**SDK 侧**兜住, 光靠下面 _submit 的 fut.result
            # 超时只是不再等待, 那个 worker 线程会永久卡在读上 —— 队列里下一个
            # 请求就拿不到执行机会(审计 F-10)。留 10s 余量给上层友好报错。
            session = ClientSession(
                read, write,
                read_timeout_seconds=datetime.timedelta(
                    seconds=max(5, self.spec["timeout"] - 10)))
            await session.__aenter__()
            await session.initialize()
        except BaseException:
            try:
                if session is not None:
                    await session.__aexit__(None, None, None)
            except Exception:                        # noqa: BLE001
                pass
            try:
                if entered_cm:
                    await cm.__aexit__(None, None, None)
            except Exception:                        # noqa: BLE001
                pass
            raise
        log(f"{self.name}: session ready")
        return session, cm

    async def _list(self, session) -> list:
        tools, cursor = [], None
        while True:
            res = await session.list_tools(cursor=cursor) if cursor else await session.list_tools()
            tools.extend(res.tools)
            cursor = getattr(res, "nextCursor", None)
            if not cursor or len(tools) > 500:
                break
        return tools

    async def _worker(self) -> None:
        self.queue = asyncio.Queue()
        self.ready.set()
        session = cm = None
        while True:
            op, payload, fut = await self.queue.get()
            try:
                if session is None:
                    session, cm = await self._connect()
                if op == "list":
                    fut.set_result(await self._list(session))
                    continue
                tool, args = payload
                res = await session.call_tool(tool, args)
                text = "\n".join(
                    b.text for b in (res.content or []) if getattr(b, "text", None)
                ) or "(empty result)"
                if getattr(res, "isError", False):
                    text = "ERROR: " + text
                fut.set_result(text)
            except Exception as exc:                        # noqa: BLE001
                log(f"{self.name}: {type(exc).__name__}: {exc}")
                try:
                    if session is not None:
                        await session.__aexit__(None, None, None)
                    if cm is not None:
                        await cm.__aexit__(None, None, None)
                except Exception:                           # noqa: BLE001
                    pass
                session = cm = None
                if not fut.done():
                    fut.set_result({"ok": False, "stage": "backend", "backend": self.name,
                                    "error": f"{type(exc).__name__}: {exc}"})

    # ---------- 线程外 ----------
    def _submit(self, op: str, payload, timeout: float):
        fut: concurrent.futures.Future = concurrent.futures.Future()
        self.loop.call_soon_threadsafe(self.queue.put_nowait, (op, payload, fut))
        return fut.result(timeout=timeout)

    def tools(self) -> list:
        if self._tools is None:
            res = self._submit("list", None, self.spec["timeout"])
            if isinstance(res, dict):        # 后端不可用：把错误往上抛，别当成工具列表
                raise RuntimeError(res.get("error") or "backend unavailable")
            self._tools = res
        return self._tools

    def call(self, tool: str, args: dict) -> str:
        return self._submit("call", (tool, args), self.spec["timeout"])


WORKERS: dict[str, Worker] = {}


def worker(name: str) -> Worker:
    if name not in BACKENDS:
        raise KeyError(name)
    if name not in WORKERS:
        WORKERS[name] = Worker(name, BACKENDS[name])
    return WORKERS[name]


def _probe_one(name: str, budget: float):
    """带硬预算地探一个后端的工具列表，绝不无限等。

    返回 (ok, tools, error)。失败不回异常 —— 调用方要的是“这个后端现在能不能用”
    这个事实，而不是把异常升给整个 stack_list。
    """
    w = worker(name)                      # 懒启动：只有探到才 spawn
    fut = concurrent.futures.Future()
    w.loop.call_soon_threadsafe(w.queue.put_nowait, ("list", None, fut))
    try:
        res = fut.result(timeout=budget)
    except concurrent.futures.TimeoutError:
        # 注意：只是本次不等了；worker 线程仍在，下次 stack_call 会接上它的队列。
        # 不用 kill 是因为后端的 stdio 会话是常驻资产，杀掉反而让下次更慢。
        return False, None, f"probe timeout >{budget:g}s（后端可能没启动，或需要登录）"
    except Exception as exc:              # noqa: BLE001
        return False, None, f"{type(exc).__name__}: {exc}"
    if isinstance(res, dict):
        return False, None, res.get("error") or "backend unavailable"
    return True, res, ""


app = Server("stack", version="1.0.0")

TOOLS = [
    types.Tool(
        name="stack_list",
        description=(
            "列出后端（不含 schema）。默认**只读注册表、不拉起任何进程**，秒回；"
            "要真实工具名必须显式 probe=true（会真握手，慢且可能超时）。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "backend": {"type": "string", "description": f"后端名，可选：{', '.join(BACKENDS)}"},
                "probe": {
                    "type": "boolean",
                    "description": (
                        "默认 false：只报注册表事实（kind/note/timeout/已启动/是否有缓存），"
                        "不 spawn、不握手。true：真实握手取工具名——慢，且后端不在时逐个等超时。"
                    ),
                },
            },
            "additionalProperties": False,
        },
    ),
    types.Tool(
        name="stack_help",
        description="取某个后端某个工具的 inputSchema（先 help 再 call，别猜参数）。",
        inputSchema={
            "type": "object",
            "properties": {
                "backend": {"type": "string"},
                "tool": {"type": "string"},
            },
            "required": ["backend", "tool"],
            "additionalProperties": False,
        },
    ),
    types.Tool(
        name="stack_call",
        description="调用一个后端工具，返回文本（默认截断 24000 字符，会自曝）。",
        inputSchema={
            "type": "object",
            "properties": {
                "backend": {"type": "string"},
                "tool": {"type": "string"},
                "args": {"type": "object", "description": "该工具参数，原样透传"},
                "max_chars": {"type": "integer"},
            },
            "required": ["backend", "tool"],
            "additionalProperties": False,
        },
    ),
    types.Tool(
        name="stack_chain",
        description="顺序执行多步（如 r2: open_file→analyze→list_functions），遇错即停；每步结果单独截断。",
        inputSchema={
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "description": "每步 {backend, tool, args?, max_chars?}",
                    "items": {
                        "type": "object",
                        "properties": {
                            "backend": {"type": "string"},
                            "tool": {"type": "string"},
                            "args": {"type": "object"},
                            "max_chars": {"type": "integer"},
                        },
                        "required": ["backend", "tool"],
                    },
                },
                "stop_on_error": {"type": "boolean", "description": "默认 true"},
            },
            "required": ["steps"],
            "additionalProperties": False,
        },
    ),
    types.Tool(
        name="stack_reload",
        description=(
            "热加载 stack_mcp 自身（L3 层，即注册表/驱动之外的那一层）。"
            "改完 ops/stack_mcp.py 后调用它即可生效。先回包再动作，所以**本次调用"
            "不会丢**。Windows 上 os.execv 会让宿主管道失效（新镜像起来了但父进程"
            "再写 stdin 报 EINVAL），故 auto 在 Windows 选 exit：干净退出、由宿主"
            "下次调用时重生；代价是要重新 initialize。POSIX 上 auto 选 exec，"
            "会话保留。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "description": "只报告将做什么，不真重载（默认 false）",
                },
                "mode": {
                    "type": "string",
                    "enum": ["auto", "exec", "exit"],
                    "description": (
                        "auto 在 Windows 选 exit、其它平台选 exec。"
                        "exec 原地替换（POSIX 会话保留；Windows 会弄断管道）；"
                        "exit 干净退出由宿主重生。"
                    ),
                },
                "force": {
                    "type": "boolean",
                    "description": "有常驻 stdio 会话时仍强制重载（它们会被丢弃）",
                },
            },
            "additionalProperties": False,
        },
    ),
]


@app.list_tools()
async def _list_tools():
    return TOOLS


def _err(stage: str, message: str, backend: str | None = None, tool: str | None = None) -> str:
    return json.dumps({"ok": False, "stage": stage, "backend": backend, "tool": tool,
                       "error": message}, ensure_ascii=False)


def _looks_failed(text: str) -> bool:
    """判断一段工具输出是不是失败信封。

    为什么需要：MCP 的 `CallToolResult.isError` 是**协议层**的成功/失败位。以前这里
    恒返回 `[TextContent]`，于是 `{"ok": false, "error": "未知后端"}` 和一次正常结果
    在 MCP 层完全同形 —— 客户端只看 isError 的话会把查找失败读成成功，正是本栈
    反复反对的那种"失败被折叠成成功"。

    判据刻意保守：只认顶层的 ok:false，或只有 error 没有 ok 的对象。宁可漏判
    （把某些失败标成成功，客户端仍能从 body 看出来），也不要把一次正常结果标成
    错误，那会让调用方丢掉真实数据。
    """
    if not text or text[0] not in "{[":
        return False
    try:
        doc = json.loads(text)
    except ValueError:
        return False
    if isinstance(doc, list):                       # stack_chain 的逐步结果
        return bool(doc) and all(
            isinstance(s, dict) and s.get("ok") is False for s in doc)
    if not isinstance(doc, dict):
        return False
    if doc.get("ok") is False:
        return True
    if doc.get("ok") is True:
        return False
    # 顶层既没有 ok 也没有 error —— 可能是**按后端分组**的复合结果,
    # 例如 stack_list 在多个后端失败时返回
    #   {"jeb": {"ok": false, "error": "..."}, "ida": {"ok": false, ...}}
    # 审计 F-01: 旧实现 `return "error" in doc and "ok" not in doc` 对这类
    # 结构两个键都没有 -> False, 于是"每个后端都失败"被 MCP 标成成功。
    # 判据: 值里带 ok 键的子结果必须**至少有一个成功**, 全 false 才算失败;
    # 不带 ok 的标量值(耗时/说明)忽略。
    sub = [v for v in doc.values() if isinstance(v, dict) and "ok" in v]
    if sub:
        return all(v.get("ok") is False for v in sub)
    return "error" in doc


# ---------------------------------------------------------------- 热加载 (L3)
# 三层热加载的实测边界(2026-12-05):
#   L1 ops/cli_backends.py  —— _sync_cli_backends() 按 mtime reload, 已经是热的
#   L2 ops/*-batch.py 等驱动 —— 每次调用起一次性子进程, 天生是热的
#   L3 ops/stack_mcp.py 自身 —— 只在进程启动时 import, 改完必须重启  ← 本段补的
#
# L3 用 os.execv 自替换。前提条件已用一个自包含实验验证过
# (tmp/test_execv_session.py 与 tmp/test_execv_zero_loss.py):
#   · stdio 会话能跨 execv 存活: 实测 pid 14052 -> 17572, exec 后**不需要**
#     重新 initialize, tools/call 继续正常应答。
#   · 但"正在处理的那次调用"的响应会丢 —— 因为本次实验里 execv 发生在 send 之前。
#     改成**先回包再 execv** 后 6/6 零丢失。
#
# 真实服务里有个额外约束: MCP SDK 是在 _call_tool **返回之后**才把响应写到
# stdout 的, 所以在 handler 内部无法"先写再 exec"。只能起一个延迟线程, 等回包
# 落地后再替换进程。这是个有界启发式(默认 0.5s, 可用 STACK_RELOAD_DELAY 覆盖),
# 不是严格同步 —— 如实标注, 不假装它是原子的。
_RELOAD_DELAY = float(os.environ.get("STACK_RELOAD_DELAY", "0.5"))


def _drop_inheritable_fds(keep_upto: int = 2) -> list[int]:
    """把 >2 的 fd 标成不可继承, 免得 execv 后把子会话的管道泄漏给新镜像。

    返回被标记的 fd 列表(便于回显)。Windows 没有 fcntl, 但 os.set_inheritable
    两平台都有。
    """
    dropped: list[int] = []
    try:
        soft = os.sysconf("SC_OPEN_MAX") if hasattr(os, "sysconf") else 256
    except (ValueError, OSError):
        soft = 256
    limit = min(int(soft) if soft else 256, 4096)
    for fd in range(keep_upto + 1, limit):
        try:
            if os.get_inheritable(fd):
                os.set_inheritable(fd, False)
                dropped.append(fd)
        except (OSError, ValueError):
            pass            # 该 fd 未打开, 正常
    return dropped


def _do_reload(dry_run: bool = False, mode: str = "auto",
               force: bool = False) -> "types.CallToolResult":
    """回包之后再重载自身。dry_run 只报告将做什么。

    ## 两种模式与 Windows 的实测边界（2026-12-05）

    `exec` —— `os.execv` 原地替换进程。
      · POSIX：真 exec，stdio 会话完整保留，客户端不必重新 initialize。
      · **Windows：会让客户端管道失效。** 实测新镜像确实起来了（子进程 stderr
        打出 `[stack] backends: ...`，reload.log 记下新 pid），但父进程此后
        再写 stdin 就是 `OSError: [Errno 22] Invalid argument` —— CRT 的
        `_execv` 重建进程时没把 asyncio proactor 持有的匿名管道交出去。
        对照组：同机用**同步** stdin 循环的服务 `plain execv` 三种策略全通，
        所以这不是时序问题，是 asyncio/Win32 管道与 exec 的交互限制
        （`tmp/test_asyncio_execv.py` 与 `tmp/test_stack_reload.py`）。

    `exit` —— 回包后 `os._exit(0)`。
      · Windows 上这是**唯一可靠**的一条：进程干净消失，宿主（DSH 的 MCP
        客户端）在下次调用时重生新镜像，新代码生效。
      · 代价：会话不保留，客户端要重新 initialize，已起的 stdio 后端会话丢失。

    所以 `auto` 在 Windows 上选 `exit`、其它平台选 `exec`。宁可让宿主重连，
    也不要留一个活着却写不进去的僵尸进程。
    """
    if mode == "auto":
        mode = "exit" if os.name == "nt" else "exec"
    if mode not in ("exec", "exit"):
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(
                {"ok": False, "stage": "arg",
                 "error": "mode 只能是 auto/exec/exit", "got": mode},
                ensure_ascii=False, indent=1))],
            isError=True)

    script = os.path.abspath(sys.argv[0]) if sys.argv else None
    argv = [sys.executable] + ([script] + list(sys.argv[1:]) if script else [])
    live = sorted(WORKERS)
    payload = {
        "ok": True,
        "action": "dry_run" if dry_run else "reload",
        "mode": mode,
        "platform": os.name,
        "exec_argv": argv,
        "cwd": os.getcwd(),
        "delay_s": _RELOAD_DELAY,
        "live_stdio_sessions": live,
        "live_stdio_count": len(live),
        "session_preserved": (mode == "exec"),
        "note": {
            "exec": ("本次回包先写出，%.2fs 后 os.execv 自替换。"
                     "POSIX 上会话保留；Windows 上会弄断 stdin 管道。" % _RELOAD_DELAY),
            "exit": ("本次回包先写出，%.2fs 后 os._exit(0)。宿主会在下次调用时"
                     "重生新镜像；Windows 走这条才有保证。" % _RELOAD_DELAY),
        }[mode],
    }

    # 常驻 stdio 会话是子进程管道：exec 会孤立它们，exit 会直接丢掉它们。
    # 默认拒绝并给逃生口，而不是静默泄漏。
    if live and not dry_run and not force:
        payload.update(
            ok=False,
            error="有 %d 个 stdio 常驻会话正在运行，重载会丢弃它们" % len(live),
            hint="确认可丢弃后传 force=true；只想看计划传 dry_run=true",
        )
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(
                payload, ensure_ascii=False, indent=1))],
            isError=True)

    if dry_run:
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=json.dumps(
                payload, ensure_ascii=False, indent=1))],
            isError=False)

    def _fire():
        time.sleep(_RELOAD_DELAY)
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except Exception:                                  # noqa: BLE001
            pass
        try:
            with open(os.path.join(HERE, "reload.log"), "a", encoding="utf-8") as fh:
                fh.write("%s reload pid=%d mode=%s argv=%s\n"
                         % (datetime.datetime.now().isoformat(),
                            os.getpid(), mode, argv))
        except OSError:
            pass
        if mode == "exit":
            os._exit(0)
        os.execv(sys.executable, argv)

    threading.Thread(target=_fire, name="stack-reload", daemon=True).start()
    payload["reloaded"] = True
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(
            payload, ensure_ascii=False, indent=1))],
        isError=False)


@app.call_tool(validate_input=False)
async def _call_tool(name: str, arguments):
    a = arguments or {}

    try:
        if name in ("stack_list", "stack_help", "stack_call", "stack_chain",
                    "stack_reload"):
            # 每次取注册表前先同步 cli_backends.py —— 见 _sync_cli_backends 的注释
            _sync_cli_backends()
        if name == "stack_reload":
            return _do_reload(bool(a.get("dry_run")),
                              str(a.get("mode") or "auto"),
                              bool(a.get("force")))
        if name == "stack_list":
            b = a.get("backend")
            probe = bool(a.get("probe"))
            targets = [b] if b else list(BACKENDS)
            out = {}
            pending: list[str] = []
            for t in targets:
                if t not in BACKENDS:
                    out[t] = {"ok": False, "error": "unknown backend"}
                    continue
                spec = BACKENDS[t]
                kind = spec.get("kind") or "stdio"
                # 2026-12-04 修正（懒加载）：默认**绝不 spawn**。
                # 旧实现在不传 backend 时对 list(BACKENDS) 逐个 await worker(t).tools，
                # 即 20 个后端全部真启动 + 真握手。实测 `stack_list()` 无参数 45s 无回包，
                # 而 `stack_list(backend=reaudit)` 1.0s 返回 —— 一个 introspection 命令
                # 在“先看看有什么”这个最便宜的场合最贵，且它挂在网关里，
                # 任何想先探路的 agent 都会踩。CLI-Anything HARNESS.md 明确要求
                # info/list/status 是 agent 理解当前状态的入口，不该是这个代价。
                started = t in WORKERS
                row = {
                    "kind": kind,
                    "timeout": spec.get("timeout"),
                    "started": started,
                    "note": spec.get("note", ""),
                }
                if kind == "cli":
                    names = _clib.cli_tools(t)
                    row.update(tools=len(names), names=names, probed=True)
                    out[t] = row
                    continue
                cached = WORKERS[t]._tools if started else None
                if cached is not None:
                    # 已握手过：工具名是事实，直接给，不重复 spawn。
                    row.update(tools=len(cached), names=[x.name for x in cached], probed=True)
                    out[t] = row
                    continue
                if probe:
                    out[t] = row          # 先入表：下面统一回填结果，不能等循环结尾
                    pending.append(t)
                    continue
                # 未握手且未要 probe：显式声明“工具名未知”，而不是留空让人读成 0。
                row.update(tools=None, names=None, probed=False,
                           hint="工具名未探测；加 probe=true 或直接 stack_call（会自动启动）")
                out[t] = row

            if pending:
                # 并行握手：串行 20 个后端 × 120~300s 超时最坏可以跑一小时，
                # 而 probe=true 是“我想看工具名”，不是“我想等一小时”。
                budget = float(a.get("probe_timeout") or 20)
                results = await asyncio.gather(*[
                    asyncio.to_thread(_probe_one, t, budget) for t in pending
                ])
                for t, (okp, tl, err) in zip(pending, results):
                    row = out[t]
                    if okp:
                        row.update(tools=len(tl), names=[x.name for x in tl], probed=True)
                    else:
                        row.update(ok=False, probed=False, error=err)
            text = json.dumps(out, ensure_ascii=False, indent=1)

        elif name == "stack_help":
            b, t = a.get("backend"), a.get("tool")
            if not b or not t:
                raise ValueError("backend 和 tool 必填")
            if BACKENDS[b].get("kind") == "cli":
                try:
                    text = json.dumps(_clib.cli_schema(b, t), ensure_ascii=False, indent=1)
                except KeyError:
                    text = _err("lookup", f"没有这个工具: {b}.{t}", b, t)
            else:
                tl = await asyncio.to_thread(worker(b).tools)
                hit = [x for x in tl if x.name == t]
                text = (json.dumps(hit[0].inputSchema, ensure_ascii=False, indent=1)
                        if hit else _err("lookup", f"没有这个工具: {b}.{t}", b, t))

        elif name == "stack_call":
            b, t = a.get("backend"), a.get("tool")
            if not b or not t:
                raise ValueError("backend 和 tool 必填")
            limit = int(a.get("max_chars") or DEFAULT_MAX)
            if BACKENDS[b].get("kind") == "cli":
                res = await asyncio.to_thread(_clib.cli_call, b, t, a.get("args") or {})
                body = json.dumps(res.get("json"), ensure_ascii=False) if res.get("ok") \
                    else json.dumps(res, ensure_ascii=False)
                text, _ = clip(body, limit)
                # verdict 必须透出去: cli_call 的 ok 是二态, 而驱动是 pass/fail/partial
                # 三态。只给 ok 会让消费方把 "partial" 读成 "成功了", 这正是本栈
                # 反对的那种信息丢失。放一个独立字段而不是塞进 body, 免得污染 payload。
                _v = res.get("verdict")
                if _v:
                    text = json.dumps({"verdict": _v, "ok": bool(res.get("ok")),
                                       "result": res.get("json")}, ensure_ascii=False)
                    text, _ = clip(text, limit)
            else:
                raw = await asyncio.to_thread(worker(b).call, t, a.get("args") or {})
                if isinstance(raw, dict):
                    text = json.dumps(raw, ensure_ascii=False)
                else:
                    text, _ = clip(raw, limit)

        elif name == "stack_chain":
            steps = a.get("steps") or []
            if not steps:
                raise ValueError("steps 不能为空")
            stop = a.get("stop_on_error", True)
            results = []
            for i, st in enumerate(steps):
                b, t = st.get("backend"), st.get("tool")
                limit = int(st.get("max_chars") or 8000)
                if not b or not t:
                    results.append({"step": i, "ok": False, "error": "backend/tool 必填"})
                    if stop:
                        break
                    continue
                try:
                    if BACKENDS.get(b, {}).get("kind") == "cli":
                        res = await asyncio.to_thread(_clib.cli_call, b, t, st.get("args") or {})
                        if not res.get("ok"):
                            results.append({"step": i, "backend": b, "tool": t, "ok": False,
                                            "error": res.get("error") or res.get("stage")})
                            if stop:
                                break
                            continue
                        body = json.dumps(res.get("json"), ensure_ascii=False)
                        body, capped = clip(body, limit)
                        _step = {"step": i, "backend": b, "tool": t, "ok": True,
                                 "chars": len(body), "capped": capped, "text": body}
                        if res.get("verdict"):
                            _step["verdict"] = res["verdict"]     # 三态必须透出
                        results.append(_step)
                        continue
                    raw = await asyncio.to_thread(worker(b).call, t, st.get("args") or {})
                    if isinstance(raw, dict):
                        results.append({"step": i, "backend": b, "tool": t,
                                        "ok": False, "error": raw.get("error")})
                        if stop:
                            break
                    else:
                        body, capped = clip(raw, limit)
                        results.append({"step": i, "backend": b, "tool": t, "ok": True,
                                        "chars": len(raw), "capped": capped, "text": body})
                except Exception as exc:                    # noqa: BLE001
                    results.append({"step": i, "backend": b, "tool": t, "ok": False,
                                    "error": f"{type(exc).__name__}: {exc}"})
                    if stop:
                        break
            text = json.dumps(results, ensure_ascii=False, indent=1)

        else:
            text = _err("proxy", f"unknown tool: {name}")

    except KeyError as exc:
        text = _err("lookup", f"未知后端: {exc}")
    except Exception as exc:                                # noqa: BLE001
        text = _err("proxy", f"{type(exc).__name__}: {exc}")

    # isError 是协议层的成功/失败位。不设它，`{"ok": false}` 与正常结果在 MCP 层
    # 完全同形 —— 客户端只看 isError 就会把查找失败读成成功。
    # 只能返回 types.CallToolResult（SDK 的 call_tool 契约），tuple 不被接受。
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        isError=_looks_failed(text),
    )


async def _main():
    log(f"backends: {', '.join(BACKENDS)}  (py={PYW})")
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    try:
        asyncio.run(_main())
    except KeyboardInterrupt:
        pass
    except Exception:                                       # noqa: BLE001
        traceback.print_exc()
        sys.exit(1)
