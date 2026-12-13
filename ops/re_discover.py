#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""re_discover.py —— 逆向后端的**端口与端点发现**，不写死任何端口。

为什么要有这一层
----------------
2026-12-03 的教训：`stack_mcp.py` 把 jeb 的端口写死成 8425，而实际在听的是
9425（headless）；于是"后端明明活着"被报成"没在监听"。同类问题在 jadx
（8650/8651 → 18650/18651）、BN（24642/24643）、Burp（9876）、IDA（8737）
上完全一样 —— 这些端口都来自**安装时的选择**，不是接口契约。

而且端口会变：JEB 的 headless 与 GUI 两种托管各用一个端口，jadx 插件的端口
存在注册表里可被改，Burp 的 MCP 扩展端口是用户在 UI 里填的。任何写死的端口
早晚都会与现场不符。

发现协议（按代价从低到高，命中即停）
------------------------------------
  1. **env 覆盖**          `<NAME>_MCP_URL`，人工指定，最高优先级
  2. **上次命中缓存**      `.re_discover_cache.json`，只在握手通过时才写
  3. **进程反查**          psutil：按进程名 + 命令行正则找到目标进程，取其 LISTEN 端口
  4. **端口段扫描**        在候选段里逐个做**真实 MCP 握手**（不是 TCP connect）
  5. **重试**              上述 3/4 间隔重试 N 次（服务刚起时端口还没 bind）

关键点：判活必须用 **MCP initialize 往返**，不是 TCP connect。
TCP 能连上只说明有人 bind 了那个端口 —— jadx-gui 的 25419(jetty)、8791
(jexray-bridge) 都能连，但它们不是 MCP。同理 jadx 插件在没载入 APK 时也照样
绑 18650 并回 200，工具却是空的（那是"服务在、内容空"，属另一类问题，由
`note` 说明，不由发现层判死）。

用法
----
    from re_discover import discover
    ep = discover("jeb")          # -> Endpoint(url=..., port=..., how="process")
    ep.json()                     # 可序列化，便于写进错误信息

    python ops/re_discover.py scan          # 人工排查：列出所有 RE 进程与端口
    python ops/re_discover.py probe 9425    # 单独验证某端口是不是 MCP
"""

from __future__ import annotations

import json
import os
import re
import socket
import sys
import time


def _pin_utf8_streams():
    """把 stdout/stderr 钉成 utf-8。

    2026-12-06 实测：本机 Python 3.13.14 在**管道下** `sys.stdout.encoding`
    仍是 `gbk`（Windows ANSI 代码页 936），于是 `json.dumps(ensure_ascii=False)`
    写出的中文被编成 GBK 字节 —— `--help` 的文字在管道里直接变乱码
    （`re_discover.py → 管道里的 RE 输出`）。本模块的每条输出都可能被脚本消费，
    必须钉死。

    这是 relcli.pin_utf8_streams() 的同一份语义；本模块不 import relcli
    （re_discover 要能被任何环境独立调用），所以就地复制 5 行。
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None or not hasattr(stream, "reconfigure"):
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
        except (ValueError, OSError):
            pass


_pin_utf8_streams()

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_PATH = os.environ.get("RE_DISCOVER_CACHE") or os.path.join(HERE, ".re_discover_cache.json")

# 端口段扫描的单端口 connect 超时。
# 2026-12-06 实测这台机器：未监听的回环端口**不返回 RST，SYN 被静默丢弃**，
# connect() 必然等满整个 timeout（127.0.0.1/127.0.0.2/[::1] 三个地址一致）。
# 所以这个值直接决定扫描总时长，压到 120 ms 仍能识别真实的 LISTEN 端口
# （同机 connect 到活跃端口实测 0.2–15 ms，两个数量级的余量）。
PROBE_CONNECT_TIMEOUT = float(os.environ.get("RE_PROBE_CONNECT_TIMEOUT", "0.12"))

# ── 后端发现规格 ────────────────────────────────────────────────────────────
# proc:     进程名（小写，不带 .exe）
# cmdline:  命令行正则（区分 headless/GUI 等托管形态时用）
# ranges:   兜底扫描的端口段（只在进程反查失败时使用）
# port_file: 服务自己写的端口文件（形如 "127.0.0.1:18425/mcp"），最可靠的一路
# path:     MCP 端点路径
# note:     给人看的说明
SPECS: dict[str, dict] = {
    "jeb": {
        # 两种托管：headless = jebmcp.cmd <port>；GUI = jeb-gui-mcp.ps1
        # 端口在启动参数里，所以 cmdline 正则优先于 ranges；port_file 又在两者之前。
        #
        # 2026-12-12 实测的两条硬事实（改这些常量前先读）：
        # 1. **8425 与 9425 在这台机器上永远 bind 不了。** Windows 保留了
        #    8361-8460 与 9411-9610 两个 excluded TCP 段
        #    （`netsh int ipv4 show excludedportrange protocol=tcp`），
        #    bind() 报 "Address already in use" 而 netstat 一个监听都没有。
        #    旧 ranges 正好整个落在保留段里，所以 JEB 永远 DISCOVER 不到。
        #    现在的默认端口是 18425，ranges 换成不含保留段的块。
        # 2. 进程反查依赖 psutil：PATH 上的 `python` 是 3.14.4 且**没装 psutil**，
        #    只有 D:\python.exe (3.13.14) 有。psutil 缺失时这里只会走 ranges，
        #    所以 port_file 是主路径而不是优化。
        "proc": "java",
        "cmdline": r"(JebMcpBoot|jebmcp|jeb-gui-mcp)",
        "port_file": r"jeb-tools\jeb-mcp-port.txt",
        "ranges": ((18400, 18499), (28400, 28499)),
        "path": "/mcp",
        "note": ("JEB 有两种托管：headless（jebmcp.cmd，27 工具，无 open_project）与 "
                 "GUI（jeb-gui-mcp.ps1，33 工具含 open_project）。默认端口 18425 —— "
                 "JEB 自带的 8425/9425 在本机属于 Windows 保留端口段，bind 必失败。"
                 "JebMcpBoot 起来后会写 jeb-tools\\jeb-mcp-port.txt，优先读它。"),
    },
    "jadx": {
        # jadx-ai-mcp 插件跑在 jadx-gui 的 JVM 里；端口存 Java 偏好
        # HKCU:\Software\JavaSoft\Prefs\com\zin\jadxaimcp -> jadx_ai_mcp_port
        #
        # 注意：它**不是 MCP**。实测 18650 上 POST / 与 POST /mcp 都是
        # Javalin 的 404 `Endpoint POST /mcp not found`；真正的接口是
        # GET /manifest、GET /health 这类 REST。所以 probe 用 rest_jadx。
        "proc": "javaw",
        "cmdline": r"jadx",
        "ranges": ((18600, 18700), (8600, 8700)),
        "path": "/health",
        "probe": "rest_jadx",
        "extra": "jadx_bridge",
        "note": ("jadx-ai-mcp 插件绑在 jadx-gui 的 JVM 上（端口存 Java 偏好 "
                 "com/zin/jadxaimcp）。不是 MCP：只有 REST（GET /health、/manifest、"
                 "/classes…）。要 MCP 语义请用 jadx_bridge(18651)。"
                 "jadx-gui 不带 APK 启动时插件照样绑端口，但 get_all_classes 为空、"
                 "get_android_manifest 报 404。"),
    },
    "jadx_bridge": {
        # jadx-mcp-server 把插件的 HTTP 转成 MCP：python jadx_mcp_server.py --http
        "proc": "python",
        "cmdline": r"jadx_mcp_server",
        "ranges": ((18600, 18700), (8600, 8700)),
        "path": "/mcp",
        "expect": "jadx",
        "note": "jadx-mcp-server.py 的 --http 桥；端口由 --port 决定，--jadx-port 指向插件",
    },
    "bn": {
        # Binary Ninja 6.0 自带 MCP（ui.mcp.enabled），与插件桥同进程不同端口
        "proc": "binaryninja",
        "cmdline": r"binaryninja",
        "ranges": ((24640, 24650),),
        "path": "/mcp",
        "expect": "binaryninja",
        "note": "BN 原生 MCP；需 settings.json 里 ui.mcp.enabled=true",
    },
    "bnbridge": {
        # bn_mcp_bridge 插件是**裸 HTTP + X-BN-Token**，不是 MCP —— 对它做
        # MCP 握手只会拿到 401 `{"ok": false, "error": "bad token"}`。
        # 所以用 HTTP 特征探活：401 + 响应体里有 token 字样才算 bridge。
        # 不能退回纯 TCP：BN 进程同时开 24642(MCP) 与 24643(bridge)，
        # TCP 探活会先撞上 24642，把 bnbridge 配到原生 MCP 上（实测过）。
        "proc": "binaryninja",
        "cmdline": r"binaryninja",
        "ranges": ((24640, 24650),),
        "path": "/",
        "probe": "bridge_http",
        "expect_body": "token",
        "note": ("bn_mcp_bridge 插件（裸 HTTP，需 X-BN-Token，见 "
                 "APPDATA/Binary Ninja/bn_bridge_token.txt）"),
    },
    "ida": {
        # ida-mcp 以独立 http 服务跑（idalib），也可由 IDA GUI 插件托管
        "proc": "python",
        "cmdline": r"ida-mcp|ida_mcp",
        "ranges": ((8700, 8800),),
        "path": "/mcp",
        "note": "官方 Hex-Rays ida-mcp；idalib 形态无 GUI 也可用",
    },
    "burp": {
        # Burp 的 MCP 扩展是**旧式 HTTP+SSE**，且端点路径是根 "/"，不是 /mcp。
        # 端口在扩展设置里（UserConfig.json / UI），可被改；9876 只是本机当前值。
        # 注意：不要扫 Burp 的代理端口段（5675 一带）—— 那不是 MCP，且握手会沉默。
        "proc": "java",
        "cmdline": r"[Bb]urp",
        "ranges": ((9800, 9900), (18080, 18180)),
        "path": "/",
        "transport": "sse",
        "note": ("Burp MCP 扩展走 legacy http+sse：`GET /` 收 "
                 "`event: endpoint` / `data: ?sessionId=<uuid>`，之后 POST 带 sessionId，"
                 "initialize 的响应从 SSE 流里回。没有 /mcp 路径，所以按 streamable "
                 "探活必然是 404 —— 那是传输形态不同，不是服务没起。"),
    },
    "decx": {
        # jadx-gui JVM 内的 DECX MCP Server（与 jadx-ai-mcp 插件同进程不同端口）
        "proc": "javaw",
        "cmdline": r"jadx",
        "ranges": ((25400, 25500),),
        "path": "/mcp",
        "note": ("DECX MCP Server（在 jadx-gui 的 JVM 里）。与 jadx-ai-mcp 插件的 18650 "
                 "并存，是另一套 Android 反编译/审计接口。"),
    },
}


# ── 端点对象 ────────────────────────────────────────────────────────────────

class Endpoint:
    __slots__ = ("name", "port", "url", "how", "server", "attempts")

    def __init__(self, name, port=None, url="", how="", server=None, attempts=0):
        self.name = name
        self.port = port
        self.url = url
        self.how = how            # env | cache | process | range | none
        self.server = server      # MCP initialize 返回的 serverInfo
        self.attempts = attempts

    def __bool__(self):
        return bool(self.url)

    def json(self):
        return {"name": self.name, "port": self.port, "url": self.url,
                "how": self.how, "server": self.server, "attempts": self.attempts}

    def __repr__(self):
        return f"<Endpoint {self.name} {self.url or 'NONE'} via {self.how}>"


# ── 进程反查 ────────────────────────────────────────────────────────────────

def _psutil():
    try:
        import psutil
        return psutil
    except ImportError:
        return None


def listening_ports_of(proc_name: str, cmdline_rx: str | None,
                       snapshot: dict | None = None) -> list[int]:
    """找出名字匹配、命令行匹配的进程所占的 LISTEN 端口。

    `snapshot` 传 `listening_ports_snapshot()` 的结果时，全机连接只枚举一次、
    8 个后端复用；不传则回退旧路径（每个进程枚举一次，Windows 上 ~400 ms/次）。
    """
    ps = _psutil()
    if ps is None:
        return []
    rx = re.compile(cmdline_rx, re.IGNORECASE) if cmdline_rx else None
    want = proc_name.lower().replace(".exe", "")
    out: list[int] = []
    for p in ps.process_iter(["pid", "name", "cmdline"]):
        try:
            nm = (p.info.get("name") or "").lower().replace(".exe", "")
            if nm != want:
                continue
            cl = " ".join(p.info.get("cmdline") or [])
            if rx and not rx.search(cl):
                continue
            if snapshot is None:
                # 旧路径：逐个进程枚举全机连接。保留以兼容单后端调用。
                ports = []
                for c in ps.net_connections(kind="inet"):
                    if c.pid != p.info["pid"]:
                        continue
                    if c.status != ps.CONN_LISTEN or not c.laddr:
                        continue
                    ports.append(c.laddr.port)
            else:
                ports = sorted(snapshot.get(nm, ()))
            for port in ports:
                if port not in out:
                    out.append(port)
        except (ps.NoSuchProcess, ps.AccessDenied, Exception):   # noqa: BLE001
            continue
    return out


def ports_from_cmdline(proc_name: str, cmdline_rx: str | None) -> list[int]:
    """从命令行里抠端口号（JEB 的 `JebMcpBoot 9425` 就是这种）。"""
    ps = _psutil()
    if ps is None:
        return []
    rx = re.compile(cmdline_rx, re.IGNORECASE) if cmdline_rx else None
    out: list[int] = []
    for p in ps.process_iter(["pid", "name", "cmdline"]):
        try:
            nm = (p.info.get("name") or "").lower().replace(".exe", "")
            if nm != proc_name.lower().replace(".exe", ""):
                continue
            cl = " ".join(p.info.get("cmdline") or [])
            if rx and not rx.search(cl):
                continue
            for m in re.finditer(r"(?<!\d)(\d{4,5})(?!\d)", cl):
                v = int(m.group(1))
                if 1024 <= v <= 65535 and v not in out:
                    out.append(v)
        except Exception:                                        # noqa: BLE001
            continue
    return out


# ── 真实 MCP 握手 ───────────────────────────────────────────────────────────

_INIT_BODY = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "re-discover", "version": "1.0"},
    },
}


def _serverinfo_from(msg) -> dict | None:
    """从一条 JSON-RPC 回包里抠 serverInfo；不是 initialize 回包就返回 None。"""
    if not isinstance(msg, dict):
        return None
    if "result" not in msg and "error" not in msg:
        return None
    res = msg.get("result") or {}
    return {"serverInfo": res.get("serverInfo") or {},
            "protocol": res.get("protocolVersion"),
            "transport": None, "status": 200}


def _iter_sse_messages(text: str):
    """把一个 SSE 响应体切成 JSON-RPC 消息（data: 行可能跨多行）。"""
    buf = []
    for line in text.splitlines():
        if line.startswith("data:"):
            buf.append(line[5:].lstrip())
        elif not line.strip() and buf:
            raw = "\n".join(buf)
            buf = []
            try:
                yield json.loads(raw)
            except ValueError:
                continue
    if buf:
        try:
            yield json.loads("\n".join(buf))
        except ValueError:
            pass


def probe_mcp(port: int, path: str = "/mcp", host: str = "127.0.0.1",
              timeout: float = 3.0, transport: str = "auto") -> dict | None:
    """向端口发一次 MCP initialize，成功返回 serverInfo，失败返回 None。

    这是唯一的判活标准。TCP connect 不算 —— jadx-gui 的 25419/8791 都能连，
    但它们不是 MCP 端点。

    支持两种传输（2026-12 现场两种都存在，所以两种都要试）：
      * **streamable-http** —— 单个 `POST <path>` 直接回 JSON 或 SSE 体。
        本机：ida 8737、bn 24642、jeb 9425、jadx 18651 都是这种。
      * **legacy http+sse** —— 先 `GET <path>` 收 `event: endpoint`
        `data: ?sessionId=<uuid>`，再 `POST <path>?sessionId=<uuid>`，initialize
        的响应**从 SSE 流里回来**。本机：burp 9876 的 `/`。
        这也是为什么 burp 在旧代码里永远"没在监听"：它没有 `/mcp`。
    """
    order = [transport] if transport != "auto" else ["streamable", "sse"]
    for t in order:
        hit = _probe_streamable(port, path, host, timeout) if t == "streamable" \
            else _probe_sse(port, path, host, timeout)
        if hit:
            hit["transport"] = "streamable-http" if t == "streamable" else "http+sse"
            return hit
    return None


def _probe_streamable(port, path, host, timeout) -> dict | None:
    url = f"http://{host}:{port}{path}"
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    try:
        import httpx
    except ImportError:
        return _probe_mcp_stdlib(host, port, path, timeout, _INIT_BODY)

    # httpx 对 404 很快，但对"接受连接再沉默"的端口会一直等 read timeout，
    # 所以连接超时压到 1s、读超时用传入值。
    to = httpx.Timeout(timeout, connect=1.0)
    try:
        with httpx.Client(timeout=to, follow_redirects=True) as c:
            r = c.post(url, json=_INIT_BODY, headers=headers)
    except Exception:                                            # noqa: BLE001
        return None
    # 200 才算数。**401/403 是"这里有个 HTTP 服务但不是（或不是给我用的）MCP"**，
    # 2026-12-03 实测 24643（bn_mcp_bridge 的裸 HTTP）对 /mcp 和 / 都回 401，
    # 旧判据 `status != 404 and < 500` 会把它当成握手成功 —— 于是 bn 后端被
    # 配到 bridge 的端口上，工具列表全错。404 同理。
    if r.status_code != 200:
        return None
    ct = (r.headers.get("content-type") or "").lower()
    hit = None
    if "json" in ct:
        try:
            hit = _serverinfo_from(r.json())
        except ValueError:
            hit = None
    if hit is None:
        for msg in _iter_sse_messages(r.text):
            hit = _serverinfo_from(msg)
            if hit:
                break
    if hit:
        hit["status"] = r.status_code
    return hit


def _probe_sse(port, path, host, timeout) -> dict | None:
    """旧式 HTTP+SSE：GET 收 endpoint，POST 换 initialize 结果从流里读。

    这里的超时必须**彼此独立**：连接超时压到 1s，读超时也压到 1s。用一个大
    read timeout 会让"接受连接但从不发 SSE"的端口（Burp 的代理端口就是）
    把整轮发现拖到分钟级 —— 2026-12-03 实测 9876 上还挂死过一次。
    """
    try:
        import httpx
    except ImportError:
        return None
    base = f"http://{host}:{port}{path}"
    to = httpx.Timeout(connect=1.0, read=min(timeout, 2.0),
                       write=1.0, pool=1.0)
    try:
        with httpx.Client(timeout=to, follow_redirects=False) as c:
            endpoint = None
            with c.stream("GET", base,
                          headers={"Accept": "text/event-stream"}) as r:
                if r.status_code != 200:
                    return None
                if "event-stream" not in (r.headers.get("content-type") or ""):
                    return None
                for line in r.iter_lines():
                    if line.startswith("data:"):
                        endpoint = line[5:].strip()
                        break
                if not endpoint:
                    return None
                # 关键：POST 必须在这条 SSE 流**还开着**的时候发，
                # 因为响应只从这条流回来。
                post_url = endpoint if endpoint.startswith("http") else base + endpoint
                try:
                    rr = c.post(post_url, json=_INIT_BODY,
                                headers={"Content-Type": "application/json"})
                except Exception:                                # noqa: BLE001
                    # 流已拿到 endpoint 但 POST 失败：端点仍然是 MCP SSE，
                    # 只是这次握手没走完。返回"活但无 serverInfo"，不要判死。
                    return {"serverInfo": {}, "protocol": None,
                            "transport": "http+sse", "status": 200,
                            "handshake": "endpoint-only"}
                if rr.status_code >= 400:
                    return {"serverInfo": {}, "protocol": None,
                            "transport": "http+sse", "status": 200,
                            "handshake": "endpoint-only"}
                hit = _serverinfo_from(_safe_json(rr))
                if hit:
                    hit["handshake"] = "full"
                    return hit
                try:
                    for line in r.iter_lines():
                        if line.startswith("data:"):
                            try:
                                msg = json.loads(line[5:].strip())
                            except ValueError:
                                continue
                            hit = _serverinfo_from(msg)
                            if hit:
                                hit["handshake"] = "full"
                                return hit
                except Exception:                                # noqa: BLE001
                    pass
                return {"serverInfo": {}, "protocol": None,
                        "transport": "http+sse", "status": 200,
                        "handshake": "endpoint-only"}
    except Exception:                                            # noqa: BLE001
        return None
    return None


def _safe_json(resp):
    try:
        return resp.json()
    except Exception:                                            # noqa: BLE001
        return None


def _probe_mcp_stdlib(host, port, path, timeout, body) -> dict | None:
    import http.client
    try:
        c = http.client.HTTPConnection(host, port, timeout=timeout)
        payload = json.dumps(body)
        c.request("POST", path, body=payload,
                  headers={"Content-Type": "application/json",
                           "Accept": "application/json, text/event-stream"})
        r = c.getresponse()
        raw = r.read().decode("utf-8", "replace")
        c.close()
        if r.status >= 500:
            return None
        try:
            j = json.loads(raw)
        except ValueError:
            j = None
            for line in raw.splitlines():
                if line.startswith("data:"):
                    try:
                        j = json.loads(line[5:].strip())
                        break
                    except ValueError:
                        continue
        if isinstance(j, dict) and ("result" in j or "error" in j):
            res = j.get("result") or {}
            return {"serverInfo": res.get("serverInfo") or {},
                    "protocol": res.get("protocolVersion"), "status": r.status}
    except Exception:                                            # noqa: BLE001
        return None
    return None


def listening_ports_snapshot() -> dict[str, set[int]]:
    """一次性取出「进程名(小写, 去 .exe) -> LISTEN 端口集合」。

    2026-12-06 实测：旧 `listening_ports_of()` 对**每个**候选进程都调用一次
    `psutil.net_connections(kind="inet")`，而每次枚举全机连接在 Windows 上要
    ~400 ms（psutil 走 iphlpapi）。SPECS 里 8 个后端 × 若干进程 → 秒级开销。
    这里改成只枚举一次，供所有后端复用。
    """
    ps = _psutil()
    if ps is None:
        return {}
    try:
        conns = ps.net_connections(kind="inet")
    except (ps.AccessDenied, OSError):                            # noqa: BLE001
        return {}
    pid_to_name: dict[int, str] = {}
    try:
        for p in ps.process_iter(["pid", "name"]):
            pid_to_name[p.info["pid"]] = (p.info.get("name") or "").lower()
    except (ps.Error, OSError):                                   # noqa: BLE001
        pass
    out: dict[str, set[int]] = {}
    for c in conns:
        if c.pid is None or c.status != ps.CONN_LISTEN:
            continue
        if not c.laddr:
            continue
        nm = pid_to_name.get(c.pid)
        if not nm:
            continue
        out.setdefault(nm.replace(".exe", ""), set()).add(c.laddr.port)
    return out


def tcp_open(port: int, host: str = "127.0.0.1", timeout: float = 0.4) -> bool:
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def scan_ports(ports, host: str = "127.0.0.1", timeout: float = 0.4,
               workers: int = 64) -> list[int]:
    """并发探活一批端口，返回**保持输入顺序**的开放端口列表。

    为什么必须并发 —— 2026-12-06 实测这台机器的一条硬事实：
    **未监听的回环端口不返回 RST，SYN 被静默丢弃**，于是 connect() 必然等满
    timeout：

        127.0.0.1:8499 closed → TimeoutError 311 ms   (timeout=0.3)
        127.0.0.2:8499 closed → TimeoutError 311 ms
        [::1]:8499      closed → TimeoutError 313 ms
        xerj 9200       open   → 15 ms

    也就是说「扫一个端口」的成本 = timeout，与端口开不开无关。旧实现串行扫
    jeb 的 202 个端口段 ≈ 82 s，jadx 再 82 s —— 这就是
    `re_discover.py --help` 看起来挂死 11 分钟的真实原因（`--help` 未实现，
    落到 `discover_all()` 兜底分支）。并发 64 路后同样一段约 1.3 s。

    并发安全性：每个线程用自己的 socket，只做 connect/close，无共享可变状态。
    结果按输入顺序排序，避免"谁先连上谁在前"导致输出抖动。
    """
    plist = [int(p) for p in ports]
    if not plist:
        return []
    open_set: set[int] = set()
    if len(plist) == 1:
        if tcp_open(plist[0], host=host, timeout=timeout):
            open_set.add(plist[0])
        return [p for p in plist if p in open_set]

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=min(workers, len(plist))) as ex:
        futs = {ex.submit(tcp_open, p, host, timeout): p for p in plist}
        for f, p in futs.items():
            try:
                if f.result():
                    open_set.add(p)
            except Exception:                                     # noqa: BLE001
                continue
    return [p for p in plist if p in open_set]


# ── 缓存 ────────────────────────────────────────────────────────────────────

def _load_cache() -> dict:
    try:
        with open(CACHE_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _save_cache(name: str, ep: Endpoint) -> None:
    """只在握手通过时写缓存 —— 缓存错端口比没有缓存更糟。"""
    if not ep.url:
        return
    data = _load_cache()
    data[name] = {"port": ep.port, "url": ep.url, "how": ep.how,
                  "server": ep.server, "at": int(time.time())}
    try:
        os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
        tmp = CACHE_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, CACHE_PATH)
    except OSError:
        pass


# ── 主入口 ──────────────────────────────────────────────────────────────────

def _probe_rest_jadx(port, path, expect_body=None) -> dict | None:
    """jadx-ai-mcp 插件的 REST 探活。

    它**不做 MCP 握手**（18650 上 POST /mcp 是 Javalin 404），所以 probe_mcp
    永远返回 None，而 discover 会一路落到 ranges 扫描上，最终把 javaw 进程里
    另一个真 MCP（DECX，25420）误认成 jadx。这里改用它的真实指纹：
    GET /health 返回 200（空体），GET /manifest 返回带 "AndroidManifest.xml"
    的 JSON。

    但 `/health` 200 **不足以认人** —— 2026-12-03 冷启动实测：同一台机的
    8791（jexray-bridge）也回 `200 {"status":"ok"}`，而它的 /manifest 刻意回
    404，正好落进下面"插件在跑但没加载 APK"的兜底分支，把 jadx 指到 8791 去。
    所以再加一道 `/current-class`：jadx 插件回
    `{"name":"unknown","type":"code/java","content":""}`，jexray 回 404。
    只有带 `code/java` 的实现才算 jadx 插件。
    """
    try:
        import httpx
    except ImportError:
        return None
    base = f"http://127.0.0.1:{port}"
    try:
        h = httpx.get(base + "/health", timeout=httpx.Timeout(2.0, connect=1.0))
        if h.status_code != 200:
            return None
        # 认人：必须是 jadx 插件的 code/java 视图，不是别的 /health 服务。
        c = httpx.get(base + "/current-class",
                      timeout=httpx.Timeout(2.0, connect=1.0))
        if c.status_code != 200 or "code/java" not in (c.text or ""):
            return None
        m = httpx.get(base + "/manifest", timeout=httpx.Timeout(3.0, connect=1.0))
        body = (m.text or "")
        if m.status_code == 200 and "AndroidManifest" in body:
            return {"serverInfo": {"name": "jadx-ai-mcp (REST)", "version": ""},
                    "protocol": None, "transport": "rest", "status": 200}
        # /health + /current-class 都在、/manifest 没内容 = 插件在跑但没加载 APK，
        # 仍是同一个端点（这个分支以前太宽，现在被上面那道指纹守住了）。
        if m.status_code in (200, 404):
            return {"serverInfo": {"name": "jadx-ai-mcp (REST)", "version": ""},
                    "protocol": None, "transport": "rest", "status": h.status_code,
                    "handshake": "no-apk"}
    except Exception:                                            # noqa: BLE001
        return None
    return None


def _probe_bridge_http(port, path, expect_body) -> dict | None:
    """bn_mcp_bridge 这类"裸 HTTP + 鉴权头"的后端。

    特征是 401/200 且响应体里出现指定关键字（默认 "token"）。只看 TCP 会撞上
    同进程的另一个端口；只看 401 又会撞上任何要鉴权的 HTTP 服务 —— 两者叠加
    才够窄。
    """
    try:
        import httpx
    except ImportError:
        return None
    try:
        r = httpx.get(f"http://127.0.0.1:{port}{path}",
                      timeout=httpx.Timeout(2.0, connect=1.0))
    except Exception:                                            # noqa: BLE001
        return None
    body = (r.text or "").lower()
    want = (expect_body or "token").lower()
    if want in body:
        return {"serverInfo": {}, "protocol": None,
                "transport": "http-auth", "status": r.status_code}
    return None


def _name_matches(expected, got) -> bool:
    """serverInfo.name 匹配。expected 可以是字符串、字符串元组(任一子串)、
    或 dict{"all": [...], "none": [...]} 做**必须含 / 必须不含**双约束。

    为什么必须比对名字：同一个进程上常驻**多个** MCP —— jadx-gui 的 JVM 里同时有
    jadx-ai-mcp 插件的 REST(18650) 和 DECX MCP(25420)；Binary Ninja 同时开
    binaryninja_ui_mcp(24642) 与 bn_mcp_bridge(24643)。只问"这个端口会不会
    MCP 握手"分不出它们，2026-12-03 就把 bn 配到了 bridge 的端口上。

    纯子串匹配也不够：`expect="jadx"` 会同时命中 `JADX-AI-MCP Plugin ...` 与
    `DECX MCP Server`(不含 jadx，但 `jadx` spec 的 cmdline 正则命中了同一个
    javaw 进程，于是 25420 被写成 jadx 的端点)。所以这里支持负向约束。
    """
    if expected is None:
        return True
    got = (got or "").lower()
    if isinstance(expected, dict):
        must = [str(x).lower() for x in (expected.get("all") or ())]
        deny = [str(x).lower() for x in (expected.get("none") or ())]
        if any(d in got for d in deny):
            return False
        return all(m in got for m in must) if must else True
    want = (expected,) if isinstance(expected, str) else tuple(expected)
    return any(w.lower() in got for w in want)


def ports_from_port_file(rel_path: str | None) -> list[int]:
    """读服务自己写的端口文件（`host:port/path`，一行）。

    2026-12-12 新增。为什么需要它：JEB 的 pid 硬编码成端口会在 Windows 保留端口段上
    永远 bind 失败，而进程反查依赖 psutil —— 这台机器的 PATH `python` (3.14.4) 没装
    psutil，反查会返回空，只剩端口段扫描。让服务自己写下真实端口是最省事也最准的一路：
    文件在 listen 之后才写、退出时删除，内容就是 server 的 host/port/endpoint。
    读不到、格式不对、端口不在 1024-65535 都当没有（返回空表），绝不猜。
    """
    if not rel_path:
        return []
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = rel_path if os.path.isabs(rel_path) else os.path.join(root, rel_path)
    try:
        with open(path, encoding="utf-8") as f:
            txt = f.read(256).strip()
    except OSError:
        return []
    m = re.match(r"^[^:\s]*:(\d{4,5})(?:/|$)", txt)
    if not m:
        return []
    port = int(m.group(1))
    return [port] if 1024 <= port <= 65535 else []


def discover(name: str, attempts: int = 3, retry_wait: float = 1.0,
             snapshot: dict | None = None) -> Endpoint:
    """发现某个后端的 MCP 端点。永不写死端口。

    `snapshot` = `listening_ports_snapshot()` 的结果，供批量发现时复用，
    省掉「每个后端 × 每个进程枚举一次全机连接」的开销。
    """
    spec = SPECS.get(name)
    if spec is None:
        return Endpoint(name, how="none")

    path = spec.get("path", "/mcp")
    transport = spec.get("transport", "auto")
    expect = spec.get("expect")

    def _accept(p: int):
        # 非 MCP 形态的后端：按各自特征探活
        mode = spec.get("probe")
        if mode == "tcp":
            return {"serverInfo": {}, "protocol": None,
                    "transport": "tcp", "status": 0} if tcp_open(p) else None
        # 2026-12-06：HTTP 探测前必须先做 TCP 预检。
        # 缓存里存的是"上次发现成功"的端口，而进程早就退了 —— 旧代码直接对
        # 死端口发 HTTP，每次付 connect 1.0 s + read 2.0 s（见 _probe_streamable
        # 与 _probe_sse 的超时），一个后端 2 个 transport 就是 ~4 s。
        # 这台机器上未监听的端口连 RST 都不给（静默丢弃），所以只能等满超时。
        # 一次 tcp_open 只需 0~120 ms，且这里探的端口本就应该在 LISTEN。
        if not tcp_open(p, timeout=PROBE_CONNECT_TIMEOUT):
            return None
        if mode == "bridge_http":
            return _probe_bridge_http(p, path, spec.get("expect_body"))
        if mode == "rest_jadx":
            return _probe_rest_jadx(p, path, spec.get("expect_body"))
        hit = probe_mcp(p, path, transport=transport)
        if not hit:
            return None
        if not _name_matches(expect, (hit.get("serverInfo") or {}).get("name")):
            return None
        return hit

    # 1) env 覆盖
    env_url = os.environ.get(f"{name.upper()}_MCP_URL")
    if env_url:
        m = re.search(r":(\d+)", env_url)
        return Endpoint(name, int(m.group(1)) if m else None, env_url, "env")

    # 2) 缓存（仍需握手验证，防止端口被别的进程占用）
    cached = _load_cache().get(name)
    if cached and cached.get("url"):
        m = re.search(r":(\d+)", cached["url"])
        if m:
            p = int(m.group(1))
            hit = _accept(p)
            if hit:
                return Endpoint(name, p, cached["url"], "cache", hit.get("serverInfo"))


    last: Endpoint = Endpoint(name, how="none")
    for attempt in range(1, max(1, attempts) + 1):
        # 3a) 服务自己写的端口文件（最权威：只在 listen 之后写、退出即删）
        cands: list[int] = []
        for p in ports_from_port_file(spec.get("port_file")):
            if p not in cands:
                cands.append(p)
        # 3b) 命令行里的端口（JEB `JebMcpBoot 9425`）
        for p in ports_from_cmdline(spec["proc"], spec.get("cmdline")):
            if p not in cands:
                cands.append(p)
        # 3c) 该进程真正 LISTEN 的端口
        for p in listening_ports_of(spec["proc"], spec.get("cmdline"), snapshot):
            if p not in cands:
                cands.append(p)

        pf_ports = ports_from_port_file(spec.get("port_file"))
        for p in cands:
            hit = _accept(p)
            if hit:
                ep = Endpoint(name, p, f"http://127.0.0.1:{p}{path}",
                              "port_file" if p in pf_ports else "process",
                              hit.get("serverInfo"), attempt)
                _save_cache(name, ep)
                return ep

        # 4) 端口段扫描（只在前两轮进程反查落空时做，避免每轮拖慢）
        if attempt <= 2:
            ranges = spec.get("ranges", ())
            if ranges:
                # 2026-12-06：串行扫 202 个端口 ≈ 82 s（本机未监听的回环端口
                # 静默丢弃 SYN，connect 必然等满 timeout）。并发后 ~1.3 s。
                flat = [p for lo, hi in ranges for p in range(lo, hi + 1)
                        if p not in cands]
                for p in scan_ports(flat, timeout=PROBE_CONNECT_TIMEOUT):
                    hit = _accept(p)
                    if hit:
                        ep = Endpoint(name, p, f"http://127.0.0.1:{p}{path}", "range",
                                      hit.get("serverInfo"), attempt)
                        _save_cache(name, ep)
                        return ep

        last = Endpoint(name, how="none", attempts=attempt)
        if attempt < attempts:
            time.sleep(retry_wait)
    return last


def discover_all(names=None, attempts: int = 2, snapshot=None) -> dict:
    """发现全部后端。

    2026-12-06 的两处修正：
    1. `snapshot` 由调用方算一次（`listening_ports_snapshot()`），8 个后端复用，
       否则每个后端 × 每个进程都枚举一次全机连接（~400 ms/次）。
    2. **进度必须打到 stderr 并立刻 flush**。旧实现静默跑 11 分钟，调用方
       （包括我）会判定为挂死并 kill —— 一个「慢」被误读成「僵」，比慢更糟。
    """
    import time as _t
    if snapshot is None:
        snapshot = listening_ports_snapshot()
    out = {}
    keys = list(names or SPECS.keys())
    t_all = _t.time()
    for i, n in enumerate(keys, 1):
        t0 = _t.time()
        try:
            d = discover(n, attempts=attempts, snapshot=snapshot).json()
            out[n] = d
            mark = d.get("url") or "none"
            detail = "" if d.get("url") else (d.get("error") or "no endpoint")
        except Exception as exc:                                 # noqa: BLE001
            out[n] = {"name": n, "url": "", "error": f"{type(exc).__name__}: {exc}"}
            mark, detail = "EXC", str(exc)[:60]
        sys.stderr.write("[%d/%d] %-12s %6.2fs  %-30s %s\n"
                         % (i, len(keys), n, _t.time() - t0, mark[:30], detail))
        sys.stderr.flush()
    sys.stderr.write("[done] %d 后端 %.2fs\n" % (len(keys), _t.time() - t_all))
    sys.stderr.flush()
    return out


# ── 人工排查 CLI ────────────────────────────────────────────────────────────

def _scan_report() -> str:
    ps = _psutil()
    lines = []
    if ps is None:
        return "psutil 不可用"
    lines.append("pid     proc             listen                    cmdline")
    for p in ps.process_iter(["pid", "name", "cmdline"]):
        try:
            nm = (p.info.get("name") or "").lower()
            cl = " ".join(p.info.get("cmdline") or [])
            if not re.search(r"java|python|binaryninja|jeb|jadx|ida|burp|xerj", nm, re.I):
                continue
            ports = []
            for c in ps.net_connections(kind="inet"):
                if c.pid == p.info["pid"] and c.status == ps.CONN_LISTEN:
                    ports.append(c.laddr.port)
            if not ports:
                continue
            lines.append("%-7d %-16s %-25s %s" % (
                p.info["pid"], nm, ",".join(str(x) for x in sorted(set(ports))),
                cl[:80]))
        except Exception:                                        # noqa: BLE001
            continue
    return "\n".join(lines)


if __name__ == "__main__":
    # 2026-12-06：旧实现没有 --help/-h 分支，`python ops/re_discover.py --help`
    # 会落到最后的 else 分支跑 discover_all() —— 那要 11 分钟且全程无输出，
    # 看起来就是挂死。任何带选项的调用都必须先被识别，不能靠 else 兜底。
    _HELP = """re_discover.py — 发现本机 RE 后端的 MCP 端点（永不写死端口）

用法:
  re_discover.py [all]            发现全部后端（默认；约 15 s，逐条进度打 stderr）
  re_discover.py one <name>       只发现一个后端，如 one jeb
  re_discover.py scan             列出本机 RE 相关进程的 LISTEN 端口
  re_discover.py probe <port> [path] [--transport auto|streamable|sse]
                                  对指定端口发一次 MCP initialize
  re_discover.py list             列出已知后端名与其端口段
  re_discover.py --json           只有这一个开关：把结果打到 stdout（默认已是 JSON）

环境变量:
  RE_PROBE_CONNECT_TIMEOUT   单端口 connect 超时，默认 0.12 s
  RE_DISCOVER_CACHE          缓存文件路径
  <NAME>_MCP_URL             强制指定某后端的 URL，如 JEB_MCP_URL=http://127.0.0.1:8425/mcp
"""
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(_HELP)
        sys.exit(0 if argv else 0)
    if argv[0].startswith("-") and argv[0] != "--json":
        sys.stderr.write("未知选项 %r；用 --help 看用法\n" % argv[0])
        sys.exit(3)

    cmd = argv[0] if argv[0] != "--json" else "all"
    if cmd == "list":
        print(json.dumps({k: {"proc": v.get("proc"),
                              "ranges": v.get("ranges"),
                              "path": v.get("path"),
                              "probe": v.get("probe"),
                              "note": v.get("note")}
                          for k, v in SPECS.items()},
                         ensure_ascii=False, indent=1))
    elif cmd == "scan":
        print(_scan_report())
    elif cmd == "probe":
        port = int(argv[1])
        rest = [a for a in argv[2:] if not a.startswith("--")]
        path = rest[0] if rest else "/mcp"
        transport = "auto"
        for i, a in enumerate(argv):
            if a == "--transport" and i + 1 < len(argv):
                transport = argv[i + 1]
        print(json.dumps(probe_mcp(port, path, transport=transport),
                         ensure_ascii=False, indent=1))
    elif cmd == "one":
        if len(argv) < 2:
            sys.stderr.write("用法: re_discover.py one <name>；可选: %s\n"
                             % ", ".join(SPECS))
            sys.exit(3)
        print(json.dumps(discover(argv[1]).json(), ensure_ascii=False, indent=1))
    else:
        print(json.dumps(discover_all(), ensure_ascii=False, indent=1))
