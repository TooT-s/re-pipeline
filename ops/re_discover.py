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

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_PATH = os.environ.get("RE_DISCOVER_CACHE") or os.path.join(HERE, ".re_discover_cache.json")

# ── 后端发现规格 ────────────────────────────────────────────────────────────
# proc:   进程名（小写，不带 .exe）
# cmdline: 命令行正则（区分 headless/GUI 等托管形态时用）
# ranges: 兜底扫描的端口段（只在进程反查失败时使用）
# path:   MCP 端点路径
# note:   给人看的说明
SPECS: dict[str, dict] = {
    "jeb": {
        # 两种托管：headless = jebmcp.cmd <port>；GUI = jeb-gui-mcp.ps1
        # 端口在启动参数里，所以 cmdline 正则优先于 ranges
        "proc": "java",
        "cmdline": r"(JebMcpBoot|jebmcp|jeb-gui-mcp)",
        "ranges": ((8400, 8500), (9400, 9500)),
        "path": "/mcp",
        "note": ("JEB 有两种托管：headless（jebmcp.cmd，27 工具，无 open_project）与 "
                 "GUI（jeb-gui-mcp.ps1，33 工具含 open_project）。端口由启动参数决定，"
                 "本机历史上出现过 8425 与 9425，将来可能再变。"),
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


def listening_ports_of(proc_name: str, cmdline_rx: str | None) -> list[int]:
    """找出名字匹配、命令行匹配的进程所占的 LISTEN 端口。"""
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
            # 直接从 psutil.net_connections 反查该 pid
            for c in ps.net_connections(kind="inet"):
                if c.pid != p.info["pid"]:
                    continue
                if c.status != ps.CONN_LISTEN:
                    continue
                port = c.laddr.port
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


def discover(name: str, attempts: int = 3, retry_wait: float = 1.0) -> Endpoint:
    """发现某个后端的 MCP 端点。永不写死端口。"""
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
        # 3a) 命令行里的端口（JEB `JebMcpBoot 9425`）
        cands: list[int] = []
        for p in ports_from_cmdline(spec["proc"], spec.get("cmdline")):
            if p not in cands:
                cands.append(p)
        # 3b) 该进程真正 LISTEN 的端口
        for p in listening_ports_of(spec["proc"], spec.get("cmdline")):
            if p not in cands:
                cands.append(p)

        for p in cands:
            hit = _accept(p)
            if hit:
                ep = Endpoint(name, p, f"http://127.0.0.1:{p}{path}", "process",
                              hit.get("serverInfo"), attempt)
                _save_cache(name, ep)
                return ep

        # 4) 端口段扫描（只在前两轮进程反查落空时做，避免每轮拖慢）
        if attempt <= 2:
            for lo, hi in spec.get("ranges", ()):
                for p in range(lo, hi + 1):
                    if p in cands or not tcp_open(p):
                        continue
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


def discover_all(names=None, attempts: int = 2) -> dict:
    out = {}
    for n in (names or SPECS.keys()):
        try:
            out[n] = discover(n, attempts=attempts).json()
        except Exception as exc:                                 # noqa: BLE001
            out[n] = {"name": n, "url": "", "error": f"{type(exc).__name__}: {exc}"}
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
    cmd = sys.argv[1] if len(sys.argv) > 1 else "all"
    if cmd == "scan":
        print(_scan_report())
    elif cmd == "probe":
        port = int(sys.argv[2])
        path = sys.argv[3] if len(sys.argv) > 3 else "/mcp"
        print(json.dumps(probe_mcp(port, path), ensure_ascii=False, indent=1))
    elif cmd == "one":
        print(json.dumps(discover(sys.argv[2]).json(), ensure_ascii=False, indent=1))
    else:
        print(json.dumps(discover_all(), ensure_ascii=False, indent=1))
