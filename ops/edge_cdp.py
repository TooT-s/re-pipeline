#!/usr/bin/env python3
"""Minimal CDP driver that drives the local Edge (headless, port 9223).

Why this exists: the chrome-devtools MCP launcher only understood Chrome's
DevToolsActivePort, so it could not attach to Edge. Rather than depend on the
MCP mount, this drives Edge directly over CDP -- same browser, no API quota,
and GitHub HTML pages are used instead of api.github.com (60 req/h limit).

Usage:
    python ops/edge_cdp.py fetch <url> [<url> ...]      # print innerText
    python ops/edge_cdp.py json <url> [<url> ...]       # print JSON body text
"""
from __future__ import annotations

try:
    from _utf8 import pin_utf8 as _pin_utf8
except ImportError:  # 以模块方式导入时 ops/ 不在 sys.path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from _utf8 import pin_utf8 as _pin_utf8
_pin_utf8()

import json
import sys
import time

import urllib.request
import websocket  # websocket-client

CDP_PORT = 9223


def ws_endpoint(port: int = CDP_PORT) -> str:
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/json/version", timeout=5) as r:
        return json.load(r)["webSocketDebuggerUrl"]


class Session:
    """One flattened page target on the browser websocket."""

    def __init__(self, url: str, ws: websocket.WebSocket):
        self.ws = ws
        self.next_id = 0
        self.session_id = None
        self._open_target(url)

    # -- plumbing ---------------------------------------------------------
    def _send(self, method: str, params: dict | None = None, session_id: str | None = None) -> int:
        self.next_id += 1
        msg = {"id": self.next_id, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self.ws.send(json.dumps(msg))
        return self.next_id

    def _wait(self, msg_id: int, timeout: float = 40.0) -> dict:
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.ws.settimeout(max(0.1, deadline - time.time()))
            raw = self.ws.recv()
            if not raw:
                continue
            data = json.loads(raw)
            if data.get("id") == msg_id:
                if "error" in data:
                    raise RuntimeError(f"CDP error: {data['error']}")
                return data.get("result", {})
        raise TimeoutError(f"CDP message {msg_id} timed out")

    def call(self, method: str, params: dict | None = None, timeout: float = 40.0) -> dict:
        return self._wait(self._send(method, params, self.session_id), timeout)

    # -- lifecycle --------------------------------------------------------
    def _open_target(self, url: str) -> None:
        target_id = self._wait(self._send("Target.createTarget", {"url": "about:blank"}))["targetId"]
        attached = self._wait(
            self._send("Target.attachToTarget", {"targetId": target_id, "flatten": True})
        )
        self.session_id = attached["sessionId"]
        self.target_id = target_id
        self.call("Page.enable")
        self.call("Runtime.enable")
        self.navigate(url)

    def navigate(self, url: str, timeout: float = 45.0) -> None:
        loaded = {"done": False}

        self.call("Page.navigate", {"url": url})
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                self.ws.settimeout(max(0.1, deadline - time.time()))
                raw = self.ws.recv()
            except websocket.WebSocketTimeoutException:
                break
            if not raw:
                continue
            data = json.loads(raw)
            if data.get("method") == "Page.loadEventFired":
                loaded["done"] = True
                break
        if not loaded["done"]:
            raise TimeoutError(f"page did not finish loading: {url}")

    def text(self) -> str:
        res = self.call(
            "Runtime.evaluate",
            {
                "expression": "document.body ? document.body.innerText : ''",
                "returnByValue": True,
                "awaitPromise": False,
            },
        )
        return (res.get("result") or {}).get("value") or ""

    def title(self) -> str:
        res = self.call("Runtime.evaluate", {"expression": "document.title", "returnByValue": True})
        return (res.get("result") or {}).get("value") or ""

    def close(self) -> None:
        try:
            self._send("Target.closeTarget", {"targetId": self.target_id})
        except Exception:
            pass


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print(__doc__)
        return 2
    mode, urls = argv[1], argv[2:]
    ws = websocket.create_connection(ws_endpoint(), timeout=10)
    try:
        for url in urls:
            sess = Session(url, ws)
            try:
                body = sess.text()
            finally:
                sess.close()
            if mode == "json":
                print(json.dumps({"url": url, "title": sess.title(), "text": body}, ensure_ascii=False))
            else:
                print(f"===== {url} =====")
                print(body)
            sys.stdout.flush()
    finally:
        ws.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
