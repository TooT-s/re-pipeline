# -*- coding: utf-8 -*-
"""定位: 为什么 asyncio stdio 服务 execv 后父进程写 stdin 会 Errno 22?

对照三种策略, 每种跑一个独立子进程:
  S1  plain        : 直接 os.execv
  S2  inheritable  : os.set_inheritable(0/1, True) 再 execv
  S3  spawn_exit   : 用 subprocess 起新镜像接管同样三个流, 然后 os._exit

判据: exec/切换之后, 父进程再写一次 stdin, 新镜像能不能收到并回包。
"""
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

SERVER_TMPL = r'''# -*- coding: utf-8 -*-
import json, os, subprocess, sys

STRATEGY = os.environ.get("XL_STRATEGY", "plain")

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def do_switch():
    argv = [sys.executable, os.path.abspath(__file__)]
    if STRATEGY == "plain":
        os.execv(sys.executable, argv)
    elif STRATEGY == "inheritable":
        for fd in (0, 1, 2):
            try:
                os.set_inheritable(fd, True)
            except OSError:
                pass
        os.execv(sys.executable, argv)
    elif STRATEGY == "spawn_exit":
        subprocess.Popen(argv, stdin=sys.stdin, stdout=sys.stdout,
                         stderr=sys.stderr, close_fds=False,
                         env=dict(os.environ))
        os._exit(0)
    else:
        raise SystemExit(9)

def handle(msg):
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
            "serverInfo": {"name": "xl", "version": "1"}}})
        return
    if method == "notifications/initialized":
        return
    if method == "tools/call":
        hits = int(os.environ.get("XL_HITS", "0")) + 1
        os.environ["XL_HITS"] = str(hits)
        tool = (msg.get("params") or {}).get("name")
        if tool == "reload":
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": [
                {"type": "text",
                 "text": "ack pid=%d strat=%s" % (os.getpid(), STRATEGY)}]}})
            do_switch()
            return
        send({"jsonrpc": "2.0", "id": mid, "result": {"content": [
            {"type": "text", "text": "hit=%d pid=%d" % (hits, os.getpid())}]}})
        return
    if "id" in msg:
        send({"jsonrpc": "2.0", "id": mid,
              "error": {"code": -32601, "message": "no " + str(method)}})

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        handle(json.loads(line))
    except Exception as exc:
        send({"jsonrpc": "2.0", "id": None,
              "error": {"code": -32700, "message": str(exc)}})
'''


class Client:
    def __init__(self, proc):
        self.proc = proc
        self.q = queue.Queue()
        self.eof = threading.Event()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        try:
            for line in self.proc.stdout:
                line = line.strip()
                if not line:
                    continue
                try:
                    self.q.put(json.loads(line))
                except ValueError:
                    pass
        except (OSError, ValueError):
            pass
        self.eof.set()

    def send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def recv(self, timeout=12.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                return self.q.get(timeout=min(0.3, max(0.01, deadline - time.time())))
            except queue.Empty:
                if self.eof.is_set() and self.q.empty():
                    return {"__eof__": True}
        return {"__timeout__": True}


def text_of(r):
    try:
        return r["result"]["content"][0]["text"]
    except (KeyError, IndexError, TypeError):
        return None


def run(strategy, src_path):
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["XL_STRATEGY"] = strategy
    env["XL_HITS"] = "0"
    proc = subprocess.Popen(
        [sys.executable, src_path], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        text=True, bufsize=1, encoding="utf-8", env=env)
    cli = Client(proc)
    result = {"strategy": strategy, "steps": []}

    cli.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    r = cli.recv()
    result["init"] = "ok" if "result" in r else repr(r)[:60]

    cli.send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
              "params": {"name": "reload", "arguments": {}}})
    r = cli.recv(timeout=15.0)
    result["reload_ack"] = text_of(r) or repr(r)[:60]

    time.sleep(1.5)
    try:
        cli.send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": "hit", "arguments": {}}})
        r = cli.recv(timeout=15.0)
        result["after"] = text_of(r) or repr(r)[:60]
    except OSError as exc:
        result["after"] = "WRITE_FAIL %s" % exc

    try:
        proc.kill()
    except OSError:
        pass
    return result


def main():
    tmpdir = tempfile.mkdtemp(prefix="xl-")
    sp = os.path.join(tmpdir, "srv.py")
    with open(sp, "w", encoding="utf-8") as fh:
        fh.write(SERVER_TMPL)

    rows = []
    for strat in ("plain", "inheritable", "spawn_exit"):
        rows.append(run(strat, sp))
        time.sleep(0.3)

    print("%-12s %-6s %-28s %s" % ("strategy", "init", "reload_ack", "after"))
    for r in rows:
        print("%-12s %-6s %-28s %s" % (
            r["strategy"], r["init"], str(r["reload_ack"])[:28],
            str(r["after"])[:40]))

    good = [r for r in rows if r.get("after", "").startswith("hit=")]
    print("\nWORKING:", [r["strategy"] for r in good] or "none")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
