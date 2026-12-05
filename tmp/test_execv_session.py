# -*- coding: utf-8 -*-
"""测一件事: stdio MCP 服务 os.execv 自重启后, 客户端会话还能不能继续用。

判据:
  · exec 后的调用仍收到正确回包   -> SESSION_SURVIVES
  · exec 后 EOF / 超时 / 错误     -> SESSION_BROKEN

第一版用阻塞 readline 当读循环, 在 exec 之后永久挂住 —— 必须用读线程 + 队列。
"""
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

SERVER_SRC = r'''# -*- coding: utf-8 -*-
import json, os, sys

HITS = int(os.environ.get("EXEC_TEST_COUNTER", "0"))

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def handle(msg):
    global HITS
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-06-18",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "hot", "version": "1.0"}}})
        return
    if method == "notifications/initialized":
        return
    if method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [
            {"name": "hit", "description": "count",
             "inputSchema": {"type": "object", "properties": {}}}]}})
        return
    if method == "tools/call":
        HITS += 1
        if HITS == 3:
            os.environ["EXEC_TEST_COUNTER"] = str(HITS)
            os.execv(sys.executable,
                     [sys.executable, os.path.abspath(__file__)])
        send({"jsonrpc": "2.0", "id": mid, "result": {"content": [
            {"type": "text", "text": "hit=%d pid=%d" % (HITS, os.getpid())}]}})
        return
    if "id" in msg:
        send({"jsonrpc": "2.0", "id": mid,
              "error": {"code": -32601, "message": "no method " + str(method)}})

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
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                self.q.put(json.loads(line))
            except ValueError:
                pass
        self.eof.set()

    def send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def recv(self, timeout=10.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                return self.q.get(timeout=min(0.3, max(0.01, deadline - time.time())))
            except queue.Empty:
                if self.eof.is_set() and self.q.empty():
                    return {"__eof__": True}
        return {"__timeout__": True}


def main():
    tmpdir = tempfile.mkdtemp(prefix="exectest-")
    sp = os.path.join(tmpdir, "srv.py")
    with open(sp, "w", encoding="utf-8") as fh:
        fh.write(SERVER_SRC)

    env = dict(os.environ)
    env["EXEC_TEST_COUNTER"] = "0"
    proc = subprocess.Popen(
        [sys.executable, sp], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, bufsize=1, encoding="utf-8", env=env)
    cli = Client(proc)

    cli.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    r = cli.recv()
    print("1) initialize:", "OK" if "result" in r else "FAIL %r" % (r,))
    cli.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    rows = []
    for i in range(2, 8):
        cli.send({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                  "params": {"name": "hit", "arguments": {}}})
        r = cli.recv(timeout=12.0)
        rows.append({"call": i, "resp": r})

    try:
        proc.kill()
    except OSError:
        pass

    ok, bad, pids = [], [], set()
    for row in rows:
        r = row["resp"]
        if "result" in r:
            txt = r["result"]["content"][0]["text"]
            pid = int(txt.split("pid=")[1])
            pids.add(pid)
            ok.append({"call": row["call"], "text": txt})
            print("    call %d -> %s" % (row["call"], txt))
        else:
            bad.append({"call": row["call"], "resp": r})
            print("    call %d -> BAD %r" % (row["call"], r))

    print("\n ok=%d bad=%d distinct_pids=%d" % (len(ok), len(bad), len(pids)))
    print(" exec happened (pid changed):", len(pids) > 1)
    if bad:
        print("SESSION_BROKEN")
        return 2
    if len(pids) < 2:
        print("INCONCLUSIVE (exec never triggered)")
        return 3
    print("SESSION_SURVIVES")
    return 0


if __name__ == "__main__":
    sys.exit(main())
