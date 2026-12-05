# -*- coding: utf-8 -*-
"""验证热加载的正确时序: **先回包, 再 execv**。

前一次实验(tmp/test_execv_session.py)证明了 stdio 会话能跨 execv 存活:
pid 5832 -> 19432, 且无需重新 initialize。代价是"正在处理那次调用"的响应
天然丢失(execv 在 send 之前就换掉了进程)。

本实验验证修法: 触发 reload 的那次调用**先 send 回包, 再 execv**。
判据: 全部调用都有回包(零丢失) + pid 确实变了。
"""
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time

SERVER_SRC = r'''# -*- coding: utf-8 -*-
import json, os, sys

HITS = int(os.environ.get("EXEC_TEST_COUNTER", "0"))
PENDING_RELOAD = os.environ.get("EXEC_TEST_PENDING") == "1"

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

def do_reload():
    os.environ["EXEC_TEST_COUNTER"] = str(HITS)
    os.environ["EXEC_TEST_PENDING"] = "0"
    os.execv(sys.executable, [sys.executable, os.path.abspath(__file__)])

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
             "inputSchema": {"type": "object", "properties": {}}},
            {"name": "reload", "description": "self restart",
             "inputSchema": {"type": "object", "properties": {}}}]}})
        return
    if method == "tools/call":
        tool = (msg.get("params") or {}).get("name")
        HITS += 1
        if tool == "reload":
            # 关键时序: 先把回包写出去, 再 execv。
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": [
                {"type": "text",
                 "text": "reload-ack pid=%d hit=%d" % (os.getpid(), HITS)}]}})
            sys.stdout.flush()
            do_reload()
            return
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

    def recv(self, timeout=15.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                return self.q.get(timeout=min(0.3, max(0.01, deadline - time.time())))
            except queue.Empty:
                if self.eof.is_set() and self.q.empty():
                    return {"__eof__": True}
        return {"__timeout__": True}


def main():
    tmpdir = tempfile.mkdtemp(prefix="exectest2-")
    sp = os.path.join(tmpdir, "srv.py")
    with open(sp, "w", encoding="utf-8") as fh:
        fh.write(SERVER_SRC)

    env = dict(os.environ)
    env["EXEC_TEST_COUNTER"] = "0"
    env["EXEC_TEST_PENDING"] = "0"
    proc = subprocess.Popen(
        [sys.executable, sp], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, text=True, bufsize=1, encoding="utf-8", env=env)
    cli = Client(proc)

    cli.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    r = cli.recv()
    print("1) initialize:", "OK" if "result" in r else "FAIL")
    cli.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    seq = [("hit", 2), ("hit", 3), ("reload", 4), ("hit", 5), ("hit", 6), ("hit", 7)]
    rows = []
    for tool, i in seq:
        cli.send({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                  "params": {"name": tool, "arguments": {}}})
        r = cli.recv(timeout=20.0)
        rows.append({"id": i, "tool": tool, "resp": r})

    try:
        proc.kill()
    except OSError:
        pass

    ok, bad, pids = [], [], set()
    for row in rows:
        r = row["resp"]
        if "result" in r:
            txt = r["result"]["content"][0]["text"]
            # reload-ack 的文本是 "reload-ack pid=N hit=M", 用正则取 pid,
            # 不要 split("pid=")[1] —— 那会把 "N hit=M" 整段交给 int()。
            m = re.search(r"pid=(\d+)", txt)
            if not m:
                bad.append(row)
                print("    id=%d %-7s -> NO_PID %r" % (row["id"], row["tool"], txt))
                continue
            pid = int(m.group(1))
            pids.add(pid)
            ok.append(txt)
            print("    id=%d %-7s -> %s" % (row["id"], row["tool"], txt))
        else:
            bad.append(row)
            print("    id=%d %-7s -> BAD %r" % (row["id"], row["tool"], r))

    print("\n ok=%d bad=%d distinct_pids=%d" % (len(ok), len(bad), len(pids)))
    print(" exec happened (pid changed):", len(pids) > 1)
    if bad:
        print("LOST_CALLS -> 时序不对")
        return 2
    if len(pids) < 2:
        print("INCONCLUSIVE (exec never triggered)")
        return 3
    print("ZERO_LOSS_SURVIVES -> 先回包再 execv 可行")
    return 0


if __name__ == "__main__":
    sys.exit(main())

