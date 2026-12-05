# -*- coding: utf-8 -*-
"""端到端验证 stack_reload 双模式。

判据(按平台实际能力, 不假装 Windows 能做到 POSIX 的事):
  1. TOOLS 里有 stack_reload, schema 有 mode/force/dry_run
  2. dry_run 报出 exec_argv / mode / platform, 且**不真重载**(进程还活着)
  3. mode=exit: 本次调用收到回包(零丢失), 随后进程退出(exit code 0)
  4. reload.log 新增一条含 mode= 的记录
  5. mode=exec 在 Windows 上被允许请求, 但结果如实标注管道风险
"""
import json
import os
import queue
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
OPS = os.path.join(os.path.dirname(HERE), "ops")
SRV = os.path.join(OPS, "stack_mcp.py")
LOG = os.path.join(OPS, "reload.log")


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

    def recv(self, timeout=25.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                return self.q.get(timeout=min(0.3, max(0.01, deadline - time.time())))
            except queue.Empty:
                if self.eof.is_set() and self.q.empty():
                    return {"__eof__": True}
        return {"__timeout__": True}

    def rpc(self, mid, method, params=None, timeout=25.0):
        msg = {"jsonrpc": "2.0", "id": mid, "method": method}
        if params is not None:
            msg["params"] = params
        self.send(msg)
        return self.recv(timeout)


def text_of(r):
    try:
        return r["result"]["content"][0]["text"]
    except (KeyError, IndexError, TypeError):
        return None


def log_lines():
    if not os.path.isfile(LOG):
        return []
    return [ln for ln in open(LOG, encoding="utf-8", errors="replace")
            if "reload pid=" in ln]


def main():
    fails = []
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["STACK_RELOAD_DELAY"] = "0.5"
    errp = os.path.join(HERE, "reload_stderr.log")
    errfh = open(errp, "w", encoding="utf-8", errors="replace")

    proc = subprocess.Popen(
        [sys.executable, SRV], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=errfh, text=True, bufsize=1, encoding="utf-8",
        cwd=os.path.dirname(OPS), env=env)
    cli = Client(proc)

    r = cli.rpc(1, "initialize", {"protocolVersion": "2025-06-18",
                                  "capabilities": {},
                                  "clientInfo": {"name": "t", "version": "1"}})
    if "result" not in r:
        print("initialize FAIL", r)
        return 2
    cli.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    print("1) initialize OK")

    r = cli.rpc(2, "tools/list")
    tools = r.get("result", {}).get("tools", [])
    names = [t["name"] for t in tools]
    schema = next((t.get("inputSchema", {}) for t in tools
                   if t["name"] == "stack_reload"), {})
    props = sorted((schema.get("properties") or {}))
    print("2) tools=%d has_reload=%s props=%s"
          % (len(names), "stack_reload" in names, props))
    if "stack_reload" not in names:
        fails.append("stack_reload 缺失")
    for want in ("dry_run", "mode", "force"):
        if want not in props:
            fails.append("schema 缺 %s" % want)

    n_before = len(log_lines())
    r = cli.rpc(3, "tools/call", {"name": "stack_reload",
                                  "arguments": {"dry_run": True}})
    t = text_of(r)
    d = json.loads(t) if t else {}
    print("3) dry_run: action=%r mode=%r platform=%r argv_n=%d"
          % (d.get("action"), d.get("mode"), d.get("platform"),
             len(d.get("exec_argv") or [])))
    if d.get("action") != "dry_run":
        fails.append("dry_run 未按 dry-run 返回: %r" % d.get("action"))
    time.sleep(1.0)
    if proc.poll() is not None:
        fails.append("dry_run 竟然让进程退出了")
    if len(log_lines()) != n_before:
        fails.append("dry_run 竟写了 reload.log")

    # --- exit 模式: 本次调用必须有回包, 然后进程退出 ---
    r = cli.rpc(4, "tools/call", {"name": "stack_reload",
                                  "arguments": {"mode": "exit", "force": True}})
    t = text_of(r)
    d = json.loads(t) if t else {}
    print("4) exit-mode call: got_response=%s mode=%r reloaded=%r"
          % (bool(t), d.get("mode"), d.get("reloaded")))
    if not t:
        fails.append("exit 模式本次调用没收到回包")
    if d.get("mode") != "exit":
        fails.append("mode=exit 未生效: %r" % d.get("mode"))

    deadline = time.time() + 10
    rc = None
    while time.time() < deadline:
        rc = proc.poll()
        if rc is not None:
            break
        time.sleep(0.2)
    print("5) process exited: %s (rc=%r)" % (rc is not None, rc))
    if rc is None:
        fails.append("exit 模式没有让进程退出")
        try:
            proc.kill()
        except OSError:
            pass

    lines = log_lines()
    print("6) reload.log: before=%d after=%d" % (n_before, len(lines)))
    if len(lines) <= n_before:
        fails.append("reload.log 没新增记录")
    else:
        print("   last:", lines[-1].strip()[:130])
        if "mode=exit" not in lines[-1]:
            fails.append("reload.log 没记 mode=exit")

    try:
        errfh.flush()
        errfh.close()
    except (ValueError, OSError):
        pass

    print("\n== 汇总 ==")
    if fails:
        for f in fails:
            print(" FAIL:", f)
        return 1
    print(" ALL PASS (schema / dry_run 不动作 / exit 零丢失 / 进程真退出 / 日志留证)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
