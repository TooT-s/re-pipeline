#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""stdio_guard.py —— 给"会往 stdout 打废话"的 MCP 服务器做一层 stdout 净化。

问题
----
本机 burp 的 mcp-proxy-all.jar 启动时往 **stdout** 打了两类非协议行：

    kotlin-logging: initializing... active logger factory: Slf4jLoggerFactory
    2026-12-03 16:59:00.291 [main] INFO SseClient - Successfully connected to ...

MCP 的 stdio 传输是**行分隔的 JSON-RPC**，任何一行不是 JSON 都会让客户端
（本机是 mcp 的 pydantic 校验）抛

    pydantic_core._pydantic_core.ValidationError: 1 validation error for JSONRPCMessage
    Invalid JSON: expected value at line 1 column 1 [type=json_invalid,
    input_value='kotlin-logging: initiali...y: Slf4jLoggerFactory\\r', input_type=str]

而且不是"这一条被丢掉了"那么轻 —— 客户端的 stdout_reader 会直接崩，整个
后端的会话从此不再可用。

做法
----
把真实服务器当作子进程跑，**只把合法 JSON-RPC 的行转发给我们的 stdout**，
其余一律转到 stderr（保留可诊断性，不再污染协议）。stdin 方向原样透传。

判定"合法"用两层，都过才算：
    1. 第一个非空白字符是 `{`（JSON-RPC 永远是 object）
    2. json.loads 能解析，且带 "jsonrpc" 键（值必须是 "2.0"）

用法
----
    python ops/stdio_guard.py -- <command> [args...]

在 stack_mcp 的 BACKENDS 里就是这么挂的：

    "cmd": [PYW, os.path.join(HERE, "stdio_guard.py"), "--", JAVA, "-jar", ...]
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading

BUF_LIMIT = 64 * 1024 * 1024


def _is_jsonrpc(line: bytes) -> bool:
    s = line.strip()
    if not s or s[:1] != b"{":
        return False
    try:
        obj = json.loads(s.decode("utf-8", "replace"))
    except ValueError:
        return False
    return isinstance(obj, dict) and obj.get("jsonrpc") == "2.0"


def main() -> int:
    argv = sys.argv[1:]
    if argv and argv[0] == "--":
        argv = argv[1:]
    if not argv:
        print("usage: stdio_guard.py -- <command> [args...]", file=sys.stderr)
        return 2

    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    # Java 侧的日志压制：Logback 尊重这几点，能把 INFO 关掉省得靠过滤
    env.setdefault("JAVA_TOOL_OPTIONS", "")
    env["JAVA_TOOL_OPTIONS"] = (env["JAVA_TOOL_OPTIONS"] + " -Dfile.encoding=UTF-8").strip()

    proc = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        bufsize=0,
        env=env,
    )

    out = sys.stdout.buffer
    dropped = 0

    def pump_stdout() -> None:
        nonlocal dropped
        assert proc.stdout is not None
        for line in iter(proc.stdout.readline, b""):
            if _is_jsonrpc(line):
                out.write(line)
                if not line.endswith(b"\n"):
                    out.write(b"\n")
                out.flush()
            else:
                dropped += 1
                try:
                    sys.stderr.write("[stdio_guard] " + line.decode("utf-8", "replace"))
                    sys.stderr.flush()
                except Exception:                        # noqa: BLE001
                    pass

    t = threading.Thread(target=pump_stdout, daemon=True)
    t.start()

    def pump_stdin() -> None:
        assert proc.stdin is not None
        try:
            while True:
                chunk = sys.stdin.buffer.read1(65536) if hasattr(sys.stdin.buffer, "read1") \
                    else sys.stdin.buffer.read(65536)
                if not chunk:
                    break
                proc.stdin.write(chunk)
                proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except Exception:                            # noqa: BLE001
                pass

    threading.Thread(target=pump_stdin, daemon=True).start()

    rc = proc.wait()
    t.join(timeout=2)
    if dropped:
        print(f"[stdio_guard] suppressed {dropped} non-JSON line(s) on stdout",
              file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
