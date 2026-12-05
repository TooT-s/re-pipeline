# -*- coding: utf-8 -*-
"""BackendRun 增加 started_at (产物新鲜度判据需要知道"本次运行从何时开始")。"""
import io, ast
P = r"C:\Users\20484\Documents\Default Project\ops\recli.py"
s = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in s
if crlf: s = s.replace("\r\n", "\n")

old = '''    __slots__ = ("argv", "exit_code", "stdout", "stderr", "duration_ms", "timed_out", "spawn_error")

    def __init__(self, argv, exit_code, stdout, stderr, duration_ms, timed_out=False, spawn_error=None):
        self.argv = argv'''
new = '''    __slots__ = ("argv", "exit_code", "stdout", "stderr", "duration_ms", "timed_out",
                 "spawn_error", "started_at")

    def __init__(self, argv, exit_code, stdout, stderr, duration_ms, timed_out=False,
                 spawn_error=None, started_at=None):
        self.started_at = started_at if started_at is not None else (
            time.time() - (duration_ms or 0) / 1000.0)
        self.argv = argv'''
assert old in s
s = s.replace(old, new, 1)

if crlf: s = s.replace("\n", "\r\n")
ast.parse(s)
io.open(P, "w", encoding="utf-8", newline="").write(s)
print("OK")
