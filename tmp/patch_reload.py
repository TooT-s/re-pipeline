# -*- coding: utf-8 -*-
"""把 ops/stack_mcp.py 里的 _do_reload 换成支持 exec/exit 双模式的版本。

Windows 实测: asyncio/MCP 服务 execv 之后客户端写 stdin 报 EINVAL,
新镜像虽然起来了但管道已断。故 Windows 默认走 exit(宿主重生),
POSIX 才走 exec(会话保留)。这段理由必须留在代码里,不能只留在对话里。
"""
import io
import re
import sys

PATH = r"C:\Users\20484\Documents\Default Project\ops\stack_mcp.py"

NEW = '''def _do_reload(dry_run: bool = False, mode: str = "auto",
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
                fh.write("%s reload pid=%d mode=%s argv=%s\\n"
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


'''


def main():
    s = io.open(PATH, encoding="utf-8", newline="").read().replace("\r\n", "\n")
    start = s.index("def _do_reload(dry_run: bool = False):")
    end = s.index('@app.call_tool(validate_input=False)', start)
    old = s[start:end]
    print("replacing %d chars with %d" % (len(old), len(NEW)))
    s = s[:start] + NEW + s[end:]

    # 调用点: 传上 mode / force
    before = s
    s = s.replace(
        '        if name == "stack_reload":\n'
        '            return _do_reload(bool(a.get("dry_run")))\n',
        '        if name == "stack_reload":\n'
        '            return _do_reload(bool(a.get("dry_run")),\n'
        '                              str(a.get("mode") or "auto"),\n'
        '                              bool(a.get("force")))\n')
    if s == before:
        print("WARN: call-site replace did not match")

    io.open(PATH, "w", encoding="utf-8", newline="").write(s)
    print("written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
