#!/usr/bin/env python
"""层 1 PreToolUse hook：拦住「用 shell 重定向 / 写文件 cmdlet 写代码文件」。

## 为什么需要这个脚本

AGENTS.md §6.7 第 4 条：代码文件只能经 Edit/Write/apply_patch 落盘，否则文件改动的
版本护栏（FS_STALE_VERSION）失效。这条禁止在 2026-12-23 之前**只是软约束**——实测
pwsh `Set-Content` 可以直接把 `.py` 写落盘，没有任何拦截。按原则 1「软约束绝不替代
硬闸」，本脚本把它变成硬闸。

## 协议（只读、只依赖 DSH 自己的 hook 协议）

安全红线（§6.7 第 5 条）：hook 不经沙箱与审批，必须只读。
本脚本只读 stdin、只做字符串判断，不写文件、不联网、不安装、不 spawn 子进程。

防腐层（§6.7 第 6 条）：不解析任何外部工具的输出格式。唯一的输入是本桥接包
有文档的 PreToolUse 负载 `{tool_name, tool_input:{command|script, ...}, tool_use_id}`。

## 阻断方式：exit 2 + stderr

`dsh-hook-protocol/lib/index.js` 的 `parseHookOutput`：`exitCode === BLOCKING_EXIT_CODE`
（=2）时强制 `decision = "block"`，且 stderr 成为 `reason`；合并时
`case "block": return 3;` → `case 3: return "deny"`，`dsh-hooks-claude-code/lib/index.js`
的 `tools/pre-execute` 收到 `deny` 就拒绝这次工具调用并把 reason 回喂给模型。

选 exit 2 而不是嵌套的 `hookSpecificOutput`：后者要求 `hookEventName` 精确等于
`"PreToolUse"`，否则整块字段被丢弃（同文件第 167 行），多一层出错面。

## 放行：exit 0、不输出

协议读不懂、负载缺字段、脚本自身异常 —— 一律 exit 0 放行。
宁可漏一次，也不因 hook 自身 bug 卡死整个会话。

## 已知不覆盖（如实记录，不假装覆盖）

- `python -c "open('x.py','w')"`、`node -e "fs.writeFileSync(...)"` 这类解释器内写文件。
- 非代码扩展名的文件（`.md` / `.txt` / `.tsv` ...）不在本条禁止范围内，
  §6.7 第 4 条针对的是代码文件，放宽到配置文件会产生假阳性。
"""
from __future__ import annotations

import json
import sys
from pathlib import PurePosixPath, PureWindowsPath

# 认定为「代码文件」的扩展名（小写、带点）。改这个集合等于改闸门口径，要重跑阳性对照。
CODE_EXTS = frozenset({
    ".py", ".pyi", ".pyx",
    ".js", ".mjs", ".cjs", ".jsx",
    ".ts", ".tsx", ".mts", ".cts",
    ".go", ".rs",
    ".java", ".kt", ".kts", ".scala",
    ".c", ".h", ".hpp", ".hh", ".cpp", ".cc", ".cxx",
    ".cs", ".fs",
    ".rb", ".php", ".pl", ".lua", ".jl", ".r",
    ".swift", ".m", ".mm",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
    ".bend",
})

# 会往文件写内容的 PowerShell cmdlet / 管道命令名（小写比较）。
WRITE_CMDLETS = frozenset({
    "set-content", "add-content", "out-file", "tee-object", "tee",
    "export-csv", "convertto-json", "set-itemproperty",
})

# .NET 直接写文件的静态方法名（小写比较）。
DOTNET_WRITERS = ("writealltext", "writealllines", "writeallbytes",
                  "appendalltext", "appendalllines")

# 这些工具的参数里才有 shell 脚本正文；其余工具不归这条禁止管。
SHELL_TOOLS = frozenset({"pwsh", "bash", "shell", "powershell", "cmd"})


def _norm_ext(token: str) -> str:
    """取一个路径 token 的扩展名，小写；取自 Windows 与 POSIX 两种语义的较大者。"""
    token = token.strip().strip("\"'`").strip()
    if not token:
        return ""
    win = PureWindowsPath(token).suffix.lower()
    posix = PurePosixPath(token).suffix.lower()
    # Windows 语义会把 `a/b.py` 的 basename 认成 `b.py`；POSIX 语义对 `C:\\x.py` 也成立。
    for cand in (win, posix):
        if cand in CODE_EXTS:
            return cand
    return win or posix


def _unquoted_positions(text: str) -> list[bool]:
    """标记每个字符是否在引号外。

    需要它来避免把 `echo "a > b.py"` 当成写入。三种引号都要处理：
    单引号（PowerShell 里不转义）、双引号（可被 ` 或 \\ 转义）、
    PowerShell here-string 的 `@"..."@` / `@'...'@` 用普通引号规则即可覆盖其正文。
    """
    out = [True] * len(text)
    quote: str | None = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote is None:
            if ch in ("'", '"'):
                quote = ch
                out[i] = False
            i += 1
            continue
        # 引号内
        out[i] = False
        if ch in ("`", "\\"):          # 转义：下一个字符也属于引号内
            if i + 1 < n:
                out[i + 1] = False
            i += 2
            continue
        if ch == quote:
            quote = None
        i += 1
    return out


def _redirection_targets(text: str) -> list[str]:
    """找出所有在引号外、且目标不是文件描述符的 `>` / `>>` 目标路径。"""
    flags = _unquoted_positions(text)
    targets: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] != ">" or not flags[i]:
            i += 1
            continue
        # `2>` / `1>` 这类 fd 前缀不影响判断：目标是不是 fd 由下一字符决定
        j = i + 1
        if j < n and text[j] == ">":    # `>>`
            j += 1
        while j < n and text[j] in " \t":
            j += 1
        if j >= n:
            break
        nxt = text[j]
        # `>&1` / `>&2` / `>(` 之类：不是写普通文件
        if nxt in "&()<>|;":
            i = j + 1
            continue
        k = j
        while k < n and flags[k] and text[k] not in " \t\r\n;|&<>()":
            k += 1
        if k > j:
            targets.append(text[j:k])
        i = k
    return targets


def _tokens(text: str) -> list[str]:
    """粗糙分词：按空白、shell 元字符与逗号切开，保留带点的路径 token。

    逗号必须切开：`[IO.File]::WriteAllText("a.py","x")` 里路径与下一个实参
    只隔一个逗号，不切就会粘成 `"a.py","x"` 而使扩展名判不出来（实测漏报）。
    """
    out: list[str] = []
    buf: list[str] = []
    for ch in text:
        if ch in " \t\r\n;|&()<>,=":
            if buf:
                out.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if buf:
        out.append("".join(buf))
    return out


def judge(command: str) -> str | None:
    """返回阻断原因；None 表示放行。纯函数，便于单测与契约测试。"""
    if not command or not command.strip():
        return None

    # 1) 重定向到代码文件
    for target in _redirection_targets(command):
        ext = _norm_ext(target)
        if ext in CODE_EXTS:
            return (f"检测到 shell 重定向写入代码文件 `{target}`（{ext}）。\n"
                    "AGENTS.md §6.7 第 4 条：代码文件只能经 Edit/Write/apply_patch 落盘，"
                    "否则文件改动的版本护栏失效。请改用 Edit/Write/apply_patch。")

    lowered = command.lower()

    # 2) 写文件 cmdlet / tee：命令里出现写入者，且命令里出现代码文件路径
    hits = [name for name in WRITE_CMDLETS
            if f"{name} " in lowered or f"{name}\t" in lowered
            or lowered.endswith(name) or f"-{name} " in lowered]
    dotnet = [name for name in DOTNET_WRITERS if name in lowered]
    if hits or dotnet:
        for tok in _tokens(command):
            ext = _norm_ext(tok)
            if ext in CODE_EXTS:
                who = ", ".join(hits + dotnet)
                return (f"检测到用 `{who}` 把内容写进代码文件 `{tok}`（{ext}）。\n"
                        "AGENTS.md §6.7 第 4 条：代码文件只能经 Edit/Write/apply_patch 落盘，"
                        "否则文件改动的版本护栏失效。请改用 Edit/Write/apply_patch。")

    return None


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return 0                       # 协议读不懂就放行，绝不误伤会话
    if not isinstance(payload, dict):
        return 0

    tool = str(payload.get("tool_name") or "")
    if tool.lower() not in SHELL_TOOLS:
        return 0                       # 不是 shell 工具，不归本闸管

    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return 0
    command = (tool_input.get("command")
               or tool_input.get("script")
               or tool_input.get("cmd")
               or "")
    if not isinstance(command, str):
        return 0

    reason = judge(command)
    if reason is None:
        return 0
    # exit 2 + stderr = 阻断；hook-protocol 把 block 归一成 deny
    sys.stderr.write("层 1 硬闸拦截（PreToolUse）：\n" + reason + "\n")
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:                  # 任何自身异常都不许卡死会话
        sys.exit(0)
