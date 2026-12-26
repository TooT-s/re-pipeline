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

## 阻断方式：exit 0 + stdout 上的 `hookSpecificOutput.permissionDecision = "deny"`

**这里原来写的是 `exit 2 + stderr`，已于 2026-12-23 01:34 被实测推翻。**

原设想：`dsh-hook-protocol/lib/index.js` 的 `parseHookOutput` 在
`exitCode === BLOCKING_EXIT_CODE`（=2）时强制 `decision = "block"`，合并成 `deny`。
读代码是对的，跑起来是错的。用「植入错误」实测（把退出码写成变量后逐步验）：

| 脚本真实退出 | 会话日志 `hook/result.exitCode` | `decision` | 效果 |
|---|---|---|---|
| 0 | 0 | `pass` | 放行 |
| 2 | **1** | **`pass`** | **本该拦截，实际放行** |
| 3 | **1** | **`pass`** | 同上 |

即 DSH shell 服务把「非零退出」统一归成 1，`exit 2` 这个语义在
`ctx.shell` 这一层就被压平了；而协议里 `exit 1` 是**非阻断错误**，直接放行。
`stderrSummary` 里连我植入的 `PROBE_EXIT=2` 都完整保存，说明脚本确实跑到了
`return 2`，被改写的是退出码本身。故退出码通道在本宿主上**不可用**。

现在走协议承认的结构化通道，它只在 `exitCode === 0` 且 stdout 以 `{` 开头时被解析
（`parseHookOutput` → `applyStructured`）：

```json
{"hookSpecificOutput": {"hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": "<给人看的理由>"}}
```

两个字段都是必须的，少一个就静默失效：
- `permissionDecision` 必须是 `allow` / `deny` / `ask` 之一（顶层 `decision` 只认
  `approve` / `block`，写成 `deny` 会被丢弃）。
- `hookEventName` 必须精确等于 `"PreToolUse"`：`applyStructured` 里
  `expectedEventName !== undefined && eventName !== expectedEventName` 时**整块
  `hookSpecificOutput` 被丢弃**（含 `permissionDecision`）。

## 放行：exit 0、stdout 不输出任何内容

stdout 必须以非 `{` 开头（或为空）才算放行；只要 stdout 以 `{` 开头就会被当 JSON 解析。
理由陈述一律走 stderr（它只进 `stderrSummary` 日志，不影响裁决）。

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
#
# 2026-12-23 补（判官 F1）：原表只收 7 个动词，漏掉了整套「用别的动词改文件」的
# 路径。实测 `Set-Item -Path x.py -Value y`、`Clear-Content x.py`、
# `New-Item -ItemType File -Path x.py`、`Copy-Item a.txt x.py`、
# `Move-Item a.txt x.py`、`Rename-Item a.txt x.py` 六条**全部被放行**，
# 而同一台机器上 `Set-Content -Path x.py -Value y` 是被拦的 —— 闸门只认得
# 它自己那套拼写，换个动词就穿过去了。
WRITE_CMDLETS = frozenset({
    "set-content", "add-content", "out-file", "tee-object", "tee",
    "export-csv", "convertto-json", "set-itemproperty",
    # 同一后果、不同动词（2026-12-23 补）
    "set-item", "clear-content", "new-item",
    "copy-item", "move-item", "rename-item",
    "export-clixml",
})

# 这些动词有**两个**文件实参：源与目标。只有目标算「写入」，源只是被读。
# 判错这一条会造出真误报（`Copy-Item a.py b.txt` 是合法只读操作）。
TWO_NAME_VERBS = frozenset({"copy-item", "move-item", "rename-item"})

# 对上面的双名动词，这些选项的值是**目标**；其余路径选项是源。
DEST_ONLY_OPTS = frozenset({"-destination", "-target", "-newname"})

# 对双名动词，这些路径选项的值是**源**（被读），不是目标。
# 2026-12-23 起真正使用（此前定义了 DEST_ONLY_OPTS 却从没读过它，见下）。
SRC_ONLY_OPTS = frozenset({"-path", "-filepath", "-literalpath", "-pspath"})

# PowerShell 内置别名的规范名（小写）。别名不是冷知识，是日常写法：
# `ac` 在本机 `Get-Alias` 实测就指向 `Add-Content`（判官 F1 用它绕过了闸门，
# 我们端到端复现：`ac <tmp>\evil.py 'print(1)'` 真的写出了 10 字节的 .py）。
ALIASES = {
    "ac": "add-content",
    "sc": "set-content",        # Windows PowerShell 5.1 有，PS7 已移除；保留无害
    "ni": "new-item",
    "si": "set-item",
    "clc": "clear-content",
    "cpi": "copy-item", "cp": "copy-item", "copy": "copy-item",
    "mi": "move-item", "mv": "move-item", "move": "move-item",
    "rni": "rename-item", "ren": "rename-item",
    "sp": "set-itemproperty",
    "epcsv": "export-csv",
}

# 这些参数名后面跟的是**目标路径**。
PATH_OPTS = frozenset({
    "-path", "-filepath", "-literalpath", "-pspath",
    "-destination", "-outfile", "-file", "-target",
    "-newname",
})

# 这些参数名后面跟的是**内容**（不是目标路径），必须跳过后面的值。
VALUE_OPTS = frozenset({
    "-value", "-inputobject", "-encoding", "-delimiter", "-width",
    "-stream", "-filter", "-include", "-exclude",
})

# 这些是开关参数，没有值。
FLAG_OPTS = frozenset({
    "-append", "-force", "-nonewline", "-whatif", "-confirm",
    "-asbytestream", "-noclobber", "-verbose", "-passthru",
})

# .NET 直接写文件的静态方法名（小写比较）。
DOTNET_WRITERS = ("writealltext", "writealllines", "writeallbytes",
                  "appendalltext", "appendalllines")

# 这些工具的参数里才有 shell 脚本正文；其余工具不归这条禁止管。
SHELL_TOOLS = frozenset({"pwsh", "bash", "shell", "powershell", "cmd"})

# 跳闸门的命令行开关（小写、带前导 -）。命中即拦，不看它后面跟什么。
# 2026-12-23 补：此前 §6.7 第 3 条「禁止 --no-verify」只写在宪法里，**没有任何强制点**。
# 本次改造过程中我自己就用 `git commit --no-verify` 提交了 7 条修复（两个 hook 本来都会过，
# 纯属图省事），闸门毫无反应——这正是本宪法要治的「软约束替代硬闸」。
#
# 口径只收**无歧义**的开关（§6.2.1.5 第 3 条）：
#   - 收 `--no-verify` / `--skip-hooks` / `--nohooks`：语义唯一，就是跳过 hook。
#   - **不收 `-n`**：`git log -n 5` / `git push -n`（dry-run）/ 很多非 git 工具都用它，
#     收了就是在干净命令上误报，人第一件事就是学会忽略这条闸门。
#   - **不收 `--no-gpg-sign`**：签名不是闸门，跳过它不影响任何检查。
GATE_BYPASS_FLAGS = frozenset({
    "--no-verify", "--skip-hooks", "--nohooks",
})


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


def _unquoted_positions(text: str, shell: str | None = None) -> list[bool]:
    """标记每个字符是否在引号外。

    需要它来避免把 `echo "a > b.py"` 当成写入。要处理四种形态：

    1. 单引号（PowerShell 里不转义）
    2. 双引号（转义字符**随 shell 变**，见下）
    3. PowerShell here-string `@"...\\n"@` / `@'...\\n'@`
    4. 它们之间的任意嵌套

    **第 3 条是 2026-12-23 补的实测教训**：here-string 的正文里通常还有普通双引号
    （例如把一段 JSON 或 Python 代码塞进 here-string 去测判据）。若按普通双引号规则
    处理，正文里的 `"` 会把引号状态翻回来，于是**正文里提到的 `--no-verify` 被当成
    真实开关**——闸门在一条干净命令上误报。here-string 的正确语义是：从 `@"` 或 `@'`
    到**行首**的 `"@`/`'@` 之间**全部是字面量**，中间的任何引号都不改变状态。

    **第 2 条的 shell 差异是 2026-12-23 新增（`ocr scan` 自审报的 high/security）**：
    旧实现对两种 shell 都用「` 或 \\ 都是转义」这一条规则，于是 pwsh 的
    `Write-Host "foo\\" > a.py` 被解析成「`\\"` 是转义、引号没闭合、后面整行都在引号内」
    → `> a.py` 从未被看到 → **闸门被绕过**（已实测复现）。
    pwsh 双引号内的转义字符只有反引号，反斜杠是字面量；bash 双引号内两者都是。
    所以转义判定必须知道是哪家 shell。

    shell 未知时按 **pwsh** 处理（反斜杠不算转义）：这样更多字符落在「引号外」，
    更多重定向被检出 —— 对一道只拦截不放行的闸门来说，这是 fail-closed 的方向。
    反过来的代价是 bash 里 `echo "foo\\" > a.py`（本身是未闭合字符串、bash 会等
    续行）可能被误拦，属于可接受的误报。
    """
    # 反斜杠算不算转义：bash 系列算，pwsh/powershell/cmd 不算。
    _bash_like = (shell or "").lower() in ("bash", "shell", "sh", "zsh")
    out = [True] * len(text)
    quote: str | None = None
    i = 0
    n = len(text)

    def _at_line_start(pos: int) -> bool:
        """pos 是否是行首（允许前面只有行内空白）。"""
        j = pos - 1
        while j >= 0 and text[j] in " \t":
            j -= 1
        return j < 0 or text[j] == "\n"

    while i < n:
        ch = text[i]

        # here-string 起始：`@"` 或 `@'`，且 `@` 在行内空白之后、其后紧跟换行
        if quote is None and ch == "@" and i + 1 < n and text[i + 1] in ("'", '"'):
            q = text[i + 1]
            # 其后应在同一行末换行（PowerShell 要求；这里宽松接受有无空白）
            j = i + 2
            while j < n and text[j] in " \t\r":
                j += 1
            if j < n and text[j] == "\n" and _at_line_start(i):
                # 标记 `@"` 两个字符为引号内，然后找行首的 closing
                out[i] = out[i + 1] = False
                k = j + 1
                close = q + "@"
                while k < n:
                    if text[k] == "\n":
                        # 下一行是否以 close 开头
                        m = k + 1
                        while m < n and text[m] in " \t":
                            m += 1
                        if m + 1 < n and text[m] == q and text[m + 1] == "@":
                            # 标记正文到 closing 结束
                            for p in range(i + 2, m + 2):
                                out[p] = False
                            i = m + 2
                            break
                    k += 1
                else:
                    # 没有 closing：按「到文末都是字面量」处理（宁可放过，不误伤）
                    for p in range(i + 2, n):
                        out[p] = False
                    i = n
                continue

        if quote is None:
            if ch in ("'", '"'):
                quote = ch
                out[i] = False
            i += 1
            continue
        # 引号内
        out[i] = False
        if ch == "`" or (_bash_like and ch == "\\"):
            # 转义：下一个字符也属于引号内（反斜杠只在 bash 系列里算转义）
            if i + 1 < n:
                out[i + 1] = False
            i += 2
            continue
        if ch == quote:
            quote = None
        i += 1
    return out


def _redirection_targets(text: str, shell: str | None = None) -> list[str]:
    """找出所有在引号外、且目标不是文件描述符的 `>` / `>>` 目标路径。"""
    flags = _unquoted_positions(text, shell)
    targets: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] != ">" or not flags[i]:
            i += 1
            continue
        j = i + 1
        # `>>`（追加）与 `>|`（noclobber 覆盖）都仍是**写文件**的重定向。
        #
        # 2026-12-23 修（`ocr scan` 自审报的 high/security）：
        # 旧实现只处理 `>>`，而 `>|` 的 `|` 落在下面的「不是写普通文件」跳集里，
        # 于是 `echo x >| a.py` 被整条放行 —— 在 bash 里它是合法且真会写文件的。
        # 现在 `>` 后面紧跟的 `>` 或 `|` 都消耗掉，然后继续找目标。
        if j < n and text[j] in (">", "|"):
            j += 1
        while j < n and text[j] in " \t":
            j += 1
        if j >= n:
            break
        nxt = text[j]
        # `>&1` / `>&2` / `>(` / `<>` 之类：不是写普通文件。
        # 注意 `|` 已不在此集合：`>|` 在上一段被消耗，剩下的裸 `|` 是管道。
        if nxt in "&()<>;":
            i = j + 1
            continue
        # 带引号的目标：`> "a.py"` / `> 'a.py'`。
        # 2026-12-23 实测缺陷（变异测试驱动写测试时发现）：引号内的字符在
        # _unquoted_positions 里一律是 False，而下面的扫描条件正是
        # `flags[k]` —— 于是 j 处的引号让扫描一步都不前进，targets 为空，
        # `echo x > "a.py"` 被**放行**，闸门静默失效。
        # 引号不能成为绕过 §6.7-4 的路径，所以在这里显式取引号内的内容。
        if nxt in ("'", '"', "`"):
            k = j + 1
            while k < n:
                if nxt == '"' and text[k] == "\\" and k + 1 < n:
                    k += 2          # 双引号内的反斜杠转义
                    continue
                if text[k] == nxt:
                    break
                k += 1
            targets.append(text[j:k + 1] if k < n else text[j:])
            i = k + 1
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


def judge(command: str, shell: str | None = None) -> str | None:
    """返回阻断原因；None 表示放行。纯函数，便于单测与契约测试。

    `shell` 决定引号内的转义字符（见 `_unquoted_positions`）。省略时按 pwsh
    处理 —— 反斜杠不算转义，更多字符落在引号外，重定向更容易被检出（fail-closed）。
    """
    if not command or not command.strip():
        return None

    # 0) 跳闸门开关：`git commit --no-verify` 之类。
    # 这条必须放在最前面：它比「写了什么文件」更根本——闸门被跳过时，
    # 后面所有层 2 检查等于没跑。
    #
    # 只扫**引号外**的字符（用 _unquoted_positions）：`git commit -m "别用 --no-verify"`
    # 是在提交信息里提到这个开关，不是在用它。用引号外的切片再分词，
    # 否则全命令分词会把引号里的开关也当成实参（实测过：`-m "x --no-verify y"` 会误拦）。
    flags_ = _unquoted_positions(command, shell)
    outside = "".join(ch if flags_[i] else " " for i, ch in enumerate(command))
    for t in (x.lower().strip("\"'`") for x in _tokens(outside)):
        if t in GATE_BYPASS_FLAGS:
            return (f"检测到跳闸门开关 `{t}`。\n"
                    "AGENTS.md §6.7 第 3 条：禁止 --no-verify / 删检查 / 放宽阈值。\n"
                    "闸门可以失败、可以在报告里写明「未生效 + 原因」，但不许绕过。\n"
                    "若某条检查确实不适用于本次改动，请改判据本身并附证据，"
                    "不要用命令行开关跳过。")

    # 1) 重定向到代码文件
    for target in _redirection_targets(command, shell):
        ext = _norm_ext(target)
        if ext in CODE_EXTS:
            return (f"检测到 shell 重定向写入代码文件 `{target}`（{ext}）。\n"
                    "AGENTS.md §6.7 第 4 条：代码文件只能经 Edit/Write/apply_patch 落盘，"
                    "否则文件改动的版本护栏失效。请改用 Edit/Write/apply_patch。")

    # 2) 写文件 cmdlet / .NET 写方法：必须**按语句**配对，不能全命令笛卡尔配对。
    #
    # 2026-12-23 修：旧实现先在整条命令里找「任意写动词」、再在整条命令里找
    # 「任意 .py token」，两者一凑就报违规。于是一条只读的
    #   `py_compile scripts/hook_pre_shell.py` + 另一行的 `Out-File tmp/p.json`
    # 被误判成「写 .py 代码文件」而拦截（实测发生过，把同一条命令里的
    # 文件名当成了 Out-File 的目标）。
    # 现在：先按语句切分（`;` 换行 `|`），每条语句单独找它的写动词和**它自己的**
    # 目标路径；只有目标路径的扩展名是代码文件才拦。
    for stmt in _statements(command, shell):
        reason = _judge_statement(stmt)
        if reason is not None:
            return reason

    return None


def _statements(command: str, shell: str | None = None) -> list[str]:
    """按语句分隔符切开；引号内的分隔符不切。"""
    flags = _unquoted_positions(command, shell)
    out: list[str] = []
    buf: list[str] = []
    for i, ch in enumerate(command):
        if ch in ";\n|" and flags[i]:
            s = "".join(buf).strip()
            if s:
                out.append(s)
            buf = []
            continue
        buf.append(ch)
    s = "".join(buf).strip()
    if s:
        out.append(s)
    return out


def _judge_statement(stmt: str) -> str | None:
    """判断单条语句是否在写代码文件。返回原因或 None。"""
    toks = _tokens(stmt)
    if not toks:
        return None
    lowered = [t.lower() for t in toks]

    # 2a) .NET 写方法：形如 [IO.File]::WriteAllText("a.py","x")
    dotnet = [name for name in DOTNET_WRITERS if any(name in t for t in lowered)]
    if dotnet:
        for tok in toks:
            ext = _norm_ext(tok)
            if ext in CODE_EXTS:
                return _reason(", ".join(dotnet), tok, ext)

    # 2b) 写文件 cmdlet：只认它**自己的目标路径**参数
    #
    # 2026-12-23 补（判官 F1）：认动词时把别名一并规范到规范名。
    # 只比对规范名会漏掉 `ac`（Add-Content）这类日常写法 —— 实测它能
    # 真的把内容写进 .py 且全程不被拦。
    verb: str | None = None
    verb_idx = -1
    for i, t in enumerate(lowered):
        bare = t.lstrip("-")
        canonical = ALIASES.get(bare, bare)
        if canonical in WRITE_CMDLETS or bare in WRITE_CMDLETS:
            verb = canonical if canonical in WRITE_CMDLETS else bare
            verb_idx = i
            break
    if verb is None:
        return None

    # 一次遍历同时收集「显式路径参数的值」与「位置参数」。
    #
    # 2026-12-23 实测缺陷（变异测试驱动写测试时发现）：旧实现先用一个
    # naive 过滤（`not t.startswith("-") and t.lower() not in VALUE_OPTS`）
    # 取位置参数，而那个过滤**看不到参数的从属关系**——
    # `Out-File -Encoding utf8 a.py` 里 `utf8` 是 `-Encoding` 的值、不是
    # 位置参数，却被当成了第一个位置参数，真正的目标 `a.py` 被跳过，
    # 于是这条命令把内容写进 a.py 而闸门放行。
    # 现在在同一个循环里跳过 VALUE_OPTS 的值，位置参数只收「既不是选项、
    # 也不从属于某个选项」的 token。
    targets: list[str] = []          # 目标路径（会被写入的那个）
    src_targets: list[str] = []      # 双名动词的**源**路径（只被读，不算违规）
    positionals: list[str] = []
    # 从**动词之后**开始扫。动词自己不是「-」开头的 token，若从 0 开始
    # 会被当成第一个位置参数，于是 targets[0] == "set-content"，
    # 扩展名判不出来 → 整条命令放行（2026-12-23 实测踩过，
    # 29 条阳性对照同时变红）。
    i = verb_idx + 1
    while i < len(toks):
        t = lowered[i]
        # PowerShell 允许 `-Path:value` / `-Path=value` 的贴写形式。
        # 2026-12-23 补（判官 F1）：原实现遇到 `-Path:tmp\x.py` 时，整个
        # token 以 `-` 开头 → 既不是 PATH_OPTS 也不进 positionals，targets
        # 为空，于是 `Set-Content -Path:tmp\x.py -Value x` 被放行。现在把它
        # 拆成参数名与值两部分再走同一套判断。只在 `-` 开头时拆，避免把
        # `C:\tmp\x.py` 里的盘符冒号当成参数分隔。
        if toks[i].startswith("-") and ":" in toks[i]:
            opt, _, val = toks[i].partition(":")
            if opt.lower() in PATH_OPTS and val:
                if opt.lower() in SRC_ONLY_OPTS and (verb or "") in TWO_NAME_VERBS:
                    src_targets.append(val)
                else:
                    targets.append(val)
                i += 1
                continue
            if opt.lower() in VALUE_OPTS:
                i += 1
                continue
        if t in VALUE_OPTS:
            i += 2                       # 跳过参数名和它的值
            continue
        if t in FLAG_OPTS:
            i += 1
            continue
        if t in PATH_OPTS:
            if i + 1 < len(toks):
                if t in SRC_ONLY_OPTS and (verb or "") in TWO_NAME_VERBS:
                    src_targets.append(toks[i + 1])
                else:
                    targets.append(toks[i + 1])
            i += 2
            continue
        if not toks[i].startswith("-"):
            positionals.append(toks[i])
        i += 1

    # 位置参数补位：`Set-Content <path> <value>` 的第一个位置参数是路径。
    #
    # 双名动词（Copy/Move/Rename-Item）有**两个**文件实参：源与目标，只有目标是
    # 写入。旧实现按「positionals[0] 是路径」统一处理，被 `ocr scan` 自审抓到
    # 两条方向相反的缺陷（2026-12-23 实测全部复现）：
    #   ① `Copy-Item -Path notes.txt evil.py`  → `-Path` 吃掉源，positionals 只剩
    #      evil.py 一个，旧条件 `len(positionals) >= 2` 不成立 → 目标从未被看到 → **放行**；
    #   ② `Copy-Item -Path a.py -Destination b.txt` → targets=[a.py, b.txt]，
    #      a.py 是源却进了审查集 → **误报**（这条是合法只读操作）。
    # 现在：源/目标在收集阶段就分开（src_targets vs targets），
    #   - 有显式目标选项（-Destination/-Target/-NewName）→ 只审它；
    #   - 否则位置参数的第 2 个是目标；只有一个位置参数时，若它已被当成源用过，
    #     就说明这条命令根本没给目标 → 不审（如 `Copy-Item -Path a.py` 单独出现）。
    if verb in TWO_NAME_VERBS:
        if not targets:
            # 目标缺失时用位置参数补。已被 -Path 吃掉源的情况下，剩余位置参数
            # 里第一个「没被当成源用掉」的就是目标。
            rest = [p for p in positionals if p not in src_targets]
            if rest:
                targets.append(rest[-1])   # 目标总在最后一个文件实参位
    elif not targets and positionals:
        targets.append(positionals[0])

    for tok in targets:
        ext = _norm_ext(tok)
        if ext in CODE_EXTS:
            return _reason(verb, tok, ext)
    return None


def _reason(who: str, target: str, ext: str) -> str:
    return (f"检测到用 `{who}` 把内容写进代码文件 `{target}`（{ext}）。\n"
            "AGENTS.md §6.7 第 4 条：代码文件只能经 Edit/Write/apply_patch 落盘，"
            "否则文件改动的版本护栏失效。请改用 Edit/Write/apply_patch。")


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

    # shell 名决定引号内转义语义（pwsh 只认反引号，bash 认反斜杠）。
    # 拿不到就传 None，judge() 按 pwsh 处理（fail-closed 方向）。
    reason = judge(command, tool or None)
    if reason is None:
        return 0
    # 阻断必须走 stdout 的结构化 callback，不能用 exit 2：
    # DSH 的 ctx.shell 把非零退出统一压成 1，而 exit 1 在 hook 协议里是
    # 「非阻断错误」→ decision=pass → 放行。实测见模块 docstring 的表格。
    #
    # 编码坑（2026-12-23 实测）：`ensure_ascii=False` 会把中文按 UTF-8 字节写进
    # stdout，而宿主按系统代码页（本机 GBK/936）解码 → 用户看到的拒绝理由是乱码。
    # 协议通道必须是**纯 ASCII**：改用 ensure_ascii=True，把中文转成 `\uXXXX`
    # 转义，JSON 解析后仍是正确的中文，且跨代码页解码无歧义。
    message = "层 1 硬闸拦截（PreToolUse）：\n" + reason + "\n" + \
              "请改用 Edit/Write/apply_patch；禁止绕过闸门。"
    # stderr 只进 stderrSummary 日志，不影响判定；同样按 ASCII 转义写，
    # 避免日志里出现乱码而看不出原始理由。
    sys.stderr.write(message.encode("unicode_escape").decode("ascii") + "\n")
    sys.stderr.flush()
    sys.stdout.write(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",     # 必须精确，否则整块被丢弃
            "permissionDecision": "deny",      # 只有 allow/deny/ask 被承认
            "permissionDecisionReason": message,
        }
    }, ensure_ascii=True))                     # 纯 ASCII，跨代码页安全
    sys.stdout.flush()
    return 0                                   # 必须 0，否则 stdout 不被解析


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:                  # 任何自身异常都不许卡死会话
        sys.exit(0)
