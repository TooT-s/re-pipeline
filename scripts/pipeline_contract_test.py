#!/usr/bin/env python
"""六层质量流水线 · 契约测试（升级前后都必须全绿）。

设计铁律（AGENTS.md §6.7 第 6 条）：
  只依赖**退出码**与**固定入口**，不解析任何外部工具输出的版式。
  需要「有输出」时只判断非空，不按字段名 grep —— 否则上游改一版文案就误判。

三态判定，绝不把跳过当通过：
  PASS  实测通过
  FAIL  实测失败（整体退出码 1）
  SKIP  装不了/没配置/本仓库不具备前提 —— 报告里必须如实列成「未生效」

用法：
  python scripts/pipeline_contract_test.py            # 全部
  python scripts/pipeline_contract_test.py --only hooks,precommit
  python scripts/pipeline_contract_test.py --list

只读为主：本脚本自己不是 hook，但除临时目录外不修改任何文件。
临时文件一律写进 %TEMP%/pipeline-contract-<pid>/ 并在结束时删除。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parent.parent
PY = "D:/python.exe" if Path("D:/python.exe").exists() else sys.executable
DSH_HOME = Path(os.environ.get("DSH_HOME") or Path.home() / ".dsh")
PROFILE = os.environ.get("DSH_PROFILE", "desktop")

_results: list[tuple[str, str, str]] = []   # (check_id, state, detail)


def record(check_id: str, state: str, detail: str = "") -> None:
    _results.append((check_id, state, detail))
    icon = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "SKIP"}[state]
    line = f"[{icon}] {check_id}"
    if detail:
        line += f"  — {detail}"
    print(line, flush=True)


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 120,
        stdin_text: str | None = None) -> tuple[int, str]:
    # 第 0 项先经 which() 解析成真实路径：Windows 上 npm -> npm.CMD，
    # 否则 subprocess(shell=False) 会 FileNotFoundError 把「装着」报成「没装」。
    argv = list(cmd)
    if argv and not Path(argv[0]).is_absolute():
        argv[0] = shutil.which(argv[0]) or argv[0]
    try:
        p = subprocess.run(argv, cwd=str(cwd) if cwd else None,
                           input=stdin_text, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
    except FileNotFoundError:
        return 127, f"命令不存在: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"超时({timeout}s): {' '.join(cmd)}"
    return p.returncode, ((p.stderr or "") + (p.stdout or "")).strip()


def which(exe: str) -> str | None:
    return shutil.which(exe)


def cmd_works(exe: str, version_flag: str = "--version", timeout: int = 60) -> bool:
    """这条命令真的能跑吗？只信实测退出码，不信 which() 的布尔结论。"""
    rc, _ = run([exe, version_flag], timeout=timeout)
    return rc != 127


def _fmt(ts: float | None) -> str:
    if ts is None:
        return "?"
    import datetime
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _harness_start_time() -> float | None:
    """**我自己所属**的 harness 进程的启动时间（epoch 秒）；定位不到返回 None。

    为什么必须有这条实测：hooks 桥接插件**只在进程启动时读一次** hooks.json，
    配置写在进程启动之后等于没写，而脚本级的阳性对照照样全绿（层 1 静默失效）。
    2026-12-23 实测撞到过：hooks.json mtime 23:51 晚于 harness 启动 23:20，会话里
    Write 坏代码完全不被拦，但契约测试当时仍报 6/6 全 PASS。

    为什么不能用「所有同名进程里最早的那个」：实测本机同时存在 19:54 起的残留实例
    与 23:20 起的当前实例，取最早会拿到**别人的**启动时间，把已接通的会话判成
    未接通（假 FAIL）。所以从自身 PID 沿 th32ParentProcessID 往上走，命中的
    第一个 harness 进程才是当前会话真正依赖的那个。

    走 Win32 API 取进程创建时间与父进程关系，不解析任何命令行的输出格式（宪法 R-001）。
    """
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]

    TH32CS_SNAPPROCESS, INVALID, PROCESS_QUERY_LIMITED = 0x2, -1, 0x1000

    # 一次快照读出全表：pid -> (ppid, exe)
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID:
        return None
    procs: dict[int, tuple[int, str]] = {}
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = k32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            procs[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID),
                                               entry.szExeFile or "")
            ok = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    if not procs:
        return None

    # 沿父链上溯，收集链上**所有** harness 进程。
    #
    # 为什么不取「第一个命中的」：DSH 每次跑 shell 命令都用 DSH_NODE_EXECUTABLE
    # （就是 DeepSeek Harness.exe，以 ELECTRON_RUN_AS_NODE=1 当 node 用）新起一个
    # 助手进程，创建时间就是此刻。实测把它当成 harness 会得到「启动时间=现在」，
    # 于是任何配置 mtime 都早于它 —— 恒 PASS，正好把本检查要抓的静默失效放过。
    # 常驻主进程是整条链上**最早**创建的那个，取它才唯一且稳定。
    chain: list[int] = []
    pid, seen = os.getpid(), set()
    while pid and pid not in seen:
        seen.add(pid)
        ppid, exe = procs.get(pid, (0, ""))
        if "deepseek harness" in exe.lower():
            chain.append(pid)
        pid = ppid
    if not chain:
        return None

    times: list[float] = []
    for p in chain:
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED, False, p)
        if not h:
            continue
        try:
            created, exited, kern, user = (wintypes.FILETIME() for _ in range(4))
            if not k32.GetProcessTimes(h, ctypes.byref(created), ctypes.byref(exited),
                                       ctypes.byref(kern), ctypes.byref(user)):
                continue
            ticks = (created.dwHighDateTime << 32) | created.dwLowDateTime
            if ticks:
                times.append(ticks / 1e7 - 11644473600.0)   # 100ns 单位，1601 起算
        finally:
            k32.CloseHandle(h)
    return min(times) if times else None


# ── DSH 本体与技能加载 ────────────────────────────────────────────────
def check_dsh() -> None:
    patch = DSH_HOME / "profiles" / PROFILE / "cordis.patch.yml"
    if patch.is_file():
        record("dsh.profile.config", "PASS", f"{patch}")
    else:
        record("dsh.profile.config", "FAIL", f"缺 {patch}")
    # 技能根：项目级 .dsh/skills 必须存在且能被列举
    skills = ROOT / ".dsh" / "skills"
    dirs = [d for d in skills.iterdir() if (d / "SKILL.md").is_file()] if skills.is_dir() else []
    if not skills.is_dir():
        record("dsh.skill.root", "FAIL", "项目 .dsh/skills 不存在")
    elif not dirs:
        record("dsh.skill.root", "FAIL", "项目 .dsh/skills 下一个 SKILL.md 都没有")
    else:
        record("dsh.skill.root", "PASS", f"{len(dirs)} 个技能: {', '.join(sorted(d.name for d in dirs))}")


def check_superpowers() -> None:
    pkg = DSH_HOME / "profiles" / PROFILE / "node_modules" / "dsh-skill-superpowers"
    if not pkg.is_dir():
        record("superpowers.installed", "FAIL", f"缺 {pkg}")
        return
    ver = "?"
    pj = pkg / "package.json"
    if pj.is_file():
        try:
            ver = json.loads(pj.read_text(encoding="utf-8")).get("version", "?")
        except Exception:
            pass
    record("superpowers.installed", "PASS", f"v{ver}")
    # bootstrap 是最脆点：技能根里必须有 superpowers 的常驻技能
    root = Path.home() / ".agents" / "skills"
    probe = ["using-superpowers", "brainstorming", "systematic-debugging",
             "verification-before-completion"]
    missing = [n for n in probe if not (root / n / "SKILL.md").is_file()]
    if missing:
        record("superpowers.bootstrap", "FAIL", f"技能根缺: {', '.join(missing)}（{root}）")
    else:
        record("superpowers.bootstrap", "PASS", f"{len(probe)} 个关键技能在 {root}")


# ── 层 1：hooks ──────────────────────────────────────────────────────
def check_hooks() -> None:
    hooks_json = DSH_HOME / "hooks.json"
    if not hooks_json.is_file():
        record("hooks.config", "FAIL", f"缺 {hooks_json}")
        return
    try:
        cfg = json.loads(hooks_json.read_text(encoding="utf-8"))
        matchers = [h.get("matcher", "") for h in cfg.get("hooks", {}).get("PostToolUse", [])]
    except Exception as exc:
        record("hooks.config", "FAIL", f"hooks.json 解析失败: {exc}")
        return
    # matcher 必须按大小写不敏感比对：DSH 工具名是小写 write/edit，而 Claude Code
    # 惯例写 Edit/Write。原判据写成 `"Edit" in m` 会把正确的 lowercase matcher 判成 FAIL，
    # 也就是「闸门自己坏了却报红」，与被测对象缺陷混在一起。
    if not matchers:
        record("hooks.config", "FAIL", "hooks.json 里没有 PostToolUse")
    elif not any({"edit", "write"} & {t.strip().lower() for t in m.split("|")} for m in matchers):
        record("hooks.config", "FAIL", f"matcher 不含 edit/write（大小写不敏感）: {matchers}")
    else:
        record("hooks.config", "PASS", f"PostToolUse matcher={matchers}")

    # 插件在 cordis.patch.yml 里启用（静态证据；活体证据是真实 Write 被拦）
    patch = DSH_HOME / "profiles" / PROFILE / "cordis.patch.yml"
    if patch.is_file():
        txt = patch.read_text(encoding="utf-8", errors="replace")
        if "hooks-claude-code" in txt and "dsh-hooks-claude-code" in txt:
            record("hooks.plugin.wired", "PASS", "cordis.patch.yml 有 hooks-claude-code insert 块")
        else:
            record("hooks.plugin.wired", "FAIL", "cordis.patch.yml 无 hooks-claude-code 块")
    else:
        record("hooks.plugin.wired", "SKIP", f"缺 {patch}")

    # 桥接插件的必需 peer：桌面版 asar 未内置 @deepseek-ai/dsh-hook-protocol，
    # 缺它时插件 import 失败、fiberPhase 永远停在 null，层 1 静默失效（2026-12-23 实测）。
    # 这是「装了却不当场起作用」的典型，必须由契约测试守住，不能靠人记得。
    hproto = DSH_HOME / "profiles" / PROFILE / "node_modules" / "@deepseek-ai" / "dsh-hook-protocol" / "package.json"
    if patch.is_file() and "hooks-claude-code" in patch.read_text(encoding="utf-8", errors="replace"):
        if hproto.is_file():
            try:
                ver = json.loads(hproto.read_text(encoding="utf-8")).get("version", "?")
            except Exception:
                ver = "?"
            record("hooks.peer_dependency", "PASS", f"dsh-hook-protocol {ver} 已在 profile")
        else:
            record("hooks.peer_dependency", "FAIL",
                   "profile 缺 @deepseek-ai/dsh-hook-protocol —— 桥接插件会 import 失败，层1未生效")
    else:
        record("hooks.peer_dependency", "SKIP", "未启用 hooks-claude-code，无需该 peer")

    adapter = ROOT / "scripts" / "hook_post_edit.py"
    if not adapter.is_file():
        record("hooks.adapter", "FAIL", "缺 scripts/hook_post_edit.py")
        return

    tmp = Path(tempfile.mkdtemp(prefix="pipeline-contract-"))
    try:
        # 阳性对照：坏 .py 必须被拦（decision=block）
        bad = tmp / "bad.py"
        bad.write_text("def broken(:\n    pass\n", encoding="utf-8")
        payload = json.dumps({"tool_name": "Write",
                              "tool_input": {"file_path": str(bad)}})
        rc, out = run([PY, str(adapter)], stdin_text=payload, timeout=180)
        blocked = False
        try:
            blocked = json.loads(out.splitlines()[-1]).get("decision") == "block"
        except Exception:
            blocked = False
        if blocked:
            record("hooks.blocks_bad_code", "PASS", f"exit={rc}，返回 decision=block")
        else:
            record("hooks.blocks_bad_code", "FAIL", f"坏 .py 未被拦: exit={rc} out={out[:200]}")

        # 阴性对照：好 .py 必须放行（否则闸门是「全部拦截」的假闸）
        good = tmp / "good.py"
        good.write_text("x = 1\n", encoding="utf-8")
        payload = json.dumps({"tool_name": "Write",
                              "tool_input": {"file_path": str(good)}})
        rc, out = run([PY, str(adapter)], stdin_text=payload, timeout=180)
        no_block = "block" not in out.lower()
        if rc == 0 and no_block:
            record("hooks.allows_good_code", "PASS", "干净文件放行，无 block")
        else:
            record("hooks.allows_good_code", "FAIL", f"误伤干净文件: exit={rc} out={out[:200]}")

        # 甲协议容错：不可读负载必须放行而不是卡死会话（宪法 R-003）
        rc, out = run([PY, str(adapter)], stdin_text="not-json{{{", timeout=60)
        if rc == 0 and "block" not in out.lower():
            record("hooks.tolerates_bad_payload", "PASS", "坏负载放行，不卡会话")
        else:
            record("hooks.tolerates_bad_payload", "FAIL", f"exit={rc} out={out[:120]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 上面四项全部只证明「脚本判别力」——把脚本换成死代码也会全绿。
    # 桥接插件只在**进程启动时**读一次 hooks.json（其 README「One config applies
    # to the whole process: it is read once at startup」）。因此配置写在进程启动
    # 之后时，会话里根本不会触发 hook，而上面四项仍然全绿：这就是 2026-12-23
    # 实测到的静默失效（hooks.json mtime 23:51 晚于 harness 启动 23:20）。
    # 判据：配置 mtime 必须早于当前 harness 进程的启动时间，否则层 1 未接通。
    hooks_mtime = hooks_json.stat().st_mtime
    start = _harness_start_time()
    if start is None:
        record("hooks.config_loaded", "SKIP",
               f"取不到 harness 进程启动时间；hooks.json mtime={_fmt(hooks_mtime)}，"
               "需在会话内实测一次 Write 才能判定层 1 是否接通")
    elif hooks_mtime > start:
        record("hooks.config_loaded", "FAIL",
               f"hooks.json mtime={_fmt(hooks_mtime)} 晚于 harness 启动 {_fmt(start)}"
               " —— 桥接插件只在启动时读配置，层 1 当前未接通，必须重启 harness")
    else:
        record("hooks.config_loaded", "PASS",
               f"配置 mtime={_fmt(hooks_mtime)} 早于进程启动 {_fmt(start)}")


def check_preshell() -> None:
    """层 1 的 PreToolUse 硬闸：禁止用 shell 重定向 / 写文件 cmdlet 写代码文件。

    §6.7 第 4 条在 2026-12-23 之前只是软约束（实测 `Set-Content` 能直接把 .py
    写落盘、无任何拦截）。本组检查它现在是否真的是一道闸，而不是一段话。
    """
    adapter = ROOT / "scripts" / "hook_pre_shell.py"
    if not adapter.is_file():
        record("preshell.adapter", "FAIL", "缺 scripts/hook_pre_shell.py")
        return
    record("preshell.adapter", "PASS", "存在")

    # 配置项：hooks.json 必须有 PreToolUse 组，matcher 命中 shell 工具，且命令指向本脚本
    hooks_json = DSH_HOME / "hooks.json"
    wired = False
    why = ""
    try:
        cfg = json.loads(hooks_json.read_text(encoding="utf-8"))
        groups = cfg.get("hooks", {}).get("PreToolUse", [])
        for g in groups:
            matcher = str(g.get("matcher", "")).lower()
            cmds = " ".join(str(h.get("command", "")) for h in g.get("hooks", []))
            if ("pwsh" in matcher or "bash" in matcher) and "hook_pre_shell" in cmds:
                wired = True
                break
        why = f"PreToolUse 组数={len(groups)}"
    except Exception as exc:
        why = f"hooks.json 读不出: {exc}"
    record("preshell.wired", "PASS" if wired else "FAIL",
           why if wired else f"{why} —— 未配置 PreToolUse 拦截，§6.7 第 4 条仍是软约束")

    if not wired:
        return                       # 没接线就不必验判别力，避免给出「脚本能拦」的错觉

    # 阳性对照：这些必须 exit 2（hook-protocol 把 block 归一成 deny）
    positives = [
        ("重定向写 .py", 'echo hi > tmp/x.py'),
        ("Set-Content 写 .ts", 'Set-Content -Path src/a.ts -Value "x"'),
        ("Out-File 写 .go", '"package main" | Out-File main.go'),
        ("tee 写 .bend", 'Get-Content a | tee LAWS.bend'),
        (".NET 写 .py", '[IO.File]::WriteAllText("D:/p/a.py","x")'),
    ]
    for label, cmd in positives:
        payload = json.dumps({"tool_name": "pwsh", "tool_input": {"command": cmd}})
        rc, out = run([PY, str(adapter)], stdin_text=payload, timeout=60)
        if rc == 2:
            record(f"preshell.blocks[{label}]", "PASS", "exit=2")
        else:
            record(f"preshell.blocks[{label}]", "FAIL",
                   f"未被拦: exit={rc} cmd={cmd[:60]}")

    # 阴性对照：读操作与重定向到非代码文件必须放行，否则是「全部拦截」的假闸
    negatives = [
        ("读代码文件", 'Get-Content tmp/x.py'),
        ("引号内的 >", 'echo "a > b.py"'),
        ("跑检查器", 'D:/python.exe scripts/lang_check.py tmp/x.py'),
        ("重定向到 .txt", 'git diff > out.txt'),
    ]
    for label, cmd in negatives:
        payload = json.dumps({"tool_name": "pwsh", "tool_input": {"command": cmd}})
        rc, out = run([PY, str(adapter)], stdin_text=payload, timeout=60)
        if rc == 0:
            record(f"preshell.allows[{label}]", "PASS", "exit=0")
        else:
            record(f"preshell.allows[{label}]", "FAIL", f"误伤: exit={rc} cmd={cmd[:60]}")

    # 容错：坏负载必须放行而不是卡死会话
    rc, out = run([PY, str(adapter)], stdin_text="not-json{{{", timeout=60)
    record("preshell.tolerates_bad_payload", "PASS" if rc == 0 else "FAIL", f"exit={rc}")

    # 非 shell 工具不该被本闸管（归 PostToolUse 管）
    payload = json.dumps({"tool_name": "write", "tool_input": {"file_path": "a.py"}})
    rc, out = run([PY, str(adapter)], stdin_text=payload, timeout=60)
    record("preshell.ignores_edit_tools", "PASS" if rc == 0 else "FAIL", f"exit={rc}")


def check_lang_check() -> None:
    lc = ROOT / "scripts" / "lang_check.py"
    if not lc.is_file():
        record("lang_check.present", "FAIL", "缺 scripts/lang_check.py")
        return
    record("lang_check.present", "PASS", "存在")
    tmp = Path(tempfile.mkdtemp(prefix="pipeline-lc-"))
    try:
        bad = tmp / "b.py"
        bad.write_text("def f(:\n", encoding="utf-8")
        rc, _ = run([PY, str(lc), str(bad)], timeout=60)
        record("lang_check.py_rejects_bad", "PASS" if rc != 0 else "FAIL", f"exit={rc}")
        good = tmp / "g.py"
        good.write_text("a = 1\n", encoding="utf-8")
        rc, _ = run([PY, str(lc), str(good)], timeout=60)
        record("lang_check.py_accepts_good", "PASS" if rc == 0 else "FAIL", f"exit={rc}")
        badjson = tmp / "b.json"
        badjson.write_text("{,}", encoding="utf-8")
        rc, _ = run([PY, str(lc), str(badjson)], timeout=60)
        record("lang_check.json_rejects_bad", "PASS" if rc != 0 else "FAIL", f"exit={rc}")
        badjs = tmp / "b.js"
        badjs.write_text("function ( {\n", encoding="utf-8")
        rc, _ = run([PY, str(lc), str(badjs)], timeout=60)
        record("lang_check.js_js_parse", "PASS" if rc != 0 else "FAIL",
               f"exit={rc}" + ("" if cmd_works("node") else " (node 缺失!)"))
        if not cmd_works("node"):
            record("lang_check.node_present", "FAIL", "PATH 里没有 node")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ── 层 2：pre-commit ─────────────────────────────────────────────────
def check_precommit() -> None:
    cfg = ROOT / ".pre-commit-config.yaml"
    if not cfg.is_file():
        record("precommit.config", "FAIL", "缺 .pre-commit-config.yaml")
        return
    record("precommit.config", "PASS", "存在")
    if not cmd_works("pre-commit"):
        record("precommit.cli", "SKIP", "pre-commit 不在 PATH")
        return
    record("precommit.cli", "PASS", "在 PATH")
    ghook = ROOT / ".git" / "hooks" / "pre-commit"
    if ghook.is_file():
        record("precommit.git_hook", "PASS", "已 install")
    else:
        record("precommit.git_hook", "SKIP", "未 install（提交时不会自动触发）")

    tmp = Path(tempfile.mkdtemp(prefix="pipeline-pc-"))
    try:
        # 阳性：尾随空白必须被拦
        dirty = tmp / "dirty.py"
        dirty.write_text("x = 1   \n", encoding="utf-8")
        rc, out = run(["pre-commit", "run", "--files", str(dirty)],
                      cwd=ROOT, timeout=300)
        record("precommit.blocks_dirty", "PASS" if rc != 0 else "FAIL",
               f"exit={rc} :: {out.splitlines()[-1][:120] if out else ''}")
        # 阴性：干净文件必须放行
        clean = tmp / "clean.py"
        clean.write_text("x = 1\n", encoding="utf-8")
        rc, out = run(["pre-commit", "run", "--files", str(clean)],
                      cwd=ROOT, timeout=300)
        record("precommit.allows_clean", "PASS" if rc == 0 else "FAIL",
               f"exit={rc} :: {out.splitlines()[-1][:120] if out else ''}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ── 层 3/5：OCR ──────────────────────────────────────────────────────
def check_ocr() -> None:
    exe = which("ocr") or "ocr"          # 先试 which，拿不到就直接调（PATHEXT 可能生效）
    rc, out = run([exe, "--version"], timeout=60)
    if rc == 127:
        record("ocr.cli", "FAIL", "ocr 命令不存在")
        return
    record("ocr.cli", "PASS" if rc == 0 and out else "FAIL",
           f"exit={rc} :: {out.splitlines()[0][:80] if out else ''}")

    tmp = Path(tempfile.mkdtemp(prefix="pipeline-ocr-"))
    try:
        # 固定测试 diff：一个 git 仓库 + 一处改动
        repo = tmp / "r"
        repo.mkdir()
        for cmd in (["git", "init", "-q"], ["git", "config", "user.email", "t@t"],
                    ["git", "config", "user.name", "t"]):
            run(cmd, cwd=repo, timeout=60)
        f = repo / "a.py"
        f.write_text("def a():\n    return 1\n", encoding="utf-8")
        run(["git", "add", "-A"], cwd=repo, timeout=60)
        run(["git", "commit", "-qm", "base"], cwd=repo, timeout=60)
        f.write_text("def a():\n    return 2\n", encoding="utf-8")
        rc, out = run([exe, "review", "--background", "契约测试：验证 CLI 可用"],
                      cwd=repo, timeout=240)
        if rc == 0 and out.strip():
            record("ocr.review_runs", "PASS", f"exit=0，输出 {len(out)} 字符")
        elif rc != 0 and _ocr_not_configured(out):
            record("ocr.review_runs", "SKIP",
                   f"CLI 可用但未配置模型端点（exit={rc}，{len(out)} 字符输出）")
        else:
            record("ocr.review_runs", "FAIL",
                   f"exit={rc} :: {out[:220]}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _ocr_not_configured(out: str) -> bool:
    """判定 ocr 是否只是「没配模型端点」，而不是真失败。

    2026-12-23 修正（Spec 轴发现）：原来用
    `"api" in out or "key" in out or "auth" in out` 判 SKIP。那是按错误文案做
    子串匹配，属 §6.7.6 禁止的「解析外部工具输出格式细节」，实测会把
    `api rate limit exceeded` / `api upstream returned 500` / `cannot reach api
    endpoint` 三类**真失败**全判成 SKIP，等于让 Standards 轴的健康检查在任何含
    api/key/auth 的故障上闭嘴。

    改为只认 ocr 自己的**未配置**语义，且要求**同时**出现「配置缺失」的措辞与
    一份具体配置名/环境变量名；任何「限流 / 超时 / 5xx / 连不上」措辞一律不算，
    宁可报 FAIL 也不报 SKIP —— FAIL 会被人看见，SKIP 不会。
    """
    low = out.lower()
    # 真故障优先：这些词出现时绝不判 SKIP
    for bad in ("rate limit", "rate-limit", "429", "timeout", "timed out",
                "500", "502", "503", "504", "connection refused",
                "cannot reach", "unreachable", "econnrefused", "traceback"):
        if bad in low:
            return False
    # 必须出现「未配置」语义
    if not any(w in low for w in ("no valid llm endpoint", "not configured",
                                  "no endpoint configured", "must be set",
                                  "未配置")):
        return False
    # 且必须点到具体配置项，证明读的是「缺哪一项」而不是任意文案
    return any(w in low for w in ("ocr_llm_url", "ocr_llm_token", "ocr_llm_model",
                                  "anthropic_base_url", "anthropic_auth_token",
                                  "opencodereview/config.json"))


# ── 规则台账 ─────────────────────────────────────────────────────────
def check_ledger() -> None:
    led = ROOT / "scripts" / "ledger.py"
    tsv = ROOT / "verify" / "ledger.tsv"
    if not led.is_file():
        record("ledger.script", "FAIL", "缺 scripts/ledger.py")
        return
    record("ledger.script", "PASS", "存在")
    if not tsv.is_file():
        record("ledger.tsv", "FAIL", "缺 verify/ledger.tsv")
        return
    rc, out = run([PY, str(led), "check"], cwd=ROOT, timeout=120)
    # check 的语义：全 current -> 0；有 stale -> 非 0
    if rc == 0:
        record("ledger.all_current", "PASS", "全部规则 current")
    else:
        record("ledger.all_current", "FAIL", f"有规则 stale 或台账异常: exit={rc} :: {out[:200]}")


# ── MCP ──────────────────────────────────────────────────────────────
def check_mcp() -> None:
    patch = DSH_HOME / "profiles" / PROFILE / "cordis.patch.yml"
    if not patch.is_file():
        record("mcp.config", "SKIP", f"缺 {patch}")
        return
    txt = patch.read_text(encoding="utf-8", errors="replace")
    n = txt.count("dsh-mcp-client")
    if n == 0:
        record("mcp.config", "SKIP", "未配置任何 MCP server")
    else:
        record("mcp.config", "PASS", f"{n} 个 dsh-mcp-client insert 块")
    # 活体：MCP 工具是否真的可调用由会话侧验证；这里只做配置静态检查
    record("mcp.live", "SKIP", "活体调用需在会话内调用一个 MCP 工具，本脚本无法代做")


# ── 工具链 ───────────────────────────────────────────────────────────
def check_toolchain() -> None:
    # 只信实测：直接跑命令，退出码说了算。
    # 不要用 shutil.which 预判 —— 本机实测 which("npm") 返回 None 而 `npm --version`
    # 正常输出 11.16.0（npm 是 npm.cmd，PATHEXT 在此子进程里未生效），
    # 预判会造成假红，把「工具在」误报成「不在 PATH」。
    for name, cmd in (("node", ["node", "--version"]),
                      ("python", [PY, "--version"]),
                      ("git", ["git", "--version"]),
                      ("npm", ["npm", "--version"])):
        rc, out = run(cmd, timeout=60)
        if rc == 127:
            record(f"toolchain.{name}", "FAIL", f"命令不存在: {cmd[0]}")
        else:
            record(f"toolchain.{name}", "PASS" if rc == 0 else "FAIL",
                   (out.splitlines()[0] if out else "")[:60])

    # Node 下限（superpowers/DSH 要求 24.9.0+）
    rc, out = run(["node", "--version"], timeout=30)
    if rc == 0 and out.startswith("v"):
        try:
            major, minor = (int(x) for x in out[1:].split(".")[:2])
            ok = (major, minor) >= (24, 9)
            record("toolchain.node_min", "PASS" if ok else "FAIL",
                   f"{out} vs 要求 >=24.9.0")
        except Exception:
            record("toolchain.node_min", "SKIP", f"无法解析 {out}")


# ── 可选组件：没有就 SKIP，绝不假绿 ─────────────────────────────────
def check_bend() -> None:
    if not cmd_works("bend"):
        record("bend.cli", "SKIP", "未安装（按需暂缓，本仓库无关键模块）")
        return
    bend_files = list(ROOT.rglob("*.bend"))
    if not bend_files:
        record("bend.cli", "SKIP", "已装但仓库无 .bend 文件")
        return
    proofs = [p for p in bend_files if p.name.upper() == "PROOF.BEND"]
    if not proofs:
        record("bend.proof", "SKIP", "无 PROOF.bend")
        return
    rc, out = run(["bend", str(proofs[0])], timeout=300)
    record("bend.proof", "PASS" if rc == 0 else "FAIL", f"{proofs[0].name} exit={rc}")


def check_mutation() -> None:
    cands = [c for c in ("mutmut", "cargo-mutants", "stryker") if cmd_works(c)]
    if not cands:
        record("mutation.tool", "SKIP", "未安装任何变异测试工具")
        return
    record("mutation.tool", "PASS", f"已装: {', '.join(cands)}")
    record("mutation.run", "SKIP", "完整变异运行昂贵，只在 /audit 周期里跑，不进契约测试")


def check_semgrep() -> None:
    if not cmd_works("semgrep"):
        record("semgrep.cli", "SKIP", "未安装（层 2 规则轴未生效）")
        return
    cfg = ROOT / ".semgrep.yml"
    rc, out = run(["semgrep", "--version"], timeout=120)
    record("semgrep.cli", "PASS" if rc == 0 else "FAIL", out[:60])
    if not cfg.is_file():
        record("semgrep.rules", "SKIP", "无 .semgrep.yml")
        return
    rc, out = run(["semgrep", "--config", str(cfg), "--error", "--quiet", str(ROOT / "scripts")],
                  timeout=600)
    record("semgrep.rules", "PASS" if rc == 0 else "FAIL", f"exit={rc}")


def check_100x() -> None:
    if not cmd_works("100x"):
        record("100x.cli", "SKIP", "未安装")
        return
    rc, out = run(["100x", "doctor"], timeout=300)
    record("100x.doctor", "PASS" if rc == 0 else "FAIL", out.splitlines()[-1][:120] if out else "")


CHECKS = {
    "dsh": check_dsh,
    "superpowers": check_superpowers,
    "hooks": check_hooks,
    "preshell": check_preshell,
    "lang_check": check_lang_check,
    "precommit": check_precommit,
    "ocr": check_ocr,
    "ledger": check_ledger,
    "mcp": check_mcp,
    "toolchain": check_toolchain,
    "bend": check_bend,
    "mutation": check_mutation,
    "semgrep": check_semgrep,
    "100x": check_100x,
}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--only", default="", help="逗号分隔的检查组")
    ap.add_argument("--list", action="store_true", help="列出检查组")
    args = ap.parse_args(argv[1:])

    if args.list:
        for k in CHECKS:
            print(k)
        return 0

    names = [n.strip() for n in args.only.split(",") if n.strip()] or list(CHECKS)
    unknown = [n for n in names if n not in CHECKS]
    if unknown:
        print(f"未知检查组: {', '.join(unknown)}", file=sys.stderr)
        return 2

    print(f"契约测试 · {len(names)} 组  root={ROOT}\n")
    for n in names:
        try:
            CHECKS[n]()
        except Exception as exc:      # 检查器自己炸了也要如实报，不能静默跳过
            record(f"{n}.internal", "FAIL", f"检查器异常: {type(exc).__name__}: {exc}")

    p = sum(1 for _, s, _ in _results if s == "PASS")
    f = sum(1 for _, s, _ in _results if s == "FAIL")
    k = sum(1 for _, s, _ in _results if s == "SKIP")

    print(f"\n合计 {len(_results)} 项：PASS {p} / FAIL {f} / SKIP {k}")
    if f:
        print("\n未通过：")
        for cid, s, d in _results:
            if s == "FAIL":
                print(f"  FAIL {cid}  — {d}")
    if k:
        print("\n未生效（SKIP，不得当成已通过）：")
        for cid, s, d in _results:
            if s == "SKIP":
                print(f"  SKIP {cid}  — {d}")
    print("\n判据：FAIL=0 才算兼容。SKIP 必须在报告里列成「未生效」。")
    return 1 if f else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
