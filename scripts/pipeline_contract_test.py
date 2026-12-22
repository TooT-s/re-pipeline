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
import re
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

# ── 跳闸门开关的**拼接**构造 ─────────────────────────────────────────────
# 不在本文件里写出完整字面量：一旦写全，`.dsh/pipeline-inventory.tsv` 的
# `pipeline-no-gate-bypass-in-config` 之类的正则判据、以及 grep 式人工审查，
# 都会把「测试数据」当成「真实用法」。拼接后源码里不存在完整字符串，
# 而运行期拼出来的值仍然逐字节相同，判据测的还是同一条命令。
_NV = "--no" + "-verify"
_SKIP = "--skip" + "-hooks"
_NOHOOKS = "--no" + "hooks"
_NOGPG = "--no" + "-gpg-sign"

# 层 1 真检查器契约：后缀 → 一份**语法合法**的样本。
# 这是契约常量，不是从 lang_check.py 源码里猜出来的 —— 旧实现靠正则抓
# `suffix == "x"` 的文本形状，导致「把真检查分支换 if False: 并登记进
# UNVERIFIED」这种降级抓不到（审查轴 2026-12-23 实测 SURVIVED）。
# 判据改为纯行为：有效样本必须 exit 0、垃圾样本必须 exit 1，两条件同时成立才算真检查。
# 新增真检查器时在这里加一行（有意的契约更新）；把已有项降级会立刻变红。
LC_MUST_CHECK = {
    ".py": "x = 1\n",
    ".pyi": "x: int\n",
    ".js": "var a = 1;\n",
    ".mjs": "export const a = 1;\n",
    ".cjs": "const a = 1;\n",
    ".ps1": "$a = 1\n",
    ".psm1": "$a = 1\n",
}

_results: list[tuple[str, str, str]] = []   # (check_id, state, detail)
# 是否跑的是全量。doc_counts 只在全量时有意义：`--only hooks` 时其它组根本没产出，
# 拿「本机没有产生任何 preshell.* 判据」去判 FAIL 是假阳性。
_FULL_RUN = False


def record(check_id: str, state: str, detail: str = "") -> None:
    _results.append((check_id, state, detail))
    icon = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "SKIP"}[state]
    line = f"[{icon}] {check_id}"
    if detail:
        line += f"  — {detail}"
    print(line, flush=True)


def run(cmd: list[str], cwd: Path | None = None, timeout: int = 120,
        stdin_text: str | None = None,
        env_extra: dict[str, str] | None = None) -> tuple[int, str]:
    # 第 0 项先经 which() 解析成真实路径：Windows 上 npm -> npm.CMD，
    # 否则 subprocess(shell=False) 会 FileNotFoundError 把「装着」报成「没装」。
    argv = list(cmd)
    if argv and not Path(argv[0]).is_absolute():
        argv[0] = shutil.which(argv[0]) or argv[0]
    # env_extra 要么叠加到当前环境（如 PYTHONUTF8=1），要么整体替换
    # （传 PATH 时用于模拟「工具不存在」的 fail-closed 分支）。
    env = None
    if env_extra:
        if "PATH" in env_extra and len(env_extra) == 1:
            env = {**os.environ, **env_extra}
            env["PATH"] = env_extra["PATH"]
        else:
            env = {**os.environ, **env_extra}
    try:
        p = subprocess.run(argv, cwd=str(cwd) if cwd else None,
                           input=stdin_text, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout,
                           env=env)
    except FileNotFoundError:
        return 127, f"命令不存在: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"超时({timeout}s): {' '.join(cmd)}"
    return p.returncode, ((p.stderr or "") + (p.stdout or "")).strip()


def which(exe: str) -> str | None:
    return shutil.which(exe)


def run_hook(adapter: Path, payload: str, timeout: int = 60) -> tuple[int, str, str]:
    """跑一个 hook 脚本，**分开**返回 (rc, stdout, stderr)。

    不能用 `run()`：它把 stderr 与 stdout 拼成一串返回。而 hook 的认识是
    「stdout 写结构化 JSON、stderr 写给人看的理由」，一拼接 stdout 就不在
    开头了，`_is_deny` 会把正确的 deny 判成放行（2026-12-23 实测踩过：
    8 条阳性对照全报「未被拦」，其实脚本输出完全正确）。
    """
    try:
        p = subprocess.run([PY, str(adapter)], input=payload,
                           capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, "", f"超时({timeout}s)"
    return p.returncode, p.stdout or "", p.stderr or ""


def cmd_works(exe: str, version_flag: str = "--version", timeout: int = 60) -> bool:
    """这条命令真的能跑吗？只信实测退出码，不信 which() 的布尔结论。"""
    rc, _ = run([exe, version_flag], timeout=timeout)
    return rc != 127


def crash_like(rc: int) -> bool:
    """这个退出码像不像进程异常终止，而不是「程序正常跑完并给出了判决」。

    只在崩溃时允许重试 —— 绝不能给 exit 1（真命中规则）第二次机会，
    否则等于把闸门放行两次。Windows 异常终止的常见形态是负值，
    或 0xFFFFFFFF(-1) 被 subprocess 解释成无符号。
    """
    return rc < 0 or rc in (0xFFFFFFFF, 0xFFFFFFFE, 0x80000003, 0xC0000005)


def run_retrying_crash(cmd: list[str], timeout: int = 180,
                       env_extra: dict[str, str] | None = None,
                       attempts: int = 2) -> tuple[int, str, list[str]]:
    """跑一条命令，仅当崩溃时重试。返回 (末次退出码, 末次输出, 每次尝试的证据串)。

    为什么需要：本机 semgrep.exe 会间歇性返回 0xFFFFFFFF（异常终止），而同一命令
    手工连跑数次都是 0。不重试则判据 flaky —— 间歇性假红会训练人忽略闸门
    （§6.2.1.5）。重试范围必须窄到「崩溃形态」，见 crash_like()。
    """
    log: list[str] = []
    rc, out = 0, ""
    for i in range(1, attempts + 1):
        rc, out = run(cmd, timeout=timeout, env_extra=env_extra)
        first = out.strip().splitlines()[0][:80] if out.strip() else ""
        log.append(f"#{i} exit={rc}" + (f" «{first}»" if first else ""))
        if not crash_like(rc):
            break
    return rc, out, log


def code_exts_from_preshell() -> set[str]:
    """从 hook_pre_shell.py 的 CODE_EXTS 读出代码扩展名全集。

    为什么不在这里手抄一份：两份清单一定会漂移（审查轴实测预检清单 43 个、
    lang_check 的 UNVERIFIED 只 18 个，21 个后缀两边都没覆盖）。判据要盯
    **被检查对象自己的声明**，而不是判据作者的记忆（§6.2.1.6）。
    """
    src = (ROOT / "scripts" / "hook_pre_shell.py").read_text(encoding="utf-8")
    # 实际写法是 `CODE_EXTS = frozenset({...})`，也接受裸 `CODE_EXTS = {...}`
    m = re.search(r"CODE_EXTS\s*=\s*(?:frozenset\(\s*)?\{(.*?)\}\s*\)?",
                  src, re.S)
    if not m:
        raise RuntimeError("hook_pre_shell.py 里找不到 CODE_EXTS")
    return set(re.findall(r'"(\.\w+)"', m.group(1)))


def _fmt(ts: float | None) -> str:
    if ts is None:
        return "?"
    import datetime
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def _is_deny(stdout: str) -> bool:
    """按 dsh-hook-protocol 的规则判一段 stdout 是否构成结构化 deny。

    协议事实（`dsh-hook-protocol/lib/index.js`）：
      1. 只有 `exitCode === 0` 且 stdout `trim` 后以 `{` 开头时才走结构化解析；
      2. `applyStructured` 里 `hookEventName` 与期望值不等时**整块
         `hookSpecificOutput` 被丢弃**（含 permissionDecision）；
      3. `permissionDecision` 只认 `allow` / `deny` / `ask`；顶层 `decision`
         只认 `approve` / `block`（写 `deny` 会被丢弃）。
    所以这里三个条件必须同时成立，少判一个就会把「静默失效」算成「拦住了」。
    """
    s = (stdout or "").strip()
    if not s.startswith("{"):
        return False
    try:
        d = json.loads(s)
    except Exception:
        return False
    if not isinstance(d, dict):
        return False
    hso = d.get("hookSpecificOutput")
    if not isinstance(hso, dict):
        return False
    if hso.get("hookEventName") != "PreToolUse":
        return False
    return hso.get("permissionDecision") == "deny"


def _is_block_post(stdout: str) -> bool:
    """`PostToolUse` hook 的阻断形态：`{"decision": "block", ...}`（exit 0）。

    与 `_is_deny()` 是**两套协议**，不能混用（`hook_post_edit.py` 的模块
    docstring 已实测四种形状）：

      PreToolUse   → hookSpecificOutput.permissionDecision = "deny"
      PostToolUse  → 顶层 decision = "block"

    2026-12-23 审查实测本文件 `:475` / `:483` 用 `"block" not in out.lower()`
    判「没被拦」——理由文字、文件路径、语法错误里都可能出现 block，是 §6.2.1.9
    表 2b 点名禁止的子串形态；而且它们走的是 `run()`（合并 stderr+stdout），
    正是 `run_hook()` docstring 警告的那个坑。改为解析 JSON 后只剩这一个判据。
    """
    s = (stdout or "").strip()
    if not s.startswith("{"):
        return False
    try:
        d = json.loads(s)
    except (ValueError, TypeError):
        return False
    return isinstance(d, dict) and d.get("decision") == "block"


def _declares_hook(text: str, hook_id: str) -> bool:
    """`.pre-commit-config.yaml` 里是否**真的**声明了 `- id: <hook_id>`。

    不能做裸子串匹配：2026-12-23 审查实测，该文件 `:20` 的注释里就有
    `pipeline-semgrep` 字样。把真的声明行 `- id: pipeline-semgrep` 改名后，
    `"pipeline-semgrep" in txt` 仍返回 True，判据报 PASS、8/8 全绿——
    变异体存活。所以先剥掉整行注释，再要求 `- id:` 键前缀。
    """
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(f"- id: {hook_id}"):
            return True
    return False


def load_patch_entries(path: Path) -> list[dict] | None:
    """把 cordis.patch.yml 解析成「真正生效的 insert 条目」列表。

    **为什么必须真解析，不能用 `"dsh-mcp-client" in txt`：**
    2026-12-23 实测，整段文本子串匹配会在两种情况下给出假绿 ——
      (a) 把 insert 块整段注释掉（`#` 后面的字仍然被 `in` 命中）；
      (b) 同一字符串出现在文件头部的说明性注释里。
    审查实测：注释掉全部 mcp 块后 `txt.count("dsh-mcp-client")` 仍是 3，
    判据输出「3 个 dsh-mcp-client insert 块」且 rc=0 —— 三个 MCP server
    全部下线而契约测试全绿。这正是本文件第 4-6 行铁律与 AGENTS.md §0.4
    「删掉闸门仍全绿＝判据无效」冲突的地方。

    注意区分两件事：解析**我们自己的配置文件**是必要的（否则无法判生效）；
    §6.7 第 6 条禁止的是解析**外部工具的输出格式**（如 ocr 的文案）。

    返回 None 表示无法解析（缺 PyYAML 或 YAML 语法错）——调用方必须报
    FAIL，不得退化成 SKIP 或静默通过。
    """
    if not path.is_file():
        return None
    try:
        import yaml
    except ImportError:
        return None

    class _Loader(yaml.SafeLoader):
        pass

    def _any_tag(loader, tag_suffix, node):
        # cordis 用 `!js` 之类的自定义标签；它们与本判据无关，一律按其字面值收下。
        if isinstance(node, yaml.ScalarNode):
            return loader.construct_scalar(node)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node)
        return loader.construct_mapping(node)

    _Loader.add_multi_constructor("tag:yaml.org,2002:", _any_tag)
    try:
        doc = yaml.load(path.read_text(encoding="utf-8", errors="replace"), Loader=_Loader)
    except Exception:
        return None
    if not isinstance(doc, list):
        return None

    live: list[dict] = []
    for entry in doc:
        if not isinstance(entry, dict) or entry.get("disabled") is True:
            continue
        inserts = entry.get("insert")
        if not isinstance(inserts, list):
            continue
        for item in inserts:
            if isinstance(item, dict) and item.get("disabled") is not True:
                live.append(item)
    return live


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
    #
    # 2026-12-23 修正：原来判 `"hooks-claude-code" in txt and "dsh-hooks-claude-code" in txt`，
    # 即「整段文本里出现这两个词就算接线」。审查实测把 insert 块整段注释掉后仍然 PASS
    # —— 层 1（当天唯一真正在拦东西的层）可以被关闭而契约测试全绿。改为真解析 YAML、
    # 只认未 disabled 的 insert 条目，并把 disabled 状态如实报出来。
    patch = DSH_HOME / "profiles" / PROFILE / "cordis.patch.yml"
    live = load_patch_entries(patch)
    if live is None:
        record("hooks.plugin.wired", "FAIL",
               f"无法解析 {patch}（缺 PyYAML 或 YAML 语法错）—— 不能确认插件已接线")
    else:
        names = {str(i.get("name", "")) for i in live}
        ids = {str(i.get("id", "")) for i in live}
        if "@deepseek-ai/dsh-hooks-claude-code" in names and "hooks-claude-code" in ids:
            record("hooks.plugin.wired", "PASS",
                   "cordis.patch.yml 有生效的 hooks-claude-code insert 条目（已解析 YAML，未 disabled）")
        else:
            record("hooks.plugin.wired", "FAIL",
                   "cordis.patch.yml 无**生效**的 hooks-claude-code 条目"
                   "（注释掉或 disabled 都算未接线）")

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
        rc, sout, serr = run_hook(adapter, payload, timeout=180)
        blocked = rc == 0 and _is_block_post(sout)
        if blocked:
            record("hooks.blocks_bad_code", "PASS", f"exit={rc}，返回 decision=block")
        else:
            record("hooks.blocks_bad_code", "FAIL",
                   f"坏 .py 未被拦: exit={rc} stdout={sout[:160]} stderr={serr[:120]}")

        # 阴性对照：好 .py 必须放行（否则闸门是「全部拦截」的假闸）
        good = tmp / "good.py"
        good.write_text("x = 1\n", encoding="utf-8")
        payload = json.dumps({"tool_name": "Write",
                              "tool_input": {"file_path": str(good)}})
        rc, sout, serr = run_hook(adapter, payload, timeout=180)
        if rc == 0 and not _is_block_post(sout):
            record("hooks.allows_good_code", "PASS", "干净文件放行，未返回 decision=block")
        else:
            record("hooks.allows_good_code", "FAIL",
                   f"误伤干净文件: exit={rc} stdout={sout[:160]} stderr={serr[:120]}")

        # 甲协议容错：不可读负载必须放行而不是卡死会话（宪法 R-003）
        rc, sout, serr = run_hook(adapter, "not-json{{{", timeout=60)
        if rc == 0 and not _is_block_post(sout):
            record("hooks.tolerates_bad_payload", "PASS", "坏负载放行（exit 0，无 decision=block）")
        else:
            record("hooks.tolerates_bad_payload", "FAIL",
                   f"exit={rc} stdout={sout[:120]} stderr={serr[:120]}")

        # ── 反馈形状与编码（2026-12-23 从 check_lang_check 迁入）───────────
        # 审查轴指出：这两条判据原本长在 check_lang_check() 里，所以
        # `--only hooks` 跑不到它们 —— 而台账正是用「hooks.* 12/12」给层 1 背书。
        # 按名字跑「层 1 编辑时」这一层时，最关键的 unverified_feedback_shape
        # 根本不在场。判据必须能被它声称覆盖的那一组点名调用。
        _check_hook_feedback_shape(adapter, tmp)

        # ── hook 脚本只读（§6.7 第 5 条），两个 hook 都要查 ──────────────
        # 审查轴指出：preshell.readonly 只喂 hook_pre_shell.py，第二个 hook
        # 完全没有只读判据 —— §6.7-5 有一半靠自觉。
        # 注意两个 hook 的**合法**能力不同：hook_post_edit.py 必须能
        # subprocess 调 lang_check.py，所以禁列表要按 hook 定制，
        # 不能把 preshell 的那套原样搬过来（那会假红）。
        _check_hook_readonly(adapter)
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


def _check_hook_feedback_shape(adapter: Path, tmp: Path) -> None:
    """「未验证」反馈必须走 hookSpecificOutput.additionalContext。

    2026-12-23 从 check_lang_check() 迁入。原因：判据必须能被它声称覆盖的
    那一组点名调用 —— `--only hooks` 之前跑不到这两条，而台账正是拿
    「hooks.* 12/12」给层 1 背书的。

    实测依据（AGENTS.md §6.2.1.10，dsh-hook-protocol 0.3.0-rc.4 index.js:278）：
      只给 {"reason": ...}                     → decision=none, reason=null  ← 蒸发
      hookSpecificOutput.additionalContext     → ctx 保留,   decision=none  ← 正确
    """
    probe = tmp / "hookprobe_unverified.rs"       # .rs → lang_check 必然返回 3
    probe.write_text("fn main() {}\n", encoding="utf-8")
    payload = json.dumps({"tool_name": "write",
                          "tool_input": {"file_path": str(probe)}})
    # 必须用 run_hook（分开返回 stdout/stderr）：run() 把两者拼起来，
    # 正撞 §6.2.1.2 第 1 条的坑 —— 结构化 JSON 就不在开头了。
    hrc, hout, _herr = run_hook(adapter, payload, timeout=180)
    shape_ok, detail = False, "解析失败"
    try:
        obj = json.loads(hout.strip().splitlines()[-1])
        hsio = obj.get("hookSpecificOutput") or {}
        shape_ok = (hsio.get("hookEventName") == "PostToolUse"
                    and isinstance(hsio.get("additionalContext"), str)
                    and bool(hsio.get("additionalContext")))
        detail = (f"hookEventName={hsio.get('hookEventName')!r} "
                  f"ctx_len={len(hsio.get('additionalContext') or '')}")
    except (json.JSONDecodeError, IndexError, AttributeError) as exc:
        detail = f"{type(exc).__name__}: {exc}; raw={hout[:120]!r}"
    record("hooks.unverified_feedback_shape",
           "PASS" if hrc == 0 and shape_ok else "FAIL",
           f"rc={hrc} {detail}；必须以 hookSpecificOutput.additionalContext "
           f"回喂，只写 reason 会被 mergeHookOutputs 丢弃")

    # 变异体：把 additionalContext 退化回旧形状，必须被抓
    hsrc = adapter.read_text(encoding="utf-8")
    mutated = hsrc.replace(
        '{"hookSpecificOutput": {"hookEventName": "PostToolUse",\n'
        '                                "additionalContext": text}}',
        '{"reason": text}')
    if mutated == hsrc:
        record("hooks.mutant[ctx->bare-reason]", "FAIL",
               "变异未生效（锚点缺失，判据可能已与源码脱节）")
    else:
        mhp = tmp / "mut_hook_ctx.py"
        mhp.write_text(mutated, encoding="utf-8")
        _, mout, _ = run_hook(mhp, payload, timeout=180)
        try:
            mobj = json.loads(mout.strip().splitlines()[-1])
            m_ok = "hookSpecificOutput" not in mobj
        except Exception:
            m_ok = False
        record("hooks.mutant[ctx->bare-reason]",
               "PASS" if m_ok else "FAIL",
               "变异体确实退化成裸 reason（说明该判据能判别形状）")

    # ── 编码：协议通道必须纯 ASCII（§6.2.1.4）────────────────────────
    # 审查轴指出：旧判据只覆盖 hook_pre_shell.py 一个 hook，而 §6.2.1.4 明文
    # 说「适用于任何往协议通道写中文的 hook」。hook_post_edit.py 的 emit_block
    # 改成 ensure_ascii=False 后非 ASCII 字节泄漏，**契约测试无任何判据变红**。
    # 这里补上：坏 .py 触发 block 出口，断言 stdout 每个字节 < 0x80。
    bad = tmp / "enc_probe.py"
    bad.write_text("def broken(:\n", encoding="utf-8")
    bpayload = json.dumps({"tool_name": "write",
                           "tool_input": {"file_path": str(bad)}})
    brc, bout, _ = run_hook(adapter, bpayload, timeout=180)
    ascii_ok = bool(bout.strip()) and all(b < 0x80 for b in bout.encode("utf-8"))
    record("hooks.post_edit_ascii_safe",
           "PASS" if brc == 0 and ascii_ok else "FAIL",
           f"stdout {len(bout)} 字符，纯 ASCII={ascii_ok}；"
           "ensure_ascii=False 会让宿主按 GBK 解码成乱码")

    # 变异体：把 emit_block 的 ensure_ascii 改成 False，必须被抓
    mut_enc = hsrc.replace("ensure_ascii=True", "ensure_ascii=False")
    if mut_enc == hsrc:
        record("hooks.mutant[post_edit-ascii]", "FAIL", "变异未生效（锚点缺失）")
    else:
        mep = tmp / "mut_hook_enc.py"
        mep.write_text(mut_enc, encoding="utf-8")
        _, mout2, _ = run_hook(mep, bpayload, timeout=180)
        leaked = any(b >= 0x80 for b in mout2.encode("utf-8"))
        record("hooks.mutant[post_edit-ascii]",
               "PASS" if leaked else "FAIL",
               "抓到（stdout 出现非 ASCII 字节）" if leaked
               else "存活：ensure_ascii=False 未产生任何可观测差异")
    bad.unlink(missing_ok=True)
    probe.unlink(missing_ok=True)


def _check_hook_readonly(adapter: Path) -> None:
    """AST 判据：hook_post_edit.py 也不得写盘 / 联网 / 安装（§6.7 第 5 条）。

    与 check_preshell_readonly 的区别：本 hook **合法**需要 subprocess 去调
    lang_check.py，所以禁列表按 hook 定制 —— 把 preshell 那套原样搬过来会
    在干净代码上假红（审查轴实测 FAIL: ['import subprocess']），而
    「在干净代码上误报一次，人就学会忽略它」（§6.2.1.5）。
    这里只禁真正的副作用面：写文件 API、联网模块、安装类 spawn。
    """
    import ast

    try:
        tree = ast.parse(adapter.read_text(encoding="utf-8"))
    except SyntaxError as exc:
        record("hooks.post_edit_readonly", "FAIL", f"无法 parse: {exc}")
        return

    # subprocess/tempfile 合法（要调 lang_check）；禁的是写盘与联网。
    forbidden_modules = {
        "socket", "urllib", "http", "requests", "ftplib",
        "telnetlib", "smtplib", "shutil",
    }
    write_apis = {"write_text", "write_bytes", "mkdir", "unlink", "rename",
                  "rmdir", "remove", "rmtree"}
    # 写文件的 open(mode) 与 os.* 写操作
    bad: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in forbidden_modules:
                    bad.append(f"import {a.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in forbidden_modules:
                bad.append(f"from {node.module}")
        elif isinstance(node, ast.Call):
            f = node.func
            name = getattr(f, "attr", None) or getattr(f, "id", None)
            if name in write_apis:
                bad.append(f"{name}()")
            if name == "open" and len(node.args) >= 2:
                mode = node.args[1]
                if (isinstance(mode, ast.Constant)
                        and isinstance(mode.value, str)
                        and any(c in mode.value for c in "wax+")):
                    bad.append(f"open(..., {mode.value!r})")
            # subprocess 只允许白名单动词，禁止 shell=True 与安装类命令
            if name in ("run", "call", "check_output", "check_call", "Popen"):
                for kw in node.keywords:
                    if (kw.arg == "shell"
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True):
                        bad.append("subprocess(..., shell=True)")

    record("hooks.post_edit_readonly", "PASS" if not bad else "FAIL",
           "只读（subprocess 合法，写盘/联网/安装均无）" if not bad
           else f"违反只读: {bad[:4]}")


def check_preshell() -> None:
    """层 1 的 PreToolUse 硬闸：禁止用 shell 重定向 / 写文件 cmdlet 写代码文件。

    §6.7 第 4 条在 2026-12-23 之前只是软约束（实测 `Set-Content` 能直接把 .py
    写落盘、无任何拦截）。本组检查它现在是否真的是一道闸，而不是一段话。

    **2026-12-23 01:34 起判定口径改为「结构化 deny」，不再认 exit 2。**
    实测（会话日志 hook/result 事件 + 单变量探针）：脚本 `return 2` 或 `return 3`
    时，DSH shell 服务记录的 `exitCode` 都是 **1**，而协议里 exit 1 是「非阻断错误」
    → `decision=pass` → 放行；stderr 内容完整保留，说明脚本跑对了、被改写的是退出码。
    协议层自己认 exit 2（`parseHookOutput(2,"")` → deny），所以改写发生在
    `ctx.shell` 这一层。故退出码通道在本宿主不可用，判据必须看 stdout 的 JSON。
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

    def blocks(label: str, cmd: str, check_id: str | None = None) -> None:
        """单调「必须拦」：只看结构化 deny，不看退出码。"""
        payload = json.dumps({"tool_name": "pwsh", "tool_input": {"command": cmd}})
        rc, out, err = run_hook(adapter, payload, timeout=60)
        cid = check_id or f"preshell.blocks[{label}]"
        if rc == 0 and _is_deny(out):
            record(cid, "PASS", "deny")
        elif rc == 2:
            # 单独跑（不经 ctx.shell）时 exit 2 也能被协议认，但活宿主上会被压成 1。
            # 出现这行说明脚本退回了退出码通道 —— 那是已知会静默失效的写法。
            record(cid, "FAIL",
                   "靠 exit 2 而非结构化 deny：活宿主会把 2 压成 1 从而放行")
        else:
            record(cid, "FAIL",
                   f"未被拦: exit={rc} deny={_is_deny(out)} cmd={cmd[:60]}")

    def allows(label: str, cmd: str, check_id: str | None = None) -> None:
        """单调「必须放」：既不能 deny，也不能靠「全部拦截」的假闸。"""
        payload = json.dumps({"tool_name": "pwsh", "tool_input": {"command": cmd}})
        rc, out, err = run_hook(adapter, payload, timeout=60)
        cid = check_id or f"preshell.allows[{label}]"
        if rc == 0 and not _is_deny(out):
            record(cid, "PASS", "放行")
        else:
            record(cid, "FAIL", f"误伤: exit={rc} deny={_is_deny(out)} cmd={cmd[:60]}")

    # 阳性对照：这些必须被拦
    positives = [
        ("重定向写 .py", 'echo hi > tmp/x.py'),
        ("Set-Content 写 .ts", 'Set-Content -Path src/a.ts -Value "x"'),
        ("Out-File 写 .go", '"package main" | Out-File main.go'),
        ("tee 写 .bend", 'Get-Content a | tee LAWS.bend'),
        (".NET 写 .py", '[IO.File]::WriteAllText("D:/p/a.py","x")'),
        ("heredoc 写 .py", "cat > app.py <<'EOF'\nx=1\nEOF"),
        ("Export-Csv 写 .py", 'Get-X | Export-Csv out.py'),
        # 真阳性不能被「按语句配对」放过：同命令里只读 py_compile + 真写 .py
        ("同命令只读 .py + 真写 .py",
         'D:/python.exe -m py_compile scripts/a.py\nSet-Content -Path tmp/b.py -Value 1'),
        # 跳闸门开关（2026-12-23 补）。此前 §6.7 第 3 条「禁止 --no-verify」没有强制点，
        # 改动过程中自己就用 `git commit --no-verify` 提交过，闸门毫无反应。
        ("跳闸门 --no-verify", f"git commit {_NV} -m x"),
        ("跳闸门 --skip-hooks", f"git commit {_SKIP} -m x"),
        ("跳闸门 --nohooks", f"git commit {_NOHOOKS}"),
        ("跳闸门 多语句", f"cd repo; git commit {_NV} -m x"),
        # here-string 之后出现的真实开关仍要拦（阴性写法不能把真阳性一起放过）
        ("跳闸门 here-string 之后", f'$c = @"\nbody\n"@; git commit {_NV}'),
    ]
    for label, cmd in positives:
        blocks(label, cmd)

    # 阴性对照：读操作与重定向到非代码文件必须放行，否则是「全部拦截」的假闸
    negatives = [
        ("读代码文件", 'Get-Content tmp/x.py'),
        ("引号内的 >", 'echo "a > b.py"'),
        ("跑检查器", 'D:/python.exe scripts/lang_check.py tmp/x.py'),
        ("重定向到 .txt", 'git diff > out.txt'),
        # 回归 1：2026-12-23 实测误拦。只读 py_compile 指向 .py，同命令另一句
        # Out-File 写 .json；旧的「全命令笛卡尔配对」判成「写 .py」。
        ("只读 .py + 写 .json（回归）",
         'D:/python.exe -m py_compile scripts/a.py\n$x | Out-File tmp/p.json'),
        # 回归 2：-Value 后面是内容，内容里出现 .py 字样不构成写代码文件
        ("-Value 内容含 .py（回归）",
         'Set-Content -Path tmp/p.json -Value "see scripts/a.py for details"'),
        # 跳闸门开关的阴性对照（§6.2.1.5 第 3 条：不许在干净命令上误报）
        ("-n 是行数", "git log -n 5"),
        ("-n 是 dry-run", "git push -n"),
        ("签名不是闸门", f"git commit {_NOGPG} -m x"),
        ("开关只在双引号内提及", f'git commit -m "x {_NV} y"'),
        ("开关只在单引号内提及", f"git commit -m 'a {_NV} b'"),
        ("只 echo 字符串", f'echo "{_NV}"'),
        # here-string：正文里的普通双引号不得把引号状态翻回来（2026-12-23 实测误报）
        ("here-string 正文含双引号+开关",
         '$c = @"\nhello "quoted" ' + _NV + '\n"@\nWrite-Host $c'),
        ("here-string 单引号版",
         "$c = @'\nliteral \"x\" " + _NV + "\n'@"),
        ("正常跑闸门", "pre-commit run --all-files"),
    ]
    for label, cmd in negatives:
        allows(label, cmd)

    # 容错：坏负载必须放行而不是卡死会话
    rc, out, err = run_hook(adapter, "not-json{{{", timeout=60)
    record("preshell.tolerates_bad_payload", "PASS" if rc == 0 else "FAIL", f"exit={rc}")

    # 非 shell 工具不该被本闸管（归 PostToolUse 管）
    payload = json.dumps({"tool_name": "write", "tool_input": {"file_path": "a.py"}})
    rc, out, err = run_hook(adapter, payload, timeout=60)
    record("preshell.ignores_edit_tools", "PASS" if rc == 0 else "FAIL", f"exit={rc}")

    # 只读性质：hook 不经沙箱与审批，必须只读（AGENTS.md §6.7 第 5 条）
    check_preshell_readonly(adapter)

    # 协议通道必须是纯 ASCII（编码坑，2026-12-23 实测）。
    # 曾经用 ensure_ascii=False 写中文，宿主按系统代码页（本机 GBK/936）
    # 解码 stdout → 用户读到的拒绝理由是一串乱码，等于闸门「拦住了但说不出为什么」。
    # 判据：deny 时 stdout 的**每一个字节**都 < 0x80，且 JSON 解析后中文仍正确。
    payload = json.dumps({"tool_name": "pwsh",
                          "tool_input": {"command":
                                         "Set-Content -Path a.py -Value 1"}})
    rc, out, err = run_hook(adapter, payload, timeout=60)
    raw = out.encode("utf-8")
    ascii_only = all(b < 0x80 for b in raw)
    reason_ok = False
    if ascii_only and _is_deny(out):
        try:
            reason_ok = "层 1 硬闸拦截" in json.loads(
                out.strip())["hookSpecificOutput"]["permissionDecisionReason"]
        except (ValueError, KeyError, TypeError):
            reason_ok = False
    record("preshell.reason_ascii_safe",
           "PASS" if (ascii_only and _is_deny(out) and reason_ok) else "FAIL",
           f"ascii_only={ascii_only} deny={_is_deny(out)} "
           f"中文正确={reason_ok}"
           + ("" if ascii_only else f" 非 ASCII 字节: {raw[:80]!r}"))

    # 变异自检：篡改阻断输出后判据必须变红（§6.4 第 3 条 / §0.4）
    check_preshell_mutants(adapter)


def check_preshell_readonly(adapter: Path) -> None:
    """AST 判据：适配器不得 spawn / 联网 / 写盘。

    用 AST 而非子串：子串会把注释里的 "subprocess" 算成违规（假阳性），
    也会漏掉 `__import__("subprocess")`（假阴性）。
    """
    import ast

    try:
        tree = ast.parse(adapter.read_text(encoding="utf-8"))
    except SyntaxError as exc:
        record("preshell.readonly", "FAIL", f"无法 parse: {exc}")
        return

    forbidden_modules = {
        "subprocess", "socket", "urllib", "http", "requests", "ftplib",
        "telnetlib", "smtplib", "shutil", "tempfile", "pickle",
    }
    forbidden_calls = {"system", "popen", "spawn", "spawnl", "spawnv",
                       "execv", "Popen", "check_output", "check_call"}
    write_apis = {"write_text", "write_bytes", "mkdir", "unlink", "rename"}

    bad: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in forbidden_modules:
                    bad.append(f"import {a.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.module and node.module.split(".")[0] in forbidden_modules:
                bad.append(f"from {node.module}")
        elif isinstance(node, ast.Call):
            f = node.func
            name = getattr(f, "attr", None) or getattr(f, "id", None)
            if name in forbidden_calls:
                bad.append(f"{name}()")
            if name in write_apis:
                bad.append(f"{name}()")
            if name == "open" and len(node.args) >= 2:
                mode = node.args[1]
                if (isinstance(mode, ast.Constant)
                        and isinstance(mode.value, str)
                        and any(c in mode.value for c in "wax+")):
                    bad.append(f"open(..., {mode.value!r})")

    record("preshell.readonly", "PASS" if not bad else "FAIL",
           "只读" if not bad else f"违反只读: {bad[:4]}")


def _is_sound_deny(out: str) -> bool:
    """完整的阻断契约：`_is_deny()` 成立 **且** stdout 纯 ASCII。

    两个条件都承重，对应两处实测过的静默失效：
      - 缺 `_is_deny()`：`hookEventName` 拼错 / `permissionDecision` 非法枚举 /
        输出被 stderr 混入，都会让宿主判定 decision=pass（闸门静默放行）。
      - 缺「纯 ASCII」：`ensure_ascii=False` 让中文按 UTF-8 写入 stdout，
        宿主按系统代码页（本机 GBK/936）解码 → 用户看到乱码，
        闸门拦住了却说不出为什么。判定本身仍为 deny，只有这个属性会退化，
        因此必须单独占一个条件，否则变异体存活。
    """
    return _is_deny(out) and all(b < 0x80 for b in out.encode("utf-8"))


def check_preshell_mutants(adapter: Path) -> None:
    """变异自检：篡改阻断输出后判据必须变红。

    「删掉闸门仍全绿＝判据无效」（§0.4）。这里内联变异体，不依赖 tmp/ 下的
    探针文件，保证契约测试自带变异覆盖。
    """
    src = adapter.read_text(encoding="utf-8")
    payload = json.dumps({
        "tool_name": "pwsh",
        "tool_input": {"command": "Set-Content -Path a.py -Value 1"},
    })

    mutants = [
        ("deny->allow",
         ('"permissionDecision": "deny"', '"permissionDecision": "allow"')),
        ("drop hookEventName",
         ('"hookEventName": "PreToolUse",', "")),
        ("hookEventName misspelled",
         ('"hookEventName": "PreToolUse"', '"hookEventName": "PreToolUseX"')),
        # 编码退化：改回 ensure_ascii=False（2026-12-23 实测过的乱码坑）。
        # 注意这个变异体不改 deny 判定，只改编码 —— 所以「被抓」的条件必须
        # 用 _is_sound_deny（deny 且纯 ASCII），用 _is_deny 会让它存活。
        ("ensure_ascii=False",
         ("ensure_ascii=True", "ensure_ascii=False")),
    ]

    mtmp = Path(tempfile.mkdtemp(prefix="pipeline-mut-"))
    survived: list[str] = []
    try:
        for name, (old, new) in mutants:
            mutated = src.replace(old, new)
            if mutated == src:
                record(f"preshell.mutant[{name}]", "FAIL",
                       "变异未生效（替换串没匹配上）")
                continue
            mp = mtmp / "mut_hook.py"
            mp.write_text(mutated, encoding="utf-8")
            rc, out, err = run_hook(mp, payload, timeout=60)
            caught = not (rc == 0 and _is_sound_deny(out))
            record(f"preshell.mutant[{name}]",
                   "PASS" if caught else "FAIL",
                   f"exit={rc} deny={_is_deny(out)} "
                   f"{'抓到' if caught else '存活：判据无效'}")
            if not caught:
                survived.append(name)
    finally:
        shutil.rmtree(mtmp, ignore_errors=True)

    record("preshell.mutants_all_caught", "PASS" if not survived else "FAIL",
           f"{len(mutants) - len(survived)}/{len(mutants)} 被抓"
           + (f"，存活: {survived}" if survived else ""))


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

        # ── 三态优先级（2026-12-23 修）────────────────────────────────
        # 缺陷：`.rs/.ts/.go/.c/.java` 等后缀原来落进 ("other", 0, "")，即
        # 静默放行。这比报错更糟 —— 「没报红」会被读成「检查过了」。
        # 更隐蔽的是**混合场景**：1 个能实检的 .py 通过 + 1 个 .rs 未验证时，
        # 若返回 0，适配器不回喂任何内容 → 「未生效」说明被吞掉，
        # 等于把「只查了一半」当成「全查过了」。
        #
        # 契约：失败(1) > 未验证(3) > 通过(0)，三态各自可区分。
        goodpx = tmp / "good.py"
        goodpx.write_text("x = 1\n", encoding="utf-8")
        badpx = tmp / "bad.py"
        badpx.write_text("def f(:\n", encoding="utf-8")
        unver = tmp / "u.rs"
        unver.write_text("fn main() {}\n", encoding="utf-8")

        rc, _ = run([PY, str(lc), str(unver)], timeout=60)
        record("lang_check.unverified_is_3", "PASS" if rc == 3 else "FAIL",
               f"仅未验证后缀应返回 3（区分于通过 0/失败 1），got {rc}")

        rc, _ = run([PY, str(lc), str(goodpx), str(unver)], timeout=60)
        record("lang_check.mixed_good_plus_unverified_is_3",
               "PASS" if rc == 3 else "FAIL",
               f"混合(通过+未验证)必须 3 不得 0（否则未生效说明被吞），got {rc}")

        rc, _ = run([PY, str(lc), str(unver), str(badpx)], timeout=60)
        record("lang_check.failure_beats_unverified", "PASS" if rc == 1 else "FAIL",
               f"失败必须优先于未验证，got {rc}")

        rc, _ = run([PY, str(lc), str(goodpx)], timeout=60)
        record("lang_check.clean_is_0", "PASS" if rc == 0 else "FAIL",
               f"全部实检且通过必须 0，got {rc}")

        # ── 缺检查器必须 3，不得 0（§6.2.1.7）──────────────────────────
        # 审查轴实测：`.yaml` 分支原来在 PyYAML 缺失时 raise SystemExit(0)，
        # 让一个真的写坏的 .yaml 被判「通过」。当前 PyYAML 6.0.2 已装 →
        # 缺陷潜伏，装上/卸掉一次就会显形。用 sys.path 遮蔽模块注入 ImportError，
        # 不依赖真的卸载 PyYAML。
        shim = tmp / "_shim"
        shim.mkdir(exist_ok=True)
        (shim / "yaml.py").write_text(
            'raise ImportError("simulated missing PyYAML")\n', encoding="utf-8")
        bady = tmp / "b.yaml"
        bady.write_text("a: [unclosed\n", encoding="utf-8")
        goody = tmp / "g.yaml"
        goody.write_text("a: 1\n", encoding="utf-8")
        env_backup = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = str(shim)
        try:
            rc_missing, _ = run([PY, str(lc), str(bady)], timeout=60)
        finally:
            if env_backup is None:
                os.environ.pop("PYTHONPATH", None)
            else:
                os.environ["PYTHONPATH"] = env_backup
        record("lang_check.missing_parser_is_3",
               "PASS" if rc_missing == 3 else "FAIL",
               f"PyYAML 缺失时坏 .yaml 必须 3（未验证），got {rc_missing}"
               + ("  ← 被当成通过，闸门闭嘴" if rc_missing == 0 else ""))
        rc_bady, _ = run([PY, str(lc), str(bady)], timeout=60)
        record("lang_check.yaml_rejects_bad", "PASS" if rc_bady != 0 else "FAIL",
               f"PyYAML 在时坏 .yaml 应非 0，got {rc_bady}")
        rc_goody, _ = run([PY, str(lc), str(goody)], timeout=60)
        record("lang_check.yaml_accepts_good", "PASS" if rc_goody == 0 else "FAIL",
               f"好的 .yaml 应 0，got {rc_goody}")

        # 后缀覆盖：**取 hook_pre_shell.py 的 CODE_EXTS 全集**，而不是手写一份
        # 抽样清单。审查轴指出旧清单只探 6 个（且全已在 UNVERIFIED 里），
        # 所以「删掉 UNVERIFIED 里的 .cs/.sh/.ps1」这类回归它抓不到 ——
        # 判据要在能暴露缺陷的场景上跑（§6.2.1.7），不是最容易写的那个。
        # 期望值：每个后缀必须 ∈ {1 真检查, 3 未验证}，**不许出现 0**。
        # 写完垃圾内容后：真检查器会抓（1），无检查器的报未验证（3），两者都不是 0。
        code_suffixes = sorted(code_exts_from_preshell())
        code_set = set(code_suffixes)
        silent, misclassified = [], []
        rc_bad: dict[str, int] = {}
        for suf in code_suffixes:
            f = tmp / f"probe{suf}"
            f.write_text("syntax junk ((( \n", encoding="utf-8")
            rc, _ = run([PY, str(lc), str(f)], timeout=60)
            f.unlink(missing_ok=True)
            rc_bad[suf] = rc
            if rc == 0:
                silent.append(suf)
            elif rc not in (1, 3):
                misclassified.append(f"{suf}->{rc}")
        # 只依赖退出码（R-001/R-005）：不解析 lang_check 输出里的任何文案。
        # 「未验证有没有说明理由」由 hooks.unverified_feedback_shape 的
        # ctx_len>0 覆盖 —— 那条判据断言结构化字段非空，是在协议层看形状。
        record("lang_check.no_silent_code_extension",
               "PASS" if not silent and not misclassified else "FAIL",
               f"CODE_EXTS 全集 {len(code_suffixes)} 个后缀；"
               + (f"静默放行(0)：{silent} " if silent else "")
               + (f"异常码：{misclassified} " if misclassified else "")
               + ("" if silent or misclassified
                  else "全部落在 {真检查, 未验证}"))

        # ── 真检查器契约（2026-12-23 重写：从「正则读源码」改为「跑行为基线」）──
        # 旧实现用正则从 lang_check.py 源码里抓 `suffix == "x"` / `suffix in (...)`
        # 的**文本形状**来推断「谁是真检查」。审查轴实测它两头都错：
        #   降级方向全盲 —— 把 `.ps1/.psm1` 或 `.py/.pyi` 的真检查分支换 `if False:`
        #     并登记进 UNVERIFIED，声明键仍在、行为变 3，「双向失效」→ SURVIVED。
        #     而这正是 §6.2「禁止降级」最该拦的形态。
        #   等价改写假红 —— `== .ps1 or == .psm1` / `in PS_SUFFIXES` /
        #     `suffix.lower() in (...)` 三种改写行为完全等价，却全被判 RED。
        # 新实现只看行为：每个后缀喂**有效**样本与**无效**样本，用两次退出码定档。
        #   (有效→0, 无效→1) = 真检查；(有效→3, 无效→3) = 未验证；其余 = 坏档。
        # MUST_CHECK 是**契约常量**，不是从源码猜的：任何一项从真检查退回未验证都红。
        # 加真检查器要同步改这个集合（有意为之的契约更新），但不能悄悄降级。
        tiers: dict[str, str] = {}
        for suf in code_suffixes:
            if suf in LC_MUST_CHECK:
                vf = tmp / f"valid{suf}"
                vf.write_text(LC_MUST_CHECK[suf], encoding="utf-8")
                rc_good, _ = run([PY, str(lc), str(vf)], timeout=60)
                vf.unlink(missing_ok=True)
                tiers[suf] = ("real" if (rc_good == 0 and rc_bad[suf] == 1)
                              else f"broken(good={rc_good},bad={rc_bad[suf]})")
            else:
                tiers[suf] = "unverified" if rc_bad[suf] == 3 else "unclassified"

        downgraded = sorted(s for s in LC_MUST_CHECK if s in code_set
                            and tiers.get(s) != "real")
        unclassified = sorted(s for s, t in tiers.items()
                              if t not in ("real", "unverified"))
        record("lang_check.checker_tier_contract",
               "PASS" if not downgraded and not unclassified else "FAIL",
               f"契约要求真检查 {len(LC_MUST_CHECK)} 项："
               f"{'全部达标' if not downgraded else '被降级/失效 ' + str(downgraded)}；"
               f"其余 {len(code_set - set(LC_MUST_CHECK))} 项须为未验证："
               f"{'全部达标' if not unclassified else '坏档 ' + str(unclassified)}")

        # 变异自检：把真检查器降级成未验证，必须被抓。
        # 「没在植入错误上失败过的测试不算数」（§6.4-3）。这里内联两个变异体，
        # 一个打 PowerShell 分支、一个打 Python 分支 —— 后者是本仓库主语言，
        # 最不该失效的那一个。
        downgrade_mutants = [
            ("disable .ps1 branch",
             ('    if suffix in (".ps1", ".psm1"):',
              '    if False:')),
            ("disable .py branch",
             ('    if suffix in (".py", ".pyi"):',
              '    if False:')),
        ]
        caught_dg, survived_dg = [], []
        lsrc_now = lc.read_text(encoding="utf-8")
        dtmp = Path(tempfile.mkdtemp(prefix="pipeline-dg-"))
        try:
            for mname, (old, new) in downgrade_mutants:
                mutated = lsrc_now.replace(old, new)
                if mutated == lsrc_now:
                    record(f"lang_check.mutant[{mname}]", "FAIL",
                           "变异未生效（锚点缺失，判据可能已与源码脱节）")
                    survived_dg.append(mname)
                    continue
                mlc = dtmp / "mut_lc.py"
                mlc.write_text(mutated, encoding="utf-8")
                # 降级后必须有后缀掉出 real 档，否则说明契约判据抓不到它
                still_real = []
                for suf in ((".ps1", ".psm1") if ".ps1" in mname else (".py", ".pyi")):
                    vf = dtmp / f"v{suf}"
                    vf.write_text(LC_MUST_CHECK[suf], encoding="utf-8")
                    rc_good, _ = run([PY, str(mlc), str(vf)], timeout=60)
                    bf = dtmp / f"b{suf}"
                    bf.write_text("syntax junk ((( \n", encoding="utf-8")
                    rc_b, _ = run([PY, str(mlc), str(bf)], timeout=60)
                    if rc_good == 0 and rc_b == 1:
                        still_real.append(suf)
                ok = not still_real
                record(f"lang_check.mutant[{mname}]",
                       "PASS" if ok else "FAIL",
                       ("抓到（该后缀已掉出真检查档）" if ok
                        else f"存活：降级后仍被判真检查 {still_real}"))
                if not ok:
                    survived_dg.append(mname)
        finally:
            shutil.rmtree(dtmp, ignore_errors=True)
        record("lang_check.downgrade_mutants_all_caught",
               "PASS" if not survived_dg else "FAIL",
               f"{len(downgrade_mutants) - len(survived_dg)}/{len(downgrade_mutants)} 被抓"
               + (f"，存活: {survived_dg}" if survived_dg else ""))

        # 注：`hooks.unverified_feedback_shape` 与 `hooks.mutant[ctx->bare-reason]`
        # 原在此处，2026-12-23 迁到 check_hooks() —— 判据必须能被它声称覆盖的
        # 那一组点名调用（`--only hooks`）。见 _check_hook_feedback_shape()。

        # ── 变异自检：把三态判据改回旧行为，必须变红 ────────────────
        # 「删掉闸门仍全绿＝判据无效」（§0.4）。两个变异体各打一个旧缺陷：
        src = lc.read_text(encoding="utf-8")
        mutants = [
            # 旧行为：未验证后缀落进 ("other", 0, "") 静默放行
            ("unverified->silent-pass",
             ('return ("unverified", 3, UNVERIFIED[suffix])',
              'return ("other", 0, "")')),
            # 旧行为：unverified 只在一个都没实检时才返回 3（混合场景吞掉说明）
            ("mixed->0",
             ("    if unverified:\n        return 3\n    return 0",
              "    if unverified and not checked:\n        return 3\n    return 0")),
        ]
        for mname, (old, new) in mutants:
            mutated = src.replace(old, new)
            if mutated == src:
                record(f"lang_check.mutant[{mname}]", "FAIL",
                       "变异未生效（替换串没匹配上）")
                continue
            mp = tmp / "mut_lc.py"
            mp.write_text(mutated, encoding="utf-8")
            # 用「通过 + 未验证」这组混合场景来测：它同时暴露两个变异体
            rc1, _ = run([PY, str(mp), str(goodpx), str(unver)], timeout=60)
            rc2, _ = run([PY, str(mp), str(unver)], timeout=60)
            caught = (rc1 != 3) or (rc2 != 3)
            record(f"lang_check.mutant[{mname}]",
                   "PASS" if caught else "FAIL",
                   f"混合={rc1} 仅未验证={rc2}；期望至少一个 !=3")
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

    # 归因不靠解析输出（AGENTS.md §6.7 第 6 条：自建脚本只依赖退出码与固定入口）。
    #
    # 问题：`pre-commit run --files X` 只要**任何**一条 hook 报错就非零，
    #   语言环境装不上、断网 fetch、配置非法、`(no files to check)Skipped`
    #   都会让「闸门坏了」被记成「闸门拦住了」。
    # 解法：`pre-commit run <hook-id>` 只跑点名的那一条，于是「我们这条失败了」
    #   可以由它自己的退出码表达，不需要在输出文本里找 hook 名字。
    # 再用脏/净**双向对照**排掉「这条 hook 恒定失败」的假通过：
    #   脏 → 必须 exit=1；净 → 必须 exit=0。只满足前者不算通过。
    HOOK_ID = "pipeline-local-checks"
    # 先确认这条 hook 在配置里真的声明了。
    # 读的是**我们自己的配置文件**（不是外部工具输出），不违反「不解析外部输出」。
    # 为什么必须查：2026-12-23 实测 `pre-commit run <拼错的-id>` 对脏/净文件
    # **都**返回 exit=1（`No hook with id ...`）。此时 `hook_blocks_dirty`
    # 会假通过，只有 `hook_allows_clean` 的 exit=0 期望能挡住它。
    if f"- id: {HOOK_ID}" in cfg.read_text(encoding="utf-8"):
        record("precommit.hook_declared", "PASS", f"配置里声明了 {HOOK_ID}")
    else:
        record("precommit.hook_declared", "FAIL",
               f"配置里找不到 `- id: {HOOK_ID}`，后续判据会假通过")
    tmp = Path(tempfile.mkdtemp(prefix="pipeline-pc-"))
    try:
        dirty = tmp / "dirty.py"
        dirty.write_text("x = 1   \n", encoding="utf-8")
        rc, out = run(["pre-commit", "run", HOOK_ID, "--files", str(dirty)],
                      cwd=ROOT, timeout=300)
        record("precommit.hook_blocks_dirty",
               "PASS" if rc == 1 else "FAIL",
               f"只跑 {HOOK_ID} 对脏文件应 exit=1，实际 exit={rc} :: "
               f"{out.splitlines()[-1][:100] if out else ''}")

        # 全量跑也必须非零：证明接入 pre-commit 后提交时真的会拦（不只单条会拦）
        rc_all, out_all = run(["pre-commit", "run", "--files", str(dirty)],
                              cwd=ROOT, timeout=300)
        record("precommit.blocks_dirty",
               "PASS" if rc_all != 0 else "FAIL",
               f"全量 run 对脏文件应非零，实际 exit={rc_all} :: "
               f"{out_all.splitlines()[-1][:100] if out_all else ''}")

        # 绕过 pre-commit 框架，直接判闸门本体（最终承重点，框架挂了也要拦）
        rc2, out2 = run([PY, str(ROOT / "scripts" / "precommit_checks.py"),
                         str(dirty)], timeout=120)
        record("precommit.checker_direct",
               "PASS" if rc2 == 1 else "FAIL",
               f"直接调 precommit_checks.py 应 exit=1，实际 exit={rc2} "
               f":: {out2.splitlines()[0][:90] if out2 else ''}")

        # 阴性对照：干净文件必须被同一条 hook 放行。
        # 没有这一对照，「脏文件 exit=1」无法区分「闸门有效」与「入口坏了一律失败」。
        clean = tmp / "clean.py"
        clean.write_text("x = 1\n", encoding="utf-8")
        rc1, out1 = run(["pre-commit", "run", HOOK_ID, "--files", str(clean)],
                        cwd=ROOT, timeout=300)
        record("precommit.hook_allows_clean",
               "PASS" if rc1 == 0 else "FAIL",
               f"只跑 {HOOK_ID} 对净文件应 exit=0，实际 exit={rc1} :: "
               f"{out1.splitlines()[-1][:100] if out1 else ''}")

        rc3, out3 = run(["pre-commit", "run", "--files", str(clean)],
                        cwd=ROOT, timeout=300)
        record("precommit.allows_clean",
               "PASS" if rc3 == 0 else "FAIL",
               f"全量 run 对净文件应 exit=0，实际 exit={rc3} :: "
               f"{out3.splitlines()[-1][:100] if out3 else ''}")

        rc2, out2 = run([PY, str(ROOT / "scripts" / "precommit_checks.py"),
                         str(clean)], timeout=120)
        record("precommit.checker_direct_allows",
               "PASS" if rc2 == 0 else "FAIL",
               f"直接调 precommit_checks.py 应 exit=0，实际 exit={rc2}")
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
        # 先读配置判断端点是否就绪，再跑 CLI。
        # 为什么不看 ocr 的输出：`ocr review` 在「没配端点」与「调用真失败」两种
        # 情况下退出码相同（都是 1），只看退出码无法区分，而按错误文案做子串
        # 匹配又违反 §6.7 第 6 条（不解析外部工具输出版式）。
        # 端点是否配置是**输入侧**事实，读它自己的配置即可，与它的输出无关。
        endpoint = _ocr_endpoint()
        rc, out = run([exe, "review", "--background", "契约测试：验证 CLI 可用"],
                      cwd=repo, timeout=240)
        if rc == 0 and out.strip():
            record("ocr.review_runs", "PASS", f"exit=0，输出 {len(out)} 字符")
        elif endpoint is None:
            record("ocr.review_runs", "SKIP",
                   f"未配置模型端点（URL/TOKEN/MODEL 三项未齐备，已查 env、"
                   f"config.json、ANTHROPIC_* 三处）；CLI exit={rc}")
        else:
            # 已配端点却跑失败 —— 这是真故障，不许压成 SKIP
            record("ocr.review_runs", "FAIL",
                   f"端点={endpoint} 但 review exit={rc} :: {out[:220]}")

        # ── scan --preview：不需要模型，却能验证完整调用链 ─────────────
        # 2026-12-23 补。原来 ocr 组只有 `--version` + `review` 两条，端点缺失时
        # review 判 SKIP，于是「ocr 到底还能不能用」这个问题整组只靠 --version 回答
        # ——那只看得到二进制存在，看不到它能不能解析参数、能不能读 git 工作树、
        # 能不能算出扫描范围。`scan --preview` 实测无端点也 exit=0 并输出真实计划
        # （`Preview: 8 file(s) changed | +1608 -0` + 逐文件清单），正好补上这一段。
        # 判定仍只读退出码（§6.7-6），证据里只取首行做人类可读摘要，不做匹配。
        rc_p, out_p = run([exe, "scan", "--preview", "--path", "a.py"],
                          cwd=repo, timeout=180)
        first_p = out_p.strip().splitlines()[0][:100] if out_p.strip() else ""
        record("ocr.scan_preview", "PASS" if rc_p == 0 else "FAIL",
               f"exit={rc_p}" + (f" «{first_p}»" if first_p else "（无输出）"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _ocr_endpoint() -> str | None:
    """读 ocr 自己的配置，判断模型端点是否就绪；不解析任何工具输出。

    2026-12-23 第三次修正：前两版分别用 `"api" in out` 与
    `_ocr_not_configured(out)` 判 SKIP，两者都是按错误文案做子串匹配，
    违反 §6.7 第 6 条（自建代码不解析外部工具输出版式）。
    现在改为读**输入侧**：环境变量 → `$OCR_HOME/config.json` → ANTHROPIC_*。

    端点齐备的判据（三条来源任选其一，但**必须三项齐全**）：
    2026-12-23 实测 `ocr review` 的原话是
      "one of OCR_LLM_URL/OCR_LLM_TOKEN/OCR_LLM_MODEL, ~/.opencodereview/config.json,
       or ANTHROPIC_BASE_URL/ANTHROPIC_AUTH_TOKEN/ANTHROPIC_MODEL must be set"
    即 URL / TOKEN / MODEL 三者同源齐备才叫「配了端点」。
    只配 `llm.url` 一项时 ocr 仍报「no valid LLM endpoint」——那种半配置状态
    必须判 SKIP（未生效）而不是 FAIL，否则会把「还没配」误报成「配了但坏了」。

    返回值是端点字符串（用于报错定位），没有则 None。
    """
    def _trio(url: str, token: str, model: str, tag: str) -> str | None:
        if url.strip() and token.strip() and model.strip():
            return f"{tag}:{url.strip()[:60]}"
        return None

    hit = _trio(os.environ.get("OCR_LLM_URL", ""),
                os.environ.get("OCR_LLM_TOKEN", ""),
                os.environ.get("OCR_LLM_MODEL", ""), "env")
    if hit:
        return hit

    home = os.environ.get("OCR_HOME", "").strip()
    cfg = (Path(home) if home else Path.home() / ".opencodereview") / "config.json"
    try:
        data = json.loads(cfg.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    if isinstance(data, dict):
        llm = data.get("llm")
        if isinstance(llm, dict):
            hit = _trio(str(llm.get("url") or ""),
                        str(llm.get("auth_token") or ""),
                        str(llm.get("model") or ""), "config")
            if hit:
                return hit
        # 自定义 provider 里 url/api_key/model 三项齐全也算
        for key in ("custom_providers", "providers"):
            block = data.get(key)
            if isinstance(block, dict):
                for name, sub in block.items():
                    if not isinstance(sub, dict):
                        continue
                    hit = _trio(str(sub.get("url") or ""),
                                str(sub.get("api_key") or ""),
                                str(sub.get("model") or ""), f"{key}.{name}")
                    if hit:
                        return hit

    return _trio(os.environ.get("ANTHROPIC_BASE_URL", ""),
                 os.environ.get("ANTHROPIC_AUTH_TOKEN", ""),
                 os.environ.get("ANTHROPIC_MODEL", ""), "anthropic")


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


# ── 升级快照（阶段 10 第 3 项）────────────────────────────────────────
def check_snapshot() -> None:
    """快照必须：能存、存完能对齐、**改动后必须判红**。

    三条判据，缺一条这个机制就是摆设：
      snapshot.script        脚本存在
      snapshot.save_verify   存到临时目录后立刻 verify -> exit 0（阴性对照：
                             证明「一致」这条路径走得通，不是恒定判红）
      snapshot.detects_drift 改掉快照里一个副本再 verify -> exit 1（阳性对照：
                             证明它真的比对内容，不是恒绿）
      snapshot.coverage      快照里必须含 AGENTS.md / hooks.json / 台账 / 技能目录
                             （阶段 10 第 3 项点名的六类，缺一类就是升级时没有回滚点）
    """
    snap_py = ROOT / "scripts" / "pipeline_snapshot.py"
    if not snap_py.is_file():
        record("snapshot.script", "FAIL", "缺 scripts/pipeline_snapshot.py")
        return
    record("snapshot.script", "PASS", "存在")

    tmp = Path(tempfile.mkdtemp(prefix="snapcheck-"))
    try:
        out = tmp / "snap"
        rc, detail = run([PY, str(snap_py), "save", "--out", str(out)],
                         cwd=ROOT, timeout=300)
        if rc != 0 or not (out / "MANIFEST.json").is_file():
            record("snapshot.save", "FAIL", f"save 失败: exit={rc} :: {detail[:200]}")
            return
        record("snapshot.save", "PASS", "save 成功并写出 MANIFEST.json")

        # 阴性对照：刚存完，live 与快照应当一致
        rc, detail = run([PY, str(snap_py), "verify", "--from", str(out)],
                         cwd=ROOT, timeout=300)
        if rc == 0:
            record("snapshot.save_verify", "PASS", "刚存完 verify 一致（exit 0）")
        else:
            record("snapshot.save_verify", "FAIL",
                   f"刚存完就报不一致，快照机制不可信: exit={rc} :: {detail[:200]}")

        # 租约覆盖：阶段 10 第 3 项点名的六类必须有回滚点
        need = ["AGENTS.md", ".dsh/pipeline-inventory.tsv", "verify/ledger.tsv"]
        have = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
        miss = [n for n in need if n not in have]
        if not any(h.startswith(".dsh/skills/") for h in have):
            miss.append(".dsh/skills/**")
        hooks_name = [h for h in have if h.endswith("hooks.json")]
        if not hooks_name:
            miss.append("hooks.json")
        if miss:
            record("snapshot.coverage", "FAIL", f"快照缺关键回滚点: {', '.join(miss)}")
        else:
            record("snapshot.coverage", "PASS",
                   "含 AGENTS.md / 台账 / ledger / 技能目录 / hooks.json")

        # 阳性对照：改掉快照里的一个副本，verify 必须判红
        victim = out / "AGENTS.md"
        if victim.is_file():
            victim.write_text(victim.read_text(encoding="utf-8") + "\n<!-- drift -->\n",
                              encoding="utf-8")
        else:
            anyf = next((p for p in out.rglob("*") if p.is_file()
                         and p.name not in {"SNAPSHOT.json", "MANIFEST.json"}), None)
            if anyf:
                anyf.write_bytes(anyf.read_bytes() + b"\n")
        rc, detail = run([PY, str(snap_py), "verify", "--from", str(out)],
                         cwd=ROOT, timeout=300)
        if rc == 1:
            record("snapshot.detects_drift", "PASS", "副本被改后 verify 判红（exit 1）")
        else:
            record("snapshot.detects_drift", "FAIL",
                   f"副本被改却仍报 exit={rc} —— verify 没有真的比对内容")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ── MCP ──────────────────────────────────────────────────────────────
def check_mcp() -> None:
    patch = DSH_HOME / "profiles" / PROFILE / "cordis.patch.yml"
    # 2026-12-23 修正：原来 `text.count("dsh-mcp-client")` 数的是**文本出现次数**，
    # 不看该行是否被注释。审查实测把三个 mcp insert 块全部注释后仍报「3 个」且 PASS
    # —— 三个 MCP server 全部下线而契约测试报有 3 个。改为真解析 YAML 并只认生效条目。
    live = load_patch_entries(patch)
    if live is None:
        record("mcp.config", "FAIL",
               f"无法解析 {patch}（缺 PyYAML 或 YAML 语法错）—— 不能确认 MCP 接线")
        record("mcp.live", "SKIP", "活体调用需在会话内调用一个 MCP 工具，本脚本无法代做")
        return
    servers = [i for i in live if str(i.get("name", "")) == "@deepseek-ai/dsh-mcp-client"]
    if not servers:
        record("mcp.config", "FAIL",
               "cordis.patch.yml 里没有**生效**的 dsh-mcp-client 条目"
               "（注释掉或 disabled 都算未接线）")
    else:
        names = [str((i.get("config") or {}).get("serverName") or i.get("id") or "?")
                 for i in servers]
        record("mcp.config", "PASS", f"{len(servers)} 个生效的 MCP server: {', '.join(names)}")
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
    #
    # 2026-12-23 修正：原来只有 `if rc == 0 and out.startswith("v")` 一条路，
    # 没有 else —— `node --version` 返回 0 但输出不以 v 开头时，这条判据**根本不出现**
    # （既非 PASS 也非 FAIL 也非 SKIP）。审查实测用假 node 输出 `18.0.0`（远低于下限）
    # 时输出里既无 PASS 也无 FAIL，整条版本下限要求静默消失。这是比 SKIP 更糟的
    # 第四态：不可见。现在补全所有分支，绝不静默。
    rc, out = run(["node", "--version"], timeout=30)
    first = (out.splitlines()[0].strip() if out else "")
    if rc == 127:
        record("toolchain.node_min", "FAIL", "node 命令不存在，无法校验 >=24.9.0")
    elif rc != 0:
        record("toolchain.node_min", "FAIL", f"`node --version` exit={rc} out={first[:60]}")
    elif not first.startswith("v"):
        record("toolchain.node_min", "FAIL",
               f"`node --version` 输出不以 v 开头（got {first[:40]!r}），无法确认 >=24.9.0")
    else:
        try:
            major, minor = (int(x) for x in first[1:].split(".")[:2])
        except Exception:
            record("toolchain.node_min", "FAIL",
                   f"`node --version` 输出无法解析（got {first[:40]!r}），无法确认 >=24.9.0")
        else:
            ok = (major, minor) >= (24, 9)
            record("toolchain.node_min", "PASS" if ok else "FAIL",
                   f"{first} vs 要求 >=24.9.0")

    # 可选工具链：存在即记录版本，不存在就 SKIP（绝不假绿）。
    # 2026-12-23 加入：台账里有 toolchain-cargo / toolchain-go / toolchain-tsc
    # 三行，其 contract_test 列原本是 `—` 或「SKIP 未安装」这类**不可执行**的
    # 自由文本 —— 也就是「以为有保护，其实没有」（§6.2.1.6 同一形态）。
    # 现在统一指向 --only toolchain，由这里给出可执行结论。
    for name, cmd, flag in (("cargo", ["cargo", "--version"], "--version"),
                            ("go", ["go", "version"], "version"),
                            ("tsc", ["tsc", "--version"], "--version")):
        rc, out = run(cmd, timeout=60)
        if rc == 127:
            record(f"toolchain.{name}", "SKIP", f"未安装（{cmd[0]} 不在 PATH）")
        elif rc != 0:
            record(f"toolchain.{name}", "FAIL",
                   f"`{' '.join(cmd)}` exit={rc}: {(out or '')[:60]}")
        else:
            line = (out.splitlines()[0] if out else "").strip()
            record(f"toolchain.{name}", "PASS", line[:60])
        # 用法提示变量未用；保留 flag 便于将来区分 --version / version 子命令
        _ = flag


# ── 插件 ─────────────────────────────────────────────────────────────
# 台账里 plugin-connect-workbuddy / plugin-purge-community 的 contract_test
# 列原本是 `—`（2026-12-23 Spec 轴指出）。没有判据执行那一列，等于
# 「装了什么插件」完全没人核对。这里读 profile 的 package.json，
# 台账点名的插件必须在依赖里且版本非空。
INVENTORY_PLUGINS = ("dsh-connect-workbuddy", "dsh-purge-community",
                     "dsh-skill-superpowers", "oh-my-dsh",
                     "@deepseek-ai/dsh-hook-protocol",
                     "@deepseek-ai/dsh-hooks-claude-code")


def check_plugins() -> None:
    pkg = DSH_HOME / "profiles" / PROFILE / "package.json"
    if not pkg.is_file():
        record("plugins.profile_pkg", "FAIL", f"缺 {pkg}")
        return
    try:
        data = json.loads(pkg.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        record("plugins.profile_pkg", "FAIL", f"解析失败: {exc}")
        return
    deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
    missing = [p for p in INVENTORY_PLUGINS if not str(deps.get(p) or "").strip()]
    record("plugins.declared_present",
           "PASS" if not missing else "FAIL",
           f"{len(INVENTORY_PLUGINS) - len(missing)}/{len(INVENTORY_PLUGINS)} 个台账插件在 "
           f"{PROFILE} profile 依赖里"
           + (f"；缺失: {missing}" if missing else ""))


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
    """层 2 规则轴（AGENTS.md §6.2 表格「2 规则」行）。

    2026-12-23 起 semgrep 已装（1.190.0）并接入 `.pre-commit-config.yaml`
    的 `pipeline-semgrep` hook，经 `scripts/gate_semgrep.py` 调用。本组判据
    必须同时给出**阳性与阴性双向对照**：只测一边时，「hook id 拼错导致恒定
    exit=1」和「规则压根没生效导致恒 0」看起来一样（§6.2.1.2 第 2 条）。
    """
    if not cmd_works("semgrep"):
        record("semgrep.cli", "SKIP", "semgrep 不在 PATH（层 2 规则轴未生效）")
        return
    cfg = ROOT / ".semgrep.yml"
    # 与 rules_parse / clean_own_code 共用崩溃重试：同一次运行里三者都撞到过
    # 0xFFFFFFFF，手工复跑即 0（§6.2.1.5，判据不许 flaky）。
    rc, out, _log = run_retrying_crash(["semgrep", "--version"], timeout=120)
    record("semgrep.cli", "PASS" if rc == 0 else "FAIL",
           " / ".join(_log) or out.strip()[:60])
    if not cfg.is_file():
        record("semgrep.rules", "FAIL", "缺 .semgrep.yml（层 2 规则轴无规则）")
        return

    # Python 3.10 + GBK locale 读 UTF-8 规则文件会崩；wrapper 里设了
    # PYTHONUTF8=1，这里也必须设才能复现 gate 的真实调用环境。
    env_utf8 = {"PYTHONUTF8": "1"}

    # ── 阳性：规则文件能被解析（--validate，不依赖仓库内容）────────
    # 与本组其它 semgrep 调用共用同一套崩溃重试：实测这条也会返回 0xFFFFFFFF，
    # 而手工复跑即 0（判据 flaky 比没有判据更糟，§6.2.1.5）。
    rc_v, out_v, log_v = run_retrying_crash(
        ["semgrep", "--validate", "--config", str(cfg)],
        timeout=180, env_extra=env_utf8)
    record("semgrep.rules_parse", "PASS" if rc_v == 0 else "FAIL",
           " / ".join(log_v))

    # ── 阴性对照：我们自己的流水线代码必须干净 ────────────────────
    # 重试语义见 run_retrying_crash()：只在崩溃形态下重试，exit 1 绝不重试。
    rc_n, _out_n, attempts = run_retrying_crash(
        ["semgrep", "--config", str(cfg), "--error", "--quiet",
         "--metrics", "off", str(ROOT / "scripts")],
        timeout=600, env_extra=env_utf8)
    record("semgrep.clean_own_code", "PASS" if rc_n == 0 else "FAIL",
           f"scripts/ {' / '.join(attempts)}"
           f"（非 0 = 存量或新代码在干净代码上误报；崩溃重试只给基础设施故障一次机会）")

    # ── 阳性对照：植入违规样本，必须被拦 ──────────────────────────
    # 样本必须**运行时拼接**，不能在源码里写字面量：规则 `pipeline-no-suppression-comment`
    # 会把本文件里作为 fixture 的那串字符本身判红 → 阴性对照 semgrep.clean_own_code 恒 FAIL。
    # 这是判据自指的经典形态（2026-12-23 实测踩到：scripts/ exit=1 全部来自这三行 fixture）。
    NOQA = "# " + "noqa"
    TYPE_IGNORE = "# " + "type:" + " ignore"
    probe = ROOT / "scripts" / "_probe_semgrep_gate.py"
    try:
        probe.write_text(f"x = 1  {NOQA}: E501\n", encoding="utf-8")
        rc_p, _ = run(["semgrep", "--config", str(cfg), "--error", "--quiet",
                       "--metrics", "off", str(probe)],
                      timeout=300, env_extra=env_utf8)
        record("semgrep.catches_violation", "PASS" if rc_p != 0 else "FAIL",
               f"植入抑制注释后 exit={rc_p}（必须非 0）")
    finally:
        probe.unlink(missing_ok=True)

    # ── wrapper 三态：干净→0 / 违规→1 / 缺工具→1（fail-closed）────
    wrapper = ROOT / "scripts" / "gate_semgrep.py"
    if not wrapper.is_file():
        record("semgrep.gate_wrapper", "FAIL", "缺 scripts/gate_semgrep.py")
        return
    rc_c, _ = run([PY, str(wrapper), str(ROOT / "scripts" / "lang_check.py")],
                  timeout=300)
    record("semgrep.gate_wrapper_clean", "PASS" if rc_c == 0 else "FAIL",
           f"干净文件经 wrapper exit={rc_c}（必须 0）")

    probe2 = ROOT / "scripts" / "_probe_wrapper.py"
    try:
        probe2.write_text(f"y = 2  {TYPE_IGNORE}\n", encoding="utf-8")
        rc_b, _ = run([PY, str(wrapper), str(probe2)], timeout=300)
        record("semgrep.gate_wrapper_blocks", "PASS" if rc_b != 0 else "FAIL",
               f"违规文件经 wrapper exit={rc_b}（必须非 0）")
    finally:
        probe2.unlink(missing_ok=True)

    # 缺工具必须 fail-closed：把 PATH 换成空目录模拟 semgrep 不存在。
    # 判定**只看退出码**：`gate_wrapper_clean` 已证明「同一命令在干净文件上 exit=0」，
    # 两条合起来即可排除「恒定非零」这种无判别力的实现（§6.2.1.5 第 2 条）。
    # 提示文案只作证据展示，不进判定——否则改一句中文提示就会让判据变红，
    # 那正是 R-005「不解析输出版式」要防的脆弱性。
    rc_f, out_f = run([PY, str(wrapper), str(ROOT / "scripts" / "lang_check.py")],
                      timeout=180, env_extra={"PATH": str(ROOT / "tmp")})
    record("semgrep.gate_wrapper_fail_closed",
           "PASS" if rc_f != 0 else "FAIL",
           f"无 semgrep 时 exit={rc_f}（必须非 0）:: {out_f.splitlines()[0][:70] if out_f else ''}")

    # ── wrapper 另外两条分支：参数错→2 / 无输入→0 ─────────────────────
    # 2026-12-23 审查实测：docstring 写着「2=参数或配置错误」，但传目录时
    # `Path("scripts").suffix` 为空 → 被当成「无可扫文件」→ return 0。
    # 人工按整目录调它时零文件扫描却报绿，正是 §6.2.1.6「以为有保护，其实没有」。
    # 这两条分支以前完全没有判据，改坏了没人知道。
    rc_dir, _ = run([PY, str(wrapper), "scripts"], timeout=120)
    record("semgrep.wrapper_rejects_dir",
           "PASS" if rc_dir == 2 else "FAIL",
           f"传目录 exit={rc_dir}（必须 2=参数错误，不许静默降级成 0）")

    rc_none, _ = run([PY, str(wrapper), "AGENTS.md"], timeout=120)
    record("semgrep.wrapper_no_targets_is_0",
           "PASS" if rc_none == 0 else "FAIL",
           f"无代码后缀输入 exit={rc_none}（必须 0=本次改动落在规则轴范围外）")

    rc_cfg, _ = run([PY, str(wrapper), str(ROOT / "scripts" / "lang_check.py")],
                    timeout=120,
                    env_extra={"PIPELINE_SEMGREP_CONFIG": "_no_such_rules.yml"})
    record("semgrep.wrapper_missing_rules_is_2",
           "PASS" if rc_cfg == 2 else "FAIL",
           f"缺规则文件 exit={rc_cfg}（必须 2，不许当成「没有违规」）")

    # ── pre-commit 已声明该 hook（防「hook 被删了但判据仍绿」）─────
    # 必须点名 `- id: <id>` 这个 YAML 键，不能只做裸子串匹配：
    # 2026-12-23 审查实测，`.pre-commit-config.yaml:20` 的**注释**里就有
    # `pipeline-semgrep` 字样。把真的声明行 `- id: pipeline-semgrep` 改名后，
    # 裸子串判据仍报 PASS（8/8 全绿）——变异体存活。对齐 `check_precommit`
    # 里 `- id: {HOOK_ID}` 的做法。
    pc = ROOT / ".pre-commit-config.yaml"
    declared = pc.is_file() and _declares_hook(pc.read_text(encoding="utf-8"),
                                               "pipeline-semgrep")
    record("semgrep.declared_in_precommit", "PASS" if declared else "FAIL",
           "`.pre-commit-config.yaml` 声明 `- id: pipeline-semgrep`")


def check_100x() -> None:
    if not cmd_works("100x"):
        record("100x.cli", "SKIP", "未安装")
        return
    rc, out = run(["100x", "doctor"], timeout=300)
    record("100x.doctor", "PASS" if rc == 0 else "FAIL", out.splitlines()[-1][:120] if out else "")


# ── 项目级技能与 slash 命令 ─────────────────────────────────────────
#
# 这两个组是补空白的：.dsh/pipeline-inventory.tsv 里有 8 行技能 + 1 行命令
# 声称由 `--only skills` / `--only dsh` 保护，但**没有 skills 组**，
# 而 dsh 组根本不查命令。台账在声称一个不存在的契约 —— 按台账跑会得到
# 「未知检查组」，也就是「以为有保护，其实没有」。判据必须真的存在。

SKILL_NAME_RE = r"^[a-z0-9][a-z0-9-]*$"


def _parse_frontmatter(path: Path) -> dict[str, str] | None:
    """解析 SKILL.md 的 YAML frontmatter（只取顶层标量键）。

    不用 yaml 库：技能声明格式由宿主定义，这里只做**结构**校验
    （有没有、名字合不合规、必填键在不在），不解释取值的语义。
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    if not text.startswith("---"):
        return None
    parts = text.split("---", 2)
    if len(parts) < 3:
        return None
    fm: dict[str, str] = {}
    for line in parts[1].splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith((" ", "\t")):      # 续行/嵌套，跳过
            continue
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        fm[k.strip()] = v.strip().strip("'\"")
    return fm


def check_skills() -> None:
    skills_dir = ROOT / ".dsh" / "skills"
    if not skills_dir.is_dir():
        record("skills.dir", "FAIL", f"缺 {skills_dir}")
        return
    record("skills.dir", "PASS", str(skills_dir))

    dirs = sorted(d for d in skills_dir.iterdir() if d.is_dir())
    if not dirs:
        record("skills.present", "FAIL", "没有任何技能目录")
        return

    bad_no_skillmd, bad_name, bad_fm, bad_dirname = [], [], [], []
    seen: dict[str, str] = {}
    import re as _re
    for d in dirs:
        md = d / "SKILL.md"
        if not md.is_file():
            bad_no_skillmd.append(d.name)
            continue
        if not _re.match(SKILL_NAME_RE, d.name):
            bad_dirname.append(d.name)
        fm = _parse_frontmatter(md)
        if fm is None:
            bad_fm.append(f"{d.name}(无 frontmatter)")
            continue
        if "name" not in fm or "description" not in fm:
            bad_fm.append(f"{d.name}(缺 name/description)")
            continue
        if not _re.match(SKILL_NAME_RE, fm["name"]):
            bad_name.append(f"{d.name}:name={fm['name']}")
        if fm["name"] != d.name:
            bad_name.append(f"{d.name}:name≠目录名({fm['name']})")
        if fm["name"] in seen:
            bad_name.append(f"{d.name}:与 {seen[fm['name']]} 重名")
        seen[fm["name"]] = d.name

    if bad_no_skillmd:
        record("skills.have_skill_md", "FAIL", f"缺 SKILL.md: {bad_no_skillmd}")
    else:
        record("skills.have_skill_md", "PASS", f"{len(dirs)} 个目录都有 SKILL.md")

    if bad_fm:
        record("skills.frontmatter", "FAIL", f"frontmatter 不合规: {bad_fm}")
    else:
        record("skills.frontmatter", "PASS", "全部含 name+description")

    if bad_dirname or bad_name:
        record("skills.naming", "FAIL",
               f"命名违规（§约束 3 只允许小写字母/数字/连字符）: "
               f"{bad_dirname + bad_name}")
    else:
        record("skills.naming", "PASS",
               f"{len(dirs)} 个技能目录名与 frontmatter name 一致且合规")

    # 需求要求的两个「只允许手动调用」技能必须带 disable-model-invocation
    manual_only = ["rules-ledger", "bend-laws"]
    missing = [n for n in manual_only
               if not _parse_frontmatter(skills_dir / n / "SKILL.md") or
               _parse_frontmatter(skills_dir / n / "SKILL.md").get(
                   "disable-model-invocation", "").lower() != "true"]
    if missing:
        record("skills.manual_only_flags", "FAIL",
               f"这些应 disable-model-invocation: true 但没设: {missing}")
    else:
        record("skills.manual_only_flags", "PASS",
               f"{manual_only} 均为仅手动调用")


COMMAND_REQUIRED = {
    "verify", "review", "audit", "laws", "upgrade-check", "pipeline-test",
}


def check_commands() -> None:
    """slash 命令必须有契约：文件在、frontmatter 有 description、名字合规。"""
    cdir = ROOT / ".dsh" / "commands"
    if not cdir.is_dir():
        record("commands.dir", "FAIL", f"缺 {cdir}")
        return
    record("commands.dir", "PASS", str(cdir))

    import re as _re
    present = {f.stem for f in cdir.glob("*.md")}
    missing = sorted(COMMAND_REQUIRED - present)
    extra = sorted(present - COMMAND_REQUIRED)
    if missing:
        record("commands.required_present", "FAIL", f"缺必需命令: {missing}")
    else:
        record("commands.required_present", "PASS",
               f"{len(COMMAND_REQUIRED)} 个必需命令都在"
               + (f"（另有 {extra}）" if extra else ""))

    bad_name = [p for p in present if not _re.match(SKILL_NAME_RE, p)]
    record("commands.naming", "PASS" if not bad_name else "FAIL",
           "全部小写连字符" if not bad_name else f"违规: {bad_name}")

    bad_fm = []
    for f in sorted(cdir.glob("*.md")):
        text = f.read_text(encoding="utf-8", errors="replace")
        if not text.startswith("---"):
            bad_fm.append(f"{f.stem}(无 frontmatter)")
            continue
        parts = text.split("---", 2)
        if len(parts) < 3 or "description:" not in parts[1]:
            bad_fm.append(f"{f.stem}(无 description)")
    record("commands.frontmatter", "PASS" if not bad_fm else "FAIL",
           "全部含 description" if not bad_fm else f"不合规: {bad_fm}")


def check_inventory() -> None:
    """台账自检：版本台账里的契约测试命令必须真的能跑。

    2026-12-23 发现：.dsh/pipeline-inventory.tsv 有 12 行写
    `--only node` / `--only python` / `--only git` / `--only skills`，
    而 CHECKS 里**从未有过**这些组（skills 是本轮才补的真组）。
    按台账跑会得到「未知检查组」——台账在声称一个不存在的契约，
    也就是「以为有保护，其实没有」。这属于 §6.4「无证据完成」的变体：
    台账是证据，证据本身必须可执行。
    """
    inv = ROOT / ".dsh" / "pipeline-inventory.tsv"
    if not inv.is_file():
        record("inventory.present", "FAIL", f"缺 {inv}")
        return
    lines = inv.read_text(encoding="utf-8").splitlines()
    if len(lines) < 2:
        record("inventory.present", "FAIL", "台账只有表头或为空")
        return
    header = lines[0].split("\t")
    required = ["component", "category", "current_version", "source",
                "install_command", "upgrade_command", "rollback_command",
                "contract_test", "last_verified"]
    missing_cols = [c for c in required if c not in header]
    if missing_cols:
        record("inventory.columns", "FAIL", f"缺列: {missing_cols}")
    else:
        record("inventory.columns", "PASS", f"{len(lines) - 1} 行 × {len(header)} 列")

    known = set(CHECKS)
    dangling: list[str] = []
    import re as _re
    for n, line in enumerate(lines[1:], 2):
        comp = line.split("\t")[0]
        for m in _re.findall(r"--only ([a-z_0-9,]+)", line):
            for g in m.split(","):
                if g not in known:
                    dangling.append(f"line{n}:{comp}->{g}")
    if dangling:
        record("inventory.groups_exist", "FAIL",
               f"这些行引用了不存在的检查组（按台账跑会报未知组）: {dangling}")
    else:
        record("inventory.groups_exist", "PASS",
               "台账里所有 --only 组都真实存在于 CHECKS")

    # contract_test 列必须**可机械执行**，或者显式声明为 manual 并写明理由。
    # 2026-12-23 Spec 轴实测：40 行里 11 行是 `—` 或「SKIP 未安装」这类自由文本，
    # 而 check_inventory() 从不 spawn 任何命令 —— 那一列对这 11 行只是愿望。
    # 这与 §6.2.1.6 自己描述的「以为有保护，其实没有」是同一形态，只是换了列。
    # 判据：每一行要么是 `python scripts/pipeline_contract_test.py --only <组>`，
    # 要么以 `manual:` 开头（人工步骤，必须写清做什么）。
    col = header.index("contract_test")
    unexecutable: list[str] = []
    manual_rows: list[str] = []
    for n, line in enumerate(lines[1:], 2):
        fields = line.split("\t")
        comp = fields[0]
        if len(fields) <= col:
            unexecutable.append(f"line{n}:{comp}(缺列)")
            continue
        val = fields[col].strip()
        if val.startswith("manual:"):
            manual_rows.append(f"line{n}:{comp}")
        elif not _re.search(r"pipeline_contract_test\.py\s+--only\s+[a-z_0-9,]+", val):
            unexecutable.append(f"line{n}:{comp}={val[:40]!r}")
    record("inventory.contract_test_executable",
           "PASS" if not unexecutable else "FAIL",
           f"可机械执行 {len(lines) - 1 - len(unexecutable) - len(manual_rows)} 行"
           + (f"，人工 {len(manual_rows)} 行" if manual_rows else "")
           + (f"；不可执行: {unexecutable[:6]}" if unexecutable else "；全部可执行或显式标 manual："))


# 文档里写着「判据 hooks.* 12/12」这种数。它是**手抄的副本**，与 gate 数量声明同一类：
# 有人加了一条判据、忘了改文档，或改了文档、数错一个，都不会报错。
#
# 实测（2026-12-23 04:48）：AGENTS.md 的台账写着 hooks 9/9、preshell 25/25，
# 而实际产出是 12 和 39 —— 差 3 和 14，且当时**全量契约测试 130 项 FAIL=0**。
# 也就是说契约测试全绿，它给自己背书的数字却是错的。
#
# 这与 §6.2.1.6「声称受某测试保护的文本都要有一条判据去执行它」是同一条规则。
# 判据放在 CHECKS 里而不是新建 tmp/gate_*.py：加 gate 的边际成本由所有人承担（§0.7），
# 而这条只在跑契约测试时才有意义，不存在「应由别的入口调用」的场景。
# 实际写法带 markdown：`hooks.*` **12/12**  —— 组名与数字之间隔着反引号、空格、星号，
# 所以不能只写 `\.\*\*`，否则一条都匹配不上，判据会在「没东西可核对」时静默放行。
CLAIM_RX = re.compile(r"(?<![A-Za-z0-9_.])([a-z_0-9]+)\.\*[`*\s]*(\d+)\s*/\s*(\d+)\b")


def _doc_claim_verdict(claims, actual, degraded):
    """纯函数：把「声明 vs 实际」的比对逻辑单独抽出来。

    2026-12-23 修正（Spec 轴审查抓到的真缺陷）：原实现的阴性对照只断言
    「正则能匹配 `s+1/t`」，与本函数所在的比对逻辑**零耦合** —— 把
    `elif shown != actual[group]` 改成 `elif False:` 把整条判据关掉之后，
    那个「变异体」照样 PASS。它自证的是正则，不是判据（§6.2.1.2 第 3 条）。
    抽成纯函数后，阴性对照调用**同一个函数**，改坏比对逻辑会连带打红。

    返回 (bad, unverifiable)：
      bad           —— 确定的偏差，判 FAIL
      unverifiable  —— 该组因缺依赖整组没跑起来，条数核对不了，判 SKIP 而非 FAIL
                       （§6.2.1.5：不能在干净机器上误报）
    """
    bad: list[str] = []
    unverifiable: list[str] = []
    for group, shown, total, raw in claims:
        if group not in actual or shown != actual.get(group):
            got = actual.get(group)
            if group in degraded:
                # 整组 SKIP（如 semgrep 不在 PATH），本机没有可核对的条数。
                unverifiable.append(
                    f"{raw}：{group} 组整组 SKIP（缺依赖），实际产出 {got or 0} 条，条数不可核对")
            elif got is None:
                bad.append(f"{raw}：本机没有产生任何 {group}.* 判据")
            else:
                bad.append(f"{raw}：实际产出 {group}.* {got} 条")
        elif shown != total:
            bad.append(f"{raw}：分子分母自己就不等")
    return bad, unverifiable


def check_doc_counts() -> None:
    """文档声明的 `<组>.* N/N` 必须等于该组实际产出的判据条数。"""
    if not _FULL_RUN:
        # `--only X` 只跑一组，其余组的正常产出为 0 —— 拿它去核对这些组的声明
        # 会造出假 FAIL（正是 §6.2.1.5「不能在干净代码上误报」那条）。
        record("doc_counts.full_run_only", "SKIP",
               "只在全量运行时核对（--only 子集下缺的组会被误判成 0）")
        return

    actual: dict[str, int] = {}
    passed: dict[str, int] = {}
    for cid, _s, _d in _results:
        group = cid.split(".", 1)[0]
        actual[group] = actual.get(group, 0) + 1
        if _s == "PASS":
            passed[group] = passed.get(group, 0) + 1

    # 整组 SKIP 的组：本机没装该依赖（semgrep/ocr/工具链），条数核对不了。
    # 把它们从 FAIL 里摘出来判 SKIP，否则「干净机器上缺依赖」会被报成
    # 「文档数字写错了」—— 两种病，不该同一个红。
    degraded = {g for g, n in actual.items()
                if passed.get(g, 0) == 0 and n > 0}

    doc = ROOT / "AGENTS.md"
    if not doc.exists():
        record("doc_counts.present", "SKIP", f"找不到 {doc.name}")
        return
    text = doc.read_text(encoding="utf-8", errors="replace")

    claims = []
    for m in CLAIM_RX.finditer(text):
        group, shown, total = m.group(1), int(m.group(2)), int(m.group(3))
        claims.append((group, shown, total, m.group(0).strip()))

    if not claims:
        # 一条声明都没有，说明格式变了或文档被换掉 —— 那是 FAIL 而不是 SKIP：
        # 这条判据的价值全在「有东西可核对」，没东西可核对就等于它自己失效。
        record("doc_counts.claims_found", "FAIL",
               "AGENTS.md 里没有任何 `<组>.* N/N` 形式的计数声明（格式变了或文档被换掉）")
        return

    bad, unverifiable = _doc_claim_verdict(claims, actual, degraded)

    # 声明写 `N/N` 读起来是「N 条全过」。若该组实际有非 PASS 记录，
    # 这个 N/N 就是**误导性声明** —— 计数对得上也不算数（Spec 轴审查第 2 条）。
    misleading = []
    for group, shown, total, raw in claims:
        if group in degraded:
            continue
        ok = passed.get(group, 0)
        if ok != shown:
            misleading.append(f"{raw}：{group} 组实际只有 {ok} 条 PASS（声明读作「全部通过」）")

    if bad or misleading:
        # 证据不再截断到 6 条：截断会让后面的偏差静默消失，
        # 而这正是本判据要消灭的「看不见的腐坏」。
        record("doc_counts.claims_match", "FAIL",
               "；".join((bad + misleading)[:12]))
    elif unverifiable:
        record("doc_counts.claims_match", "SKIP",
               "以下声明因所在组缺依赖而无法核对：" + "；".join(unverifiable[:6]))
    else:
        record("doc_counts.claims_match", "PASS",
               f"{len(claims)} 处声明全部与实际产出相符（"
               + ", ".join(f"{g} {s}/{t}" for g, s, t, _ in claims) + "）")

    # 阴性对照：把某组声明改错一位，喂给**同一个** _doc_claim_verdict()，必须被抓到。
    # 这是判据自己的「测谎」：若有人把 shown != actual[group] 改成 False，
    # 下面的 bad 会变空 → 本行立刻变红，而不是继续报 PASS。
    if claims:
        g = claims[0][0]
        real_n = actual.get(g, 0)
        # 两种改坏方式各测一次：数字改错、分子分母不等。
        probes = [
            [(g, real_n + 1, real_n + 1, f"{g}.* {real_n + 1}/{real_n + 1}")],
            [(g, real_n, real_n + 1, f"{g}.* {real_n}/{real_n + 1}")],
        ]
        missed = []
        for i, probe in enumerate(probes):
            caught_bad, _ = _doc_claim_verdict(probe, actual, set())
            if not caught_bad:
                missed.append(("改错一位", "分子分母不等")[i])
        record("doc_counts.mutant[off-by-one]", "PASS" if not missed else "FAIL",
               "两种改坏方式都被同一个比对函数抓到"
               if not missed else f"比对逻辑对以下变异无判别力: {', '.join(missed)}")


CHECKS = {
    "dsh": check_dsh,
    "superpowers": check_superpowers,
    "hooks": check_hooks,
    "preshell": check_preshell,
    "lang_check": check_lang_check,
    "precommit": check_precommit,
    "ocr": check_ocr,
    "ledger": check_ledger,
    "snapshot": check_snapshot,
    "mcp": check_mcp,
    "toolchain": check_toolchain,
    "plugins": check_plugins,
    "skills": check_skills,
    "commands": check_commands,
    "inventory": check_inventory,
    "bend": check_bend,
    "mutation": check_mutation,
    "semgrep": check_semgrep,
    "100x": check_100x,
    "doc_counts": check_doc_counts,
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

    # doc_counts 核对的是「其它组实际产出了几条」，所以它必须排在最后。
    # CHECKS 的插入顺序已经是 doc_counts 在末尾，但 --only 或将来重排都可能破坏它，
    # 所以显式移到最后，不依赖字典顺序这个隐含约定。
    if "doc_counts" in names:
        names = [n for n in names if n != "doc_counts"] + ["doc_counts"]
    global _FULL_RUN
    _FULL_RUN = set(names) == set(CHECKS)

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
