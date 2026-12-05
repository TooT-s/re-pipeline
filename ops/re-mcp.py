#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ops/re-mcp.py —— 逆向工具链的 stdio MCP 外壳(5 个结构化工具)。

    ⚠ 这里只是外壳,一条判定逻辑都没有。

        证据台账(8 动词)   →  ops/revidence.ps1    triage / flutter / gate / diff / …
        headless IDA 批处理 →  ops/ida-batch.py     funcs / decompile / xrefs

本文件只做四件事:

    1. 校验参数(路径不存在 → ok:false / stage:"spawn",不抛异常)
    2. 列表参数起子进程并全量捕获 stdout/stderr(stdout 只留给 JSON-RPC)
    3. 按 mtime 从 ops/evidence/ 读回 CLI 刚写的信封(不自己拼时间戳文件名、
       不拼含 ':' 的名字 —— Windows 会把它变成 NTFS 备用数据流)
    4. 归一化成统一返回 {ok,tool,verdict,evidence_id,evidence_path,authority,limitations,data}

    · PYTHONUTF8 / PYTHONIOENCODING 只给直接起的 python(ida-batch);走 pwsh 时必须清掉,
      否则会改掉 re-audit.exe 的表格样式、连带打掉 revidence.ps1 自己的冲突检测(见 _child_env)。
    · pwsh 的输出编码取决于**有没有控制台**:有 → UTF-8,无(GUI 宿主的常态)→ OEM 代码页。
      所以按 UTF-8 → OEM 两段解码,否则 '摘要'/'冲突' 变乱码,mitigations/conflicts 静默为空(见 _decode)。

阈值、正则、冲突检测全部留在 revidence.ps1;这里只搬它已经打印 / 已经写进信封的结论。
triage 的 conflicts / mitigations 摘自它自己的 "=== 摘要 ===" 块,不重算(见 _parse_summary)。

退出码语义(不许抹平):

    revidence gate / diff : 0 → pass   1 → fail   2 → unknown
        · 1 是"结论 fail",这是**成功的工具调用**,不是 MCP 错误
        · exit 1/2 且没有写出证据 → 才是 CLI 自己炸了(ok:false, stage:"parse")
    ida-batch             : 0 成功 / 2 用法错 / 3 输入不存在 / 4 IDA 失败或没找到目标
    进程起不来、超时      : 唯一的真错误 → ok:false, stage:"spawn" | "timeout"

verdict 优先级:证据信封自带的 verdict(可含 partial,是 CLI 的细分判定)> 退出码映射。
两者都留在返回里(data.exit_verdict),不丢信息。

stdout 洁净:本文件不 print 到 stdout,日志一律 sys.stderr;子进程 stdin 断成 DEVNULL
(否则 pwsh 会读走 MCP 的 JSON-RPC 字节)。
"""

import asyncio
import json
import locale
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

# mcp 的导入放在 _import_mcp() 里(带一次重试),见下方。

# ── 位置与外部依赖 ───────────────────────────────────────────────────────────

HERE = Path(__file__).resolve().parent          # …\Default Project\ops
ROOT = HERE.parent                              # …\Default Project
EVIDENCE = HERE / "evidence"
REVIDENCE = HERE / "revidence.ps1"
IDA_BATCH = HERE / "ida-batch.py"

PWSH = shutil.which("pwsh")


def _pick_python() -> str:
    """ida-batch 的解释器:RE_MCP_PYTHON > D:\\python.exe > 当前解释器。"""
    cand = os.environ.get("RE_MCP_PYTHON")
    if cand and Path(cand).is_file():
        return cand
    if Path(r"D:\python.exe").is_file():
        return r"D:\python.exe"
    return sys.executable


PYTHON = _pick_python()

TIMEOUTS = {"triage": 180, "flutter": 180, "gate": 300, "diff": 120, "ida": 180}
PREVIEW_CAP = 8000      # pseudocode / stdout_preview 的截断线
LIST_CAP = 500          # functions / xrefs 的单次返回上限(截断必须自曝)
IDA_AUTHORITY = "shipped-artifact"


def _log(msg: str) -> None:
    print(f"[re-mcp] {msg}", file=sys.stderr, flush=True)


def _import_mcp():
    """导入 mcp(v1 低层 Server + 装饰器)。

    实测出现过一次 pydantic 模型树导入失败(1/24,之后 20 次全过、未复现)。
    启动期还没有任何状态,清掉半初始化的 mcp/pydantic 模块重试一次是安全的;
    仍失败就 SystemExit + stderr 说明,让宿主拿到明确的启动错误而不是静默缺席。
    """
    last = None
    for attempt in (1, 2):
        try:
            import mcp.types as _types
            from mcp.server import Server as _server_cls
            from mcp.server.stdio import stdio_server as _stdio
            return _types, _server_cls, _stdio
        except Exception as exc:
            last = exc
            _log(f"mcp 导入失败(第 {attempt} 次):{type(exc).__name__}: {exc}")
            stale = [m for m in list(sys.modules)
                     if m == "mcp" or m.startswith(("mcp.", "pydantic"))]
            for name in stale:
                sys.modules.pop(name, None)
    raise SystemExit(f"mcp 无法导入:{type(last).__name__}: {last}")


types, Server, stdio_server = _import_mcp()


class ToolError(Exception):
    """带 stage 的工具失败;stage 只允许 spawn / parse / timeout。"""

    def __init__(self, stage: str, message: str):
        super().__init__(message)
        self.stage = stage
        self.message = message


# ── 子进程 ──────────────────────────────────────────────────────────────────

_OEM_ENC = None


def _oem_encoding() -> str:
    """系统 OEM 代码页(无控制台时 pwsh 用的就是它)。"""
    global _OEM_ENC
    if _OEM_ENC is None:
        try:
            import ctypes

            _OEM_ENC = f"cp{ctypes.windll.kernel32.GetOEMCP()}"
        except Exception:
            _OEM_ENC = locale.getencoding() or "utf-8"
    return _OEM_ENC


def _decode(raw: bytes) -> str:
    """先按 UTF-8 解,失败再退回系统 OEM 代码页。

    实测(2026-11-03):同一份 revidence.ps1,triage 在**有**控制台时 pwsh 输出 UTF-8;
    被 GUI 宿主以 CREATE_NO_WINDOW 起时(DSH / Claude Desktop 的常态)转成 OEM 代码页
    (本机 cp936)。只按 UTF-8 解会得到 U+FFFD,'=== 摘要 ===' 与 '冲突' 全部匹配不上 ——
    mitigations/conflicts 静默变空,而 gate 的 conflict 断言变成 SILENT。
    """
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode(_oem_encoding(), errors="replace")


def _child_env(pass_python_utf8: bool = True) -> dict:
    """子进程环境。

    历史(2026-11-03,已修复,保留作背景):PYTHONUTF8 / PYTHONIOENCODING 会漏进
    revidence.ps1 内部起的 re-audit.exe(Python),让它把加固项表格从 ASCII 的
    '|' 改成 Unicode 制表符 '┌─┬─┐';当时 revidence.ps1 的正则只认 '|',于是
    mitigations 静默为空、gate 的 conflict 断言从 CONFLICT-REPORTED 变成 SILENT。

    ⚠ 当前状态:根因已在 revidence.ps1 修掉 —— 表格正则改成 `[|│]` 两种都吃,
    强制 UTF-8 与宿主代码页两条路径的摘要块逐字相同(composite-verbs 两边都 6/6)。
    因此这里的 pass_python_utf8 开关**不再是正确性依赖**,只是防御性默认:
    直接起 python(ida-batch)时给 UTF-8,走 pwsh(revidence)时清掉,避免让
    子工具的呈现样式随环境漂移。
    真要把这个开关去掉也能通过回归;但别把"必须清掉"当硬约束写回注释里。
    """
    env = os.environ.copy()
    if pass_python_utf8:
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
    else:
        env.pop("PYTHONUTF8", None)
        env.pop("PYTHONIOENCODING", None)
    return env


def _run(argv: list, timeout_s: int, pass_python_utf8: bool = True) -> dict:
    """列表参数 · 不走 shell · stdin 断开 · 两路输出全捕获。

    stdin=DEVNULL 是硬要求:MCP 的 stdin 是 JSON-RPC 管路,子进程继承会读走协议字节。
    """
    if not argv or not argv[0]:
        raise ToolError("spawn", "找不到解释器 / pwsh,无法起子进程")
    _log("spawn: " + " ".join(str(a) for a in argv))
    try:
        proc = subprocess.run(
            [str(a) for a in argv],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout_s,
            env=_child_env(pass_python_utf8),
            cwd=str(ROOT),
        )
    except subprocess.TimeoutExpired:
        raise ToolError("timeout", f"子进程超时 {timeout_s}s:{Path(str(argv[-1])).name}")
    except (FileNotFoundError, PermissionError, OSError) as exc:
        raise ToolError("spawn", f"无法启动子进程:{exc}")
    stdout, stderr = _decode(proc.stdout or b""), _decode(proc.stderr or b"")
    _log(f"exit={proc.returncode} out={len(stdout)}B err={len(stderr)}B")
    return {"exit_code": proc.returncode, "stdout": stdout, "stderr": stderr}


def _tail(text: str, limit: int = 400) -> str:
    text = (text or "").strip()
    return text[-limit:] if len(text) > limit else text


# ── 证据回读(按 mtime,不拼名字) ────────────────────────────────────────────

def _snapshot(pattern: str) -> set:
    if not EVIDENCE.is_dir():
        return set()
    return {p.name for p in EVIDENCE.glob(pattern) if p.is_file()}


def _newest(pattern: str, before: set, since: float, prefix: str = ""):
    """本次调用新写的文件里取 mtime 最大者;没有新的就退回 mtime >= since 的。"""
    if not EVIDENCE.is_dir():
        return None
    files = [p for p in EVIDENCE.glob(pattern) if p.is_file()]
    fresh = [p for p in files if p.name not in before]
    if prefix and fresh:
        matched = [p for p in fresh if p.name.startswith(prefix)]
        if matched:
            fresh = matched
    pool = fresh or [p for p in files if p.stat().st_mtime >= since - 2]
    if not pool:
        return None
    return max(pool, key=lambda p: (p.stat().st_mtime, p.name))


def _read_json(path: Path) -> dict:
    try:
        obj = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (OSError, ValueError) as exc:
        raise ToolError("parse", f"读不回证据 {path.name}:{exc}")
    if not isinstance(obj, dict):
        raise ToolError("parse", f"证据 {path.name} 不是 JSON 对象")
    return obj


def _peek_evidence_id(path: str):
    try:
        obj = json.loads(Path(path).read_text(encoding="utf-8-sig", errors="replace"))
        return obj.get("evidence_id") if isinstance(obj, dict) else None
    except (OSError, ValueError):
        return None


# ── 返回信封 ────────────────────────────────────────────────────────────────

def _ok(tool, *, verdict=None, evidence_id=None, evidence_path=None,
        authority=IDA_AUTHORITY, limitations=None, data=None) -> dict:
    return {
        "ok": True,
        "tool": tool,
        "verdict": verdict,
        "evidence_id": evidence_id,
        "evidence_path": None if evidence_path is None else str(evidence_path),
        "authority": authority,
        "limitations": [x for x in (limitations or []) if x],
        "data": data or {},
    }


def _fail(tool, stage, message) -> dict:
    return {"ok": False, "tool": tool, "error": str(message), "stage": stage}


_EXIT_VERDICT = {0: "pass", 1: "fail", 2: "unknown"}


def _exit_verdict(code) -> str:
    return _EXIT_VERDICT.get(code, "unknown")


def _verdict_of(env: dict, code) -> str:
    """信封 verdict 优先(能区分 partial),缺省退回退出码映射。"""
    v = env.get("verdict") if isinstance(env, dict) else None
    return v if v in ("pass", "fail", "partial", "unknown") else _exit_verdict(code)


def _cap(text, limit: int = PREVIEW_CAP):
    """超限截断并自曝 —— capped 不许静默。"""
    if not isinstance(text, str) or len(text) <= limit:
        return text, False
    return text[:limit] + f"\n…[capped {limit} of {len(text)} chars]", True


def _req_path(args: dict, key: str) -> str:
    raw = args.get(key)
    if not isinstance(raw, str) or not raw.strip():
        raise ToolError("parse", f"缺少必填参数 {key}")
    path = os.path.abspath(os.path.expanduser(raw.strip().strip('"')))
    if not os.path.isfile(path):
        raise ToolError("spawn", f"路径不存在或不是文件:{path}")
    return path


def _flag(args: dict, key: str) -> bool:
    v = args.get(key, False)
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "on")
    return bool(v)


def _step_view(step: dict) -> dict:
    out = dict(step)
    preview, capped = _cap(step.get("stdout_preview"))
    out["stdout_preview"] = preview
    if capped:
        out["truncated"] = True
    return out


# ── revidence.ps1 的摘要块解析(只搬,不重算) ─────────────────────────────────

def _parse_summary(stdout: str):
    """从 revidence.ps1 自己打印的 "=== 摘要 ===" 块里取 facts / mitigations / conflicts。

    阈值、正则、冲突判定都在 revidence.ps1 里;这里只做缩进/冒号的排版拆解。
    解析不到就返回空,并在 limitations 里自曝 —— 不假装"没有冲突"。
    """
    facts, mitigations, conflicts = {}, {}, []
    in_summary = in_mit = False
    for raw in (stdout or "").splitlines():
        text = raw.strip()
        if text.startswith("===") and "摘要" in text:
            in_summary = True
            continue
        if not in_summary:
            continue
        if "冲突" in text:
            # 行首的 ⚠ 在 OEM 代码页里会退化成 '?',所以用正则只锚 "冲突 <fact>:"
            m = re.search(r"冲突\s*([A-Za-z0-9_.\-]+)\s*[:：]\s*(.*)$", text)
            if m:
                conflicts.append({"fact": m.group(1), "detail": m.group(2).strip()})
            else:
                conflicts.append({"fact": None, "detail": text})
            continue
        if text.endswith("mitigations:"):
            in_mit = True
            continue
        if not text:
            in_mit = False
            continue
        parts = text.split()
        if in_mit and len(parts) >= 2:
            mitigations[" ".join(parts[:-1])] = parts[-1]
            continue
        if len(parts) == 2:
            facts[parts[0]] = parts[1]
    return facts, mitigations, conflicts


# ── re_triage ───────────────────────────────────────────────────────────────

def _tool_triage(args: dict) -> dict:
    started = time.time()
    target = _req_path(args, "path")
    with_capa = _flag(args, "with_capa")

    argv = [PWSH, "-NoProfile", "-File", str(REVIDENCE), "triage", target]
    if with_capa:
        argv.append("-WithCapa")

    before, since = _snapshot("triage-*.json"), time.time()
    run = _run(argv, TIMEOUTS["triage"], pass_python_utf8=False)
    ev_path = _newest("triage-*.json", before, since)
    if ev_path is None:
        raise ToolError("parse", f"triage 没写出证据(exit={run['exit_code']}):{_tail(run['stderr'])}")

    env = _read_json(ev_path)
    steps = [_step_view(s) for s in (env.get("steps") or []) if isinstance(s, dict)]
    facts, mitigations, conflicts = _parse_summary(run["stdout"])

    limitations = list(env.get("limitations") or [])
    limitations.append("conflicts/mitigations 摘自 revidence.ps1 自己的摘要块;本文件不重算阈值或冲突检测")
    if not (facts or mitigations or conflicts):
        limitations.append("未能从 CLI 摘要块解析出 facts/mitigations/conflicts(摘要格式可能变了,原始 stdout 可复跑 CLI 核对)")

    data = {
        "subject": env.get("subject"),
        "operation": env.get("operation"),
        "confidence": env.get("confidence"),
        "caps": env.get("caps"),
        "steps": steps,
        "facts": facts,
        "mitigations": mitigations,
        "conflicts": conflicts,
        "with_capa": with_capa,
        "exit_code": run["exit_code"],
        "exit_verdict": _exit_verdict(run["exit_code"]),
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    return _ok("re_triage", verdict=_verdict_of(env, run["exit_code"]),
               evidence_id=env.get("evidence_id"), evidence_path=ev_path,
               authority=env.get("authority") or IDA_AUTHORITY,
               limitations=limitations, data=data)


# ── re_flutter ──────────────────────────────────────────────────────────────

def _flutter_abi_rows(payload: dict) -> list:
    rows = []
    for abi, libs in (payload.get("abis") or {}).items():
        app = (libs or {}).get("libapp.so") if isinstance(libs, dict) else None
        app = app or {}
        rows.append({
            "abi": abi,
            "hash": app.get("snapshot_hash"),
            "kind": app.get("snapshot_kind"),
            "bytes": app.get("bytes"),
            "features": app.get("features"),
        })
    return rows[:LIST_CAP]


def _tool_flutter(args: dict) -> dict:
    started = time.time()
    apk = _req_path(args, "apk")

    argv = [PWSH, "-NoProfile", "-File", str(REVIDENCE), "flutter", apk]
    before, since = _snapshot("flutter-*.json"), time.time()
    run = _run(argv, TIMEOUTS["flutter"], pass_python_utf8=False)
    ev_path = _newest("flutter-*.json", before, since)
    if ev_path is None:
        raise ToolError("parse", f"flutter 没写出证据(exit={run['exit_code']}):{_tail(run['stderr'])}")

    env = _read_json(ev_path)
    steps = [_step_view(s) for s in (env.get("steps") or []) if isinstance(s, dict)]
    doctor = next((s for s in steps if s.get("tool") == "aotopsy-doctor"), None)
    fingerprint = next((s for s in steps if s.get("tool") == "flutter-id"), None)

    fp, limitations = {}, list(env.get("limitations") or [])
    out_file = (fingerprint or {}).get("stdout_file")
    if out_file and os.path.isfile(str(out_file)):
        try:
            fp = json.loads(Path(str(out_file)).read_text(encoding="utf-8-sig", errors="replace"))
        except (OSError, ValueError) as exc:
            limitations.append(f"flutter-id 产物解析失败:{exc}")
    else:
        limitations.append("找不到 flutter-id 的 stdout 产物,abis 无法回读")

    abis = _flutter_abi_rows(fp if isinstance(fp, dict) else {})
    if doctor is None:
        limitations.append("没有 aotopsy doctor 步骤(通常意味着未提取到 arm64-v8a/libapp.so),doctor_ok 记 false")

    data = {
        "subject": env.get("subject"),
        "abis": abis,
        "doctor_ok": bool(doctor and doctor.get("exit_code") == 0),
        "flutter_detected": (fp or {}).get("flutter_detected"),
        "tolerant_zip": (fp or {}).get("tolerant_zip"),
        "steps": steps,
        "caps": env.get("caps"),
        "exit_code": run["exit_code"],
        "exit_verdict": _exit_verdict(run["exit_code"]),
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    return _ok("re_flutter", verdict=_verdict_of(env, run["exit_code"]),
               evidence_id=env.get("evidence_id"), evidence_path=ev_path,
               authority=env.get("authority") or IDA_AUTHORITY,
               limitations=limitations, data=data)


# ── re_evidence_gate ────────────────────────────────────────────────────────

def _case_base(case_path: str) -> str:
    """gate 的信封名 = case.name 或文件名主干(与 revidence.ps1 同源,只用于缩小 mtime 搜索面)。"""
    try:
        obj = json.loads(Path(case_path).read_text(encoding="utf-8-sig", errors="replace"))
        name = obj.get("name") if isinstance(obj, dict) else None
    except (OSError, ValueError):
        name = None
    return str(name or Path(case_path).stem)


def _assertion_view(a: dict) -> dict:
    return {
        "claim": a.get("claim"),
        "expect": a.get("expect"),
        "observed": a.get("observed"),
        "mode": a.get("mode"),
        "exit_code": a.get("exit_code"),
        "stderr": a.get("stderr"),
    }


def _tool_gate(args: dict) -> dict:
    started = time.time()
    case = _req_path(args, "case")

    argv = [PWSH, "-NoProfile", "-File", str(REVIDENCE), "gate", case]
    before, since = _snapshot("*.json"), time.time()
    run = _run(argv, TIMEOUTS["gate"], pass_python_utf8=False)
    ev_path = _newest("*.json", before, since, prefix=_case_base(case) + "-")
    if ev_path is None:
        # exit 1/2 而没写出证据 = CLI 自己炸了,不是"结论 fail"
        raise ToolError("parse", f"gate 没写出证据(exit={run['exit_code']}):{_tail(run['stderr'])}")

    env = _read_json(ev_path)
    assertions = [a for a in (env.get("assertions") or []) if isinstance(a, dict)]
    passed = [a for a in assertions if a.get("verdict") == "pass"]
    failed = [a for a in assertions if a.get("verdict") == "fail"]
    unknown = [a for a in assertions if a.get("verdict") == "unknown"]

    limitations = list(env.get("limitations") or [])
    if unknown:
        limitations.append("含 unknown 断言:该项没有被观测到,不能反推为否")

    data = {
        "subject": env.get("subject"),
        "provider": env.get("provider"),
        "operation": env.get("operation"),
        "assertions_total": len(assertions),
        "passed": len(passed),
        "failed": [_assertion_view(a) for a in failed],
        "unknown": [_assertion_view(a) for a in unknown],
        "caps": env.get("caps"),
        "exit_code": run["exit_code"],
        "exit_verdict": _exit_verdict(run["exit_code"]),
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    return _ok("re_evidence_gate", verdict=_verdict_of(env, run["exit_code"]),
               evidence_id=env.get("evidence_id"), evidence_path=ev_path,
               authority=env.get("authority") or IDA_AUTHORITY,
               limitations=limitations, data=data)


# ── re_evidence_diff ────────────────────────────────────────────────────────

def _parse_diff_md(text: str) -> list:
    """diff 动词只写 .md(没有 JSON 信封),表格是唯一结构化来源。"""
    rows = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not (line.startswith("|") and line.endswith("|")):
            continue
        cells = [c.strip() for c in line[1:-1].split("|")]
        if len(cells) < 5 or not (cells[1].startswith("**") and cells[1].endswith("**")):
            continue
        rows.append({
            "claim": cells[0],
            "kind": cells[1].strip("*").strip(),
            "a": cells[2],
            "b": cells[3],
            "note": "|".join(cells[4:]).strip(),
        })
    return rows


def _tool_diff(args: dict) -> dict:
    started = time.time()
    a = _req_path(args, "a")
    b = _req_path(args, "b")

    argv = [PWSH, "-NoProfile", "-File", str(REVIDENCE), "diff", a, "-Other", b]
    before, since = _snapshot("diff-*.md"), time.time()
    run = _run(argv, TIMEOUTS["diff"], pass_python_utf8=False)

    reported = re.search(r"regressions:\s*(\d+)", run["stdout"])
    compared = re.search(r"(\d+)\s*条可比对内容", run["stdout"])
    data = {
        "a": {"path": a, "evidence_id": _peek_evidence_id(a)},
        "b": {"path": b, "evidence_id": _peek_evidence_id(b)},
        "regressions": [],
        "changed": [],
        "compared": int(compared.group(1)) if compared else None,
        "regressions_reported": int(reported.group(1)) if reported else None,
        "exit_code": run["exit_code"],
        "exit_verdict": _exit_verdict(run["exit_code"]),
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    limitations = ["diff 只写 .md、不产 evidence_id;这里回传被比对两条记录的 evidence_id",
                   "compared 取自 CLI 打印的『N 条可比对内容』"]

    if run["exit_code"] == 2:
        data["compared"] = 0
        limitations.append("exit 2:两份记录没有可比对内容 —— 这是 unknown(工具没比到任何东西),不是'无变化'")
        return _ok("re_evidence_diff", verdict="unknown", evidence_id=None,
                   evidence_path=None, authority=IDA_AUTHORITY,
                   limitations=limitations, data=data)

    md_path = _newest("diff-*.md", before, since)
    if md_path is None:
        raise ToolError("parse", f"diff 没写出报告(exit={run['exit_code']}):{_tail(run['stderr'])}")

    rows = _parse_diff_md(md_path.read_text(encoding="utf-8-sig", errors="replace"))
    regressions = [r for r in rows if r["kind"].upper() == "REGRESSION"]
    data["regressions"] = regressions
    data["changed"] = [r for r in rows if r["kind"].upper() != "REGRESSION"]
    if regressions and run["exit_code"] != 1:
        limitations.append("报告里有 REGRESSION 但退出码不是 1 —— 以退出码为准,建议复核")

    return _ok("re_evidence_diff", verdict=_exit_verdict(run["exit_code"]),
               evidence_id=None, evidence_path=md_path, authority=IDA_AUTHORITY,
               limitations=limitations, data=data)


# ── re_ida ──────────────────────────────────────────────────────────────────

def _tool_ida(args: dict) -> dict:
    started = time.time()
    binary = _req_path(args, "binary")
    mode = str(args.get("mode") or "funcs").strip()
    if mode not in ("funcs", "decompile", "xrefs"):
        raise ToolError("parse", f"mode 只能是 funcs / decompile / xrefs,收到 {mode!r}")
    target = str(args.get("target") or "").strip()
    if mode != "funcs" and not target:
        raise ToolError("parse", f"{mode} 需要 target(函数名或 0x 地址)")

    argv = [PYTHON, "-X", "utf8", str(IDA_BATCH), mode, binary]
    if mode != "funcs":
        argv.append(target)
    run = _run(argv, TIMEOUTS["ida"])

    text = (run["stdout"] or "").strip()
    if not text:
        raise ToolError("parse", f"ida-batch 没有输出 JSON(exit={run['exit_code']}):{_tail(run['stderr'])}")
    try:
        payload = json.loads(text)
    except ValueError:
        raise ToolError("parse", f"ida-batch 输出不是 JSON(exit={run['exit_code']}):{_tail(text)}")
    if not isinstance(payload, dict):
        raise ToolError("parse", "ida-batch 返回的不是 JSON 对象")

    err = payload.get("error")
    if run["exit_code"] != 0 or err:
        raise ToolError("parse", f"IDA 未能回答(mode={mode}, target={target or '-'}):"
                                 f"{err or _tail(run['stderr'])}")

    limitations = ["每次调用都新开 headless IDA(约 3-7s),无缓存;一个调用里别串多个函数",
                   "xrefs 是静态交叉引用,间接/虚调用可能不进表"]
    data = {
        "mode": mode,
        "binary": binary,
        "target": target or None,
        "ea": payload.get("ea"),
        "name": payload.get("name"),
        "host": payload.get("_host"),
        "hexrays": payload.get("hexrays"),
        "exit_code": run["exit_code"],
        "elapsed_ms": int((time.time() - started) * 1000),
    }
    if mode == "funcs":
        funcs = payload.get("functions") or []
        data["count"] = payload.get("count")
        data["returned"] = len(funcs[:LIST_CAP])
        data["functions"] = funcs[:LIST_CAP]
        if len(funcs) > LIST_CAP:
            data["truncated"] = True
            limitations.append(f"functions 只回传前 {LIST_CAP} 条(共 {len(funcs)} 条)")
    elif mode == "decompile":
        code, capped = _cap(payload.get("pseudocode") or "")
        data["pseudocode"] = code
        data["lines"] = payload.get("lines")
        data["chars"] = len(payload.get("pseudocode") or "")
        if capped:
            data["truncated"] = True
            limitations.append(f"pseudocode 超过 {PREVIEW_CAP} 字符已截断(原文 {data['chars']} 字符)")
    else:
        rows = payload.get("xrefs") or []
        data["count"] = payload.get("count")
        data["returned"] = len(rows[:LIST_CAP])
        data["xrefs"] = rows[:LIST_CAP]
        if len(rows) > LIST_CAP:
            data["truncated"] = True
            limitations.append(f"xrefs 只回传前 {LIST_CAP} 条(共 {len(rows)} 条)")

    return _ok("re_ida", verdict="pass", evidence_id=None, evidence_path=None,
               authority=IDA_AUTHORITY, limitations=limitations, data=data)


# ── MCP 工具面(5 个,名字与参数固定) ────────────────────────────────────────

TOOL_SPECS = [
    types.Tool(
        name="re_triage",
        description=(
            "对单个二进制做静态分诊:reaudit 加固项/密钥初筛 + rabin2 文件头,结果落成 ops/evidence "
            "证据信封。返回 verdict、evidence_id、steps[](含 stdout_sha256)、conflicts[](两个工具结论"
            "相反时明说,不替谁圆场)、mitigations。结论强度是分诊级,不是漏洞确认;capa 默认不开。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "path": {"type": "string",
                         "description": "目标文件绝对路径;不存在 → ok:false / stage=spawn"},
                "with_capa": {"type": "boolean", "default": False,
                              "description": "true 时追加 capa 规则扫描(首跑约 27s,之后走缓存)"},
            },
            "required": ["path"],
        },
    ),
    types.Tool(
        name="re_flutter",
        description=(
            "Flutter APK 指纹 + aotopsy doctor 一次做完:按 ABI 返回 libapp.so 的 snapshot hash / kind / "
            "bytes / features,以及能否静态解析(doctor_ok)。只验快照头部,不还原 Dart 符号——那一步"
            "要用 aotopsy meta 再确认。"
        ),
        inputSchema={
            "type": "object",
            "properties": {"apk": {"type": "string", "description": "APK 绝对路径"}},
            "required": ["apk"],
        },
    ),
    types.Tool(
        name="re_evidence_gate",
        description=(
            "跑一套断言 case(JSON,内含 assertions)并把每条判定的实测值写进证据台账。返回 verdict、"
            "passed 计数、failed[](claim/expect/observed)、unknown[]。退出码语义保留:exit 1 = 结论 "
            "fail,这是成功的工具调用,不是工具坏了;exit 2 = 没比到任何东西 → unknown。"
        ),
        inputSchema={
            "type": "object",
            "properties": {"case": {"type": "string", "description": "case JSON 绝对路径"}},
            "required": ["case"],
        },
    ),
    types.Tool(
        name="re_evidence_diff",
        description=(
            "比对两份 evidence 记录,回答'这次改动有没有把某条结论打破':added / removed / flip / "
            "drift / REGRESSION。compared 取 CLI 自己打印的可比对条数。exit 2 表示两条记录都没有可比对"
            "内容,那是 unknown,不是'无变化'。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "a": {"type": "string", "description": "基准 evidence JSON 路径"},
                "b": {"type": "string", "description": "对比 evidence JSON 路径"},
            },
            "required": ["a", "b"],
        },
    ),
    types.Tool(
        name="re_ida",
        description=(
            "用 headless IDA 分析二进制(每次调用新开一个 IDA,约 3-7s,无缓存,一个调用里别串十个"
            "函数):funcs 列全部函数、decompile 出 Hex-Rays 伪 C、xrefs 查全部入边。产出属 "
            "shipped-artifact(工具产物),不是原始文件字节;pseudocode 超 8000 字符会截断并标 truncated。"
            "注意 xrefs 同时含 code 与 data 两类入边(结果里 xrefs[].is_code 可区分),"
            "所以 count 可能大于 radare2 `axt` 的数字 —— 后者只算 CALL。别把两个数当矛盾,"
            "它们对'入边'的定义不同。"
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "binary": {"type": "string", "description": "目标二进制绝对路径"},
                "mode": {"type": "string", "enum": ["funcs", "decompile", "xrefs"],
                         "description": "funcs=列函数 / decompile=反编译 / xrefs=查入边"},
                "target": {"type": "string", "default": "",
                           "description": "函数名或 0x 地址;decompile 与 xrefs 必填,funcs 忽略"},
            },
            "required": ["binary", "mode"],
        },
    ),
]

HANDLERS = {
    "re_triage": _tool_triage,
    "re_flutter": _tool_flutter,
    "re_evidence_gate": _tool_gate,
    "re_evidence_diff": _tool_diff,
    "re_ida": _tool_ida,
}

app = Server("retools", version="0.1.0",
             instructions="逆向工具链外壳:证据台账在 ops/revidence.ps1,IDA 批处理在 ops/ida-batch.py。")


@app.list_tools()
async def _list_tools():
    return TOOL_SPECS


@app.call_tool(validate_input=False)
async def _call_tool(name: str, arguments):
    args = arguments if isinstance(arguments, dict) else {}
    handler = HANDLERS.get(name)
    if handler is None:
        payload = _fail(name, "parse", f"未知工具 {name!r};可用:{', '.join(HANDLERS)}")
    else:
        try:
            payload = await asyncio.to_thread(handler, args)
        except ToolError as exc:
            payload = _fail(name, exc.stage, exc.message)
        except Exception as exc:                     # 兜底:绝不让异常穿透成协议错误
            payload = _fail(name, "parse", f"未预期异常:{type(exc).__name__}: {exc}")
    _log(f"{name}: ok={payload.get('ok')} verdict={payload.get('verdict')} {payload.get('stage', '')}".strip())
    return [types.TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))]


async def _serve() -> None:
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


def main() -> int:
    _log(f"root={ROOT} pwsh={PWSH} python={PYTHON}")
    if not PWSH:
        _log("警告:找不到 pwsh —— revidence 类工具会以 stage=spawn 失败")
    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
