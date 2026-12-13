#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tmp/mut/run_mutants_gh_mcp.py —— `ops/gh-mcp.py` 外壳的变异体自检。

## 为什么必须做这一步

`tmp/gate_gh_mcp.py` 现在 PASS 34 / FAIL 0。**这本身不证明它有用**——一个永远
返回 PASS 的 gate 长得和这个一模一样（AGENTS.md §0.4 第 1 条：没造出对照之前，
「工具说不是 X」和「工具坏了」在证据上完全等价）。

所以每个变异体**故意破坏外壳的一条判据**，然后看 gate 是否变红：

    变异体被杀   = gate 真的在检查那一条
    变异体存活   = 要么判据是假的，要么那段是死代码

存活时**先查是不是死代码**，别急着补断言（2026-12-11 那次就是：删掉
`unredirected_hdrs.pop(...)` 后零 FAIL，查明是 stdlib 从不复制那个 dict，
于是那两行本来就是死的 —— 正确处置是删代码，不是补断言）。

## 跑法

    D:/python.exe tmp/mut/run_mutants_gh_mcp.py

脚本会：备份 → 逐个打变异 → 跑 gate → **无论成败都还原** → 汇总。
还原用 `tmp/mut/gh_mcp_lib_orig.py`（首次运行时自动创建）。
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

# 非 ASCII 输出必须有显式编码（AGENTS.md §5）。
#
# 2026-12-14 实测：本脚本原来只靠 UTF-8 默认值，在中国区 Windows 上 stdout 是
# GBK，而 `run_gate()` 用 `.decode("utf-8", "replace")` 解 gate 输出 —— 只要 gate
# 的某条 FAIL 行里有一个坏字节，`\ufffd` 就会跟着品牌进 print，直接
# `UnicodeEncodeError: 'gbk' codec can't encode character '\ufffd'`，脚本在
# **打印 KILLED 汇总之前**死掉。于是 AGENTS.md 里那句「KILLED 7 / SURVIVED 0」
# 变成一段无法复现的声明：它其实一次都没能打出结论。
#
# 两处都要修，缺一不可：
#   * 子进程 `PYTHONIOENCODING=utf-8`（与 tmp/run_all_gates.py:293 同一做法）
#   * 本进程 `sys.stdout.reconfigure(encoding="utf-8")`
os.environ.setdefault("PYTHONIOENCODING", "utf-8")
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = Path(__file__).resolve().parent.parent.parent
TARGET = ROOT / "ops" / "gh-mcp.py"
BACKUP = ROOT / "tmp" / "mut" / "gh_mcp_lib_orig.py"
GATE = ROOT / "tmp" / "gate_gh_mcp.py"
PY = sys.executable or "python"

# (名字, 原文, 替换, 应该杀掉哪条判据)
MUTANTS = [
    (
        "exit1-becomes-error",
        '        "ok": True,\n        "tool": tool,\n        "verdict": res.get("verdict"),',
        '        "ok": (res.get("exit") == 0),\n        "tool": tool,\n        "verdict": res.get("verdict"),',
        "B: exit=1 会被判成工具坏（ok 变 False）",
    ),
    (
        "drop-stop-reason",
        '        "stop_reason": payload.get("stop_reason"),',
        '        "stop_reason": None,',
        "B: stop_reason 被折叠掉，收没收全看不出来",
    ),
    (
        "bool-branch-removed",
        '        if isinstance(val, bool):\n            if val:\n                argv.append(flag)\n        else:\n            argv.extend([flag, str(val)])',
        '        argv.extend([flag, str(val)])',
        "A: 布尔 True 会被发成 '--flag True' 而不是裸 flag",
    ),
    (
        "no-rows-truncation-report",
        '        out["rows_truncated"] = True',
        '        pass',
        "D: 截断不自曝，用户以为拿到了全部",
    ),
    (
        "rows-cap-ignored",
        "        capped = rows[:rows_cap]",
        "        capped = rows",
        "D: rows_cap 失效，一次回几千行撑爆上下文",
    ),
    (
        "usage-exit-becomes-crash",
        "        if code != 0:\n            return {",
        "        if False:\n            return {",
        "C: 空 stdout + exit 3 会被抛成 ShellError（拒绝执行被说成解析失败）",
    ),
    (
        "drop-stderr",
        "    err = (res.get(\"stderr\") or \"\").strip()\n    if err and not res.get(\"no_stdout\"):\n        capped_err, trunc, _ = _cap(err)\n        out[\"stderr\"] = capped_err",
        "    err = (res.get(\"stderr\") or \"\").strip()\n    if False:\n        capped_err, trunc, _ = _cap(err)\n        out[\"stderr\"] = capped_err",
        "C: 正常路径的 stderr 被丢掉（诊断信息静默消失）",
    ),
]


def run_gate() -> tuple:
    """跑 gate，返回 (exit_code, stdout)。"""
    proc = subprocess.run(
        [PY, str(GATE)],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=300,
        env=dict(os.environ, PYTHONIOENCODING="utf-8"),
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def main() -> int:
    if not TARGET.is_file():
        print("找不到 %s" % TARGET)
        return 2
    if not BACKUP.is_file():
        shutil.copy2(TARGET, BACKUP)
        print("已备份基线 → %s (%d bytes)" % (BACKUP.name, BACKUP.stat().st_size))

    baseline_src = BACKUP.read_text(encoding="utf-8")

    # 先确认基线是绿的 —— 否则后面的「杀掉」毫无意义
    code, out = run_gate()
    line = [l for l in out.splitlines() if l.startswith("PASS ")]
    print("\n[基线] exit=%d  %s" % (code, line[0] if line else "(无汇总行)"))
    if code != 0:
        print("基线不是绿的，变异测试没有意义。先把 gate 修绿。")
        TARGET.write_text(baseline_src, encoding="utf-8")
        return 2
    print("基线 PASS，开始变异\n")

    killed = survived = 0
    results = []
    try:
        for name, old, new, why in MUTANTS:
            if old not in baseline_src:
                results.append((name, "SKIP", "原文片段没找到（代码已变）"))
                print("  SKIP  %-28s %s" % (name, "原文片段没找到"))
                continue
            mutated = baseline_src.replace(old, new, 1)
            TARGET.write_text(mutated, encoding="utf-8")
            try:
                code, out = run_gate()
            except subprocess.TimeoutExpired:
                code, out = 124, "TIMEOUT"
            finally:
                TARGET.write_text(baseline_src, encoding="utf-8")

            if code != 0:
                killed += 1
                # 抓出是哪几条 FAIL
                fails = [l.strip() for l in out.splitlines()
                         if l.strip().startswith("FAIL")]
                detail = fails[0][:70] if fails else "gate 变红"
                results.append((name, "KILLED", detail))
                print("  KILLED  %-26s ← %s" % (name, detail))
            else:
                survived += 1
                results.append((name, "SURVIVED", why))
                print("  SURVIVED %-25s ← %s" % (name, why))

    finally:
        # 无论发生什么都要还原
        TARGET.write_text(baseline_src, encoding="utf-8")

    # 还原后再跑一次，证明基线恢复
    code, out = run_gate()
    line = [l for l in out.splitlines() if l.startswith("PASS ")]
    print("\n[还原后] exit=%d  %s" % (code, line[0] if line else "(无汇总行)"))

    print("\n" + "=" * 62)
    print("KILLED %d   SURVIVED %d   SKIP %d" % (
        killed, survived, len(MUTANTS) - killed - survived))
    if survived:
        print("\n存活的变异体必须逐个查明：")
        for n, s, w in results:
            if s == "SURVIVED":
                print("  · %-26s %s" % (n, w))
        print("\n先查是不是死代码，别急着补断言（见文件头）。")
    if code != 0:
        print("\n警告：还原后 gate 仍非绿 —— 目标文件可能没恢复干净")
        return 2
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
