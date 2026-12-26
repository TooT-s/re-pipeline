#!/usr/bin/env python
"""gate_ocr 的 I/O 层判据 —— parse_manifest() 与 main() 的上游失败处理。

为什么单独一个探针：`probe_gate_ocr.py` 只驱动 `decide()`（纯函数，好打桩）。
但 2026-12-23 `ocr scan` 自审 `gate_ocr.py` 时报出的两条 high/bug 都**不在**
`decide()` 里：

  1. `gate_ocr.py:156` — `json.loads(text[i:])` 遇到**尾随**非 JSON 文本会抛
     `Extra data`，把合法载荷判成「找不到 JSON」→ exit 2。
     实测 `ocr scan` 的 stdout 正是这个形状（`[ocr] ...` 进度行 + JSON）。
  2. `gate_ocr.py:349` — 解析成功后 `main()` **从不检查** `proc.returncode`，
     于是「ocr 崩了但 stdout 恰好解析成 success 且无超阈值评论」被报成**通过**。
     这是 fail-open，比 SKIP 更糟（§6.2.1.3「把真故障压成通过」）。

两条都修了，但修了不配判据＝没人守着。本探针给它们各配可注入的判据，
并自带变异体（改回旧行为必须变红）。

用法：python tmp/probe_gate_ocr_io.py
退出码：0 全过 / 1 有失败 / 2 探针自身坏了。
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import gate_ocr  # noqa: E402

PAYLOAD_REVIEW = ('{"manifest": {"schema_version": "ocr.run-manifest/v1", '
                  '"terminal_state": "complete"}, "comments": []}')
PAYLOAD_SCAN = '{"status": "success", "comments": [], "session_id": "x"}'


# ── A. parse_manifest：定位结构化载荷 ────────────────────────────────
PARSE_CASES: list[tuple[str, str, bool, str]] = [
    # (名字, stdout, 期望成功?, 期望的 shape 标志字段)
    ("A1 纯 JSON（快路径）", PAYLOAD_REVIEW, True, "manifest"),
    ("A2 纯 scan JSON", PAYLOAD_SCAN, True, "status"),
    # 这条就是 :156 的缺陷现场 —— 以下三条在旧实现下全部 失败/exit 2
    ("A3 JSON 后有尾随进度行（旧实现必错）",
     PAYLOAD_SCAN + "\n[ocr] done in 24s\n", True, "status"),
    ("A4 JSON 前有前缀进度行",
     "[ocr] full-scan: 1 file(s)\n" + PAYLOAD_SCAN, True, "status"),
    ("A5 前后都有（真实 scan 形状）",
     "[ocr] est cost\n[ocr] ▶ code_comment\n" + PAYLOAD_SCAN
     + "\n[ocr] ✔ code_comment (1ms)\n", True, "status"),
    # 阴性对照：这些东西**不该**被认成载荷
    ("A6 空 stdout", "", False, ""),
    ("A7 完全非 JSON", "everything failed, see stderr", False, ""),
    # 载荷是 JSON 数组而不是对象 —— 不是我们要的形状，必须拒
    ("A8 JSON 数组不是对象", '[{"status": "success"}]', False, ""),
    # 未闭合的对象：raw_decode 会抛，继续找下一个 `{`
    ("A9 未闭合后跟合法对象", '{"broken": \n' + PAYLOAD_SCAN, True, "status"),
]


def run_parse() -> int:
    fails = 0
    for name, payload, want_ok, want_flag in PARSE_CASES:
        err, obj, _raw = gate_ocr.parse_manifest(payload)
        ok = (err is None) == want_ok
        detail = ""
        if ok and want_ok:
            got_flag_present = isinstance(obj, dict) and want_flag in obj
            if not got_flag_present:
                ok = False
                detail = f"解析出的对象缺 {want_flag!r} 字段：{str(obj)[:120]}"
        if not ok:
            fails += 1
            print(f"  [FAIL] {name}: 期望成功={want_ok} 实得 err={err!r} {detail}")
        else:
            print(f"  [PASS] {name}")
    return fails


# ── B. main()：上游 rc != 0 不得被报成通过 ─────────────────────────
class _FakeProc:
    def __init__(self, returncode: int, stdout: str, stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _run_main(stdout: str, returncode: int, argv: list[str]) -> int:
    """把 find_ocr / subprocess.run / filter_reviewable 打桩，只测判决合成。

    `filter_reviewable` 必须一起打桩：它会 `is_file()` 过滤，探针里的
    假路径（不给 --scan 时）会被滤成空列表，于是 main() 在「无可审代码」
    处早退 exit 0 —— 那不是本探针要测的路径（实测踩过：B4–B8 全假通过）。
    """
    orig_run, orig_find = gate_ocr.subprocess.run, gate_ocr.find_ocr
    orig_filter = gate_ocr.filter_reviewable
    gate_ocr.find_ocr = lambda: "ocr-stub"
    gate_ocr.subprocess.run = lambda *a, **k: _FakeProc(returncode, stdout)
    gate_ocr.filter_reviewable = lambda paths: list(paths) or ["probe_file.py"]
    buf_out, buf_err = io.StringIO(), io.StringIO()
    o_out, o_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf_out, buf_err
    try:
        return gate_ocr.main(argv)
    finally:
        gate_ocr.subprocess.run = orig_run
        gate_ocr.find_ocr = orig_find
        gate_ocr.filter_reviewable = orig_filter
        sys.stdout, sys.stderr = o_out, o_err
        _run_main.last_output = buf_out.getvalue() + buf_err.getvalue()


_run_main.last_output = ""

MAIN_CASES: list[tuple[str, str, int, int]] = [
    # (名字, stdout, ocr 的 returncode, 期望 gate 退出码)
    # 上游正常 + 干净 → 通过
    ("B1 rc=0 + review 完整无发现", PAYLOAD_REVIEW, 0, 0),
    ("B2 rc=0 + scan success 无发现", PAYLOAD_SCAN, 0, 0),
    # 这条就是 :349 的缺陷现场 —— 旧实现会返回 0（fail-open）
    ("B3 rc=1 + scan success 无发现（旧实现误报通过）", PAYLOAD_SCAN, 1, 1),
    ("B4 rc=1 + review complete 无发现（同上）", PAYLOAD_REVIEW, 1, 1),
    # 上游失败 + 本来就该拦 → 仍是拦（结论不变）
    ("B5 rc=1 + 有 critical",
     '{"status":"success","comments":[{"severity":"critical","path":"a.py",'
     '"start_line":1}]}', 1, 1),
    # 上游失败 + 输出无法解析 → BLOCK（不是 2：ocr 失败这件事是确定的）
    ("B6 rc=1 + 输出非 JSON", "boom", 1, 1),
    # 上游成功 + 输出无法解析 → 2 无法判定（闸门读不懂，不猜）
    ("B7 rc=0 + 输出非 JSON", "boom", 0, 2),
    # 上游成功 + terminal_state=partial → 拦
    ("B8 rc=0 + terminal_state=partial",
     '{"manifest":{"schema_version":"ocr.run-manifest/v1",'
     '"terminal_state":"partial"},"comments":[]}', 0, 1),
]


def run_main_cases() -> int:
    fails = 0
    for name, stdout, upstream_rc, want in MAIN_CASES:
        # review 路径要先过 REVIEWABLE 后缀过滤，所以名字必须带 .py，
        # 否则会在「无可审代码」处早退（实测过：用 probe.py 会得到 exit 0）。
        # scan 路径不做后缀过滤，但给个真实路径更贴近现场。
        argv = (["--scan", "--path", "scripts/gate_ocr.py"]
                if "scan" in name.lower() else ["probe_file.py"])
        got = _run_main(stdout, upstream_rc, argv)
        if got != want:
            fails += 1
            print(f"  [FAIL] {name}: 期望 exit {want} 实得 {got}")
            for ln in _run_main.last_output.splitlines()[:6]:
                print(f"         {ln}")
        else:
            print(f"  [PASS] {name}: exit {got}")
    return fails


# ── C. 变异自检：逐条把修复改回旧行为，探针必须变红 ────────────────
def mutation_selfcheck() -> list[str]:
    survivors: list[str] = []
    orig_parse = gate_ocr.parse_manifest
    orig_main = gate_ocr.main

    # M1：parse_manifest 退回 json.loads(text[i:])（尾随文本即失败）
    def parse_old(payload: str):
        text = payload.strip()
        if not text:
            return "empty", None, ""
        try:
            return None, __import__("json").loads(text), text
        except Exception:
            pass
        import json as _j
        for i, ch in enumerate(text):
            if ch != "{":
                continue
            try:
                return None, _j.loads(text[i:]), text[i:]
            except _j.JSONDecodeError:
                continue
        return "no json", None, text[:400]

    gate_ocr.parse_manifest = parse_old
    try:
        if run_parse() == 0:
            survivors.append("M1[退回 json.loads] 未被抓到（A3/A5/A9 本应变红）")
    finally:
        gate_ocr.parse_manifest = orig_parse

    # M2：main() 忽略上游 returncode（＝原始缺陷）
    def main_ignores_upstream(argv):
        # 复刻旧逻辑：只在 rc==BLOCK 时打印提示，返回 decide 的结论
        import json as _j
        ocr = "ocr-stub"
        orig = gate_ocr.find_ocr
        gate_ocr.find_ocr = lambda: ocr
        try:
            cmd = [ocr, "scan" if "--scan" in argv else "review",
                   "--format", "json", "--audience", "agent"]
            proc = gate_ocr.subprocess.run(cmd, capture_output=True, text=True,
                                           encoding="utf-8", errors="replace")
        finally:
            gate_ocr.find_ocr = orig
        err, obj, _ = orig_parse(proc.stdout or "")
        if err is not None:
            return gate_ocr.EXIT_UNDECIDABLE if proc.returncode == 0 else gate_ocr.EXIT_BLOCK
        return gate_ocr.decide(obj, "medium")[0]

    gate_ocr.main = main_ignores_upstream
    try:
        if run_main_cases() == 0:
            survivors.append("M2[忽略上游 rc] 未被抓到（B3/B4 本应变红）")
    finally:
        gate_ocr.main = orig_main

    return survivors


def main() -> int:
    print("A. parse_manifest —— 载荷定位（含尾随/前缀文本）")
    f_parse = run_parse()
    print()
    print("B. main() —— 上游失败不得被报成通过")
    f_main = run_main_cases()
    print()

    total = len(PARSE_CASES) + len(MAIN_CASES)
    if f_parse or f_main:
        print(f"分支判据：{total - f_parse - f_main}/{total} PASS —— 不通过")
        return 1
    print(f"分支判据：{total}/{total} PASS")

    print()
    print("C. 变异自检（把修复改回旧行为，探针必须变红）：")
    survivors = mutation_selfcheck()
    if survivors:
        for s in survivors:
            print(f"  [SURVIVED] {s}")
        print("\n有变异体存活：判据没有判别力")
        return 1
    print("  [killed] M1[退回 json.loads] / M2[忽略上游 rc] 全部被抓")
    print()
    print("全部通过：载荷定位容错 + 上游失败 fail-closed，且变异体全被抓")
    return 0


if __name__ == "__main__":
    sys.exit(main())
