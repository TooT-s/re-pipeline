#!/usr/bin/env python
"""gate_ocr.decide() 的判据探针 —— 全部打桩，不需要 ocr、不需要 marvis 桥。

为什么单独探这一个函数：`decide()` 是本闸门唯一的判决出口，也是 2026-12-23
这次改造的全部价值所在。上游 `ocr review` 对发现的问题返回 exit 0（实测），
所以如果 `decide()` 的每个分支不被逐个驱动一遍，这个闸门就会退化成
「永远绿的灯」—— 正是 AGENTS.md §6.2.1.7「未验证不得当通过」禁止的形态。

本探针逐分支断言，并要求**每条断言都能被改坏**（末段做变异自检）。

覆盖：
  1. 正常 + 无 critical/high        → 0 通过
  2. 有 critical                    → 1 拦截
  3. 有 high                        → 1 拦截
  4. 只有 medium                    → 0 通过（默认阈值语义）
  5. severity 缺失                  → 按 critical → 1（保守）
  6. severity 未知值                → 按 critical → 1（保守）
  7. terminal_state != complete     → 1（fail-closed）
  7b. terminal_state=skipped + manifest.coverage 证明「没有可审对象」→ 0
  7c–7g. skipped 但 coverage 不能证明（selected 非空 / excluded 空 / 未知
     exclude_reason / 缺 coverage）→ 1（仍 fail-closed）
  8. 缺 manifest                    → 2 无法判定
  9. 未知 schema_version            → 2 无法判定
 10. comments 不是数组              → 2 无法判定
 11. --max-allowed=high 时 high 放行 → 0
 12. --max-allowed=none 时 low 也拦  → 1
 13. --max-allowed=critical 全放行   → 0（报告模式）
 14. 3 级同存时优先级正确（critical 不被 medium 掩盖）

用法：python tmp/probe_gate_ocr.py
退出码：0 全过 / 1 有失败 / 2 探针自身坏了。
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import gate_ocr  # noqa: E402


def manifest(state: str = "complete", schema: str = "ocr.run-manifest/v1") -> dict:
    return {"manifest": {"schema_version": schema, "terminal_state": state}}


def comment(sev, path="a.py", line=1, cat="security") -> dict:
    c = {"path": path, "start_line": line, "category": cat,
         "content": "自然语言评论，本闸门不该读它"}
    if sev is not None:
        c["severity"] = sev
    return c


def scan_obj(status: str = "success") -> dict:
    """`ocr scan` 的 JSON 形状（2026-12-23 实测：没有 manifest/schema_version）。

    真实实测样本（`ocr scan --path bad.py --format json`）顶层键：
    status / llm / summary / tool_calls / comments / project_summary /
    session_id。**没有** manifest。
    """
    return {"status": status, "session_id": "x", "comments": []}


def skipped_obj(cov: dict | None) -> dict:
    """2026-12-28 实测（只改文档的 PR）：terminal_state=skipped + coverage。"""
    m: dict = {"schema_version": "ocr.run-manifest/v1", "terminal_state": "skipped"}
    if cov is not None:
        m["coverage"] = cov
    return {"manifest": m, "comments": []}


def unsupported_cov(n: int = 3) -> dict:
    """coverage 实测形态：selected=[]，excluded 逐条 unsupported_ext。"""
    return {"selected": [],
            "excluded": [{"path": f"doc{i}.md", "exclude_reason": "unsupported_ext"}
                         for i in range(n)]}


CASES: list[tuple[str, dict, str, int]] = [
    # ── review 形状（有 manifest）────────────────────────────────
    ("1 无发现", {**manifest(), "comments": []}, "medium", 0),
    ("1b 只有 low", {**manifest(), "comments": [comment("low")]}, "medium", 0),
    ("2 critical", {**manifest(), "comments": [comment("critical")]}, "medium", 1),
    ("3 high", {**manifest(), "comments": [comment("high")]}, "medium", 1),
    ("4 只有 medium", {**manifest(), "comments": [comment("medium")]}, "medium", 0),
    ("5 severity 缺失", {**manifest(), "comments": [comment(None)]}, "medium", 1),
    ("6 severity 未知", {**manifest(), "comments": [comment("catastrophic")]}, "medium", 1),
    ("7 terminal_state=partial", {**manifest("partial"), "comments": []}, "medium", 1),
    ("7b terminal_state=failed", {**manifest("failed"), "comments": []}, "medium", 1),
    ("7c terminal_state=skipped + coverage 全 unsupported_ext（只改文档）",
     skipped_obj(unsupported_cov()), "medium", 0),
    ("7d terminal_state=skipped 但 selected 非空",
     skipped_obj({**unsupported_cov(), "selected": ["a.py"]}), "medium", 1),
    ("7e terminal_state=skipped 但 exclude_reason 未知",
     skipped_obj({"selected": [], "excluded": [{"path": "a.py",
                                                "exclude_reason": "policy"}]}), "medium", 1),
    ("7f terminal_state=skipped 但无 coverage", skipped_obj(None), "medium", 1),
    ("7g terminal_state=skipped 但 excluded 为空",
     skipped_obj({"selected": [], "excluded": []}), "medium", 1),
    ("9 未知 schema", {**manifest(schema="ocr.run-manifest/v9"), "comments": []}, "medium", 2),
    ("10 comments 非数组", {**manifest(), "comments": {"n": 1}}, "medium", 2),
    ("11 max-allowed=high 时 high 放行", {**manifest(), "comments": [comment("high")]}, "high", 0),
    ("11b max-allowed=high 时 critical 仍拦", {**manifest(), "comments": [comment("critical")]}, "high", 1),
    ("12 max-allowed=none 时 low 也拦", {**manifest(), "comments": [comment("low")]}, "none", 1),
    ("13 max-allowed=critical 全放行", {**manifest(), "comments": [comment("critical")]}, "critical", 0),
    ("14 三级同存", {**manifest(), "comments": [
        comment("medium"), comment("low"), comment("critical")]}, "medium", 1),

    # ── scan 形状（只有 status，无 manifest）──────────────────────
    # 2026-12-23 实测：`ocr scan` 对 2 critical + 3 high 返回 exit 0。
    # 所以层 5 也必须走本闸门，否则又是一盏永远绿的灯。
    ("S1 scan success 无发现", {**scan_obj(), "comments": []}, "medium", 0),
    ("S2 scan 有 critical", {**scan_obj(), "comments": [comment("critical")]}, "medium", 1),
    ("S3 scan 有 high", {**scan_obj(), "comments": [comment("high")]}, "medium", 1),
    ("S4 scan 只有 medium 放行", {**scan_obj(), "comments": [comment("medium")]}, "medium", 0),
    ("S5 scan status=failed", {**scan_obj("failed"), "comments": []}, "medium", 1),
    ("S6 scan status=partial", {**scan_obj("partial"), "comments": []}, "medium", 1),
    ("S7 scan 缺 status 也缺 manifest", {"comments": []}, "medium", 2),
    ("S8 scan comments 非数组", {**scan_obj(), "comments": None}, "medium", 2),
    ("S9 scan severity 缺失按 critical", {**scan_obj(), "comments": [comment(None)]}, "medium", 1),
    # 形状优先级：manifest 存在时走 review 路径，status 被忽略。
    # 这条防的是「scan 的 status 混进 review 输出后把 terminal_state 检查架空」。
    ("S10 manifest 优先于 status", {**manifest("partial"), "status": "success",
                                     "comments": []}, "medium", 1),
]


def run(verbose: bool = False) -> tuple[int, int]:
    """返回 (失败数, 总数)。verbose 时逐条打印。"""
    fails = 0
    for name, obj, allowed, expect in CASES:
        got, lines = gate_ocr.decide(obj, allowed)
        ok = got == expect
        if not ok:
            fails += 1
        if verbose or not ok:
            mark = "PASS" if ok else "FAIL"
            print(f"  [{mark}] {name}: 期望 {expect} 实得 {got}")
            if not ok:
                for ln in lines:
                    print(f"         {ln}")
    return fails, len(CASES)


def mutation_selfcheck() -> int:
    """变异自检：把 decide() 的判决逻辑改坏，探针必须变红。

    这是 AGENTS.md §6.4-3「没在植入错误上失败过的测试不算有效测试」在探针
    自己身上的应用。三个变异体各自对应一种「闸门说谎」的真实形态。
    """
    original = gate_ocr.decide
    mutants = [
        ("M1 永远放行（＝没改造前的状态）",
         lambda obj, m: (gate_ocr.EXIT_OK, ["mutant: 永远通过"])),
        ("M2 忽略 severity，只看评论数（有评论就拦）",
         lambda obj, m: (gate_ocr.EXIT_BLOCK if (obj.get("comments") or []) else gate_ocr.EXIT_OK,
                         ["mutant: 只看条数"])),
        ("M3 未知 schema 当通过（读不懂就放行）",
         lambda obj, m: (gate_ocr.EXIT_OK
                         if (obj.get("manifest") or {}).get("schema_version") != "ocr.run-manifest/v1"
                         else original(obj, m)[0],
                         ["mutant: schema 未知即放行"])),
        # M4：只认 review 形状，scan 形状当成「无法判定」→ scan 永远不拦。
        # 这是最容易犯的错（改完 review 就以为闸门做完了）。
        ("M4 只认 review 形状（scan 一律 exit 2）",
         lambda obj, m: (original(obj, m) if "manifest" in obj
                         else (gate_ocr.EXIT_UNDECIDABLE, ["mutant: 不认 scan"]))),
        # M5：scan 的 status 不检查（failed/partial 也放行）。
        # 这会让一次**跑挂了的**扫描被当成干净。
        ("M5 scan 不检查 status（跑挂了也放行）",
         lambda obj, m: ((gate_ocr.EXIT_OK, ["mutant: 忽略 scan status"])
                         if ("status" in obj and "manifest" not in obj)
                         else original(obj, m))),
        # M6：skipped 一律放行（不看 coverage）—— 把「没东西可审」放宽成
        # 「跳过即通过」，会把因别的策略被跳过的也放行。
        ("M6 skipped 一律放行（不核对 coverage）",
         lambda obj, m: ((gate_ocr.EXIT_OK, ["mutant: skipped 即通过"])
                         if (obj.get("manifest") or {}).get("terminal_state") == "skipped"
                         else original(obj, m))),
    ]
    survivors = []
    for label, fn in mutants:
        gate_ocr.decide = fn
        try:
            fails, _ = run(verbose=False)
        finally:
            gate_ocr.decide = original
        if fails == 0:
            survivors.append(label)
            print(f"  [SURVIVED] {label} —— 探针没抓到，判据无效")
        else:
            print(f"  [killed]   {label} —— 被抓（{fails} 个 case 变红）")
    return len(survivors)


def main() -> int:
    total_fails, total = run(verbose=True)
    print(f"\n分支判据：{total - total_fails}/{total} PASS")
    if total_fails:
        return 1

    print("\n变异自检（改坏 decide 后探针必须变红）：")
    survivors = mutation_selfcheck()
    if survivors:
        print(f"\n{survivors} 存活 —— 探针无判别力，判据不算生效")
        return 1

    print("\n全部通过：分支判据 + 变异自检")
    return 0


if __name__ == "__main__":
    sys.exit(main())
