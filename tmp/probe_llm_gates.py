#!/usr/bin/env python
"""行为轴 / Spec 轴闸门的判决判据：全分支表格 + 变异自检（**无网络**）。

═══════════ 为什么必须有这个探针 ═══════════

`gate_judge.py` 与 `gate_spec.py` 的判决入口是纯函数 `decide(obj, threshold)`：
输入一个 JSON 对象，输出 0（通过）/ 1（拦截）/ 2（无法判定）。**真跑**要
调模型端点，既慢又不能复现（LLM 有方差）；如果判据只靠「真跑一次看它绿」，
那么任何一个判决分支写错都不会被发现 —— 契约测试照样全绿。

所以本探针把判决入口当被测对象：
  * 用表格逐条钉死每个分支（含「真空绿」「自相矛盾」「schema 不认识」这些
    真故障形态，它们是闸门最可能静默放行的地方）；
  * 再做 4 个**变异自检**：把判据的关键能力逐个关掉，表格必须变红。
    只在植入错误上失败过的判据才算有效（§6.4 证据原则）。

═══════════ 覆盖边界（如实标注）═══════════

判据等级 `exhaustive`（对 `decide()` 的**全部分支**，不是抽样）；边界：
**不覆盖**模型端点的连通性、prompt 的效果、模型的实际判决质量 —— 那三样
只能靠真跑（`--dry-run` 与 CI 的 workflow 真跑）与人工 triage。本探针只保证
「判决逻辑与契约解析」这一层不会静默放行。

用法：python tmp/probe_llm_gates.py
退出码：0 全过 / 1 有分支不符预期或变异体存活。
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"

RC_OK, RC_BLOCK, RC_UNDECIDABLE = 0, 1, 2


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


G = _load("llm_gate", SCRIPTS / "llm_gate.py")
JUDGE = _load("gate_judge", SCRIPTS / "gate_judge.py")
SPEC = _load("gate_spec", SCRIPTS / "gate_spec.py")


def run_decide(mod, obj, max_allowed: str = "medium") -> int:
    """把 decide() 的三种结局映射成退出码 —— 与 main() 的映射一致。"""
    try:
        threshold = G.max_allowed_rank(max_allowed)
        mod.decide(obj, threshold)
        return RC_OK
    except G.Blocked:
        return RC_BLOCK
    except G.Undecidable:
        return RC_UNDECIDABLE


# ── 表格：每一行都是一个「曾经会静默放行」或「契约边界」的形态 ─────────────
J = "pipeline.judge/v1"
S = "pipeline.spec/v1"

CASES: list[tuple[str, object, object, str, int]] = [
    # (gate, 载荷, gate 模块, max_allowed, 期望退出码)
    ("judge: ship + 无发现", {"schema": J, "verdict": "ship", "findings": []}, JUDGE, "medium", RC_OK),
    ("judge: ship + minor（阈值内）", {"schema": J, "verdict": "ship",
                                     "findings": [{"severity": "minor"}]}, JUDGE, "medium", RC_OK),
    ("judge: ship + medium（阈值=medium，严格大于才拦）",
     {"schema": J, "verdict": "ship", "findings": [{"severity": "medium"}]}, JUDGE, "medium", RC_OK),
    ("judge: ship + major（矛盾 → 拦）",
     {"schema": J, "verdict": "ship", "findings": [{"severity": "major"}]}, JUDGE, "medium", RC_BLOCK),
    ("judge: ship + high（ocr 词表别名，同 major）",
     {"schema": J, "verdict": "ship", "findings": [{"severity": "high"}]}, JUDGE, "medium", RC_BLOCK),
    ("judge: ship + critical（别名，同 blocker）",
     {"schema": J, "verdict": "ship", "findings": [{"severity": "critical"}]}, JUDGE, "medium", RC_BLOCK),
    ("judge: block + 无发现（说不清也拦）",
     {"schema": J, "verdict": "block", "findings": []}, JUDGE, "medium", RC_BLOCK),
    ("judge: block + 只有 minor（block 无条件拦）",
     {"schema": J, "verdict": "block", "findings": [{"severity": "minor"}]}, JUDGE, "medium", RC_BLOCK),
    ("judge: --max-allowed high 时 high 放行",
     {"schema": J, "verdict": "ship", "findings": [{"severity": "high"}]}, JUDGE, "high", RC_OK),
    ("judge: --max-allowed none 时 minor 也拦",
     {"schema": J, "verdict": "ship", "findings": [{"severity": "minor"}]}, JUDGE, "none", RC_BLOCK),
    ("judge: 未知 schema v2",
     {"schema": "pipeline.judge/v2", "verdict": "ship", "findings": []}, JUDGE, "medium", RC_UNDECIDABLE),
    ("judge: 缺 schema",
     {"verdict": "ship", "findings": []}, JUDGE, "medium", RC_UNDECIDABLE),
    ("judge: verdict 枚举外",
     {"schema": J, "verdict": "ok", "findings": []}, JUDGE, "medium", RC_UNDECIDABLE),
    ("judge: severity 枚举外",
     {"schema": J, "verdict": "ship", "findings": [{"severity": "huge"}]}, JUDGE, "medium", RC_UNDECIDABLE),
    ("judge: findings 不是数组",
     {"schema": J, "verdict": "ship", "findings": {}}, JUDGE, "medium", RC_UNDECIDABLE),

    ("spec: 全部 covered", {"schema": S, "verdict": "ship",
                          "requirements": [{"id": "R1", "covered": "yes", "severity": "blocker"}]},
     SPEC, "medium", RC_OK),
    ("spec: 未覆盖 major（拦）", {"schema": S, "verdict": "ship",
                              "requirements": [{"id": "R1", "covered": "no", "severity": "major"}]},
     SPEC, "medium", RC_BLOCK),
    ("spec: partial major（拦）", {"schema": S, "verdict": "ship",
                              "requirements": [{"id": "R1", "covered": "partial", "severity": "major"}]},
     SPEC, "medium", RC_BLOCK),
    ("spec: 未覆盖 minor（放行）", {"schema": S, "verdict": "ship",
                               "requirements": [{"id": "R1", "covered": "no", "severity": "minor"}]},
     SPEC, "medium", RC_OK),
    ("spec: covered=yes 的 blocker 不参与判定", {"schema": S, "verdict": "ship",
                                            "requirements": [{"id": "R1", "covered": "yes",
                                                              "severity": "blocker"}]},
     SPEC, "medium", RC_OK),
    ("spec: requirements 空数组 = 真空绿 → 无法判定", {"schema": S, "verdict": "ship",
                                                "requirements": []}, SPEC, "medium", RC_UNDECIDABLE),
    ("spec: 缺 requirements", {"schema": S, "verdict": "ship"}, SPEC, "medium", RC_UNDECIDABLE),
    ("spec: covered 枚举外", {"schema": S, "verdict": "ship",
                          "requirements": [{"id": "R1", "covered": "mostly"}]},
     SPEC, "medium", RC_UNDECIDABLE),
    ("spec: 未知 schema", {"schema": "pipeline.spec/v0", "verdict": "ship",
                        "requirements": [{"id": "R1", "covered": "yes"}]},
     SPEC, "medium", RC_UNDECIDABLE),
    ("spec: block + 全部 covered（block 无条件拦）", {"schema": S, "verdict": "block",
                                              "requirements": [{"id": "R1", "covered": "yes",
                                                                "severity": "major"}]},
     SPEC, "medium", RC_BLOCK),
]


def run_table() -> list[str]:
    bad: list[str] = []
    for label, payload, mod, mx, want in CASES:
        got = run_decide(mod, payload, mx)
        if got != want:
            bad.append(f"{label}: rc={got} 期望 {want}")
    return bad


# ── 变异自检：关掉判据的关键能力，表格必须变红 ────────────────────────────
def mutation_selfcheck() -> list[str]:
    survivors: list[str] = []

    def table_red() -> bool:
        return bool(run_table())

    # M1 阈值比较退化成 >=（把「允许的最高等级」也拦掉）：J2b 必须变红。
    #    这不是假想 —— 本探针第一次跑就抓到了这个真缺陷（当时判据写成 >=）。
    orig_consistency = G.judge_consistency

    def strict_ge(verdict, counts, threshold, who):
        over = {r: c for r, c in counts.items() if r >= threshold and c}
        if verdict == "block":
            raise G.Blocked("m1")
        if over:
            raise G.Blocked("m1")

    G.judge_consistency = strict_ge
    JUDGE.G.judge_consistency = strict_ge
    SPEC.G.judge_consistency = strict_ge
    try:
        if not table_red():
            survivors.append("M1[阈值改 >=] 未被抓到 —— 表格对阈值语义没有判别力")
    finally:
        G.judge_consistency = orig_consistency
        JUDGE.G.judge_consistency = orig_consistency
        SPEC.G.judge_consistency = orig_consistency

    # M2 关掉 schema 白名单（读不懂就当通过）：未知 schema 两行必须变红。
    orig_schema = G.require_schema

    def any_schema(obj, known, who):
        return obj.get("schema") or ""

    G.require_schema = any_schema
    JUDGE.G.require_schema = any_schema
    SPEC.G.require_schema = any_schema
    try:
        if not table_red():
            survivors.append("M2[白名单关掉] 未被抓到 —— 表格对 schema 门没有判别力")
    finally:
        G.require_schema = orig_schema
        JUDGE.G.require_schema = orig_schema
        SPEC.G.require_schema = orig_schema

    # M3 Spec 轴关掉「空数组 = 真空绿」检查：那两行必须变红。
    orig_spec_decide = SPEC.decide

    def spec_decide_no_vacuum_check(obj, threshold):
        if isinstance(obj, dict) and obj.get("requirements") == []:
            obj = dict(obj, requirements=[{"id": "R0", "covered": "yes",
                                           "severity": "low"}])
        return orig_spec_decide(obj, threshold)

    SPEC.decide = spec_decide_no_vacuum_check
    try:
        if not table_red():
            survivors.append("M3[真空绿检查关掉] 未被抓到")
    finally:
        SPEC.decide = orig_spec_decide

    # M4 judge_consistency 变成空操作：所有 block/矛盾行必须变红。
    def noop(verdict, counts, threshold, who):
        return None

    G.judge_consistency = noop
    JUDGE.G.judge_consistency = noop
    SPEC.G.judge_consistency = noop
    try:
        if not table_red():
            survivors.append("M4[一致性检查变空操作] 未被抓到")
    finally:
        G.judge_consistency = orig_consistency
        JUDGE.G.judge_consistency = orig_consistency
        SPEC.G.judge_consistency = orig_consistency

    return survivors


def main() -> int:
    print(f"判决表格：{len(CASES)} 条分支")
    bad = run_table()
    if bad:
        print("不符预期：")
        for b in bad:
            print(f"  [FAIL] {b}")
    else:
        print("  [PASS] 全部分支符合预期（0/1/2 三态都与契约一致）")

    print("\n变异自检（关掉关键能力后表格必须变红）：")
    surv = mutation_selfcheck()
    for s in surv:
        print(f"  [SURVIVED] {s}")
    if not surv:
        print("  [killed] M1[阈值 >=] / M2[白名单关掉] / M3[真空绿检查关掉] / "
              "M4[一致性检查空操作] 全部被抓")

    if bad or surv:
        print("\n失败：行为轴/Spec 轴判决层没被钉住", file=sys.stderr)
        return 1
    print(f"\n全部通过：{len(CASES)} 条分支 + 4 个变异体")
    return 0


if __name__ == "__main__":
    sys.exit(main())
