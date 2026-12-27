#!/usr/bin/env python
"""§6.7-6 例外条款的强制点：证明 gate_ocr.py 只读声明式字段。

═══ 这个探针在防什么 ═══

AGENTS.md §6.7-6 禁止自建脚本解析外部工具的输出版式，但 2026-12-23 加了一条
例外：当外部工具的**退出码不承载判决**时（`ocr review` 就是这样——对 critical
级发现返回 0），可以改读它 `--format json` 下**声明过的**结构化字段。

例外附了四条约束，其中第 1 条是：

    「只读声明式字段（`schema_version`、`terminal_state`、枚举值），
      **不读**任何自然语言字段（`content`、`message`、`reason`）」

第 4 条是：

    「契约测试里给这条读取路径配上『改坏必红』的变异体」

**但 R-005 的 `_scan_output_parsing` 只扫 `pipeline_contract_test.py` 自己**
（`target = Path(__file__).resolve()`），`gate_ocr.py` 落在它的覆盖范围之外。
也就是说：例外条款开了口，却没有任何判据守着「别越界」。一个后续改动只要把
`c.get("severity")` 换成 `c.get("content")`（比如为了「更聪明地」判断严重级别），
就静静地回到「解析自然语言」的老路上，而所有闸门仍然全绿。

本探针用 AST 读 `gate_ocr.py`，断言：

  1. 它读的键集合**只包含**声明式键（白名单）；
  2. 危险的自然语言键（`content`/`message`/`reason`/`thinking`/`summary`/
     `existing_code`/`suggestion_code`）一个都不出现在**取值位置**上；
  3. 白名单里每个声明式键都**真实被读**（防止探针自己变成一句空话——
     如果 `gate_ocr.py` 哪天不再读 `terminal_state`，白名单就成了过期豁免）；
  4. 变异自检：往源码里植入「读 content」必须被抓；把某种声明式键全删掉
     必须让第 3 条变红。

判据等级：`exhaustive`（对 `gate_ocr.py` 的**全部**字面量下标/`.get()` 键做了
AST 遍历；不是抽样）。边界：只覆盖 `gate_ocr.py` 这一个文件——新增加的外部
工具判决层必须各自配一个同类探针，这是 §6.7-6 例外条款第 4 条的要求。

用法：python tmp/probe_gate_ocr_fields.py
退出码：0 全过 / 1 有违规或变异体存活。
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

GATE = Path(__file__).resolve().parent.parent / "scripts" / "gate_ocr.py"

# 允许读的键 —— 全部是 ocr 在 manifest v1 里**声明过**的结构化字段。
DECLARATIVE = {
    "manifest", "schema_version", "terminal_state",
    "comments", "severity", "path", "start_line", "end_line", "category",
    "coverage", "selected", "completed", "failed", "waived", "excluded",
    "exclude_reason",
    "elapsed_ms", "ocr_version", "model", "status",
}

# 明确禁止读的键 —— 自然语言/建议代码/模型思考过程。
# 它们的共同点：**措辞会变**。今天写 "`exec(x)` runs arbitrary code"，
# 明天换个模型就变成别的句子。闸门一旦依赖它们，换模型即失效。
FORBIDDEN = {
    "content", "message", "reason", "thinking",
    "existing_code", "suggestion_code", "summary", "title", "body",
}

# 例外的证据侧：这些键必须在源码里被真实读取，否则白名单是过期豁免。
MUST_READ = {"schema_version", "terminal_state", "severity"}


def keys_read(src: str) -> set[str]:
    """AST 遍历，收集所有被当作「字典键」使用的字符串字面量。

    收两种形态：
      - `obj["key"]`            → ast.Subscript 的 slice
      - `obj.get("key", ...)`   → ast.Call，func.attr == "get"，第一个参数
    这两种覆盖了本文件全部取值方式。**不做文本正则**——正则会把注释和
    docstring 里的 `content` 也算进去，那正是 §0.4 说的「判定形态不对，
    阴性阳性都失效」。
    """
    tree = ast.parse(src)
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript):
            sl = node.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                found.add(sl.value)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr == "get" and node.args):
            a0 = node.args[0]
            if isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                found.add(a0.value)
    return found


def check(src: str, label: str) -> list[str]:
    """返回违规描述列表。空 = 通过。"""
    probs: list[str] = []
    got = keys_read(src)

    bad = got & FORBIDDEN
    if bad:
        probs.append(f"{label}: 读了自然语言键 {sorted(bad)} —— §6.7-6 例外禁止")

    unknown = got - DECLARATIVE - FORBIDDEN
    if unknown:
        # 未知键不直接判红：`gate_ocr.py` 里还有 `env`、`errors` 之类的普通字符串。
        # 但如果是**看起来像输出字段**的（手动判断不了就让下一层看），先报出来。
        # 这里只报「疑似 ocr 输出字段」的一小撮，避免把无关字面量当违规。
        suspicious = {k for k in unknown if k in {"llm", "groups", "tool_calls",
                                                  "input", "execution", "files"}}
        if suspicious:
            probs.append(f"{label}: 读了未登记的输出字段 {sorted(suspicious)}"
                         f" —— 要么加进 DECLARATIVE 并说明依据，要么别读")

    missing = MUST_READ - got
    if missing:
        probs.append(f"{label}: 期望读 {sorted(missing)} 但没读到"
                     f" —— 该键的读取路径可能被删，白名单成了过期豁免")
    return probs


def mutation_selfcheck(src: str) -> list[str]:
    """变异自检：改坏源码后探针必须变红。返回存活变异体列表。"""
    survivors: list[str] = []

    # M1 植入「读 content」—— 这是最可能的真实退化路径（想「更聪明地」判严重级别）。
    m1 = src.replace('c.get("severity")', 'c.get("content")')
    if m1 == src:
        survivors.append("M1 无法注入（找不到 c.get(\"severity\") 形态，探针需更新）")
    elif not check(m1, "M1"):
        survivors.append("M1[读 content] 未被抓到")

    # M2 删掉 terminal_state 的读取 —— 白名单过期豁免必须被发现。
    m2 = src.replace('manifest.get("terminal_state")', 'manifest.get("nope")')
    if m2 == src:
        survivors.append("M2 无法注入（找不到 manifest.get(\"terminal_state\") 形态）")
    elif not check(m2, "M2"):
        survivors.append("M2[删 terminal_state] 未被抓到")

    # M3 整个判决改成「读 message」—— 退回解析文案的老路。
    #
    # 注入点曾写死 `lines.append(f"schema={schema} terminal_state={state}")`，
    # 2026-12-23 给 decide() 加 scan 形状时那行文案改了（加了 `形状=` 前缀），
    # 于是变异体变成「无法注入」而被判 SURVIVED。这说明写死注入点本身是脆的。
    # 现在改成锚在**结构性**代码上：review 分支里那句 `lines.append(` 的第一处。
    # 找不到就如实报「无法注入」并判红（不许静默跳过）。
    anchor = 'lines.append(f"形状=review schema={schema} terminal_state={state}")'
    m3 = src.replace(anchor, 'lines.append(str(obj.get("message")))')
    if m3 == src:
        survivors.append(
            "M3 无法注入（review 分支的 lines.append 锚点已变，探针需同步）")
    elif not check(m3, "M3"):
        survivors.append("M3[读 message] 未被抓到")
    return survivors


def main() -> int:
    if not GATE.is_file():
        print(f"probe: 找不到 {GATE}", file=sys.stderr)
        return 1
    src = GATE.read_text(encoding="utf-8", errors="replace")

    got = keys_read(src)
    print(f"gate_ocr.py 读到的键 {len(got)} 个：")
    print(f"  声明式/普通: {sorted(got - FORBIDDEN)}")
    print(f"  禁止的自然语言: {sorted(got & FORBIDDEN) or '（无）'}")

    probs = check(src, "gate_ocr")
    print()
    if probs:
        print("违规：")
        for p in probs:
            print(f"  [FAIL] {p}")
    else:
        print("  [PASS] 只读声明式字段，无自然语言键，MUST_READ 全部命中")

    print("\n变异自检（改坏 gate_ocr 后必须变红）：")
    survivors = mutation_selfcheck(src)
    for s in survivors:
        print(f"  [SURVIVED] {s}")
    if not survivors:
        print("  [killed] M1[读 content] / M2[删 terminal_state] / M3[读 message] 全部被抓")

    if probs or survivors:
        print("\n失败：例外条款的约束未被守住", file=sys.stderr)
        return 1
    print("\n全部通过：读取路径限定在声明式字段，且变异体全被抓")
    return 0


if __name__ == "__main__":
    sys.exit(main())
