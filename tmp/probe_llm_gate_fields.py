#!/usr/bin/env python
"""§6.7-6 例外条款第 4 条：新判决层的防腐层探针（行为轴 + Spec 轴）。

═══════════ 这个探针在防什么 ═══════════

AGENTS.md §6.7-6 禁止自建脚本解析外部工具的输出**版式**；例外只允许读
**自己声明的**结构化契约。2026-12-28 新增了两个「外部判决层」——
`gate_judge.py`（行为轴）与 `gate_spec.py`（Spec 轴），它们的判官是一个模型，
输出是文本 → 必须解析成 JSON 才能判定。这正是例外条款要开的口子，也正是
**最容易被改写**的地方：一句「为了更聪明地判断」，就可能在 `decide()` 里
去读 `notes` / `summary` / `reason` 这类自然语言字段，于是判据随模型措辞漂移。

例外条款第 4 条要求：「新增一个外部判决层就要新增一个同类探针」。
`tmp/probe_gate_ocr_fields.py` 守的是 `gate_ocr.py`；本文件守新加的两层。

═══════════ 三条断言 ═══════════

A. **字面卫生**：三个文件里，除 docstring 之外的**任何**字符串字面量，
   都不许是自然语言字段名（`notes`/`reason`/`summary`/`thinking`/
   `existing_code`/`suggestion_code`/`title`/`body`）。
   比「只查取值位置」更强：连 `for k in ("notes",)` 这种间接读法也挡住。

B. **传输层白名单**：`choices`/`message`/`content` 是 OpenAI 线格式的
   传输字段（不是自然语言判定字段 —— 它是**装着** JSON 的那个信封槽）。
   只许出现在 `scripts/llm_gate.py` 的 `chat_json()` 里，且下游必须
   `require_schema()` 验过才算数。其它文件、其它函数里出现即违规。

C. **必须真读**：`schema` / `verdict` / `severity` 三个契约键必须在各闸门里
   真实被读 —— 否则「白名单」变成一张过期豁免（同 gate_ocr 探针的
   MUST_READ 逻辑）。

═══════════ 变异自检（改坏必红）═══════════

M1 往 judge 的 decide 里植入读 `notes`
M2 往 spec 的 decide 里植入读 `reason`
M3 把 llm_gate 的 schema 读取删掉（MUST_READ 缺失）
M4 把传输键 `content` 的读取搬出 `chat_json`（越界）

用法：python tmp/probe_llm_gate_fields.py
退出码：0 全过 / 1 有违规或变异体存活。
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = {
    "llm_gate.py": ROOT / "scripts" / "llm_gate.py",
    "gate_judge.py": ROOT / "scripts" / "gate_judge.py",
    "gate_spec.py": ROOT / "scripts" / "gate_spec.py",
}

# 判官契约里**允许**被读的键（自己声明的 schema，见两个闸门的模块 docstring）。
CONTRACT = {
    "schema", "verdict", "findings", "requirements",
    "severity", "covered", "id", "axis", "path", "line",
    # 端点信封里的声明式诊断字段（2026-12-28 加）：空 content 时必须能说出
    # 「为什么空」，否则证据栏只剩一句「不是 JSON」。三者都是枚举/计数，
    # 不是自然语言，故进白名单；自然语言仍由 FORBIDDEN_NLP 挡。
    "finish_reason", "usage", "completion_tokens",
}

# 自然语言字段：措辞会变，闸门一律不许读。
FORBIDDEN_NLP = {
    "notes", "reason", "summary", "thinking",
    "existing_code", "suggestion_code", "title", "body",
}

# OpenAI 线格式的传输槽：只许在 llm_gate.chat_json 里出现。
TRANSPORT = {"choices", "message", "content"}
TRANSPORT_FILE = "llm_gate.py"
# 传输层允许**这两个**函数读传输槽：`chat_json()` 是判决入口，
# `_post_chat()` 是它拆出去的单次 HTTP（空 content 需要 finish_reason/usage
# 才能说出「为什么空」）。拆函数不该被判成违规，但边界仍钉在「传输层之内」——
# 两个闸门（gate_judge / gate_spec）读到传输槽照样红。
TRANSPORT_FUNCS = {"chat_json", "_post_chat"}

# 每个闸门必须真读的契约键（白名单不许变成过期豁免）。
#
# 注意分工：`schema` / `verdict` / `severity` 的**读取**发生在 llm_gate.py 的
# 校验器里（require_schema / require_verdict / count_findings），两个闸门自己
# 只读它们各自特有的数组（findings / requirements）。所以闸门侧的「必须读」
# 只钉它自己那一层；「必须验 schema 与 verdict」由 MUST_CALL 钉。
MUST_READ = {
    "gate_judge.py": {"findings"},
    "gate_spec.py": {"requirements", "covered"},
    "llm_gate.py": {"schema", "verdict", "severity"},
}

# 两个闸门必须**调用**的校验器：绕开它们就等于「读不懂也放行」。
MUST_CALL = {
    "gate_judge.py": {"require_schema", "require_verdict"},
    "gate_spec.py": {"require_schema", "require_verdict"},
}


def _docstring_nodes(tree: ast.AST) -> set[int]:
    """收集 docstring 的 Constant 节点 id（它们可以随便提字段名）。"""
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef,
                            ast.AsyncFunctionDef)):
            body = getattr(node, "body", [])
            if (body and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)):
                ids.add(id(body[0].value))
    return ids


def scan(src: str, fname: str) -> dict:
    """返回 {'literals','reads','calls'}。

    reads = [(键, 所在函数)]  —— 取值位置（`obj[...]` / `.get(...)`）
    calls = {被调函数名}      —— 用于钉「闸门必须调用校验器」
    """
    tree = ast.parse(src)
    docs = _docstring_nodes(tree)
    literals: dict[str | None, set[str]] = {}
    reads: list[tuple[str, str | None]] = []
    calls: set[str] = set()

    def walk(node: ast.AST, func: str | None) -> None:
        for child in ast.iter_child_nodes(node):
            cf = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else func
            if (isinstance(child, ast.Constant) and isinstance(child.value, str)
                    and id(child) not in docs):
                literals.setdefault(cf, set()).add(child.value)
            if isinstance(child, ast.Call):
                fn = child.func
                if isinstance(fn, ast.Attribute):
                    calls.add(fn.attr)          # G.require_schema(...)
                elif isinstance(fn, ast.Name):
                    calls.add(fn.id)            # require_schema(...)
            if isinstance(child, ast.Subscript):
                sl = child.slice
                if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                    reads.append((sl.value, func))
            elif (isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
                  and child.func.attr == "get" and child.args):
                a0 = child.args[0]
                if isinstance(a0, ast.Constant) and isinstance(a0.value, str):
                    reads.append((a0.value, func))
            walk(child, cf)

    walk(tree, None)
    return {"literals": literals, "reads": reads, "calls": calls}


def check(fname: str, src: str) -> list[str]:
    """返回违规描述列表。空 = 通过。"""
    try:
        got = scan(src, fname)
    except SyntaxError as e:
        return [f"{fname}: AST 解析失败（审计无法进行）: {e}"]

    probs: list[str] = []
    all_literals: set[str] = set()
    for fset in got["literals"].values():
        all_literals |= fset

    # A 字面卫生
    bad = all_literals & FORBIDDEN_NLP
    if bad:
        probs.append(f"{fname}: 出现自然语言字段字面量 {sorted(bad)} —— "
                     f"§6.7-6 例外只许读声明式字段")

    # B 传输层白名单：只查**取值位置**，不查字面量出现。
    #
    # 为什么不禁字面量：两个闸门都用 `{"role": "system", "content": SYSTEM}`
    # 构造**请求**消息 —— 那是往上游写，不是读它的输出。add 一条「不许出现
    # content 字面量」会把正确的请求构造判成违规（本探针首跑就是这么误报的，
    # 四条 FAIL 全是探针自己的期望写错）。
    # 真正要挡的是「把传输槽当判决字段读」—— 那是 ast.Subscript / `.get()` 位置，
    # M4 变异体注入的正是这种形态。
    if fname != TRANSPORT_FILE:
        read_transport = {k for k, _ in got["reads"]} & TRANSPORT
        if read_transport:
            probs.append(f"{fname}: 把传输层字段 {sorted(read_transport)} 当判决字段读"
                         f" —— 只许在 {TRANSPORT_FILE}:{sorted(TRANSPORT_FUNCS)} 里读")
    else:
        for key, func in got["reads"]:
            if key in TRANSPORT and func not in TRANSPORT_FUNCS:
                probs.append(f"{fname}: 传输字段 {key!r} 在 {func or '(模块级)'} 里被读"
                             f" —— 只许在 {sorted(TRANSPORT_FUNCS)} 里")

    # C 必须真读 + 必须真调用校验器
    read_keys = {k for k, _ in got["reads"]}
    missing = MUST_READ.get(fname, set()) - read_keys
    if missing:
        probs.append(f"{fname}: 期望读 {sorted(missing)} 但没读到 —— "
                     f"白名单成了过期豁免")
    missing_call = MUST_CALL.get(fname, set()) - got["calls"]
    if missing_call:
        probs.append(f"{fname}: 没有调用 {sorted(missing_call)} —— "
                     f"闸门绕开了契约校验（读不懂也会放行）")

    # 契约外键：只报「看起来像判官输出字段」的，避免把无关字面量当违规。
    suspect = {k for k, _ in got["reads"]} - CONTRACT - TRANSPORT
    suspicious = suspect & {"findings", "comments", "issues", "results", "items"}
    if suspicious - CONTRACT:
        probs.append(f"{fname}: 读了未登记的判决字段 {sorted(suspicious - CONTRACT)}")
    return probs


def mutation_selfcheck() -> list[str]:
    survivors: list[str] = []
    srcs = {n: p.read_text(encoding="utf-8", errors="replace")
            for n, p in TARGETS.items() if p.is_file()}

    def inject(fname: str, anchor: str, payload: str, label: str) -> None:
        src = srcs.get(fname)
        if src is None:
            survivors.append(f"{label} 无法注入（缺 {fname}）")
            return
        mutated = src.replace(anchor, payload, 1)
        if mutated == src:
            survivors.append(f"{label} 无法注入（找不到锚点 {anchor!r}，探针需同步）")
            return
        if not check(fname, mutated):
            survivors.append(f"{label} 未被抓到")

    # M1：judge 的 decide 里读 notes
    inject("gate_judge.py",
           'verdict = G.require_verdict(obj, WHO)',
           'verdict = G.require_verdict(obj, WHO)\n    _ = obj.get("notes")',
           "M1[judge 读 notes]")

    # M2：spec 的 decide 里读 reason
    inject("gate_spec.py",
           'verdict = G.require_verdict(obj, WHO)',
           'verdict = G.require_verdict(obj, WHO)\n    _ = obj.get("reason")',
           "M2[spec 读 reason]")

    # M3：删掉 llm_gate 对 schema 的读取
    inject("llm_gate.py",
           'schema = obj.get("schema")',
           'schema = "pipeline.unknown/v1"',
           "M3[llm_gate 不读 schema]")

    # M4：把传输键 content 的读取搬出 chat_json
    inject("llm_gate.py",
           'def require_schema(',
           'def _peek(envelope):\n    return envelope["choices"][0]["message"]["content"]\n\n\n'
           'def require_schema(',
           "M4[传输键越界]")
    return survivors


def main() -> int:
    all_probs: list[str] = []
    print("被审文件：")
    for fname, path in TARGETS.items():
        if not path.is_file():
            all_probs.append(f"{fname}: 文件不存在")
            print(f"  [FAIL] {fname} 不存在")
            continue
        src = path.read_text(encoding="utf-8", errors="replace")
        got = scan(src, fname)
        keys = {k for k, _ in got["reads"]}
        print(f"  {fname}: 取值键 {len(keys)} 个 → {sorted(keys)}")
        probs = check(fname, src)
        all_probs += probs
        print(f"    {'[FAIL] ' + probs[0] if probs else '[PASS] 只读声明式字段'}")

    print("\n变异自检（改坏后必须变红）：")
    surv = mutation_selfcheck()
    for s in surv:
        print(f"  [SURVIVED] {s}")
    if not surv:
        print("  [killed] M1[读 notes] / M2[读 reason] / M3[不读 schema] / "
              "M4[传输键越界] 全部被抓")

    if all_probs or surv:
        print("\n失败：新判决层的边界没被守住", file=sys.stderr)
        for p in all_probs:
            print(f"  [FAIL] {p}", file=sys.stderr)
        return 1
    print("\n全部通过：三个文件只读声明式字段，传输槽受限于 chat_json，"
          "MUST_READ 全部命中")
    return 0


if __name__ == "__main__":
    sys.exit(main())
