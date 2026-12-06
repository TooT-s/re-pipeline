#!/usr/bin/env python
"""gate: caps{returned,total,truncated} 必须是可用的截断信号。

为什么值得单开一个 gate
──────────────────────
b8c9516 证明了「同一契约的第二份实现会各自腐烂」。caps 这块是同一类，而且
更糟：它不只是分叉，两个字段本身**量的不是同一个东西**，于是怎么读都是错的。

  · ops/recli.py:925   caps.returned = len(self._assertions)   ← 断言条数
  · ops/recli.py:878   caps.total    = cap(total) 的入参        ← 记录条数
  · ops/revidence.ps1:188-189  returned 与 total **都**是断言条数

同一个字段名在 Python 与 PowerShell 两份参考实现里语义相反（记录数 vs 断言数）。
而 returned(断言) 与 total(记录) 放在一起比较，任何"是否截断"的推导都不成立。

真实后果（本 gate 的判据就是这个）：对
  corpus/native/arm64-v8a/com.github.gschwind.fiddle_assistant__libnative-lib.so
  cli-ghidra funcs --limit 3  → 信封写 total=3 / truncated=false / verdict=pass
而同一文件不限 limit 时实际有 376 个函数。消费者读到的是「这个二进制有 3 个函数」，
一句确定但错误的话 —— 这不是 unknown，是假信息。

更大的结构问题：`ev.truncated()` 全仓 0 个调用点，caps.truncated **永远为 false**。
截断在这套信封里是**不可表达的**。

gate 分三段，全部用真实后端跑，不用 mock：
  C1  截断必须可见：limit 远小于总量时，caps 必须能让人看出"这不是全部"
  C2  total 的语义必须唯一：Python 与 PowerShell 两实现指向同一个量
  C3  真值核对：不限 limit 的总量，必须与 C1 里信封声称的量对得上

跑法：python tmp/gate_caps_contract.py
退出：0 全过 / 1 有 fail
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(
    ROOT, "corpus/native/arm64-v8a/"
          "com.github.gschwind.fiddle_assistant__libnative-lib.so")
BACKEND = "cli-ghidra"          # 最严格的那个：它的 evaluate 有 ev.cap()
LIMIT = 3

_results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    _results.append((name, bool(ok), detail))
    print("[%s] %-58s %s" % ("PASS" if ok else "FAIL", name, detail))
    return bool(ok)


def run(limit: int | None) -> dict:
    args = {"binary": SAMPLE}
    if limit is not None:
        args["limit"] = limit
    p = subprocess.run(
        [sys.executable, os.path.join(ROOT, "ops/cli_backends.py"),
         "call", BACKEND, "funcs", json.dumps(args)],
        capture_output=True, timeout=1800, cwd=ROOT)
    return json.loads(p.stdout.decode("utf-8"))


def main() -> int:
    if not os.path.isfile(SAMPLE):
        print("样本不存在: %s" % SAMPLE)
        return 1

    # ── 真值：不限 limit 时到底有多少 ────────────────────────────────
    full = run(None)
    fj = full.get("json") or {}
    fpay = fj.get("payload") or {}
    n_true = len(fpay.get("functions") or [])
    print("真值（不限 limit）: %d 个函数, caps=%s\n" % (n_true, fj.get("caps")))

    # ── C3: 真值必须与"全量"那次信封声称的量一致 ────────────────────
    fcaps = fj.get("caps") or {}
    check("C3 全量那次的 caps.total 等于真实总数",
          fcaps.get("total") == n_true,
          "caps.total=%s 真值=%d" % (fcaps.get("total"), n_true))

    # ── C1: 截断必须可见 ────────────────────────────────────────────
    part = run(LIMIT)
    pj = part.get("json") or {}
    ppay = pj.get("payload") or {}
    pcaps = pj.get("caps") or {}
    n_got = len(ppay.get("functions") or [])

    # C1a: 一一切断的证据 —— 缺了 (n_true - n_got) 条
    check("C1a 前置：这次确实截断了",
          n_got < n_true,
          "返回 %d / 总数 %d（缺 %d）" % (n_got, n_true, n_true - n_got))

    # C1b: truncated 标志必须为真。当前 0 个 ev.truncated() 调用点 → 恒 false
    check("C1b caps.truncated 能为真（截断可被表达）",
          pcaps.get("truncated") is True,
          "caps.truncated=%s" % pcaps.get("truncated"))

    # C1c: caps.total 不得把"本次返回数"当成"上游总量"
    #      —— 这是最伤的一条：它把 unknown 伪装成 known
    check("C1c 截断时 caps.total 不等于本次返回条数（不伪装成 known）",
          pcaps.get("total") != n_got,
          "caps.total=%s 本次返回=%d" % (pcaps.get("total"), n_got))

    # C1d: 若 total 仍声称是已知值，那它必须是真的总量
    if pcaps.get("total") is not None:
        check("C1d 已知的 caps.total 必须等于真实总量",
              pcaps.get("total") == n_true,
              "caps.total=%s 真值=%d" % (pcaps.get("total"), n_true))

    # ── C2: total 语义唯一（Python vs PowerShell 两实现）────────────
    py_src = open(os.path.join(ROOT, "ops/recli.py"),
                  encoding="utf-8", errors="replace").read()
    ps_src = open(os.path.join(ROOT, "ops/revidence.ps1"),
                  encoding="utf-8", errors="replace").read()

    m_py = re.search(r'"total":\s*(self\._total[^,\n]*)', py_src)
    py_total = m_py.group(1).strip() if m_py else "<未找到>"
    m_ps = re.search(r'total\s*=\s*(\$caseObj\.total_assertions|\$[^\s#]+)', ps_src)
    ps_total = m_ps.group(1).strip() if m_ps else "<未找到>"

    # Python: self._total 由 cap() 喂记录数；PowerShell: total_assertions 是断言数
    py_is_assertions = "_assertions" in py_total or "total_assertions" in py_total
    ps_is_assertions = "total_assertions" in ps_total
    check("C2 两实现的 caps.total 量同一个东西（不一个记录数一个断言数）",
          py_is_assertions == ps_is_assertions,
          "py=%s(断言?%s)  ps=%s(断言?%s)"
          % (py_total, py_is_assertions, ps_total, ps_is_assertions))

    # ── C4: 全部「有限量」动词都必须能表达截断 ───────────────────────
    #
    # 前面几段只测 funcs。可这一轮实际在 funcs/strings/data/types/insns/
    # datatypes/names/comments **七类**动词上都找到了同一缺陷 —— 逐个人肉
    # 测是抓不全的。这里改成扫一遍：凡是有 --limit 的动词，limit 小于真实
    # 总量时 caps 必须能表达（truncated 为 True，或 total 明显大于 returned）。
    print()
    print("── C4: 有限量的动词逐个验截断可表达 ──")
    CASES = [
        ("cli-bn",     "strings",   5, {"binary": SAMPLE}),
        ("cli-bn",     "data",      5, {"binary": SAMPLE}),
        ("cli-bn",     "types",     5, {"binary": SAMPLE}),
        ("cli-idalib", "names",     5, {"binary": SAMPLE}),
        ("cli-idalib", "strings",   5, {"binary": SAMPLE}),
        ("cli-idalib", "comments",  5, {"binary": SAMPLE}),
        ("cli-idalib", "types",     5, {"binary": SAMPLE}),
        ("cli-ghidra", "datatypes", 5, {"binary": SAMPLE, "kind": "struct"}),
        ("cli-ghidra", "insns",     3, {"binary": SAMPLE, "target": "transform"}),
    ]
    for be, verb, lim, base in CASES:
        args = dict(base)
        args["limit"] = lim
        try:
            p2 = subprocess.run(
                [sys.executable, os.path.join(ROOT, "ops/cli_backends.py"),
                 "call", be, verb, json.dumps(args)],
                capture_output=True, timeout=1800, cwd=ROOT)
            j2 = (json.loads(p2.stdout.decode("utf-8")).get("json") or {})
        except Exception as exc:
            check("C4 %s/%s 可用" % (be, verb), False, "EXC %s" % exc)
            continue
        c = j2.get("caps") or {}
        pay = j2.get("payload") or {}
        exp = pay.get("matched") or pay.get("total") or pay.get("function_count")
        trunc = c.get("truncated")
        # 可表达 = truncated 明确为 True，或者 total 明确大于 returned
        expressible = (trunc is True) or (
            isinstance(c.get("total"), int) and isinstance(c.get("returned"), int)
            and c["total"] > c["returned"])
        if trunc is None and c.get("total") is None and c.get("returned") is None:
            # 三个都 None = 驱动确实没报量，属诚实未知，不算 fail
            check("C4 %s/%-9s 未知即未知（不伪装）" % (be, verb), True,
                  "caps 全 None")
        else:
            check("C4 %s/%-9s 截断可表达" % (be, verb), expressible,
                  "caps=%s" % (c,))

    # ── 汇总 ───────────────────────────────────────────────────────
    npass = sum(1 for _, ok, _ in _results if ok)
    nfail = len(_results) - npass
    print("-" * 78)
    print("pass=%d fail=%d (总 %d)" % (npass, nfail, len(_results)))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
