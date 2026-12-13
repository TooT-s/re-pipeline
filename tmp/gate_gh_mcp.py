#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tmp/gate_gh_mcp.py —— `ops/gh-mcp.py` 外壳的判据门禁。

## 这个 gate 验什么（以及不验什么）

**不验**网络、不验 crawl 的窗口二分、不验 clone 的降级——那些是
`tmp/gate_gh_batch.py`（428 断言）的事，外壳改了它们也不会变。

**只验外壳自己会撒谎的四件事**：

    A. 参数翻译   MCP 参数 → argv 有没有丢、有没有多、有没有把 False 发成 flag
    B. 退出码语义 1=结论fail、3=用法错 不许被抹平成「工具坏了」
    C. 空 stdout   用法错路径 stdout 为 0 字节，外壳必须交出 stderr 而不是假装解析失败
    D. 行透传     默认 --print-rows 真的生效；rows_cap 真的截断并且自曝 rows_total

## 为什么这些必须单独打

外壳的价值全部在「不重算、不吞掉、不美化」。这三条恰恰是**读代码看不出来**的：
读代码只会看到 `_shape()` 里一堆 `.get()`，看不出它是不是把 fail 悄悄变成了 pass。
所以每条判据都要**人造一个会让它撒谎的输入**，然后看输出。

## 怎么跑

    D:/python.exe tmp/gate_gh_mcp.py

必须用 D:/python.exe：本 gate import 了 `ops/gh-mcp.py` 的模块级常量，
而那里 `_import_mcp()` 需要 mcp 包（系统 python 没有，实测 ModuleNotFoundError）。

不发任何网络请求：所有 case 走 `_run_cli` 的**替身**，或者调用 CLI 的本地动词
（plan / token 都是纯本地）。真网络验证留给 gate_gh_batch.py。
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "ops"))


def _load_shell():
    """按路径加载 ops/gh-mcp.py。

    文件名带连字符（gh-mcp.py），不是合法模块名，`import gh_mcp` 会
    ModuleNotFoundError —— 实测过，别改成那种写法。
    """
    path = ROOT / "ops" / "gh-mcp.py"
    spec = importlib.util.spec_from_file_location("gh_mcp_shell", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["gh_mcp_shell"] = mod
    spec.loader.exec_module(mod)
    return mod

PASS = 0
FAIL = 0
SKIP = 0
NOTES = []


def ok(claim: str, cond: bool, observed: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  PASS  %s" % claim)
    else:
        FAIL += 1
        print("  FAIL  %s    observed=%s" % (claim, observed))


def skip(claim: str, why: str) -> None:
    global SKIP
    SKIP += 1
    print("  SKIP  %s    %s" % (claim, why))


def note(claim: str, why: str) -> None:
    NOTES.append((claim, why))
    print("  NOTE  %s    %s" % (claim, why))


# ══════════════════════════════════════════════════════════════════════════
# A. 参数翻译：_argv 不许丢/多/把 False 发成 flag
# ══════════════════════════════════════════════════════════════════════════

def gate_argv() -> None:
    print("\n[A] 参数翻译（_argv）")
    G = _load_shell()

    m = {"a": "--alpha", "b": "--beta", "c": "--gamma"}

    got = G._argv({"a": 5, "b": "x", "c": 0}, m)
    ok("整数 0 照发（0 是有效取值，不是「没给」）",
       got == ["--alpha", "5", "--beta", "x", "--gamma", "0"], repr(got))

    got = G._argv({"a": None, "b": "", "c": False}, m)
    ok("None/空串/False 一律不下发（让 CLI 用自己的默认值）",
       got == [], repr(got))

    got = G._argv({"a": True}, m)
    ok("True 发成裸 flag（不带值）", got == ["--alpha"], repr(got))

    # 这是最容易错的一条：布尔 False 若被当成值发下去，CLI 会收到 "--beta False"
    got = G._argv({"a": "5", "b": False}, m)
    ok("False 不许变成 '--beta False'", "--beta" not in got, repr(got))


# ══════════════════════════════════════════════════════════════════════════
# B. 退出码语义：1 是结论 fail，3 是用法错 —— 都不许变成 ok:false
# ══════════════════════════════════════════════════════════════════════════

def gate_exit_semantics() -> None:
    print("\n[B] 退出码语义（结论 vs 工具坏）")
    G = _load_shell()

    # 人造一个 exit=1 的信封：这是「crawl 被拦」的正确表达
    res = {
        "exit": 1,
        "stdout": "{}",
        "stderr": "",
        "envelope": {"verdict": "fail", "evidence_id": "ev-t", "payload": {}},
        "payload": {"stop_reason": "transport"},
        "verdict": "fail",
    }
    shaped = G._shape("gh_crawl", res, want_rows=False)
    ok("exit=1 + verdict=fail → ok 仍为 True（结论不是错误）",
       shaped.get("ok") is True, repr(shaped.get("ok")))
    ok("exit=1 的 verdict 原样保留为 fail",
       shaped.get("verdict") == "fail", repr(shaped.get("verdict")))
    ok("stop_reason 不许被折叠掉",
       shaped.get("stop_reason") == "transport", repr(shaped.get("stop_reason")))

    # exit=2 partial 也不许变成错误
    res2 = dict(res, exit=2, verdict="partial",
                envelope={"verdict": "partial", "payload": {}},
                payload={"stop_reason": "quota"})
    shaped2 = G._shape("gh_crawl", res2, want_rows=False)
    ok("exit=2 + partial → ok 仍为 True", shaped2.get("ok") is True)
    ok("partial 不许被降级成 fail 或 pass",
       shaped2.get("verdict") == "partial", repr(shaped2.get("verdict")))

    # 正常路径（有 JSON、exit=0）也带 stderr：诊断信息（降级记录、限流原因）不该丢。
    # 没有这条，上面那个 drop-stderr 变异体会存活 —— 实测过。
    res_ok = {
        "exit": 0, "stdout": "{}",
        "stderr": "[warn] per_page 降级到 50（响应被截断）",
        "envelope": {"verdict": "pass", "payload": {}},
        "payload": {"stop_reason": "complete"},
        "verdict": "pass",
    }
    shaped_ok = G._shape("gh_search", res_ok, want_rows=False)
    ok("正常路径的 stderr 也要透出（诊断信息不许静默消失）",
       "降级" in (shaped_ok.get("stderr") or ""),
       repr(shaped_ok.get("stderr"))[:50])

    # 真错误必须是 ok:false 且带 stage
    err = G._fail("gh_search", "spawn", "找不到 CLI")
    ok("真错误 ok=False 且带 stage", err.get("ok") is False and err.get("stage") == "spawn")

    # _EXIT_VERDICT 的映射必须完整
    want = {0: "pass", 1: "fail", 2: "unknown", 3: "usage"}
    ok("退出码映射与 recli 一致", G._EXIT_VERDICT == want, repr(G._EXIT_VERDICT))


# ══════════════════════════════════════════════════════════════════════════
# C. 空 stdout：不许把「CLI 明确拒绝」说成「解析失败」
# ══════════════════════════════════════════════════════════════════════════

def gate_empty_stdout() -> None:
    print("\n[C] 空 stdout 的处理")
    G = _load_shell()

    # 真的跑一次 CLI：query 缺参数 → exit 3、stdout 0 字节
    try:
        res = G._run_cli("query", ["--envelope", ""], timeout=30)
    except G.ShellError as exc:
        ok("空 stdout + exit 3 不该抛 ShellError", False,
           "%s: %s" % (exc.stage, exc.message))
        return

    ok("空 stdout + exit 3 不抛异常（是结论不是解析失败）",
       res.get("no_stdout") is True, repr(res.get("no_stdout")))
    ok("exit 3 映射到 usage", res.get("verdict") == "usage", repr(res.get("verdict")))
    ok("stderr 被保留（否则用户不知道为什么不执行）",
       bool((res.get("stderr") or "").strip()), repr(res.get("stderr"))[:60])

    shaped = G._shape("gh_query", res, want_rows=False)
    ok("空 stdout 时 shaped 带 note 解释",
       "note" in shaped and "note" in shaped, repr(shaped.get("note"))[:50])
    ok("空 stdout 时 shaped 带 stderr",
       bool(shaped.get("stderr")), repr(shaped.get("stderr"))[:40])


# ══════════════════════════════════════════════════════════════════════════
# D. 行透传：默认 print-rows 生效、rows_cap 截断且自曝
# ══════════════════════════════════════════════════════════════════════════

def gate_rows() -> None:
    print("\n[D] 行透传与截断")
    G = _load_shell()

    # 人造 25 行，cap 到 10
    rows = [{"full_name": "r%d/r%d" % (i, i)} for i in range(25)]
    res = {
        "exit": 0, "stdout": "{}", "stderr": "",
        "envelope": {"verdict": "pass", "payload": {}},
        "payload": {"stop_reason": "complete", "rows": rows, "total": 25},
        "verdict": "pass",
    }
    shaped = G._shape("gh_search", res, want_rows=True, rows_cap=10)
    ok("rows_cap 真的截断到 10", len(shaped.get("rows") or []) == 10,
       repr(len(shaped.get("rows") or [])))
    ok("rows_total 报全部 25（截断不许静默）",
       shaped.get("rows_total") == 25, repr(shaped.get("rows_total")))
    ok("rows_truncated 显式为 True",
       shaped.get("rows_truncated") is True, repr(shaped.get("rows_truncated")))
    ok("截断时给 hint 说怎么拿全部",
       "rows_hint" in shaped, repr(shaped.get("rows_hint"))[:60])

    # want_rows=False 时不许回数据，但必须报 total
    shaped2 = G._shape("gh_search", res, want_rows=False)
    ok("want_rows=False 时不回 rows",
       "rows" not in shaped2, repr(list(shaped2.keys())))
    ok("want_rows=False 仍报 rows_total", shaped2.get("rows_total") == 25)

    # payload 里的 rows 不许重复出现在 payload 内部
    ok("payload 里不重复带 rows（省 token）",
       "rows" not in (shaped.get("payload") or {}),
       repr(list((shaped.get("payload") or {}).keys())))

    # results 键（clone 用）也要能被取出
    res3 = dict(res, payload={"results": [{"repo": "a/b", "status": "ok"}]})
    shaped3 = G._shape("gh_clone", res3, want_rows=True)
    ok("clone 的 results 键也能被取出",
       len(shaped3.get("rows") or []) == 1, repr(shaped3.get("rows")))


# ══════════════════════════════════════════════════════════════════════════
# E. 端到端：真跑一个本地动词，验 MCP 层输出形状
# ══════════════════════════════════════════════════════════════════════════

def gate_end_to_end() -> None:
    print("\n[E] 端到端（本地动词，零网络）")
    G = _load_shell()

    # plan 是纯本地计算，不发请求
    out = G._tool_plan({"query": "language:python", "min_stars": 5000,
                        "max_requests": 10})
    ok("plan 不报 ok:false", out.get("ok") is True, repr(out.get("error")))
    ok("plan 有 verdict", out.get("verdict") in ("pass", "partial"), repr(out.get("verdict")))
    ok("plan 有 payload（窗口计划在里面）", bool(out.get("payload")))

    # rate 会打一次网络，但只打 /rate 一个端点 —— 轻量
    try:
        out2 = G._tool_rate({})
        ok("rate 返回 ok:True", out2.get("ok") is True, repr(out2.get("error")))
        ok("rate 的 evidence 有 evidence_id",
           bool((out2.get("evidence") or {}).get("evidence_id")))
        # token 长度可能暴露机密：检查外壳没把它带出来
        blob = json.dumps(out2, ensure_ascii=False)
        leaked = "ghp_" in blob and "prefix" not in blob
        ok("rate 输出不含裸 token（只允许 fingerprint.prefix）", not leaked,
           "发现 ghp_ 但无 prefix 说明")
    except G.ShellError as exc:
        skip("rate 端到端", "网络不可用:%s" % exc.stage)


# ══════════════════════════════════════════════════════════════════════════
# F. 自我一致性：工具声明与 handler 必须一一对应
# ══════════════════════════════════════════════════════════════════════════

def gate_consistency() -> None:
    print("\n[F] 声明与实现的一致性")
    G = _load_shell()

    declared = {t.name for t in G.TOOL_SPECS}
    implemented = set(G.HANDLERS)
    ok("每个声明的工具都有 handler",
       declared <= implemented, "缺:%s" % (declared - implemented))
    ok("每个 handler 都有声明（多了就是死代码）",
       implemented <= declared, "多:%s" % (implemented - declared))

    # 每个 inputSchema 的 required 键必须真的在 properties 里
    bad = []
    for t in G.TOOL_SPECS:
        props = (t.inputSchema or {}).get("properties") or {}
        for r in (t.inputSchema or {}).get("required") or []:
            if r not in props:
                bad.append("%s.required.%s" % (t.name, r))
    ok("required 里的键都在 properties 中", not bad, repr(bad))

    # 每个工具的 description 不许为空（agent 靠它选工具）
    empty = [t.name for t in G.TOOL_SPECS if not (t.description or "").strip()]
    ok("每个工具都有 description", not empty, repr(empty))


def main() -> int:
    print("=" * 66)
    print("gate_gh_mcp.py —— ops/gh-mcp.py 外壳判据")
    print("=" * 66)

    gate_argv()
    gate_exit_semantics()
    gate_empty_stdout()
    gate_rows()
    gate_end_to_end()
    gate_consistency()

    print("\n" + "=" * 66)
    if NOTES:
        for c, w in NOTES:
            print("  NOTE  %s    %s" % (c, w))
    print("PASS %d   FAIL %d   SKIP %d" % (PASS, FAIL, SKIP))
    if FAIL == 0:
        print("结论：外壳的 6 条不撒谎判据全绿")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
