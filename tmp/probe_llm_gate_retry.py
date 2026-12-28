"""空 content 的诊断与「只重试一次」——判据的行为级探针。

为什么要单独一个探针：2026-12-28 的 PR #10 上，Spec 轴在 CI 真的跑起来了，
但闸门只说「模型没有给出一个 JSON 对象: Expecting value: line 1 column 1」，
**说不出为什么空**。加了 finish_reason/usage 诊断与一次 max_tokens 加倍重试后，
这两件事都必须被钉住，否则下次回归时又只剩一句「不是 JSON」。

三条断言：
  R1 空 content → 重试一次（max_tokens 加倍）→ 仍空则 Undecidable，且证据里带 finish_reason
  R2 有内容但不是 JSON → **不重试**（那是「跑成了并给出不可解析的答案」，案例法第 14 条）
  R3 有内容且是 JSON → 返回 dict，只调用一次

不联网：直接把 llm_gate._post_chat 换成假实现。
"""
import importlib.util
import pathlib
import sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = pathlib.Path(__file__).resolve().parents[1]
t = []


def ok(name, cond, detail=""):
    t.append((name, bool(cond), detail))


spec = importlib.util.spec_from_file_location("G", ROOT / "scripts" / "llm_gate.py")
G = importlib.util.module_from_spec(spec)
spec.loader.exec_module(G)

CFG = {"url": "http://127.0.0.1:1", "model": "m", "token": ""}
MSG = [{"role": "user", "content": "x"}]

# ── R1 空 content → 一次重试 → Undecidable，且证据带 finish_reason ──────
calls = []


def empty(messages, cfg, timeout, max_tokens):
    calls.append(max_tokens)
    return ("", "length", 4096)


G._post_chat = empty
err = None
try:
    G.chat_json(MSG, cfg=CFG, max_tokens=4096)
except G.Undecidable as e:
    err = str(e)
ok("R1 空 content 判 Undecidable（不返回 0/1）", err is not None, err or "(没有抛错)")
ok("R1 只重试一次，且第二次 max_tokens 加倍", calls == [4096, 8192], f"calls={calls}")
ok("R1 证据里有 finish_reason 与 completion_tokens",
   err is not None and "finish_reason=length" in err and "completion_tokens=4096" in err,
   (err or "")[:160])

# ── R2 非空但不是 JSON → 不重试 ────────────────────────────────────────
calls2 = []


def prose(messages, cfg, timeout, max_tokens):
    calls2.append(max_tokens)
    return ("这不是 JSON，只是一段散文。", "stop", 12)


G._post_chat = prose
err2 = None
try:
    G.chat_json(MSG, cfg=CFG)
except G.Undecidable as e:
    err2 = str(e)
ok("R2 有内容但不可解析 → Undecidable", err2 is not None)
ok("R2 不重试（重试只对「没跑成」）", calls2 == [4096], f"calls={calls2}")
ok("R2 证据里带前 240 字原文", err2 is not None and "这不是 JSON" in err2)

# ── R3 正常 JSON → 只调一次，返回 dict ─────────────────────────────────
calls3 = []


def good(messages, cfg, timeout, max_tokens):
    calls3.append(max_tokens)
    return ('```json\n{"schema": "s", "verdict": "ship"}\n```', "stop", 9)


G._post_chat = good
obj = G.chat_json(MSG, cfg=CFG)
ok("R3 围栏被剥掉且解析成 dict", obj == {"schema": "s", "verdict": "ship"}, repr(obj))
ok("R3 只调用一次", calls3 == [4096], f"calls={calls3}")

bad = [n for n, c, _ in t if not c]
for name, cond, detail in t:
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail and not cond else ""))
if bad:
    print(f"失败 {len(bad)} 条：{bad}")
    sys.exit(1)
print(f"全部通过：{len(t)} 条行为断言（空 content 的重试边界 + 不重试边界）")
