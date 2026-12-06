#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: recli._decode 在混合编码流上是否保住多数派。

## 为什么这条判据必须存在

2026-12-06 现场：capa 超时告警是一句完整的 UTF-8 中文，中间夹了一个非 UTF-8
字节。旧 `_decode` 是「第一个 strict 解通的就用」，utf-8 整体失败后改用 cp936，
结果**整句** UTF-8 中文被当成 GBK 解成一串看不懂的乱码（形如 `瓒呮椂锛` 后面
跟着代理字符残片）—— 一个字节的
坏，赔掉整段文本，而且形态看起来像「我们的中文输出有问题」，不像「数据里有坏字节」。

新实现改成「按 U+FFFD 个数择优」，所以这里要三段：

  A  纯 UTF-8 中文        -> 原样还原，0 个替换符
  B  纯 GBK 中文          -> 原样还原（这台机器上 IDA/Ghidra/jadx 的本地化输出）
  C  混合流（UTF-8 中文 + 1 个坏字节）-> 中文必须保住，坏字节以 \\xNN 显式出现
  D  阴性对照：故意声明 latin-1 优先时，C 段应当**判失败** —— 证明本 gate 会因为
     选错编码而变红，而不是恒绿

判据取「中文子串是否原样出现」+「\\ufffd 计数」，不取整体字符串相等 ——
坏字节那一位的表示方式不是本 gate 要规定的东西。
"""
from __future__ import annotations

import os
import sys

OPS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ops")
# 变异测试要能把 recli 换成副本，所以搜索路径必须可覆盖。
# 硬编码 OPS 会让 gate_decode_selfcheck.py 的变异永远测真实文件（b104 已踩过一次）。
OPS = os.environ.get("RECLI_DIR") or OPS
sys.path.insert(0, OPS)
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

import recli                                                     # noqa: E402

RESULTS = []


def check(name, ok, detail):
    RESULTS.append({"name": name, "ok": bool(ok), "detail": detail})
    print("[%s] %-48s %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok


def main():
    # ── A 纯 UTF-8 ────────────────────────────────────────────────
    cn = "超时未跑完不是没有能力"
    raw = cn.encode("utf-8")
    got = recli._decode(raw)
    check("A 纯 UTF-8 中文原样还原",
          got == cn and got.count("\ufffd") == 0,
          "得到 %r" % got[:40])

    # ── B 纯 GBK ──────────────────────────────────────────────────
    raw = cn.encode("gbk")
    got = recli._decode(raw)
    check("B 纯 GBK 中文原样还原",
          got == cn and got.count("\ufffd") == 0,
          "得到 %r" % got[:40])

    # ── C 混合流：UTF-8 中文 + 1 个孤立坏字节 ─────────────────────
    # 0x81 在 GBK 里是合法的前导字节，但它会把后面的 UTF-8 字节吃成乱码；
    # 在 UTF-8 里它是非法首字节。这正是现场那种「夹一个坏字节」的形态。
    raw = cn[:6].encode("utf-8") + b"\x81" + cn[6:].encode("utf-8")
    got = recli._decode(raw)
    head, tail = cn[:6], cn[6:]
    kept_cn = (head in got) and (tail in got)
    # 坏字节必须以可见形式留下（\x81），不能变成 U+FFFD 冒充真实字符。
    # 注意：这里必须写 chr(0xDC81) 而不是字面量转义 —— Python 会把它解析成
    # 孤立代理字符，整个模块 import 时直接 UnicodeEncodeError（本次踩过两次）。
    SURROGATE_81 = chr(0xDC81)
    explicit = ("\\x81" in got) or (SURROGATE_81 in got) or ("\x81" in got)
    check("C 混合流保住 UTF-8 中文多数派", kept_cn,
          "中文头=%s 中文尾=%s 结果=%r" % (head in got, tail in got, got[:60]))
    check("C2 坏字节显式可见（不冒充字符）", explicit,
          "含 \\x81 或代理字符: %r" % (got[:60],))

    # ── D 阴性对照：把编码链限制成 latin-1，C 段必须失败 ──────────
    saved = recli._DECODE_CHAIN
    try:
        recli._DECODE_CHAIN = ("latin-1",)
        got_bad = recli._decode(cn.encode("utf-8"))
        ctl_failed = (got_bad != cn)
    finally:
        recli._DECODE_CHAIN = saved
    check("D 阴性对照：错选编码时判据确实变红", ctl_failed,
          "latin-1 误读 UTF-8 得到 %r（期望 != 原文）" % got_bad[:40])

    # ── E 空值与 None 不炸 ────────────────────────────────────────
    check("E None/空字节串返回空串",
          recli._decode(None) == "" and recli._decode(b"") == "",
          "ok")

    bad = [r for r in RESULTS if not r["ok"]]
    print("-" * 78)
    print("pass=%d fail=%d (总 %d)"
          % (len(RESULTS) - len(bad), len(bad), len(RESULTS)))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
