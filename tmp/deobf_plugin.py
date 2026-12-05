# -*- coding: utf-8 -*-
"""解 checkPlugin 里的两条混淆串。

候选（IDA 从 .rodata 直接读出的原文）：
S1 = Uqjfxj%uwt{nij%htwwjhy%qnhjsxj%pj~%gjktwj%uqf~1%~tz%hfs%{nxny%,myyux?44mjqu3fqn~zs3htr4
S2 = m4fuxfwf2{nide2xip4zxjw2lznide4qnhjsxj4,%ktw%rtwj%nskt3

试：ROT-N（ASCII 位移）、异或单字节、ROT 后再异或。
目标：出现 license / invalid / before / play / help / error / https:// 等词。
"""
import json
import re
import sys

S1 = ("Uqjfxj%uwt{nij%htwwjhy%qnhjsxj%pj~%gjktwj%uqf~1%~tz%hfs%{nxny"
      "%,myyux?44mjqu3fqn~zs3htr4")
S2 = ("m4fuxfwf2{nijt2xip4zxjw2lznij4qnhjsxj4,%ktw%rtwj%nskt3")

WORDS = ("license", "invalid", "before", "https", "error", "please",
         "expired", "premium", "basic", "sdk", "verify", "key")


def score(s):
    low = s.lower()
    return sum(low.count(w) for w in WORDS)


def show(tag, s):
    sc = score(s)
    if sc > 0:
        printable = sum(1 for c in s if 32 <= ord(c) < 127)
        print("  [%s] score=%d printable=%d/%d" % (tag, sc, printable,
                                                   len(s)))
        print("      %r" % s)
        return True
    return False


def main():
    print("=== S1 ROT-N ===")
    for n in range(1, 26):
        t = "".join(chr((ord(c) - n) & 0x7F) if c != " " else c for c in S1)
        show("S1 rot-%d" % n, t)
    print("=== S1 XOR single byte ===")
    for k in range(1, 256):
        t = "".join(chr(ord(c) ^ k) for c in S1)
        show("S1 xor-%02x" % k, t)
    print("=== S2 ROT-N ===")
    for n in range(1, 26):
        t = "".join(chr((ord(c) - n) & 0x7F) if c != " " else c for c in S2)
        show("S2 rot-%d" % n, t)
    print("=== S2 XOR single byte ===")
    for k in range(1, 256):
        t = "".join(chr(ord(c) ^ k) for c in S2)
        show("S2 xor-%02x" % k, t)

    # 观察：S1 里 '%' 很可能是空格（0x25 = ' ' + 4？）试 rot-4
    print("=== 手工：S1 每个字符 -4 ===")
    t = "".join(chr(ord(c) - 4) for c in S1)
    print("   %r" % t)
    print("=== 手工：S1 每个字符 +4 ===")
    t = "".join(chr(ord(c) + 4) for c in S1)
    print("   %r" % t)


if __name__ == "__main__":
    main()
