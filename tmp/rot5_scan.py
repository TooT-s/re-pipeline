# -*- coding: utf-8 -*-
"""全库扫 ROT-5 混淆串（本样本用凯撒位移 5 隐藏授权提示与 URL）。

判据：对每个可打印串做 rot-5 解码，若结果包含英文常见词或 http，
且原串本身不像英文，则判为混淆串。
这样能找出所有被 rot-5 藏起来的字符串，而不是只看 IDA 反编译到的那两条。
"""
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"

WORDS = ("the", "and", "for", "you", "please", "license", "error", "https",
         "http", "not", "with", "this", "that", "from", "have", "will",
         "info", "please", "provide", "correct", "before", "more", "visit",
         "api", "sdk", "key", "video", "player", "failed", "invalid",
         "unsupported", "missing", "cannot", "unable", "file", "path")

MINLEN = 12


def rot(s, n=5):
    return "".join(chr((ord(c) - n) & 0x7F) for c in s)


def wordscore(s):
    low = " %s " % s.lower()
    return sum(1 for w in WORDS if " %s" % w in low or "%s " % w in low
               or w in low)


def main():
    e = Elf(SO)
    hits = []
    # 直接扫原始字节里的可打印 run（比 pyelftools 的 strings 更全）
    raw = io.open(SO, "rb").read()
    cur = bytearray()
    start = 0
    runs = []
    for i, b in enumerate(bytearray(raw)):
        if 32 <= b < 127:
            if not cur:
                start = i
            cur.append(b)
        else:
            if len(cur) >= MINLEN:
                runs.append((start, bytes(cur)))
            cur.clear()
    if len(cur) >= MINLEN:
        runs.append((start, bytes(cur)))

    for off, b in runs:
        try:
            s = b.decode("ascii")
        except Exception:
            continue
        dec = rot(s, 5)
        sc_orig = wordscore(s)
        sc_dec = wordscore(dec)
        # 原串几乎不含英文词，解码后含较多英文词 -> rot-5 混淆
        if sc_dec >= 2 and sc_dec > sc_orig:
            hits.append({"off": hex(off), "orig": s[:150],
                         "rot5": dec[:150], "sc": sc_dec})
    hits.sort(key=lambda h: -h["sc"])
    print(json.dumps({"n": len(hits), "hits": hits[:40]},
                     ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
