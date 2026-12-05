# -*- coding: utf-8 -*-
"""找 ROT-5（凯撒 -5）解码器。

已知：`checkPlugin` 里出现明文
  "Please provide correct license key before play, you can visit 'https://help.aliyun.com/...'"
但整个样本集里搜这串的 ROT-5 密文都是 0 命中 ——
说明密文不是静态存放，而是**运行时生成/解码**的。

ROT-5 的 arm64 典型形态：
  add wN, wM, #0xfb      (即 -5)
  或 sub wN, wM, #5
  或 循环里 ldrb / add / strb
本脚本在 .text 里统计这两种立即数的出现密度，并按函数聚合。
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"


def main():
    e = Elf(SO)
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    code = e.read_at(0, 0)  # 占位，下面按函数读
    import bisect

    # 找到可执行段的 (vaddr, bytes)
    segs = [(va, data) for va, data in []]
    # Elf.segs: (base, size, flags, data)
    exec_segs = [(b, b + s, d) for (b, s, f, d) in e.segs
                 if d and f & 1]
    if not exec_segs:
        exec_segs = [(b, b + s, d) for (b, s, f, d) in e.segs if d]

    def func_at(addr):
        i = bisect.bisect_right(starts, addr) - 1
        return starts[i] if i >= 0 else None

    stats = {}
    for lo, hi, data in exec_segs:
        n = (len(data) // 4) * 4
        for off in range(0, n, 4):
            w = struct.unpack_from("<I", data, off)[0]
            va = lo + off
            mnem = None
            # add/sub (immediate), 64/32 位：sf 0/1, op 0/1, S 0/1
            # 0x11000000 add w, 0x91000000 add x
            # 0x51000000 sub w, 0xd1000000 sub x
            if (w & 0x1F000000) == 0x11000000:
                imm = (w >> 10) & 0xFFF
                if imm >= 0x800:
                    imm -= 0x1000
                if imm in (-5, 5):
                    mnem = "add%d" % imm
            if (w & 0x1F000000) == 0x51000000:
                imm = (w >> 10) & 0xFFF
                if imm >= 0x800:
                    imm -= 0x1000
                if imm in (-5, 5):
                    mnem = "sub%d" % imm
            if not mnem:
                continue
            f = func_at(va)
            if f is None:
                continue
            stats.setdefault(f, {"add5": 0, "sub5": 0})
            if mnem.startswith("add"):
                stats[f]["add5"] += 1
            else:
                stats[f]["sub5"] += 1

    rows = [{"func": f, "addr": hex(f), "n": v["add5"] + v["sub5"],
             "add5": v["add5"], "sub5": v["sub5"]}
            for f, v in stats.items()]
    rows.sort(key=lambda r: -r["n"])
    named = {}
    for nm, va in e.syms.items():
        named.setdefault(va, nm)
    for r in rows:
        r["name"] = named.get(int(r["addr"], 16), "")
    print(json.dumps({"n": len(rows), "top": rows[:30]},
                     ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
