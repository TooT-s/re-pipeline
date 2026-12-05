# -*- coding: utf-8 -*-
"""在 .so 原始字节里找 SLS endpoint 的模板串并打印上下文。

模拟只给出 'cn-h' / 'angzhou.' / 'log.aliy' 三片，说明真实串是
运行时用 snprintf 拼的。模板必然在 .rodata 里，形如
    cn-%s.log.aliyuncs.com
    %s.log.aliyuncs.com
本脚本按字节搜 'log.aliy' / 'aliyuncs' / 'cn-h' 并打印 ±96 字节。
"""
import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402

NEEDLES = [b"log.aliy", b"aliyuncs", b"cn-h", b"-intranet", b"logstores",
           b"putlogs", b"%s.%s", b"project", b"logstore"]


def main():
    path = sys.argv[1]
    raw = io.open(path, "rb").read()
    e = Elf(path)
    loadmap = e.loadmap()

    def off2va(off):
        for lo, hi, va in loadmap:
            if lo <= off < hi:
                return va + (off - lo)
        return None

    for nd in NEEDLES:
        idxs = []
        start = 0
        while True:
            i = raw.find(nd, start)
            if i < 0:
                break
            idxs.append(i)
            start = i + 1
            if len(idxs) >= 8:
                break
        print("=== %-12s hits=%d" % (nd.decode(), len(idxs)))
        for i in idxs:
            lo = max(0, i - 96)
            hi = min(len(raw), i + 128)
            blob = raw[lo:hi]
            txt = "".join(chr(b) if 32 <= b < 127 else "." for b in blob)
            va = off2va(i)
            print("   @%s off=0x%x" % (hex(va) if va else "-", i))
            print("     ...%s..." % txt)
        print()


if __name__ == "__main__":
    main()
