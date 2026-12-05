# -*- coding: utf-8 -*-
"""调试：直接定位 ROT-5 混淆串在文件里的位置与原始字节。"""
import io
import sys

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
raw = io.open(SO, "rb").read()

for nd in (b"Uqjfxj", b"uwt{nij", b"m4fuxfwf", b"aliyun.com", b"apsara"):
    idxs = []
    st = 0
    while True:
        i = raw.find(nd, st)
        if i < 0:
            break
        idxs.append(i)
        st = i + 1
        if len(idxs) >= 6:
            break
    print("=== %r hits=%d" % (nd.decode(), len(idxs)))
    for i in idxs:
        lo = max(0, i - 40)
        hi = min(len(raw), i + 140)
        blob = raw[lo:hi]
        txt = "".join(chr(b) if 32 <= b < 127 else "." for b in blob)
        dec = "".join(chr((b - 5) & 0x7F) if 32 <= b < 127 else "."
                      for b in blob)
        print("  @0x%x" % i)
        print("    RAW : %s" % txt)
        print("    ROT5: %s" % dec)
    print()
