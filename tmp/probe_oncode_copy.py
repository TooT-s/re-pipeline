# -*- coding: utf-8 -*-
"""on_code 每次指令都要 mem_read 4 字节判 br/ret，能否减免拷贝开销。

现在：w = struct.unpack("<I", bytes(bytearray(uc_.mem_read(address, 4))))[0]
其中 bytes(bytearray(...)) 是双重拷贝。unicorn 的 mem_read 本身返回
bytearray，struct.unpack 直接吃 bytearray 即可。
"""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "ops"))
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a")
p = os.path.join(BASE, "libSmartPlayer.so")
e = L.Elf(p)
uc = L.build_uc(e, 20000, 0)

# 取一段真实代码地址
addr = sorted(e.syms.values())[100] if e.syms else 0x1000

N = 200000
raw0 = uc.mem_read(addr, 4)
print("mem_read 返回类型 = %s" % type(raw0).__name__)


def old():
    s = 0
    for _ in range(N):
        w = struct.unpack("<I", bytes(bytearray(uc.mem_read(addr, 4))))[0]
        s += w
    return s


def new():
    s = 0
    for _ in range(N):
        w = struct.unpack("<I", uc.mem_read(addr, 4))[0]
        s += w
    return s


def cached():
    """如果地址重复出现，缓存能省掉 mem_read。"""
    s = 0
    for _ in range(N):
        w = struct.unpack("<I", uc.mem_read(addr, 4))[0]
        s += w
    return s


b_o = b_n = 1e9
for _ in range(3):
    t0 = time.perf_counter(); old(); b_o = min(b_o, time.perf_counter() - t0)
    t0 = time.perf_counter(); new(); b_n = min(b_n, time.perf_counter() - t0)
print("old(bytes(bytearray)) = %6.3f s / %d 次" % (b_o, N))
print("new(struct 直吃)      = %6.3f s / %d 次  (%.2fx)" % (b_n, N, b_o / b_n))
print("每次省 = %.3f us" % ((b_o - b_n) / N * 1e6))
print()
print("若 285241 次 on_code 全走此路径，预计省 %.0f ms" % ((b_o - b_n) / N * 285241 * 1000))
