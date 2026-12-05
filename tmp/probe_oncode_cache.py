# -*- coding: utf-8 -*-
"""on_code 里 285241 次 mem_read 只为判 br/ret —— 地址会重复吗？

若重复率高，用 dict 缓存 address -> 是否分支 就能省掉绝大部分 mem_read。
用真实 sweep 跑的地址序列来测（不改生产代码，只记地址）。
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

# 抓一次真实运行的地址序列
seq = []


def capture(uc, address, size, _):
    seq.append(address)


uc = L.build_uc(e, 20000, 0)
from unicorn import UC_HOOK_CODE  # noqa: E402
uc.hook_add(UC_HOOK_CODE, capture)
cands = [(n, a) for n, a in sorted(e.syms.items(), key=lambda x: x[1])][:40]
for _n, a in cands:
    try:
        uc.emu_start(a, L.SENTINEL, count=20000)
    except Exception:
        pass
    seq.append(0)  # 分隔

real = [a for a in seq if a]
print("抓到指令地址 = %d" % len(real))
print("唯一地址     = %d" % len(set(real)))
print("重复率       = %.1f%%" % (100.0 * (1 - len(set(real)) / max(1, len(real)))))

# 缓存方案：dict 查不到才 mem_read
uc2 = L.build_uc(e, 20000, 0)
cache = {}
BR_MASK, BR_BASE, RET_BASE = 0xFFFFFC1F, 0xD61F0000, 0xD65F0000


def uncached():
    n = 0
    for a in real:
        w = struct.unpack("<I", uc2.mem_read(a, 4))[0]
        if (w & BR_MASK) in (BR_BASE, RET_BASE):
            n += 1
    return n


def cached():
    n = 0
    c = cache
    for a in real:
        v = c.get(a)
        if v is None:
            w = struct.unpack("<I", uc2.mem_read(a, 4))[0]
            v = (w & BR_MASK) in (BR_BASE, RET_BASE)
            c[a] = v
        if v:
            n += 1
    return n


b_u = b_c = 1e9
for _ in range(3):
    t0 = time.perf_counter(); uncached(); b_u = min(b_u, time.perf_counter() - t0)
    t0 = time.perf_counter(); cached(); b_c = min(b_c, time.perf_counter() - t0)
print()
print("无缓存 = %6.3f s" % b_u)
print("dict   = %6.3f s  (%.2fx)" % (b_c, b_u / b_c))
