# -*- coding: utf-8 -*-
"""gate 1：reloc 统计与改动前基线逐项比对。

改动前实测基线（master 分支 probe_reloc_plan.py 输出）：
  libSmartPlayer.so  internal=0   relative=39469 extern=364  (共 39833)
  libflutter.so      internal=5   relative=37096 extern=526  (共 37627)
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as L  # noqa: E402

BASE = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a")
EXPECT = {
    "libSmartPlayer.so": (0, 39469, 364),
    "libflutter.so": (5, 37096, 526),
}

ok = True
for name, (ei, er, ex) in EXPECT.items():
    p = os.path.join(BASE, name)
    if not os.path.exists(p):
        print("%-20s MISSING" % name)
        ok = False
        continue
    e = L.Elf(p)
    # 冷：第一次（含解析，计入 plan 缓存）
    t0 = time.perf_counter()
    uc1 = L.build_uc(e, 20000, 0)
    t_cold = time.perf_counter() - t0
    s1 = dict(uc1.reloc_stats)
    # 热：第二次（plan 已缓存）
    t0 = time.perf_counter()
    uc2 = L.build_uc(e, 20000, 0)
    t_hot = time.perf_counter() - t0
    s2 = dict(uc2.reloc_stats)

    got = (s2.get("internal"), s2.get("relative"), s2.get("extern"))
    same = got == (ei, er, ex)
    same_both = (s1.get("internal"), s1.get("relative"), s1.get("extern")) == got
    errs = list(s1.get("errors") or []) + list(s2.get("errors") or [])
    print("%-20s 期望(%d,%d,%d) 实得(%d,%d,%d) %s | 冷%7.1fms 热%7.1fms (%.1fx) | errors=%s"
          % (name, ei, er, ex, got[0], got[1], got[2],
             "PASS" if same else "FAIL", t_cold * 1000, t_hot * 1000,
             t_cold / t_hot if t_hot else 0, errs or "none"))
    ok = ok and same and same_both and not errs
    # 桩集合必须完全一致（名字 + 地址）
    if s1.get("stubs") != s2.get("stubs"):
        print("   FAIL 桩集合不一致")
        ok = False

print()
print("GATE 1 = %s" % ("PASS" if ok else "FAIL"))
sys.exit(0 if ok else 1)
