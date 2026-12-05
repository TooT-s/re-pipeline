# -*- coding: utf-8 -*-
"""打印 build_uc 分配到的 PLT 桩名，定位 base64enc 的真实实现落在哪个外部符号。"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf, build_uc  # noqa: E402

WANT = [0xca550, 0xca9b0, 0xcc960, 0xc9920, 0xc7eb0, 0xcca50,
        0xc8b70, 0xcb7d0, 0xcb4b0, 0xc8680]

path = sys.argv[1] if len(sys.argv) > 1 else \
    r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
e = Elf(path)
uc = build_uc(e, 100)
st = uc.reloc_stats
print("stats:", {k: v for k, v in st.items() if k != "stubs"})
stubs = st.get("stubs") or {}
print("stub count:", len(stubs))
for a in WANT:
    print("  0x%-7x -> %s" % (a, stubs.get(a) or stubs.get(str(a)) or stubs.get(hex(a)) or "<none>"))

# 顺便看看有没有名字里带 base64 的
hits = {k: v for k, v in stubs.items() if "64" in str(v).lower() or "b64" in str(v).lower()}
print("base64-ish stubs:", json.dumps({hex(int(k)): v for k, v in hits.items()},
                                      ensure_ascii=False)[:800])
