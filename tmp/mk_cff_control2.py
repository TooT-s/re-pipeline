# -*- coding: utf-8 -*-
"""重造 CFF 阳性对照（v2）。

v1 的错：dispatcher 在 0x00 却没有标号可跳，状态块末尾 `b D` 跳的是**末尾另一个
小分派块**，而那个块只回落到 L0 → 只有 L0 能回到 dispatcher，结构退化成普通
if-else 链，`hub_fan_in_ratio=0.0`、`dispatchers=[]`。

v2 正确形状（CFF 的定义）：
    D0:                     ← 8 个状态块全部跳回这里，入度 = 8
        cmp w0,#0 ; b.eq L0
        cmp w0,#1 ; b.eq L1
        ...                 ← 展开的 switch（也可用 br 跳表，但 IDA 对
        ret                    展开链更好建 CFG）
    L0: <arith> ; b D0
    L1: <arith> ; b D0
    ...
每个 L_i 有 2 条入边（D0 的 b.eq + 无），但 D0 有 8 条入边 → hub=D0，
only_hub_blocks=8，n_blocks≈8+8=16..18 → 但判据要求 n_blocks>=20。

所以 N 要调大：N=16 时 blocks ≈ 16(状态) + 16*2(cmp+b.eq 各成块) + 1 ≈ 49。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))

N_STATES = 16
OUT_BIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cff_positive.bin")

BODY = r'''
import json
payload = {}
_ks = None
try:
    from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
    _ks = (Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    payload["keystone"] = "ok"
except Exception as e:
    payload["keystone_err"] = repr(e)

N = __N__
asm = []
asm.append("D0:")
for i in range(N):
    asm.append("cmp w9, #%d" % i)
    asm.append("b.eq L%d" % i)
asm.append("ret")
for i in range(N):
    asm.append("L%d:" % i)
    asm.append("add w1, w1, #%d" % (i + 1))
    asm.append("eor w2, w2, w1, lsl #1")
    asm.append("add w3, w1, w2")
    asm.append("b D0")

src = "\n".join(asm)
payload["src_lines"] = len(asm)
if _ks is not None:
    try:
        Ks_, A_, M_ = _ks
        ks = Ks_(A_, M_)
        enc, cnt = ks.asm(src)
        data = bytes(bytearray(enc))
        with open(r"__OUT__", "wb") as fh:
            fh.write(data)
        payload["n_states"] = N
        payload["asm_insn_count"] = cnt
        payload["bytes"] = len(data)
        payload["wrote"] = r"__OUT__"
        payload["asm_preview"] = src.split("\n")[:6]
    except Exception as e:
        payload["asm_err"] = repr(e)
        payload["src"] = src[:1200]
else:
    payload["asm_err"] = "keystone unavailable"
print(json.dumps(payload, ensure_ascii=False))
'''.replace("__N__", str(N_STATES)).replace("__OUT__", OUT_BIN.replace("\\", "\\\\"))


def main():
    import cli_backends as C
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mk_cff_body2.py")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(BODY)
    SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
    r = C.cli_call("cli-ida", "script", {"binary": SO, "target": p, "timeout": 900})
    j = r.get("json") or {}
    print("ok", r.get("ok"))
    for k in ("keystone_err", "asm_err", "n_states", "asm_insn_count", "bytes"):
        if k in j:
            print("  %-16s %s" % (k, j[k]))
    print("  on_disk", os.path.getsize(OUT_BIN) if os.path.isfile(OUT_BIN) else "MISSING")
    if j.get("asm_preview"):
        print("  preview", j["asm_preview"])
    if not r.get("ok"):
        print("tail", (r.get("stderr_tail") or "")[:500])


if __name__ == "__main__":
    main()
