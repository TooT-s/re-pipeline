# -*- coding: utf-8 -*-
"""未完成项 2：给 IDA 的 CFF 判定标准补阳性对照。

做法（不需要 C 编译器）：
  用 keystone 直接汇编一段**已知必然是控制流平坦化**的 arm64 机器码：
    一个 dispatcher 循环，状态变量 state 取 0..N-1，
    每个状态块结尾 `b dispatcher`，dispatcher 用 cmp/b.eq 链分派。
  这正是 CFF 的定义形状 —— 所有块汇入同一个 hub，hub_fan_in_ratio 应接近 1。

然后喂给 cli-ida deobf，看同一套判据在「真 CFF」上是否给高分。
若给高分 → 判据有阳性对照，之前的阴性结论可信；
若不给   → 判据是坏的，之前所有「不是 CFF」的结论都要推翻。

keystone 只在 idat.exe 里可用（宿主 D:\python.exe 无），所以整段在
cli-ida script 里跑：脚本负责汇编 + 写文件，再单独调 deobf 验证。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))

OUT_SO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cff_positive.bin")
BODY = r'''
import json
payload = {}
try:
    from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
except Exception as e:
    payload["keystone_err"] = str(e)
    print(json.dumps(payload, ensure_ascii=False))
    raise SystemExit(0)

# 手工构造一个 8 状态的控制流平坦化函数体（arm64，位置无关的简化版）
# 布局（字节偏移即地址低 3 位）：
#   0x00 dispatcher: cmp w0, #0 ; b.eq c0 ; cmp w0,#1 ; b.eq c1 ; ... ; ret
#   每个 ci: 若干算术指令 ; b dispatcher
N = 8
asm = []
# dispatcher
for i in range(N):
    asm.append("cmp w0, #%d" % i)
    asm.append("b.eq L%d" % i)
asm.append("ret")
# 状态块：每块 4 条算术 + 回到 dispatcher
for i in range(N):
    asm.append("L%d:" % i)
    asm.append("add w1, w1, #%d" % (i + 1))
    asm.append("eor w2, w2, w1, lsl #1")
    asm.append("lsl w3, w1, #%d" % (i % 4))
    asm.append("sub w4, w3, w2")
    asm.append("add w5, w4, w1")
    asm.append("b D")
asm.append("D:")
asm.append("cmp w0, #0")
asm.append("b.eq L0")
asm.append("ret")

src = "\n".join(asm)
try:
    ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    enc, cnt = ks.asm(src)
except Exception as e:
    payload["asm_err"] = str(e)
    payload["src"] = src[:600]
    print(json.dumps(payload, ensure_ascii=False))
    raise SystemExit(0)

payload["asm_insn_count"] = cnt
payload["bytes"] = len(enc)
payload["hex"] = bytes(bytearray(enc)).hex()
payload["placeholder"] = True
with open(r"__OUT_BIN__", "wb") as fh:
    fh.write(bytes(bytearray(enc)))
payload["wrote"] = r"__OUT_BIN__"
print(json.dumps(payload, ensure_ascii=False))
'''.replace("__OUT_BIN__", OUT_SO.replace("\\", "\\\\"))


def main():
    import cli_backends as C
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mk_cff_body.py")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(BODY)
    # script 动词需要一个 binary 占位；用同一个 .so 即可（脚本不读它）
    SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
    r = C.cli_call("cli-ida", "script", {"binary": SO, "target": p, "timeout": 900})
    j = r.get("json") or {}
    print("ok", r.get("ok"))
    for k in ("keystone_err", "asm_err", "asm_insn_count", "bytes", "wrote"):
        if k in j:
            print("  %-16s %s" % (k, j[k]))
    print("  size_on_disk", os.path.getsize(OUT_SO) if os.path.isfile(OUT_SO) else "MISSING")
    if j.get("hex"):
        print("  hex_head", j["hex"][:120])
    if not r.get("ok"):
        print("tail", (r.get("stderr_tail") or "")[:500])


if __name__ == "__main__":
    main()
