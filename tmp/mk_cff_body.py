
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
with open(r"C:\\Users\\20484\\Documents\\Default Project\\tmp\\cff_positive.bin", "wb") as fh:
    fh.write(bytes(bytearray(enc)))
payload["wrote"] = r"C:\\Users\\20484\\Documents\\Default Project\\tmp\\cff_positive.bin"
print(json.dumps(payload, ensure_ascii=False))
