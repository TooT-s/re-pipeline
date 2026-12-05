
import json
payload = {}
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
N = 16
lines = []
lines.append("D0:")
for i in range(N):
    lines.append("cmp w9, #%d" % i)
    lines.append("beq L%d" % i)
lines.append("ret")
for i in range(N):
    lines.append("L%d:" % i)
    lines.append("add w1, w1, #%d" % (i + 1))
    lines.append("eor w2, w2, w1, lsl #1")
    lines.append("add w3, w1, w2")
    lines.append("b D0")

ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
bad = []
for li in range(1, len(lines) + 1):
    sub = lines[:li]
    # 标签行本身不能单独汇编，跳过纯标签的探针
    if sub[-1].endswith(":"):
        continue
    try:
        ks.asm("\n".join(sub))
    except Exception as e:
        bad.append({"line_no": li, "text": sub[-1], "err": repr(e)})
        if len(bad) >= 6:
            break
payload["bad"] = bad
payload["total_lines"] = len(lines)
try:
    enc, cnt = ks.asm("\n".join(lines))
    payload["full_ok"] = True
    payload["insns"] = cnt
    payload["bytes"] = len(enc)
    payload["hex"] = bytes(bytearray(enc)).hex()[:80]
except Exception as e:
    payload["full_ok"] = False
    payload["full_err"] = repr(e)
print(json.dumps(payload, ensure_ascii=False))
