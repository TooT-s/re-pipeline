
import json
payload = {}
_ks = None
try:
    from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
    _ks = (Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    payload["keystone"] = "ok"
except Exception as e:
    payload["keystone_err"] = repr(e)

N = 16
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
        with open(r"C:\\Users\\20484\\Documents\\Default Project\\tmp\\cff_positive.bin", "wb") as fh:
            fh.write(data)
        payload["n_states"] = N
        payload["asm_insn_count"] = cnt
        payload["bytes"] = len(data)
        payload["wrote"] = r"C:\\Users\\20484\\Documents\\Default Project\\tmp\\cff_positive.bin"
        payload["asm_preview"] = src.split("\n")[:6]
    except Exception as e:
        payload["asm_err"] = repr(e)
        payload["src"] = src[:1200]
else:
    payload["asm_err"] = "keystone unavailable"
print(json.dumps(payload, ensure_ascii=False))
