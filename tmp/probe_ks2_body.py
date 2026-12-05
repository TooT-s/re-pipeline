
import json
payload = {"cases": []}
from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN

def try_asm(tag, src):
    ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    try:
        enc, cnt = ks.asm(src)
        payload["cases"].append({"tag": tag, "ok": True, "insns": cnt,
                                 "bytes": len(enc)})
    except Exception as e:
        payload["cases"].append({"tag": tag, "ok": False, "err": repr(e)})

try_asm("fwd-b.eq-1", "cmp w9, #0\nb.eq L0\nret\nL0:\nret")
try_asm("fwd-b.eq-2", "cmp w9, #0\nb.eq L0\ncmp w9, #1\nb.eq L1\nret\nL0:\nret\nL1:\nret")
try_asm("back-b", "D0:\nadd w1, w1, #1\nb D0")
try_asm("fwd+back", "D0:\ncmp w9, #0\nb.eq L0\nret\nL0:\nb D0")
try_asm("fwd+back x2",
        "D0:\ncmp w9, #0\nb.eq L0\ncmp w9, #1\nb.eq L1\nret\nL0:\nb D0\nL1:\nb D0")
try_asm("n16-like-small",
        "D0:\n" + "".join("cmp w9, #%d\nb.eq L%d\n" % (i, i) for i in range(4))
        + "ret\n" + "".join("L%d:\nadd w1, w1, #%d\nb D0\n" % (i, i + 1) for i in range(4)))
try_asm("n16-full",
        "D0:\n" + "".join("cmp w9, #%d\nb.eq L%d\n" % (i, i) for i in range(16))
        + "ret\n" + "".join("L%d:\nadd w1, w1, #%d\nb D0\n" % (i, i + 1) for i in range(16)))
try_asm("n16-full-seq",
        "D0:\n" + "".join("cmp w9, #%d\nb.eq L%d\n" % (i, i) for i in range(16))
        + "ret\n"
        + "".join("L%d:\nadd w1, w1, #%d\neor w2, w2, w1, lsl #1\nadd w3, w1, w2\nb D0\n"
                  % (i, i + 1) for i in range(16)))
print(json.dumps(payload, ensure_ascii=False, indent=1))
