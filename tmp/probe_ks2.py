# -*- coding: utf-8 -*-
"""定位 keystone KsError(539) 的真正原因：逐变体试。"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))

BODY = r'''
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
'''


def main():
    import cli_backends as C
    p = os.path.join(HERE, "probe_ks2_body.py")
    open(p, "w", encoding="utf-8").write(BODY)
    SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
    r = C.cli_call("cli-ida", "script", {"binary": SO, "target": p, "timeout": 900})
    j = r.get("json") or {}
    for c in (j.get("cases") or []):
        print("%-14s ok=%-5s %s" % (c["tag"], c["ok"],
                                    ("insns=%d bytes=%d" % (c.get("insns", 0), c.get("bytes", 0)))
                                    if c["ok"] else c.get("err")))
    if not r.get("ok"):
        print("tail", (r.get("stderr_tail") or "")[:400])


if __name__ == "__main__":
    main()
