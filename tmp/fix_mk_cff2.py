# -*- coding: utf-8 -*-
"""修 mk_cff_control2.py 的两个问题：
  1) `raise SystemExit(0)` 在 ida-batch script 里会被判成 IDA 失败(exit=1)，
     还把真实异常吞掉 —— 改成正常赋值 payload 后继续。
  2) 把 keystone 的真实错误暴露出来。
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))

P = os.path.join(HERE, "mk_cff_control2.py")
OLD_HEAD = '''try:
    from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
except Exception as e:
    payload["keystone_err"] = str(e)
    print(json.dumps(payload, ensure_ascii=False))
    raise SystemExit(0)
'''
NEW_HEAD = '''_ks = None
try:
    from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN
    _ks = (Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    payload["keystone"] = "ok"
except Exception as e:
    payload["keystone_err"] = repr(e)
'''

OLD_ASM = '''src = "\\n".join(asm)
try:
    ks = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
    enc, cnt = ks.asm(src)
except Exception as e:
    payload["asm_err"] = str(e)
    payload["src"] = src[:800]
    print(json.dumps(payload, ensure_ascii=False))
    raise SystemExit(0)

data = bytes(bytearray(enc))
with open(r"__OUT__", "wb") as fh:
    fh.write(data)
payload["n_states"] = N
payload["asm_insn_count"] = cnt
payload["bytes"] = len(data)
payload["wrote"] = r"__OUT__"
payload["asm_preview"] = src.split("\\n")[:6]
print(json.dumps(payload, ensure_ascii=False))
'''

NEW_ASM = '''src = "\\n".join(asm)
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
        payload["asm_preview"] = src.split("\\n")[:6]
    except Exception as e:
        payload["asm_err"] = repr(e)
        payload["src"] = src[:1200]
else:
    payload["asm_err"] = "keystone unavailable"
print(json.dumps(payload, ensure_ascii=False))
'''


def main():
    s = open(P, encoding="utf-8").read()
    if OLD_HEAD not in s:
        raise SystemExit("head anchor missing")
    s = s.replace(OLD_HEAD, NEW_HEAD, 1)
    if OLD_ASM not in s:
        raise SystemExit("asm anchor missing")
    s = s.replace(OLD_ASM, NEW_ASM, 1)
    open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("patched mk_cff_control2.py")


if __name__ == "__main__":
    main()
