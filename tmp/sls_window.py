# -*- coding: utf-8 -*-
"""定位到了确切的地址：0x7e0ffc84 起是拼接缓冲区。

写记录实测（getDefaultWrapper, 800000 条指令）：
  0x7e0ffc80 n=8  \\x1c\\x00\\x00\\x00cn-h
  0x7e0ffc88 n=8  angzhou.
  0x7e0ffc90 n=8  log.aliy
=> 拼接缓冲区 = std::string 的 SSO 缓冲，首字节 0x1c = 长度 28（short 模式）
   "cn-hangzhou.log.aliyu" 之后还差 "uncs.com"

这里跑完直接 dump 0x7e0ffc00:0x200，看最终内容。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf, emulate  # noqa: E402

SYMS = {
    "getDefaultWrapper":
        "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
        "_11char_traitsIcEENS0_9allocatorIcEEEE",
    "init": "_ZN14licenseManager4initEv",
    "printBusinessInfo": "_ZN14licenseManager17printBusinessInfoEi",
    "checkPlugin":
        "_ZN14licenseManager11checkPluginERKNSt6__ndk112basic_stringIcNS0_11char_"
        "traitsIcEENS0_9allocatorIcEEEE",
}

WINDOW = sys.argv[4] if len(sys.argv) > 4 else "0x7e0ffc00:0x200"


def main():
    path = sys.argv[1]
    which = sys.argv[2] if len(sys.argv) > 2 else "getDefaultWrapper"
    insn = int(sys.argv[3]) if len(sys.argv) > 3 else 800000
    nm = SYMS.get(which, which)
    e = Elf(path)
    a = e.syms.get(nm)
    if not a:
        print(json.dumps({"sym": which, "skip": "missing"}))
        return
    r = emulate(e, a, [], insn, dumps=[WINDOW], max_writes=1)
    out = {"sym": which, "run": r.get("run"), "insn": r.get("insn"),
           "strings": (r.get("strings") or [])[:10]}
    for d in (r.get("dumps") or []):
        out["addr"] = d.get("addr")
        out["ascii"] = d.get("ascii")
        out["hex"] = d.get("hex")
        out["err"] = d.get("error")
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
