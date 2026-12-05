# -*- coding: utf-8 -*-
"""放大看 licenseManager 系列函数产生的 SLS endpoint 拼接。

已经把 'angzhou.' 'cn-h' 'log.aliy' 三片凑出来，说明真实串是
    cn-hangzhou.log.aliyuncs.com        （杭州）
或  cn-hangzhou-intranet.log.aliyuncs.com
这个串在 .rodata 里不存在（精确 grep 0 命中），只能在运行时拼出来。

延长模拟预算 + 导出所有写入的原始字节，按写入地址排序后拼接。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf, emulate, fmt_addr  # noqa: E402

SYMS = [
    "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
    "_11char_traitsIcEENS0_9allocatorIcEEEE",
    "_ZN14licenseManager4initEv",
    "_ZN14licenseManager17printBusinessInfoEi",
    "_ZN14licenseManager11checkPluginERKNSt6__ndk112basic_stringIcNS0_11char_"
    "traitsIcEENS0_9allocatorIcEEEE",
    "_ZN14licenseManager8checkSdkERKNSt6__ndk112basic_stringIcNS0_11char_"
    "traitsIcEENS0_9allocatorIcEEEE",
]


def main():
    path = sys.argv[1]
    max_insn = int(sys.argv[2]) if len(sys.argv) > 2 else 300000
    e = Elf(path)
    out = []
    for nm in SYMS:
        a = e.syms.get(nm)
        if not a:
            out.append({"sym": nm[:40], "skip": "missing"})
            continue
        r = emulate(e, a, [], max_insn)
        # 按写入地址拼接（同一地址多次写 = 覆盖，取最后一次）
        by_addr = {}
        for w in r.get("writes") or []:
            try:
                va = int(w["a"], 16)
                by_addr[va] = bytes(bytearray.fromhex(w["hex"]))
            except Exception:
                continue
        # 只保留可打印占比高的连续块
        chunks = []
        for va in sorted(by_addr):
            raw = by_addr[va]
            txt = "".join(chr(b) if 32 <= b < 127 else "." for b in raw)
            if txt.count(".") > len(txt) * 0.6:
                continue
            chunks.append({"a": fmt_addr(va), "s": txt})
        out.append({"sym": nm, "addr": fmt_addr(a),
                    "run": r.get("run"), "insn": r.get("insn"),
                    "write_count": r.get("write_count"),
                    "strings": (r.get("strings") or [])[:20],
                    "wild_pages": r.get("wild_pages"),
                    "printable_writes": chunks[:40]})
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
