# -*- coding: utf-8 -*-
"""按**写入时序**还原逐字符拼接的字符串（反静态扫描的最后一块）。

实测 2026-12-05：
  emulate(max_writes=300000) 已能存下全部 40676 次写，
  但 res["strings"] 只有 'cn-h' / 'angzhou.' / 'log.aliy' 三片
  —— 因为 printable_runs(minlen=4) 把逐字符写的 'u' 'n' 'c' 's' 全滤掉了。
  .rodata 里 aliyuncs / log.aliy / cn-h 又是 0 命中（运行时拼接）。

所以只能按写入顺序串起来：地址连续就续接，否则开新段。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf, emulate  # noqa: E402

SYMS = [
    ("getDefaultWrapper",
     "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
     "_11char_traitsIcEENS0_9allocatorIcEEEE"),
    ("init", "_ZN14licenseManager4initEv"),
    ("printBusinessInfo", "_ZN14licenseManager17printBusinessInfoEi"),
]

NEEDLES = ("aliy", "angzhou", "cn-h", "uncs", "logstores", "putlogs",
           "aio_sls", "log-c-lite", "-intranet", "sls.console")


def seq_strings(writes, minlen=6):
    """按写入时序把地址连续的写拼成串。"""
    out = []
    cur = bytearray()
    prev_end = None
    for w in writes:
        try:
            a = int(w["a"], 16)
            b = bytes(bytearray.fromhex(w["hex"])) if w.get("hex") else b""
        except Exception:
            continue
        if not b:
            continue
        if prev_end is not None and a == prev_end:
            cur.extend(b)
        else:
            if len(cur) >= minlen:
                out.append(bytes(cur))
            cur = bytearray(b)
        prev_end = a + len(b)
    if len(cur) >= minlen:
        out.append(bytes(cur))

    res = []
    seen = set()
    for raw in out:
        txt = "".join(chr(c) if 32 <= c < 127 else "\x00" for c in raw)
        for part in txt.split("\x00"):
            part = part.strip()
            if len(part) >= minlen and part not in seen:
                seen.add(part)
                res.append(part)
    return res


def main():
    path = sys.argv[1]
    max_insn = int(sys.argv[2]) if len(sys.argv) > 2 else 400000
    e = Elf(path)
    report = []
    for label, nm in SYMS:
        a = e.syms.get(nm)
        if not a:
            report.append({"sym": label, "skip": "missing"})
            continue
        r = emulate(e, a, [], max_insn, max_writes=400000)
        ss = seq_strings(r.get("writes") or [], 6)
        hits = [s for s in ss if any(n in s.lower() for n in NEEDLES)]
        report.append({
            "sym": label, "run": r.get("run"), "insn": r.get("insn"),
            "wc": r.get("write_count"),
            "seq_total": len(ss),
            "hits": hits[:20],
            "sample": [s for s in ss if len(s) < 120][:30],
        })
    print(json.dumps(report, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
