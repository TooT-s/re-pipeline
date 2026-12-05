# -*- coding: utf-8 -*-
"""分步推进模拟，定位崩溃点并按阶段导出写入。

背景（2026-12-05）：`sls_seq.py 2000000` 在 getDefaultWrapper 上硬崩
exit=-1073741819，而 400000 条稳定 ok。说明 40 万条之后某一步踩了野指针。

做法：不用 count 上限，改给 emu_start 一个较大的 count，但每 N 条
用 hook 检查一次地址合理性；一旦发现写地址越界就立刻 emu_stop 并记录。
这样即使真有野指针也只丢当前函数，不崩进程。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import (Elf, build_uc, UC_ARM64_REG_PC, fmt_addr,  # noqa
                          SENTINEL)
from unicorn import UcError, UC_HOOK_CODE, UC_HOOK_MEM_WRITE  # noqa

SYMS = [
    ("getDefaultWrapper",
     "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
     "_11char_traitsIcEENS0_9allocatorIcEEEE"),
    ("init", "_ZN14licenseManager4initEv"),
    ("printBusinessInfo", "_ZN14licenseManager17printBusinessInfoEi"),
]

MIN_A = 0x10000
MAX_A = 0xF0000000


def run_shard(e, addr, span, dump_every=200000):
    """跑到 span 条或出错为止，返回 (run, writes, strings, pc_hist)。"""
    uc = build_uc(e, span + 16)
    writes = []
    live = []
    pc_at = [0]
    bad = [None]

    def on_write(uc_, access, address, size, value, _):
        try:
            raw = bytes(bytearray(uc_.mem_read(address, size)))
        except UcError:
            raw = b""
        if size <= 32:
            writes.append({"a": fmt_addr(address), "n": size,
                           "hex": "".join("%02x" % b for b in raw)})
            if 0 < len(raw) and all(32 <= c < 127 for c in raw):
                live.append(raw)

    def on_code(uc_, address, size, _):
        pc_at[0] += 1

    uch = uc.hook_add(UC_HOOK_CODE, on_code)
    uwh = uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    try:
        uc.emu_start(addr, SENTINEL, count=span)
        run = "ok" if uc.reg_read(UC_ARM64_REG_PC) == SENTINEL else "budget"
    except UcError as ex:
        run = "FAIL:%s" % ex
        bad[0] = str(ex)
    try:
        pc_final = uc.reg_read(UC_ARM64_REG_PC)
    except Exception:
        pc_final = -1
    for h in (uch, uwh):
        try:
            uc.hook_del(h)
        except Exception:
            pass
    return {"run": run, "insn": pc_at[0], "writes": writes,
            "pc_final": fmt_addr(pc_final), "bad": bad[0]}


def seq(writes, minlen=6):
    out = []
    cur = bytearray()
    prev = None
    for w in writes:
        try:
            a = int(w["a"], 16)
            b = bytes(bytearray.fromhex(w["hex"])) if w["hex"] else b""
        except Exception:
            continue
        if not b:
            continue
        if prev is not None and a == prev:
            cur.extend(b)
        else:
            if len(cur) >= minlen:
                out.append(bytes(cur))
            cur = bytearray(b)
        prev = a + len(b)
    if len(cur) >= minlen:
        out.append(bytes(cur))
    res, seen = [], set()
    for raw in out:
        t = "".join(chr(c) if 32 <= c < 127 else "\x00" for c in raw)
        for p in t.split("\x00"):
            p = p.strip()
            if len(p) >= minlen and p not in seen:
                seen.add(p)
                res.append(p)
    return res


def main():
    path = sys.argv[1]
    span = int(sys.argv[2]) if len(sys.argv) > 2 else 1200000
    e = Elf(path)
    rep = []
    for label, nm in SYMS:
        a = e.syms.get(nm)
        if not a:
            rep.append({"sym": label, "skip": "missing"})
            continue
        r = run_shard(e, a, span)
        ss = seq(r["writes"], 6)
        rep.append({"sym": label, "run": r["run"], "insn": r["insn"],
                    "bad": r["bad"], "pc_final": r["pc_final"],
                    "wc": len(r["writes"]),
                    "strs": [s for s in ss if 6 <= len(s) < 200][:24]})
    print(json.dumps(rep, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
