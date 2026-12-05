# -*- coding: utf-8 -*-
"""自己挂钩子抓**全部**写入（emulate 的 writes 只留前 600 条，漏掉了 URL）。

`getDefaultWrapper` 跑了 400000 条指令、写了 40676 次，但 res["writes"]
只记前 600 条 —— 拼接 SLS endpoint 的那几次写落在后面，全被截掉了。
这个脚本直接注册 MEM_WRITE 钩子，按地址保存**最后一次**写入的内容，
跑完再按地址排序扫描 needle。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import (Elf, build_uc, STACK_BASE, STACK_SIZE,  # noqa: E402
                          SCRATCH, UC_ARM64_REG_PC, fmt_addr)
from unicorn import (UcError, UC_HOOK_MEM_WRITE,  # noqa: E402
                     UC_HOOK_MEM_WRITE_UNMAPPED)

NEEDLES = [b"aliy", b"angzhou", b"cn-h", b"logstores", b"putlogs",
           b"project", b"logstore", b"aio_sls", b"sdk", b"log-c"]

SYMS = [
    ("getDefaultWrapper",
     "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
     "_11char_traitsIcEENS0_9allocatorIcEEEE"),
    ("init", "_ZN14licenseManager4initEv"),
    ("printBusinessInfo", "_ZN14licenseManager17printBusinessInfoEi"),
]


def run_one(e, addr, max_insn):
    uc = build_uc(e, max_insn)
    mem = {}          # addr -> bytes (最后一次写入)
    cnt = [0]

    def on_write(uc_, access, address, size, value, _):
        cnt[0] += 1
        if size > 64:
            return
        try:
            mem[address] = bytes(uc_.mem_read(address, size))
        except UcError:
            pass

    h = uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    # 让野地址也能写（但受 build_uc 的 autopage 保护）
    try:
        uc.emu_start(addr, 0x9000000, count=max_insn)
        run = "ok"
    except UcError as ex:
        run = "FAIL:%s" % ex
    try:
        uc.hook_del(h)
    except Exception:
        pass

    # 按地址排序后把相隔 <=8 字节的块拼起来
    items = sorted(mem.items())
    hits = []
    for n in NEEDLES:
        for a, b in items:
            if n in b.lower():
                lo = max(0, a - 64)
                hi = a + 128
                joined = b"".join(
                    (bb if lo <= aa < hi else b"")
                    for aa, bb in items if lo <= aa < hi)
                txt = "".join(chr(c) if 32 <= c < 127 else "."
                              for c in joined)
                hits.append({"needle": n.decode(), "at": fmt_addr(a),
                             "ctx": txt[:180]})
                break
    # 全局：把所有写入按地址拼成一张连续图，再扫
    blob = bytearray()
    if items:
        base = items[0][0]
        for a, b in items:
            off = a - base
            if off < 0:
                continue
            need = off + len(b)
            if need > 4 * 1024 * 1024:
                continue
            if len(blob) < need:
                blob.extend(b"\x00" * (need - len(blob)))
            blob[off:off + len(b)] = b
        for n in NEEDLES:
            i = blob.lower().find(n)
            if i >= 0:
                lo = max(0, i - 70)
                hi = min(len(blob), i + 140)
                txt = "".join(chr(c) if 32 <= c < 127 else "."
                              for c in blob[lo:hi])
                hits.append({"needle": n.decode(),
                             "at": fmt_addr(base + i),
                             "ctx": txt[:200], "joined": True})
    return {"run": run, "writes_seen": cnt[0], "addr_slots": len(mem),
            "hits": hits[:20]}


def main():
    path = sys.argv[1]
    max_insn = int(sys.argv[2]) if len(sys.argv) > 2 else 400000
    e = Elf(path)
    out = []
    for label, nm in SYMS:
        a = e.syms.get(nm)
        if not a:
            out.append({"sym": label, "skip": "missing"})
            continue
        r = run_one(e, a, max_insn)
        r["sym"] = label
        out.append(r)
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
