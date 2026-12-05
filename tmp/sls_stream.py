# -*- coding: utf-8 -*-
"""流式重建逐字符拼接的字符串（不存 40 万条写记录）。

为什么不能直接用 emulate()：
  - res["writes"] 每条是 dict，40 万条时内存和 JSON 化都吃不消；
  - 2000000 条指令预算会在 getDefaultWrapper 上硬崩 0xC0000005。

所以这里精确复制 emulate() 的 5 个钩子（含 on_code 的 PLT/外部调用处理、
autopage 的地址闸与页数上限），但 on_write 里**边跑边拼**：
地址等于上一段末尾就续接，否则开新段。
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import (  # noqa: E402
    Elf, build_uc, fmt_addr, align_down, PAGE, SENTINEL,
    STACK_BASE, STACK_SIZE,
    UC_ARM64_REG_PC, UC_ARM64_REG_LR, UC_ARM64_REG_X0, UC_ARM64_REG_SP)
from unicorn import (  # noqa: E402
    UcError, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_HOOK_MEM_FETCH_UNMAPPED, UC_PROT_ALL)

MIN_A = 0x10000
MAX_A = 0xF0000000


def run(e, addr, max_insn, max_pages=2048, max_str=60000):
    uc = build_uc(e, max_insn)
    # emulate() 会设这些；build_uc 只设了 TPIDR_EL0。漏掉 SP 会让函数
    # 序言 `stp x29,x30,[sp,#-N]!` 直接写 0 页 -> wild=1 且第 2 条就 FAIL。
    uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE // 2)
    uc.reg_write(UC_ARM64_REG_LR, SENTINEL)
    uc.reg_write(UC_ARM64_REG_PC, addr)
    cnt = [0]
    stop = {"why": None, "pages": 0, "wild": 0}
    mem = {}                       # addr -> byte（覆盖写，只留最后一版）
    prev = [None]

    def flush():
        pass

    def on_code(uc_, address, size, _):
        cnt[0] += 1
        try:
            w = struct.unpack("<I", bytes(bytearray(uc_.mem_read(address, 4))))[0]
            if (w & 0xFFFFFC1F) in (0xD61F0000, 0xD65F0000):
                rn = (w >> 5) & 0x1F
                if rn == 30:
                    tgt = uc_.reg_read(UC_ARM64_REG_LR)
                elif rn == 31:
                    tgt = 0
                else:
                    tgt = uc_.reg_read(UC_ARM64_REG_X0 + rn)
                if tgt < MIN_A:
                    lr = uc_.reg_read(UC_ARM64_REG_LR)
                    if lr < MIN_A or lr == address:
                        stop["why"] = "extern-exit"
                        uc_.emu_stop()
                    else:
                        uc_.reg_write(UC_ARM64_REG_X0, 0)
                        uc_.reg_write(UC_ARM64_REG_PC, lr)
                    return
        except Exception:
            pass
        if cnt[0] > max_insn:
            stop["why"] = "max-insn"
            uc_.emu_stop()

    def on_write(uc_, access, address, size, value, _):
        if size > 64:
            return
        try:
            raw = bytes(bytearray(uc_.mem_read(address, size)))
        except Exception:
            return
        # 按地址覆盖：逐字符写的 'u' 'n' 'c' 's' 会落在连续地址上，
        # 最后按地址升序连读才是完整串（按时序拼会被中途的其他写打断）。
        for i, b in enumerate(bytearray(raw)):
            mem[address + i] = b

    def autopage(uc_, access, address, size, value, _):
        if address < MIN_A or address >= MAX_A:
            stop["wild"] += 1
            return False
        if stop["pages"] >= max_pages:
            return False
        try:
            uc_.mem_map(align_down(address), PAGE, UC_PROT_ALL)
            stop["pages"] += 1
            return True
        except UcError:
            return False

    hs = [uc.hook_add(UC_HOOK_CODE, on_code),
          uc.hook_add(UC_HOOK_MEM_WRITE, on_write),
          uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, autopage),
          uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, autopage),
          uc.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED, autopage)]
    try:
        uc.emu_start(addr, SENTINEL, count=max_insn)
        run_s = "ok"
    except UcError as ex:
        run_s = "FAIL:%s" % ex
    if stop["why"]:
        run_s = "STOP:" + stop["why"]
    for h in hs:
        try:
            uc.hook_del(h)
        except Exception:
            pass

    # 地址升序连读 -> 可打印串
    items = sorted(mem.items())
    outs, seen = [], set()
    cur = bytearray()
    prev_a = None
    def push():
        if len(cur) >= 4:
            t = bytes(cur).decode("latin-1")
            if t not in seen:
                seen.add(t)
                outs.append(t)
        cur.clear()
    for a, b in items:
        if prev_a is not None and a == prev_a + 1:
            cur.append(b)
        else:
            push()
            cur = bytearray([b])
        prev_a = a
    push()
    outs = [s for s in outs if s.strip() and any(32 <= ord(c) < 127 for c in s)]
    return {"run": run_s, "insn": cnt[0], "pages": stop["pages"],
            "wild": stop["wild"], "segs": len(outs), "strs": outs}


SYMS = {
    "getDefaultWrapper":
        "_ZN14licenseManager17getDefaultWrapperEPNSt6__ndk112basic_stringIcNS0"
        "_11char_traitsIcEENS0_9allocatorIcEEEE",
    "init": "_ZN14licenseManager4initEv",
    "printBusinessInfo": "_ZN14licenseManager17printBusinessInfoEi",
}


def main():
    path = sys.argv[1]
    which = sys.argv[2]
    insn = int(sys.argv[3]) if len(sys.argv) > 3 else 400000
    nm = SYMS.get(which, which)
    e = Elf(path)
    a = e.syms.get(nm)
    if not a:
        print(json.dumps({"sym": which, "skip": "missing"}))
        return
    r = run(e, a, insn)
    r["sym"] = which
    r["addr"] = hex(a)
    hits = [s for s in r["strs"]
            if any(n in s.lower() for n in
                   ("aliy", "angzhou", "cn-h", "uncs", "logstores",
                    "putlogs", "aio_sls", "log-c-lite"))]
    r["hits"] = hits[:12]
    r["sample"] = [s for s in r["strs"] if len(s) < 160][:30]
    print(json.dumps(r, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
