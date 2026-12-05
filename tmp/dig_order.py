# -*- coding: utf-8 -*-
"""dig-string-order: 在模拟过程中**按时间顺序**记录每一次内存写入产生的
可打印片段（minlen 可调到 2），从而还原目标函数拼接出的完整 URL / 参数。

为什么不能用 emulate()：它把片段收进 set（丢顺序）且 printable_runs 默认
minlen=4，会漏掉 "&" "/" "." "=" 这类拼接接缝。
"""
import json
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import (Elf, build_uc, printable_runs, fmt_addr,  # noqa: E402
                          STACK_BASE, STACK_SIZE, SENTINEL, PAGE,
                          align_down, UC_ARM64_REG_X0, UC_ARM64_REG_SP,
                          UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                          UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                          UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED)
from unicorn import UcError  # noqa: E402

BR_MASK = 0xFFFFFC1F
BR_BASE = 0xD61F0000
RET_BASE = 0xD65F0000


def dig(path, addr, max_insn=300000, minlen=2, args=None, seed=None, limit=2000):
    e = Elf(path)
    uc = build_uc(e, max_insn)
    seq = []
    seq_set = set()
    counter = [0]

    for i, v in enumerate(list(args or [])[:8]):
        uc.reg_write(UC_ARM64_REG_X0 + i, int(v))
    uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE // 2)
    uc.reg_write(UC_ARM64_REG_LR, SENTINEL)
    uc.reg_write(UC_ARM64_REG_PC, addr)

    stop = {"why": None}

    def on_write(uc_, access, address, size, value, _):
        counter[0] += 1
        try:
            raw = bytes(bytearray(uc_.mem_read(address, size)))
        except UcError:
            return
        for run in printable_runs(raw, minlen):
            if run not in seq_set and len(seq) < limit:
                seq_set.add(run)
                seq.append({"i": counter[0], "run": run})

    def on_code(uc_, address, size, _):
        if counter[0] > max_insn:
            stop["why"] = "max-insn"
            uc_.emu_stop()
            return
        try:
            w = struct.unpack("<I", bytes(bytearray(uc_.mem_read(address, 4))))[0]
        except UcError:
            return
        if (w & BR_MASK) not in (BR_BASE, RET_BASE):
            return
        rn = (w >> 5) & 0x1F
        if rn == 30:
            tgt = uc_.reg_read(UC_ARM64_REG_LR)
        elif rn == 31:
            tgt = 0
        else:
            tgt = uc_.reg_read(UC_ARM64_REG_X0 + rn)
        if tgt >= 0x10000:
            return
        lr = uc_.reg_read(UC_ARM64_REG_LR)
        if lr < 0x10000 or lr == address:
            stop["why"] = "extern-exit"
            uc_.emu_stop()
        else:
            uc_.reg_write(UC_ARM64_REG_X0, 0)
            uc_.reg_write(UC_ARM64_REG_PC, lr)

    def autopage(uc_, access, address, size, value, _):
        try:
            uc_.mem_map(align_down(address), PAGE, 7)
            return True
        except UcError:
            return False

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
    uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED, autopage)
    uc.hook_add(UC_HOOK_MEM_WRITE_UNMAPPED, autopage)

    err = None
    try:
        uc.emu_start(addr, SENTINEL, count=max_insn)
    except UcError as ex:
        err = str(ex)

    res = {"elf": path, "addr": hex(addr), "minlen": minlen,
           "stop": stop["why"], "error": err, "writes": counter[0],
           "count": len(seq)}
    # 合并相邻片段成候选长串
    joined = "".join(x["run"] for x in seq)
    res["concat"] = joined[:4000]
    res["seq"] = seq[:400]
    return res


def main():
    path = sys.argv[1]
    addr = int(sys.argv[2], 16)
    max_insn = int(sys.argv[3]) if len(sys.argv) > 3 else 300000
    minlen = int(sys.argv[4]) if len(sys.argv) > 4 else 2
    r = dig(path, addr, max_insn, minlen)
    print(json.dumps(r, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
