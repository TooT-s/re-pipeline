# -*- coding: utf-8 -*-
"""定位 checkPlugin 里那段 87 字节 ROT-5 密文的真实来源。

IDA 反编译出：
    qmemcpy(v29, "Uqjfxj%uwt{nij%htwwjhy%qnhjsxj%pj~%gjktwj%uqf~1%~tz%hfs%{nxny"
                 "%,myyux?44mjqu3fqn~zs3htr4", sizeof(v29));
    while (v18 != 142) v29[v18++] -= 5;
但整份文件里 grep 不到 'Uqjfxj'。所以要先在指令流里找到这条 qmemcpy 的源。

做法：全函数反汇编，收集所有 adrp+add / adrp+ldr 组合得到的目标地址，
再逐个读出内容，看哪一个等于那 87 字节（或它的 ROT-5 形态）。
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
START = 0x14FA9C
NEEDLE = b"Uqjfxj"


def main():
    e = Elf(SO)
    # 用 eh_frame / dynsym 找下一个函数起点，限定范围
    import bisect
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    i = bisect.bisect_right(starts, START)
    end = starts[i] if i < len(starts) else START + 0x2000
    n = min(end - START, 0x2000)
    blob = e.read_at(START, n)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    ins = list(md.disasm(blob, START))

    # 收集 adrp+add / adrp+ldr
    pend = {}
    targets = []
    for ii in ins:
        m = ii.mnemonic
        ops = [o.strip() for o in ii.op_str.split(",")]
        if m == "adrp":
            rd = ops[0]
            try:
                imm = int(ops[1].replace("#", "").strip(), 0)
            except Exception:
                continue
            pend[rd] = imm & ~0xFFF
        elif m == "add" and len(ops) >= 3 and ops[0] in pend \
                and ops[1] == ops[0]:
            try:
                off = int(ops[2].replace("#", "").strip(), 0)
            except Exception:
                continue
            targets.append((ii.address, pend[ops[0]] + off))
            pend.pop(ops[0], None)
        elif m in ("ldr", "ldrb", "ldrh", "ldrsw") and len(ops) >= 2:
            mm = "[" + ops[1]
            base = ops[1].replace("[", "").split(",")[0].strip()
            if base in pend:
                # ldr x, [x8, #off]
                try:
                    off = int(ops[2].replace("#", "").replace("]", "").strip(), 0)
                except Exception:
                    off = 0
                targets.append((ii.address, pend[base] + off))
                pend.pop(base, None)

    hits = []
    for ea, va in targets:
        try:
            b = e.read_at(va, 128)
        except Exception:
            continue
        if NEEDLE in b:
            hits.append({"ea": hex(ea), "va": hex(va), "kind": "direct"})
            continue
        # 也检查是否为 rot-5 的其他片段
        for frag in (b"uwt{nij", b"htwwjhy", b"qnhjsxj", b"m4fuxfwf"):
            if frag in b:
                hits.append({"ea": hex(ea), "va": hex(va),
                             "kind": frag.decode()})
                break

    print(json.dumps({
        "func": hex(START), "end": hex(end), "n_insn": len(ins),
        "n_targets": len(targets),
        "hits": hits[:20],
        "targets_sample": [{"ea": hex(a), "va": hex(v)} for a, v in targets[:24]],
    }, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
