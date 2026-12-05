# -*- coding: utf-8 -*-
"""静态筛「解密例程候选」：ARM64 里 XOR 密集 / 常量密集 / 循环紧凑的函数。

思路：JEB 的主动模拟很强但盲扫没有信噪比（22004 个函数里 200 个全是
空指针）。先用静态特征把候选压到几十个，再交给 emulate 出明文。

特征（按信噪比排序）：
  xor_density   = EOR 指令数 / 指令数        —— 流密码/异或解密
  const_density = 小立即数数 / 指令数         —— 逐字节表操作
  tight_loop    = 有回边且主干 < 40 指令      —— 逐字节处理
  lookahead     = 函数体前 8 条有 LDR 常量表
"""
import io
import json
import sys
from collections import Counter

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_GRP_JUMP
from capstone.arm64 import ARM64_INS_EOR, ARM64_INS_LDR, ARM64_INS_LDRB
from elftools.elf.elffile import ELFFile


def insns(path):
    with io.open(path, "rb") as fp:
        elf = ELFFile(fp)
        for sec in elf.iter_sections():
            if not (sec["sh_flags"] & 0x4):  # SHF_EXECINSTR
                continue
            base = sec["sh_addr"]
            data = sec.data()
            if not data:
                continue
            yield base, data


md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True


def funcs_from_symbols(path):
    out = []
    with io.open(path, "rb") as fp:
        elf = ELFFile(fp)
        symtab = None
        for name in (".symtab", ".dynsym"):
            if elf.get_section_by_name(name):
                symtab = elf.get_section_by_name(name)
                break
        if symtab is None:
            return out
        for s in symtab.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC":
                continue
            size = s["st_size"]
            if size < 32 or size > 20000:
                continue
            out.append((s["st_value"], size, s.name or "?"))
    return sorted(set(out))


def score(path, limit):
    secs = list(insns(path))
    cand = []
    for addr, size, name in funcs_from_symbols(path):
        end = addr + size
        code = None
        for base, data in secs:
            if base <= addr and end <= base + len(data):
                code = data[addr - base:end - base]
                break
        if code is None:
            continue
        try:
            ins = list(md.disasm(code, addr))
        except Exception:
            continue
        if len(ins) < 10:
            continue
        n = float(len(ins))
        eor = sum(1 for i in ins if i.id == ARM64_INS_EOR)
        imm = sum(1 for i in ins if i.operands
                  and any(o.type == 2 and 0 < o.imm < 0x1000
                          for o in i.operands))
        calls = sum(1 for i in ins if i.mnemonic.startswith("bl"))
        back = 0
        for i in ins:
            if i.group(CS_GRP_JUMP) and i.operands:
                tgt = i.operands[0]
                if tgt.type == 2 and tgt.imm < i.address:
                    back += 1
        # 只看实际做了别的事的函数：排除纯 thunk
        if calls > 3 and n < 40:
            continue
        cand.append({
            "name": name,
            "addr": "0x%x" % addr,
            "size": size,
            "insn": len(ins),
            "eor": eor,
            "imm": imm,
            "xor_density": round(eor / n, 4),
            "const_density": round(imm / n, 4),
            "back_edges": back,
            "calls": calls,
        })
    cand.sort(key=lambda c: (-c["xor_density"], -c["const_density"]))
    return cand[:limit]


if __name__ == "__main__":
    path = sys.argv[1]
    lim = int(sys.argv[2]) if len(sys.argv) > 2 else 40
    res = score(path, lim)
    sys.stdout.write(json.dumps({"file": path, "n": len(res),
                                 "cands": res}, ensure_ascii=False,
                                indent=1))
