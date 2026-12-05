# -*- coding: utf-8 -*-
"""PLT 反查：给定 PLT 地址（或 GOT slot），返回它跳去的外部符号名。

原理：PLT 条目是固定 4 条指令
    adrp x16, #page ; ldr x17, [x16, #disp] ; add x16, x16, #disp ; br x17
GOT slot = page + disp。`.rela.plt` 的 r_offset 就是这个 GOT slot，
r_info 的高位是 dynsym 索引，据此取符号名。

这个映射之前缺失，导致「函数调了 memcpy 还是 memcmp」只能靠猜。
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf, Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

R_JUMP_SLOT = 1026


def build_plt_map(e):
    """{plt_addr: (got_slot, symname)} + {got_slot: symname}"""
    # dynsym 索引 -> 名字
    dynsym = {}
    for sec in e.elf.iter_sections():
        if sec.name == ".dynsym":
            for i, s in enumerate(sec.iter_symbols()):
                dynsym[i] = s.name

    rela = None
    for sec in e.elf.iter_sections():
        if sec.name == ".rela.plt":
            rela = sec
            break
    if rela is None:
        return {}, {}

    got2name = {}
    for r in rela.iter_relocations():
        if r.entry.r_info_type != R_JUMP_SLOT:
            continue
        got2name[r.entry.r_offset] = dynsym.get(r.entry.r_info_sym, "?")

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    plt = {}
    for sec in e.elf.iter_sections():
        if sec.name != ".plt":
            continue
        base, size = sec.header.sh_addr, sec.header.sh_size
        blob = e.read_at(base, size)
        for off in range(0, size, 16):
            a = base + off
            chunk = blob[off:off + 16]
            if len(chunk) < 16:
                break
            ins = list(md.disasm(chunk, a))
            if len(ins) != 4:
                continue
            if not (ins[0].mnemonic == "adrp" and ins[1].mnemonic == "ldr"
                    and ins[2].mnemonic == "add" and ins[3].mnemonic == "br"):
                continue
            try:
                page = ins[0].operands[1].imm
                disp = ins[1].operands[1].mem.disp
            except Exception:
                continue
            slot = page + disp
            plt[a] = (slot, got2name.get(slot, "?"))
    return plt, got2name


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("addrs", nargs="*", help="PLT 地址，可多个")
    ap.add_argument("--all", action="store_true", help="打印全部 PLT 条目")
    ap.add_argument("--grep", default=None, help="按符号名过滤")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    e = Elf(a.elf)
    plt, got2name = build_plt_map(e)

    rows = []
    if a.all or a.grep:
        for addr in sorted(plt):
            slot, name = plt[addr]
            if a.grep and a.grep.lower() not in (name or "").lower():
                continue
            rows.append((addr, slot, name))
    else:
        by_any = {}
        for addr, (slot, name) in plt.items():
            by_any[addr] = (slot, name)
        for s in a.addrs:
            v = int(s, 0)
            if v in by_any:
                rows.append((v,) + by_any[v])
            elif v in got2name:
                rows.append((None, v, got2name[v]))
            else:
                rows.append((v, None, "<not a PLT entry>"))

    if a.json:
        import json
        print(json.dumps([{"plt": x[0], "got": x[1], "name": x[2]}
                          for x in rows], ensure_ascii=False, indent=1))
        return 0
    print("PLT entries: %d   got2name: %d" % (len(plt), len(got2name)))
    for addr, slot, name in rows:
        print("  %-10s got=%-10s %s" % (hex(addr) if addr else "-",
                                        hex(slot) if slot else "-", name))
    return 0


if __name__ == "__main__":
    sys.exit(main())
