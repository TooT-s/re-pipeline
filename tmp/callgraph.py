# -*- coding: utf-8 -*-
"""用 bl 指令建调用图（基于 .eh_frame_hdr 函数边界），反查某函数的调用者。

为什么需要它：常量扫描只告诉你「谁引用了 S-box」，但真正有价值的是
「从哪个导出函数能走到这段密码学实现」。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402
from capstone.arm64 import ARM64_OP_IMM  # noqa: E402


def build_cfg(path, md=None, max_insn_per_func=1200):
    e = Elf(path)
    if not e.readable():
        return None
    starts = sorted(set(list(e.syms.values()) + e.recover_eh()))
    names = dict(e.names)
    if md is None:
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True
    exec_segs = []
    for seg in e.elf.iter_segments():
        if seg["p_type"] != "PT_LOAD" or not (seg["p_flags"] & 1):
            continue
        try:
            exec_segs.append((seg["p_vaddr"], seg["p_vaddr"] + seg["p_filesz"],
                              seg.data()))
        except Exception:
            pass

    def slice_at(addr, want):
        for lo, hi, b in exec_segs:
            if lo <= addr < hi:
                return b[addr - lo:min(hi, addr + want) - lo]
        return None

    startset = set(starts)
    calls = {}       # caller -> set(callee)
    callers = {}     # callee -> set(caller)
    for k, fs in enumerate(starts):
        fe = starts[k + 1] if k + 1 < len(starts) else fs + 0x2000
        span = min(fe - fs, max_insn_per_func * 4)
        if span <= 0:
            continue
        blob = slice_at(fs, span)
        if not blob:
            continue
        try:
            insns = md.disasm(blob, fs)
        except Exception:
            continue
        for ins in insns:
            if ins.mnemonic not in ("bl", "b"):
                continue
            if not ins.operands or ins.operands[0].type != ARM64_OP_IMM:
                continue
            tgt = ins.operands[0].imm
            if tgt not in startset:
                continue
            calls.setdefault(fs, set()).add(tgt)
            callers.setdefault(tgt, set()).add(fs)
    return {"elf": e, "starts": starts, "names": names,
            "calls": calls, "callers": callers,
            "startset": startset}


def reachable_from(cfg, root, max_depth=4, max_nodes=400):
    """从 root 出发能到达的所有函数（含 root）。"""
    seen = set()
    frontier = [root]
    depth = {root: 0}
    while frontier and len(seen) < max_nodes:
        cur = frontier.pop()
        if cur in seen:
            continue
        seen.add(cur)
        if depth[cur] >= max_depth:
            continue
        for nxt in cfg["calls"].get(cur, ()):
            if nxt not in seen:
                depth.setdefault(nxt, depth[cur] + 1)
                frontier.append(nxt)
    return seen, depth


def call_chain_to(cfg, target, max_depth=6, max_nodes=600):
    """反向：从哪些函数可以走到 target（BFS on callers）。"""
    seen = set()
    frontier = [(target, 0)]
    parents = {}
    while frontier and len(seen) < max_nodes:
        cur, d = frontier.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        if d >= max_depth:
            continue
        for prev in cfg["callers"].get(cur, ()):
            if prev not in seen:
                parents.setdefault(prev, cur)
                frontier.append((prev, d + 1))
    return seen, parents


def name_of(cfg, a):
    return cfg["names"].get(a) or ("sub_%X" % a)


def main():
    path = sys.argv[1]
    targets = [int(x, 16) for x in sys.argv[2:]]
    cfg = build_cfg(path)
    if cfg is None:
        print("not aarch64")
        return 3
    print("funcs", len(cfg["starts"]), "named", len(cfg["names"]),
          "call-edges", sum(len(v) for v in cfg["calls"].values()))
    for t in targets:
        print("\n=== callers of %s (%s) ===" % (name_of(cfg, t), hex(t)))
        seen, parents = call_chain_to(cfg, t)
        # 直接调用者
        direct = sorted(cfg["callers"].get(t, ()))
        print("  direct: %d" % len(direct))
        for d in direct[:10]:
            print("    %s (%s)" % (name_of(cfg, d), hex(d)))
        # 往上 2 层
        lvl2 = set()
        for d in direct:
            lvl2 |= set(cfg["callers"].get(d, ()))
        lvl2 -= set(direct)
        print("  level2: %d" % len(lvl2))
        for d in sorted(lvl2)[:10]:
            print("    %s (%s)" % (name_of(cfg, d), hex(d)))
        named = [x for x in seen if x in cfg["names"]]
        print("  reachable-with-name: %d" % len(named))
        for d in sorted(named)[:12]:
            print("    %s" % name_of(cfg, d))
    return 0


if __name__ == "__main__":
    sys.exit(main())
