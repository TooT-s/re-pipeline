# -*- coding: utf-8 -*-
"""还原「逐字节 sturb + mov 立即数」型混淆串。

关键发现（2026-12-05，libsaasCorePlayer.so checkPlugin @0x14fa9c）：
  IDA 反编译显示
      qmemcpy(v29, "Uqjfxj%uwt{nij%...", sizeof(v29));
      while (v18 != 142) v29[v18++] -= 5;
  但整份文件里 grep b"Uqjfxj" 是 0 命中。

  真正形态是一串
      mov   w21, #0x6d
      sturb w21, [x29, #-0xd8]
      mov   w10, #0x6c
      sturb w10, [x29, #-0xd7]
      ...
  即：密文被拆成每字节一条 mov 立即数，逐条 sturb 落到栈上，
  运行时再整体 -5。所以静态字符串扫描（strings/grep）必然 0 命中，
  IDA 的 qmemcpy 是它把这段模式识别后「美化」出来的结果。

本脚本按 offset 汇总 sturb 的字节，再整体 ROT-5 解码。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf  # noqa: E402
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"

TARGETS = [
    ("checkPlugin", 0x14FA9C, 0x150058),
    ("checkSdk", 0x14C6A0, 0x14EA6C),
    ("checkPremium", 0x1503E0, 0x150B2C),
]


def extract(blob, base):
    """按 sturb/restrb 的栈偏移汇总字节。"""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    regs = {}
    out = {}
    for ii in md.disasm(blob, base):
        m = ii.mnemonic
        ops = [o.strip() for o in ii.op_str.split(",")]
        if m == "mov" and len(ops) == 2 and ops[1].startswith("#"):
            try:
                regs[ops[0]] = int(ops[1].lstrip("#"), 0) & 0xFF
            except Exception:
                pass
            continue
        if m in ("sturb", "sturb", "strb", "restrb") and len(ops) >= 2:
            # sturb wN, [x29, #off]
            src = ops[0]
            mem = ii.op_str[ii.op_str.find("["):]
            off = 0
            if "#" in mem:
                try:
                    off = int(mem.split("#")[1].split("]")[0].strip(), 0)
                except Exception:
                    off = 0
            if src in regs:
                out[off] = regs[src]
    return out


def main():
    e = Elf(SO)
    report = []
    for tag, lo, hi in TARGETS:
        blob = e.read_at(lo, hi - lo)
        mp = extract(blob, lo)
        if not mp:
            report.append({"tag": tag, "n": 0})
            continue
        keys = sorted(mp)
        raw = bytearray()
        prev = None
        segs = []
        cur = bytearray()
        for k in keys:
            if prev is None or k == prev + 1:
                cur.append(mp[k])
            else:
                if len(cur) >= 4:
                    segs.append(bytes(cur))
                cur = bytearray([mp[k]])
            prev = k
        if len(cur) >= 4:
            segs.append(bytes(cur))

        decoded = []
        for s in segs:
            txt = "".join(chr((b - 5) & 0x7F) if b >= 5 else "?"
                          for b in s)
            decoded.append({"n": len(s),
                            "rot5": txt,
                            "orig": s.decode("latin-1")})
        report.append({"tag": tag, "lo": hex(lo), "n_slots": len(mp),
                       "n_segs": len(segs), "segs": decoded[:6]})
    print(json.dumps(report, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
