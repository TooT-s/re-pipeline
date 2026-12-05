# -*- coding: utf-8 -*-
"""给 uc-batch.py 的 run 加 --seed 播种（addr:hex，可多次）。"""
import io

F = r"ops\uc-batch.py"
s = io.open(F, encoding="utf-8").read()

# emulate() 签名加 seeds
old = "def emulate(e, addr, args, max_insn, trace_cap=0, extra_maps=None):"
new = "def emulate(e, addr, args, max_insn, trace_cap=0, extra_maps=None,\n             seeds=None):"
assert old in s
s = s.replace(old, new, 1)

# 在 mem_map 之后、写寄存器之前播种
old = (
    "    for i, v in enumerate(list(args or [])[:8]):\n"
    "        uc.reg_write(UC_ARM64_REG_X0 + i, int(v))\n"
)
new = (
    "    seeded = []\n"
    "    for sd in (seeds or []):\n"
    "        try:\n"
    "            k, v = sd.split(\":\", 1)\n"
    "            a0 = int(k, 0)\n"
    "            blob = bytes(bytearray.fromhex(v))\n"
    "            lo = align_down(a0)\n"
    "            hi = align_up(a0 + len(blob))\n"
    "            try:\n"
    "                uc.mem_map(lo, hi - lo, UC_PROT_ALL)\n"
    "            except Exception:\n"
    "                pass\n"
    "            uc.mem_write(a0, blob)\n"
    "            back = bytes(bytearray(uc.mem_read(a0, len(blob))))\n"
    "            seeded.append({\"addr\": fmt_addr(a0), \"n\": len(blob),\n"
    "                           \"ok\": back == blob})\n"
    "        except Exception as ex:\n"
    "            seeded.append({\"spec\": sd, \"error\": str(ex)[:80]})\n"
    "    res[\"seeded\"] = seeded\n"
    "    for i, v in enumerate(list(args or [])[:8]):\n"
    "        uc.reg_write(UC_ARM64_REG_X0 + i, int(v))\n"
)
assert old in s
s = s.replace(old, new, 1)

# cmd_run 传 seeds
old = "    res = emulate(e, addr, argv, args.max_insn, args.trace, maps)"
new = ("    res = emulate(e, addr, argv, args.max_insn, args.trace, maps,\n"
       "                  args.seed)")
assert old in s
s = s.replace(old, new, 1)

io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("seed patch ok")
