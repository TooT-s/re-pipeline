# -*- coding: utf-8 -*-
"""给 uc-batch.py 的 run 加 --dump ADDR:LEN（跑完后导出内存）。"""
import io

F = r"ops\uc-batch.py"
s = io.open(F, encoding="utf-8").read()

# emulate() 签名加 dumps
old = ("def emulate(e, addr, args, max_insn, trace_cap=0, extra_maps=None,\n"
       "             seeds=None):")
new = ("def emulate(e, addr, args, max_insn, trace_cap=0, extra_maps=None,\n"
       "             seeds=None, dumps=None):")
assert old in s
s = s.replace(old, new, 1)

# 在从 x0 读疑似字符串之前插入 dump
old = "    # 从 x0 读疑似字符串\n"
new = (
    "    # 跑完后导出指定区间（--dump ADDR:LEN）\n"
    "    dumped = []\n"
    "    for spec in (dumps or []):\n"
    "        try:\n"
    "            k, v = spec.split(\":\", 1)\n"
    "            a0 = int(k, 0)\n"
    "            n0 = int(v, 0)\n"
    "            raw = bytes(bytearray(uc.mem_read(a0, n0)))\n"
    "            dumped.append({\"addr\": fmt_addr(a0), \"n\": n0,\n"
    "                           \"hex\": \"\".join(\"%02x\" % b for b in raw),\n"
    "                           \"ascii\": \"\".join(\n"
    "                               chr(b) if 32 <= b < 127 else \".\"\n"
    "                               for b in raw)})\n"
    "        except Exception as ex:\n"
    "            dumped.append({\"spec\": spec, \"error\": str(ex)[:80]})\n"
    "    if dumped:\n"
    "        res[\"dumps\"] = dumped\n"
    "\n"
    "    # 从 x0 读疑似字符串\n"
)
assert old in s
s = s.replace(old, new, 1)

# cmd_run 传 dumps
old = ("    res = emulate(e, addr, argv, args.max_insn, args.trace, maps,\n"
       "                  args.seed)")
new = ("    res = emulate(e, addr, argv, args.max_insn, args.trace, maps,\n"
       "                  args.seed, args.dump)")
assert old in s
s = s.replace(old, new, 1)

# CLI 加 --dump
old = '    ap.add_argument("--seed", action="append", default=[])\n'
new = ('    ap.add_argument("--seed", action="append", default=[])\n'
       '    ap.add_argument("--dump", action="append", default=[],\n'
       '                    help="ADDR:LEN, 跑完导出内存")\n')
assert old in s
s = s.replace(old, new, 1)

io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("dump patch ok")
