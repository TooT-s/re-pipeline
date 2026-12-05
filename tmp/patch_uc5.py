# -*- coding: utf-8 -*-
"""uc-batch: sweep 支持 --seed（所有候选共用同一份播种）+ --argmode。
   argmode=zero(默认) 传全 0；argmode=scratch 把 x0..x3 指向已播种的缓冲区。
   这样纯解密函数（void f(char*)）也能拿到输入。"""
import io

F = r"ops\uc-batch.py"
s = io.open(F, encoding="utf-8").read()

old = (
    "    for name, addr in cands:\n"
    "        tried += 1\n"
    "        try:\n"
    "            res = emulate(e, addr, [], args.max_insn)\n"
)
new = (
    "    pat_args = []\n"
    "    if args.argmode == \"scratch\":\n"
    "        # 前 4 个参数指向 0x12000000 起、每 0x10000 一个槽\n"
    "        pat_args = [SCRATCH + 0x10000 * i for i in range(4)]\n"
    "    for name, addr in cands:\n"
    "        tried += 1\n"
    "        try:\n"
    "            res = emulate(e, addr, pat_args, args.max_insn, 0, None,\n"
    "                          args.seed)\n"
)
assert old in s, "sweep loop not found"
s = s.replace(old, new, 1)

# CLI 加 --argmode
old = '    ap.add_argument("--dump", action="append", default=[],\n'
new = ('    ap.add_argument("--argmode", default="zero",\n'
       '                    choices=["zero", "scratch"])\n'
       '    ap.add_argument("--dump", action="append", default=[],\n')
assert old in s, "--seed line not found"
s = s.replace(old, new, 1)

# sweep 输出里带上播种/参数模式
old = ('    res = {"verb": "sweep", "elf": e.path, "machine": e.machine,\n'
       '           "candidates": len(cands), "tried": tried,\n')
new = ('    res = {"verb": "sweep", "elf": e.path, "machine": e.machine,\n'
       '           "argmode": args.argmode, "seeds": len(args.seed or []),\n'
       '           "candidates": len(cands), "tried": tried,\n')
assert old in s, "sweep res not found"
s = s.replace(old, new, 1)

io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("sweep seed patch ok")
