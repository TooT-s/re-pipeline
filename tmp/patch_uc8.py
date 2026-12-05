# -*- coding: utf-8 -*-
"""uc-batch: 加 .eh_frame_hdr 函数边界恢复, 供 sweep 覆盖被 strip 的静态函数。

- Elf 增加 recover_eh()：从 .eh_frame_hdr 的二分查找表取全部 init_loc
- Elf.syms 仍保留符号名映射; 新增 Elf.addrs（纯地址列表）
- sweep 在 --eh 时用 addrs（无名字, 用 0x 地址标识）
"""
import io

F = r"ops\uc-batch.py"
s = io.open(F, encoding="utf-8").read()

# ---- 1) Elf 增加 addrs + recover_eh ----
old = "    def readable(self):\n"
new = '''    def recover_eh(self):
        """.eh_frame_hdr 的二分查找表 -> 全部函数起点（含被 strip 的静态函数）。"""
        if self._eh is not None:
            return self._eh
        self._eh = []
        try:
            sec = ELFFile(io.open(self.path, "rb")).get_section_by_name(
                ".eh_frame_hdr")
            if sec is None:
                return self._eh
            data = sec.data()
            if len(data) < 12 or data[0] != 1:
                return self._eh
            base = sec["sh_addr"]
            cnt = struct.unpack_from("<I", data, 8)[0]
            if cnt == 0 or cnt > 200000:
                return self._eh
            off = 12
            out = []
            for _ in range(cnt):
                if off + 8 > len(data):
                    break
                a, _b = struct.unpack_from("<ii", data, off)
                out.append(base + a)
                off += 8
            self._eh = sorted(set(out))
        except Exception:
            pass
        return self._eh

    def readable(self):
'''
assert old in s, "readable anchor"
s = s.replace(old, new, 1)

# ---- 2) __init__ 里加 _eh（找 Elf.__init__ 的尾部） ----
old = "        self.syms = {}\n"
new = "        self.syms = {}\n        self.addrs = []\n        self._eh = None\n"
assert old in s, "__init__ syms anchor"
s = s.replace(old, new, 1)

# ---- 3) sweep 支持 --eh ----
old = (
    '    pat = re.compile(args.filter, re.I) if args.filter else None\n'
    '    cands = []\n'
    '    for name in sorted(e.syms, key=lambda n: e.syms[n]):\n'
    '        if pat and not pat.search(name):\n'
    '            continue\n'
    '        cands.append((name, e.syms[name]))\n'
)
new = (
    '    pat = re.compile(args.filter, re.I) if args.filter else None\n'
    '    cands = []\n'
    '    if args.eh:\n'
    '        # 被 strip 的库靠 .eh_frame_hdr 拿函数边界, 没有名字\n'
    '        starts = e.recover_eh()\n'
    '        for a in starts:\n'
    '            nm = "0x%x" % a\n'
    '            if pat and not pat.search(nm):\n'
    '                continue\n'
    '            cands.append((nm, a))\n'
    '        if args.budget and len(cands) > args.budget:\n'
    '            # 均匀抽样, 避免只看到 .text 开头那一段\n'
    '            step = max(1, len(cands) // args.budget)\n'
    '            cands = cands[::step][:args.budget]\n'
    '    else:\n'
    '        for name in sorted(e.syms, key=lambda n: e.syms[n]):\n'
    '            if pat and not pat.search(name):\n'
    '                continue\n'
    '            cands.append((name, e.syms[name]))\n'
)
assert old in s, "sweep cands anchor"
s = s.replace(old, new, 1)

# ---- 4) CLI 加 --eh ----
old = '    ap.add_argument("--novel", action="store_true",\n'
new = ('    ap.add_argument("--eh", action="store_true",\n'
       '                    help="用 .eh_frame_hdr 恢复函数边界（含被 strip 的）")\n'
       '    ap.add_argument("--novel", action="store_true",\n')
assert old in s, "novel CLI anchor"
s = s.replace(old, new, 1)

# ---- 5) sweep 输出记 eh 标记与总数 ----
old = ('           "novel": bool(args.novel),\n')
new = ('           "novel": bool(args.novel),\n'
       '           "eh": bool(args.eh),\n'
       '           "eh_total": len(e._eh or []),\n')
assert old in s, "sweep res anchor"
s = s.replace(old, new, 1)

io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("eh patch ok")
