# -*- coding: utf-8 -*-
"""uc-batch: sweep 加 --novel（只报种子里没有的串），并输出 novelty 明细。"""
import io

F = r"ops\uc-batch.py"
s = io.open(F, encoding="utf-8").read()

# 1) emulate 返回 seed_blob（把种子拼起来, 供新颖性判定）
old = (
    '    res["seeded"] = seeded\n'
)
new = (
    '    res["seeded"] = seeded\n'
    '    _seed_bytes = []\n'
    '    for sd in (seeds or []):\n'
    '        try:\n'
    '            _seed_bytes.append(bytes(bytearray.fromhex(sd.split(":", 1)[1])))\n'
    '        except Exception:\n'
    '            pass\n'
    '    res["_seedblob"] = b"".join(_seed_bytes)\n'
)
assert old in s, "seeded block"
s = s.replace(old, new, 1)

# 2) sweep：新颖性过滤
old = (
    '        key = res.get("run", "?")\n'
    '        hist[key] = hist.get(key, 0) + 1\n'
    '        if res.get("strings"):\n'
)
new = (
    '        key = res.get("run", "?")\n'
    '        hist[key] = hist.get(key, 0) + 1\n'
    '        strs = res.get("strings") or []\n'
    '        if args.novel and strs:\n'
    '            blob = res.get("_seedblob") or b""\n'
    '            # 只留不在种子里出现过的串, 且排除纯重复字符（AAAA / 000000）\n'
    '            strs = [x for x in strs\n'
    '                    if x.encode("ascii", "ignore") not in blob\n'
    '                    and len(set(x)) > 2]\n'
    '        if strs:\n'
)
assert old in s, "sweep hist block"
s = s.replace(old, new, 1)

# 3) hit_row 用过滤后的 strs
old = (
    '            hits.append({"f": name, "a": fmt_addr(addr),\n'
    '                         "insn": res.get("insn"),\n'
    '                         "run": res.get("run"),\n'
    '                         "strings": res["strings"][:12]})\n'
)
new = (
    '            hits.append({"f": name, "a": fmt_addr(addr),\n'
    '                         "insn": res.get("insn"),\n'
    '                         "run": res.get("run"),\n'
    '                         "strings": strs[:12]})\n'
)
assert old in s, "hit_row block"
s = s.replace(old, new, 1)

# 4) 清理 _seedblob（不进 JSON）
old = (
    '    ev.assert_count(tried, 1, "至少尝试 1 个函数")\n'
)
new = (
    '    for h in hits:\n'
    '        h.pop("_seedblob", None)\n'
    '    ev.assert_count(tried, 1, "至少尝试 1 个函数")\n'
)
assert old in s, "evidence block"
s = s.replace(old, new, 1)

# 5) CLI 加 --novel
old = '    ap.add_argument("--argmode", default="zero",\n'
new = ('    ap.add_argument("--novel", action="store_true",\n'
       '                    help="只报种子里没有的串")\n'
       '    ap.add_argument("--argmode", default="zero",\n')
assert old in s, "argmode line"
s = s.replace(old, new, 1)

# 6) sweep res 记 novel 标记
old = ('           "argmode": args.argmode, "seeds": len(args.seed or []),\n')
new = ('           "argmode": args.argmode, "seeds": len(args.seed or []),\n'
       '           "novel": bool(args.novel),\n')
assert old in s, "novel in res"
s = s.replace(old, new, 1)

io.open(F, "w", encoding="utf-8").write(s)
compile(s, F, "exec")
print("novel patch ok")
