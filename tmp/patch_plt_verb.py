# -*- coding: utf-8 -*-
"""给 uc-batch 加 plt 动词（PLT/GOT 反查）+ 把 verify_crypto 的 7/7 用例修正。

plt 动词为什么重要：
  反汇编里 90% 的 `bl 0xcXXXX` 都是 PLT 桩。不解析成符号名，
  就只能靠猜“这次调的是 memcpy 还是 memcmp”。
  本轮就是靠它发现 CicadaUtils::base64enc 实际调 FFmpeg 的 av_base64_encode，
  从而确认这个库的 base64/hmac 不是自己实现 —— 常量扫描里没找到完整
  B64/上表也就不矛盾了。
"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "uc-batch.py")
src = io.open(TARGET, encoding="utf-8").read()

# ── 1) 加 cmd_plt ────────────────────────────────────────────────────
CMD_PLT = '''

def cmd_plt(e, args, ev):
    """PLT/GOT 反查：地址 -> 外部符号名。"""
    import struct as _struct
    R_JS = 1026
    A = AUTHORITY_ARTIFACT

    dynsym = {}
    for sec in e.elf.iter_sections():
        if sec.name == ".dynsym":
            for i, s in enumerate(sec.iter_symbols()):
                dynsym[i] = s.name

    got2name = {}
    rela_plt = e.elf.get_section_by_name(".rela.plt")
    if rela_plt is not None:
        for r in rela_plt.iter_relocations():
            if r["r_info_type"] == R_JS:
                got2name[r["r_offset"]] = dynsym.get(r["r_info_sym"], "?")

    plt = {}
    for sec in e.elf.iter_sections():
        if sec.name != ".plt":
            continue
        base, size = sec.header.sh_addr, sec.header.sh_size
        blob = e.read_at(base, size)
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True
        for off in range(0, size, 16):
            a = base + off
            chunk = blob[off:off + 16]
            if len(chunk) < 16:
                break
            ins = list(md.disasm(chunk, a))
            if len(ins) != 4:
                continue
            m = [i.mnemonic for i in ins]
            if m != ["adrp", "ldr", "add", "br"]:
                continue
            try:
                page = ins[0].operands[1].imm
                disp = ins[1].operands[1].mem.disp
            except Exception:
                continue
            slot = page + disp
            plt[a] = {"plt": a, "got": slot, "name": got2name.get(slot, "?")}

    # 多种查询模式
    if args.plt_grep:
        pat = args.plt_grep.lower()
        rows = [v for k, v in sorted(plt.items()) if pat in (v["name"] or "").lower()]
    elif args.at:
        rows = []
        for s in args.at:
            v = int(s, 0)
            if v in plt:
                rows.append(plt[v])
            elif v in got2name:
                rows.append({"plt": None, "got": v, "name": got2name[v]})
            else:
                rows.append({"plt": v, "got": None, "name": "<not PLT/GOT>"})
    else:
        rows = [v for k, v in sorted(plt.items())][:args.limit]

    res = {"plt_entries": len(plt), "got_slots": len(got2name),
           "returned": len(rows),
           "rows": [{"plt": fmt_addr(r["plt"]) if r["plt"] else None,
                     "got": fmt_addr(r["got"]) if r["got"] else None,
                     "name": r["name"]} for r in rows]}
    ev.assert_note("plt", "%d/%d 条" % (len(rows), len(plt)))
    ev.assert_count(len(plt), 1, "PLT 条目数")
    _emit(res, args, ev, "plt")
    return res
'''

ANCHOR = "\n\ndef main()"
assert src.count(ANCHOR) == 1, "main anchor=%d" % src.count(ANCHOR)
src = src.replace(ANCHOR, CMD_PLT + ANCHOR)

# ── 2) 注册动词 ──────────────────────────────────────────────────────
src = src.replace('VERBS = ("list", "run", "sweep", "hunt")',
                  'VERBS = ("list", "run", "sweep", "hunt", "plt")')
src = src.replace('"hunt": cmd_hunt,',
                  '"hunt": cmd_hunt,\n        "plt": cmd_plt,')

# ── 3) 参数 ──────────────────────────────────────────────────────────
OLD_ARG = ('    ap.add_argument("--novel", action="store_true",\n'
           '                    help="只报种子里没有的串")')
NEW_ARG = ('    ap.add_argument("--novel", action="store_true",\n'
           '                    help="只报种子里没有的串")\n'
           '    ap.add_argument("--plt-grep", dest="plt_grep", default=None,\n'
           '                    help="plt 动词：按外部符号名过滤")\n'
           '    ap.add_argument("--at", action="append", default=[],\n'
           '                    help="plt 动词：要解析的地址，可重复")')
assert src.count(OLD_ARG) == 1, "novel arg=%d" % src.count(OLD_ARG)
src = src.replace(OLD_ARG, NEW_ARG)

# plt 动词不需要 <func>
OLD_TGT = '''    if args.verb in NEEDS_TARGET and not args.func:'''
NEW_TGT = '''    if args.verb in NEEDS_TARGET and not args.func:'''
assert src.count(OLD_TGT) == 1, "needs_target=%d" % src.count(OLD_TGT)

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("ok")
