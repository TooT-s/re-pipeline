# -*- coding: utf-8 -*-
"""把 sturb 混淆串扫描收进 uc_batch_lib，并在 uc-batch.py 注册第 6 个动词。

动机（2026-12-05）：
  `tmp/sturb_deobf.py` 已经证明能确定性还原「mov 立即数 + sturb 逐字节」
  型混淆（位移量从 `ldrb wN,[xM,#o]` → `sub wN,wN,#K` 读，不暴破），
  在 libsaasCorePlayer.so 上还原出 7 条（含 SLS 真实 project/logstore）。
  但它是 tmp/ 里的外部脚本，进不了聚合器。这里把它做成 cli-uc 的动词。

设计要点：
  - 编译期常量不是 sturb：只认 `mov wN,#imm` 之后紧跟的 `sturb wN,[fp,#off]`
  - 位移量确定性获取，失败才退化暴破
  - 英文词表打分过滤，避免把随机字节当字符串
"""
import io
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(ROOT, "ops", "uc_batch_lib.py")
CLI = os.path.join(ROOT, "ops", "uc-batch.py")

LIB_BLOCK = u'''

# ── 逐字节 sturb 字符串混淆还原 ───────────────────────────────────────────
# 形态（libsaasCorePlayer.so checkPlugin @0x14fa9c 实测）：
#     mov   w21, #0x6d
#     sturb w21, [x29, #-0xd8]
#     mov   w10, #0x6c
#     sturb w10, [x29, #-0xd7]
# 运行期再整体 `-= K`。文件里没有任何明文字节，strings/grep 必然 0 命中，
# IDA 显示的 qmemcpy 是它把这段模式识别后美化出来的，字节并不在文件里。

_STURB_WORDS = (
    " the ", " and ", " for ", " you ", " please ", " license ", " error ",
    " https://", "http://", " not ", " with ", " this ", " that ", " from ",
    " have ", " will ", " info ", " provide ", " correct ", " before ",
    " more ", " visit ", " api ", " sdk ", " key ", " video ", " player ",
    " failed ", " invalid ", " unsupported ", " missing ", " cannot ",
    " unable ", " file ", " path ", " your ", " used ", " only ", " log ",
    " track ", " aliyun ", " logstore ", " project ", " endpoint ",
)


def _sturb_score(s):
    low = " " + s.lower() + " "
    n = sum(low.count(w) for w in _STURB_WORDS)
    if "https://" in low:
        n += 4
    return n


def _sturb_decode(bs, delta):
    out = []
    for x in bs:
        c = (x - delta) & 0x7F
        out.append(chr(c) if 32 <= c < 127 else "\\x00")
    return "".join(out)


def _sturb_runs(slots, minlen):
    keys = sorted(slots)
    out = []
    cur = bytearray()
    prev = None
    for k in keys:
        if prev is None or k == prev + 1:
            cur.append(slots[k])
        else:
            if len(cur) >= minlen:
                out.append(bytes(cur))
            cur = bytearray([slots[k]])
        prev = k
    if len(cur) >= minlen:
        out.append(bytes(cur))
    return out


def _sturb_deltas(insns):
    """从 `ldrb` → `sub wN,wN,#K` 解密循环读位移量（确定性，不暴破）。"""
    dels = []
    recent_ldrb = False
    for m, ops in insns:
        if m in ("ldrb", "ldurb", "ldrsb"):
            recent_ldrb = True
            continue
        if recent_ldrb and m in ("sub", "add", "subs", "adds") \\
                and len(ops) == 3 and ops[2].startswith("#"):
            try:
                k = int(ops[2].lstrip("#"), 0)
            except Exception:
                k = None
            if k is not None and 0 < k < 64:
                v = k if m.startswith("sub") else (256 - k) & 0x7F
                if v not in dels:
                    dels.append(v)
            recent_ldrb = False
            continue
        if m in ("sturb", "strb", "restrb", "stur", "str"):
            recent_ldrb = False
    return dels


def sturb_scan(e, minlen=12, cap_func=8192, max_insn=4000, min_score=3,
               only_func=None):
    """扫全库的 sturb 混淆串。

    返回 {"funcs", "funcs_with_sturb", "n", "found":[{ea,off,n,score,delta,text}]}
    """
    starts = sorted(set(list(e.syms.values()) + list(e.recover_eh())))
    if only_func is not None:
        starts = [a for a in starts if int(a) == int(only_func)]
    found = []
    n_run = 0
    for i, a in enumerate(starts):
        nxt = starts[i + 1] if i + 1 < len(starts) else a + cap_func
        size = min(nxt - a, cap_func)
        if size < 16:
            continue
        try:
            blob = e.read_at(a, size)
        except Exception:
            continue
        regs = {}
        slots = {}
        insns = []
        cnt = 0
        for ii in Cs(CS_ARCH_ARM64, CS_MODE_ARM).disasm(blob, a):
            cnt += 1
            if cnt > max_insn:
                break
            m = ii.mnemonic
            ops = [o.strip() for o in ii.op_str.split(",")]
            insns.append((m, ops))
            if m in ("mov", "movz") and len(ops) == 2 and ops[1].startswith("#"):
                try:
                    regs[ops[0]] = int(ops[1].lstrip("#"), 0) & 0xFF
                except Exception:
                    pass
                continue
            if m in ("sturb", "strb", "restrb") and len(ops) >= 2:
                src = ops[0]
                mem = ii.op_str[ii.op_str.find("["):]
                if "#" not in mem:
                    continue
                try:
                    off = int(mem.split("#")[1].split("]")[0].strip(), 0)
                except Exception:
                    continue
                if src in regs:
                    slots[off] = regs[src]
        if len(slots) < minlen:
            continue
        n_run += 1
        dels = _sturb_deltas(insns)
        cands = dels if dels else list(range(0, 26))
        for base_off, raw in _sturb_runs(slots, minlen):
            best = None
            for d in cands:
                t = _sturb_decode(raw, d)
                sc = _sturb_score(t)
                if best is None or sc > best[0]:
                    best = (sc, d, t)
            sc, d, txt = best
            if sc >= min_score:
                found.append({"ea": fmt_addr(a), "off": fmt_addr(base_off),
                              "n": len(raw), "score": sc, "delta": d,
                              "text": txt})
    found.sort(key=lambda f: -f["score"])
    return {"funcs": len(starts), "funcs_with_sturb": n_run,
            "n": len(found), "found": found}
'''


CLI_CMD = u'''
def cmd_sturb(e, args, ev):
    """逐字节 sturb 字符串混淆还原。

    静态扫描（strings / grep / .rodata）对这一类**必然 0 命中**，因为密文
    被展开成逐字节 `mov` 立即数，文件里不存在明文或密文字节。
    """
    r = sturb_scan(e, minlen=args.min_len or 12,
                   min_score=args.sturb_min_score,
                   only_func=(int(args.func, 0) if args.func else None))
    if args.filter:
        import re as _re
        try:
            rx = _re.compile(args.filter, _re.I)
        except Exception:
            rx = None
        if rx is not None:
            r["found"] = [f for f in r["found"] if rx.search(f["text"])]
            r["n"] = len(r["found"])
    if args.limit:
        r["found"] = r["found"][:args.limit]
    r["returned"] = len(r["found"])
    ev.assert_count(r["funcs"], 1, "函数数 >= 1")
    ev.assert_note("含 sturb 段的函数", str(r["funcs_with_sturb"]))
    ev.assert_count(r["n"], 1, "解出至少 1 条字符串")
    for f in r["found"][:5]:
        ev.assert_note("样例 %s" % f["ea"], f["text"][:110])
    return _emit(r, args, ev, "sturb")
'''


def main():
    lib = io.open(LIB, encoding="utf-8").read()
    if "def sturb_scan(" in lib:
        print("lib already patched")
    else:
        io.open(LIB, "a", encoding="utf-8", newline="\n").write(LIB_BLOCK)
        print("lib patched, len=%d" % os.path.getsize(LIB))

    s = io.open(CLI, encoding="utf-8").read()
    changed = []

    if "def cmd_sturb(" not in s:
        anchor = "\nVERBS = ("
        if anchor not in s:
            raise SystemExit("anchor VERBS not found")
        s = s.replace(anchor, CLI_CMD + anchor, 1)
        changed.append("cmd_sturb")

    if '"sturb"' not in s.split("VERBS = (")[1].split(")")[0]:
        s = s.replace('VERBS = ("list", "run", "sweep", "hunt", "plt")',
                      'VERBS = ("list", "run", "sweep", "hunt", "plt", "sturb")', 1)
        changed.append("VERBS")

    if '"sturb": cmd_sturb' not in s:
        s = s.replace('"hunt": cmd_hunt, "plt": cmd_plt}',
                      '"hunt": cmd_hunt, "plt": cmd_plt,\n                "sturb": cmd_sturb}', 1)
        changed.append("handlers")

    if "--sturb-min-score" not in s:
        s = s.replace(
            '    ap.add_argument("--envelope", action="store_true")',
            '    ap.add_argument("--sturb-min-score", dest="sturb_min_score",\n'
            '                    type=int, default=3,\n'
            '                    help="sturb: 英文词表打分阈值")\n'
            '    ap.add_argument("--min-len", dest="min_len", type=int, default=12,\n'
            '                    help="sturb: 还原串最小长度")\n'
            '    ap.add_argument("--envelope", action="store_true")', 1)
        changed.append("args")

    # 从 lib 导入 sturb_scan
    if "sturb_scan" not in s.split("from uc_batch_lib import")[1].split("\n\n")[0]:
        i = s.find("from uc_batch_lib import")
        j = s.find(")", i)
        if j > 0:
            s = s[:j] + ", sturb_scan" + s[j:]
            changed.append("import")

    io.open(CLI, "w", encoding="utf-8", newline="\n").write(s)
    print("cli changed: %s  len=%d" % (changed, os.path.getsize(CLI)))


if __name__ == "__main__":
    main()
