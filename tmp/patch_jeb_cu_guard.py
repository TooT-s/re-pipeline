# -*- coding: utf-8 -*-
"""给 ops/jeb-batch.py 加「code-unit 前置检查」：对 ELF 明确报错，而不是让 JEB 抛
ValueError: 未找到 / 需要类全名。

同时记录 2026-12-05 的实测结论：
  types / hierarchy / overrides / disasm / method-info / fields / packages
  都需要 JEB 的 code unit（DEX/APK 有，ELF .so 没有）。
"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "ops", "jeb-batch.py")

NEED_CU = ("types", "hierarchy", "overrides", "disasm", "method-info",
           "fields", "packages", "classes", "decompile", "bulk-auto-rename",
           "rename", "comments", "set-comment", "add-dex", "create-package",
           "move-to-package", "rename-pseudo-vars", "decompiler-events",
           "analysis", "xrefs", "units")

ANCHOR = '    # ── 脚本与动词 ──'

BLOCK = u'''    # ── code-unit 前置检查（2026-12-05 实测）──
    # types / hierarchy / overrides / disasm / method-info / fields / packages
    # 等都走 JEB 的 code unit；ELF .so 没有 code unit，JEB 只会抛
    #   ValueError: 未找到 <addr>  或  「动词 disasm 需要类全名」
    # 在这里明确报出来，省得调用方拿到裸 ok=False 去猜。
    _NEED_CU = %r
    if args.verb in _NEED_CU and args.binary and args.binary != "-":
        try:
            with open(args.binary, "rb") as _fh:
                _magic = _fh.read(4)
        except OSError:
            _magic = b""
        if _magic == b"\\x7fELF":
            sys.stderr.write(
                "jeb-batch: 动词 %%s 需要 JEB code unit（DEX/APK），"
                "目标是 ELF .so 没有 code unit；请改用 cli-ida / cli-bn / "
                "cli-ghidra 或 cli-uc 处理 ELF。\\n" %% args.verb)
            if not args.envelope:
                return 4

''' % (NEED_CU,)


def main():
    s = io.open(P, encoding="utf-8").read()
    if "_NEED_CU" in s:
        print("already patched")
        return
    if ANCHOR not in s:
        raise SystemExit("anchor not found: %r" % ANCHOR)
    if s.count(ANCHOR) != 1:
        raise SystemExit("anchor appears %d times" % s.count(ANCHOR))
    s = s.replace(ANCHOR, BLOCK + ANCHOR, 1)
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("patched, new len", os.path.getsize(P))


if __name__ == "__main__":
    main()
