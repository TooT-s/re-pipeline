# -*- coding: utf-8 -*-
"""清点 Binary Ninja Python API 的完整公开面，对照已包装的 29 个 verb。"""
import os, io, re, json, sys

BN = r"C:\Users\20484\Documents\Default Project\bn_personal\python\binaryninja"
OUT = r"C:\Users\20484\Documents\Default Project\tmp\bn_surface.txt"

# 已包装动词 -> 它覆盖的 API 关键词
WRAPPED = {
    "info": "metadata", "funcs": "get_functions", "decompile": "get_hlil/get_mlil",
    "batch": "get_hlil", "strings": "get_strings", "data": "get_data_variables",
    "types": "get_types", "ssa": "ssa_form", "mlil": "mlil",
    "report": "hlil", "script": "exec", "xrefs": "get_code_refs",
    "callers": "callers", "callees": "callees", "comment": "set_comment",
    "symbol": "define_user_symbol", "type-edit": "define_user_type",
    "variable": "create_user_var", "section": "sections",
    "data-edit": "define_user_data_var", "relocs": "relocation_ranges",
    "segments": "segments", "sections": "sections",
    "mem-read": "read(", "stack-layout": "stack_layout",
    "complexity": "basic_blocks", "calling-conv": "calling_conventions",
    "prototype": "function_type", "project": "Project",
}

rows = []
for fn in sorted(os.listdir(BN)):
    if not fn.endswith(".py") or fn.startswith("_"):
        continue
    path = os.path.join(BN, fn)
    try:
        src = io.open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        continue
    mod = fn[:-3]
    klasses = re.findall(r"^class\s+(\w+)", src, re.M)
    funcs = re.findall(r"^def\s+(\w+)", src, re.M)
    # 模块级导出 API(去掉下划线开头)
    pub = [x for x in klasses + funcs if not x.startswith("_")]
    if not pub:
        continue
    rows.append({"module": mod, "size": len(src),
                 "classes": len(klasses), "funcs": len(funcs),
                 "public": pub[:40], "public_total": len(pub)})

fh = io.open(OUT, "w", encoding="utf-8")
fh.write("Binary Ninja Python surface: %d modules\n" % len(rows))
fh.write("=" * 90 + "\n")
for r in sorted(rows, key=lambda x: -x["public_total"]):
    fh.write("\n[%-24s] %6d bytes  classes=%-3d funcs=%-3d public=%d\n"
             % (r["module"], r["size"], r["classes"], r["funcs"], r["public_total"]))
    fh.write("    " + ", ".join(r["public"][:22]) + (" ..." if r["public_total"] > 22 else "") + "\n")
fh.close()
print("wrote", OUT, "modules:", len(rows))
