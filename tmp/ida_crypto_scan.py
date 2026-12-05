# -*- coding: utf-8 -*-
"""IDA 加密/去混淆 API 面清点。

口径: 只认**导出的符号名**, 不看注释/wiki。
三个候选位置:
  ida95\python        -> idapython 的 idc.py / ida_*.py (经典 API)
  D:\Lib\site-packages\ida_domain -> 结构化封装
  ida95\idalib\python -> idalib 运行时

分组语义, 每组给出「驱动里是否已有对应动词」。
"""
import io, json, os, re, sys

IDAPY = r"C:\Users\20484\ida95\python"
DOMAIN = r"D:\Lib\site-packages\ida_domain"

GROUPS = {
    "microcode": ["microcode", "mba_t", "mblock_t", "minsn_t", "mop_t",
                  "hexrays", "decompile_func", "optinsn", "mcallinfo"],
    "string_decrypt": ["decrypt", "xor", "obfusc", "deobf", "unpack",
                       "decode_string", "const_str", "strlit"],
    "emulation": ["emulate", "emu_", "appcall", "umight", "program_snapshot",
                  "dbg_", "debugger"],
    "type_recovery": ["guess_type", "apply_type", "reconstruct", "lvars",
                      "ctree", "citem", "cexpr"],
    "sig_match": ["sig_", "flirt", "lumina", "funcsig", "unpacker"],
}

def driver_blob():
    parts = []
    for n in os.listdir("ops"):
        if n.endswith(".py"):
            try:
                parts.append(io.open(os.path.join("ops", n), encoding="utf-8",
                                     errors="replace").read())
            except OSError:
                pass
    return "\n".join(parts)

def collect_defs(root):
    """收集 root 下所有 .py 里的 def/class 名 + 模块级常量名。"""
    names = set()
    files = 0
    if not os.path.isdir(root):
        return names, 0
    for dp, _dn, fns in os.walk(root):
        for fn in fns:
            if not fn.endswith(".py"):
                continue
            files += 1
            try:
                s = io.open(os.path.join(dp, fn), encoding="utf-8",
                            errors="replace").read()
            except OSError:
                continue
            names |= set(re.findall(r"^\s*(?:def|class)\s+([A-Za-z_]\w*)", s, re.M))
            names |= set(re.findall(r"^([A-Z][A-Z0-9_]{2,})\s*=", s, re.M))
    return names, files

def main():
    drv = driver_blob()
    out = {"roots": {}}
    for label, root in (("idapython", IDAPY), ("ida_domain", DOMAIN)):
        names, files = collect_defs(root)
        out["roots"][label] = {"path": root, "exists": os.path.isdir(root),
                               "py_files": files, "names": len(names)}
        print("%-12s %-40s files=%-5d names=%d" %
              (label, root, files, len(names)))

        grouped = {}
        for g, pats in GROUPS.items():
            hits = []
            for p in pats:
                m = sorted(n for n in names if p.lower() in n.lower())
                if m:
                    hits.append({"pattern": p, "count": len(m),
                                 "examples": m[:8],
                                 "in_driver": p.lower() in drv.lower()})
            if hits:
                grouped[g] = hits
        out["roots"][label]["groups"] = grouped
        for g, hits in grouped.items():
            tot = sum(h["count"] for h in hits)
            unc = [h["pattern"] for h in hits if not h["in_driver"]]
            print("    %-16s n=%-4d uncovered=%s" % (g, tot, unc[:6]))

    dst = os.path.join("tmp", "ida_crypto.json")
    io.open(dst, "w", encoding="utf-8").write(
        json.dumps(out, indent=2, ensure_ascii=False))
    print("\nwrote", dst)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
