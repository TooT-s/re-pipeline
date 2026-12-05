# -*- coding: utf-8 -*-
"""把 ida_domain 的类方法 vs 现有 16 动词映射, 输出高价值缺口。"""
import json, io

API = json.load(io.open(r"tmp\ida_api_full.json", encoding="utf-8"))

# 现有 16 动词已覆盖的能力（人工映射）
COVERED = {
    "funcs":     {"functions.Functions.get_all", "functions.Functions.get_at",
                  "functions.Functions.get_name"},
    "decompile": {"pseudocode.Pseudocode.get_text", "pseudocode.Pseudocode.__init__"},
    "xrefs":     {"xrefs.Xrefs.get_to", "xrefs.Xrefs.get_from"},
    "strings":   {"strings.Strings.get_all"},
    "imports":   {"imports.Imports.get_all"},
    "entries":   {"entries.Entries.get_all"},
    "segments":  {"segments.Segments.get_all"},
    "types":     {"types.Types.get_local_type", "types.Types.get_named_type",
                  "types.Types.set_local_type"},
    "lvars":     {"pseudocode.Pseudocode.get_local_vars"},
    "ctree":     {"pseudocode.Pseudocode.get_ctree"},
    "microcode": {"microcode.Microcode.get_microcode"},
    "patch":     {"bytes.Bytes.patch_bytes"},
    "script":    {"database.Database.execute_script"},
    "save":      {"database.Database.save"},
}

# 高价值类
WANT = {
    "functions": ["Functions", "Function"],
    "pseudocode": ["Pseudocode"],
    "xrefs": ["Xrefs"],
    "types": ["Types"],
    "strings": ["Strings"],
    "names": ["Names"],
    "heads": ["Heads"],
    "flowchart": ["FlowChart", "BasicBlock"],
    "instructions": ["Instructions"],
    "operands": ["Operands", "ImmediateOperand", "MemoryOperand",
                 "RegisterOperand", "PhraseOperand", "DisplOperand"],
    "comments": ["Comments"],
    "entries": ["Entries"],
    "imports": ["Imports"],
    "segments": ["Segments"],
    "bytes": ["Bytes"],
    "microcode": ["Microcode", "MicrocodeInstruction"],
    "database": ["Database"],
}

rows = []
for mod, classes in WANT.items():
    d = API.get(mod) or {}
    for c in classes:
        info = d.get(c)
        if not isinstance(info, dict) or info.get("_kind") != "class":
            continue
        for mname, sig in (info.get("members") or {}).items():
            key = "%s.%s.%s" % (mod, c, mname)
            if key in COVERED.get(mod, set()) or key in COVERED.get(
                    next((v for v, ks in COVERED.items() if any(
                        key in k for k in ks)), ""), set()):
                continue
            rows.append({"mod": mod, "cls": c, "method": mname, "sig": sig})

# 打印: 按模块分组，只留看起来有信息量的（方法名长度>3 且非 dunder）
io.open(r"tmp\ida_gap.json", "w", encoding="utf-8").write(
    json.dumps(rows, indent=1, ensure_ascii=False))
print("total uncovered methods: %d" % len(rows))
bymod = {}
for r in rows:
    bymod.setdefault(r["mod"], []).append(r)
for mod in sorted(bymod, key=lambda m: -len(bymod[m])):
    rs = bymod[mod]
    print("\n### %-12s %d" % (mod, len(rs)))
    # 只列签名（去掉一长串 Exception 类）
    seen = set()
    out = []
    for r in rs:
        k = r["method"]
        if k in seen: continue
        seen.add(k)
        out.append("%s%s" % (k, r["sig"]))
    print("  " + "\n  ".join(out[:26]))
