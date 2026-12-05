# -*- coding: utf-8 -*-
"""扫描 jeb.jar 全类名, 按去混淆语义分桶。"""
import zipfile, re, io, json, collections

JAR = r"jeb\bin\app\jeb.jar"
names = []
with zipfile.ZipFile(JAR) as z:
    for n in z.namelist():
        if n.endswith(".class"):
            names.append(n[:-6].replace("/", "."))

print("total classes:", len(names))

BUCKETS = {
    "symbolic":   r"symbol|solver|constraint|z3|path.?cond|feasib|smt",
    "deobfusc":   r"deobf|unobfusc|simplif|deflat|opaque|provenance|reduc|optimi[sz]",
    "emulate":    r"emul|vm_?state|interpre|abstract.?state|concrete|trit|taint",
    "decrypt":    r"decrypt|decipher|unxor|decod|entropy|xor",
    "ssa":        r"\bssa\b|phi|domin|use.?def|dataflow|data_flow|defuse",
    "ir":         r"\.ir\.|icode|microcode|hir|mir|lir|ast\.",
    "dextarget":  r"IDex|dexdec|DexDecompiler",
    "mcp":        r"mcp|Mcp",
}
res = {k: [] for k in BUCKETS}
for n in names:
    for k, pat in BUCKETS.items():
        if re.search(pat, n, re.I):
            res[k].append(n)

out = {k: {"count": len(v), "sample": sorted(v)[:14]} for k, v in res.items()}
print(json.dumps(out, indent=2, ensure_ascii=False)[:7000])
io.open("tmp/jeb_classes.json", "w", encoding="utf-8").write(json.dumps(res, indent=2, ensure_ascii=False))
