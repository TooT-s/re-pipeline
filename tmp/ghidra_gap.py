# -*- coding: utf-8 -*-
"""从 ghidra_survey.json 里挑「驱动没用、但高价值」的 API。

不打印全部（会有几百行），只按语义关键词分组，每组给前 N 个。
"""
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
SURVEY = os.path.join(HERE, "ghidra_survey.json")
DRIVER = os.path.join(os.path.dirname(HERE), "ops", "ghidra-batch.py")

res = json.load(open(SURVEY, encoding="utf-8"))
src = open(DRIVER, encoding="utf-8").read()

print("program=%s funcs=%s picked=%s decompile_ok=%s"
      % (res.get("program_name"), res.get("function_count"),
         res.get("picked_function"), res.get("decompile_completed")))

# 高价值语义：中间表示 / 数据流 / 类型 / 交叉引用 / 内存 / 块与控制流
GROUPS = {
    "HighFunction(反编译IR)": ("HighFunction", [
        "pcode", "varnode", "symbol", "local", "global", "basicblock",
        "block", "param", "clobber", "datatype", "decompile", "timeout",
        "entry", "return", "name", "function"]),
    "PcodeOp/数据流": ("PcodeOp", [
        "input", "output", "varnode", "seqnum", "opcode", "parent", "basicblock", "address"]),
    "Varnode": ("Varnode", [
        "size", "offset", "address", "high", "symbol", "constant", "register",
        "unique", "input", "def", "descendants", "lone"]),
    "HighVariable/HighSymbol": ("HighVariable", [
        "symbol", "name", "datatype", "instances", "representative", "storage"]),
    "Listing(指令/数据)": ("Listing", [
        "instruction", "data", "codeunit", "comment", "defined", "num", "relocat"]),
    "SymbolTable": ("SymbolTable", [
        "class", "namespace", "symbol", "label", "external", "variable", "type"]),
    "ReferenceManager": ("ReferenceManager", [
        "reference", "ref", "primary", "association", "count"]),
    "Memory": ("Memory", [
        "byte", "block", "permission", "initialized", "external", "address"]),
    "DataTypeManager": ("DataTypeManager", [
        "composite", "struct", "enum", "typedef", "pointer", "array", "function",
        "type", "resolve", "category", "conflict"]),
    "Function": ("Function", [
        "signature", "param", "local", "stack", "frame", "thunk", "calling",
        "convention", "variable", "repeatable", "inline", "noReturn", "body",
        "comment", "tag"]),
    "FunctionBody/AddressSet": ("FunctionBody", [
        "address", "range", "num", "min", "max", "contain", "intersect"]),
    "Program": ("Program", [
        "bookmark", "register", "language", "compiler", "property", "option",
        "relocat", "external", "image", "user", "modifier", "change"]),
}

for label, (cls, keys) in GROUPS.items():
    entry = res.get(cls)
    if not entry:
        continue
    unused = [m for m in entry.get("methods", []) if m not in src]
    hits = []
    for m in unused:
        low = m.lower()
        if any(k.lower() in low for k in keys):
            hits.append(m)
    print("\n## %s  (unused %d / %d)" % (label, len(unused), entry["count"]))
    print("   " + ", ".join(hits[:34]) if hits else "   (no keyword hit)")
    if len(hits) > 34:
        print("   ... +%d more" % (len(hits) - 34))

print("\n## 全量未使用方法（按类，仅计数）")
for k, v in res.items():
    if k.startswith("_") or not isinstance(v, dict) or "methods" not in v:
        continue
    unused = [m for m in v["methods"] if m not in src]
    print("  %-18s %d" % (k, len(unused)))
