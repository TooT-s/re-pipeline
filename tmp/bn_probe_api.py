# -*- coding: utf-8 -*-
"""BN 活体 API introspection: 顶层命名空间 + 关键类的方法表。

目的: 找出**已安装但未包装**的能力(而非从 .py 源码猜)。
"""
import os, sys, io, json
BNPY = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
sys.path.insert(0, BNPY)
OUT = r"C:\Users\20484\Documents\Default Project\tmp\bn_api.txt"
fh = io.open(OUT, "w", encoding="utf-8")
def w(m):
    fh.write(m + "\n"); fh.flush()

import binaryninja as bn
w("BN version: %s" % bn.core_version())
w("BN build  : %s" % bn.core_build_id())

# 顶层可导入的名字
top = [n for n in dir(bn) if not n.startswith("_")]
w("\n=== binaryninja top-level: %d names ===" % len(top))
w(", ".join(top))

# 关键模块能不能 import（能 import = 本机可用）
mods = ["demangle", "similarity", "typearchive", "basedetection", "flowgraph",
        "transform", "firmwareninja", "downloadprovider", "associateddatastore",
        "lineformatter", "renderlayer", "stringrecognizer", "filemetadata",
        "settings", "debuginfo", "typeparser", "typelibrary", "typecontainer",
        "database", "undo", "secretsprovider", "platform", "workflow",
        "lineardisassembly", "interaction", "datarender", "constantrenderer",
        "typeprinter", "externallibrary", "component", "functionrecognizer",
        "highlight", "language", "architecture", "update", "requirementcheck"]
w("\n=== module import check ===")
for m in mods:
    try:
        mod = getattr(bn, m)
        w("  OK   binaryninja.%s" % m)
    except AttributeError:
        try:
            __import__("binaryninja." + m)
            w("  OK*  binaryninja.%s (submodule import)" % m)
        except Exception as e:
            w("  FAIL binaryninja.%s -> %s" % (m, type(e).__name__))

# 关键类的方法表
CLASSES = ["BinaryView", "Function", "Symbol", "Type", "Structure", "Enumeration",
           "DataBuffer", "Metadata", "Architecture", "Platform", "Logger"]
for cn in CLASSES:
    c = getattr(bn, cn, None)
    if c is None:
        w("\n=== %s: ABSENT ===" % cn); continue
    mem = sorted(n for n in dir(c) if not n.startswith("_"))
    w("\n=== %s: %d public members ===" % (cn, len(mem)))
    w(", ".join(mem))
fh.close()
print("wrote", OUT)
