# -*- coding: utf-8 -*-
"""BN 全 API 面清点: 把核心对象的方法表 dump 出来, 与已封装 verb 对比找遗落。"""
import io, json, sys

BNPY = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BNPY not in sys.path:
    sys.path.insert(0, BNPY)
import binaryninja as bn

bv = bn.load(r"C:\Windows\System32\notepad.exe", update_analysis=False)
TARGETS = {
    "BinaryView": bv,
    "Function": None,
    "MediumLevelILFunction": None,
    "LowLevelILFunction": None,
    "HighLevelILFunction": None,
    "Symbol": None,
    "Type": None,
    "Section": None,
    "Segment": None,
    "AnalysisInfo": None,
    "Database": None,
    "FileMetadata": None,
    "Platform": None,
    "Architecture": None,
    "FunctionGraph": None,
    "BasicBlock": None,
    "ReferenceSource": None,
    "Tag": None,
}
out = {}
funcs = list(bv.functions)
if funcs:
    f = funcs[0]
    TARGETS["Function"] = f
    try: TARGETS["MediumLevelILFunction"] = f.mlil
    except Exception: pass
    try: TARGETS["LowLevelILFunction"] = f.llil
    except Exception: pass
    try: TARGETS["HighLevelILFunction"] = f.hlil
    except Exception: pass
    try:
        bl = list(f.basic_blocks)
        if bl: TARGETS["BasicBlock"] = bl[0]
    except Exception: pass
    try: TARGETS["FunctionGraph"] = f
    except Exception: pass
try:
    syms = list(bv.get_symbols())
    if syms: TARGETS["Symbol"] = syms[0]
except Exception: pass
try: TARGETS["Type"] = f.type
except Exception: pass
try:
    secs = list(bv.sections.values())
    if secs: TARGETS["Section"] = secs[0]
except Exception: pass
try:
    segs = bv.segments
    if segs: TARGETS["Segment"] = segs[0]
except Exception: pass
try: TARGETS["AnalysisInfo"] = bv.analysis_info
except Exception: pass
try: TARGETS["Database"] = bv.file
except Exception: pass
try: TARGETS["FileMetadata"] = bv.file.original_filename
except Exception: pass
try: TARGETS["Platform"] = bv.platform
except Exception: pass
try: TARGETS["Architecture"] = bv.arch
except Exception: pass
try:
    refs = list(bv.get_code_refs(next(iter(bv.functions)).start))
    if refs: TARGETS["ReferenceSource"] = refs[0]
except Exception: pass

for name, obj in TARGETS.items():
    if obj is None or isinstance(obj, str):
        continue
    try:
        methods = sorted(set(
            m for m in dir(obj)
            if not m.startswith("_") and callable(getattr(obj, m, None))
        ))
    except Exception:
        methods = []
    try:
        props = sorted(set(
            m for m in dir(obj)
            if not m.startswith("_") and not callable(getattr(obj, m, None))
        ))
    except Exception:
        props = []
    out[name] = {"methods": methods, "props": props}

# 模块级 API
mod = sorted(set(m for m in dir(bn) if not m.startswith("_")))
out["__module__"] = {"methods": mod, "props": []}

io.open(r"C:\Users\20484\Documents\Default Project\tmp\bn_survey.json", "w").write(
    json.dumps(out, indent=1))
print("dumped", {k: len(v["methods"]) + len(v["props"]) for k, v in out.items()})
