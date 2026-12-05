# -*- coding: utf-8 -*-
"""快探针: 不加载二进制, 只 start pyghidra 后读 SymbolType 各成员的真实字符串。"""
import os, sys, io, importlib.util as iu
HERE = r"C:\Users\20484\Documents\Default Project\ops"
sys.path.insert(0, HERE)
spec = iu.spec_from_file_location("ghb", os.path.join(HERE, "ghidra-batch.py"))
ghb = iu.module_from_spec(spec); sys.modules["ghb"] = ghb; spec.loader.exec_module(ghb)
ghb.ensure_ghidra_env()
import pyghidra; pyghidra.start()
from ghidra.program.model.symbol import SymbolType
out = []
for a in dir(SymbolType):
    if a.startswith("_") or not a.isupper():
        continue
    v = getattr(SymbolType, a)
    try: s = str(v)
    except Exception as e: s = "STR-ERR:%s" % e
    try: t = v.toString()
    except Exception as e: t = "TOS-ERR:%s" % e
    try: n = v.name()
    except Exception as e: n = "NAME-ERR:%s" % e
    out.append("%-20s str=%-18r toString=%-18r name=%r" % (a, s, t, n))
io.open(r"C:\Users\20484\Documents\Default Project\tmp\gh_nsfast.txt", "w", encoding="utf-8").write("\n".join(out))
print("\n".join(out))
