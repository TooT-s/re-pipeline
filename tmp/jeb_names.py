# -*- coding: utf-8 -*-
"""JEB 反混淆能力：按**类名**精确扫描，不做常量池模糊匹配。

上一版把 "Context"/"Solver" 这类词当常量池子串搜，命中 604 个类 —— 等于没筛。
这一版只认类名里的关键词，并把结果按包分组，便于看清 JEB 到底把反混淆
放在哪一层。
"""
import io
import json
import os
import sys
import zipfile

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"

# 类名关键词 -> 能力族
NAME_RULES = [
    ("string_decrypt", ["StringDecrypt", "StringDeobf", "Decryptor",
                        "ConstPool", "StringEncrypt", "EncryptedString"]),
    ("deobf_generic", ["Deobfusc", "AntiObfusc", "Obfuscation",
                       "Deobf", "UnObfusc", "Unpack", "Unpacker"]),
    ("smt_symbolic", ["Smt", "SMT", "Symbolic", "SymbolicExecution",
                      "PathConstraint", "ConstraintSolver"]),
    ("emulation", ["Emulat", "Emulator", "EmulationHooks", "Emulated"]),
    ("microcode_ir", ["Microcode", "Lifted", "IRBuilder", "IrBuilder",
                      "SSA", "Ssa"]),
    ("decompiler_api", ["IDecompilerUnit", "DecompilerUnit", "Decompilation",
                        "DecompilerEvent"]),
    ("reflection", ["Unreflect", "ReflectCall", "Reflection", "Reflect"]),
    ("antidebug", ["AntiDebug", "AntiDebugger", "AntiEmul", "AntiVm"]),
]


def main():
    if not os.path.isfile(JAR):
        print("missing", JAR)
        return 2
    zf = zipfile.ZipFile(JAR)
    names = [n[:-6] for n in zf.namelist() if n.endswith(".class")]
    print("jar classes:", len(names))

    for fam, keys in NAME_RULES:
        hits = sorted({n for n in names if any(k in n for k in keys)})
        # 排掉内部类与明显的第三方
        hits = [h for h in hits if "$" not in h]
        print("\n== %s : %d ==" % (fam, len(hits)))
        for h in hits[:18]:
            print("   ", h.replace("/", "."))
        if len(hits) > 18:
            print("    ... +%d" % (len(hits) - 18))

        # 按包聚合, 看它属于哪一层
        pkgs = {}
        for h in hits:
            pkg = "/".join(h.split("/")[:-1])
            pkgs[pkg] = pkgs.get(pkg, 0) + 1
        top = sorted(pkgs.items(), key=lambda x: -x[1])[:4]
        if top:
            print("    pkgs:", ", ".join("%s(%d)" % (p.split("/")[-1] or p, n)
                                         for p, n in top))

    return 0


if __name__ == "__main__":
    sys.exit(main())
