# -*- coding: utf-8 -*-
"""JEB 加密/混淆能力清点：目标是 z3 符号执行 + string deobfuscation API。

JEB 自带的 z3-5.1.0.jar 说明它内置 SMT 求解器。问题是: **它暴露给脚本的
入口在哪**？逐个 class 扫常量池找 API 名字, 而不是靠猜。
"""
import io
import json
import os
import re
import struct
import sys
import zipfile

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
Z3JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\z3-5.1.0.jar"

# 想找的能力族。命中后会打印具体类名, 便于进一步 javap。
FAMILIES = {
    "z3_smt": ["z3", "SMT", "Smt", "Solver", "solver", "Ast", "Context"],
    "string_deobf": ["StringDecrypt", "deobfus", "Deobfus", "stringdecrypt",
                     "Decryptor", "decryptor", "ConstPool", "constpool"],
    "simplify": ["Simplif", "simplif", "Optimiz", "optimiz", "Fold",
                 "fold", "Propag",
                 ],
    "dynamic": ["Frida", "frida", "Emulat", "emulat", "Unicorn",
                "unicorn", "Tracer", "tracer"],
    "ir_microcode": ["Microcode", "microcode", "DataFlow", "dataflow",
                     "Dataflow", "SSA", "ssa"],
}


def strings_in_class(data):
    """从 class 文件常量池里抠出 UTF8 字符串(极简解析, 够用)。"""
    out = []
    if len(data) < 10:
        return out
    try:
        count = struct.unpack(">H", data[8:10])[0]
    except struct.error:
        return out
    i = 10
    n = 1
    while n < count and i < len(data):
        tag = data[i]
        i += 1
        if tag == 1:              # Utf8
            try:
                ln = struct.unpack(">H", data[i:i + 2])[0]
            except struct.error:
                break
            i += 2
            try:
                out.append(data[i:i + ln].decode("utf-8", "replace"))
            except Exception:                      # noqa: BLE001
                pass
            i += ln
        elif tag in (7, 8, 16, 19, 20):
            i += 2
        elif tag in (15,):
            i += 3
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            i += 4
        elif tag in (5, 6):
            i += 8
            n += 1
        else:
            break
        n += 1
    return out


def scan(jar, families, limit_classes=None):
    zf = zipfile.ZipFile(jar)
    names = [n for n in zf.namelist() if n.endswith(".class")]
    if limit_classes:
        names = names[:limit_classes]
    hits = {k: [] for k in families}
    for nm in names:
        try:
            data = zf.read(nm)
        except KeyError:
            continue
        ss = strings_in_class(data)
        if not ss:
            continue
        blob = "\n".join(ss)
        for fam, pats in families.items():
            if any(p in blob for p in pats):
                hits[fam].append(nm)
    return len(names), hits


def main():
    if not os.path.isfile(JAR):
        print("missing", JAR)
        return 2
    print("scannning", JAR, "(%.1f MB)" % (os.path.getsize(JAR) / 1048576.0))
    total, hits = scan(JAR, FAMILIES)
    print("classes:", total)
    for fam, cls in hits.items():
        print("\n[%s] %d classes" % (fam, len(cls)))
        for c in sorted(cls)[:14]:
            print("   ", c)
        if len(cls) > 14:
            print("    ... +%d" % (len(cls) - 14))

    # z3 jar 里的公开类
    if os.path.isfile(Z3JAR):
        zf = zipfile.ZipFile(Z3JAR)
        zn = [n for n in zf.namelist() if n.endswith(".class")]
        print("\n[z3 jar] classes:", len(zn))
        toplevel = sorted({n for n in zn if n.count("/") <= 2})[:24]
        for c in toplevel:
            print("   ", c)

    out = r"C:\Users\20484\Documents\Default Project\tmp\jeb_crypto_survey.json"
    io.open(out, "w", encoding="utf-8").write(json.dumps(
        {k: sorted(v) for k, v in hits.items()}, ensure_ascii=False, indent=1))
    print("\nwrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
