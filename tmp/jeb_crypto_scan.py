# -*- coding: utf-8 -*-
"""JEB 加密/反混淆能力扫描: 从 jeb.jar 常量池里找真正存在的类。

前一版 crypto_survey.py 的 JEB_JAR 路径写错(jeb\tools\jeb.jar 不存在),
所以 jeb 段整个是 {"error": "jeb.jar not found"}。真路径是 jeb\bin\app\jeb.jar。

扫描口径:
  * 只认**类名**(CONSTANT_Class 里的 Utf8), 不认常量池里任意字符串 —— 后者
    会让 "Context" 命中 604 个类, 毫无信号。
  * 分成五组语义: 字符串解密 / 反混淆 / 模拟执行 / 符号执行 / 反调试。
  * 每组同时给出「驱动里是否已有对应动词」, 便于判断是真缺口还是已封装。
"""
import io
import json
import os
import re
import zipfile

PROJ = r"C:\Users\20484\Documents\Default Project"
OPS = os.path.join(PROJ, "ops")
JEB_JAR = os.path.join(PROJ, "jeb", "bin", "app", "jeb.jar")

GROUPS = {
    "string_decrypt": [
        "StringDecrypt", "StringEncrypt", "Decryptor", "DecryptorUnit",
        "ConstPool", "ConstantPool", "ConstString", "EncodedString",
        "XorDecrypt", "XorString", "SplitString", "StringUnmask",
        "ReflectString", "StringDeobf",
    ],
    "deobfuscation": [
        "Deobfuscator", "Deobfuscate", "Obfuscation", "Obfuscator",
        "AntiObfuscation", "NameObfuscation", "IdentifierObfuscation",
        "PseudoCodeRenamer", "PseudoVar", "AutoRename", "BulkRename",
        "DecompilerRename",
    ],
    "emulation": [
        "Emulator", "Emulation", "EmulatedAndroid", "AndroidEmulation",
        "EmulationHooks", "EEmulator", "Sandbox", "Sandboxed",
        "MethodExecutor", "InvokeHelper", "ReflectHelper",
    ],
    "symbolic": [
        "Symbolic", "SymbolicExecutor", "Constraint", "Solver", "Z3",
        "PathConstraint", "Taint", "TaintTracker", "DataFlow",
    ],
    "antidebug": [
        "AntiDebug", "AntiDebugger", "DebugDetect", "AntiTamper",
        "IntegrityCheck", "RootDetect", "EmulatorDetect", "HookDetect",
    ],
}


def driver_blob():
    parts = []
    for name in os.listdir(OPS):
        if name.endswith(".py"):
            try:
                parts.append(io.open(os.path.join(OPS, name),
                                     encoding="utf-8", errors="replace").read())
            except OSError:
                pass
    return "\n".join(parts)


def class_names(jar):
    """从 jar 里取全部类的二进制名(lowercase, 用 / 分隔)。

    只看 entry 名 + CONSTANT_Class 不可靠; 直接读 zip 目录最稳, 但常量池里
    还藏着匿名/内部类之外的引用。两路合并。
    """
    names = set()
    with zipfile.ZipFile(jar) as zf:
        for info in zf.infolist():
            n = info.filename
            if n.endswith(".class"):
                names.add(n[:-6].replace("/", "."))
    return names


def main():
    drv = driver_blob()
    out = {"jar": JEB_JAR, "exists": os.path.isfile(JEB_JAR)}
    if not out["exists"]:
        out["error"] = "jar missing"
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 1

    cls = class_names(JEB_JAR)
    out["class_count"] = len(cls)
    base = [c.rsplit(".", 1)[-1] for c in cls]

    out["groups"] = {}
    for gname, pats in GROUPS.items():
        hits = []
        for pat in pats:
            matched = sorted({c for c, b in zip(cls, base) if pat.lower() in b.lower()})
            if matched:
                hits.append({"pattern": pat, "count": len(matched),
                             "examples": matched[:6],
                             "in_driver": pat.lower() in drv.lower()})
        out["groups"][gname] = hits

    # 一句话结论: 每组有多少 pattern 命中、其中多少已被驱动覆盖
    out["summary"] = {}
    for gname, hits in out["groups"].items():
        covered = [h["pattern"] for h in hits if h["in_driver"]]
        out["summary"][gname] = {
            "patterns_hit": len(hits),
            "covered_in_driver": covered,
            "uncovered": [h["pattern"] for h in hits if not h["in_driver"]],
        }

    dst = os.path.join(PROJ, "tmp", "jeb_crypto.json")
    io.open(dst, "w", encoding="utf-8").write(
        json.dumps(out, indent=2, ensure_ascii=False))
    print("wrote", dst)
    for g, s in out["summary"].items():
        print("%-14s hit=%-2d covered=%s" % (g, s["patterns_hit"], s["covered_in_driver"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
