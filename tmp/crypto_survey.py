# -*- coding: utf-8 -*-
"""三平台「加密/混淆」API 面清点：找出存在但未暴露的能力。

思路: 不信文档、不看 GUI，直接扫二进制/API 里的符号与类名。
  JEB    -> 扫 jeb.jar 的 class 常量池, 找 decrypt/deobf/string-xor 相关类
  BN     -> 扫 binaryninjaui/python 的 API, 找 obfuscated string / string solver
  IDA    -> 扫 ida_domain + idapython 模块, 找 decrypt / microcode 相关函数

输出: 每个平台一张 (能力名, 是否已在 ops 驱动里出现) 的表。
"是否已出现"是用驱动源码子串匹配得出的, 只作为**线索**, 需人工确认。
"""
import io
import json
import os
import re
import subprocess
import sys
import zipfile

PROJ = r"C:\Users\20484\Documents\Default Project"
OPS = os.path.join(PROJ, "ops")
JEB_JAR = r"C:\Users\20484\Documents\Default Project\jeb\tools\jeb.jar"
BN_PY = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
IDAPY = r"C:\Users\20484\ida95\python"


def driver_blob():
    """把所有驱动的源码拼起来, 用来判断某项能力是否已被封装。"""
    parts = []
    for name in os.listdir(OPS):
        if name.endswith(".py"):
            try:
                parts.append(io.open(os.path.join(OPS, name),
                                     encoding="utf-8", errors="replace").read())
            except OSError:
                pass
    return "\n".join(parts)


# ---------------------------------------------------------------- JEB
JEB_PATTERNS = [
    "decrypt", "deobfus", "deobf", "stringdecrypt", "StringDecrypt",
    "ConstPool", "constpool", "xor", "Xor", "XOR",
    "Decryptor", "decryptor", "AntiObfus", "antidebug", "AntiDebug",
    "Unreflect", "unreflect", "ReflectCall", "reflect",
    "PseudoCode", "pseudocode",
]


def scan_jeb():
    if not os.path.isfile(JEB_JAR):
        return {"error": "jeb.jar not found", "path": JEB_JAR}
    zf = zipfile.ZipFile(JEB_JAR)
    names = [n for n in zf.namelist() if n.endswith(".class")]
    hits = {}
    for pat in JEB_PATTERNS:
        matched = [n for n in names if pat.lower() in n.lower()]
        if matched:
            hits[pat] = matched[:12]
    # 专门找 string decryption 相关的整个包
    pkgs = sorted({"/".join(n.split("/")[:-1]) for n in names
                   if "decrypt" in n.lower() or "deobf" in n.lower()})
    return {"class_count": len(names), "pattern_hits": hits,
            "decrypt_packages": pkgs[:20]}


# ---------------------------------------------------------------- BN
BN_PATTERNS = [
    "obfusc", "Obfusc", "string_solver", "StringSolver",
    "get_ascii_strings", "get_strings", "encrypted",
    "transform", "Transform", "deobf",
]


def scan_bn():
    out = {"root": BN_PY, "exists": os.path.isdir(BN_PY), "pattern_hits": {}}
    if not os.path.isdir(BN_PY):
        return out
    files = []
    for dirpath, _dn, fns in os.walk(BN_PY):
        for fn in fns:
            if fn.endswith(".py"):
                files.append(os.path.join(dirpath, fn))
    out["py_files"] = len(files)
    blob = ""
    for p in files:
        try:
            blob += io.open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            pass
    for pat in BN_PATTERNS:
        n = blob.count(pat)
        if n:
            out["pattern_hits"][pat] = n
    # 找 API 里的函数名
    fns = sorted(set(re.findall(r"def\s+(\w*(?:obfusc|decrypt|string)\w*)\s*\(",
                                blob, re.I)))
    out["py_funcs"] = fns[:40]
    return out


# ---------------------------------------------------------------- IDA
IDA_PATTERNS = [
    "decrypt", "deobf", "obfusc", "microcode", "MicroCode",
    "find_binary_sequence", "find_text", "search",
]


def scan_ida():
    out = {"root": IDAPY, "exists": os.path.isdir(IDAPY), "pattern_hits": {}}
    if not os.path.isdir(IDAPY):
        return out
    # ida_domain 在 site-packages
    cands = [IDAPY,
             r"D:\Lib\site-packages\ida_domain",
             r"C:\Users\20484\tools\re-venv\Lib\site-packages\ida_domain"]
    files = []
    for root in cands:
        if not os.path.isdir(root):
            continue
        for dirpath, _dn, fns in os.walk(root):
            for fn in fns:
                if fn.endswith(".py"):
                    files.append(os.path.join(dirpath, fn))
    out["py_files"] = len(files)
    blob = ""
    for p in files:
        try:
            blob += io.open(p, encoding="utf-8", errors="replace").read()
        except OSError:
            pass
    out["blob_len"] = len(blob)
    for pat in IDA_PATTERNS:
        n = blob.count(pat)
        if n:
            out["pattern_hits"][pat] = n
    fns = sorted(set(re.findall(r"def\s+(\w*(?:decrypt|obfusc)\w*)\s*\(",
                                blob, re.I)))
    out["decrypt_funcs"] = fns[:40]
    return out


def main():
    src = driver_blob()
    print("driver source bytes:", len(src))

    print("\n===== JEB =====")
    jeb = scan_jeb()
    if jeb.get("error"):
        print(" ERROR:", jeb["error"])
    else:
        print(" classes:", jeb["class_count"])
        for pat, hits in sorted(jeb["pattern_hits"].items()):
            covered = pat.lower() in src.lower()
            print("  %-16s %3d  driver_has=%-5s  e.g. %s"
                  % (pat, len(hits), covered, hits[0][-70:]))
        print("  decrypt packages:", jeb["decrypt_packages"][:10])

    print("\n===== BN =====")
    bn = scan_bn()
    print(" py_files:", bn.get("py_files"), " exists:", bn.get("exists"))
    for pat, n in sorted(bn.get("pattern_hits", {}).items(), key=lambda x: -x[1]):
        print("  %-16s %4d  driver_has=%s"
              % (pat, n, pat.lower() in src.lower()))
    print("  funcs:", bn.get("py_funcs"))

    print("\n===== IDA =====")
    ida = scan_ida()
    print(" py_files:", ida.get("py_files"), " blob:", ida.get("blob_len"))
    for pat, n in sorted(ida.get("pattern_hits", {}).items(), key=lambda x: -x[1]):
        print("  %-22s %4d  driver_has=%s"
              % (pat, n, pat.lower() in src.lower()))
    print("  decrypt funcs:", ida.get("decrypt_funcs"))

    out = os.path.join(PROJ, "tmp", "crypto_survey.json")
    io.open(out, "w", encoding="utf-8").write(json.dumps(
        {"jeb": jeb, "bn": bn, "ida": ida}, ensure_ascii=False, indent=1))
    print("\nwrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
