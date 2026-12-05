# -*- coding: utf-8 -*-
"""JEB 的脱壳器(unpacker)与异步操作模型: 找出真实实现类。

线索: JebMcpServer 有 TOOL_run_apk_unpacker / TOOL_run_apk_analysis /
TOOL_check_operation / TOOL_cancel_operation, 说明 JEB 内部有一套
可插拔 unpacker + 异步操作框架。我的 cli-jeb 里 `unpack` 动词是照猜写的,
必须核实它到底调了什么。
"""
import io
import os
import re
import subprocess
import sys
import zipfile

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
JAVAP = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\javap.exe"
PROJ = r"C:\Users\20484\Documents\Default Project"
JEB_BATCH = os.path.join(PROJ, "ops", "jeb-batch.py")


def classes(jar):
    zf = zipfile.ZipFile(jar)
    return [n[:-6] for n in zf.namelist() if n.endswith(".class")]


def main():
    names = classes(JAR)
    print("jar classes:", len(names))

    # 1) 所有 unpacker 相关类
    unp = sorted({n for n in names if "Unpack" in n and "$" not in n})
    print("\n== unpacker classes (%d) ==" % len(unp))
    for n in unp:
        print("   ", n.replace("/", "."))

    # 2) 所有实现 IGenericUnpacker 的类(用 javap 看 interfaces)
    print("\n== implements IGenericUnpacker? ==")
    cands = [n for n in names
             if "Unpack" in n or "Jiagu" in n or "Shell" in n or "DexHelper" in n]
    print("  candidates:", len(cands))
    for c in cands[:24]:
        r = subprocess.run([JAVAP, "-p", "-cp", JAR, c.replace("/", ".")],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace")
        head = (r.stdout or "").split("\n")
        sig = next((ln for ln in head if "class " in ln or "interface " in ln), "")
        if "IGenericUnpacker" in (r.stdout or ""):
            print("   [UNPACKER]", c.replace("/", "."), "->", sig.strip()[:150])

    # 3) 我的 unpack 动词到底做了什么
    print("\n== ops/jeb-batch.py : unpack 实现 ==")
    src = io.open(JEB_BATCH, encoding="utf-8", errors="replace").read()
    m = re.search(r"def\s+\w*unpack\w*\s*\(.*?(?=\ndef\s|\Z)", src, re.S)
    if m:
        print(m.group(0)[:2200])
    else:
        # 可能是 Jython 里跑的片段
        idx = src.find("unpack")
        print("  no python fn; first mentions:")
        for mm in re.finditer(r".{0,90}unpack.{0,90}", src, re.I):
            print("   ...", mm.group(0).replace("\n", " ")[:180])
            if mm.start() > 20000:
                break
    return 0


if __name__ == "__main__":
    sys.exit(main())
