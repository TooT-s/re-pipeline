"""扫 jeb.jar 常量池，找所有提到 INativeDecompilerPlugin 的类。

目的：headless 下 aab.UK()（primary extension = aaf）恒 null，
      native_decompiler_plugins 也是空。需要直接定位真正的插件类。
"""
import re
import sys
import zipfile

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
TARGETS = [b"INativeDecompilerPlugin", b"getPrimaryExtension",
           b"aaf", b"IENativeDecompilerPlugin"]

def main():
    z = zipfile.ZipFile(JAR)
    names = [n for n in z.namelist() if n.endswith(".class")]
    print("classes=%d" % len(names))
    hits = {}
    for n in names:
        try:
            data = z.read(n)
        except Exception:
            continue
        for t in TARGETS:
            if t in data:
                hits.setdefault(t.decode(), []).append(n)
    for t in TARGETS:
        k = t.decode()
        v = hits.get(k, [])
        # 过滤：只要自实现（类名不在 com/pnfsoftware/jeb/core 接口定义里）
        print("\n=== %s : %d ===" % (k, len(v)))
        for n in v[:60]:
            print("   " + n.replace("/", ".")[:-6])


main()
