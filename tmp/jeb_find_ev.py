# -*- coding: utf-8 -*-
"""扫全 jar 常量池，找哪个 class 声明/引用了 getGlobalDecompilationEvents 与相关事件 API。"""
import zipfile, struct, io

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
NEEDLES = ["getGlobalDecompilationEvents", "DecompilationEvent", "IEvent",
           "getEvents", "addListener", "IDecompilerSink", "DecompilerEvent"]

def consts(data):
    try:
        cnt = struct.unpack(">H", data[8:10])[0]
    except Exception:
        return []
    i, idx, out = 10, 1, []
    while idx < cnt:
        tag = data[i]
        if tag == 1:
            ln = struct.unpack(">H", data[i+1:i+3])[0]
            out.append(data[i+3:i+3+ln].decode("utf-8", "replace")); i += 3 + ln
        elif tag in (7, 8, 16, 19, 20): i += 3
        elif tag == 15: i += 4
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18): i += 5
        elif tag in (5, 6): i += 9; idx += 1
        else: break
        idx += 1
    return out

z = zipfile.ZipFile(JAR)
hits = {}
total = 0
for n in z.namelist():
    if not n.endswith(".class"): continue
    total += 1
    try: data = z.read(n)
    except Exception: continue
    cs = consts(data)
    blob = "\x00".join(cs)
    for nd in NEEDLES:
        if nd in blob:
            hits.setdefault(nd, []).append(n)
print("scanned classes:", total)
for nd, lst in hits.items():
    print("\n== %s : %d classes" % (nd, len(lst)))
    for n in lst[:14]:
        print("   ", n)
