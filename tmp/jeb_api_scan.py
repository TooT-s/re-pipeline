# -*- coding: utf-8 -*-
"""从 jeb.jar 提取**全部公开 API 面**（类名+方法签名），对照已包装 30 个 verb。

不用反编译整个 93MB jar —— 只读 class 文件的常量池，抽类名/方法名/描述符。
"""
import os, sys, io, zipfile, struct, json, collections

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
OUT = r"C:\Users\20484\Documents\Default Project\tmp\jeb_api.txt"

def read_utf8(cp, i):
    """常量池 utf8"""
    tag = cp[i]
    if tag == 1:
        ln = struct.unpack(">H", cp[i+1:i+3])[0]
        return cp[i+3:i+3+ln].decode("utf-8", "replace"), i+3+ln
    raise ValueError(tag)

def parse_class(data):
    """返回 (this_name, super_name, methods[]) —— methods 是 (name, desc, access)"""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return None
    cp_count = struct.unpack(">H", data[8:10])[0]
    i = 10
    cp = {}
    idx = 1
    while idx < cp_count:
        tag = data[i]
        if tag == 1:
            ln = struct.unpack(">H", data[i+1:i+3])[0]
            cp[idx] = data[i+3:i+3+ln].decode("utf-8", "replace")
            i += 3 + ln
        elif tag in (7, 8, 16, 19, 20):
            cp[idx] = data[i+1:i+3]
            i += 3
        elif tag in (15,):
            i += 4
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            i += 5
        elif tag in (5, 6):
            i += 9; idx += 1
        else:
            return None
        idx += 1
    access = struct.unpack(">H", data[i:i+2])[0]; i += 2
    this_i = struct.unpack(">H", data[i:i+2])[0]; i += 2
    super_i = struct.unpack(">H", data[i:i+2])[0]; i += 2
    def cname(ci):
        if ci == 0: return None
        ref = cp.get(ci)
        if not ref: return None
        j = struct.unpack(">H", ref)[0]
        return cp.get(j)
    this_n, super_n = cname(this_i), cname(super_i)
    ni = struct.unpack(">H", data[i:i+2])[0]; i += 2
    i += 2 * ni
    fi = struct.unpack(">H", data[i:i+2])[0]; i += 2
    for _ in range(fi):
        i += 6
        ai = struct.unpack(">H", data[i:i+2])[0]; i += 2
        for _ in range(ai):
            alen = struct.unpack(">I", data[i+2:i+6])[0]; i += 6 + alen
    mi = struct.unpack(">H", data[i:i+2])[0]; i += 2
    methods = []
    for _ in range(mi):
        macc = struct.unpack(">H", data[i:i+2])[0]; i += 2
        mni = struct.unpack(">H", data[i:i+2])[0]; i += 2
        mdi = struct.unpack(">H", data[i:i+2])[0]; i += 2
        aidx = struct.unpack(">H", data[i:i+2])[0]; i += 2
        for _ in range(aidx):
            alen = struct.unpack(">I", data[i+2:i+6])[0]; i += 6 + alen
        methods.append((cp.get(mni, "?"), cp.get(mdi, "?"), macc))
    return this_n, super_n, methods

z = zipfile.ZipFile(JAR)
names = [n for n in z.namelist() if n.endswith(".class")]
print("classes in jar:", len(names))

pkgs = collections.Counter()
api = {}   # class -> methods
fails = 0
for n in names:
    if n.startswith("META-INF"):
        continue
    try:
        r = parse_class(z.read(n))
    except Exception:
        fails += 1; continue
    if not r:
        fails += 1; continue
    this_n, super_n, methods = r
    if not this_n:
        continue
    pkgs[this_n.rsplit("/", 1)[0] if "/" in this_n else ""] += 1
    api[this_n] = {"super": super_n, "methods": methods}

print("parsed:", len(api), "fails:", fails)
fh = io.open(OUT, "w", encoding="utf-8")
fh.write("JEB %d classes parsed (%d failed)\n" % (len(api), fails))
fh.write("=" * 90 + "\n\n=== packages (count) ===\n")
for p, c in pkgs.most_common(60):
    fh.write("  %-58s %d\n" % (p, c))

# 只导公开包
KEEP = ("com/pnfsoftware/", "jp/", "com/jeb/")
fh.write("\n=== public classes with method counts ===\n")
for cls in sorted(api):
    if not cls.startswith(KEEP):
        continue
    d = api[cls]
    pubs = [m for m in d["methods"] if (m[2] & 0x0001) and not m[0].startswith("<")]
    if not pubs:
        continue
    fh.write("\n%s  (extends %s)  public_methods=%d\n" % (cls, d["super"], len(pubs)))
    for mn, md, ma in pubs[:60]:
        fh.write("    %s%s\n" % (mn, md))
    if len(pubs) > 60:
        fh.write("    ... %d more\n" % (len(pubs) - 60))
fh.close()
print("wrote", OUT)
