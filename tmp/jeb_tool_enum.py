# -*- coding: utf-8 -*-
"""从 jeb.jar 里把 JebMcpServer$Tool 枚举的全部常量名挖出来（= JEB 官方完整工具表）。
同时对每个 $xxxArguments 类挖字段名（= 工具参数表）。
"""
import os, io, zipfile, struct, json

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
OUT = r"C:\Users\20484\Documents\Default Project\tmp\jeb_tools.txt"

def parse_cp(data):
    cp_count = struct.unpack(">H", data[8:10])[0]
    i = 10; cp = {}; idx = 1
    while idx < cp_count:
        tag = data[i]
        if tag == 1:
            ln = struct.unpack(">H", data[i+1:i+3])[0]
            cp[idx] = data[i+3:i+3+ln].decode("utf-8", "replace"); i += 3 + ln
        elif tag in (7,8,16,19,20): i += 3
        elif tag == 15: i += 4
        elif tag in (3,4,9,10,11,12,17,18): i += 5
        elif tag in (5,6): i += 9; idx += 1
        else: return None, None
        idx += 1
    return cp, i

def full_parse(data):
    cp, i = parse_cp(data)
    if cp is None: return None
    access = struct.unpack(">H", data[i:i+2])[0]; i += 2
    this_i = struct.unpack(">H", data[i:i+2])[0]; i += 2
    super_i = struct.unpack(">H", data[i:i+2])[0]; i += 2
    def cname(ci):
        if ci == 0: return None
        ref = cp.get(ci)
        if not ref: return None
        return cp.get(struct.unpack(">H", ref)[0])
    this_n, super_n = cname(this_i), cname(super_i)
    ni = struct.unpack(">H", data[i:i+2])[0]; i += 2; i += 2*ni
    # fields
    fi = struct.unpack(">H", data[i:i+2])[0]; i += 2
    fields = []
    for _ in range(fi):
        facc = struct.unpack(">H", data[i:i+2])[0]; i += 2
        fni = struct.unpack(">H", data[i:i+2])[0]; i += 2
        fdi = struct.unpack(">H", data[i:i+2])[0]; i += 2
        ai = struct.unpack(">H", data[i:i+2])[0]; i += 2
        for _ in range(ai):
            alen = struct.unpack(">I", data[i+2:i+6])[0]; i += 6+alen
        fields.append((cp.get(fni), cp.get(fdi), facc))
    # methods
    mi = struct.unpack(">H", data[i:i+2])[0]; i += 2
    methods = []
    for _ in range(mi):
        macc = struct.unpack(">H", data[i:i+2])[0]; i += 2
        mni = struct.unpack(">H", data[i:i+2])[0]; i += 2
        mdi = struct.unpack(">H", data[i:i+2])[0]; i += 2
        ai = struct.unpack(">H", data[i:i+2])[0]; i += 2
        for _ in range(ai):
            alen = struct.unpack(">I", data[i+2:i+6])[0]; i += 6+alen
        methods.append((cp.get(mni), cp.get(mdi), macc))
    return {"this": this_n, "super": super_n, "fields": fields, "methods": methods, "cp": cp}

z = zipfile.ZipFile(JAR)
fh = io.open(OUT, "w", encoding="utf-8")
def w(m):
    fh.write(m+"\n")

# 1) JebMcpServer$Tool 枚举常量
for cand in ["com/pnfsoftware/jeb/client/mcp/JebMcpServer$Tool.class"]:
    d = full_parse(z.read(cand))
    w("=== %s ===" % cand)
    w("fields (%d):" % len(d["fields"]))
    for fn, fd, fa in d["fields"]:
        if fn and not fn.startswith("$"):
            w("   %-40s %s  acc=0x%04x" % (fn, fd, fa))
    w("")
    # 枚举常量名 = static final self-typed fields
    consts = [fn for fn, fd, fa in d["fields"]
              if fd and ("$Tool" in fd or "Tool;" in fd) and fn not in ("$VALUES",)]
    w("ENUM CONSTANTS (%d): %s" % (len(consts), json.dumps(consts, indent=0)))
    w("")

# 2) 所有 mcp/schemas/*Arguments 的字段
w("\n=== MCP tool Arguments classes ===")
for n in sorted(z.namelist()):
    if "/mcp/schemas/" not in n or not n.endswith(".class"):
        continue
    if not n.split("/")[-1].startswith(("List","Decompile","Rename","Set","Move","Get","Check","Open","Close","Search","Read","Write","Run","Analyze","Unpack","Add","Remove")):
        continue
    try:
        d = full_parse(z.read(n))
    except Exception as e:
        continue
    if not d: continue
    w("\n%s" % n.replace(".class",""))
    for fn, fd, fa in d["fields"]:
        if fn and not fn.startswith("$"):
            w("    %-36s %s" % (fn, fd))
fh.close()
print("wrote", OUT)
