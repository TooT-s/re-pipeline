# -*- coding: utf-8 -*-
"""探 Ghidra 写面 + 剩余读面。每步独立 try，增量输出。"""
import json, os, sys, uuid
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\AppData\Local\Temp\ghwprobe"

def emit(t, o):
    sys.stdout.write("@@%s@@ %s\n" % (t, json.dumps(o, ensure_ascii=True, default=str)))
    sys.stdout.flush()

def T(fn, *a):
    try: return True, fn(*a)
    except Exception as e: return False, "%s: %s" % (type(e).__name__, str(e)[:140])

def main():
    import pyghidra, jpype
    from jpype import JArray, JByte
    pyghidra.start()
    os.makedirs(PROJ, exist_ok=True)
    proj = pyghidra.open_project(PROJ, "gw_" + uuid.uuid4().hex[:8], create=True)
    from ghidra.app.script import GhidraScriptUtil
    GhidraScriptUtil.acquireBundleHostReference()
    res = None
    try:
        ld = pyghidra.program_loader(); ld.source(os.path.abspath(BIN)); ld.project(proj)
        res = ld.load(); p = res.getPrimaryDomainObject()
        pyghidra.analyze(p)
        emit("READY", p.getName())
        fm=p.getFunctionManager(); lst=p.getListing(); st=p.getSymbolTable(); mem=p.getMemory()
        af=p.getAddressFactory(); sp=af.getDefaultAddressSpace()
        fs=list(fm.getFunctions(True)); f=[x for x in fs if x.getName().startswith("FUN_")][0]
        ea=f.getEntryPoint()
        emit("target", {"name": f.getName(), "ea": ea.getOffset()})

        # ── A. memory 读字节：三种写法 ──
        for tag, arr in [("bytearray", bytearray(16)), ("jarray", JArray(JByte)(16))]:
            ok, v = T(mem.getBytes, ea, arr)
            emit("mem_"+tag, {"ok": ok, "raw": str(v)[:60],
                              "hex": (bytes(bytearray(arr)).hex() if ok and tag=="bytearray" else
                                      (bytes([arr[i] for i in range(16)]).hex() if ok else ""))})
        # 用 ArrayValues 的另一种：getByte
        ok, v = T(mem.getByte, ea)
        emit("mem_getbyte", {"ok": ok, "val": v})

        # ── B. 事务 ──
        ok, tx = T(p.startTransaction, "probe")
        emit("tx_start", {"ok": ok, "tx": tx})

        # ── C. 注释写入 + 回读 ──
        from ghidra.program.model.listing import CodeUnit
        ok1, v1 = T(lst.setComment, ea, CodeUnit.PRE_COMMENT, "__gh_pre__")
        ok2, v2 = T(lst.getComment, ea, CodeUnit.PRE_COMMENT)
        ok3, v3 = T(lst.setComment, ea, CodeUnit.EOL_COMMENT, "__gh_eol__")
        ok4, v4 = T(lst.getComment, ea, CodeUnit.EOL_COMMENT)
        emit("comment", {"set_pre": ok1, "read_pre": v2 if ok2 else None,
                         "set_eol": ok3, "read_eol": v4 if ok4 else None, "err": str(v1)[:80] if not ok1 else ""})

        # ── D. 函数改名 ──
        from ghidra.program.model.symbol import SourceType
        old = f.getName()
        ok5, v5 = T(f.setName, "__gh_fn__", SourceType.USER_DEFINED)
        ok6, v6 = T(f.getName)
        emit("rename_func", {"ok": ok5, "before": old, "after": v6 if ok6 else None,
                             "err": str(v5)[:120] if not ok5 else ""})

        # ── E. 变量改名 + 改类型 ──
        vs = list(f.getLocalVariables())
        if vs:
            v = vs[0]; vn = v.getName()
            ok7, e7 = T(v.setName, "__gh_var__", SourceType.USER_DEFINED)
            ok8, r8 = T(v.getName)
            dtm = p.getDataTypeManager()
            ok9, dt = T(dtm.getDataType, "/undefined")
            if not ok9:
                ok9, dt = T(dtm.getDataType, "/undefined4")
            ok10, e10 = T(v.setDataType, dt, SourceType.USER_DEFINED) if ok9 else (False, "no dt")
            ok11, r11 = T(lambda: str(v.getDataType()))
            emit("rename_var", {"ok": ok7, "before": vn, "after": r8 if ok8 else None,
                                "type_ok": ok10, "type_after": r11 if ok11 else None,
                                "err": str(e7)[:100] if not ok7 else ""})

        # ── F. 原型设置 ──
        from ghidra.app.util.parser import FunctionSignatureParser
        from ghidra.app.util import FunctionUtility
        from ghidra.program.model.data import DataTypeManager
        try:
            parser = FunctionSignatureParser(dtm, None)
            sig = "int __gh_proto(int a, char * b)"
            fsig = parser.parse(None, sig)
            ok12, e12 = T(FunctionUtility.applySignature, f, fsig)
            ok13, r13 = T(lambda: str(f.getSignature()))
            emit("prototype", {"ok": ok12, "after": r13 if ok13 else None, "err": str(e12)[:120] if not ok12 else ""})
        except Exception as e:
            emit("prototype", {"ok": False, "err": "%s: %s" % (type(e).__name__, str(e)[:140])})

        # ── G. 数据/标签改名 ──
        ok14, e14 = T(st.createLabel, ea, "__gh_lbl__", SourceType.USER_DEFINED)
        ok15, r15 = T(lambda: st.getPrimarySymbol(ea).getName() if st.getPrimarySymbol(ea) else None)
        emit("label", {"ok": ok14, "read": r15 if ok15 else None, "err": str(e14)[:100] if not ok14 else ""})

        # ── H. segments ──
        ok16, blocks = T(lambda: [(str(b.getName()), b.getStart().getOffset(), b.getEnd().getOffset(),
                                   b.isRead(), b.isWrite(), b.isExecute(), b.getSize()) for b in mem.getBlocks()])
        emit("segments", blocks if ok16 else str(blocks)[:120])

        # ── I. defined data ──
        ok17, dd = T(lambda: [(d.getAddress().getOffset(), str(d.getDataType()), str(d.getValue())[:60])
                              for d in lst.getDefinedData(True)][:8])
        ok18, cnt = T(lambda: sum(1 for _ in lst.getDefinedData(True)))
        emit("data", {"sample": dd if ok17 else str(dd)[:100], "count": cnt if ok18 else None})

        # ── J. strings ──
        from ghidra.program.util import DefinedDataIterator
        ok19, ss = T(lambda: [(d.getAddress().getOffset(), str(d.getValue())[:70])
                              for d in DefinedDataIterator.definedStrings(p)][:8])
        ok20, scnt = T(lambda: sum(1 for _ in DefinedDataIterator.definedStrings(p)))
        emit("strings", {"sample": ss if ok19 else str(ss)[:100], "count": scnt if ok20 else None})

        # ── K. namespaces / classes ──
        ok21, ns = T(lambda: [(str(n.getName()), n.getSymbol().getID()) for n in st.getClassNamespaces()][:5])
        ok22, ncnt = T(lambda: sum(1 for _ in st.getClassNamespaces()))
        emit("namespaces", {"sample": ns if ok21 else str(ns)[:100], "count": ncnt if ok22 else None})

        # ── L. exports（外部入口点）──
        ok23, ex = T(lambda: [(e.toString(), e.getOffset()) for e in st.getExternalEntryPointIterator()][:8])
        ok24, ecnt = T(lambda: sum(1 for _ in st.getExternalEntryPointIterator()))
        emit("exports", {"sample": ex if ok23 else str(ex)[:100], "count": ecnt if ok24 else None})

        # ── M. 引用：callers / callees ──
        rm=p.getReferenceManager()
        ok25, tcnt = T(rm.getReferenceCountTo, ea)
        ok26, fcnt = T(lambda: rm.getReferenceCountFrom(ea))
        ok27, calls = T(lambda: [(c.getEntryPoint().getOffset(), c.getName())
                                 for c in f.getCalledFunctions(None)][:8])
        ok28, ccnt = T(lambda: sum(1 for _ in f.getCalledFunctions(None)))
        emit("refs", {"to_count": tcnt if ok25 else None, "from_count": fcnt if ok26 else None,
                      "callees": calls if ok27 else str(calls)[:100], "callee_count": ccnt if ok28 else None})

        # ── N. 批量指令反汇编 ──
        ins_list=[]; cur=f.getBody().getMinAddress(); end=f.getBody().getMaxAddress()
        while cur is not None and cur.compareTo(end) <= 0 and len(ins_list) < 6:
            i = lst.getInstructionAt(cur)
            if i is None: break
            ins_list.append({"a": i.getAddress().getOffset(), "t": str(i), "len": i.getLength()})
            cur = i.getNext()
        emit("disasm", ins_list)

        # ── O. 提交事务 ──
        ok29, e29 = T(p.endTransaction, tx, True)
        emit("tx_end", {"ok": ok29, "err": str(e29)[:100] if not ok29 else ""})

        # ── P. program info ──
        d={}
        for a in ["getName","getExecutablePath","getLanguageID","getCompiler","getImageBase",
                  "getMinAddress","getMaxAddress","getCreationDate","getExecutableFormat"]:
            ok, v = T(lambda a=a: getattr(p,a)() if callable(getattr(p,a,None)) else getattr(p,a))
            d[a]= str(v)[:80] if ok else "ERR"
        emit("info", d)

        emit("DONE", True)
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
        try:
            if res is not None: res.close()
        except Exception: pass
        try: proj.close()
        except Exception: pass

main()
