# -*- coding: utf-8 -*-
"""Ghidra 写面探针 v2 —— 每段独立 try，绝不因一段失败中断。"""
import json, os, sys, uuid, traceback
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\AppData\Local\Temp\ghwprobe2"

def emit(t, o):
    try:
        sys.stdout.write("@@%s@@ %s\n" % (t, json.dumps(o, ensure_ascii=True, default=str)))
        sys.stdout.flush()
    except Exception:
        pass

def sec(name):
    """段装饰器：异常只记录不中断。"""
    def deco(fn):
        try:
            fn()
        except Exception as e:
            emit(name+"_FATAL", "%s: %s | %s" % (type(e).__name__, str(e)[:150],
                                                 traceback.format_exc().split("\n")[-2][:120]))
        return fn
    return deco

def main():
    import pyghidra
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
        G = {}
        G['p'] = p
        emit("READY", p.getName())
        fm=p.getFunctionManager(); lst=p.getListing(); st=p.getSymbolTable(); mem=p.getMemory()
        af=p.getAddressFactory(); sp=af.getDefaultAddressSpace()
        fs=list(fm.getFunctions(True))
        f=[x for x in fs if x.getName().startswith("FUN_")][0]
        G.update(dict(fm=fm, lst=lst, st=st, mem=mem, af=af, sp=sp, f=f, ea=f.getEntryPoint()))
        emit("target", {"name": f.getName(), "ea": G['ea'].getOffset(),
                        "textmin": mem.getMinAddress().getOffset(),
                        "blocks": len(list(mem.getBlocks()))})

        # A. 内存读 —— 用 getByte 逐个读，绕开 bytearray 语义
        def A():
            ea = G['ea']
            b = [mem.getByte(ea.add(i)) & 0xFF for i in range(16)]
            emit("mem_getbyte", bytes(b).hex())
            # 对照：文件里的原始字节
            import struct
            with open(BIN,'rb') as fh:
                fh.seek(0x1000)   # PE .text 常见起点附近
                emit("file_head", fh.read(16).hex())
        sec("A")(A)

        # B. 事务开始
        def B():
            tx = p.startTransaction("probe")
            G['tx'] = tx
            emit("tx_start", {"ok": True, "tx": str(tx)})
        sec("B")(B)

        # C. 注释
        def C():
            from ghidra.program.model.listing import CodeUnit
            ea = G['ea']
            G['lst'].setComment(ea, CodeUnit.PRE_COMMENT, "__gh_pre__")
            r1 = G['lst'].getComment(ea, CodeUnit.PRE_COMMENT)
            G['lst'].setComment(ea, CodeUnit.EOL_COMMENT, "__gh_eol__")
            r2 = G['lst'].getComment(ea, CodeUnit.EOL_COMMENT)
            emit("comment", {"pre": r1, "eol": r2})
        sec("C")(C)

        # D. 函数改名
        def D():
            from ghidra.program.model.symbol import SourceType
            f = G['f']; old = f.getName()
            f.setName("__gh_fn__", SourceType.USER_DEFINED)
            emit("rename_func", {"before": old, "after": f.getName()})
        sec("D")(D)

        # E. 变量改名 + 类型
        def E():
            from ghidra.program.model.symbol import SourceType
            vs = list(G['f'].getLocalVariables())
            if not vs: emit("rename_var", "no locals"); return
            v = vs[0]; old = v.getName()
            v.setName("__gh_var__", SourceType.USER_DEFINED)
            nm = v.getName()
            dtm = G['p'].getDataTypeManager()
            dt = dtm.getDataType("/undefined4")
            ok_t = False; tstr = None
            if dt is not None:
                try:
                    v.setDataType(dt, SourceType.USER_DEFINED); ok_t = True
                except Exception as e:
                    tstr = str(e)[:100]
            emit("rename_var", {"before": old, "after": nm, "type_ok": ok_t,
                                "type_after": str(v.getDataType()), "err": tstr})
        sec("E")(E)

        # F. 原型
        def F():
            from ghidra.app.util.parser import FunctionSignatureParser
            from ghidra.app.util import FunctionUtility
            dtm = G['p'].getDataTypeManager()
            parser = FunctionSignatureParser(dtm, None)
            fsig = parser.parse(None, "int __gh_proto(int a, char * b)")
            FunctionUtility.applySignature(G['f'], fsig)
            emit("prototype", {"after": str(G['f'].getSignature())})
        sec("F")(F)

        # G. 标签
        def G_():
            from ghidra.program.model.symbol import SourceType
            ea = G['ea']
            G['st'].createLabel(ea, "__gh_lbl__", SourceType.USER_DEFINED)
            sym = G['st'].getPrimarySymbol(ea)
            emit("label", {"read": sym.getName() if sym else None})
        sec("G")(G_)

        # H. segments
        def H():
            rows = [(str(b.getName()), b.getStart().getOffset(), b.getEnd().getOffset(),
                     b.isRead(), b.isWrite(), b.isExecute(), b.getSize()) for b in G['mem'].getBlocks()]
            emit("segments", rows)
        sec("H")(H)

        # I. defined data
        def I():
            rows = [(d.getAddress().getOffset(), str(d.getDataType()), str(d.getValue())[:50])
                    for d in G['lst'].getDefinedData(True)][:5]
            cnt = sum(1 for _ in G['lst'].getDefinedData(True))
            emit("data", {"count": cnt, "sample": rows})
        sec("I")(I)

        # J. strings
        def J():
            from ghidra.program.util import DefinedDataIterator
            cnt = sum(1 for _ in DefinedDataIterator.definedStrings(G['p']))
            rows = [(d.getAddress().getOffset(), str(d.getValue())[:60])
                    for d in DefinedDataIterator.definedStrings(G['p'])][:5]
            emit("strings", {"count": cnt, "sample": rows})
        sec("J")(J)

        # K. namespaces/classes
        def K():
            ns = [(str(n.getName()), n.getSymbol().getID()) for n in G['st'].getClassNamespaces()][:5]
            emit("namespaces", {"count": sum(1 for _ in G['st'].getClassNamespaces()), "sample": ns})
        sec("K")(K)

        # L. exports
        def L():
            rows = [(e.getOffset(),) for e in G['st'].getExternalEntryPointIterator()][:5]
            emit("exports", {"count": sum(1 for _ in G['st'].getExternalEntryPointIterator()), "sample": rows})
        sec("L")(L)

        # M. 引用
        def M():
            rm = G['p'].getReferenceManager(); ea = G['ea']
            emit("refs", {"to": rm.getReferenceCountTo(ea),
                          "from": rm.getReferenceCountFrom(ea),
                          "callees": [(c.getEntryPoint().getOffset(), c.getName())
                                      for c in G['f'].getCalledFunctions(None)][:5],
                          "callee_count": sum(1 for _ in G['f'].getCalledFunctions(None))})
        sec("M")(M)

        # N. 反汇编
        def N():
            rows = []; cur = G['f'].getBody().getMinAddress(); end = G['f'].getBody().getMaxAddress()
            while cur is not None and cur.compareTo(end) <= 0 and len(rows) < 6:
                i = G['lst'].getInstructionAt(cur)
                if i is None: break
                rows.append({"a": i.getAddress().getOffset(), "t": str(i), "len": i.getLength()})
                cur = i.getNext()
            emit("disasm", rows)
        sec("N")(N)

        # O. 提交
        def O():
            p.endTransaction(G['tx'], True)
            emit("tx_end", {"ok": True})
        sec("O")(O)

        # P. info
        def P():
            d = {}
            for a in ["getName","getExecutablePath","getLanguageID","getCompiler","getImageBase",
                      "getMinAddress","getMaxAddress","getExecutableFormat"]:
                try:
                    v = getattr(p, a)
                    d[a] = str(v() if callable(v) else v)[:70]
                except Exception as e:
                    d[a] = "ERR:%s" % type(e).__name__
            emit("info", d)
        sec("P")(P)

        emit("DONE", True)
    finally:
        try: GhidraScriptUtil.releaseBundleHostReference()
        except Exception: pass
        try:
            if res is not None: res.close()
        except Exception: pass
        try: proj.close()
        except Exception: pass

main()
