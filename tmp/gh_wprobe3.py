# -*- coding: utf-8 -*-
"""Ghidra 写面探针 v3 —— 只解决 v2 的 4 个 FATAL，并补探剩余能力。"""
import json, os, sys, uuid, traceback
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\AppData\Local\Temp\ghwprobe3"

def emit(t, o):
    try:
        sys.stdout.write("@@%s@@ %s\n" % (t, json.dumps(o, ensure_ascii=True, default=str)[:1500]))
        sys.stdout.flush()
    except Exception: pass

def sec(name):
    def deco(fn):
        try: fn()
        except Exception as e:
            emit(name+"_FATAL", "%s: %s" % (type(e).__name__, str(e)[:220]))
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
        fm=p.getFunctionManager(); lst=p.getListing(); st=p.getSymbolTable(); mem=p.getMemory()
        af=p.getAddressFactory(); sp=af.getDefaultAddressSpace()
        fs=list(fm.getFunctions(True))
        f=[x for x in fs if x.getName().startswith("FUN_")][0]
        ea=f.getEntryPoint()
        emit("READY", {"f": f.getName(), "ea": ea.getOffset()})
        tx = p.startTransaction("probe3")

        # 1. 注释：走 CodeUnit 对象 + 直接 int 常量
        @sec("comment")
        def _():
            from ghidra.program.model.listing import CodeUnit
            emit("codeunit_consts", {"PRE": CodeUnit.PRE_COMMENT, "EOL": CodeUnit.EOL_COMMENT,
                                     "PLATE": CodeUnit.PLATE_COMMENT, "POST": CodeUnit.POST_COMMENT,
                                     "REPEATABLE": CodeUnit.REPEATABLE_COMMENT})
            lst.setComment(ea, CodeUnit.PRE_COMMENT, "__gh_pre__")
            cu = lst.getCodeUnitAt(ea)
            r1 = cu.getComment(CodeUnit.PRE_COMMENT) if cu else None
            lst.setComment(ea, CodeUnit.EOL_COMMENT, "__gh_eol__")
            cu2 = lst.getCodeUnitAt(ea)
            r2 = cu2.getComment(CodeUnit.EOL_COMMENT) if cu2 else None
            # 列表读法
            ac = getattr(p, "getAddressFactory")  # noop
            emit("comment", {"pre": r1, "eol": r2, "cu_cls": type(cu).__name__,
                             "cu_methods": [m for m in dir(cu) if "omment" in m][:10]})
            # setComment(ea, type, text) 之外的 persist 检查
            emit("comment_all", [str(x) for x in lst.getCommentAddressIterator(p.getMemory().getMinAddress(), p.getMemory().getMaxAddress(), True)][:3])

        # 2. 原型：找 FunctionUtility 真实位置
        @sec("prototype")
        def _():
            cands = ["ghidra.app.util.FunctionUtility", "ghidra.app.cmd.function.FunctionUtility",
                     "ghidra.app.util.parser.FunctionSignatureParser",
                     "ghidra.app.decompiler.function.FunctionUtility"]
            found = {}
            for c in cands:
                try:
                    m = __import__(c, fromlist=["x"])
                    found[c] = "OK"
                except Exception as e:
                    found[c] = "NO"
            emit("proto_imports", found)
            from ghidra.app.util.parser import FunctionSignatureParser
            dtm = p.getDataTypeManager()
            parser = FunctionSignatureParser(dtm, None)
            fsig = parser.parse(None, "int __gh_proto(int a, char * b)")
            emit("proto_parsed", str(fsig)[:120])
            # 应用：Function.setSignature? 还是 updateFunction?
            applied = {}
            for meth in ["setSignature", "updateFunction"]:
                if hasattr(f, meth):
                    try:
                        getattr(f, meth)(fsig, __import__("ghidra.program.model.symbol", fromlist=["SourceType"]).SourceType.USER_DEFINED)
                        applied[meth] = "OK"
                    except Exception as e:
                        applied[meth] = "%s: %s" % (type(e).__name__, str(e)[:90])
            emit("proto_apply", {"applied": applied, "sig_after": str(f.getSignature())})

        # 3. strings：dir(DefinedDataIterator) + 替代路径
        @sec("strings")
        def _():
            from ghidra.program.util import DefinedDataIterator as DDI
            emit("ddi_attrs", [m for m in dir(DDI) if not m.startswith("_")])
            # 替代：扫 definedData 判 value 类型
            rows = []
            for d in lst.getDefinedData(True):
                v = d.getValue()
                if isinstance(v, str) and len(v) >= 4:
                    rows.append((d.getAddress().getOffset(), v[:60]))
                    if len(rows) >= 5: break
            emit("strings_via_value", rows)

        # 4. 指令迭代：getAddress().add(len)
        @sec("disasm")
        def _():
            rows = []; cur = f.getBody().getMinAddress(); end = f.getBody().getMaxAddress()
            while cur is not None and cur.compareTo(end) <= 0 and len(rows) < 8:
                i = lst.getInstructionAt(cur)
                if i is None: break
                rows.append({"a": i.getAddress().getOffset(), "t": str(i), "len": i.getLength()})
                cur = i.getAddress().add(i.getLength())
            emit("disasm", rows)
            # 另一种：getInstructions(addr, forward)
            rows2 = []
            for i in lst.getInstructions(f.getBody(), True):
                rows2.append({"a": i.getAddress().getOffset(), "t": str(i)})
                if len(rows2) >= 4: break
            emit("disasm_iter", rows2)

        # 5. createData / define 数据
        @sec("createdata")
        def _():
            addr = sp.getAddress(0x140000000 + 0x3000)
            dtm = p.getDataTypeManager()
            dt = dtm.getDataType("/byte")
            old = lst.getDataAt(addr)
            ok = lst.createData(addr, dt)
            new = lst.getDataAt(addr)
            emit("createdata", {"ok": bool(ok), "had": old is not None,
                                "now": str(new.getDataType()) if new else None})

        # 6. 函数创建 / 删除
        @sec("funccreate")
        def _():
            from ghidra.program.model.address import AddressSet
            # 找一个还没定义的地址做实验（.text 尾部）
            tgt = sp.getAddress(0x140018000)
            body = AddressSet(tgt, tgt.add(0x30))
            nf = fm.createFunction("__gh_newfn__", tgt, body,
                                   __import__("ghidra.program.model.symbol", fromlist=["SourceType"]).SourceType.USER_DEFINED)
            emit("funccreate", {"ok": nf is not None, "name": nf.getName() if nf else None})
            if nf is not None:
                fm.removeFunction(tgt)
                emit("funcremove", {"gone": fm.getFunctionAt(tgt) is None})

        # 7. 书签 / equate / 重定位 / thunk
        @sec("misc")
        def _():
            from ghidra.program.model.symbol import SourceType
            d = {}
            bm = p.getBookmarkManager()
            try:
                b = bm.setBookmark(ea, "Note", "__gh_bm__", "__gh_bm_cmt__")
                got = bm.getBookmark(ea, "Note", "__gh_bm__")
                d["bookmark"] = bool(got is not None)
                bm.removeBookmark(b)
            except Exception as e:
                d["bookmark"] = "ERR:%s" % str(e)[:60]
            try:
                rt = p.getRelocationTable()
                d["reloc_count"] = rt.getSize()
            except Exception as e:
                d["reloc_count"] = "ERR:%s" % str(e)[:60]
            try:
                ext = p.getExternalManager()
                d["ext_libs"] = list(ext.getExternalLibraryNames())[:3]
                d["ext_count"] = sum(1 for _ in ext.getExternalLocations())
            except Exception as e:
                d["ext"] = "ERR:%s" % str(e)[:60]
            try:
                eq = p.getEquateTable()
                d["equates"] = eq.getNumEquates()
            except Exception as e:
                d["equates"] = "ERR:%s" % str(e)[:60]
            d["thunks"] = sum(1 for x in fs if x.isThunk())
            d["externals"] = sum(1 for x in fs if x.isExternal())
            emit("misc", d)

        # 8. 数据类型：结构/枚举 创建
        @sec("types")
        def _():
            from ghidra.program.model.data import StructureDataType, EnumDataType, IntegerDataType
            dtm = p.getDataTypeManager()
            sd = StructureDataType("__gh_struct__", 0)
            sd.add(IntegerDataType.dataType, 4, "f1", "field one")
            sd.add(IntegerDataType.dataType, 4, "f2", None)
            dtm.addDataType(sd, None)
            got = dtm.getDataType("/__gh_struct__")
            emit("struct", {"ok": got is not None, "len": got.getLength() if got else None,
                            "desc": str(got).split("\n")[0] if got else None})
            ed = EnumDataType("__gh_enum__", 4)
            ed.add("A", 1); ed.add("B", 2)
            dtm.addDataType(ed, None)
            ge = dtm.getDataType("/__gh_enum__")
            emit("enum", {"ok": ge is not None, "count": ge.getCount() if ge else None})

        # 9. 局部变量按名查 + 设置类型
        @sec("lvars")
        def _():
            from ghidra.program.model.symbol import SourceType
            vs = list(f.getLocalVariables())
            if vs:
                v = vs[0]
                dtm = p.getDataTypeManager()
                v.setDataType(dtm.getDataType("/undefined8"), SourceType.USER_DEFINED)
                emit("lvar_type", {"name": v.getName(), "type": str(v.getDataType()),
                                   "storage": str(v.getVariableStorage())})
            # 参数
            ps = list(f.getParameters())
            if ps:
                emit("params", [{"n": x.getName(), "t": str(x.getDataType()), "s": str(x.getVariableStorage())} for x in ps[:4]])

        p.endTransaction(tx, True)
        emit("tx_ok", True)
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
