# -*- coding: utf-8 -*-
"""探 pyghidra 3.2.0 真实 API —— 增量输出，每步立即 flush。"""
import json, os, sys, uuid

BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\AppData\Local\Temp\ghprobe2"

def emit(tag, obj):
    sys.stdout.write("@@%s@@ %s\n" % (tag, json.dumps(obj, ensure_ascii=True, default=str)))
    sys.stdout.flush()

def main():
    import pyghidra
    pyghidra.start()
    os.makedirs(PROJ, exist_ok=True)
    proj = pyghidra.open_project(PROJ, "gp_" + uuid.uuid4().hex[:8], create=True)
    from ghidra.app.script import GhidraScriptUtil
    GhidraScriptUtil.acquireBundleHostReference()
    res = None
    try:
        loader = pyghidra.program_loader()
        loader.source(os.path.abspath(BIN))
        loader.project(proj)
        res = loader.load()
        p = res.getPrimaryDomainObject()
        pyghidra.analyze(p)
        emit("READY", {"program": p.getName()})

        # 1. program 级
        d = {}
        for a in ["getFunctionManager","getSymbolTable","getReferenceManager","getListing",
                  "getMemory","getDataTypeManager","getAddressFactory","getBookmarkManager",
                  "getEquateTable","getExternalManager","getRelocationTable","getComment",
                  "getProgramContext","getRegisterTable","getSourceFileManager"]:
            try: d[a] = getattr(p, a)() is not None
            except Exception as e: d[a] = "ERR:%s" % type(e).__name__
        emit("program", d)

        fm = p.getFunctionManager(); lst = p.getListing(); af = p.getAddressFactory()
        st = p.getSymbolTable(); mem = p.getMemory()
        emit("counts", {"funcs": fm.getFunctionCount()})

        # 2. 函数对象 API
        fs = list(fm.getFunctions(True))
        if fs:
            f = fs[0]
            d = {}
            for a in ["getName","getEntryPoint","getBody","getSignature","getReturnType",
                      "getCallingConvention","isThunk","isExternal","getParameters",
                      "getLocalVariables","getParameterCount","hasVarArgs","getPrototypeString"]:
                try:
                    v = getattr(f, a)
                    v = v() if callable(v) else v
                    d[a] = str(v)[:80] if not isinstance(v,(bool,int)) else v
                except Exception as e: d[a] = "ERR:%s" % type(e).__name__
            emit("func_api", d)
            emit("func_methods", [m for m in dir(f) if not m.startswith("_")
                                  and any(k in m.lower() for k in ("name","comment","param","var","type","body","thunk"))][:30])

        # 3. 局部变量
        if fs:
            vs = list(fs[0].getLocalVariables())
            emit("lvars", [{"n": v.getName(), "t": str(v.getDataType()), "s": str(v.getVariableStorage())} for v in vs[:5]])
            if vs:
                emit("var_methods", [m for m in dir(vs[0]) if not m.startswith("_")
                                     and any(k in m.lower() for k in ("name","type","storage","comment","set"))][:25])

        # 4. 反汇编 / Listing
        if fs:
            ea = fs[0].getEntryPoint()
            ins = lst.getInstructionAt(ea) or lst.getInstructionAfter(ea)
            if ins is not None:
                emit("inst", {"text": str(ins), "mn": ins.getMnemonicString(), "len": ins.getLength(),
                              "nops": ins.getNumOperands(), "addr": ins.getAddress().getOffset()})
                emit("inst_methods", [m for m in dir(ins) if not m.startswith("_")
                                      and any(k in m.lower() for k in ("comment","operand","mnemonic","length","fall","flow","rep","prefix"))][:25])
        emit("listing_methods", [m for m in dir(lst) if not m.startswith("_")
                                 and any(k in m.lower() for k in ("code","instr","comment","data","address","next","after"))][:30])

        # 5. 内存读
        try:
            b = bytearray(16)
            mem.getBytes(af.getDefaultAddressSpace().getAddress(fs[0].getEntryPoint().getOffset()) if fs else af.getDefaultAddressSpace().getAddress(0x140001000), b)
            emit("mem_read", bytes(b).hex())
        except Exception as e:
            emit("mem_read", "ERR:%s:%s" % (type(e).__name__, str(e)[:80]))

        # 6. 符号表 / 命名空间 / 导出
        emit("st_methods", [m for m in dir(st) if not m.startswith("_")
                            and any(k in m.lower() for k in ("symbol","namespace","class","export","external","getall"))][:35])
        emit("ext_methods", [m for m in dir(p.getExternalManager()) if not m.startswith("_")][:20])

        # 7. 引用
        rm = p.getReferenceManager()
        emit("ref_methods", [m for m in dir(rm) if not m.startswith("_")
                             and any(k in m.lower() for k in ("to","from","call","iterate","ref"))][:25])

        # 8. 写面（事务）
        emit("tx_methods", [m for m in dir(p) if not m.startswith("_")
                            and any(k in m.lower() for k in ("transaction","start","end","save","modif","changed"))][:20])
        emit("fm_write", [m for m in dir(fm) if not m.startswith("_")
                          and any(k in m.lower() for k in ("create","remove","replace","set","edit"))][:20])

        # 9. pyghidra.transaction 形状
        d = {}
        for a in ["transaction","consume_program","program_context","program_info","walk_programs"]:
            try: d[a] = str(getattr(__import__("pyghidra"), a))[:100]
            except Exception as e: d[a] = "ERR"
        emit("pyghidra_api", d)

        # 10. 数据类型 / 字符串
        dtm = p.getDataTypeManager()
        emit("dtm_methods", [m for m in dir(dtm) if not m.startswith("_")
                             and any(k in m.lower() for k in ("find","get","all"))][:20])

        # 11. 反编译接口
        try:
            from ghidra.app.decompiler import DecompInterface, DecompileOptions
            di = DecompInterface()
            di.openProgram(p)
            emit("decomp_ok", True)
            emit("decomp_methods", [m for m in dir(di) if not m.startswith("_")][:20])
        except Exception as e:
            emit("decomp_ok", "ERR:%s" % str(e)[:100])

        emit("DONE", True)
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
        try:
            if res is not None: res.close()
        except Exception: pass
        try: proj.close()
        except Exception: pass

main()
