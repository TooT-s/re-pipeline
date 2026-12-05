# -*- coding: utf-8 -*-
"""探 GHIDRA pyghidra 3.2.0 真实 API：为 30 个 GhidraMCP 工具找 headless 等价物。"""
import json, os, sys, uuid

BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\AppData\Local\Temp\ghprobe"

def main():
    import pyghidra
    pyghidra.start()
    out = {"binary": BIN}
    proj = pyghidra.open_project(PROJ, "gp_" + uuid.uuid4().hex[:8], create=True)
    from ghidra.app.script import GhidraScriptUtil
    GhidraScriptUtil.acquireBundleHostReference()
    try:
        loader = pyghidra.program_loader()
        loader.source(os.path.abspath(BIN))
        loader.project(proj)
        res = loader.load()
        p = res.getPrimaryDomainObject()
        pyghidra.analyze(p)

        # ── 1. program 级对象存在性 ──
        checks = {}
        for attr in ["getFunctionManager","getSymbolTable","getReferenceManager","getListing",
                     "getMemory","getDataTypeManager","getProgramContext","getAddressFactory",
                     "getBookmarkManager","getEquateTable","getExternalManager","getRelocationTable",
                     "getComment","getProgramUserData","getSourceFileManager","getRegisterTable"]:
            try:
                checks[attr] = getattr(p, attr)() is not None
            except Exception as e:
                checks[attr] = "ERR %s" % type(e).__name__
        out["program_methods"] = checks

        # ── 2. Listing / 反汇编 ──
        lst = p.getListing()
        out["listing_methods"] = [m for m in dir(lst) if not m.startswith("_") and
                                  any(k in m.lower() for k in ("code","instr","comment","data","len","address"))][:25]

        # ── 3. 取第一条指令，看 Instruction 的 API ──
        af = p.getAddressFactory()
        fm = p.getFunctionManager()
        funcs = list(fm.getFunctions(True))[:3]
        out["func_count"] = fm.getFunctionCount()
        if funcs:
            f = funcs[0]
            ea = f.getEntryPoint()
            inst = lst.getInstructionAt(ea)
            if inst is None:
                inst = lst.getInstructionAfter(ea)
            if inst is not None:
                out["first_inst"] = {
                    "text": str(inst),
                    "mnemonic": inst.getMnemonicString(),
                    "len": inst.getLength(),
                    "num_operands": inst.getNumOperands(),
                    "addr": inst.getAddress().getOffset(),
                }
                out["instruction_methods"] = [m for m in dir(inst) if not m.startswith("_")
                    and any(k in m.lower() for k in ("comment","operand","mnemonic","length","fallthrough","flow","rep","prefix"))][:25]

        # ── 4. 函数头 / 参数 / 局部变量 ──
        if funcs:
            f = funcs[0]
            out["func_api"] = {
                "getParameters": len(list(f.getParameters())),
                "getLocalVariables": len(list(f.getLocalVariables())),
                "getSignature": str(f.getSignature()),
                "getReturnType": str(f.getReturnType()),
                "getCallingConvention": str(f.getCallingConvention()),
                "isThunk": f.isThunk(),
            }
            vars_ = list(f.getLocalVariables())[:3]
            if vars_:
                v = vars_[0]
                out["var_api"] = {"name": v.getName(), "dataType": str(v.getDataType()),
                                  "storage": str(v.getVariableStorage())}
                out["var_methods"] = [m for m in dir(v) if not m.startswith("_") and
                    any(k in m.lower() for k in ("name","type","storage","comment","set"))][:20]

        # ── 5. 字符串 / 数据 ──
        from ghidra.program.model.data import StringDataType, TerminatedStringDataType
        out["string_types"] = [c for c in dir(__import__("ghidra.program.model.data", fromlist=["x"]))
                               if "String" in c][:15]
        # 已定义数据里的字符串
        dtm = p.getDataTypeManager()
        out["dtm_types"] = [t for t in dir(dtm) if "find" in t.lower() or "get" in t.lower()][:12]

        # ── 6. Memory 读字节 ──
        mem = p.getMemory()
        try:
            b = bytearray(16)
            mem.getBytes(af.getDefaultAddressSpace().getAddress(0x140001000), b)
            out["mem_read"] = b.hex()
        except Exception as e:
            out["mem_read"] = "ERR %s: %s" % (type(e).__name__, e)

        # ── 7. 引用 / 调用 ──
        rm = p.getReferenceManager()
        out["ref_api"] = [m for m in dir(rm) if not m.startswith("_") and
                          any(k in m.lower() for k in ("to","from","call","iterate"))][:20]

        # ── 8. 事务 / 写操作 ──
        out["tx_api"] = [m for m in dir(p) if not m.startswith("_") and
                         any(k in m.lower() for k in ("transaction","start","end","save"))][:15]
        # FunctionManager 的写方法
        out["fm_write"] = [m for m in dir(fm) if not m.startswith("_") and
                           any(k in m.lower() for k in ("create","remove","replace","set"))][:15]
        # SymbolTable 写方法
        st = p.getSymbolTable()
        out["st_write"] = [m for m in dir(st) if not m.startswith("_") and
                           any(k in m.lower() for k in ("create","rename","delete","get"))][:20]

        # ── 9. 导出 / 命名空间 / 类 ──
        out["st_more"] = [m for m in dir(st) if not m.startswith("_") and
                          any(k in m.lower() for k in ("namespace","class","export","external"))][:15]

        res.close()
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
        try: proj.close()
        except Exception: pass
    return out

if __name__ == "__main__":
    r = main()
    sys.stdout.write(json.dumps(r, ensure_ascii=True, indent=1))
