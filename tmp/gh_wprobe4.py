# -*- coding: utf-8 -*-
import json, os, sys, uuid
BIN=r"C:\Windows\System32\notepad.exe"; PROJ=r"C:\Users\20484\AppData\Local\Temp\ghwprobe4"
def emit(t,o):
    sys.stdout.write("@@%s@@ %s\n"%(t,json.dumps(o,ensure_ascii=True,default=str)[:1100]));sys.stdout.flush()
def sec(n):
    def d(fn):
        try: fn()
        except Exception as e: emit(n+"_FATAL","%s: %s"%(type(e).__name__,str(e)[:200]))
        return fn
    return d
import pyghidra
pyghidra.start()
os.makedirs(PROJ,exist_ok=True)
proj=pyghidra.open_project(PROJ,"gw_"+uuid.uuid4().hex[:8],create=True)
from ghidra.app.script import GhidraScriptUtil
GhidraScriptUtil.acquireBundleHostReference()
res=None
try:
    ld=pyghidra.program_loader();ld.source(os.path.abspath(BIN));ld.project(proj)
    res=ld.load();p=res.getPrimaryDomainObject();pyghidra.analyze(p)
    fm=p.getFunctionManager();lst=p.getListing();st=p.getSymbolTable()
    f=[x for x in fm.getFunctions(True) if x.getName().startswith("FUN_")][0]
    ea=f.getEntryPoint()
    tx=p.startTransaction("p4")

    # 1. 原型设置：ApplyFunctionSignatureCmd
    @sec("proto")
    def _():
        from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
        from ghidra.app.util.parser import FunctionSignatureParser
        from ghidra.program.model.symbol import SourceType
        dtm=p.getDataTypeManager()
        parser=FunctionSignatureParser(dtm,None)
        fsig=parser.parse(None,"int __ghproto(int a, char * b)")
        cmd=ApplyFunctionSignatureCmd(ea, fsig, SourceType.USER_DEFINED)
        ok=cmd.applyTo(p)
        emit("proto",{"ok":ok,"status":cmd.getStatusMsg()[:120] if cmd.getStatusMsg() else "",
                      "after":str(p.getFunctionManager().getFunctionAt(ea).getSignature())})
    # 2. 外部位置枚举
    @sec("ext")
    def _():
        ext=p.getExternalManager()
        emit("ext_methods",[m for m in dir(ext) if not m.startswith("_") and
             any(k in m.lower() for k in ("location","iterator","function","library","getall"))])
        try:
            it=ext.getExternalLocations()
            rows=[(str(l.getParentName()), l.getLabel()) for l in list(it)[:5]]
            emit("ext_locs",{"count":len(rows),"sample":rows})
        except Exception as e:
            emit("ext_locs","ERR:"+str(e)[:150])
        try:
            rows=[(str(x.getParentName()), x.getLabel()) for x in ext.getExternalLocationIterator()]
            emit("ext_iter",{"count":len(rows),"sample":rows[:5]})
        except Exception as e:
            emit("ext_iter","ERR:"+str(e)[:120])
    # 3. equate
    @sec("equate")
    def _():
        eq=p.getEquateTable()
        emit("eq_methods",[m for m in dir(eq) if not m.startswith("_")])
        try: emit("eq_it",{"n":sum(1 for _ in eq.getEquateIterator())})
        except Exception as e: emit("eq_it","ERR:"+str(e)[:100])
    # 4. strings：byDataInstance + 直接过滤
    @sec("strings")
    def _():
        from ghidra.program.util import DefinedDataIterator as DDI
        from ghidra.program.model.data import StringDataType, UnicodeDataType
        rows=[]
        try:
            for d in DDI.byDataInstance(lst.getDefinedData(True)):
                v=d.getValue()
                if isinstance(v,str) and len(v)>=3:
                    rows.append((d.getAddress().getOffset(),v[:50]))
                    if len(rows)>=6: break
        except Exception as e:
            emit("ddi_byinst_err",str(e)[:120])
        # 纯 python 过滤
        cnt=0; samp=[]
        for d in lst.getDefinedData(True):
            try:
                v=d.getValue()
            except Exception: continue
            if isinstance(v,str):
                cnt+=1
                if len(samp)<4: samp.append((d.getAddress().getOffset(),v[:50]))
        emit("strings",{"byinst":rows,"filter_count":cnt,"filter_sample":samp})
    # 5. 已定义数据的名字（renameData 语义）
    @sec("dataname")
    def _():
        from ghidra.program.model.symbol import SourceType
        # 找一个有 primary symbol 的数据地址
        found=None
        for d in lst.getDefinedData(True):
            a=d.getAddress()
            if st.getPrimarySymbol(a) is not None:
                found=(a.getOffset(), st.getPrimarySymbol(a).getName()); break
        emit("data_sym",found)
        if found:
            a=p.getAddressFactory().getDefaultAddressSpace().getAddress(found[0])
            st.createLabel(a,"__gh_dataname__",SourceType.USER_DEFINED)
            emit("data_rename",{"after":st.getPrimarySymbol(a).getName()})
    # 6. 全局变量 / 未定义符号
    @sec("globals")
    def _():
        emit("global_syms",{"n":sum(1 for _ in st.getGlobalSymbols()) if hasattr(st,"getGlobalSymbols") else "n/a"})
        emit("all_syms",{"n":sum(1 for _ in st.getAllSymbols())})
    # 7. 函数统计
    @sec("stats")
    def _():
        fs=list(fm.getFunctions(True))
        emit("stats",{"total":len(fs),
                      "thunks":sum(1 for x in fs if x.isThunk()),
                      "external":sum(1 for x in fs if x.isExternal()),
                      "named":sum(1 for x in fs if not x.getName().startswith(("FUN_","thunk_FUN_")))})
    p.endTransaction(tx,True)
    emit("DONE",True)
finally:
    try: GhidraScriptUtil.releaseBundleHostReference()
    except Exception: pass
    try:
        if res is not None: res.close()
    except Exception: pass
    try: proj.close()
    except Exception: pass
