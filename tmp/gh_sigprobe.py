# -*- coding: utf-8 -*-
import json, os, sys, uuid
BIN = r"C:\Windows\System32\notepad.exe"
PROJ = r"C:\Users\20484\AppData\Local\Temp\ghsig"
def emit(t,o):
    sys.stdout.write("@@%s@@ %s\n"%(t,json.dumps(o,ensure_ascii=True,default=str)[:900]));sys.stdout.flush()
import pyghidra
pyghidra.start()
os.makedirs(PROJ,exist_ok=True)
proj=pyghidra.open_project(PROJ,"gs_"+uuid.uuid4().hex[:8],create=True)
from ghidra.app.script import GhidraScriptUtil
GhidraScriptUtil.acquireBundleHostReference()
res=None
try:
    ld=pyghidra.program_loader();ld.source(os.path.abspath(BIN));ld.project(proj)
    res=ld.load();p=res.getPrimaryDomainObject();pyghidra.analyze(p)
    fm=p.getFunctionManager();f=[x for x in fm.getFunctions(True) if x.getName().startswith("FUN_")][0]
    tx=p.startTransaction("sig")
    from ghidra.program.model.symbol import SourceType
    from ghidra.app.util.parser import FunctionSignatureParser
    dtm=p.getDataTypeManager()
    # 1. Function 上真实存在的 设置签名 方法
    emit("fun_sig_methods",[m for m in dir(f) if not m.startswith("_")
        and any(k in m.lower() for k in ("signat","prototype","callconv","returntype","update"))])
    # 2. 逐个试
    parser=FunctionSignatureParser(dtm,None)
    fsig=parser.parse(None,"int __gh2(int a, char * b)")
    tried={}
    for meth in ["setSignature","updateFunction","setPrototype"]:
        if not hasattr(f,meth): tried[meth]="ABSENT"; continue
        try:
            getattr(f,meth)(fsig, SourceType.USER_DEFINED); tried[meth]="OK"
            break
        except Exception as e1:
            try:
                getattr(f,meth)(fsig); tried[meth]="OK(1arg)"; break
            except Exception as e2:
                tried[meth]="%s / %s"%(str(e1)[:60],str(e2)[:60])
    emit("sig_apply",{"tried":tried,"after":str(f.getSignature())})
    # 3. 参数改名（原型生效后）
    ps=list(f.getParameters())
    if ps:
        try:
            ps[0].setName("__p0", SourceType.USER_DEFINED)
            emit("param_rename",{"ok":True,"name":ps[0].getName()})
        except Exception as e:
            emit("param_rename",{"ok":False,"err":str(e)[:90]})
    # 4. 局部变量按名查
    emit("lvar_lookup",[m for m in dir(f) if not m.startswith("_")
        and any(k in m.lower() for k in ("variable","param","local"))])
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
