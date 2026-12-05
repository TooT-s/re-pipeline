# -*- coding: utf-8 -*-
"""枚举 JEB 关键接口的方法面 —— 用反射，不猜。"""
import json, traceback
from java.lang import System, Class

def meths(cls):
    """返回 (类名, 方法签名列表)，按名排序。"""
    try:
        out = []
        for m in cls.getMethods():
            out.append("%s(%s)" % (m.getName(),
                ",".join([str(t.getSimpleName()) for t in m.getParameterTypes()])))
        return (cls.getName(), sorted(set(out)))
    except Exception as e:
        return (str(cls), ["ERR " + str(e)])

def iface(name):
    try:
        return Class.forName(name)
    except Exception as e:
        return None

NAMES = [
 "com.pnfsoftware.jeb.core.units.code.ICodeUnit",
 "com.pnfsoftware.jeb.core.units.code.ICodeComments",
 "com.pnfsoftware.jeb.core.units.code.ICodeXref",
 "com.pnfsoftware.jeb.core.units.code.ICodeItem",
 "com.pnfsoftware.jeb.core.units.code.ICodeMethod",
 "com.pnfsoftware.jeb.core.units.code.ICodeClass",
 "com.pnfsoftware.jeb.core.units.code.ICodeField",
 "com.pnfsoftware.jeb.core.units.code.IDexUnit",
 "com.pnfsoftware.jeb.core.units.code.IInteractiveCodeUnit",
 "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerUnit",
 "com.pnfsoftware.jeb.core.units.code.java.IJavaDecompilerUnit",
 "com.pnfsoftware.jeb.core.units.code.java.IJavaSourceUnit",
 "com.pnfsoftware.jeb.core.IArtifact",
 "com.pnfsoftware.jeb.core.ILiveArtifact",
 "com.pnfsoftware.jeb.core.IProject",
 "com.pnfsoftware.jeb.core.IRuntimeProject",
 "com.pnfsoftware.jeb.core.units.IUnit",
 "com.pnfsoftware.jeb.core.units.IInteractiveUnit",
 "com.pnfsoftware.jeb.core.units.code.ICodeUnitFormatter",
 "com.pnfsoftware.jeb.core.actions.ActionsContext",
 "com.pnfsoftware.jeb.core.actions.ActionRename",
 "com.pnfsoftware.jeb.core.actions.ActionComment",
 "com.pnfsoftware.jeb.core.actions.ActionXrefs",
 "com.pnfsoftware.jeb.core.actions.ActionDecompile",
 "com.pnfsoftware.jeb.core.actions.ActionInformation",
]

out = []
for n in NAMES:
    c = iface(n)
    if c is None:
        out.append({"cls": n, "ok": False, "methods": ["NOT FOUND"]})
    else:
        r = meths(c)
        out.append({"cls": n, "ok": True, "methods": r[1]})

System.out.println("@@JSON@@" + json.dumps(out))
