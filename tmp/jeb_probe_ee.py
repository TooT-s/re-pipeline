# -*- coding: utf-8 -*-
"""JEB 侧探针: EEmulator 可达性 + 优化器性能计数器 + IEGlobalContext 构造器。

这个脚本用**纯 Jython 2 兼容语法**(JEB 内嵌 Jython 2.7 + Java 反射),
不依赖 ops/jebdriver 的任何封装, 只为确认 API 形状。
"""
# -*- coding: utf-8 -*-
import json
import java.lang.reflect as jlref


def _cls(name):
    try:
        return Class.forName(name)
    except Exception:
        return None


def _methods(c):
    out = []
    try:
        for m in c.getMethods():
            try:
                out.append({"name": m.getName(),
                            "ret": m.getReturnType().getSimpleName(),
                            "params": [p.getSimpleName() for p in m.getParameterTypes()],
                            "static": bool(jlref.Modifier.isStatic(m.getModifiers()))})
            except Exception:
                pass
    except Exception:
        pass
    return out


NAMES = [
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.EEmulator",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.IEEmulatorHooks",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.MemoryWrites",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.IEGlobalContext",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerUnit",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.INativeDecompilerContext",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.IEOptimizer",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.IEMasterOptimizer",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.opt.OptimizersPerformanceCounters",
    "com.pnfsoftware.jeb.core.units.code.asm.decompiler.ast.optimizer.MasterOptimizerLogCrawler",
]

res = {"classes": {}}
for n in NAMES:
    c = _cls(n)
    if c is None:
        res["classes"][n] = {"present": False}
        continue
    ms = _methods(c)
    res["classes"][n] = {
        "present": True,
        "method_count": len(ms),
        "methods": ms,
    }

# JEB 版本
try:
    res["jeb_version"] = str(com.pnfsoftware.jeb.Client.getVersionString())  # noqa
except Exception as exc:
    res["jeb_version_error"] = repr(exc)[:120]

with open(r"C:\Users\20484\Documents\Default Project\tmp\jeb_ee.json", "w") as fh:
    fh.write(json.dumps(res, ensure_ascii=False, indent=1))
print("wrote tmp/jeb_ee.json, classes=%d" % len(res["classes"]))
