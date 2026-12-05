# -*- coding: utf-8 -*-
"""枚举 INativeMethodItem 的全部可调方法，找入口地址的真访问器。

已知：getAddress() 返回 unicode（名字），不是 long。
需要钉准：entry address / code size 的真实访问器名。
"""
import json
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import ICodeUnit


def _cname(o):
    for a, b in (("getClass", "getName"), ("getClass", "getCanonicalName")):
        try:
            return str(getattr(getattr(o, a)(), b)())
        except Exception:
            pass
    try:
        return str(o.__class__.__name__)
    except Exception:
        pass
    return "<unknown>"


class JebItemProbe(IScript):
    def run(self, ctx):
        out = {"ok": False}
        try:
            binary = System.getenv("JEB_BINARY")
            eng = ctx.getEnginesContext()
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            units = proj.getLiveArtifact(0).getUnits()

            native = None

            def walk(u, d=0):
                if d > 4:
                    return None
                try:
                    if isinstance(u, ICodeUnit):
                        try:
                            if u.getDecompiler() is not None:
                                return u
                        except Exception:
                            pass
                    kids = u.getChildren()
                    if kids is None:
                        return None
                    for j in range(int(kids.size())):
                        r = walk(kids.get(j), d + 1)
                        if r is not None:
                            return r
                except Exception:
                    pass
                return None

            for i in range(int(units.size())):
                native = walk(units.get(i))
                if native is not None:
                    break
            if native is None:
                out["error"] = "no native unit"
                self._w(out)
                return

            if not native.isProcessed():
                native.process()

            coll = native.getMethods()
            it = coll.get(0)
            out["item_class"] = _cname(it)
            out["item_interfaces"] = []
            try:
                for c in it.getClass().getInterfaces():
                    out["item_interfaces"].append(str(c.getName()))
            except Exception:
                pass

            names = []
            for n in dir(it):
                if n.startswith("_"):
                    continue
                names.append(n)
            out["dir"] = sorted(names)

            # 逐方法试调（零参），记录返回类型
            results = {}
            for n in out["dir"]:
                if not n.startswith("get"):
                    continue
                try:
                    v = getattr(it, n)
                except Exception:
                    continue
                try:
                    r = v()
                    results[n] = "%s:%s" % (type(r).__name__, str(r)[:60])
                except Exception as exc:
                    results[n] = "FAIL(%s):%s" % (type(exc).__name__,
                                                  str(exc)[:60])
            out["getters"] = results

            # 其它可能给地址的
            for n in ("isInternal", "isThumb", "getFlags", "getRoutineType"):
                try:
                    out[n] = str(getattr(it, n)())
                except Exception as exc:
                    out[n] = "FAIL:%s" % str(exc)[:60]

            out["ok"] = True
        except Exception:
            out["fatal"] = str(traceback.format_exc())[-2500:]
        self._w(out)

    def _w(self, out):
        p = System.getenv("JEB_OUT")
        if not p:
            return
        fh = open(p, "w")
        try:
            fh.write(json.dumps(out, ensure_ascii=False, indent=1))
        finally:
            fh.close()
