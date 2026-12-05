# -*- coding: utf-8 -*-
"""反射枚举 aab 的私有字段，找出真正为 null 的那个。

已知：
  aab.decompile() -> NPE "return value of aab.UK() is null"
  aab.ow(ext)     -> IllegalStateException "A primary extension was already registered"
  => primary extension 其实已经注册，UK() 不是它。

所以直接看字段：哪个字段 null 就是缺的东西。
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
        except:
            pass
    try:
        return str(o.__class__.__name__)
    except:
        return "<unknown>"


def _last():
    try:
        ls = traceback.format_exc().strip().splitlines()
        return ls[-1] if ls else "?"
    except:
        return "?"


class JebFieldProbe(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
        try:
            binary = System.getenv("JEB_BINARY")
            eng = ctx.getEnginesContext()
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            units = proj.getLiveArtifact(0).getUnits()

            def walk(u, d=0):
                if d > 4:
                    return None
                try:
                    if isinstance(u, ICodeUnit):
                        try:
                            if u.getDecompiler() is not None:
                                return u
                        except:
                            pass
                    kids = u.getChildren()
                    if kids is None:
                        return None
                    for j in range(int(kids.size())):
                        r = walk(kids.get(j), d + 1)
                        if r is not None:
                            return r
                except:
                    pass
                return None

            native = None
            for i in range(int(units.size())):
                native = walk(units.get(i))
                if native is not None:
                    break
            try:
                if not native.isProcessed():
                    native.process()
            except:
                pass
            dec = native.getDecompiler()
            out["dec"] = _cname(dec)

            # ── 反射枚举字段 ──
            from java.lang import Class as JClass
            cls = dec.getClass()
            fields = []
            seen = set()
            while cls is not None and _cname(cls) != "java.lang.Object":
                try:
                    fs = cls.getDeclaredFields()
                    for i in range(int(len(fs))):
                        f = fs[i]
                        try:
                            nm = str(f.getName())
                            if nm in seen:
                                continue
                            seen.add(nm)
                            f.setAccessible(True)
                            v = f.get(dec)
                            fields.append({
                                "name": nm,
                                "type": _cname(f.getType()),
                                "null": v is None,
                                "value": (None if v is None else _cname(v)),
                                "declared_in": _cname(cls),
                            })
                        except:
                            fields.append({"field_err": _last()[:100]})
                except:
                    pass
                try:
                    cls = cls.getSuperclass()
                except:
                    cls = None
            out["field_count"] = len(fields)
            out["nulls"] = [f for f in fields if f.get("null")]
            out["nonnull_sample"] = [f for f in fields if f.get("null") is False][:40]

            # ── 主 extension 管理器 ──
            try:
                em = dec.getExtensionsManager()
                out["ext_mgr"] = _cname(em) if em is not None else None
                if em is not None:
                    for nm in dir(em):
                        if nm.startswith("get") and nm not in ("getClass",):
                            try:
                                rv = getattr(em, nm)()
                                if rv is None:
                                    out.setdefault("ext_mgr_nulls", []).append(nm)
                                elif "Extension" in _cname(rv) or "List" in _cname(rv):
                                    sz = None
                                    try:
                                        sz = int(rv.size())
                                    except:
                                        sz = None
                                    out.setdefault("ext_mgr_vals", []).append(
                                        {"m": nm, "cls": _cname(rv), "size": sz})
                            except:
                                pass
            except:
                out["ext_mgr"] = "FAIL:%s" % _last()[:160]

            out["ok"] = True
        except:
            out["fatal"] = str(traceback.format_exc())[-2500:]
        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
