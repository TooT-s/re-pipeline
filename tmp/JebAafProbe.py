# -*- coding: utf-8 -*-
"""精确定位 aab 里类型为 aaf 的字段，并尝试用 aaf(nctx) 构造后反射注入。

已确认（2026-12-05）：
  aab.UK() -> null  -> decompile NPE "return value of aab.UK() is null"
  aab.ow(ext) -> "A primary extension was already registered"
  => primary extension (FZ) 已注册，缺的是另一个字段（类型 aaf）
  aaf 有 public 构造器 aaf(INativeDecompilerContext)，dec 本身就是该接口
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


def _tname(f):
    try:
        return str(f.getType().getName())
    except:
        pass
    try:
        return _cname(f.getType())
    except:
        return "?"


class JebAafProbe(IScript):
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

            # ── 1) 只列 aab 自己声明的字段（不爬父类）──
            cls = dec.getClass()
            fs = cls.getDeclaredFields()
            own = []
            aaf_fields = []
            for i in range(int(len(fs))):
                f = fs[i]
                try:
                    f.setAccessible(True)
                    nm = str(f.getName())
                    tn = _tname(f)
                    v = f.get(dec)
                    rec = {"name": nm, "type": tn,
                           "null": v is None,
                           "value": (None if v is None else _cname(v))}
                    own.append(rec)
                    if tn.endswith(".aaf") or tn == "com.pnfsoftware.jebglobal.aaf":
                        aaf_fields.append(rec)
                except:
                    own.append({"err": _last()[:100]})
            out["own_field_count"] = len(own)
            out["aaf_typed_fields"] = aaf_fields
            out["nulls_own"] = [r for r in own if r.get("null")]

            # ── 2) 造 aaf 并注入 ──
            try:
                loader = native.getClass().getClassLoader()
                cls_aaf = loader.loadClass("com.pnfsoftware.jebglobal.aaf")
                out["aaf_class"] = _cname(cls_aaf)
                ctor = None
                ctors = cls_aaf.getConstructors()
                for i in range(int(len(ctors))):
                    c = ctors[i]
                    try:
                        pts = c.getParameterTypes()
                        if int(len(pts)) == 1:
                            ctor = c
                            out["ctor_param"] = _cname(pts[0])
                            break
                    except:
                        continue
                if ctor is None:
                    out["ctor"] = "not found"
                else:
                    inst = ctor.newInstance([dec])
                    out["aaf_instance"] = _cname(inst)
                    # 找目标字段
                    target = None
                    for r in aaf_fields:
                        if r.get("null"):
                            target = r["name"]
                            break
                    if target is None:
                        out["inject"] = "no null aaf field"
                    else:
                        fld = cls.getDeclaredField(target)
                        fld.setAccessible(True)
                        fld.set(dec, inst)
                        out["inject"] = "set %s" % target
                        out["UK_after_inject"] = (
                            _cname(dec.UK()) if dec.UK() is not None else None)
                        # decompile 检验
                        try:
                            m = None
                            coll = native.getMethods()
                            for k in range(int(coll.size())):
                                it = coll.get(k)
                                try:
                                    if str(it.getName()) == "sub_8BB6C":
                                        m = it
                                        break
                                except:
                                    continue
                            if m is not None:
                                di = dec.decompile(m)
                                out["decompile"] = ("ok:%s" % _cname(di)
                                                    if di is not None else "null")
                            else:
                                out["decompile"] = "no-method"
                        except:
                            out["decompile"] = "FAIL:%s" % _last()[:300]
            except:
                out["inject"] = "FAIL:%s" % _last()[:400]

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
