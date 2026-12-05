# -*- coding: utf-8 -*-
"""反射精确调用 aab.pC(INativeDecompilerPlugin)，一次完成全部字段装配。

已确认（2026-12-05）：
  aab 有 24 个自有字段，headless 下全为 null：
    pC:aaf  ow:aap  Mn:abe  jp:awv  HK:aio  FJ:IGlobalAnalyzer
    lC:ISourceCustomizer  nD:...explorer.rF  JV:UnitItemIdGenerator
    tG:aah  qb:DX
  aab.UK() 返回 aaf（= 字段 pC）；注入 aaf 后 UK() 正常，
  但 decompile 下一步 NPE: getHighLevelContext() == null
  Jython 直接 dec.pC(plugin) 会挑错重载 -> 必须用反射拿 Method
"""
import json
import traceback
from java.lang import System, Class as JClass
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


def _own_fields(dec):
    """返回 {name: (Field, type_name, is_null)}"""
    res = {}
    try:
        fs = dec.getClass().getDeclaredFields()
        for i in range(int(len(fs))):
            f = fs[i]
            try:
                f.setAccessible(True)
                res[str(f.getName())] = (f, str(f.getType().getName()),
                                         f.get(dec) is None)
            except:
                pass
    except:
        pass
    return res


class JebWireProbe(IScript):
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
            loader = native.getClass().getClassLoader()
            out["dec"] = _cname(dec)

            before = _own_fields(dec)
            out["nulls_before"] = sorted([k for k, v in before.items() if v[2]])

            # ── 1) 反射找 pC(INativeDecompilerPlugin) ──
            plugins = [
                "com.pnfsoftware.jeb.corei.parsers.arm.Arm64DecompilerPlugin",
            ]
            for pcn in plugins:
                rec = {"plugin": pcn}
                try:
                    pcls = loader.loadClass(pcn)
                    inst = pcls.newInstance()
                    rec["new"] = "ok"
                except:
                    rec["new"] = "FAIL:%s" % _last()[:140]
                    out.setdefault("trials", []).append(rec)
                    continue
                # 找方法
                m = None
                try:
                    ms = dec.getClass().getMethods()
                    for i in range(int(len(ms))):
                        mm = ms[i]
                        try:
                            if str(mm.getName()) != "pC":
                                continue
                            pts = mm.getParameterTypes()
                            if int(len(pts)) != 1:
                                continue
                            pn = str(pts[0].getName())
                            if "INativeDecompilerPlugin" in pn:
                                m = mm
                                rec["method_sig"] = "pC(%s)" % pn
                                break
                        except:
                            continue
                except:
                    rec["find_method"] = "FAIL:%s" % _last()[:140]
                if m is None:
                    rec["invoke"] = "method pC(INativeDecompilerPlugin) not found"
                else:
                    m.setAccessible(True)
                    args = JClass.forName("[Ljava.lang.Object;").newInstance(1)
                    args[0] = inst
                    try:
                        rv = m.invoke(dec, args)
                        rec["invoke"] = "ok:%s" % (_cname(rv) if rv is not None else "void")
                    except:
                        rec["invoke"] = "FAIL:%s" % _last()[:300]
                after = _own_fields(dec)
                rec["nulls_after"] = sorted([k for k, v in after.items() if v[2]])
                rec["filled"] = sorted([k for k in after
                                        if k in before and before[k][2] and not after[k][2]])
                out.setdefault("trials", []).append(rec)

            # ── 2) 若 pC 未成功，退回逐字段注入 aaf ──
            cur = _own_fields(dec)
            if cur.get("pC") and cur["pC"][2]:
                try:
                    acls = loader.loadClass("com.pnfsoftware.jebglobal.aaf")
                    ctors = acls.getConstructors()
                    c = ctors[0]
                    inst = c.newInstance([dec])
                    f = cur["pC"][0]
                    f.set(dec, inst)
                    out["fallback_aaf"] = "ok"
                except:
                    out["fallback_aaf"] = "FAIL:%s" % _last()[:200]

            # ── 3) decompile 检验 ──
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
            out["hlc"] = None
            try:
                h = dec.getHighLevelContext()
                out["hlc"] = _cname(h) if h is not None else None
            except:
                pass
            out["nulls_final"] = sorted(
                [k for k, v in _own_fields(dec).items() if v[2]])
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
