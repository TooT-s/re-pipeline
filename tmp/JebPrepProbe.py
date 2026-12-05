# -*- coding: utf-8 -*-
"""走 NativeDecompilerPseudoIdentifier.prepare() 这条官方装配路径。

理由：ELF 解析器建的 WQ unit 是"未接线"的（aab.Mn/pC 全 null）；
而 Gui 能反编译 native，说明它走的是 identifier.prepare()，
由 prepare 内部把插件注入 unit。
"""
import json
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript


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


class JebPrepProbe(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
        try:
            eng = ctx.getEnginesContext()
            binary = System.getenv("JEB_BINARY")
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            art = proj.getLiveArtifact(0)
            out["artifact"] = _cname(art)

            from com.pnfsoftware.jeb.core.util import DecompilerHelper
            ids = DecompilerHelper.getAvailableDecompilers(eng)
            out["identifier_count"] = int(ids.size())
            arm = None
            idrows = []
            for i in range(int(ids.size())):
                ident = ids.get(i)
                r = {"i": i, "cls": _cname(ident)}
                try:
                    pl = ident.pC()
                    r["plugin"] = _cname(pl) if pl is not None else None
                except:
                    r["plugin"] = "FAIL:%s" % _last()[:100]
                try:
                    r["info"] = str(ident.getPluginInformation().getName())
                except:
                    pass
                idrows.append(r)
                if r.get("plugin") and "Arm64" in r["plugin"]:
                    arm = ident
            out["identifiers"] = idrows
            out["arm64_identifier"] = _cname(arm) if arm is not None else None
            if arm is None:
                out["fatal"] = "no arm64 identifier"
                raise SystemExit
            out["steps"].append("found-arm64-identifier")

            # prepare 需要 IInput / IUnitProcessor / IUnitCreator
            from com.pnfsoftware.jeb.core.input import FileInput
            inp = FileInput(File(binary))
            out["input"] = _cname(inp)
            out["input_size"] = None
            try:
                out["input_size"] = int(inp.size())
            except:
                pass

            creator = None
            for nm in ("getUnitCreator", "getCreator"):
                try:
                    f = getattr(art, nm, None)
                    if f is not None:
                        creator = f()
                        out["creator_via"] = nm
                        break
                except:
                    pass
            out["creator"] = _cname(creator) if creator is not None else None

            proc = None
            try:
                proc = eng.getUnitProcessor()
                out["processor_via"] = "eng.getUnitProcessor()"
            except:
                try:
                    proc = art.getUnitProcessor()
                    out["processor_via"] = "art.getUnitProcessor()"
                except:
                    out["processor_via"] = "FAIL:%s" % _last()[:120]
            out["processor"] = _cname(proc) if proc is not None else None
            out["steps"].append("got-inputs")

            # 调 prepare
            for tagname, args in (
                    ("prepare_dict", (binary, inp, proc, creator, {})),
                    ("prepare_none", (binary, inp, proc, creator, None))):
                try:
                    unit = arm.prepare(*args)
                    out[tagname] = _cname(unit) if unit is not None else None
                    if unit is not None:
                        out[tagname + "_fmt"] = _fmt(unit)
                        try:
                            out[tagname + "_processed"] = bool(unit.isProcessed())
                        except:
                            pass
                        try:
                            dec = unit.getDecompiler()
                            out[tagname + "_dec"] = _cname(dec) if dec is not None else None
                            if dec is not None:
                                for nm2 in ("getHighLevelContext",
                                            "getIntermediateContext",
                                            "getTypeManager",
                                            "getConverter"):
                                    try:
                                        v = getattr(dec, nm2)()
                                        out[tagname + "_" + nm2] = (
                                            _cname(v) if v is not None else None)
                                    except:
                                        out[tagname + "_" + nm2] = "FAIL"
                                try:
                                    out[tagname + "_UK"] = _cname(dec.UK())
                                except:
                                    out[tagname + "_UK"] = "FAIL:%s" % _last()[:100]
                        except:
                            out[tagname + "_dec"] = "FAIL:%s" % _last()[:150]
                except:
                    out[tagname] = "FAIL:%s" % _last()[:250]
            out["steps"].append("prepare-tried")
            out["ok"] = True
        except SystemExit:
            pass
        except:
            out["fatal"] = str(traceback.format_exc())[-2500:]
        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()


def _fmt(unit):
    try:
        return str(unit.getFormatType())
    except:
        return "?"
