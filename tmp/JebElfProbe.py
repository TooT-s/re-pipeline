# -*- coding: utf-8 -*-
"""探测 ELF unit 的真实类型与 decompiler 链（唯一类名，避免 classpath 撞名）。

已知：ee_target.so 打开后 unit_count=1，类名
com.pnfsoftware.jeb.corei.parsers.elf.Vt。需要钉准三件事：
  1. isinstance(u, ICodeUnit) 到底是 True 还是 False
  2. u.getDecompiler() 返回什么，是否 None
  3. decompiler 是不是 INativeDecompilerContext
外加 "Unit is not processed" 的解除方式（process() vs processArtifact）。
"""
import json
import traceback
from java.lang import System
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import ICodeUnit
from com.pnfsoftware.jeb.core.units import IUnit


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


def _ifaces(cls):
    out = []
    try:
        for c in cls.getInterfaces():
            try:
                out.append(str(c.getName()))
            except Exception:
                pass
    except Exception:
        pass
    return out


class JebElfProbe(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
        try:
            binary = System.getenv("JEB_BINARY")
            out["binary"] = binary
            eng = ctx.getEnginesContext()
            proj = eng.loadProject(binary)
            proj.processArtifact(File(binary))
            art = proj.getLiveArtifact(0)
            units = art.getUnits()
            out["unit_count"] = int(units.size())

            recs = []
            for i in range(int(units.size())):
                u = units.get(i)
                r = {"idx": i, "class": _cname(u)}
                r["interfaces"] = _ifaces(u.getClass())
                r["is_code_unit"] = bool(isinstance(u, ICodeUnit))
                r["is_unit"] = bool(isinstance(u, IUnit))

                # 先看有没有 process / isProcessed
                for m in ("isProcessed", "process", "getStatus",
                          "getDecompiler", "getMethods", "getInstructions",
                          "getName", "getFormatType"):
                    try:
                        v = getattr(u, m)
                    except Exception as exc:
                        r[m] = "MISSING(%s)" % type(exc).__name__
                        continue
                    if m == "process":
                        r[m] = "present"
                        continue
                    try:
                        res = v()
                        r[m] = "OK:%s" % (str(res)[:120] if m in
                                          ("getName", "getFormatType", "getStatus")
                                          else _cname(res))
                        if m == "getMethods":
                            try:
                                r["method_count"] = int(res.size())
                            except Exception as e2:
                                r["method_count"] = "ERR:%s" % str(e2)[:80]
                    except Exception as exc:
                        r[m] = "CALLFAIL(%s): %s" % (type(exc).__name__,
                                                     str(exc)[:140])

                # 若 isProcessed 为假，尝试 process()
                try:
                    if hasattr(u, "isProcessed") and not u.isProcessed():
                        r["was_unprocessed"] = True
                        try:
                            u.process()
                            r["process_ok"] = True
                        except Exception as exc:
                            r["process_ok"] = "FAIL(%s): %s" % (
                                type(exc).__name__, str(exc)[:140])
                        try:
                            r["isProcessed_after"] = bool(u.isProcessed())
                        except Exception:
                            pass
                        try:
                            r["method_count_after"] = int(u.getMethods().size())
                        except Exception as exc:
                            r["method_count_after"] = "ERR:%s" % str(exc)[:100]
                    else:
                        r["was_unprocessed"] = False
                except Exception as exc:
                    r["process_probe_err"] = str(exc)[:150]

                # decompiler
                try:
                    dec = u.getDecompiler()
                    if dec is None:
                        r["decompiler"] = None
                    else:
                        r["decompiler"] = _cname(dec)
                        r["decompiler_interfaces"] = _ifaces(dec.getClass())
                        try:
                            from com.pnfsoftware.jeb.core.units.code.asm.decompiler import (
                                INativeDecompilerContext)
                            r["is_native_dec_ctx"] = bool(
                                isinstance(dec, INativeDecompilerContext))
                        except Exception as exc:
                            r["is_native_dec_ctx"] = "ERR:%s" % str(exc)[:120]
                        try:
                            g = dec.getIntermediateContext()
                            r["intermediate_ctx"] = _cname(g)
                            r["reg_bits"] = int(g.getRegisterBitsize())
                            r["addr_bits"] = int(g.getAddressBitsize())
                            r["big_endian"] = bool(g.isBigEndian())
                        except Exception as exc:
                            r["intermediate_ctx"] = "FAIL(%s): %s" % (
                                type(exc).__name__, str(exc)[:160])
                except Exception as exc:
                    r["decompiler"] = "CALLFAIL(%s): %s" % (type(exc).__name__,
                                                            str(exc)[:140])

                # 子 unit
                try:
                    kids = u.getChildren()
                    r["child_count"] = int(kids.size()) if kids is not None else None
                except Exception as exc:
                    r["child_count"] = "ERR:%s" % str(exc)[:100]

                recs.append(r)
            out["units"] = recs
            out["ok"] = True
        except Exception:
            out["fatal"] = str(traceback.format_exc())[-3000:]

        p = System.getenv("JEB_OUT")
        if p:
            fh = open(p, "w")
            try:
                fh.write(json.dumps(out, ensure_ascii=False, indent=1))
            finally:
                fh.close()
