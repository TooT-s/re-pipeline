# -*- coding: utf-8 -*-
"""探针：手工 new Arm64DecompilerPlugin() 并注入 aab。

已知：
  aab.UK() 恒 null（primary extension = aaf 缺失）
  aab.decompile() -> NPE "return value of aab.UK() is null"
  aab.pC(INativeDecompilerPlugin) 是 public setter
  插件类 com.pnfsoftware.jeb.corei.parsers.arm.Arm64DecompilerPlugin()
      有 public 无参构造
      getPrimaryExtension(INativeDecompilerUnit) 返回 aaf

因此：new 一个插件，dec.pC(plugin)，看 UK() 是否出现。
若仍 null，直接取 plugin.getPrimaryExtension(dec) 再找 aab 上有没有
接受 INativeDecompilerExtension 的 setter（aab.ow(...) 是 public）。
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


def _uk(dec):
    try:
        v = dec.UK()
        return _cname(v) if v is not None else None
    except:
        return "MISSING:%s" % _last()[:100]


class JebArmProbe(IScript):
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
            out["native_unit"] = _cname(native)
            out["arch"] = _cname(native.getProcessor())
            try:
                if not native.isProcessed():
                    native.process()
            except:
                pass
            dec = native.getDecompiler()
            out["dec"] = _cname(dec)
            out["UK_before"] = _uk(dec)

            pkg = "com.pnfsoftware.jeb.corei.parsers."
            candidates = [
                "arm.Arm64DecompilerPlugin",
                "arm.ArmDecompilerPlugin",
            ]
            # Jython 的 __import__ 只能按真实包层级走，deep dot 会失败；
            # 统一改用 code unit 自己的 classloader（本段已验证 loadClass 可靠）。
            loader = None
            for nm in ("getClass",):
                try:
                    loader = native.getClass().getClassLoader()
                    break
                except:
                    loader = None
            if loader is None:
                try:
                    loader = Thread.currentThread().getContextClassLoader()
                except:
                    loader = None
            out["loader"] = _cname(loader) if loader is not None else None
            trials = []
            for cn in candidates:
                fq = pkg + cn
                rec = {"class": fq}
                plugin = None
                try:
                    cls = loader.loadClass(fq)
                    rec["loadClass"] = _cname(cls)
                    plugin = cls.newInstance()
                    rec["new"] = "ok"
                except:
                    rec["new"] = "FAIL:%s" % _last()[:160]
                if plugin is None:
                    trials.append(rec)
                    continue
                try:
                    rec["fmt"] = str(plugin.getFormatType())
                except:
                    pass
                try:
                    rec["info"] = str(plugin.getPluginInformation())
                except:
                    pass
                # 1) 注入插件
                try:
                    dec.pC(plugin)
                    rec["pC"] = "ok"
                except:
                    rec["pC"] = "FAIL:%s" % _last()[:160]
                rec["UK_after_pC"] = _uk(dec)
                # 2) 直接取 primary extension
                ext = None
                try:
                    ext = plugin.getPrimaryExtension(dec)
                    rec["primary_ext"] = (_cname(ext)
                                          if ext is not None else None)
                except:
                    rec["primary_ext"] = "FAIL:%s" % _last()[:200]
                # 3) 如果还不行，试 aab.ow(extension)
                if rec.get("UK_after_pC") is None and ext is not None:
                    try:
                        dec.ow(ext)
                        rec["ow"] = "ok"
                    except:
                        rec["ow"] = "FAIL:%s" % _last()[:160]
                    rec["UK_after_ow"] = _uk(dec)
                # 4) decompile 检验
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
                        rec["decompile"] = ("ok:%s" % _cname(di)
                                            if di is not None else "null")
                    else:
                        rec["decompile"] = "no-method"
                except:
                    rec["decompile"] = "FAIL:%s" % _last()[:260]
                rec["UK_final"] = _uk(dec)
                trials.append(rec)
                if rec.get("UK_final") or str(rec.get("decompile", "")).startswith("ok"):
                    out["winner"] = fq
                    break
            out["trials"] = trials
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
