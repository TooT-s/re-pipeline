# -*- coding: utf-8 -*-
"""JEB 主动模拟去混淆 —— `emulate` 动词的脚本体。

与 decompiler-events 的分工:
  decompiler-events  被动观测: JEB 自己解编译时"顺带"识别出的解密动作
  emulate(本文件)    主动驱动: 我们自己把某个函数跑起来, 捕获它写出的每一个字节

为什么这是"未暴露的能力":
  EEmulator 在 jeb.jar 里是 public class, 有 setRecordMemoryWrites(boolean) 与
  MemoryWrites.getAggregatedWrittenBytes() —— 完整的内存写审计。但 JEB 官方
  MCP 的 33 个工具里没有任何一个碰它; 命令行也没有。GUI 里只能靠用户在
  "Emulation" 面板手点。

协议(与 JebProbe.py 一致): 文件名 = 类名; 参数走环境变量。
  JEB_OUT        结果 JSON 落盘
  JEB_BINARY     目标文件
  JEB_TARGET     函数地址(0x...)或名字
  JEB_EE_ARGS    逗号分隔的整数实参(可选)
  JEB_EE_MAXITER 最大迭代数(默认 20000)
  JEB_EE_STACK   栈基址(可选, 默认沿用 EEmulator.defaultStackBase)
"""
import json
import traceback
from java.lang import System, Long
from java.io import File
from com.pnfsoftware.jeb.client.api import IScript
from com.pnfsoftware.jeb.core.units.code import ICodeUnit


def _env_int(name, default=None):
    v = System.getenv(name)
    if v is None or v == "":
        return default
    try:
        return int(str(v).strip(), 0)
    except Exception:
        try:
            return int(str(v).strip())
        except Exception:
            return default


def _hexv(x):
    try:
        return "0x%x" % int(x)
    except Exception:
        return str(x)


class JebEmulate(IScript):
    def run(self, ctx):
        out = {"ok": False, "steps": []}
        try:
            out["binary"] = System.getenv("JEB_BINARY")
            target = System.getenv("JEB_TARGET")
            out["target"] = target
            out["steps"].append("start")

            # ── 1) 拿工程与 artifact ──
            eng = ctx.getEnginesContext()
            proj = eng.loadProject(out["binary"])
            art = proj.getLiveArtifact(0)
            out["artifact"] = str(art) if art else None
            units = art.getUnits()
            out["unit_count"] = int(units.size())

            # ── 2) 找 native code unit ──
            # INativeCodeUnit 实现类通常是 NativeCodeUnit 或其子类
            native = None
            for i in range(int(units.size())):
                u = units.get(i)
                cn = u.getClass().getName()
                out["steps"].append("unit[%d]=%s" % (i, cn))
                if not isinstance(u, ICodeUnit):
                    continue
                # 只对能给出 decompiler 的 unit 下手; dex 的 decompiler 类型不同
                try:
                    dec = u.getDecompiler()
                except Exception:
                    dec = None
                if dec is None:
                    continue
                # 需要的是 INativeDecompilerContext
                try:
                    from com.pnfsoftware.jeb.core.units.code.asm.decompiler import (
                        INativeDecompilerContext)
                    if not isinstance(dec, INativeDecompilerContext):
                        out["steps"].append("unit[%d] decompiler not native: %s"
                                            % (i, dec.getClass().getName()))
                        continue
                except Exception:
                    pass
                native = u
                out["native_unit"] = cn
                out["decompiler_class"] = dec.getClass().getName()
                break

            if native is None:
                out["error"] = ("no native code unit with a native decompiler "
                                "(this verb only works on ELF/PE/Mach-O, "
                                "not on DEX)")
                out["steps"].append("no-native")
                self._write(out)
                return

            dec = native.getDecompiler()
            gctx = dec.getIntermediateContext()
            out["global_context"] = gctx.getClass().getName()
            out["register_bitsize"] = int(gctx.getRegisterBitsize())
            out["address_bitsize"] = int(gctx.getAddressBitsize())
            out["big_endian"] = bool(gctx.isBigEndian())
            out["steps"].append("got-intermediate-context")

            # ── 3) 解析目标方法 ──
            code = native
            m = None
            if target:
                # 先当地址
                try:
                    ea = Long.decode(str(target)).longValue()
                    m = code.getMethod(ea)
                except Exception:
                    m = None
                if m is None:
                    try:
                        m = code.getMethod(str(target))
                    except Exception:
                        m = None
            if m is None:
                out["error"] = "target method not found: %s" % target
                out["steps"].append("no-method")
                self._write(out)
                return
            out["method"] = str(m.getSignature(False) if hasattr(m, "getSignature")
                                else m.getName())
            try:
                out["method_ea"] = _hexv(m.getAddress())
            except Exception:
                pass
            try:
                out["method_code_size"] = int(m.getCurrentCodeSize())
            except Exception:
                pass
            out["steps"].append("got-method")

            # ── 4) 造模拟器 ──
            from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator import (
                EEmulator)
            emu = EEmulator.createStandard(gctx)
            out["emulator_class"] = emu.getClass().getName()
            out["defaults"] = {
                "max_iter": str(EEmulator.defaultMaxIterCount),
                "stack_base": str(EEmulator.defaultStackBase),
                "return_addr": str(EEmulator.defaultReturnAddr),
            }
            out["steps"].append("created-standard")

            # 记录所有内存写 —— 这是整个动词的价值所在
            emu.setRecordMemoryWrites(True)
            emu.setResetUnknownRegisters(True)
            maxiter = _env_int("JEB_EE_MAXITER", None)
            if maxiter:
                try:
                    emu.setMaxIterationCount(maxiter)
                except Exception:
                    pass
            stack = _env_int("JEB_EE_STACK", None)
            if stack:
                try:
                    emu.setPreferredStackBase(stack)
                except Exception:
                    pass

            # 实参
            args_raw = System.getenv("JEB_EE_ARGS")
            if args_raw:
                for tok in str(args_raw).split(","):
                    tok = tok.strip()
                    if not tok:
                        continue
                    try:
                        emu.addArgument(int(tok, 0),
                                        gctx.getWildcardTypeManager()
                                        .getWildcardType("int", 4)
                                        if hasattr(gctx.getWildcardTypeManager(),
                                                   "getWildcardType") else None)
                    except Exception:
                        try:
                            emu.addArgument(int(tok, 0), None)
                        except Exception as exc:
                            out["steps"].append("arg-fail %s: %s" % (tok, exc))

            emu.setTargetRoutine(m)
            emu.setup()
            out["steps"].append("setup")

            # ── 5) 跑 ──
            try:
                emu.run()
                out["run"] = "ok"
            except Exception as exc:
                out["run"] = "%s: %s" % (type(exc).__name__, str(exc)[:300])
            out["iteration_count"] = int(emu.getIterationCount())
            out["max_iteration_count"] = int(emu.getMaxIterationCount())

            # ── 6) 读回结果 ──
            try:
                rv = emu.getReturnValue()
                out["return_value"] = str(rv)
                out["return_value_str"] = str(rv.format(True, True)) if hasattr(
                    rv, "format") else str(rv)
            except Exception as exc:
                out["return_value_error"] = repr(exc)[:160]

            try:
                mw = emu.getMemoryWrites()
                if mw is not None:
                    n = int(mw.getCountOfRecords())
                    out["memory_writes"] = {"count": n, "records": []}
                    for i in range(min(n, 200)):
                        try:
                            rec = mw.getRecord(i)
                            data = rec.getData()
                            ba = bytearray()
                            for b in data:
                                ba.append(b & 0xFF)
                            out["memory_writes"]["records"].append({
                                "address": _hexv(rec.getAddress()),
                                "len": len(ba),
                                "hex": str(ba.encode("hex")) if hasattr(ba, "encode") else "",
                            })
                        except Exception as exc:
                            out["memory_writes"]["records"].append(
                                {"error": repr(exc)[:120]})
                    try:
                        agg = mw.getAggregatedWrittenBytes()
                        if agg is not None:
                            ba2 = bytearray()
                            for b in agg:
                                ba2.append(b & 0xFF)
                            out["memory_writes"]["aggregated_len"] = len(ba2)
                            out["memory_writes"]["aggregated_hex"] = str(ba2).encode(
                                "hex") if hasattr(ba2, "__str__") else ""
                    except Exception as exc:
                        out["memory_writes"]["agg_error"] = repr(exc)[:160]
                    out["memory_writes"]["complete"] = bool(mw.isComplete())
            except Exception as exc:
                out["memory_writes_error"] = repr(exc)[:200]

            try:
                emu.teardown()
                out["steps"].append("teardown")
            except Exception:
                pass
            out["ok"] = True
        except Exception:
            out["ok"] = False
            out["fatal"] = str(traceback.format_exc())[-2500:]

        self._write(out)

    def _write(self, out):
        p = System.getenv("JEB_OUT")
        if not p:
            return
        fh = open(p, "w")
        try:
            fh.write(json.dumps(out, ensure_ascii=False, indent=1))
        finally:
            fh.close()
