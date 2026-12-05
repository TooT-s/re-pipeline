# -*- coding: utf-8 -*-
# 探针：JEB 内嵌的 UnicornEngine 能否独立使用（不经 EEmulator / decompiler）
from com.pnfsoftware.jeb.core.units.code.asm.decompiler.ir.emulator.unicorn import (
    UnicornEngine, UnicornConst, Arm64Const, UnicornArm64)

out = {}


def _cname(o):
    try:
        return o.getClass().getName()
    except:
        pass
    try:
        return o.getClass().getCanonicalName()
    except:
        pass
    try:
        return o.__class__.__name__
    except:
        pass
    return "<unknown>"


def _lastline():
    import traceback
    tb = traceback.format_exc()
    ls = [l for l in str(tb).splitlines() if l.strip()]
    return ls[-1] if ls else ""


out["const"] = {
    "UC_ARCH_ARM64": UnicornConst.UC_ARCH_ARM64,
    "UC_MODE_LITTLE_ENDIAN": UnicornConst.UC_MODE_LITTLE_ENDIAN,
    "UC_API": "%d.%d.%d" % (UnicornConst.UC_API_MAJOR,
                            UnicornConst.UC_API_MINOR,
                            UnicornConst.UC_API_PATCH),
    "X0": Arm64Const.UC_ARM64_REG_X0,
    "X29": Arm64Const.UC_ARM64_REG_X29,
    "X30": Arm64Const.UC_ARM64_REG_X30,
    "SP": Arm64Const.UC_ARM64_REG_SP,
    "PC": Arm64Const.UC_ARM64_REG_PC,
}

# 一段最小 arm64 代码：mov x0,#0x41 ; add x0,x0,#1 ; ret
#   movz x0, #0x41       -> 20 08 80 d2
#   add  x0, x0, #1      -> 00 04 00 91
#   ret                  -> c0 03 5f d6
CODE = bytearray([0x20, 0x08, 0x80, 0xd2,
                  0x00, 0x04, 0x00, 0x91,
                  0xc0, 0x03, 0x5f, 0xd6])
BASE = 0x1000000
STACK = 0x7000000
RET_MAGIC = 0x9000

eng = None
try:
    eng = UnicornEngine(UnicornConst.UC_ARCH_ARM64,
                        UnicornConst.UC_MODE_LITTLE_ENDIAN)
    out["engine"] = _cname(eng)
    out["created"] = True
except:
    out["created"] = False
    out["create_err"] = _lastline()[:300]

if eng is not None:
    try:
        eng.memMap(BASE, 0x1000, 7)          # PROT_ALL
        eng.memMap(STACK, 0x1000, 7)
        out["mapped"] = True
    except:
        out["mapped"] = False
        out["map_err"] = _lastline()[:300]

    if out.get("mapped"):
        try:
            eng.memWrite(BASE, CODE)
            out["code_written"] = True
        except:
            out["code_written"] = False
            out["write_err"] = _lastline()[:300]

        try:
            eng.regWrite64(Arm64Const.UC_ARM64_REG_PC, BASE)
            eng.regWrite64(Arm64Const.UC_ARM64_REG_SP, STACK + 0x800)
            eng.regWrite64(Arm64Const.UC_ARM64_REG_X30, RET_MAGIC)
            out["regs_written"] = True
        except:
            out["regs_written"] = False
            out["reg_err"] = _lastline()[:300]

        try:
            eng.emuStart(BASE, RET_MAGIC)
            out["emu"] = "ok"
        except:
            out["emu"] = "FAIL:%s" % _lastline()[:300]

        try:
            out["x0"] = eng.regRead64(Arm64Const.UC_ARM64_REG_X0)
            out["x0_hex"] = "0x%x" % out["x0"]
        except:
            out["x0"] = None
            out["x0_err"] = _lastline()[:200]
        try:
            out["pc_after"] = "0x%x" % eng.regRead64(Arm64Const.UC_ARM64_REG_PC)
        except:
            out["pc_after"] = None
        try:
            out["last_error"] = eng.getLastError()
            out["error_message"] = str(eng.getErrorMessage(eng.getLastError()))
        except:
            out["error_message"] = _lastline()[:200]

    try:
        eng.close()
        out["closed"] = True
    except:
        out["closed"] = False

out["done"] = True
import json
import os
f = open(os.environ.get("JEB_OUT", "/tmp/unicorn.json"), "w")
json.dump(out, f, indent=2)
f.close()
