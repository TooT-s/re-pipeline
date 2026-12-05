# -*- coding: utf-8 -*-
"""定位 PcodeBlock 的出边 API。

上一轮 `_ir_blocks` 里我写的降级分支方向错了：
  `fn()` 无参 → TypeError（说明它是 getOut(int)，不是 getOut()）
  但我在 except TypeError 里又调 `int(fn())`，等于再犯一次同样的错。

现在直接把 PcodeBlock 的全部公开方法打出来，并逐个试参。
"""
import os
import sys
import json
import tempfile
import uuid

import pyghidra

pyghidra.start(verbose=False)


def main():
    sample = os.path.abspath(sys.argv[1] if len(sys.argv) > 1
                             else "bn_extract/plugins/windbg-installer.exe")
    proj_dir = tempfile.mkdtemp(prefix="gb3_")
    project = pyghidra.open_project(proj_dir, "g3_" + uuid.uuid4().hex[:8], create=True)
    from ghidra.app.script import GhidraScriptUtil
    GhidraScriptUtil.acquireBundleHostReference()
    out = {}
    lr = None
    try:
        loader = pyghidra.program_loader()
        loader.source(sample)
        loader.project(project)
        lr = loader.load()
        program = lr.getPrimaryDomainObject()
        pyghidra.analyze(program)
        funcs = list(program.getFunctionManager().getFunctions(True))
        func = next((f for f in funcs if f.getBody().getNumAddresses() > 200), funcs[0])

        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import ConsoleTaskMonitor
        dec = DecompInterface()
        dec.openProgram(program)
        hf = None
        r = dec.decompileFunction(func, 120, ConsoleTaskMonitor())
        if r.decompileCompleted():
            hf = r.getHighFunction()
        dec.dispose()

        blocks = list(hf.getBasicBlocks() or [])
        b = blocks[0]
        out["block_class"] = str(b.getClass().getName())
        out["methods"] = sorted({str(m.getName()) + "/" + str(len(list(m.getParameterTypes())))
                                 for m in b.getClass().getMethods()})
        # 逐个试
        for cand in ("getOut", "getIn", "getOutSize", "getInSize",
                     "size", "getIndex", "getStart", "getStop", "getNext", "getPrev"):
            fn = getattr(b, cand, None)
            if fn is None:
                out[cand] = "MISSING"
                continue
            try:
                out[cand + "_noarg"] = str(fn())
            except Exception as exc:
                out[cand + "_noarg"] = "ERR: %s" % str(exc)[:60]
            try:
                out[cand + "_arg0"] = str(fn(0))
            except Exception as exc:
                out[cand + "_arg0"] = "ERR: %s" % str(exc)[:60]
        # 若是 getOut 无参 -> 返回 int（个数）？打印类型
        for cand in ("getOut", "getIn"):
            fn = getattr(b, cand, None)
            if fn is None:
                continue
            try:
                v = fn()
                out[cand + "_type"] = str(type(v))
                out[cand + "_value"] = str(v)
                try:
                    out[cand + "_iter"] = [str(x) for x in list(v or [])][:5]
                except Exception as exc2:
                    out[cand + "_iter_err"] = str(exc2)[:60]
            except Exception as exc:
                out[cand + "_type_err"] = str(exc)[:60]
    finally:
        try:
            GhidraScriptUtil.releaseBundleHostReference()
        except Exception:
            pass
        if lr is not None:
            try:
                lr.close()
            except Exception:
                pass
        try:
            project.close()
        except Exception:
            pass

    dest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra_block_probe.json")
    json.dump(out, open(dest, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(out, ensure_ascii=False, indent=1)[:3500])
    print("wrote", dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
