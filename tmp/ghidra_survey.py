# -*- coding: utf-8 -*-
"""清点 Ghidra/jpype 侧「驱动没用、但真实存在且高价值」的 API。

现有 ops/ghidra-batch.py 29 动词各对应一条 Java 调用链。这里不猜，
直接把 HighFunction / DecompInterface / FunctionManager / Memory /
ReferenceManager / SymbolTable / Listing / Program 的公开方法 dump 出来，
再与驱动源码里出现过的标识符取差集 —— 差集才是「未暴露」。

注意：**必须在同一进程里 exec**，不能走 pyghidra.run_script ——
后者另起 JVM 子进程，print 回不来。

jpype 语义（本轮实测）：
  · `class_` 只存在于 **JClass**（静态类引用，如 DecompileProcessFactory.class_）；
    实例没有 `.class_`，必须走 `obj.getClass()`。
  · `HighFunction` **没有** getLocalVariables —— 局部符号要走
    `getLocalSymbolMap().getSymbols()`，全局走 `getGlobalSymbolMap()`。
"""
import os
import sys
import json

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "ghidra_survey.json")
DRIVER = os.path.join(ROOT, "ops", "ghidra-batch.py")

import pyghidra  # noqa: E402

pyghidra.start(verbose=False)

SKIP = {"wait", "notify", "notifyAll", "getClass", "hashCode", "equals",
        "toString", "clone", "finalize"}


def pub(obj):
    """jpype **实例**的公开方法名（走 getClass()，不是 class_）。"""
    try:
        names = set()
        for m in obj.getClass().getMethods():
            n = str(m.getName())
            if n not in SKIP:
                names.add(n)
        return sorted(names), None
    except Exception as exc:
        return [], "%s: %s" % (type(exc).__name__, exc)


def main():
    sample = sys.argv[1] if len(sys.argv) > 1 else "bn_extract/plugins/windbg-installer.exe"
    sample = os.path.abspath(sample)
    if not os.path.isfile(sample):
        print("sample missing:", sample)
        return 2

    import tempfile
    import uuid

    proj_dir = tempfile.mkdtemp(prefix="gsurv_")
    project = pyghidra.open_project(proj_dir, "gs_" + uuid.uuid4().hex[:8], create=True)
    from ghidra.app.script import GhidraScriptUtil
    GhidraScriptUtil.acquireBundleHostReference()

    res = {}
    lr = None
    try:
        loader = pyghidra.program_loader()
        loader.source(sample)
        loader.project(project)
        lr = loader.load()
        program = lr.getPrimaryDomainObject()
        pyghidra.analyze(program)

        fm = program.getFunctionManager()
        funcs = list(fm.getFunctions(True))
        res["program_name"] = str(program.getName())
        res["function_count"] = len(funcs)

        func = None
        for f in funcs:
            if f.getBody().getNumAddresses() > 200:
                func = f
                break
        if func is None and funcs:
            func = funcs[0]
        res["picked_function"] = str(func.getName()) if func is not None else None

        hf = None
        if func is not None:
            try:
                from ghidra.app.decompiler import DecompInterface
                from ghidra.util.task import ConsoleTaskMonitor
                dec = DecompInterface()
                dec.openProgram(program)
                r = dec.decompileFunction(func, 120, ConsoleTaskMonitor())
                res["decompile_completed"] = bool(r.decompileCompleted())
                if r.decompileCompleted():
                    hf = r.getHighFunction()
                dec.dispose()
            except Exception as exc:
                res["hf_error"] = "%s: %s" % (type(exc).__name__, exc)

        targets = {}
        if func is not None:
            targets["Function"] = func
            targets["FunctionBody"] = func.getBody()
            targets["Program"] = program
            targets["FunctionManager"] = fm
            targets["Listing"] = program.getListing()
            targets["SymbolTable"] = program.getSymbolTable()
            targets["ReferenceManager"] = program.getReferenceManager()
            targets["Memory"] = program.getMemory()
            targets["DataTypeManager"] = program.getDataTypeManager()
            try:
                reg = program.getRegister("RAX")
                if reg is not None:
                    targets["Register"] = reg
            except Exception:
                pass

        extras = {}
        if hf is not None:
            targets["HighFunction"] = hf
            try:
                lsm = hf.getLocalSymbolMap()
                extras["hf_local_symbol_count"] = int(lsm.getNumSymbols())
                syms = list(lsm.getSymbols() or [])
                if syms:
                    targets["HighSymbol"] = syms[0]
                    try:
                        targets["HighVariable"] = syms[0].getHighVariable()
                    except Exception as e2:
                        extras["highvariable_error"] = str(e2)[:120]
                gsm = hf.getGlobalSymbolMap()
                extras["hf_global_symbol_count"] = int(gsm.getNumSymbols())
                ops = list(hf.getPcodeOps() or [])
                extras["hf_pcode_ops"] = len(ops)
                if ops:
                    targets["PcodeOp"] = ops[0]
                    try:
                        vn = ops[0].getOutput()
                        if vn is not None:
                            targets["Varnode"] = vn
                    except Exception as e2:
                        extras["varnode_error"] = str(e2)[:120]
                blocks = list(hf.getBasicBlocks() or [])
                extras["hf_basic_blocks"] = len(blocks)
                if blocks:
                    targets["HBlock"] = blocks[0]
                extras["hf_signature"] = str(hf.getFunction().getSignature())
            except Exception as exc:
                extras["hf_facts_error"] = "%s: %s" % (type(exc).__name__, exc)

        for name, obj in targets.items():
            ms, err = pub(obj)
            entry = {"count": len(ms), "methods": ms}
            if err:
                entry["error"] = err
            res[name] = entry

        facts = dict(extras)
        try:
            listing = program.getListing()
            facts["num_instructions"] = listing.getNumInstructions()
            facts["num_defined_data"] = listing.getNumDefinedData()
            it = listing.getInstructions(True)
            if it.hasNext():
                ins = it.next()
                facts["first_insn"] = str(ins)
                facts["first_insn_mnemonic"] = str(ins.getMnemonicString())
                facts["first_insn_operands"] = ins.getNumOperands()
                facts["first_insn_flows"] = len(list(ins.getFlows() or []))
                try:
                    facts["first_insn_pcode_ops"] = len(list(ins.getPcode() or []))
                except Exception as e2:
                    facts["insn_pcode_error"] = str(e2)[:120]
        except Exception as exc:
            facts["listing_error"] = "%s: %s" % (type(exc).__name__, exc)

        try:
            rm = program.getReferenceManager()
            facts["ref_has_getReferencesTo"] = hasattr(rm, "getReferencesTo")
            facts["ref_has_getReferenceCountTo"] = hasattr(rm, "getReferenceCountTo")
        except Exception as exc:
            facts["ref_error"] = str(exc)[:120]

        try:
            st = program.getSymbolTable()
            facts["symbol_count"] = st.getNumSymbols()
            facts["class_namespace_count"] = len(list(st.getClassNamespaces() or []))
        except Exception as exc:
            facts["symbol_error"] = str(exc)[:120]

        try:
            dtm = program.getDataTypeManager()
            facts["datatype_count"] = dtm.getDataTypeCount(True)
        except Exception as exc:
            facts["dtm_error"] = str(exc)[:120]

        res["_facts"] = facts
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

    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(res, fh, ensure_ascii=False, indent=1)

    src = open(DRIVER, encoding="utf-8").read()
    print("=== classes dumped ===")
    for k, v in res.items():
        if k.startswith("_") or k in ("program_name", "function_count",
                                      "picked_function", "decompile_completed"):
            continue
        used = sum(1 for m in v.get("methods", []) if m in src)
        print("%-18s total=%-4d used=%-4d UNUSED=%d%s"
              % (k, v["count"], used, v["count"] - used,
                 "  [!] " + v["error"] if v.get("error") else ""))
    print("\n=== facts ===")
    print(json.dumps(res.get("_facts", {}), ensure_ascii=False, indent=1)[:2500])
    print("\nwrote", OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
