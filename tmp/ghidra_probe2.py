# -*- coding: utf-8 -*-
"""把「准备封装的 5 个新动词」的每个 API 形状实测到可直接写代码。

待验证：
  ir     HighFunction.getPcodeOps() / PcodeOp.getInputs/getOutput/getMnemonic/
         getSeqnum/getParent + Varnode.getAddress/isConstant/isRegister/getSize
  vars   HighFunction.getLocalSymbolMap().getSymbols() -> HighSymbol?
         HighSymbol.getName/getDataType/getStorage/getHighVariable
  datatypes Program.getDataTypeManager().getAllStructures()/getAllComposites()
  insn   Listing.getInstructionContaining(addr) + Instruction operand/pcode
  blocks HighFunction.getBasicBlocks() -> HBlock? getStart/getEnd/getOut
"""
import os
import sys
import json
import tempfile
import uuid

import pyghidra  # noqa: E402

pyghidra.start(verbose=False)


def main():
    sample = os.path.abspath(sys.argv[1] if len(sys.argv) > 1
                             else "bn_extract/plugins/windbg-installer.exe")
    proj_dir = tempfile.mkdtemp(prefix="gprobe_")
    project = pyghidra.open_project(proj_dir, "gp_" + uuid.uuid4().hex[:8], create=True)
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
        r = dec.decompileFunction(func, 120, ConsoleTaskMonitor())
        hf = r.getHighFunction() if r.decompileCompleted() else None
        dec.dispose()
        out["decompile_ok"] = hf is not None
        out["function"] = str(func.getName())

        # ---------- 1) LocalSymbolMap ----------
        if hf is not None:
            lsm = hf.getLocalSymbolMap()
            out["lsm_class"] = str(lsm.getClass().getName())
            out["lsm_methods"] = sorted({str(m.getName()) for m in lsm.getClass().getMethods()})
            for meth in ("getNumSymbols", "getSymbols", "getNumLocals", "getVariables"):
                out["lsm_has_" + meth] = hasattr(lsm, meth)
            try:
                syms = list(lsm.getSymbols() or [])
                out["lsm_symbol_count"] = len(syms)
                if syms:
                    s0 = syms[0]
                    out["sym_class"] = str(s0.getClass().getName())
                    out["sym_name"] = str(s0.getName())
                    out["sym_methods"] = sorted({str(m.getName())
                                                 for m in s0.getClass().getMethods()})
                    try:
                        out["sym_datatype"] = str(s0.getDataType())
                    except Exception as e:
                        out["sym_datatype_err"] = str(e)[:100]
                    try:
                        st = s0.getStorage()
                        out["sym_storage_class"] = str(st.getClass().getName())
                        out["sym_storage"] = str(st)
                        out["sym_storage_methods"] = sorted({str(m.getName())
                                                             for m in st.getClass().getMethods()})
                    except Exception as e:
                        out["sym_storage_err"] = str(e)[:100]
                    try:
                        hv = s0.getHighVariable()
                        out["sym_hv"] = "None" if hv is None else str(hv.getClass().getName())
                        if hv is not None:
                            out["hv_methods"] = sorted({str(m.getName())
                                                        for m in hv.getClass().getMethods()})
                            out["hv_name"] = str(hv.getName())
                            out["hv_instances"] = len(list(hv.getInstances() or []))
                            out["hv_dt"] = str(hv.getDataType())
                    except Exception as e:
                        out["sym_hv_err"] = str(e)[:100]
            except Exception as e:
                out["lsm_getSymbols_err"] = "%s: %s" % (type(e).__name__, e)

        # ---------- 2) PcodeOp / Varnode ----------
        if hf is not None:
            try:
                ops = list(hf.getPcodeOps() or [])
                out["pcode_op_count"] = len(ops)
                if ops:
                    op = ops[0]
                    out["op_class"] = str(op.getClass().getName())
                    out["op_methods"] = sorted({str(m.getName())
                                                for m in op.getClass().getMethods()})
                    out["op_mnemonic"] = str(op.getMnemonic())
                    out["op_seqnum"] = str(op.getSeqnum())
                    out["op_numinputs"] = int(op.getNumInputs())
                    ins = list(op.getInputs() or [])
                    out["op_inputs"] = len(ins)
                    if ins:
                        vn = ins[0]
                        out["vn_class"] = str(vn.getClass().getName())
                        out["vn_methods"] = sorted({str(m.getName())
                                                    for m in vn.getClass().getMethods()})
                        out["vn_size"] = int(vn.getSize())
                        out["vn_isConstant"] = bool(vn.isConstant())
                        out["vn_isRegister"] = bool(vn.isRegister())
                        out["vn_isAddress"] = bool(vn.isAddress())
                        out["vn_isUnique"] = bool(vn.isUnique())
                        try:
                            out["vn_address"] = str(vn.getAddress())
                            out["vn_offset"] = int(vn.getOffset())
                        except Exception as e:
                            out["vn_addr_err"] = str(e)[:100]
                        try:
                            out["vn_high"] = str(vn.getHigh())
                        except Exception as e:
                            out["vn_high_err"] = str(e)[:100]
                    try:
                        o = op.getOutput()
                        out["op_output"] = "None" if o is None else str(o.getClass().getName())
                    except Exception as e:
                        out["op_output_err"] = str(e)[:100]
                    try:
                        pb = op.getParent()
                        out["op_parent_class"] = "None" if pb is None else str(pb.getClass().getName())
                        out["op_parent"] = str(pb)
                    except Exception as e:
                        out["op_parent_err"] = str(e)[:100]
            except Exception as e:
                out["pcode_err"] = "%s: %s" % (type(e).__name__, e)

        # ---------- 3) BasicBlocks (HBlock) ----------
        if hf is not None:
            try:
                blocks = list(hf.getBasicBlocks() or [])
                out["hblock_count"] = len(blocks)
                if blocks:
                    b = blocks[0]
                    out["hb_class"] = str(b.getClass().getName())
                    out["hb_methods"] = sorted({str(m.getName())
                                                for m in b.getClass().getMethods()})
                    out["hb_index"] = int(b.getIndex())
                    out["hb_start"] = str(b.getStart())
                    out["hb_stop"] = str(b.getStop())
                    out["hb_out"] = len(list(b.getOut() or []))
                    out["hb_in"] = len(list(b.getIn() or []))
            except Exception as e:
                out["hblock_err"] = "%s: %s" % (type(e).__name__, e)

        # ---------- 4) DataTypeManager 结构体 ----------
        try:
            dtm = program.getDataTypeManager()
            out["dtm_datatype_count"] = int(dtm.getDataTypeCount(True))
            composites = [dt for dt in dtm.getAllComposites() if dt is not None]
            out["dtm_composite_count"] = len(composites)
            structs = [dt for dt in dtm.getAllStructures() if dt is not None]
            out["dtm_struct_count"] = len(structs)
            if composites:
                c = composites[0]
                out["comp_class"] = str(c.getClass().getName())
                out["comp_name"] = str(c.getName())
                out["comp_len"] = int(c.getLength())
                out["comp_methods"] = sorted({str(m.getName())
                                              for m in c.getClass().getMethods()})
                try:
                    comps = list(c.getComponents() or [])
                    out["comp_component_count"] = len(comps)
                    if comps:
                        x = comps[0]
                        out["comp0_class"] = str(x.getClass().getName())
                        out["comp0_methods"] = sorted({str(m.getName())
                                                       for m in x.getClass().getMethods()})
                        out["comp0_name"] = str(x.getFieldName())
                        out["comp0_offset"] = int(x.getOffset())
                        out["comp0_dt"] = str(x.getDataType())
                        out["comp0_len"] = int(x.getLength())
                except Exception as e:
                    out["comp_components_err"] = str(e)[:100]
        except Exception as e:
            out["dtm_err"] = "%s: %s" % (type(e).__name__, e)

        # ---------- 5) Instruction 单条 ----------
        try:
            listing = program.getListing()
            ea = func.getEntryPoint()
            ins = listing.getInstructionAt(ea)
            if ins is None:
                ins = listing.getInstructionContaining(ea)
            out["insn"] = "None" if ins is None else str(ins)
            if ins is not None:
                out["insn_class"] = str(ins.getClass().getName())
                out["insn_methods"] = sorted({str(m.getName())
                                              for m in ins.getClass().getMethods()})
                out["insn_mnemonic"] = str(ins.getMnemonicString())
                out["insn_num_operands"] = int(ins.getNumOperands())
                for i in range(min(3, int(ins.getNumOperands()))):
                    try:
                        to = ins.getOpObjects(i)
                        out["insn_op%d_objects" % i] = len(list(to or []))
                        if to:
                            o0 = to[0]
                            out["insn_op%d_obj0_class" % i] = str(o0.getClass().getName())
                            out["insn_op%d_obj0" % i] = str(o0)
                    except Exception as e:
                        out["insn_op%d_err" % i] = str(e)[:80]
                try:
                    out["insn_rep"] = str(ins.getRepresentationString())
                except Exception as e:
                    out["insn_rep_err"] = str(e)[:80]
        except Exception as e:
            out["insn_err"] = "%s: %s" % (type(e).__name__, e)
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

    dest = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghidra_probe2.json")
    with open(dest, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, indent=1)
    # 只回显关键结论，方法名长列表另存
    short = {k: v for k, v in out.items() if not k.endswith("_methods")}
    print(json.dumps(short, ensure_ascii=False, indent=1)[:4000])
    print("\nwrote", dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
