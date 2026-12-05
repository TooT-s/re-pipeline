# -*- coding: utf-8 -*-
import json, sys
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn

bv = bn.load(r"C:\Windows\System32\notepad.exe", update_analysis=False)
out = {}

# 找个有内容的函数: memset 有栈变量, 适合测 def-use
func = None
for f in bv.functions:
    if "memset" in f.name.lower() and f.mlil is not None:
        func = f
        break
if func is None:
    func = next(iter(bv.functions))
out["func"] = func.name
out["func_addr"] = hex(func.start)

mlil = func.mlil
# 1) def-use
try:
    vars_ = list(mlil.vars)
    out["vars_n"] = len(vars_)
    if vars_:
        v = vars_[0]
        out["var0"] = str(v)
        out["defs"] = [hex(d.address) for d in mlil.get_var_definitions(v)][:5]
        out["uses"] = [hex(u.address) for u in mlil.get_var_uses(v)][:5]
except Exception as ex:
    out["defuse_err"] = str(ex)[:200]

# 2) SSA def-use
try:
    ssa = mlil.ssa_form
    if ssa is not None:
        sv = list(ssa.vars)[0]
        out["ssa_def"] = [hex(d.address) for d in ssa.get_ssa_var_definition(sv)] if False else "check"
        d = ssa.get_ssa_var_definition(sv)
        out["ssa_def_addr"] = hex(d.address) if d else None
        out["ssa_uses"] = [hex(u.address) for u in ssa.get_ssa_var_uses(sv)][:5]
except Exception as ex:
    out["ssa_err"] = str(ex)[:200]

# 3) 常量传播
try:
    bb = list(func.basic_blocks)[0]
    ins = list(bb)[0] if bb else None
    if ins is not None:
        out["ins0"] = str(ins)
        out["regs"] = [str(r) for r in ins.regs_read][:3]
        if ins.regs_read:
            r = ins.regs_read[0]
            out["regval"] = str(func.get_reg_value_at(ins.address, r))
except Exception as ex:
    out["reg_err"] = str(ex)[:300]

# 4) CFG
try:
    g = func.create_graph(bn.function.FunctionGraphType.MediumLevelILFunctionGraph, False)
    out["graph_nodes"] = len(list(g.nodes)) if g else 0
except Exception as ex:
    out["graph_err"] = str(ex)[:200]

# 5) bv 级 caller/callee
try:
    out["bv_callers"] = len(list(bv.get_callers(func.start)))
    out["bv_callees"] = len(list(bv.get_callees(func.start)))
except Exception as ex:
    out["bv_cc_err"] = str(ex)[:200]

# 6) refs from
try:
    refs = list(bv.get_code_refs_from(func.start))
    out["code_refs_from"] = len(refs)
except Exception as ex:
    out["crf_err"] = str(ex)[:200]
try:
    drefs = list(bv.get_data_refs_from(func.start))
    out["data_refs_from"] = len(drefs)
except Exception as ex:
    out["drf_err"] = str(ex)[:200]

# 7) tags
try:
    tags = list(bv.get_tags())
    out["tags_n"] = len(tags)
    out["tag_types"] = sorted(set(str(t.type) for t in tags))[:5]
except Exception as ex:
    out["tags_err"] = str(ex)[:200]
try:
    out["tags_at"] = len(list(bv.get_tags_at(func.start)))
except Exception as ex:
    out["taga_err"] = str(ex)[:120]

# 8) metadata
try:
    md = bv.query_metadata("__test_probe")
    out["md_query"] = str(md)
    bv.store_metadata("__test_probe", "hello")
    out["md_store"] = str(bv.query_metadata("__test_probe"))
    bv.remove_metadata("__test_probe")
except Exception as ex:
    out["md_err"] = str(ex)[:200]

# 9) parse_expression
try:
    out["parse_expr"] = hex(bv.parse_expression("notepad+0x10"))
except Exception as ex:
    out["expr_err"] = str(ex)[:200]

# 10) functions_containing
try:
    fs = list(bv.get_functions_containing(func.start, func.start + 16))
    out["funcs_containing"] = [f.name for f in fs][:3]
except Exception as ex:
    out["fc_err"] = str(ex)[:200]

# 11) get_disassembly
try:
    txt, ln = bv.get_disassembly(func.start)
    out["disasm"] = txt
    out["disasm_len"] = ln
except Exception as ex:
    out["dis_err"] = str(ex)[:200]

# 12) get_constant_data
try:
    cd = func.get_constant_data()
    out["const_data_n"] = len(list(cd.get_constant_data()))
except Exception as ex:
    out["cd_err"] = str(ex)[:200]

# 13) symbol 详情
try:
    s = bv.get_symbol_at(func.start)
    out["sym"] = {"name": s.name, "full": s.full_name, "ns": str(s.namespace),
                  "type": str(s.type), "ord": s.ordinal,
                  "auto": s.auto, "user": s.user} if s else None
except Exception as ex:
    out["sym_err"] = str(ex)[:200]

print(json.dumps(out, indent=1, ensure_ascii=False))
