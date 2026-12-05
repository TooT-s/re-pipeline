# -*- coding: utf-8 -*-
import sys, inspect
BP = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
if BP not in sys.path:
    sys.path.insert(0, BP)
import binaryninja as bn

for cls, names in [
    (bn.BinaryView, ["get_disassembly", "get_tags", "get_tags_at", "add_tag",
                     "query_metadata", "store_metadata", "remove_metadata",
                     "parse_expression", "get_functions_containing",
                     "get_code_refs_from", "get_data_refs_from",
                     "get_callers", "get_callees", "get_basic_blocks_at",
                     "get_linear_disassembly", "analysis_info",
                     "analysis_progress"]),
    (bn.Function, ["get_reg_value_at", "get_stack_contents_at",
                   "create_graph", "get_constant_data", "get_parameter_at",
                   "set_user_type", "create_auto_var", "delete_user_var"]),
    (bn.MediumLevelILFunction, ["get_var_definitions", "get_var_uses",
                                "get_ssa_var_definition", "get_ssa_var_uses",
                                "get_expr", "non_ssa_form"]),
]:
    for n in names:
        try:
            o = getattr(cls, n)
            sig = ""
            try:
                sig = str(inspect.signature(o))
            except Exception:
                d = getattr(o, "__doc__", "") or ""
                sig = d.strip().split("\n")[0][:160]
            print("%-28s %-26s %s" % (cls.__name__, n, sig))
        except Exception as e:
            print("%-28s %-26s ABSENT %s" % (cls.__name__, n, str(e)[:60]))
