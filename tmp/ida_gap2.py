# -*- coding: utf-8 -*-
"""用 ida_domain 的真实方法表 vs 现有 16 动词, 输出精确缺口。"""
import json, io

API = json.load(io.open(r"tmp\ida_fn_api.json", encoding="utf-8"))
# 现有 16 动词已覆盖
HAVE = set("""batch ctree dbs decompile entries funcs imports lvars microcode
patch save script segments strings types xrefs""".split())
# 每个 ida_domain 方法 → 归到哪个 verb（有归属即已覆盖）
COVER = {
 "get_all": "funcs", "get_at": "funcs", "get_between": "funcs",
 "get_by_name": "funcs", "get_function_by_name": "funcs", "get_name": "funcs",
 "get_next": "funcs", "get_pseudocode": "decompile",
 "get_callees": "funcs", "get_callers": "funcs",
 "get_disassembly": "funcs", "get_instructions": "funcs",
 "get_local_variables": "lvars", "get_local_variable_by_name": "lvars",
 "get_local_variable_references": "lvars",
 "get_microcode": "microcode",
 "get_flowchart": "ctree",
 "get_comment": "funcs", "set_comment": "funcs",
 "set_name": "funcs",
 "apply_declaration": "types",
 "get_signature": "types",
 "get_tails": "funcs", "get_tail_info": "funcs", "get_chunks": "funcs",
 "get_data_items": "funcs",
 "get_stack_points": "funcs",
 "get_flags": "funcs",
}
NEW = [m for m in API.get("Functions_methods", []) if m not in COVER]
print("Functions 方法总数:", len(API.get("Functions_methods", [])))
print("已覆盖:", len(COVER))
print("缺口 (%d):" % len(NEW))
for m in NEW:
    print("  ", m)
