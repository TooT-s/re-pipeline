# -*- coding: utf-8 -*-
"""把 BN 的 API 面按"已封装 / 未封装"分类，只打高价值缺口。"""
import io, json

d = json.loads(io.open(r"tmp\bn_survey.json", encoding="utf-8").read())

# 已覆盖的能力 -> 对应真实 API 名（我手动映射）
COVERED = {
    # verb: 它实际调用到的 API
    "info": ["filename", "arch", "platform", "entry_point", "start", "end",
             "functions", "symbols", "sections", "segments", "view_type"],
    "funcs": ["functions", "start", "name", "symbol"],
    "decompile": ["hlil", "mlil", "llil"],
    "strings": ["get_strings", "get_string_at", "strings"],
    "data": ["data_vars", "get_data_var_at", "defined_data"],
    "types": ["types", "get_type_by_name", "type_names"],
    "ssa": ["ssa_form", "mlil"],
    "mlil": ["mlil", "instructions"],
    "report": [],
    "script": [],
    "xrefs": ["get_code_refs", "get_data_refs"],
    "callers": ["callers"],
    "callees": ["callees"],
    "comment": ["get_comment_at", "set_comment_at", "address_comments",
                "function_comments"],
    "symbol": ["get_symbol_at", "get_symbols", "define_user_symbol",
               "undefine_user_symbol", "symbols", "get_symbol_by_raw_name"],
    "type-edit": ["define_user_type", "undefine_user_type", "get_type_by_name",
                  "parse_type_string", "types"],
    "variable": ["mlil", "parameter_vars", "vars", "create_user_var",
                 "is_var_user_defined"],
    "section": ["sections", "segments", "add_section", "remove_section",
                "add_segment", "remove_segment", "section_by_name",
                "segment_by_name"],
    "data-edit": ["define_user_data_var", "undefine_user_data_var",
                  "get_data_var_at"],
    "relocs": ["relocation_ranges", "relocations"],
    "segments": ["segments"],
    "sections": ["sections"],
    "mem-read": ["read"],
    "stack-layout": ["stack_layout", "vars", "parameter_vars",
                     "stack_adjustment"],
    "complexity": ["mlil", "basic_blocks"],
    "calling-conv": ["calling_conventions", "calling_convention"],
    "prototype": ["type", "parameter_vars", "return_type"],
    "project": [],
}

# 高价值未覆盖候选（人工标注，来自 BN 文档 + 审计常需）
HIGH_VALUE = {
    "BinaryView": [
        "get_code_refs_mult_hand", "get_data_refs_from", "get_code_refs_from",
        "get_callers", "get_callees", "get_basic_blocks_at",
        "get_functions_containing", "get_functions_at",
        "get_next_function", "get_previous_function", "get_next_data",
        "get_previous_data", "get_next_basic_block",
        "get_linear_disassembly", "get_linear_instructions",
        "parse_expression", "eval_expression",
        "get_type_refs", "get_type_refs_from",
        "add_analysis_option", "remove_analysis_option",
        "analysis_progress", "analysis_info", "analysis_skipped_function_ranges",
        "save_auto_snapshot", "snapshot_data",
        "get_basic_block_at", "get_recent_basic_blocks",
        "get_instruction_length", "get_instruction_at",
        "find_next_data", "find_next_data_after",
        "get_data_var_containing", "get_data_vars_in",
        "get_strings_length", "get_next_string", "get_previous_string",
        "get_source", "set_source",
        "create_tag", "add_tag", "remove_tag", "get_tags_at", "get_tags",
        "get_auto_tags", "get_user_tags",
        "query_metadata", "store_metadata", "remove_metadata",
        "read_buffer", "performance_metrics",
        "export_object", "export_object_to_file",
        "get_function_for_source_filename",
        "get_functions_by_source_filename",
        "function_at", "offset_to_address", "address_to_offset",
        "get_disassembly", "get_disassembly_text",
        "get_hlil_at", "get_mlil_at", "get_llil_at",
    ],
    "Function": [
        "to_json", "from_json", "mark_caller_updates_required",
        "mark_address_range_as_implemented",
        "create_auto_inline", "is_inline_during_analysis",
        "set_auto_inline", "set_auto_inline_info",
        "get_inline_during_analysis", "inline_during_analysis",
        "is_auto_inlined", "is_inlined",
        "get_type_tokens", "type_tokens",
        "apply_auto_discovered_type",
        "get_call_sites", "get_call_reg_stack_adjustment",
        "get_reg_value_at", "get_reg_value_after",
        "get_stack_contents_at", "get_stack_contents_after",
        "get_constant_data", "get_lifted_il_if_available",
        "get_low_level_il_at", "get_medium_level_il_at",
        "get_high_level_il_at", "get_llil_at", "get_mlil_at",
        "get_low_level_il_ex", "get_medium_level_il_ex",
        "create_graph", "update_graph", "graph_type", "hlil_if_available",
        "mlil_if_available", "llil_if_available",
        "create_user_var", "delete_user_var", "create_auto_var",
        "set_user_type", "set_auto_type",
        "set_user_comment", "set_auto_comment",
        "set_user_return_type", "set_user_calling_convention",
        "set_user_platform", "set_user_analysis_skipped",
        "set_user_stack_adjustment",
        "get_stack_var_at", "get_parameter_at",
        "propagate_reg_values",
    ],
    "MediumLevelILFunction": [
        "get_var_definitions", "get_var_uses", "get_ssa_var_definitions",
        "get_ssa_var_uses", "get_var_uses_from", "get_var_definitions_from",
        "get_ssa_var_definition", "get_ssa_var_uses_for_var",
        "get_reg_value", "get_stack_value", "get_expr_value",
        "get_expr_possible_values", "get_vars_in_expr",
        "set_expr_types", "get_dest", "get_instruction_expr",
        "get_instructions_in_range", "get_instruction_index",
        "get_basic_block_with_start", "get_expr", "get_current_instructions",
        "explicit_ssa_form", "ssa_form", "non_ssa_form",
        "create_user_var", "vars",
    ],
    "Database": [
        "read", "write", "snapshot_data", "snapshot_exists",
        "get_snapshot_data", "snapshot_undo", "save_auto_snapshot",
        "remove_snapshot", "close", "flush", "size", "original_filename",
        "get_snapshot_data_by_id", "snapshot_ids", "regions",
    ],
    "Symbol": ["type", "namespace", "address", "name", "short_name", "ordinal",
               "full_name", "auto", "user", "define", "delete"],
}

seen = set()
for be, names in COVERED.items():
    seen.update(n.lower() for n in names)

out = {}
for cls, cands in HIGH_VALUE.items():
    avail = set(m.lower() for m in d.get(cls, {}).get("methods", []))
    props = set(m.lower() for m in d.get(cls, {}).get("props", []))
    allv = avail | props
    missing = [c for c in cands if c.lower() in allv and c.lower() not in seen]
    not_avail = [c for c in cands if c.lower() not in allv]
    out[cls] = {"uncov": missing, "absent": not_avail}

for cls, r in out.items():
    print("=" * 20, cls)
    print("  UNCOVERED(%d):" % len(r["uncov"]))
    for i in range(0, len(r["uncov"]), 6):
        print("   ", ", ".join(r["uncov"][i:i + 6]))
    print("  ABSENT(%d): %s" % (len(r["absent"]), ", ".join(r["absent"][:20])))
