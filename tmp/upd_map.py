import io, re

P = "ops/gui-gap-audit.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
lines = raw.split("\r\n") if crlf else raw.split("\n")

# 已实测通过的 BN 新 verb 覆盖关系（依据 bn-batch 的 29 verb 与
# tmp/test_bn_all19.py 的 19 项证据测试）
BN_COVERED = {
    "bn_function_complexity":        "complexity",
    "bn_function_stack_layout":      "stack-layout",
    "bn_function_prototype_set":     "prototype",
    "bn_data_variable_define":       "data-edit",
    "bn_data_variable_undefine":     "data-edit",
    "bn_symbol_rename":              "symbol",
    "bn_symbol_define":              "symbol",
    "bn_symbol_undefine":            "symbol",
    "bn_type_define":                "type-edit",
    "bn_type_delete":                "type-edit",
    "bn_type_rename":                "type-edit",
    "bn_type_struct_create":         "type-edit",
    "bn_type_struct_modify":         "type-edit",
    "bn_type_union_create":          "type-edit",
    "bn_type_union_modify":          "type-edit",
    "bn_type_enum_create":           "type-edit",
    "bn_type_enum_modify":           "type-edit",
    "bn_calling_convention_list":    "calling-conv",
    "bn_calling_convention_set":     "calling-conv",
    "bn_relocation_list":            "relocs",
    "bn_segment_list":               "segments",
    "bn_section_list":               "sections",
    "bn_section_create":             "section",
    "bn_section_delete":             "section",
    "bn_section_modify":             "section",
    "bn_memory_read":                "mem-read",
    "bn_comment_get":                "comment",
    "bn_comment_set":                "comment",
    "bn_comment_delete":             "comment",
    "bn_open_item_save":             "project",
    "bn_project_file_list":          "project",
    "bn_project_file_open":          "project",
    "bn_variable_rename":            "variable",
    "bn_variable_set_type":          "variable",
}

# JEB：实测通过的 verb（23 verb，move-to-package envelope 13 断言全过）
JEB_COVERED = {
    "list_comments":            "comments",
    "set_comments":             "set-comment",
    "list_cross_references":    "xrefs",
    "get_disassembly_snippet":  "disasm",
    "rename_code_items":        "rename",
    "create_dex_package":       "create-package",
    "move_dex_item_to_package": "move-to-package",
    "get_type_information":     "method-info",
}

changed = []


def patch(section_marker, table):
    """只在指定 section（jeb/bn）的行范围内替换 gap -> covered。"""
    # 找 section 起始行
    start = None
    for i, ln in enumerate(lines):
        if '"%s": {' % section_marker in ln and ln.strip() in (
                '"%s": {' % section_marker,):
            start = i
            break
    if start is None:
        raise SystemExit("section %s not found" % section_marker)
    # section 结束：下一个同级 '    },'
    end = len(lines)
    for i in range(start + 1, len(lines)):
        if lines[i].rstrip() == "    },":
            end = i
            break
    for i in range(start, end):
        ln = lines[i]
        m = re.match(r'^(\s*)"([A-Za-z0-9_]+)":(\s+)\("gap", ""\),(.*)$', ln)
        if not m:
            continue
        key = m.group(2)
        if key in table:
            verb = table[key]
            lines[i] = '%s"%s":%s("covered", "%s"),%s' % (
                m.group(1), key, m.group(3), verb, m.group(4))
            changed.append("%s -> %s" % (key, verb))


patch("bn", BN_COVERED)
patch("jeb", JEB_COVERED)

out = ("\r\n" if crlf else "\n").join(lines)
io.open(P, "w", encoding="utf-8", newline="").write(out)
print("crlf=%s changed=%d" % (crlf, len(changed)))
for c in changed:
    print("  " + c)
