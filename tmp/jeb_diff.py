# -*- coding: utf-8 -*-
"""把我的 cli-jeb 30 动词, 与 JEB 官方 MCP 的 33 个工具做双向差集。

这是"暴露 bug / 找未暴露功能"的核心表: 官方有我没有 = 缺能力;
我有官方没有 = 我的扩展。两边都要如实报。
"""
import io
import os
import re
import sys

PROJ = r"C:\Users\20484\Documents\Default Project"
JEB_BATCH = os.path.join(PROJ, "ops", "jeb-batch.py")

# 从 tmp/jeb_mcp_tools.py 的 javap 输出里抠出的官方 33 个 TOOL_*
OFFICIAL = [
    "open_project", "add_artifact", "save_project", "close_project",
    "get_client_information", "get_project_information", "list_units",
    "get_apk_text_artifact", "list_apk_resources", "find_dynamic_library",
    "list_code_strings", "list_code_items", "get_type_information",
    "decompile_code_item", "rename_code_items", "bulk_auto_rename_dex_items",
    "create_dex_package", "move_dex_item_to_package",
    "rename_pseudo_code_variables", "add_bytecode_to_dex_unit",
    "get_disassembly_snippet", "list_cross_references",
    "get_unit_description", "get_unit_input_data", "list_comments",
    "set_comments", "list_decompiler_events", "get_ui_fragment_information",
    "check_operation", "cancel_operation", "run_apk_unpacker",
    "run_apk_analysis", "run_script",
]


def official_to_verb_map():
    """官方工具名 -> 我这边最接近的动词(语义等价或包含关系)。"""
    return {
        "open_project": "input",
        "add_artifact": "add-dex",
        "save_project": "save",
        "close_project": None,
        "get_client_information": None,
        "get_project_information": "info",
        "list_units": "units",
        "get_apk_text_artifact": "manifest",
        "list_apk_resources": "apk",
        "find_dynamic_library": None,
        "list_code_strings": "strings",
        "list_code_items": "classes",
        "get_type_information": "types",
        "decompile_code_item": "decompile",
        "rename_code_items": "rename",
        "bulk_auto_rename_dex_items": "bulk-auto-rename",
        "create_dex_package": "create-package",
        "move_dex_item_to_package": "move-to-package",
        "rename_pseudo_code_variables": "rename-pseudo-vars",
        "add_bytecode_to_dex_unit": "add-dex",
        "get_disassembly_snippet": "disasm",
        "list_cross_references": "xrefs",
        "get_unit_description": "info",
        "get_unit_input_data": "input",
        "list_comments": "comments",
        "set_comments": "set-comment",
        "list_decompiler_events": "decompiler-events",
        "get_ui_fragment_information": None,
        "check_operation": None,
        "cancel_operation": None,
        "run_apk_unpacker": "unpack",
        "run_apk_analysis": "analysis",
        "run_script": "script",
    }


def my_verbs():
    src = io.open(JEB_BATCH, encoding="utf-8", errors="replace").read()
    # VERBS 是**多行**元组, 用非贪婪 `\((.*?)\)` 会在第一个 ")" 就截断 ——
    # 第一版因此只读出 9 个动词, 凭空造出 24 个"缺口"。改成匹配到行尾的 ")"。
    m = re.search(r"^VERBS\s*=\s*\((.*?)\)\s*$", src, re.S | re.M)
    if not m:
        m = re.search(r"VERBS\s*=\s*\((.*?)\)\s*\n", src, re.S)
    if not m:
        return []
    return re.findall(r'"([a-z][a-z0-9-]*)"', m.group(1))


def main():
    mine = my_verbs()
    print("my cli-jeb verbs (%d):" % len(mine))
    print("  " + ", ".join(mine))

    mapped = official_to_verb_map()
    print("\nofficial MCP tools: %d" % len(OFFICIAL))

    missing, covered, extra = [], [], []
    used = set()
    for t in OFFICIAL:
        v = mapped.get(t)
        if v and v in mine:
            covered.append((t, v))
            used.add(v)
        else:
            missing.append((t, v))

    for v in mine:
        if v not in used:
            extra.append(v)

    print("\n== 官方有、我缺 (真缺口) %d ==" % len(missing))
    for t, guess in missing:
        print("   %-32s 最接近的动词: %s" % (t, guess or "无"))

    print("\n== 两边都有 %d ==" % len(covered))
    for t, v in covered:
        print("   %-32s -> %s" % (t, v))

    print("\n== 我独有 %d ==" % len(extra))
    print("   " + ", ".join(extra))
    return 0


if __name__ == "__main__":
    sys.exit(main())
