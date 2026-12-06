#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gui-gap-audit.py —— 逐工具判定「不开 GUI 能不能做这一件事」。

为什么要重写
------------
第一版（2026-12-03）按「每家一条结论」写：JEB 说无缺口、IDA 说等价、
BN 说等价、jadx 说等价。**四条全错**，错法还一样：把「引擎 API 理论上够用」
当成「CLI 里已经实现了」。用户指出 jeb/ida/bn 确实有 GUI-only 能力后，
逐字节码核对，实测差集是：

    JEB    官方 MCP      32 工具   vs  cli-jeb   9 verbs
    IDA    官方 MCP       6 工具   vs  cli-ida  14 verbs   → 官方侧全是元操作
    BN     原生 MCP      75 工具   vs  cli-bn   14 verbs
    jadx   官方 MCP      32 工具   vs  cli-jadx 13 verbs

本脚本的分工
------------
`cli_backends.CLI_BACKENDS` 是**唯一权威**的「已实现」清单 —— 不在这里手写
一份副本，否则代码改了表没改，表就变成谎话。工具名与 verb 名的对应关系
是人工判断（`MAP`），每行必须给一个 verb 或一个显式理由，缺一不可。

判据三态
--------
    covered     有 verb 覆盖，或能由一个 verb + 参数做到（写出 verb 名）
    ui_state    读的是 GUI 自身状态（选中区/当前视图/CDP 调试会话），
                无头场景下没有对应概念 —— 不是能力缺陷
    gap         真缺口：本栈现在做不到

用法
----
    python ops/gui-gap-audit.py                 # 表格
    python ops/gui-gap-audit.py --json          # 机读
    python ops/gui-gap-audit.py --only jeb      # 只看一家
    python ops/gui-gap-audit.py --gaps-only     # 只列缺口

退出码：0 = 无真缺口；1 = 存在 gap；2 = 用法错

设计约束
--------
* **只读**：不启动 GUI、不改 settings.json、不动官方 MCP。
* 表里的「已实现」由 `cli_backends` 现场核对，verb 不存在会报 STALE 而不是
  继续宣称覆盖 —— 这是本脚本唯一能防止自身腐烂的机制。
* 不猜：拿不到官方工具表就标 UNKNOWN，不填假值。
"""

try:
    from _utf8 import pin_utf8 as _pin_utf8
except ImportError:  # 以模块方式导入时 ops/ 不在 sys.path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from _utf8 import pin_utf8 as _pin_utf8
_pin_utf8()

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cli_backends  # noqa: E402

# ── 官方工具表的来源（实测落盘在哪，就写哪）──────────────────────────────
# 条件注册的工具：源码里存在，但只在特定客户端下 add 进 tools/list。
# 官方 headless 的 tools/list 里没有它们 —— 这不是"表过期"，是注册条件。
# 依据 com/pnfsoftware/jeb/client/mcp/JebMcpServer.java:278-280。
CONDITIONAL_TOOLS = {
    "jeb": {
        "get_ui_fragment_information":
            "if (DUMP_TOOLSPECS || clientctx instanceof IGraphicalClientContext) "
            "才注册；headless 无 GUI 上下文",
    },
}


SOURCES = {
    "jeb": {
        "file": "jeb-tools/tools_full.json",
        "how": "真 MCP tools/list 应答（headless jebmcp.cmd）",
        "note": ("实测 32 个。open_project 在其中且描述为 "
                 "「Open or create a new project」—— 早先记录的"
                 "「headless 27 / GUI 33、open_project 仅图形客户端」"
                 "与该文件矛盾，以文件为准。"),
    },
    "ida": {
        "file": "jeb-tools/ida_tools_full.json",
        "how": "真 MCP tools/list 应答（ida-mcp.exe :8737）",
        "note": "6 个工具全为元操作，代码面全在 execute_python 里。",
    },
    "bn": {
        "file": "mcp_tools.json",
        "how": "真 MCP tools/list 应答（BN 原生 MCP）",
        "note": "75 个 bn_* 工具。",
    },
    "jadx": {
        "file": ("C:/Users/20484/tools/jadx-mcp-server/jadx-mcp-server/"
                 "jadx_mcp_server.py"),
        "how": "@mcp.tool 装饰器计数（源码）",
        "note": "32 个；服务未运行，取自源码而非运行时。",
    },
}

# ── 工具名 → verb 的映射 ──────────────────────────────────────────────────
MAP = {
    "jeb": {
        "open_project":            ("covered", "info"),
        "close_project":           ("covered", "info"),
        "get_project_information": ("covered", "info"),
        "get_client_information":  ("ui_state", "报告 GUI 客户端实例；headless 下 client_context 为 none"),
        "get_ui_fragment_information": ("ui_state", "读 GUI 反编译视图的选中片段；无 UI 无此概念"),
        "run_script":              ("covered", "script"),
        "add_artifact":            ("covered", "save"),
        "save_project":            ("covered", "save"),
        "list_units":              ("covered", "units"),
        "get_unit_description":    ("covered", "units"),
        "get_unit_input_data":     ("covered", "input"),
        "list_apk_resources":      ("covered", "apk"),
        "get_apk_text_artifact":   ("covered", "apk"),
        "find_dynamic_library":    ("covered", "apk"),
        "list_comments":           ("covered", "comments"),
        "set_comments":            ("covered", "set-comment"),
        "list_code_items":         ("covered", "classes"),
        "get_type_information":    ("covered", "method-info"),
        "list_cross_references":   ("covered", "xrefs"),
        "list_code_strings":       ("covered", "strings"),
        "decompile_code_item":     ("covered", "decompile"),
        "get_disassembly_snippet": ("covered", "disasm"),
        "list_decompiler_events":  ("covered", "decompiler-events"),
        "rename_code_items":       ("covered", "rename"),
        "rename_pseudo_code_variables": ("covered", "rename-pseudo-vars"),
        "add_bytecode_to_dex_unit":     ("covered", "add-dex"),
        "bulk_auto_rename_dex_items":   ("covered", "bulk-auto-rename"),
        "create_dex_package":           ("covered", "create-package"),
        "move_dex_item_to_package":     ("covered", "move-to-package"),
        "check_operation":              ("ui_state", "查询 GUI 里异步操作的进度；CLI 是同步返回"),
        "cancel_operation":             ("ui_state", "取消 GUI 里的异步操作；CLI 无长任务句柄"),
        "run_apk_unpacker":        ("covered", "unpack"),
        "run_apk_analysis":        ("covered", "analysis"),
    },
    "ida": {
        "open_database":     ("covered", "funcs"),
        "save_database":     ("covered", "save"),
        "close_database":    ("covered", "funcs"),
        "list_databases":    ("covered", "dbs"),
        "reference":         ("ui_state", "返回 IDA API 文档片段；开发辅助，不产生分析结果"),
        "execute_python":    ("covered", "script"),
    },
    "bn": {
        "bn_analysis_abort":              ("ui_state", "中止 GUI 里正在跑的分析；headless 是 load 即完成"),
        "bn_analysis_status":             ("covered", "info"),
        "bn_analysis_update":             ("ui_state", "增量分析触发；headless 无交互式工作台"),
        "bn_analysis_update_and_wait":    ("ui_state", "同上"),
        "bn_binary_view_get_active":      ("ui_state", "取 GUI 当前活动视图；headless 无活动视图概念"),
        "bn_binary_view_info":            ("covered", "info"),
        "bn_binary_view_list":            ("ui_state", "列 GUI 已打开的视图"),
        "bn_binary_view_set_active":      ("ui_state", "切换 GUI 活动视图"),
        "bn_binary_view_triage":          ("covered", "info"),
        "bn_open_item_list":              ("ui_state", "列 GUI 打开项"),
        "bn_open_item_open":              ("covered", "funcs"),
        "bn_open_item_save":              ("covered", "project"),
        "bn_open_item_close":             ("covered", "funcs"),
        "bn_project_file_list":           ("covered", "project"),
        "bn_project_file_open":           ("covered", "project"),
        "bn_function_list":               ("covered", "funcs"),
        "bn_function_info":               ("covered", "funcs"),
        "bn_function_decompile":          ("covered", "decompile"),
        "bn_function_disassembly":        ("covered", "decompile"),
        "bn_function_il":                 ("covered", "mlil"),
        "bn_function_basic_blocks":       ("covered", "mlil"),
        "bn_function_callees":            ("covered", "callees"),
        "bn_function_callers":            ("covered", "callers"),
        "bn_function_complexity":         ("covered", "complexity"),
        "bn_function_search":             ("covered", "funcs"),
        "bn_function_stack_layout":       ("covered", "stack-layout"),
        "bn_function_prototype_get":      ("covered", "types"),
        "bn_function_prototype_set":      ("covered", "prototype"),
        "bn_function_xrefs_from":         ("covered", "xrefs"),
        "bn_function_xrefs_to":           ("covered", "xrefs"),
        "bn_data_at":                     ("covered", "data"),
        "bn_data_variable_list":          ("covered", "data"),
        "bn_data_variable_define":        ("covered", "data-edit"),
        "bn_data_variable_undefine":      ("covered", "data-edit"),
        "bn_data_xrefs_from":             ("covered", "xrefs"),
        "bn_data_xrefs_to":               ("covered", "xrefs"),
        "bn_symbol_list":                 ("covered", "funcs"),
        "bn_symbol_list_at":              ("covered", "funcs"),
        "bn_symbol_rename":               ("covered", "symbol"),
        "bn_symbol_define":               ("covered", "symbol"),
        "bn_symbol_undefine":             ("covered", "symbol"),
        "bn_type_list":                   ("covered", "types"),
        "bn_type_info":                   ("covered", "types"),
        "bn_type_parse":                  ("covered", "types"),
        "bn_type_search":                 ("covered", "types"),
        "bn_type_define":                 ("covered", "type-edit"),
        "bn_type_delete":                 ("covered", "type-edit"),
        "bn_type_rename":                 ("covered", "type-edit"),
        "bn_type_struct_create":          ("covered", "type-edit"),
        "bn_type_struct_modify":          ("covered", "type-edit"),
        "bn_type_union_create":           ("covered", "type-edit"),
        "bn_type_union_modify":           ("covered", "type-edit"),
        "bn_type_enum_create":            ("covered", "type-edit"),
        "bn_type_enum_modify":            ("covered", "type-edit"),
        "bn_type_xrefs_from":             ("covered", "xrefs"),
        "bn_type_xrefs_to":               ("covered", "xrefs"),
        "bn_calling_convention_list":     ("covered", "calling-conv"),
        "bn_calling_convention_set":      ("covered", "calling-conv"),
        "bn_entry_point_list":            ("covered", "funcs"),
        "bn_export_list":                 ("covered", "funcs"),
        "bn_import_list":                 ("covered", "funcs"),
        "bn_relocation_list":             ("covered", "relocs"),
        "bn_segment_list":                ("covered", "segments"),
        "bn_section_list":                ("covered", "sections"),
        "bn_section_create":              ("covered", "section"),
        "bn_section_delete":              ("covered", "section"),
        "bn_section_modify":              ("covered", "section"),
        "bn_string_list":                 ("covered", "strings"),
        "bn_memory_read":                 ("covered", "mem-read"),
        "bn_comment_get":                 ("covered", "comment"),
        "bn_comment_set":                 ("covered", "comment"),
        "bn_comment_delete":              ("covered", "comment"),
        "bn_variable_list":               ("covered", "ssa"),
        "bn_variable_rename":             ("covered", "variable"),
        "bn_variable_set_type":           ("covered", "variable"),
    },
    "jadx": {
        "get_all_classes":                ("covered", "semantics"),
        "get_package_tree":               ("covered", "packages"),
        "get_class_source":               ("covered", "single"),
        "get_smali_of_class":             ("covered", "smali"),
        "get_methods_of_class":           ("covered", "members"),
        "get_fields_of_class":            ("covered", "members"),
        "get_method_by_name":             ("covered", "method"),
        "search_method_by_name":          ("covered", "search"),
        "search_classes_by_keyword":      ("covered", "search"),
        "get_android_manifest":           ("covered", "manifest"),
        "get_manifest_component":         ("covered", "components"),
        "get_strings":                    ("covered", "strings"),
        "get_all_resource_file_names":    ("covered", "resources"),
        "get_resource_file":              ("covered", "resource"),
        "get_main_application_classes_names": ("covered", "app-classes"),
        "get_main_application_classes_code":  ("covered", "app-code"),
        "get_main_activity_class":        ("covered", "main-activity"),
        "get_xrefs_to_class":             ("covered", "xrefs"),
        "get_xrefs_to_method":            ("covered", "xrefs"),
        "get_xrefs_to_field":             ("covered", "xrefs"),
        "get_cache_stats":                ("ui_state", "报告插件内存缓存命中率；无常驻进程则无缓存可言"),
        "clear_cache":                    ("ui_state", "清插件缓存；同上"),
        "fetch_current_class":            ("ui_state", "取 GUI 当前打开的类"),
        "get_selected_text":              ("ui_state", "取 GUI 选中文本"),
        "debug_get_stack_frames":         ("ui_state", "JDWP 调试会话状态；需要活着的被调进程"),
        "debug_get_threads":              ("ui_state", "同上"),
        "debug_get_variables":            ("ui_state", "同上"),
        "rename_class":                   ("covered", "rename-class"),
        "rename_method":                  ("covered", "rename-method"),
        "rename_field":                   ("covered", "rename-field"),
        "rename_package":                 ("covered", "rename-package"),
        "rename_variable":                ("covered", "rename-variable"),
    },
}


def load_tool_names(key):
    """读官方工具名。返回 (names, error)。

    接受两种落盘形态: MCP tools/list 应答(dict 带 result.tools)
    与 Python 源码(数 @mcp.tool)。认不出来就返回错误，不猜。
    """
    src = SOURCES[key]
    path = src["file"]
    if not os.path.isabs(path):
        path = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), path)
    if not os.path.exists(path):
        return None, "找不到 %s" % path
    try:
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except Exception as exc:
        return None, "读不了 %s: %s" % (path, exc)

    if path.endswith(".json"):
        try:
            data = json.loads(text)
        except ValueError as exc:
            return None, "%s 不是合法 JSON: %s" % (path, exc)
        tools = (data.get("result") or {}).get("tools")
        if not isinstance(tools, list):
            return None, "%s 里没有 result.tools" % path
        return [t.get("name") for t in tools if t.get("name")], None

    # 坑: FastMCP 的异步工具是 `async def`, 只认 `def ` 会漏掉 31/32,
    # 只剩 `main` —— 那样整个 jadx 组会被误判成「官方只有 1 个工具」。
    names, pending = [], False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("@mcp.tool"):
            pending = True
            continue
        if not pending:
            continue
        for kw in ("async def ", "def "):
            if stripped.startswith(kw):
                names.append(stripped[len(kw):].split("(")[0].strip())
                pending = False
                break
    if not names:
        return None, "%s 里没找到 @mcp.tool 装饰的函数" % path
    return names, None


def audit(only=None, gaps_only=False, json_out=False):
    implemented = {k: set(cli_backends.cli_tools(k))
                   for k in cli_backends.CLI_BACKENDS}

    groups, stale, unknown_sources = {}, [], []
    for key in ("jeb", "ida", "bn", "jadx"):
        if only and key != only:
            continue
        names, err = load_tool_names(key)
        if names is None:
            unknown_sources.append({"backend": key, "error": err})
            continue
        backend = "cli-" + key
        have = implemented.get(backend, set())
        table = MAP.get(key, {})

        rows = []
        for name in names:
            entry = table.get(name)
            if entry is None:
                rows.append({"tool": name, "state": "UNMAPPED",
                             "verb": "", "note": "判定表里没有这一项"})
                continue
            state, ref = entry
            if state == "covered":
                if ref in have:
                    rows.append({"tool": name, "state": "covered",
                                 "verb": ref, "note": ""})
                else:
                    rows.append({"tool": name, "state": "STALE",
                                 "verb": ref,
                                 "note": "表称由 %s 覆盖，但 %s 里没有该 verb"
                                         % (ref, backend)})
            else:
                rows.append({"tool": name, "state": state,
                             "verb": "", "note": ref})
        for name in table:
            if name in names:
                continue
            if name in CONDITIONAL_TOOLS.get(key, {}):
                # 条件注册：官方 headless 没有，但工具真实存在且是 GUI 专用
                rows.append({"tool": name, "state": "ui_state",
                             "verb": "", "note": CONDITIONAL_TOOLS[key][name]})
                continue
            stale.append({"backend": key, "tool": name})

        groups[key] = {"backend": backend,
                       "source": SOURCES[key],
                       "implemented_verbs": sorted(have),
                       "official_count": len(names),
                       "rows": rows}

    total_gap = sum(1 for g in groups.values() for r in g["rows"]
                    if r["state"] == "gap")
    payload = {"groups": groups, "gap_count": total_gap,
               "stale_table_entries": stale,
               "unavailable_sources": unknown_sources}

    if json_out:
        print(json.dumps(payload, ensure_ascii=False, indent=1))
        return 1 if total_gap else 0

    for key, g in groups.items():
        rows = g["rows"]
        cov = sum(1 for r in rows if r["state"] == "covered")
        ui = sum(1 for r in rows if r["state"] == "ui_state")
        gap = sum(1 for r in rows if r["state"] == "gap")
        unm = sum(1 for r in rows if r["state"] == "UNMAPPED")
        stl = sum(1 for r in rows if r["state"] == "STALE")
        print("\n=== %s  (%s)" % (key.upper(), g["backend"]))
        print("    官方 %d 工具 / CLI %d verbs → covered=%d ui_state=%d gap=%d%s%s"
              % (g["official_count"], len(g["implemented_verbs"]),
                 cov, ui, gap,
                 "  UNMAPPED=%d" % unm if unm else "",
                 "  STALE=%d" % stl if stl else ""))
        print("    来源 %s（%s）" % (g["source"]["file"], g["source"]["how"]))
        show = [r for r in rows if (r["state"] == "gap" if gaps_only
                                    else r["state"] != "covered")]
        for r in show:
            print("    %-9s %-36s %s"
                  % (r["state"], r["tool"], r["verb"] or r["note"]))
    if stale:
        print("\n判定表里有、官方已无（表需更新）: %s"
              % ", ".join("%s:%s" % (s["backend"], s["tool"]) for s in stale))
    if unknown_sources:
        print("\n拿不到官方工具表（UNKNOWN，不填假值）:")
        for u in unknown_sources:
            print("    %s: %s" % (u["backend"], u["error"]))
    print("\n真缺口 %d 项（不含 ui_state 与 UNMAPPED）。" % total_gap)
    return 1 if total_gap else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--only", choices=["jeb", "ida", "bn", "jadx"])
    ap.add_argument("--gaps-only", action="store_true")
    a = ap.parse_args()
    return audit(only=a.only, gaps_only=a.gaps_only, json_out=a.json)


if __name__ == "__main__":
    sys.exit(main())
