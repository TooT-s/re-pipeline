# -*- coding: utf-8 -*-
"""BN 未包装能力的 headless 实跑探测。

思路: 不猜 API 存在与否 —— 逐个**真调用**，记录返回值/异常。
样本 notepad.exe（已缓存过，加载快）。
"""
import os, sys, io, json, traceback
BNPY = r"C:\Users\20484\Documents\Default Project\bn_personal\python"
sys.path.insert(0, BNPY)
OUT = r"C:\Users\20484\Documents\Default Project\tmp\bn_caps.txt"
BIN = r"C:\Windows\System32\notepad.exe"
fh = io.open(OUT, "w", encoding="utf-8")
def w(m):
    fh.write(m + "\n"); fh.flush()

import binaryninja as bn
w("BN %s" % bn.core_version())
bv = bn.load(BIN, update_analysis=False)
w("loaded: %d funcs, %d symbols, %d strings" %
  (len(bv.functions), len(bv.symbols), len(bv.strings)))
w("")

def T(label, fn):
    """跑一个能力，打印 OK/FAIL + 值摘要。"""
    try:
        r = fn()
        if isinstance(r, (list, tuple, set, dict)):
            n = len(r)
            head = list(r)[:3]
            w("  OK   %-42s n=%-6d %s" % (label, n, str(head)[:110]))
        else:
            w("  OK   %-42s %s" % (label, str(r)[:120]))
    except Exception as e:
        w("  FAIL %-42s %s: %s" % (label, type(e).__name__, str(e)[:100]))

w("=== 1. Tags（标签/书签）===")
T("tag_types", lambda: bv.tag_types)
T("tags", lambda: bv.tags)
f0 = next(iter(bv.functions))

def add_tag():
    tt = bv.create_tag_type("bncli_probe", "!")
    bv.add_tag(f0.start, tt, "probe-data")
    return bv.get_tags_at(f0.start)
T("create_tag_type + add_tag + get_tags_at", add_tag)
T("tags_for_function", lambda: bv.tags_for_function(f0))
T("tags_all_scopes", lambda: bv.tags_all_scopes)

w("\n=== 2. Undo / redo（写操作事务）===")
T("begin_undo_actions", lambda: bv.begin_undo_actions())
T("undo/redo present", lambda: (hasattr(bv, "undo"), hasattr(bv, "redo")))
T("undoable_transaction", lambda: bv.undoable_transaction)

w("\n=== 3. Search（全文/常量/数据搜索）===")
T("search('LoadString', TEXT)", lambda: list(bv.search("LoadString", bn.FindType.FindTypeText))[:5])
T("find_all_constant(0x140001000)", lambda: list(bv.find_all_constant(bn.Architecture["x86_64"], 0x20, 0x1000, bn.FindFlag.FindCaseSensitive))[:5])
T("find_all_data", lambda: len(list(bv.find_all_data(0x140001000, 0x140002000, b"\\x48\\x89", bn.FindFlag.FindCaseSensitive))))

w("\n=== 4. Basic blocks（CFG 结构）===")
T("f0.basic_blocks", lambda: f0.basic_blocks)
T("get_basic_blocks_at", lambda: bv.get_basic_blocks_at(f0.start))

w("\n=== 5. Components（分组/文件夹视图）===")
T("root_component", lambda: bv.root_component)

def make_comp():
    c = bv.create_component("probe_comp")
    f0.add_user_component(c) if hasattr(f0, "add_user_component") else None
    return c
T("create_component", make_comp)
T("get_component_by_path", lambda: bv.get_component_by_path(["probe_comp"]))

w("\n=== 6. Data refs / type refs（引用图）===")
T("get_data_refs(0x140001000)", lambda: list(bv.get_data_refs(0x140001000))[:5])
T("get_code_refs_for_type", lambda: list(bv.get_code_refs_for_type(bv.types[0] if bv.types else "int"))[:3])
T("get_incoming_direct_type_references", lambda: len(list(bv.get_incoming_direct_type_references(bv.types[0]))) if bv.types else 0)
T("get_outgoing_direct_type_references", lambda: len(list(bv.get_outgoing_direct_type_references(bv.types[0]))) if bv.types else 0)
T("get_types_referenced", lambda: len(list(bv.get_types_referenced(0x140001000, 0x140002000))))

w("\n=== 7. External libraries / locations ===")
T("get_external_libraries", lambda: bv.get_external_libraries)
T("get_external_locations", lambda: len(list(bv.get_external_locations())))

w("\n=== 8. Expression parser（GUI 才有?）===")
T("parse_expression('1+2')", lambda: bv.parse_expression("1+2"))
T("parse_possiblevalueset", lambda: hasattr(bv, "parse_possiblevalueset"))

w("\n=== 9. Disassembly text / tokens ===")
T("get_disassembly(f0.start)", lambda: bv.get_disassembly(f0.start))
T("disassembly_text(f0.start)", lambda: len(list(bv.get_disassembly(f0.start, 4) or [])))
T("get_linear_disassembly", lambda: bv.get_linear_disassembly(f0.start, 0x20))

w("\n=== 10. Entropy / read_int / read_pointer ===")
T("get_entropy(f0.start, 256)", lambda: bv.get_entropy(f0.start, 256))
T("read_int(f0.start, 4)", lambda: hex(bv.read_int(f0.start, 4)))
T("read_pointer(f0.start)", lambda: hex(bv.read_pointer(f0.start)))

w("\n=== 11. Metadata（KV 存储）===")
T("query_metadata", lambda: bv.query_metadata("__bncli_probe"))
T("store_metadata", lambda: bv.store_metadata("__bncli_probe", {"k": 1}))
T("query_metadata after store", lambda: bv.query_metadata("__bncli_probe"))

w("\n=== 12. Namespaces ===")
T("namespaces", lambda: bv.namespaces)
T("internal_namespace", lambda: bv.internal_namespace)
T("external_namespace", lambda: bv.external_namespace)

w("\n=== 13. Type archives（签名库）===")
T("type_archives", lambda: bv.attached_type_archives)
T("type_archive_type_names", lambda: len(list(bv.type_archive_type_names())))
T("type_libraries", lambda: bv.type_libraries)
T("type_names", lambda: len(list(bv.type_names)))

w("\n=== 14. Linear disassembly ===")
T("linear_disassembly iter", lambda: len(list(bv.linear_disassembly)) if hasattr(bv.linear_disassembly, "__iter__") else "non-iter")

w("\n=== 15. Function 级未包装 ===")
T("f0.hlil_basic_blocks", lambda: len(list(f0.hlil.basic_blocks)) if f0.hlil else 0)
T("f0.mlil.ssa_form", lambda: f0.mlil.ssa_form is not None if f0.mlil else False)
T("f0.caller_sites", lambda: len(list(f0.caller_sites)))
T("f0.callees", lambda: len(list(f0.callees)))
T("f0.regs_read / regs_written", lambda: (f0.regs_read if hasattr(f0,"regs_read") else "n/a"))
T("f0.stack_layout", lambda: f0.stack_layout)
T("f0.parameter_vars", lambda: f0.parameter_vars)
T("f0.can_return / has_variable_arguments", lambda: (getattr(f0,"can_return","n/a"), getattr(f0,"has_variable_arguments",lambda:"n/a")()))
T("f0.is_imported / is_thunk / is_pure", lambda: (f0.is_imported, f0.is_thunk, getattr(f0,"is_pure","n/a")))

fh.close()
print("wrote", OUT)
