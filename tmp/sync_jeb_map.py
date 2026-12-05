# -*- coding: utf-8 -*-
"""JEB 8 项 gap -> covered；第 9 项 get_ui_fragment_information 保持 ui_state。"""
import io

P = "ops/gui-gap-audit.py"
raw = io.open(P, encoding="utf-8", newline="").read()
crlf = "\r\n" in raw
s = raw.replace("\r\n", "\n") if crlf else raw

pairs = [
    ('"add_artifact":            ("gap", ""),',
     '"add_artifact":            ("covered", "save"),'),
    ('"save_project":            ("gap", ""),',
     '"save_project":            ("covered", "save"),'),
    ('"get_unit_input_data":     ("gap", ""),',
     '"get_unit_input_data":     ("covered", "input"),'),
    ('"list_decompiler_events":  ("gap", ""),',
     '"list_decompiler_events":  ("covered", "decompiler-events"),'),
    ('"rename_pseudo_code_variables": ("gap", ""),',
     '"rename_pseudo_code_variables": ("covered", "rename-pseudo-vars"),'),
    ('"add_bytecode_to_dex_unit":     ("gap", ""),',
     '"add_bytecode_to_dex_unit":     ("covered", "add-dex"),'),
    ('"bulk_auto_rename_dex_items":   ("gap", ""),',
     '"bulk_auto_rename_dex_items":   ("covered", "bulk-auto-rename"),'),
    ('"run_apk_unpacker":        ("gap", ""),',
     '"run_apk_unpacker":        ("covered", "unpack"),'),
    ('"run_apk_analysis":        ("gap", ""),',
     '"run_apk_analysis":        ("covered", "analysis"),'),
]
n = 0
for old, new in pairs:
    assert old in s, "missing: %s" % old
    s = s.replace(old, new, 1)
    n += 1

out = s.replace("\n", "\r\n") if crlf else s
io.open(P, "w", encoding="utf-8", newline="").write(out)
import ast
ast.parse(s)
print("replaced=%d crlf=%s" % (n, crlf))
