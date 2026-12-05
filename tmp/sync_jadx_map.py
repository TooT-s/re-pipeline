# -*- coding: utf-8 -*-
"""把 gui-gap-audit.py 的 jadx 13 项 gap 改成 covered（该文件是 LF）。"""
import ast
import io

SRC = "ops/gui-gap-audit.py"
with io.open(SRC, encoding="utf-8", newline="") as fh:
    s = fh.read()

# 必须在 MAP 段内改，否则会命中 SOURCES 里的同名键
map_start = s.index("MAP = {")
head, tail = s[:map_start], s[map_start:]

PAIRS = [
    ('"get_smali_of_class":             ("gap", ""),',
     '"get_smali_of_class":             ("covered", "smali"),'),
    ('"get_android_manifest":           ("gap", ""),',
     '"get_android_manifest":           ("covered", "manifest"),'),
    ('"get_manifest_component":         ("gap", ""),',
     '"get_manifest_component":         ("covered", "components"),'),
    ('"get_all_resource_file_names":    ("gap", ""),',
     '"get_all_resource_file_names":    ("covered", "resources"),'),
    ('"get_resource_file":              ("gap", ""),',
     '"get_resource_file":              ("covered", "resource"),'),
    ('"get_main_application_classes_names": ("gap", ""),',
     '"get_main_application_classes_names": ("covered", "app-classes"),'),
    ('"get_main_application_classes_code":  ("gap", ""),',
     '"get_main_application_classes_code":  ("covered", "app-code"),'),
    ('"get_main_activity_class":        ("gap", ""),',
     '"get_main_activity_class":        ("covered", "main-activity"),'),
    ('"rename_class":                   ("gap", ""),',
     '"rename_class":                   ("covered", "rename-class"),'),
    ('"rename_method":                  ("gap", ""),',
     '"rename_method":                  ("covered", "rename-method"),'),
    ('"rename_field":                   ("gap", ""),',
     '"rename_field":                   ("covered", "rename-field"),'),
    ('"rename_package":                 ("gap", ""),',
     '"rename_package":                 ("covered", "rename-package"),'),
    ('"rename_variable":                ("gap", ""),',
     '"rename_variable":                ("covered", "rename-variable"),'),
]

replaced = 0
for old, new in PAIRS:
    assert old in tail, "锚点缺失: %s" % old[:48]
    tail = tail.replace(old, new, 1)
    replaced += 1

s = head + tail
ast.parse(s)
with io.open(SRC, "w", encoding="utf-8", newline="") as fh:
    fh.write(s)
print("replaced=%d gap_left=%d" % (replaced, s.count('("gap", ""')))
