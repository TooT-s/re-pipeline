# -*- coding: utf-8 -*-
"""补丁 2：把重定位/桩接进 build_uc 尾部（上一个补丁的守卫条件误判，跳过了这段）。"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "uc_batch_lib.py")
src = io.open(TARGET, encoding="utf-8").read()
orig_len = len(src)

old = """    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS_BASE)
    return uc"""
new = """    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS_BASE)
    # 堆（malloc 桩用）
    try:
        uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_ALL)
    except UcError:
        pass
    # 重定位：外部/内部 PLT 槽 + RELATIVE 指针；外部函数装桩
    try:
        rel = apply_relocs(uc, e)
        install_stubs(uc, rel.get("stubs") or {})
        uc.reloc_stats = rel
    except Exception as _ex:
        uc.reloc_stats = {"error": str(_ex)[:120]}
    return uc"""

assert src.count(old) == 1, "anchor count=%d" % src.count(old)
src = src.replace(old, new)

# HEAP_SIZE 必须存在
assert "HEAP_SIZE" in src, "HEAP_SIZE const missing"

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("patched build_uc tail (%d -> %d chars)" % (orig_len, len(src)))
