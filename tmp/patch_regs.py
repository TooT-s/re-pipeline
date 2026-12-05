# -*- coding: utf-8 -*-
"""给 uc_batch_lib 补 UC_ARM64_REG_X1..X8 的再导出（sret 与多参调用需要）。"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TARGET = os.path.join(ROOT, "ops", "uc_batch_lib.py")
src = io.open(TARGET, encoding="utf-8").read()

old = ("from unicorn.arm64_const import (\n"
       "    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_LR,\n"
       "    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_X0)")
new = ("from unicorn.arm64_const import (\n"
       "    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_LR,\n"
       "    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_X0,\n"
       "    UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,\n"
       "    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6,\n"
       "    UC_ARM64_REG_X7, UC_ARM64_REG_X8)")
assert src.count(old) == 1, "anchor count=%d" % src.count(old)
src = src.replace(old, new)

io.open(TARGET, "w", encoding="utf-8", newline="\n").write(src)
compile(src, TARGET, "exec")
print("ok")
