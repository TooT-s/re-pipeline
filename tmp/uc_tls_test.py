# -*- coding: utf-8 -*-
"""验证 unicorn 能执行 mrs xN, tpidr_el0 —— 这正是 JEB EEmulator 做不到的。"""
import struct

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from unicorn import (
    Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_READ, UC_PROT_ALL)
from unicorn.arm64_const import (
    UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X8,
    UC_ARM64_REG_LR, UC_ARM64_REG_TPIDR_EL0)

BASE = 0x1000000
STACK = 0x7000000
TLS = 0x6000000
RET = 0x9000000

# mrs x8, tpidr_el0        ; add x0, x8, #1 ; ret
CODE = bytes.fromhex("48d03bd500050091c0035fd6")

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
print("=== 反汇编 ===")
for i in md.disasm(CODE, BASE):
    print("  %08x  %-8s %s" % (i.address, i.mnemonic, i.op_str))

uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
uc.mem_map(BASE, 0x1000, UC_PROT_ALL)
uc.mem_map(STACK, 0x1000, UC_PROT_ALL)
uc.mem_map(RET, 0x1000, UC_PROT_ALL)
uc.mem_write(BASE, CODE)

CANARY = 0xDEADBEEFCAFEBABE
uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)     # tpidr_el0 = TLS base
uc.reg_write(UC_ARM64_REG_SP, STACK + 0x800)
uc.reg_write(UC_ARM64_REG_LR, RET)
uc.reg_write(UC_ARM64_REG_PC, BASE)

# 在 TLS base + 0 处读 x8，然后 x0 = x8 + 1
trail = []


def on_code(uc_, addr, size, _):
    if len(trail) < 12:
        trail.append(addr)


def on_write(uc_, access, addr, size, value, _):
    print("   mem write @0x%x size=%d value=0x%x" % (addr, size, value or 0))


uc.hook_add(UC_HOOK_CODE, on_code)
uc.hook_add(UC_HOOK_MEM_WRITE, on_write)

print("\n=== 执行 ===")
try:
    uc.emu_start(BASE, RET, count=100)
    print("  ok")
except Exception as e:
    print("  FAIL:", type(e).__name__, e)

print("  pc = 0x%x" % uc.reg_read(UC_ARM64_REG_PC))
print("  x8 = 0x%x  (期望 tpidr_el0 = 0x%x)" % (uc.reg_read(UC_ARM64_REG_X8), TLS))
print("  x0 = 0x%x  (期望 tls+1 = 0x%x)" % (uc.reg_read(UC_ARM64_REG_X0), TLS + 1))
print("  trail =", [hex(a) for a in trail])
