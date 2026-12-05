# -*- coding: utf-8 -*-
"""反向核对: BACKEND_FLAGS 声明的每个 flag, 驱动 argparse 是否真认。"""
import io, re, sys
sys.path.insert(0, "ops")
import cli_backends as C

DRV = {be: C.driver_path(be) for be in C.CLI_BACKENDS}
bad = 0
for be, drv in DRV.items():
    s = io.open(drv, encoding="utf-8", errors="replace").read()
    real = set(re.findall(r'add_argument\(\s*["\'](--[a-z0-9-]+)["\']', s))
    decl = set(C.BACKEND_FLAGS.get(be, ()))
    fake = sorted(decl - real)
    unexp = sorted(real - decl - {"--out","--envelope","--raw","--help"})
    st = "OK " if not fake else "BAD"
    if fake: bad += 1
    print("%s %-12s declared=%2d driver=%2d fake=%s" % (st, be, len(decl), len(real), fake or "-"))
    if unexp:
        print("      driver-only (schema 未宣传): %s" % " ".join(unexp))
print("\nbackends declaring non-existent flags:", bad)
