# -*- coding: utf-8 -*-
"""打印 uc_batch_lib.emulate 的完整源码，便于在外部脚本里精确复用 autopage。"""
import inspect
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import uc_batch_lib as U  # noqa: E402

print("=" * 30, "emulate", "=" * 30)
print(inspect.getsource(U.emulate))
print("=" * 30, "build_uc", "=" * 30)
print(inspect.getsource(U.build_uc))
