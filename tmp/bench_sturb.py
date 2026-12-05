# -*- coding: utf-8 -*-
"""fast-anything / rust-anything 的可运行 workload：只跑 sturb_scan 的纯计算路径。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
from uc_batch_lib import Elf, sturb_scan  # noqa: E402

SO = os.path.join(HERE, "..", "frax", "phase3", "decoded", "lib", "arm64-v8a",
                  "libflutter.so")


def main():
    e = Elf(SO)
    r = sturb_scan(e, minlen=8)
    print("funcs=%s with=%s n=%s" % (r["funcs"], r["funcs_with_sturb"], r["n"]))


if __name__ == "__main__":
    main()
