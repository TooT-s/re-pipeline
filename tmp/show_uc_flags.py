# -*- coding: utf-8 -*-
"""打印 cli-uc 的 BACKEND_FLAGS 条目原文。"""
import io
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
src = io.open(os.path.join(ROOT, "ops", "cli_backends.py"),
              encoding="utf-8").read()

key = '"cli-uc":'
i = src.find(key, src.find("BACKEND_FLAGS = {"))
print("found at", i)
print(src[i:i + 520])
