# -*- coding: utf-8 -*-
"""打印 cli_backends.py 里某个后端的声明块。"""
import io
import sys

s = io.open(r"ops\cli_backends.py", encoding="utf-8").read()
key = sys.argv[1] if len(sys.argv) > 1 else "cli-jeb"
i = s.index('"%s"' % key)
print(s[i:i + 3000])
