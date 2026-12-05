# -*- coding: utf-8 -*-
"""深挖 0x14c6a0 (licenseManager::checkSdk)：把模拟过程中出现的所有可打印串
按时间顺序记录下来，包括很短的串，从而还原它拼出的完整 URL / 参数名。

hunt 只报 strings[:10]，且 printable_runs 默认 minlen=4 —— 会漏掉
"&" "." "/" 这类拼接片段。这个脚本用 minlen=2 并保留首次出现顺序。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
from uc_batch_lib import Elf, emulate  # noqa: E402

path = sys.argv[1]
addr = int(sys.argv[2], 16)
max_insn = int(sys.argv[3]) if len(sys.argv) > 3 else 300000

e = Elf(path)
seen = []
seen_set = set()


def on_string(s):
    if s in seen_set:
        return
    seen_set.add(s)
    seen.append(s)


res = emulate(e, addr, [], max_insn, 0, None, None, None, on_string)

out = {"elf": path, "addr": hex(addr), "run": res.get("run"),
       "insn": res.get("insn"), "write_count": res.get("write_count"),
       "autopages": res.get("autopages"),
       "string_count": len(seen), "strings": seen[:400],
       "tail": (res.get("strings") or [])[:40]}
print(json.dumps(out, ensure_ascii=False, indent=1))
