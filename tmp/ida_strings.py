# -*- coding: utf-8 -*-
"""从反编译文本里抽字符串常量与配置键，按文件汇总。"""
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
D = os.path.join(HERE, "ida_out")

STR_RE = re.compile(r'"([^"\\\n]{3,120})"')
KEY_RE = re.compile(r'(public|protected|ro)\.[A-Za-z0-9_.\-]+')


def main():
    out = {}
    for fn in sorted(os.listdir(D)):
        if not fn.endswith(".txt"):
            continue
        s = io.open(os.path.join(D, fn), encoding="utf-8").read()
        strs = []
        seen = set()
        for m in STR_RE.finditer(s):
            t = m.group(1)
            if t in seen:
                continue
            seen.add(t)
            strs.append(t)
        keys = sorted(set(KEY_RE.findall(s)))
        keys2 = sorted(set(m.group(0) for m in KEY_RE.finditer(s)))
        out[fn] = {"n_str": len(strs),
                   "keys": keys2[:40],
                   "strs": [t for t in strs if not t.startswith("//")][:40]}
    print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
