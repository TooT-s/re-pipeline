# -*- coding: utf-8 -*-
"""盘点可扩大逆向的样本面：samples/ + 各 APK 解包目录的 .so。

只输出统计与路径，不读内容。
"""
import json
import os
import sys

ROOTS = [
    r"." + os.sep + "samples",
    r"." + os.sep + "frax" + os.sep + "phase3" + os.sep + "decoded" + os.sep + "lib",
    r"." + os.sep + "17sui",
    r"." + os.sep + "reqable_re",
]

EXT = (".so", ".apk", ".dex", ".jar", ".aar")
TOP = 40


def main():
    found = []
    for root in ROOTS:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            # 跳过明显无关的大目录
            dirnames[:] = [d for d in dirnames
                           if d not in (".git", "node_modules", "__pycache__")]
            for fn in filenames:
                if not fn.lower().endswith(EXT):
                    continue
                p = os.path.join(dirpath, fn)
                try:
                    sz = os.path.getsize(p)
                except OSError:
                    continue
                found.append({"path": os.path.relpath(p), "size": sz,
                              "ext": os.path.splitext(fn)[1].lower()})
    found.sort(key=lambda x: -x["size"])
    by_ext = {}
    for f in found:
        e = f["ext"]
        by_ext.setdefault(e, {"n": 0, "bytes": 0})
        by_ext[e]["n"] += 1
        by_ext[e]["bytes"] += f["size"]
    print(json.dumps({
        "total": len(found),
        "by_ext": by_ext,
        "top": found[:TOP],
    }, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
