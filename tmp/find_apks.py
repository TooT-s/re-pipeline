# -*- coding: utf-8 -*-
"""在林指定目录里找 APK 样本，输出 JSON（避免 pwsh 管道解析问题）。"""
import json
import os
import sys

ROOTS = [
    r"C:\Users\20484\Documents\AndroidRE",
    r"C:\Users\20484\Downloads",
    r"C:\Users\20484\Desktop",
    r"C:\Users\20484\Documents",
    r"C:\Users\20484\AppData\Local\Android",
    r"C:\Users\20484\apk",
    r"C:\Users\20484\samples",
    r"C:\Users\20484\tools",
]

EXTS = (".apk", ".xapk", ".apks", ".apkm", ".aab")
SKIP_DIRS = {"node_modules", ".git", "__pycache__", "site-packages",
             "AppData\\Local\\Temp", "Windows", "$Recycle.Bin"}


def walk(root, maxdepth=5):
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        return
    base_depth = root.rstrip("\\").count("\\")
    for dirpath, dirnames, filenames in os.walk(root):
        if dirpath.count("\\") - base_depth > maxdepth:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if d not in ("node_modules", ".git", "__pycache__")]
        for fn in filenames:
            if fn.lower().endswith(EXTS):
                p = os.path.join(dirpath, fn)
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                yield {"path": p, "size": st.st_size,
                       "mb": round(st.st_size / 1048576.0, 2)}


def main():
    seen = {}
    for r in ROOTS:
        for hit in walk(r):
            seen[hit["path"].lower()] = hit
    rows = sorted(seen.values(), key=lambda x: -x["size"])
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "apk_inventory.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=1)
    print("total apk-like files:", len(rows))
    for r in rows[:45]:
        print("%8.2f MB  %s" % (r["mb"], r["path"]))
    if len(rows) > 45:
        print("... +%d more" % (len(rows) - 45))
    print("\nwrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
