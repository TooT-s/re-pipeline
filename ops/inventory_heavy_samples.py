#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""盘点本机已有的「强防护」游戏/工具样本，输出可交给 triage 的候选清单。

只读扫描，不安装、不下载、不执行任何样本。
"""
from __future__ import annotations

import json
import os
import sys

from _utf8 import pin_utf8
pin_utf8()

ROOTS = [
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\Program Files\WindowsApps",
    r"D:\\",
    r"E:\\",
    r"C:\Users\20484\AppData\Local",
    r"C:\Users\20484\AppData\Roaming",
    r"C:\Users\20484\Documents",
    r"C:\Users\20484\Downloads",
]

# 关键词 -> 产品名。中文与英文都要覆盖（安装目录常用英文/拼音）。
PRODUCTS = {
    "zenless": "绝区零", "zzz": "绝区零", "绝区零": "绝区零",
    "wuthering": "鸣潮", "鸣潮": "鸣潮", "kuro": "鸣潮(Kuro)",
    "genshin": "原神", "yuanshen": "原神", "原神": "原神",
    "honorofkings": "王者荣耀", "honour": "王者荣耀", "王者荣耀": "王者荣耀",
    "smoba": "王者荣耀", "sgame": "腾讯SGame",
    "valorant": "瓦罗兰特", "瓦罗兰特": "瓦罗兰特", "riot": "Riot",
    "deltaforce": "三角洲行动", "三角洲": "三角洲行动",
    "idman": "IDM", "internet download manager": "IDM",
    "claude": "Claude", "anthropic": "Anthropic",
}

EXE_EXT = (".exe", ".dll", ".so", ".bin", ".pak", ".dat")


def scan(max_depth=3):
    found = {}
    for root in ROOTS:
        if not os.path.isdir(root):
            continue
        base_depth = root.rstrip("\\").count("\\")
        for cur, dirs, files in os.walk(root):
            depth = cur.count("\\") - base_depth
            if depth > max_depth:
                dirs[:] = []
                continue
            # 跳过明显无价值的海量目录，避免扫 10 分钟
            dirs[:] = [d for d in dirs
                       if d.lower() not in ("node_modules", ".git", "__pycache__",
                                            "cache", "logs", "temp", "tmp")]
            low = cur.lower()
            prod = None
            for kw, name in PRODUCTS.items():
                if kw in low:
                    prod = name
                    break
            if not prod:
                # 也看目录名本身
                for d in list(dirs):
                    dl = d.lower()
                    for kw, name in PRODUCTS.items():
                        if kw in dl:
                            found.setdefault(name, []).append(
                                {"path": os.path.join(cur, d), "kind": "dir"})
                            prod = None
                            break
            if not prod:
                continue
            # 记录该目录下最大的几个可执行/数据文件
            big = []
            for f in files:
                if not f.lower().endswith(EXE_EXT):
                    continue
                p = os.path.join(cur, f)
                try:
                    sz = os.path.getsize(p)
                except OSError:
                    continue
                big.append((sz, p))
            big.sort(reverse=True)
            for sz, p in big[:3]:
                found.setdefault(prod, []).append(
                    {"path": p, "kind": "file", "bytes": sz})
    return found


def main():
    res = scan()
    # 去重 + 只留体积最大的若干条
    out = {}
    for prod, items in res.items():
        seen, keep = set(), []
        for it in items:
            p = it["path"]
            if p in seen:
                continue
            seen.add(p)
            keep.append(it)
        keep.sort(key=lambda x: -x.get("bytes", 0))
        out[prod] = keep[:8]
    print(json.dumps({"products": out,
                       "counts": {k: len(v) for k, v in out.items()}},
                      ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
