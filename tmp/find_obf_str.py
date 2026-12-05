# -*- coding: utf-8 -*-
"""查清 IDA 反编译出的 ROT-5 密文到底来自哪个文件。

事实矛盾：
  IDA 对 libsaasCorePlayer.so 的 checkPlugin 反编译出
      'Uqjfxj%uwt{nij%htwwjhy%...'
  但该 so 的原始字节里搜 b"Uqjfxj" / b"uwt{nij" 都是 0 命中。

可能：
  (a) IDA 实际打开的是另一份 so（IDB 缓存/同名前缀）；
  (b) 密文以 UTF-16 或带分隔字节存储；
  (c) 密文在别的 so 里，IDA 解析跨模块。
本脚本在 samples/ 与 frax/ 下所有 .so 里同时搜 UTF-8 / UTF-16LE 两种形态。
"""
import io
import json
import os
import sys

ROOTS = [r"frax", r"samples"]
FRAGS = [b"Uqjfxj", b"uwt{nij", b"htwwjhy", b"m4fuxfwf", b"qnhjsxj"]
FRAGS16 = [f.decode().encode("utf-16-le") for f in FRAGS]


def main():
    res = []
    for root in ROOTS:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in (".git",)]
            for fn in filenames:
                if not fn.lower().endswith((".so", ".dex", ".apk")):
                    continue
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(p) > 400 * 1024 * 1024:
                        continue
                    raw = io.open(p, "rb").read()
                except Exception:
                    continue
                hit = {}
                for i, f in enumerate(FRAGS):
                    if f in raw:
                        hit[f.decode()] = raw.find(f)
                    if FRAGS16[i] in raw:
                        hit[f.decode() + "/u16"] = raw.find(FRAGS16[i])
                if hit:
                    res.append({"path": p, "hits": hit})
    print(json.dumps({"n": len(res), "res": res}, ensure_ascii=False,
                     indent=1))


if __name__ == "__main__":
    main()
