#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""verify: `legal = hsize + d_size` 少算了整个 ID 表区。

`ops/jadx-batch.py:_dex_headers` 写的是

    legal = hsize + d_size

而 dex 布局是

    [header 112B][string_ids][type_ids][proto_ids][field_ids][method_ids]
    [class_defs][data section]

`data_off + data_size` 才等于文件真实长度；`hsize + d_size` 漏掉了
`data_off - hsize` 那一整段 ID 表。于是 `appended_bytes = zip_size - legal`
把 ID 表当成「壳追加上去的字节」。

本探针把 20 个 u32 全读出来，对每个 dex 算三个量：

    naive = hsize + d_size          （驱动现在用的）
    true_ = data_off + d_size       （布局正确）
    decl  = header 里声明的 file_size

若 `true_ == decl == zip_size` 而 `naive != decl`，则 naive 少算。
"""
import glob
import os
import struct
import sys
import zipfile

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def headers(apk):
    out = []
    with zipfile.ZipFile(apk) as z:
        ents = [n for n in z.namelist() if n.endswith(".dex") and n.count("/") == 0]
        ents.sort(key=lambda n: (len(n), n))
        for name in ents:
            info = z.getinfo(name)
            with z.open(name) as fh:
                b = fh.read(112)
            if len(b) < 112 or b[:4] != b"dex\n":
                continue
            (decl, hsize, _e, _lsz, _loff, _map, s_ids, s_off,
             t_ids, t_off, p_ids, p_off, f_ids, f_off, m_ids, m_off,
             c_defs, c_off, d_size, d_off) = struct.unpack_from("<20I", b, 32)
            out.append({
                "entry": name, "zip": info.file_size, "decl": decl,
                "hsize": hsize, "d_size": d_size, "d_off": d_off,
                "naive": hsize + d_size, "true": d_off + d_size,
                "ids_bytes": d_off - hsize,
                "n_str": s_ids, "n_type": t_ids, "n_proto": p_ids,
                "n_field": f_ids, "n_method": m_ids, "n_class": c_defs,
                "ids_end": max(s_off + s_ids * 4, t_off + t_ids * 4,
                               p_off + p_ids * 12, f_off + f_ids * 8,
                               m_off + m_ids * 8, c_off + c_defs * 32),
            })
    return out


def main():
    apks = sorted(glob.glob(os.path.join(ROOT, "corpus", "android", "*.apk")))
    if len(sys.argv) > 1:
        apks = [a for a in apks if sys.argv[1] in a]
    print("检查 %d 个 APK\n" % len(apks))

    tot = bad_naive = 0
    samples = []
    for a in apks:
        try:
            rows = headers(a)
        except Exception as e:
            print("  %s: %s" % (os.path.basename(a), e))
            continue
        for r in rows:
            tot += 1
            if r["naive"] != r["decl"]:
                bad_naive += 1
                samples.append((os.path.basename(a), r))

    print("dex 条目总数           = %d" % tot)
    print("naive != decl 的条目   = %d  (%.1f%%)" % (
        bad_naive, 100.0 * bad_naive / tot if tot else 0))
    print()

    # 关键：true 与 decl 是否一致（true 才是布局正确的算法）
    agree = sum(1 for _, r in samples if r["true"] == r["decl"])
    print("在被 naive 少算的 %d 条里，true == decl 的有 %d 条" % (
        len(samples), agree))
    print("  → 若两者相等，说明 naive 漏掉的正是 ID 表，不是壳数据")
    print()

    print("前 8 个例子的明细（naive 少算最多的）")
    samples.sort(key=lambda x: -(x[1]["decl"] - x[1]["naive"]))
    for name, r in samples[:8]:
        print("  %-40s %s" % (name[:40], r["entry"]))
        print("     zip=%-9d decl=%-9d naive=%-9d true=%-9d ids=%d" % (
            r["zip"], r["decl"], r["naive"], r["true"], r["ids_bytes"]))
        print("     内容: str=%d type=%d proto=%d field=%d method=%d class=%d" % (
            r["n_str"], r["n_type"], r["n_proto"], r["n_field"],
            r["n_method"], r["n_class"]))
        print("     naive 报的 appended = %d ；真实 appended = %d" % (
            max(0, r["zip"] - r["naive"]), max(0, r["zip"] - r["decl"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
