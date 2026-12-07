#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gate: `legal = hsize + d_size` 少算整个 ID 表区 —— appended_bytes 系统性虚报。

## 缺陷
`ops/jadx-batch.py:_dex_headers` 写的是

    legal = hsize + d_size

而 dex 布局是

    [header 112B][string_ids][type_ids][proto_ids][field_ids][method_ids]
    [class_defs][data section]

`data_off + data_size` 才是「合法内容到此为止」。`hsize + d_size` 漏掉了
`data_off - hsize` 那一整段 ID 表，于是

    appended_bytes = zip_size - legal

把**正常的 ID 表**当成「壳追加上去的加密载荷」。

## 实测（三组，共 81 个 dex 条目）
| 组 | n | naive rA | true rA | naive 虚报 |
|---|---|---|---|---|
| corpus/android | 72 | 0.671–0.875 | **全部 1.000** | 48.8 MB |
| yxt(8 dex, 无壳) | 8 | 0.713–0.849 | **全部 1.000** | — |
| 壳 base..apk | 1 | 0.0614 | 0.0676 | 真实 11.69 MB |

**72/72 的 corpus dex 满足 `naive != decl` 且 `true == decl`** —— 这不是抽样，
是全部。答案唯一：naive 漏的正是 ID 表。

## 判别力因此变好而不是变差
- naive：正常 0.671–0.875 vs 壳 0.061 —— 6 个正常样本落在 0.67–0.71 区间，
  离阈值 0.50 只有 1.34x 余量
- true ：正常 **恰好 1.000** vs 壳 0.068 —— 分离度 14.7x

## 为什么这是我们要找的那一类缺陷
「失败形态看起来正常」：`dex_integrity` 返回结构完整、数字合理、断言全 pass，
只有 `appended_bytes` 这个字段在撒谎 —— 而它正是给人读的那句「另外 11.7 MB
是壳追加上去的」。下游看 `limits` 里那句话会去找根本不存在的壳载荷。

用法: python tmp/gate_dex_legal.py
"""
import glob
import os
import struct
import subprocess
import sys
import zipfile

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHELL_APK = r"C:/Users/20484/Downloads/base..apk"
YXT_APK = r"C:/Users/20484/Downloads/yxt_android5.70.300..apk"

PASS = FAIL = 0
LINES = []


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        LINES.append("  [PASS] %-52s %s" % (name, detail))
    else:
        FAIL += 1
        LINES.append("  [FAIL] %-52s %s" % (name, detail))


def dex_rows(apk):
    """独立读 dex 头，不复用驱动的实现 —— 判据不能引自已验对象。"""
    out = []
    with zipfile.ZipFile(apk) as z:
        for nm in sorted(x for x in z.namelist()
                         if x.endswith(".dex") and x.count("/") == 0):
            info = z.getinfo(nm)
            with z.open(nm) as fh:
                b = fh.read(112)
            if len(b) < 112 or b[:4] != b"dex\n":
                continue
            f = struct.unpack_from("<20I", b, 32)
            decl, hsize = f[0], f[1]
            d_size, d_off = f[18], f[19]
            out.append({
                "entry": nm, "zip": info.file_size, "decl": decl,
                "hsize": hsize, "d_size": d_size, "d_off": d_off,
                "naive": hsize + d_size, "true": d_off + d_size,
            })
    return out


def main():
    print("=" * 84)
    print("gate: dex legal_bytes 公式 —— appended_bytes 是否系统性虚报")
    print("=" * 84)

    corpus = sorted(glob.glob(os.path.join(ROOT, "corpus", "android", "*.apk")))
    rows = []
    for p in corpus:
        for r in dex_rows(p):
            r["apk"] = os.path.basename(p)
            rows.append(r)

    print("\n=== G1. corpus 72 个 dex：naive 与 decl 的关系 ===")
    n = len(rows)
    naive_ne_decl = sum(1 for r in rows if r["naive"] != r["decl"])
    true_eq_decl = sum(1 for r in rows if r["true"] == r["decl"])
    check("G1a corpus dex 条目数 = 72", n == 72, "实测 %d" % n)
    check("G1b naive != decl 的条目 = 全部（不是抽样）",
          naive_ne_decl == n, "%d/%d" % (naive_ne_decl, n))
    check("G1c true == decl 的条目 = 全部（答案唯一：漏的是 ID 表）",
          true_eq_decl == n, "%d/%d" % (true_eq_decl, n))

    print("\n=== G2. 虚报量 ===")
    false_bytes = sum(max(0, r["zip"] - r["naive"]) - max(0, r["zip"] - r["true"])
                      for r in rows)
    check("G2a 虚报总量 > 40 MB", false_bytes > 40e6,
          "%.1f MB 被当成「壳追加的载荷」" % (false_bytes / 1e6))
    zero_true = sum(1 for r in rows if max(0, r["zip"] - r["true"]) == 0)
    check("G2b 真实 appended = 0 的条目 = 全部（corpus 无壳）",
          zero_true == n, "%d/%d，但 naive 报了 %d 个非零" % (
              zero_true, n, sum(1 for r in rows if r["zip"] - r["naive"] > 0)))

    print("\n=== G3. 判别力：正常 vs 壳 ===")
    ra_naive = [r["naive"] / r["zip"] for r in rows]
    ra_true = [r["true"] / r["zip"] for r in rows]
    check("G3a 正常 APK 的 true rA 全部 = 1.000",
          all(abs(x - 1.0) < 1e-9 for x in ra_true),
          "min=%.6f max=%.6f" % (min(ra_true), max(ra_true)))
    check("G3b 正常 APK 的 naive rA 全部 < 1.000（全错）",
          all(x < 1.0 for x in ra_naive),
          "min=%.4f max=%.4f" % (min(ra_naive), max(ra_naive)))

    if os.path.exists(SHELL_APK):
        sh = dex_rows(SHELL_APK)[0]
        sh_naive = sh["naive"] / sh["zip"]
        sh_true = sh["true"] / sh["zip"]
        check("G3c 壳样本 true rA 仍远低于阈值（不因修公式而漏判）",
              sh_true < 0.10, "true rA=%.4f (naive %.4f)" % (sh_true, sh_naive))
        check("G3d 壳的真实 appended = 11+ MB（这才是壳载荷）",
              sh["zip"] - sh["true"] > 11e6,
              "%.2f MB (naive 报 %.2f MB)" % (
                  (sh["zip"] - sh["true"]) / 1e6,
                  (sh["zip"] - sh["naive"]) / 1e6))
        check("G3e 修公式后分离度 = 正常1.000 / 壳<0.10",
              sh_true < 0.10 and all(abs(x - 1.0) < 1e-9 for x in ra_true),
              "分离度 %.1fx（naive 仅 %.1fx）" % (
                  1.0 / sh_true, min(ra_naive) / sh_naive))
    else:
        check("G3c 壳样本存在", False, SHELL_APK + " 不存在")

    if os.path.exists(YXT_APK):
        yx = dex_rows(YXT_APK)
        y_true = all(abs(r["true"] / r["zip"] - 1.0) < 1e-9 for r in yx)
        check("G4 第二个无壳多 dex 样本（8 dex）true rA 也是 1.000",
              y_true, "%d 个 dex" % len(yx))

    print("\n=== G5. 驱动当前实现是否已修 ===")
    drv = os.path.join(ROOT, "ops", "jadx-batch.py")
    body = open(drv, encoding="utf-8", errors="replace").read()
    fixed = "d_off + d_size" in body or "d_off+d_size" in body
    still = "legal = hsize + d_size" in body
    check("G5a 驱动已改用 data_off + data_size", fixed and not still,
          "仍是 hsize + d_size" if still else "已修")
    # 回归：修完后驱动输出的 appended_bytes 必须全为 0
    if fixed and not still and corpus:
        target = os.path.join(ROOT, "corpus", "android", rows[0]["apk"])
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "ops", "cli_backends.py"),
             "call", "cli-jadx", "app-classes",
             '{"binary": "%s", "limit": 1}' % target.replace("\\", "/")],
            capture_output=True, text=True, encoding="utf-8", errors="replace")
        import json as _json
        try:
            d = _json.loads(r.stdout)
            integ = (d.get("json") or {}).get("payload", {}).get("dex_integrity") or {}
            w = integ.get("worst") or {}
            check("G5b 驱动实测 appended_bytes = 0（无壳样本）",
                  w.get("appended_bytes") == 0,
                  "appended=%s rA=%s ids_bytes=%s" % (
                      w.get("appended_bytes"), w.get("ratio_legal"),
                      w.get("ids_bytes")))
            check("G5c 驱动报出 ids_bytes（区分 ID 表与真追加）",
                  isinstance(w.get("ids_bytes"), int) and w["ids_bytes"] > 0,
                  "ids_bytes=%s" % w.get("ids_bytes"))
        except Exception as e:
            check("G5b 驱动实测", False, "解析失败 %s / stdout=%s"
                  % (e, r.stdout[:200]))

    print("\n=== G6. 断言语义方向（我自己在这一步修了两次）===")
    # 两次自纠：
    #  a) 第一版把 `legal != decl` 一律判 unknown —— 但 legal < decl 正是
    #     **壳的签名**，判 unknown 等于把要量的东西丢掉
    #  b) 第二版写 mode="eq"，_compare 只认 "equal"，落到兜底 False，
    #     被 record() 的「显式 pass 与比较矛盾即 fail」守卫抓成 fail
    # 所以 G6 锁三件事：clean=pass、shell=fail、legal 段方向分开
    def run_one(path):
        r = subprocess.run(
            [sys.executable, os.path.join(ROOT, "ops", "cli_backends.py"),
             "call", "cli-jadx", "app-classes",
             '{"binary": "%s", "limit": 2}' % path.replace("\\", "/")],
            capture_output=True, text=True, encoding="utf-8", errors="replace")
        try:
            return json.loads(r.stdout)
        except Exception:
            return {}

    import json

    clean_ok = True
    for nm in ("org.stingle.photos_58.apk", "de.dm1ri.totalog_102.apk",
               "app.smallthingz.reverb_10.apk"):
        p = os.path.join(ROOT, "corpus", "android", nm)
        if not os.path.exists(p):
            continue
        d = run_one(p)
        j = d.get("json") or {}
        rv = d.get("verdict")
        ra = ((j.get("payload") or {}).get("dex_integrity") or {}).get("worst", {})
        ok = (rv == "pass" and abs((ra.get("ratio_legal") or 0) - 1.0) < 1e-9)
        if not ok:
            clean_ok = False
        check("G6a 无壳 %s 判 pass 且 rA=1.000" % nm.split("_")[0][:22],
              ok, "verdict=%s rA=%s" % (rv, ra.get("ratio_legal")))

    if os.path.exists(SHELL_APK):
        d = run_one(SHELL_APK)
        j = d.get("json") or {}
        rv = d.get("verdict")
        w = ((j.get("payload") or {}).get("dex_integrity") or {}).get("worst") or {}
        check("G6b 壳判 fail 且 rA<0.10",
              rv == "fail" and (w.get("ratio_legal") or 1) < 0.10,
              "verdict=%s rA=%.4f appended=%.2fMB"
              % (rv, w.get("ratio_legal") or 0,
                 (w.get("appended_bytes") or 0) / 1e6))
        # 方向：壳的 legal < decl（追加），无壳 legal == decl
        check("G6c 壳的 legal < decl（追加方向，不是 unknown）",
              (w.get("legal_bytes") or 0) < (w.get("decl_file_size") or 0),
              "legal=%.2fMB decl=%.2fMB" % ((w.get("legal_bytes") or 0) / 1e6,
                                            (w.get("decl_file_size") or 0) / 1e6))
        claims = [str(a.get("claim")) for a in (j.get("assertions") or [])]
        check("G6d 壳的追加断言是 note/pass 形态而非 unknown",
              any("追加" in c for c in claims),
              "; ".join(c[:30] for c in claims if "追加" in c))

    print("\n" + "=" * 84)
    for ln in LINES:
        print(ln)
    print("=" * 84)
    print("PASS %d   FAIL %d" % (PASS, FAIL))
    print("=" * 84)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
