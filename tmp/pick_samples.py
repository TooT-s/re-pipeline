# -*- coding: utf-8 -*-
"""为"加密混淆"实验挑选样本: 看哪些 APK 已解包、哪些有壳/混淆特征。

不猜: 直接查现有工作目录里有没有同名的解包产物, 并读 APK 的 zip 目录判断
是否像加固/加壳(jadx 时代常见的判断: classes.dex 数量、assets 里的壳文件、
lib/ 下的加固 so)。
"""
import io
import json
import os
import struct
import sys
import zipfile

INV = r"C:\Users\20484\Documents\Default Project\tmp\apk_inventory.json"

# 加固/混淆指纹: (标记, 说明)
PACKER_SIGNS = [
    ("libjiagu", "360 加固"),
    ("libshell", "腾讯乐固/通用壳"),
    ("libDexHelper", "梆梆加固"),
    ("libnesec", "网易易盾"),
    ("libSecShell", "阿里聚安全"),
    ("libexecmain", "腾讯乐固"),
    ("libmobisec", "阿里聚安全"),
    ("libbaiduprotect", "百度加固"),
    ("libsgmain", "阿里 SecurityGuard"),
    ("libtup.so", "腾讯"),
    ("libnesec.so", "网易易盾"),
    ("libapkprotect", "爱加密"),
    ("libkwscmm", "kiwi"),
    ("libnativehelper", "通用"),
    ("libflutter", "Flutter(AOT, 无 java 层)"),
    ("libreactnative", "ReactNative"),
    ("libhermes", "Hermes(JS 字节码)"),
]

ASSET_SIGNS = [
    ("jiagu", "360 加固"),
    ("libjiagu", "360 加固"),
    ("libshell", "乐固"),
    ("dexhelper", "梆梆"),
    ("mobisec", "阿里"),
    ("nesec", "易盾"),
    ("sgmain", "阿里 SG"),
    ("apkprotect", "爱加密"),
    ("baiduprotect", "百度"),
    ("ijiami", "爱加密"),
    ("tencent", "腾讯"),
    ("stub", "壳 stub"),
    ("payload", "壳 payload"),
]


def inspect(path):
    row = {"path": path, "size": os.path.getsize(path)}
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        row["error"] = str(exc)[:80]
        return row
    names = zf.namelist()
    row["entries"] = len(names)
    dex = [n for n in names if n.endswith(".dex")]
    row["dex_count"] = len(dex)
    row["dex_names"] = dex[:6]
    row["dex_bytes"] = sum(zf.getinfo(n).file_size for n in dex)
    row["libs"] = sorted({n.split("/")[1] for n in names
                          if n.startswith("lib/") and n.count("/") >= 2})[:20]
    row["assets_n"] = sum(1 for n in names if n.startswith("assets/"))

    hits = []
    low = [n.lower() for n in names]
    blob = "\n".join(low)
    for sig, desc in PACKER_SIGNS:
        if sig.lower() in blob:
            hits.append("lib:" + sig + "=" + desc)
    for sig, desc in ASSET_SIGNS:
        if sig in blob:
            hits.append("asset:" + sig + "=" + desc)
    row["packer_hits"] = hits

    # 加密特征: assets 里有大 .dex/.jar/加密 blob
    big_assets = []
    for n in names:
        if not n.startswith("assets/"):
            continue
        try:
            sz = zf.getinfo(n).file_size
        except KeyError:
            continue
        if sz > 200000:
            big_assets.append((sz, n))
    big_assets.sort(reverse=True)
    row["big_assets"] = [{"size": s, "name": n} for s, n in big_assets[:8]]

    # AndroidManifest 里的 application 类名(壳会替换成自己的)
    try:
        am = zf.read("AndroidManifest.xml")
        row["manifest_bytes"] = len(am)
        row["manifest_binary"] = not am.lstrip()[:1] == b"<"
    except KeyError:
        row["manifest_bytes"] = None
    zf.close()
    return row


def main():
    inv = json.load(io.open(INV, encoding="utf-8"))
    # 只取 apk, 按大小倒序, 跳过明显是同一文件的重复副本(按大小+名前缀粗筛)
    apks = [r for r in inv if r["path"].lower().endswith(".apk")]
    apks.sort(key=lambda r: -r["size"])

    seen_sizes = set()
    picked = []
    for r in apks:
        key = (r["size"], os.path.basename(r["path"])[:18])
        if key in seen_sizes:
            continue
        seen_sizes.add(key)
        picked.append(r)
        if len(picked) >= 14:
            break

    rows = []
    for r in picked:
        rows.append(inspect(r["path"]))

    print("%-56s %7s %4s %10s %s" % ("file", "MB", "dex", "dexMB", "packer"))
    for row in rows:
        if row.get("error"):
            print("%-56s  ERR %s" % (os.path.basename(row["path"])[:56], row["error"]))
            continue
        print("%-56s %7.1f %4d %10.1f %s" % (
            os.path.basename(row["path"])[:56], row["size"] / 1048576.0,
            row["dex_count"], row["dex_bytes"] / 1048576.0,
            ",".join(row["packer_hits"][:3]) or "-"))

    out = r"C:\Users\20484\Documents\Default Project\tmp\apk_samples.json"
    io.open(out, "w", encoding="utf-8").write(
        json.dumps(rows, ensure_ascii=False, indent=1))
    print("\nwrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
