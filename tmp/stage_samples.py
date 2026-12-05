# -*- coding: utf-8 -*-
"""把选中的 APK 复制成多份实验样本，并按需抽出 so 供 IDA/BN 用。

多副本的理由：JEB 的 save 动词曾经原地覆盖输入（已修但保留隔离习惯），
且不同批次实验需要互不干扰的输入。样本放 samples/ 下，命名带用途前缀。
"""
import io
import json
import os
import shutil
import sys
import zipfile

PROJ = r"C:\Users\20484\Documents\Default Project"
SAMPLES = os.path.join(PROJ, "samples")
LIBS = os.path.join(SAMPLES, "_libs")

# (源路径, 目标名, 份数, 用途)
PICKS = [
    (r"C:\Users\20484\Documents\Default Project\17sui\target.apk",
     "sui_target", 2, "已有 1629 条 decompiler-events 基线"),
    (r"C:\Users\20484\Downloads\base7_re\squids.apk",
     "squids_packed", 2, "libSecShell(阿里聚安全) + Flutter，加固样本"),
    (r"C:\Users\20484\Downloads\aap\mcp-unlocked-2.0.5.apk",
     "mcp_unlocked", 2, "改包样本，dex 完整可反编译"),
    (r"C:\Users\20484\Downloads\flutter_samples\LocalSend-arm64v8.apk",
     "localsend", 1, "纯 Flutter AOT，验证无 java 层时的降级"),
]


def main():
    os.makedirs(SAMPLES, exist_ok=True)
    os.makedirs(LIBS, exist_ok=True)
    manifest = []
    enc = []

    for src, name, copies, why in PICKS:
        if not os.path.isfile(src):
            print("SKIP missing:", src)
            continue
        size = os.path.getsize(src) / 1048576.0
        for i in range(1, copies + 1):
            dst = os.path.join(SAMPLES, "%s_c%d.apk" % (name, i))
            if os.path.isfile(dst) and os.path.getsize(dst) == os.path.getsize(src):
                print("HAVE %-42s %.1f MB" % (os.path.basename(dst), size))
            else:
                shutil.copy2(src, dst)
                print("COPY %-42s %.1f MB" % (os.path.basename(dst), size))
            manifest.append({"sample": dst, "src": src, "why": why,
                             "mb": round(size, 1)})

        # 抽 so：只抽 arm64-v8a 里较大的几个，避免爆盘
        try:
            zf = zipfile.ZipFile(src)
        except (zipfile.BadZipFile, OSError):
            continue
        so = [n for n in zf.namelist()
              if n.startswith("lib/arm64-v8a/") and n.endswith(".so")]
        so.sort(key=lambda n: -zf.getinfo(n).file_size)
        for n in so[:4]:
            base = os.path.basename(n)
            dst = os.path.join(LIBS, name + "__" + base)
            if os.path.isfile(dst):
                continue
            try:
                with zf.open(n) as r, open(dst, "wb") as w:
                    shutil.copyfileobj(r, w)
                print("  LIB  %-46s %.1f MB" % (base, os.path.getsize(dst) / 1048576.0))
            except RuntimeError as exc:
                # 实测: 17sui/target.apk 的 libflutter.so 是 zip 加密的
                # (RuntimeError: File ... is encrypted, password required)。
                # 这本身就是一条"加密混淆"证据, 要记录而不是当成故障吞掉。
                enc.append({"sample": name, "entry": n, "error": str(exc)[:120]})
                print("  LIB  ENCRYPTED", base)
            except (KeyError, OSError) as exc:
                print("  LIB  FAIL", base, exc)
        zf.close()
        if so and not enc:
            print("  (no encrypted so in", name + ")")

    if enc:
        print("\n=== 加密条目(证据) ===")
        for e in enc:
            print("  %-16s %s" % (e["sample"], e["entry"]))

    out = os.path.join(PROJ, "tmp", "samples_manifest.json")
    io.open(out, "w", encoding="utf-8").write(
        json.dumps({"samples": manifest, "encrypted_entries": enc},
                   ensure_ascii=False, indent=1))
    print("\nmanifest ->", out)

    # 汇总
    print("\n=== samples/ ===")
    total = 0
    for fn in sorted(os.listdir(SAMPLES)):
        p = os.path.join(SAMPLES, fn)
        if os.path.isfile(p):
            mb = os.path.getsize(p) / 1048576.0
            total += mb
            print("  %-46s %8.1f MB" % (fn, mb))
    print("=== _libs/ ===")
    for fn in sorted(os.listdir(LIBS)):
        p = os.path.join(LIBS, fn)
        if os.path.isfile(p):
            mb = os.path.getsize(p) / 1048576.0
            total += mb
            print("  %-46s %8.1f MB" % (fn, mb))
    print("\ntotal %.1f MB" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
