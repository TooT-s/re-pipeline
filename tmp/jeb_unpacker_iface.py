# -*- coding: utf-8 -*-
"""JEB 脱壳的真实入口: 读 IGenericUnpacker 接口 + 官方 MCP 的 unpacker 实现。

关键问题:
  1. IGenericUnpacker 的接口方法是什么(怎么调)?
  2. 谁实现它? jar 里没有别的 Unpacker 类, 说明实现要么在插件里,
     要么 MCP 通过其它路径做脱壳 —— 必须查清, 不能猜。
"""
import io
import os
import subprocess
import sys

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
JAVAP = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\javap.exe"

TARGETS = [
    "com.pnfsoftware.jeb.core.units.code.android.IGenericUnpacker",
    "com.pnfsoftware.jeb.client.mcp.schemas.RunApkUnpackerArguments",
    "com.pnfsoftware.jeb.client.mcp.schemas.RunApkUnpackerResult",
]


def main():
    for t in TARGETS:
        print("\n" + "=" * 70)
        print(t)
        print("=" * 70)
        r = subprocess.run([JAVAP, "-p", "-cp", JAR, t],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace")
        out = (r.stdout or "").strip()
        if not out:
            print("  (no output; rc=%d) %s" % (r.returncode, (r.stderr or "")[:200]))
            continue
        for line in out.split("\n"):
            print(" ", line.rstrip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
