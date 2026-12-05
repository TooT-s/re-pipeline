# -*- coding: utf-8 -*-
"""JEB 自带的 MCP server 暴露了哪些工具？

线索: 类名扫描发现 com.pnfsoftware.jeb.client.mcp.schemas 下有
  RunApkUnpackerArguments / RunApkUnpackerResult
  ListDecompilerEventsArguments / ListDecompilerEventsResult
说明 JEB 官方 MCP 已经实现了「脱壳」和「反编译事件」两个工具。

问题: 它还实现了哪些？我的 cli-jeb 有 30 个动词, 与它差在哪？
做法: 反编译 JebMcpServer, 抠出它的 tool 注册表。
"""
import io
import os
import re
import subprocess
import sys
import tempfile
import zipfile

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
JAVAP = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\javap.exe"
TARGET = "com.pnfsoftware.jeb.client.mcp.JebMcpServer"


def main():
    if not os.path.isfile(JAVAP):
        print("missing javap:", JAVAP)
        return 2
    r = subprocess.run([JAVAP, "-p", "-cp", JAR, TARGET],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    if r.returncode != 0:
        print("javap failed:", r.returncode)
        print(r.stderr[:600])
        return 1
    txt = r.stdout
    print("== JebMcpServer members (%d chars) ==" % len(txt))
    print(txt[:6000])

    # 从常量池里抠字符串, 找工具名(通常是 snake_case)
    zf = zipfile.ZipFile(JAR)
    try:
        data = zf.read(TARGET + ".class")
    except KeyError:
        print("class not in jar")
        return 1
    strs = re.findall(rb"[\x20-\x7e]{4,60}", data)
    cand = []
    for s in strs:
        t = s.decode("ascii", "ignore")
        if re.fullmatch(r"[a-z][a-z0-9_]{3,40}", t):
            cand.append(t)
    uniq = sorted(set(cand))
    print("\n== snake_case string constants (%d) ==" % len(uniq))
    for t in uniq:
        print("   ", t)
    return 0


if __name__ == "__main__":
    sys.exit(main())
