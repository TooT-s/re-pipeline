# -*- coding: utf-8 -*-
"""评估 JEB 官方 6 个缺口工具的实际价值（headless 场景）。

不做主观臆断: 每个工具都去读它的 Arguments/Result schema 类，
看它到底返回什么，再判断值不值得实现。
  close_project            -> 我们每条 CLI 都是新进程, 大概率无意义
  get_client_information   -> 客户端信息, 对批处理无价值
  find_dynamic_library     -> **可能很有价值**: 找 APK 里加载的 so
  get_ui_fragment_information -> GUI 专用, headless 无意义
  check_operation / cancel_operation -> 异步任务模型; 我们是一次性进程
"""
import os
import re
import subprocess
import sys
import zipfile

JAR = r"C:\Users\20484\Documents\Default Project\jeb\bin\app\jeb.jar"
JAVAP = r"C:\Program Files\Eclipse Adoptium\jdk-21.0.12.101-hotspot\bin\javap.exe"
PKG = "com.pnfsoftware.jeb.client.mcp.schemas"

WANT = ["CloseProject", "GetClientInformation", "FindDynamicLibrary",
        "GetUiFragmentInformation", "CheckOperation", "CancelOperation",
        "AsyncOperationStarted", "BaseResult"]


def main():
    zf = zipfile.ZipFile(JAR)
    # 上一版用 n.startswith(PKG) 但 PKG 是点号形式、zip 里是斜杠 -> 恒 0 命中。
    # 改成按类名子串筛, 不依赖包路径写法。
    allc = [n[:-6] for n in zf.namelist() if n.endswith(".class")]
    have = [c for c in allc if "/mcp/schemas/" in c]
    print("schema classes in jar:", len(have))

    for w in WANT:
        cand = sorted(c for c in have if os.path.basename(c).startswith(w))
        if not cand:
            # 可能不在 schemas 包, 全局找
            cand = sorted(c for c in allc
                          if os.path.basename(c).startswith(w) and "$" not in c)
        if not cand:
            print("\n[%s] NOT FOUND" % w)
            continue
        for c in cand[:2]:
            full = c.replace("/", ".")
            print("\n" + "=" * 66)
            print(full)
            r = subprocess.run([JAVAP, "-p", "-cp", JAR, full],
                               capture_output=True, text=True,
                               encoding="utf-8", errors="replace")
            body = (r.stdout or "").strip()
            if not body:
                print("   (empty)")
                continue
            for line in body.split("\n"):
                line = line.rstrip()
                if line.startswith("Compiled") or not line.strip():
                    continue
                print("  ", line)

    # FindDynamicLibrary 的实现在哪: 找它的 handler 方法
    print("\n" + "=" * 66)
    print("JebMcpServer: find_dynamic_library / operation 相关方法")
    r = subprocess.run([JAVAP, "-p", "-cp", JAR,
                        "com.pnfsoftware.jeb.client.mcp.JebMcpServer"],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    for line in (r.stdout or "").split("\n"):
        if re.search(r"dynamic|Dynamic|operation|Operation|unpack|Unpack",
                     line):
            print("   ", line.strip()[:150])
    return 0


if __name__ == "__main__":
    sys.exit(main())
