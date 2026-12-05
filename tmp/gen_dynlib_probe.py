# -*- coding: utf-8 -*-
"""探针: IApkUnit 上到底有什么方法可以定位 so 库?

官方 MCP 的 find_dynamic_library 接受 (unit_path, library_name) 返回 unit_path,
说明它是「在 APK 里按名字找 so，并把它作为 unit 打开」。要在 headless 脚本里
复刻，必须先知道真实 API 名 —— 逐个 dir() 打印，不猜。
"""
import io
import os
import sys

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "ops", "jebdriver"))

SCRIPT = r'''
# -*- coding: utf-8 -*-
import json, os

def run(ctx):
    out = {}
    binary = os.environ.get("JEB_BINARY", "")
    eng = ctx.getEnginesContext()
    proj = eng.loadProject(binary)
    proj.processArtifact(__import__("java.io", globals(), locals(), ["File"]).File(binary))
    art = proj.getLiveArtifact(0)
    units = art.getUnits()
    out["unit_count"] = len(units)

    def attrs(u):
        return [m for m in dir(u) if not m.startswith("_")]

    apk = None
    for i in range(len(units)):
        u = units[i]
        if "DynamicLibrary" in "".join(attrs(u)) or \
           "lib" in "".join(attrs(u)).lower():
            apk = u
            break

    # 打印每个 unit 的类名 + 与 so/库 相关的方法
    rows = []
    for i in range(len(units)):
        u = units[i]
        ms = attrs(u)
        rel = [m for m in ms if any(k in m.lower() for k in
                                    ("library", "lib", "native", ".so",
                                     "entry", "subunit", "child"))]
        rows.append({"idx": i, "cls": u.__class__.__name__,
                     "name": str(getattr(u, "getName", lambda: "")())[:60],
                     "related": rel[:24]})
    out["units"] = rows

    # IApkUnit 特有 API
    if apk is not None:
        out["apk_cls"] = apk.__class__.__name__
        out["apk_related"] = [m for m in attrs(apk) if any(
            k in m.lower() for k in ("library", "lib", "native", "so"))]
    payload = out
'''

out_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "probe_dynlib_out.json")
with io.open(out_path, "w", encoding="utf-8") as fh:
    fh.write(SCRIPT)
print("wrote jython script to", out_path)
