# -*- coding: utf-8 -*-
"""通过 cli-ida 反编译若干目标并把 pseudocode 落到文件（不打印全文到 stdout）。"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import cli_backends as C  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
OUT = os.path.join(HERE, "ida_out")


def one(target, tag):
    r = C.cli_call("cli-ida", "decompile",
                   {"binary": SO, "target": target})
    j = r.get("json") or {}
    code = j.get("pseudocode") or ""
    name = j.get("name") or "?"
    p = os.path.join(OUT, "%s.txt" % tag)
    io.open(p, "w", encoding="utf-8", newline="\n").write(
        "// target=%s name=%s ea=%s lines=%s\n\n%s"
        % (target, name, j.get("ea"), j.get("lines"), code))
    return {"tag": tag, "target": target, "ok": r.get("ok"),
            "name": name, "ea": j.get("ea"), "lines": j.get("lines"),
            "chars": j.get("chars"),
            "head": code[:200].replace("\n", " "),
            "file": p}


def main():
    os.makedirs(OUT, exist_ok=True)
    targets = [
        ("0x14bf10", "ctor"),
        ("_ZN14licenseManager17staticCheckPremiumEv", "staticCheckPremium"),
        ("_ZN14licenseManager8checkSdkERKNSt6__ndk112basic_stringIcNS0_11char_"
         "traitsIcEENS0_9allocatorIcEEEE", "checkSdk"),
        ("_ZN14licenseManager17printBusinessInfoEi", "printBusinessInfo"),
    ]
    res = []
    for t, tag in targets:
        try:
            res.append(one(t, tag))
        except Exception as ex:
            res.append({"tag": tag, "target": t, "error": str(ex)[:200]})
    print(json.dumps(res, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
