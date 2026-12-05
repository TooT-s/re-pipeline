# -*- coding: utf-8 -*-
"""按正确的 mangled 名反编译 licenseManager / KeyManager 的关键函数到文件。"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import cli_backends as C  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
OUT = os.path.join(HERE, "ida_out")

T = [
    ("checkSdk", "0x14c6a0"),
    ("staticCheckPremium", "0x14c160"),
    ("checkPremium", "0x1503e0"),
    ("getLicenseKey", "0x151a88"),
    ("checkPlugin", "0x14fa9c"),
    ("KeyManager_Init2", "0x1a5768"),
    ("getDrmMagicKey", "0x1a624c"),
    ("getEncryptFileKey", "0x1a5ba4"),
]


def main():
    os.makedirs(OUT, exist_ok=True)
    res = []
    for tag, addr in T:
        r = C.cli_call("cli-ida", "decompile",
                       {"binary": SO, "target": addr})
        j = r.get("json") or {}
        code = j.get("pseudocode") or ""
        p = os.path.join(OUT, "%s.txt" % tag)
        io.open(p, "w", encoding="utf-8", newline="\n").write(
            "// target=%s ok=%s name=%s ea=%s lines=%s\n\n%s\n"
            % (addr, r.get("ok"), j.get("name"), j.get("ea"),
               j.get("lines"), code or (r.get("stderr_tail") or "")))
        res.append({"tag": tag, "addr": addr, "ok": r.get("ok"),
                    "name": j.get("name"), "ea": j.get("ea"),
                    "lines": j.get("lines"), "chars": j.get("chars"),
                    "file": p})
    print(json.dumps(res, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
