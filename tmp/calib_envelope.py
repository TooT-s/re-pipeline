# -*- coding: utf-8 -*-
"""验证 deobf 在阳性对照上的 envelope：判据必须被摊开、且判 flat。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import cli_backends as C  # noqa: E402

CASES = [
    ("POS-control", os.path.join(HERE, "cff_positive.elf"), "0x1000"),
    ("neg-flutter", r"frax\phase3\decoded\lib\arm64-v8a\libflutter.so", "0x8a283c"),
]


def main():
    for tag, binary, target in CASES:
        r = C.cli_call("cli-ida", "deobf",
                       {"binary": binary, "target": target, "envelope": True})
        j = r.get("json") or {}
        print("=== %s  ok=%s exit=%s verdict=%s" % (tag, r.get("ok"), r.get("exit"),
                                                    j.get("verdict")))
        for a in (j.get("assertions") or []):
            print("    %-7s %-22s obs=%s" % (a.get("verdict"), str(a.get("claim"))[:22],
                                             str(a.get("observed"))[:110]))
        if not r.get("ok"):
            print("    tail", (r.get("stderr_tail") or "")[:300])


if __name__ == "__main__":
    main()
