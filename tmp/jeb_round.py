# -*- coding: utf-8 -*-
"""JEB 新一轮检查：验证此前未实际调用过的动词。"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
import cli_backends as C  # noqa: E402

SO = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
APK = r"samples\squids_packed_c1.apk"

TESTS = [
    ("version",     {"binary": SO}),
    ("info",        {"binary": SO}),
    ("types",       {"binary": SO, "limit": 8}),
    ("hierarchy",   {"binary": SO, "target": "_ZN14licenseManagerC1Ev"}),
    ("method-info", {"binary": SO, "target": "0x14fa9c"}),
    ("overrides",   {"binary": SO, "target": "_ZN14licenseManager11checkPluginERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE"}),
    ("disasm",      {"binary": SO, "target": "0x14fa9c", "limit": 12}),
    ("find-dynamic-library", {"binary": SO, "limit": 10}),
]


def main():
    out = []
    for verb, args in TESTS:
        try:
            r = C.cli_call("cli-jeb", verb, args)
        except Exception as ex:
            out.append({"verb": verb, "exception": "%s: %s" % (type(ex).__name__, ex)})
            print("%-22s EXC %s" % (verb, ex))
            continue
        j = r.get("json") or {}
        keys = list(j.keys())[:10] if isinstance(j, dict) else type(j).__name__
        out.append({"verb": verb, "ok": r.get("ok"), "stage": r.get("stage"),
                    "error": r.get("error"), "keys": keys})
        print("%-22s ok=%-5s stage=%-10s keys=%s"
              % (verb, r.get("ok"), r.get("stage"), keys))
        if r.get("error"):
            print("     err:", str(r.get("error"))[:200])
    json.dump(out, open(r"tmp\jeb_round.json", "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
