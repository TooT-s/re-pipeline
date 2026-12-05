# -*- coding: utf-8 -*-
"""在真实加固样本上跑加密/混淆探测, 验证聚合器的单一动词是否够用。

对每个样本同时调用 `analysis`(JEB DEX 运行时解密)与 `strings`(JEB 静态),
然后比对两边看到的东西 —— 差值就是"只有模拟执行才能拿到"的情报。
"""
import json
import os
import sys

sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import cli_backends as clib  # noqa: E402

SAMPLES = [
    ("squids_packed_c1.apk", "阿里聚安全 libSecShell"),
    ("sui_target_c1.apk", "JEB 改包样本"),
    ("mcp_unlocked_c1.apk", "MCP 解锁样本"),
]


def call(verb, binary, **kw):
    args = {"binary": binary}
    args.update(kw)
    try:
        return clib.cli_call("cli-jeb", verb, args)
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}


def main():
    report = []
    for name, label in SAMPLES:
        path = os.path.join("samples", name)
        if not os.path.isfile(path):
            print("SKIP %s (missing)" % name)
            continue
        print("\n=== %s  (%s) ===" % (name, label))

        an = call("analysis", path)
        a = an.get("json") or an
        cr = (a.get("crypto") or {}) if isinstance(a, dict) else {}
        row = {
            "sample": name,
            "label": label,
            "ok": bool(an.get("ok")),
            "verdict": cr.get("verdict"),
            "event_total": cr.get("event_total"),
            "decrypted_string": cr.get("decrypted_string_count"),
            "decrypted_bytes": cr.get("decrypted_bytes_count"),
            "built_string": cr.get("built_string_count"),
            "reflection": cr.get("unreflected_count"),
            "hosts": cr.get("hosts") or [],
            "note": cr.get("note"),
        }
        print("  verdict     : %s" % row["verdict"])
        print("  events      : %s" % row["event_total"])
        print("  decrypted   : %s strings / %s bytes"
              % (row["decrypted_string"], row["decrypted_bytes"]))
        print("  built/reflect: %s / %s"
              % (row["built_string"], row["reflection"]))
        if row["hosts"]:
            print("  hosts       : %s" % ", ".join(row["hosts"][:4]))
        print("  note        : %s" % row["note"])

        # 关键对照: 解出来的明文在静态 strings 里能不能找到?
        # 找得到 -> 只是静态可见字符串被 JEB 识别成"解密";
        # 找不到 -> 真正的运行时解密, 静态分析完全看不到。
        samples = cr.get("samples") or []
        plaintexts = [s.get("payload") for s in samples
                      if s.get("type") == "DECRYPTED_STRING"
                      and isinstance(s.get("payload"), str)
                      and len(s["payload"]) >= 6]
        if plaintexts:
            st = call("strings", path, limit=0)
            sj = st.get("json") or {}
            static = set()
            for item in (sj.get("strings") or []):
                v = item.get("value") if isinstance(item, dict) else item
                if isinstance(v, str):
                    static.add(v)
            missing = [p for p in plaintexts if p not in static]
            row["static_strings"] = len(static)
            row["decrypted_not_in_static"] = len(missing)
            row["probe_size"] = len(plaintexts)
            print("  static strings: %d" % len(static))
            print("  解出的 %d 条明文里, 静态 strings 找不到的: %d"
                  % (len(plaintexts), len(missing)))
            if missing:
                print("    例: %r" % missing[0][:70])
        report.append(row)

    dst = os.path.join("tmp", "crypto_probe_report.json")
    with open(dst, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    print("\nwrote %s" % dst)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
