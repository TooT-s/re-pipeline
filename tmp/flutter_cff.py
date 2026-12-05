# -*- coding: utf-8 -*-
"""libflutter 的 sub_8A2CBC / sub_82C5B0：确认是否为弱控制流平坦化(CFF)。

判定标准（来自 reports/reverse-orchestration-round3.md 2.2 节）：
  - 真正的 CFF：有一个 dispatcher 块，其后继数 = 状态变量取值数，
    且 hub_fan_in_ratio 高（大量块汇入同一 hub）。
  - 弱 CFF / 假阳性：hub 入度 1、dispatcher 为空、只有普通 switch。
cli-ida deobf 直接给出 dispatchers / hub_block / hub_indeg / hub_fan_in_ratio。
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
import cli_backends as C  # noqa: E402

CASES = [
    ("libflutter(a64)", r"frax\phase3\decoded\lib\arm64-v8a\libflutter.so", "0x8a2cbc"),
    ("libflutter(a64)", r"frax\phase3\decoded\lib\arm64-v8a\libflutter.so", "0x82c5b0"),
]


def main():
    out = []
    for tag, so, ea in CASES:
        if not os.path.isfile(so):
            print("%-16s %-10s MISSING %s" % (tag, ea, so))
            continue
        r = C.cli_call("cli-ida", "deobf", {"binary": so, "target": ea})
        j = r.get("json") or {}
        rec = {
            "tag": tag, "ea": ea, "ok": r.get("ok"),
            "name": j.get("name"),
            "hexrays": j.get("hexrays"),
            "cfg_built": j.get("cfg_built"),
            "block_count": j.get("block_count"),
            "edges": j.get("edges"),
            "cyclomatic": j.get("cyclomatic"),
            "mba_qty": j.get("mba_qty"),
            "dispatchers": j.get("dispatchers"),
            "hub_block": j.get("hub_block"),
            "hub_indeg": j.get("hub_indeg"),
            "hub_fan_in_ratio": j.get("hub_fan_in_ratio"),
            "opaque_predicates": (j.get("opaque_predicates") or {}).get("count"),
            "const_reg_predicates": (j.get("const_reg_predicates") or {}).get("count"),
            "self_compare": (j.get("self_compare") or {}).get("count"),
            "tail_hist": j.get("tail_hist"),
        }
        out.append(rec)
        print("%-16s %-10s name=%s" % (tag, ea, rec["name"]))
        print("   blocks=%-5s edges=%-5s cyclomatic=%-4s mba=%s"
              % (rec["block_count"], rec["edges"], rec["cyclomatic"], rec["mba_qty"]))
        print("   dispatchers=%s hub=%s indeg=%s fan_in_ratio=%s"
              % (rec["dispatchers"], rec["hub_block"], rec["hub_indeg"],
                 rec["hub_fan_in_ratio"]))
        print("   opaque=%s const_reg=%s self_cmp=%s"
              % (rec["opaque_predicates"], rec["const_reg_predicates"],
                 rec["self_compare"]))
    json.dump(out, open(r"tmp\flutter_cff.json", "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)
    print("wrote tmp\\flutter_cff.json")


if __name__ == "__main__":
    main()
