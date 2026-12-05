# -*- coding: utf-8 -*-
"""在 goto 修复之后重测阴性样本，用阳性对照标定阈值。

阳性对照：tmp/cff_positive.elf —— 16 状态教科书 CFF（ratio 实测 0.3333）
阴性样本：libflutter 的 sub_8A283C / sub_82C590、libsaasCorePlayer 的
          AES_ECB_encrypt / tbEncryptionCipher、libSmartPlayer 若干。

目标是看清判别量的实际分布，而不是继续沿用 0.5 这个凭感觉定的阈值。
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "ops"))
import cli_backends as C  # noqa: E402

FLUTTER = r"frax\phase3\decoded\lib\arm64-v8a\libflutter.so"
SAAS = r"frax\phase3\decoded\lib\arm64-v8a\libsaasCorePlayer.so"
SMART = r"frax\phase3\decoded\lib\arm64-v8a\libSmartPlayer.so"

SAMPLES = [
    ("POS-control",  os.path.join(HERE, "cff_positive.elf"), "0x1000"),
    ("flutter-8A283C", FLUTTER, "0x8a283c"),
    ("flutter-82C590", FLUTTER, "0x82c590"),
    ("flutter-8A2CBC", FLUTTER, "0x8a2cbc"),
    ("saas-AES_ECB_e", SAAS, "0x18100c"),
    ("saas-tbCipher",  SAAS, "0x1ab3e8"),
    ("saas-checkSdk",  SAAS, "0x14c6a0"),
    ("smart-start",    SMART, "start"),
]

KEYS = ("verdict", "block_count", "edges", "cyclomatic", "hub_block",
        "hub_indeg", "only_hub_blocks", "hub_fan_in_ratio",
        "maturity", "mba_qty", "cfg_built")


def main():
    rows = []
    for tag, binary, target in SAMPLES:
        r = C.cli_call("cli-ida", "deobf", {"binary": binary, "target": target})
        j = r.get("json") or {}
        row = {"tag": tag, "ok": r.get("ok"), "target": target}
        for k in KEYS:
            row[k] = j.get(k)
        row["dispatchers"] = len(j.get("dispatchers") or [])
        row["disp_top"] = (j.get("dispatchers") or [{}])[0] if j.get("dispatchers") else None
        op = j.get("opaque_predicates") or {}
        cr = j.get("const_reg_predicates") or {}
        sc = j.get("self_compare") or {}
        row["opaque"] = op.get("count")
        row["const_reg"] = cr.get("count")
        row["self_cmp"] = sc.get("count")
        if not r.get("ok"):
            row["err"] = (j.get("error") or r.get("stderr_tail") or "")[:80]
        rows.append(row)
        print("%-16s ok=%-5s %-9s blk=%-5s indeg=%-4s only_hub=%-5s ratio=%-7s disp=%-3s opq=%s/%s/%s"
              % (tag, row["ok"], row["verdict"], row["block_count"], row["hub_indeg"],
                 row["only_hub_blocks"], row["hub_fan_in_ratio"], row["dispatchers"],
                 row["opaque"], row["const_reg"], row["self_cmp"]))

    out = os.path.join(HERE, "cff_calib.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(rows, fh, ensure_ascii=False, indent=1)
    print("\nwrote", out)


if __name__ == "__main__":
    main()
