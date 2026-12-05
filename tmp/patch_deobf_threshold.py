# -*- coding: utf-8 -*-
"""用阳性对照标定出来的双信号替换 hub_fan_in_ratio >= 0.5 的单阈值。

标定表（修复 m_goto 之后实测，见 tmp/cff_calib.json）：
    sample           blk   hub_indeg  only_hub  ratio
    POS(16-state)     51      16         17     0.3333
    flutter-8A283C   163       2          2     0.0123
    flutter-82C590    10       2          0     0.0
    saas-AES_ECB_e     4       1          1     0.25
    saas-tbCipher     40       2          1     0.025
    saas-checkSdk    229       3          1     0.0044
    smart-start       26       2          1     0.0385

真 CFF 的 dispatcher 被「每个状态块一条无条件跳转」指向，所以
hub_indeg 与状态数同阶；任何正常函数的最高入度块只有 1-3 条入边
（循环头 / if 汇合点）。实测分离度 16 vs 3 = 5.3 倍。

ratio 之所以不能当阈值：IDA 把每个 `cmp; b.eq` 对切成独立块，真 CFF 的
16 个状态被膨胀成 51 块，把 17/17 的 goto 覆盖稀释成 0.3333；而原来的
0.5 阈值正是用那个坏掉的 goto 统计凭感觉定的。
"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "ops", "ida-batch.py")

OLD = '''        big = n_blocks >= 20
        payload["verdict"] = (
            "opaque" if (len(opaque) + len(constreg) + len(selfcmp)) > 0 else
            "flat" if (big and payload["hub_fan_in_ratio"] >= 0.5) else
            "clean")
        payload["verdict_basis"] = {
            "blocks>=20": big,
            "hub_fan_in_ratio": payload["hub_fan_in_ratio"],
            "threshold": 0.5,
        }
'''

NEW = '''        # 判定阈值由阳性对照标定，不是凭感觉定的。见
        # reports/deobf-cff-positive-control.md。
        #
        # 真 CFF: 每个状态块末尾一条无条件跳转回到 dispatcher, 所以
        #   hub_indeg == 状态数 (实测 16-state 对照 = 16)
        #   only_hub == 回 hub 的块数 (实测 17)
        # 正常函数: 最高入度块是循环头或 if 汇合点, 入边 1-3 条
        #   flutter-8A283C=2, saas-checkSdk=3, smart-start=2
        # 分离度 16 vs 3。两条都要, 因为单看一条会被「大函数里某个
        # 被多次引用的公共出口」骗过。
        big = n_blocks >= 20
        strong_hub = (payload["hub_indeg"] >= 6 and only_hub >= 6)
        payload["verdict"] = (
            "opaque" if (len(opaque) + len(constreg) + len(selfcmp)) > 0 else
            "flat" if (big and strong_hub) else
            "clean")
        payload["verdict_basis"] = {
            "blocks>=20": big,
            "hub_indeg": payload["hub_indeg"],
            "only_hub_blocks": only_hub,
            "requirement": "hub_indeg>=6 and only_hub>=6",
            "hub_fan_in_ratio": payload["hub_fan_in_ratio"],
            "ratio_note": "仅作报告用, 不作阈值 (IDA 会把 cmp/b.eq 切块, 稀释分母)",
            "calibrated_against": {
                "positive": "tmp/cff_positive.elf 16-state CFF: hub_indeg=16 only_hub=17",
                "negative_max": "flutter/saas/smart: hub_indeg<=3 only_hub<=2",
            },
        }
'''


def main():
    s = io.open(P, encoding="utf-8").read()
    if "判定阈值由阳性对照标定" in s:
        print("already patched")
        return
    if OLD not in s:
        raise SystemExit("anchor not found")
    s = s.replace(OLD, NEW, 1)
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("patched, len=%d" % os.path.getsize(P))


if __name__ == "__main__":
    main()
