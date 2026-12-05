# -*- coding: utf-8 -*-
"""把 round3 报告未完成项 2 与 4 更新为已结案。"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "reports", "reverse-orchestration-round3.md")

OLD_2 = ('| 2 | IDA 判定标准缺阳性对照（无编译器） | **未完成** | 本机仍无 C 编译器，'
         '无法自造「已知被混淆」的对照样本。当前只靠「同一判据在已验证的真 CFF 样本上给高分」'
         '间接校准。 |')
NEW_2 = ('| 2 | IDA 判定标准缺阳性对照（无编译器） | **已结案，并推翻了原判据** | '
         '用纯 stdlib 手写 AArch64 编码器造出 16 状态教科书 CFF（`tmp/mk_cff_pure.py` → '
         '`tmp/cff_positive.elf`，4484 字节 / 97 条指令；keystone 的 arm64 后端不支持后向分支，'
         '故不能用）。**阳性对照暴露了真 bug**：`ops/ida-batch.py:855-862` 只从 `tail.d` 取 '
         '`mop_b`，而 `m_goto` 的 `d` 是 `mop_z`，于是 33 条 goto 边全部丢失 → 真 CFF 被判 '
         '`clean`、`hub_indeg=1`、`dispatchers=[]`。修复（`tmp/patch_deobf_goto.py`）后用 '
         '1 阳性 + 7 阴性标定阈值（`tmp/calib_cff.py` → `tmp/cff_calib.json`）：'
         '真 CFF `hub_indeg=16/only_hub=17`，7 个阴性样本全部 `≤3/≤2`，分离度 5.3 倍。'
         '阈值由 `hub_fan_in_ratio>=0.5` 改为 `hub_indeg>=6 and only_hub>=6`'
         '（`tmp/patch_deobf_threshold.py`），因为 ratio 在小函数上会被块数稀释'
         '（4 块的 AES 单块加密 ratio=0.25，已到真 CFF 0.3333 的 75%）。'
         '**验证：阳性判 `flat`，7 阴性全 `clean`。** 详见 `reports/deobf-cff-positive-control.md`。 |')

OLD_4 = ('| 4 | JEB 优化器性能计数器 / `MasterOptimizerLogCrawler` 未封装 | **未完成** | '
         '`ops/*.py` 里 `MasterOptimizer`/`OptimizerLog`/`perfcounter`/`optimizer_stats` '
         '全部 0 命中。 |')
NEW_4 = ('| 4 | JEB 优化器性能计数器 / `MasterOptimizerLogCrawler` 未封装 | '
         '**已探明：IDA 9.5 的 Python 绑定不导出，无法实现** | '
         '`tmp/probe_optimizer.py` + `tmp/probe_hooks.py` 在 `cli-ida script` 里实测：'
         '`hexrays_version=9.5.0.261026`；`has_get_mba=False` `has_create_mba=False` '
         '`has_set_hexrays_allow_native_optimizers=False`；`Hexrays_Hooks()` 的 `hxe_*` '
         '回调方法**为空列表**（官方绑定未导出 hexrays 回调面）；`microcode_filter_t()` '
         '无法实例化（`ERR accessing abstract class or protected constructor`）。'
         '`MMAT_*` 常量齐全（`MMAT_PREOPTIMIZED=2` … `MMAT_LVARS=8`、`MERR_OK=0` '
         '`MERR_BLOCK=1` `MERR_INTERR=-1` `MERR_LOOP=-36`），而 `cli-ida microcode` '
         '已能输出全部 7 层 `all_levels` + `maturity` + `mba_qty` + `insn_total` —— '
         '**这已是该绑定能提供的上限**，`MasterOptimizerLogCrawler` 无法通过 Python 触达。 |')


def main():
    s = io.open(P, encoding="utf-8").read()
    ch = []
    if OLD_2 in s:
        s = s.replace(OLD_2, NEW_2, 1)
        ch.append("item2")
    if OLD_4 in s:
        s = s.replace(OLD_4, NEW_4, 1)
        ch.append("item4")
    if not ch:
        raise SystemExit("no anchor matched")
    # 头部说明
    s = s.replace(
        "第 1/3/5 条已结案并附证据；第 2/4 条仍未完成；新增第 6 条。",
        "第 1/2/3/4/5/6 条全部结案；其中第 2 条的阳性对照**推翻并重建了 CFF 判据**，"
        "第 4 条探明为「绑定不导出，无法实现」。", 1)
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("updated: %s  len=%d" % (ch, os.path.getsize(P)))


if __name__ == "__main__":
    main()
