# -*- coding: utf-8 -*-
"""修 deobf 的 CFF 判据：`m_goto` 的跳转目标从 succset 回填。

阳性对照暴露的真 bug（2026-12-05）：
  用纯手写编码器造了一个教科书级 CFF（16 状态、dispatcher 在 0x1000、
  每个状态块 `b 0x1000` 跳回），IDA 判出来是 `clean`：
      tail_hist = {"m_goto": 33, "m_jcnd": 16}
      hub_indeg = 1   dispatchers = []   hub_fan_in_ratio = 0.0
  原因在 ops/ida-batch.py:855-862 —— 只有 `tail.d.t == mop_b` 才记
  jtargets，而 m_goto 的 d 是 mop_z（代码注释自己都写了「退回 succ」），
  于是一条 m_goto 都没进 jtargets。CFF 的全部结构价值就是那 33 条后向
  goto，全被丢掉 → 判据对真 CFF 完全失效。

修法：m_goto 用 succset[0] 回填 jtargets（m_goto 恰好 1 个后继）。
"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "ops", "ida-batch.py")

OLD = '''            if opc in _JUMPS or opc == ida_hexrays.m_goto:
                try:
                    if tail.d is not None and int(tail.d.t) == ida_hexrays.mop_b:
                        row["jump_target"] = int(tail.d.b)
                        jtargets[row["jump_target"]] = jtargets.get(row["jump_target"], 0) + 1
                except Exception:
                    pass
'''

NEW = '''            if opc in _JUMPS or opc == ida_hexrays.m_goto:
                tgt = None
                try:
                    if tail.d is not None and int(tail.d.t) == ida_hexrays.mop_b:
                        tgt = int(tail.d.b)
                except Exception:
                    tgt = None
                # m_goto 的 d 是 mop_z（不是 mop_b），跳转目标只存在于
                # succset 里 —— 早期版本漏了这一步，导致**所有** goto 边
                # 都不进 jtargets。CFF 的 dispatcher 恰恰只被 goto 指向
                # （状态块末尾一条 `b dispatcher`），于是判据对真 CFF 完全
                # 失效：阳性对照（16 状态教科书 CFF）实测被判 clean、
                # hub_indeg=1、dispatchers=[]。见 tmp/cff_positive.elf。
                if tgt is None and len(succ) == 1:
                    tgt = succ[0]
                if tgt is not None:
                    row["jump_target"] = tgt
                    jtargets[tgt] = jtargets.get(tgt, 0) + 1
'''


def main():
    s = io.open(P, encoding="utf-8").read()
    if "m_goto 的 d 是 mop_z（不是 mop_b）" in s:
        print("already patched")
        return
    if OLD not in s:
        raise SystemExit("anchor not found")
    s = s.replace(OLD, NEW, 1)
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("patched, len=%d" % os.path.getsize(P))


if __name__ == "__main__":
    main()
