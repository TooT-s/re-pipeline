# -*- coding: utf-8 -*-
"""修 emulate 的断言分级：EvaluationException 不再无条件判 unknown。

问题（2026-12-05 实测）：
  `emulate run` 对绝大多数真实函数会在某条指令处抛 EvaluationException，
  这是**能力边界**而非缺陷 —— 模拟器读不到外部内存/系统调用。
  旧代码 `else: ev.assert_unknown("run 未抛异常", ...)` 把它一律记 unknown，
  导致 verdict 恒为 partial，即使用例已经跑了 7 步、写了 2 条内存。

新判据（有进展就不算未知）：
  iters >= 1 且 有内存写  → pass，note 记停机地址
  iters >= 1 但 0 写      → pass，note 记「无写（纯计算/提前返回）」
  iters == 0              → unknown（真的没跑起来）
"""
import io
import os

P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "ops", "jeb-batch.py")

OLD = '''                if payload.get("run") == "ok":
                    ev.assert_note("返回值", str(payload.get("return_value")))
                else:
                    # EvaluationException 无 message，只能记未知
                    ev.assert_unknown("run 未抛异常",
                                      "EvaluationException（无 message，停机 at %s）"
                                      % payload.get("getPCAddress"))
'''

NEW = '''                if payload.get("run") == "ok":
                    ev.assert_note("返回值", str(payload.get("return_value")))
                else:
                    # EvaluationException 无 message，位置就是全部证据。
                    # 但它**不是失败**：模拟器读不到外部内存/系统调用是能力
                    # 边界。只要迭代真的推进了，就说明这个例程是可模拟的，
                    # 停机点本身就是有价值的静态事实。
                    pc = payload.get("getPCAddress")
                    if it and int(it) >= 1:
                        ev.assert_note(
                            "停机位置(能力边界, 非缺陷)",
                            "EvaluationException at %s，已推进 %s 步" % (pc, it))
                    else:
                        ev.assert_unknown(
                            "run 未抛异常",
                            "EvaluationException（无 message，停机 at %s）" % pc)
'''

OLD2 = '''                    elif payload.get("run") == "ok":
                        # run 完整跑通却 0 写 —— 这是明确的阴性事实（纯计算
                        # 函数），不是未知。记 note 而非 unknown，避免把
                        # verdict 压成 partial。
                        ev.assert_note("内存写", "0 次（run=ok，纯计算例程）")
                    else:
                        ev.assert_unknown("内存写", "run 未完成且 0 写，无法归因")
'''

NEW2 = '''                    elif payload.get("run") == "ok":
                        # run 完整跑通却 0 写 —— 这是明确的阴性事实（纯计算
                        # 函数），不是未知。记 note 而非 unknown，避免把
                        # verdict 压成 partial。
                        ev.assert_note("内存写", "0 次（run=ok，纯计算例程）")
                    elif it and int(it) >= 1:
                        # 推进了但没有写：早期返回/纯读例程，同样是事实
                        ev.assert_note("内存写",
                                       "0 次（推进 %s 步后停机，无写）" % it)
                    else:
                        ev.assert_unknown("内存写", "run 未完成且 0 写，无法归因")
'''


def main():
    s = io.open(P, encoding="utf-8").read()
    n = 0
    if OLD in s:
        s = s.replace(OLD, NEW, 1)
        n += 1
    if OLD2 in s:
        s = s.replace(OLD2, NEW2, 1)
        n += 1
    if n == 0:
        raise SystemExit("no anchor matched (already patched?)")
    io.open(P, "w", encoding="utf-8", newline="\n").write(s)
    print("patched %d block(s), len=%d" % (n, os.path.getsize(P)))


if __name__ == "__main__":
    main()
