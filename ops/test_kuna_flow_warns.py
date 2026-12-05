# -*- coding: utf-8 -*-
"""kuna-batch 的 flow-warning 判据回归测试。

为什么单独测这一个函数：`_flow_warns` 决定"这份伪代码算不算可信"。
判错的代价不对称——
  · 漏判（把 unmapped-flow 当没事）：下游把一份控制流跑偏的伪代码当事实读，
    看不出问题，等于证据链断在最上游。
  · 误判（把 branch-flip / no-return 也算上）：几乎每个真实函数都会被判
    unknown，断言不再有区分力，等于白写。
所以两类都要用真实样本钉住。

素材全部来自实测（kuna 1.1014）：
  · GoReSym.EXE 的 internal/abi.BoundsDecode → branch-flip×2 + no-return，必须放行
  · jt.bin / jt-ovl.bin 的双段跳转表      → unmapped-flow，必须拦下

跑法：D:/python.exe ops/test_kuna_flow_warns.py
"""
import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load():
    spec = importlib.util.spec_from_file_location(
        "kuna_batch", HERE / "kuna-batch.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- 真实观测到的 warning 片段（照抄 kuna 的 JSON，只留判据用到的字段）----
BF = {"kind": "branch-flip",
      "message": "branchflip: flipped negated guard for linearity "
                 "(positive condition, if/else arms swapped)",
      "line": 12, "address": 5368713417}
NR = {"kind": "no-return", "message": "Subroutine does not return",
      "line": 30, "address": 5368713540}
UF = {"kind": "unmapped-flow",
      "message": "Function flow reaches unmapped memory: "
                 "r0x000180000845 flows to r0x000189b90066"}

CASES = [
    # (说明, 输入, 期望条数)
    ("真实 Go 函数：branch-flip + no-return 不该被算成控制流失效", [BF, BF, NR], 0),
    ("真实跳转表样本：unmapped-flow 必须被拦下", [UF], 1),
    ("两者混杂时只数 unmapped-flow", [BF, UF, NR], 1),
    ("unsupported-* 前缀也算（未来 kind 扩展）",
     [{"kind": "unsupported-vector"}, {"kind": "unsupported-crypto"}], 2),
    ("空列表", [], 0),
    ("None", None, 0),
    ("非 dict 元素被跳过", [None, "oops", 42, UF], 1),
    ("缺 kind 字段不炸", [{"message": "no kind here"}], 0),
    ("kind 为 None 不炸", [{"kind": None}], 0),
    ("kind 大小写敏感：Unmapped-Flow 不算（kuna 实际全小写）",
     [{"kind": "Unmapped-Flow"}], 0),
    ("前缀精确：unmapped-flows 也命中（startswith 语义）",
     [{"kind": "unmapped-flows"}], 1),
    ("相近但不该命中：flip-unmapped 不是前缀", [{"kind": "flip-unmapped"}], 0),
]


def main():
    mod = _load()
    fn = getattr(mod, "_flow_warns", None)
    if fn is None:
        print("FAIL: kuna-batch.py 里没有 _flow_warns")
        return 1

    passed = failed = 0
    for desc, inp, want in CASES:
        try:
            got = fn(inp)
            n = len(got)
        except Exception as exc:                       # noqa: BLE001
            print(f"FAIL  {desc}\n      raised {type(exc).__name__}: {exc}")
            failed += 1
            continue
        if n == want:
            passed += 1
            print(f"ok    {desc}  (n={n})")
        else:
            failed += 1
            print(f"FAIL  {desc}\n      want n={want}, got n={n}")

    print(f"\n共 {len(CASES)}：passed {passed}，failed {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
