# -*- coding: utf-8 -*-
"""ghidra 五个读动词的 caps 契约: 一律走聚合器 call, 不直连驱动。

覆盖 2026-12-07 这一批修复:
  classes     此前完全不读 args,  --limit 1 与 --limit 100000 都返回 3 条
  exports     同上
  namespaces  读 limit 但不登记 caps, 返回 1 条 / 真实 117 条而 caps 全 None
  strings     同上, 1 / 4032
  data        同上, 1 / 19664
  datatypes   同上, 1 / 112, 且把 total=554(全部数据类型) 当分母的维度陷阱

判据三条, 每条都针对一种「失败形态看起来正常」:
  C1 caps 不是四个 None      —— 空 caps 等于「无法判断」, 而 verdict 仍 pass
  C2 caps.total == 真值      —— 真值 = 不限量跑一次数出来, 不硬编码
  C3 truncated 方向正确      —— 返回数 < 真值 必须 True, == 必须 False

C2 对 datatypes 特别重要: 它的 payload.total=554 是「全部数据类型」,
而真正被列举的集合只有 112 个 struct。拿 554 当分母会让 truncated 恒 True,
把「112 个全给了」错报成「截了」。这个 gate 会抓出来。
"""
import json
import subprocess
import sys

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

CLIB = "ops/cli_backends.py"
PY = sys.executable
EXE = "corpus/windows/putty.exe"
BIG = 100000

# verb -> payload 里那个列表的字段名
VERBS = {
    "classes": "classes",
    "exports": "exports",
    "namespaces": "namespaces",
    "strings": "strings",
    "data": "data",
    "datatypes": "datatypes",
}

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("  %-28s %s %s" % (name, "PASS" if ok else "FAIL", detail))


def call(verb, limit):
    a = {"binary": EXE}
    if limit is not None:
        a["limit"] = limit
    p = subprocess.run([PY, CLIB, "call", "cli-ghidra", verb, json.dumps(a)],
                       capture_output=True, stdin=subprocess.DEVNULL)
    raw = (p.stdout or b"").decode("utf-8", "backslashreplace")
    i = raw.find("{")
    if i < 0:
        return None, None, raw[:160]
    try:
        d = json.loads(raw[i:])
    except Exception as exc:
        return None, None, "json: %s" % exc
    j = d.get("json") or {}
    return (j.get("payload") or {}), (j.get("caps") or {}), None


def main():
    for verb, key in VERBS.items():
        print("\n== %s ==" % verb)
        plB, capB, err = call(verb, BIG)
        if plB is None:
            check("%s: BIG 可跑" % verb, False, str(err)[:70])
            continue
        truth = len(plB.get(key) or [])
        # 真值必须来自「不限量」, 不能来自 payload 自称的 total ——
        # 那正是被审对象说的话, 用它当判据等于让它自己批改自己。
        plN, capN, _ = call(verb, None)
        pl1, cap1, _ = call(verb, 1)

        check("%s: BIG 真值可测" % verb, truth >= 0, "truth=%d" % truth)

        # C1: caps 不能是四个 None
        nonnull = [v for v in (cap1 or {}).values()
                   if v is not None and not isinstance(v, (list, dict))]
        check("%s: C1 caps 已登记" % verb,
              (cap1 or {}).get("total") is not None
              and (cap1 or {}).get("returned") is not None,
              "caps=%s" % json.dumps(cap1 or {}, separators=(",", ":"))[:56])

        # C2: limit=1 时 caps.total 必须是真值
        check("%s: C2 total==真值" % verb,
              (cap1 or {}).get("total") == truth,
              "caps.total=%r truth=%r" % ((cap1 or {}).get("total"), truth))

        # C3: truncated 方向
        n1 = len(pl1.get(key) or []) if pl1 else None
        want1 = (n1 is not None and truth > 0 and n1 < truth)
        check("%s: C3a limit=1 truncated" % verb,
              (cap1 or {}).get("truncated") is want1,
              "got=%r want=%r (n=%r)" % ((cap1 or {}).get("truncated"), want1, n1))

        if plN is not None:
            nN = len(plN.get(key) or [])
            # ⚠ 原判据是「不限量 => nN == truth 且 truncated=False」,
            # 对 strings/data 假红 —— 它们有默认上限(200 / 100), 不限量时
            # 返回 200/4032 并诚实标 truncated=True。那不是 bug, 是默认值。
            # (和 bn relocs 的默认上限 500 同一类, 见 gate_bn_readside_limit
            #  里 L5 的翻车记录。)
            # 正确判据: truncated 必须与「实际返回数 < 真值」这个事实一致,
            # 无论默认上限是否存在。
            check("%s: C3b 不限量 truncated 与实际一致" % verb,
                  (capN or {}).get("truncated") is (nN < truth),
                  "n=%r truth=%r cap.trunc=%r (默认上限=%s)"
                  % (nN, truth, (capN or {}).get("truncated"),
                     "有" if nN < truth else "无"))

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    total = len(RESULTS)
    print("\n%d passed, %d failed, 0 skipped"
          % (passed, total - passed))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
