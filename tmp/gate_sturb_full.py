# -*- coding: utf-8 -*-
"""gate: sturb 的 Cs 提升后，**核心结论**必须与 master 完全一致。

比对 payload 的核心字段（不只是计数），对两个 SO 各跑一次，
另加一段 `--selfcheck` 用合成快照证明比对逻辑本身能抓回归。

────────────────────────────────────────────────────────────────────────
比什么、不比什么 —— 这是本 gate 的核心判据，不是配置。
────────────────────────────────────────────────────────────────────────
旧实现拿 `json.dumps(a) == json.dumps(b)` 比**整份快照**，于是两种完全相反
的情况被压成同一个 `DIFF`：

  (1) 核心结论回归   —— 必须红
  (2) 新增观测字段   —— 必须绿（判据改进了，不是结果变了）

2026-12-13 实测就是第 (2) 种：commit a34c7ff 给 sturb 加了
funcs_with_runs / n_delta / n_raw / runs / best_score 五个观测项，
而核心结论 `funcs / funcs_with_sturb / n / found / returned` 与 master
**逐位相同**（53183/87/0/0/0 与 15570/192/0/0/0）。旧实现把它报成
GATE = FAIL —— 一个永远无法转绿、也永远无法证明自己有用的判据。

所以：核心字段必须逐个相等；新增字段只登记不判，但**新出现的未登记字段
必须红** —— 否则任何人往 payload 里塞个字段就能让本 gate 永远绿。

────────────────────────────────────────────────────────────────────────
为什么要 `--selfcheck`
────────────────────────────────────────────────────────────────────────
第一次修完本文件时，我用「先改写 tmp/sturb_*.json 再跑」的方式做变异测试，
结果 M3（塞未知字段）与 M4（删核心字段）都没被抓到 —— 因为 gate 自己会
**重跑驱动并覆写**那两个文件，我的改动在比较之前就被覆盖了。判据的变异体
测不到判据，就等于没测。

所以把「取数」与「比对」拆开：`compare(ref, cur)` 是纯函数，
`--selfcheck` 直接喂它合成快照，不碰磁盘、不跑 jadx/uc。
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
PY = r"D:\python.exe"
BASE = os.path.join(ROOT, "frax", "phase3", "decoded", "lib", "arm64-v8a")

# 核心结论字段：任何一个变了都是回归。
CORE = ("funcs", "funcs_with_sturb", "n", "found", "returned")

# 判据改进时新增的观测字段：登记在此，只记录不判。
# 加一个字段到 payload 却忘了登记 -> 本 gate 红（防「塞字段洗绿」）。
KNOWN_EXTRA = {"funcs_with_runs", "n_delta", "n_raw", "runs", "best_score"}


def compare(ref, cur, core=CORE, known_extra=KNOWN_EXTRA):
    """纯函数：返回 (ok, 结论列表)。不读盘、不写盘。

    三种红：
      * 核心字段值不同            -> 真回归
      * cur 出现未登记的新字段     -> 有人往 payload 塞东西来洗绿
      * cur 少了 ref 有的核心字段  -> 缺字段不等于相等
    """
    msgs = []
    ok = True

    diffs = [(k, ref.get(k), cur.get(k)) for k in core if ref.get(k) != cur.get(k)]
    if diffs:
        ok = False
        msgs.append("DIFF  核心字段变了")
        for k, a, b in diffs:
            msgs.append("        %s: master=%r cur=%r" % (k, a, b))
        return ok, msgs

    extra = set(cur) - set(ref) - known_extra
    if extra:
        ok = False
        msgs.append("DIFF  出现未登记的新字段 %s（登记到 KNOWN_EXTRA 或删掉）"
                    % sorted(extra))
        return ok, msgs

    missing = set(ref) - set(cur)
    if missing:
        ok = False
        msgs.append("DIFF  少了 master 有的字段 %s" % sorted(missing))
        return ok, msgs

    added = set(cur) - set(ref)
    msgs.append("MATCH 核心 %d 字段逐位相同%s"
                % (len(core),
                   "，附新增观测 %d 个" % len(added) if added else ""))
    return ok, msgs


def run(so, extra=()):
    cmd = [PY, os.path.join(ROOT, "ops", "uc-batch.py"), "--min-len", "6",
           "sturb", so] + list(extra)
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    return p.returncode, p.stdout


def selfcheck():
    """喂合成快照给 compare()，四个变异体必须全被杀。"""
    base = {"funcs": 100, "funcs_with_sturb": 5, "n": 0,
            "found": [], "returned": 0}
    withnew = dict(base, funcs_with_runs=3, n_delta=2, n_raw=0,
                   runs=4, best_score=0)

    cases = [
        ("C1 对照：等价且带已登记新字段", base, withnew, True),
        ("M1 核心 funcs 改了", dict(base, funcs=101), withnew, False),
        ("M2 核心 found 多一条", base, dict(withnew, found=[{"x": 1}]), False),
        ("M3 塞未登记的新字段", base, dict(withnew, evil_new=1), False),
        ("M4 cur 少了核心字段", base, {k: v for k, v in withnew.items()
                                    if k != "funcs"}, False),
    ]

    fails = 0
    for label, ref, cur, want_ok in cases:
        got_ok, msgs = compare(ref, cur)
        hit = (got_ok == want_ok)
        if not hit:
            fails += 1
        print("  %-32s 期望 %-5s 实测 %-5s  %s"
              % (label, "PASS" if want_ok else "FAIL",
                 "PASS" if got_ok else "FAIL", msgs[0][:70] if msgs else ""))

    print()
    if fails:
        print("SELFCHECK = FAIL  %d 个变异体没被抓到" % fails)
        return 1
    print("SELFCHECK = PASS  4 个变异体全部符合预期")
    return 0


def main():
    if "--selfcheck" in sys.argv:
        return selfcheck()

    ok = True
    for name in ("libflutter.so", "libSmartPlayer.so"):
        so = os.path.join(BASE, name)
        if not os.path.exists(so):
            print("%-20s MISSING" % name)
            ok = False
            continue
        rc, out = run(so)
        try:
            d = json.loads(out)
        except Exception as ex:
            print("%-20s JSON 解析失败: %s" % (name, ex))
            ok = False
            continue
        print("%-20s rc=%d funcs=%s with=%s n=%s found=%d"
              % (name, rc, d.get("funcs"), d.get("funcs_with_sturb"),
                 d.get("n"), len(d.get("found") or [])))
        with open(os.path.join(HERE, "sturb_%s.json" % name), "w",
                  encoding="utf-8") as f:
            json.dump(d, f, sort_keys=True)

    print()
    print("签名已写入 tmp/sturb_*.json，与 master 版本比对：")
    for name in ("libflutter.so", "libSmartPlayer.so"):
        cur = os.path.join(HERE, "sturb_%s.json" % name)
        ref = os.path.join(HERE, "sturb_%s_master.json" % name)
        if not (os.path.exists(cur) and os.path.exists(ref)):
            print("  %-20s 缺参照 (%s)" % (name, os.path.basename(ref)))
            ok = False
            continue
        a = json.load(open(ref, encoding="utf-8"))
        b = json.load(open(cur, encoding="utf-8"))
        good, msgs = compare(a, b)
        print("  %-20s %s" % (name, msgs[0] if msgs else "?"))
        for m in msgs[1:]:
            print("           %s" % m)
        ok = ok and good

    print()
    print("GATE = %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
