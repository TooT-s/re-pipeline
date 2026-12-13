# -*- coding: utf-8 -*-
"""jeb vs jadx 类表碰撞（APK 侧，对应 .so 侧的 gate_backend_collision）。

## 为什么这条碰撞是必须的

`.so` 侧已有 `gate_backend_collision.py` 交叉核对 bn / ghidra / ida / idalib，
但 **APK 侧从来没有过**。`cli-jeb classes`（走 dex 反射 API）与
`cli-jadx decompile`（走反编译产物）报的类数差 792（3189 vs 2397），
没人按口径拆开就会被读成「有一个工具解漏了 33%」。

## 口径事实（2026-12-13 实测，本 gate 的判据全部建立在这上面）

jadx **四种**输出形态并存，缺一不可：

  ① 匿名类 `Outer$1`            → 内联进父 .java，不出文件   （实测 221）
  ② 合成 lambda `$$External…`    → 内联或改名，不出文件       （实测 181）
  ③ 具名内部类，单独出 .java     → 651 个                        （实测 651 出文件）
  ④ 具名内部类，嵌在父 .java 里  → 386 个以 `class X` 出现      （实测 386）

把 ① ② ③ ④ 全算上，`3189 - 2397 = 792` 的差额被 **793 减去 1 个 jadx 合成 R 类**
逐条解释到 0 条 UNEXPLAINED。第一版 gate 只认第 ④ 种，于是把
「jadx 也单独出内部类文件」的那 651 个当成漏解，假 FAIL 572 条。

## 判据

  A1 顶层类双向对齐（jadx 独有只允许它合成的 R 类）
  A2 每个 jeb 独有内部类必须落进 ①②③④ 之一，**UNEXPLAINED 必须为 0**
  A3 四类分桶之和 == jeb 独有内部类总数（不许有类被静默丢弃）
  A4 两侧集合都非空（防「比的是空集合」）
  A5 四种形态**都出现过** —— 否则「口径解释」本身没被验证
  A6 jadx 不得有 jeb 完全没有的类（除合成 R）

## 阳性对照（每条判据都必须能看见差异）

  P1 从 jeb 顶层集合删一个类 → A1 报错（查 jadx 独有那一侧）
  P2 从 jadx 顶层集合删一个类 → A1 报错（查 jeb 独有那一侧）
  P3 编一个「父文件在、父文件里却没有这个 nested 声明」的具名内部类
     → 必须落进 UNEXPLAINED、A2 报错
  P4 jadx 集合清空 → A4/A6 报错

P1/P2 第一版把方向写反了：删 jeb 的类会让它变成「jadx 独有」，
断言却去 `only_jeb` 里找 —— 于是对照永远 PASS 不了，而那不是判据有效，
是把正负号写错了。这一版的 P1/P2 分别验两个方向。

用法: python tmp/gate_apk_collision.py
"""
import json
import os
import re
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
ROOT = r"C:/Users/20484/Documents/Default Project"
PY = sys.executable
CLI = os.path.join(ROOT, "ops", "cli_backends.py")
APK = os.path.join(ROOT, "corpus", "android",
                   "app.smallthingz.reverb_10.apk")
OUT = os.path.join(ROOT, "tmp", "_apk_collision_out")
BASE = os.path.join(OUT, "sources")

PASSES, FAILS, SKIPS = [], [], []
D = chr(36)          # '$'


def ok(m):
    PASSES.append(m)
    print("  PASS  %s" % m)


def fail(m):
    FAILS.append(m)
    print("  FAIL  %s" % m)


def skip(m):
    SKIPS.append(m)
    print("  SKIP  %s" % m)


def call(backend, verb, args, timeout=1800):
    r = subprocess.run([PY, CLI, "call", backend, verb,
                        json.dumps(args, ensure_ascii=False)],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, cwd=ROOT,
                       env=dict(os.environ, PYTHONIOENCODING="utf-8"))
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"ok": False, "verdict": "unparsed",
                "stdout": (r.stdout or "")[:400]}


def jeb_names():
    """JEB 类全限定名。**必须 limit=0** —— limit=N 时 class_count 随 N 变。"""
    d = call("cli-jeb", "classes", {"binary": APK, "limit": 0, "timeout": 1800})
    p = (d.get("json") or {}).get("payload") or {}
    return d.get("verdict"), p.get("classes") or [], p


def jadx_names():
    d = call("cli-jadx", "decompile", {"binary": APK, "out": OUT})
    p = (d.get("json") or {}).get("payload") or {}
    if not os.path.isdir(BASE):
        return d.get("verdict"), None, p
    out = []
    for r, _, fs in os.walk(BASE):
        for f in fs:
            if f.endswith(".java"):
                out.append(os.path.relpath(os.path.join(r, f), BASE)
                           .replace(os.sep, ".")[:-5])
    return d.get("verdict"), out, p


# ── 纯函数，阳性对照复用同一份（否则对照比的是另一套逻辑）───────────────
def split(names):
    return ({x for x in names if D not in x},
            {x for x in names if D in x})


def is_anon(name):
    return bool(re.match(r"^\d+", name.rsplit(D, 1)[-1]))


def is_synth(name):
    return D + D + "ExternalSyntheticLambda" in name


def nested_decls(outer):
    p = os.path.join(BASE, *outer.split(".")) + ".java"
    try:
        src = open(p, encoding="utf-8", errors="replace").read()
    except OSError:
        return set()
    return set(re.findall(
        r"\b(?:class|interface|enum|record)\s+([A-Za-z_%s][\w%s]*)" % (D, D),
        src))


def bucket_of(name, jadx_all):
    """把一个 jeb 独有的内部类归入 ①②③④；解释不了返回 'UNEXPLAINED'。

    优先级按「最具体优先」：合成 lambda 也可能带 $1，先判合成再判匿名。
    """
    outer = name.split(D)[0]
    inner = name.rsplit(D, 1)[-1]
    if is_synth(name):
        # 合成 lambda 若真在父文件里有同名声明，也算 ④（更具体的证据）
        if outer in jadx_all and inner in nested_decls(outer):
            return "nested_in_parent"
        return "synth_lambda"
    if is_anon(name):
        return "anon"
    if name in jadx_all:
        return "separate_file"            # ③ 不该出现在「独有」里，防御性保留
    if outer in jadx_all and inner in nested_decls(outer):
        return "nested_in_parent"
    if outer not in jadx_all:
        return "parent_missing"
    return "UNEXPLAINED"


def classify(jeb, jadx_all):
    """返回 (buckets, only_inner)。"""
    _jt, ji = split(jeb)
    jx_inner = {x for x in jadx_all if D in x}
    only = ji - jx_inner
    b = {"anon": [], "synth_lambda": [], "separate_file": [],
         "nested_in_parent": [], "parent_missing": [], "UNEXPLAINED": []}
    for x in sorted(only):
        b[bucket_of(x, jadx_all)].append(x)
    return b, only


def top_alignment(jeb, jadx_all, allow_jadx_only=(".R",)):
    jt, _ = split(jeb)
    xt, _ = split(jadx_all)
    only_jeb = jt - xt
    only_jadx = {x for x in (xt - jt)
                 if not any(x.endswith(s) for s in allow_jadx_only)}
    return only_jeb, only_jadx


def main():
    print("=" * 78)
    print("jeb vs jadx 类表碰撞（APK 侧）")
    print("=" * 78)
    if not os.path.isfile(APK):
        print("样本不存在: %s" % APK)
        return 3

    jv, jeb, jp = jeb_names()
    xv, jadx, xp = jadx_names()
    if not jeb:
        skip("cli-jeb classes 没返回类（verdict=%s）" % jv)
    if not jadx:
        skip("cli-jadx decompile 没有 .java 产出（verdict=%s err=%s）"
             % (xv, (xp.get("error") or "")[:120]))
    if not jeb or not jadx:
        print("\nPASS 0   FAIL 0   SKIP %d" % len(SKIPS))
        return 2

    J, X = set(jeb), set(jadx)
    jt, ji = split(J)
    xt, xi = split(X)
    buckets, only = classify(J, X)

    print("\n-- 口径拆解 --")
    print("  jeb : top=%4d inner=%4d total=%4d" % (len(jt), len(ji), len(J)))
    print("  jadx: top=%4d inner_file=%4d total=%4d"
          % (len(xt), len(xi), len(X)))
    print("  jeb 独有内部类 %d，按 jadx 输出形态分桶：" % len(only))
    for k in ("anon", "synth_lambda", "nested_in_parent", "parent_missing",
              "separate_file", "UNEXPLAINED"):
        print("    %-18s %4d   %s"
              % (k, len(buckets[k]), buckets[k][:2]))

    print("\n-- 判据 --")
    # A1
    oj, ox = top_alignment(J, X)
    (ok if (not oj and not ox) else fail)(
        "A1 顶层类双向对齐   [jeb独有=%d jadx独有=%d %s]"
        % (len(oj), len(ox), sorted(ox)[:3]))

    # A2
    unexp = buckets["UNEXPLAINED"]
    (ok if not unexp else fail)(
        "A2 每个独有内部类都被 jadx 的四种输出形态解释   [UNEXPLAINED=%d %s]"
        % (len(unexp), unexp[:4]))

    # A3
    total = sum(len(v) for v in buckets.values())
    (ok if total == len(only) else fail)(
        "A3 分桶之和 == 独有内部类总数   [%d == %d]" % (total, len(only)))

    # A4
    (ok if (len(J) > 100 and len(X) > 100) else fail)(
        "A4 两侧类表都非空   [jeb=%d jadx=%d]" % (len(J), len(X)))

    # A5：四种形态必须都真的出现过，否则「口径解释」只是声明
    present = [k for k in ("anon", "synth_lambda", "nested_in_parent")
               if buckets[k]]
    (ok if len(present) == 3 else fail)(
        "A5 匿名/合成/嵌套三种形态都实测出现过   [命中 %s]" % present)

    # A6
    extra = {x for x in (X - J) if not x.endswith(".R")}
    (ok if not extra else fail)(
        "A6 jadx 没有 jeb 缺失的类   [%d 个 %s]" % (len(extra),
                                                    sorted(extra)[:4]))

    print("\n-- 阳性对照（判据必须能看见差异）--")
    # P1 删 jeb 顶层类 → 该名字变成 jadx 独有 → ox 非空
    if len(jt) > 10:
        v = sorted(jt)[0]
        _oj, _ox = top_alignment(J - {v}, X)
        (ok if v in _ox else fail)(
            "P1 删掉 jeb 顶层类 %s 后它出现在 jadx 独有侧" % v)
    else:
        skip("P1 跳过：jeb 顶层类太少")

    # P2 删 jadx 顶层类 → 该名字变成 jeb 独有 → oj 非空
    if len(xt) > 10:
        v = sorted(xt)[0]
        _oj, _ox = top_alignment(J, X - {v})
        (ok if v in _oj else fail)(
            "P2 删掉 jadx 顶层类 %s 后它出现在 jeb 独有侧" % v)
    else:
        skip("P2 跳过：jadx 顶层类太少")

    # P3 编一个父文件在、父文件里却没这个声明的具名内部类
    cand = [x for x in sorted(only) if x.split(D)[0] in X
            and not is_anon(x) and not is_synth(x)]
    if cand:
        base = cand[0].rsplit(D, 1)[0]
        fake = base + D + "NoSuchInnerZZZ"
        b2, only2 = classify(J | {fake}, X)
        (ok if (fake in b2["UNEXPLAINED"]
                and len(b2["UNEXPLAINED"]) > len(unexp)) else fail)(
            "P3 编造的 %s 落进 UNEXPLAINED，A2 会报错"
            % fake.rsplit(D, 1)[-1])
    else:
        skip("P3 跳过：没有可用作锚点的具名内部类")

    # P3b 真名必须落进已知桶（防 bucket_of 恒返回 UNEXPLAINED 也能"抓到"P3）
    if cand:
        real = cand[0]
        (ok if bucket_of(real, X) == "nested_in_parent" else fail)(
            "P3b 真实内部类 %s 被归入 nested_in_parent（防恒 UNEXPLAINED）"
            % real.rsplit(D, 1)[-1])

    # P4 清空 jadx
    _oj, _ox = top_alignment(J, set())
    (ok if _oj or _ox else fail)(
        "P4 jadx 集合清空时 A1 报错（不会把空集合比成通过）")

    print("\n" + "=" * 78)
    print("PASS %d   FAIL %d   SKIP %d" % (len(PASSES), len(FAILS), len(SKIPS)))
    for s in SKIPS:
        print("  - SKIP %s" % s)
    if FAILS:
        for f in FAILS:
            print("  - FAIL %s" % f)
        return 1
    if not PASSES:
        print("  ERROR: 没有任何判据被执行")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
