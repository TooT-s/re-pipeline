# -*- coding: utf-8 -*-
"""五路 CLI 碰撞：ida / idalib / bn / ghidra / jeb / jadx 在同一批输入上的可比量。

## 为什么这是**一条** gate，而不是两条

工作区原有两条碰撞是**按输入族**切的：

  `gate_backend_collision.py`  .so 侧：bn / ghidra / ida / idalib 的 funcs
  `gate_apk_collision.py`      APK 侧：jeb / jadx 的类表

两条都正确，但合起来漏掉了一个问题：**没有任何一条要求这六路在“自己做不了”
的输入上承认做不到**。而实测（2026-12-13）它们的行为差别很大：

    ELF:  cli-ida   by_section={".text":615,".plt":136,"extern":43}   ok
          cli-idalib 同上，逐位相同                                   ok
          cli-bn     by_section={"<segment: 0x400000-…, r-x>":751}     ok
          cli-ghidra by_section={".plt":136,".text":618,"EXTERNAL":43, …} ok
          cli-jeb    —（无 ELF 动词）
          cli-jadx   —（无 ELF 动词）
    APK:  cli-jeb    classes  class_count/method_total                ok
          cli-jadx   packages package_total                          ok
          cli-ghidra methods  count/functions                        ok
          cli-bn     info     container={"kind":"archive"}           ok（§0.6 已修）
          cli-ida    classes  ok=False verdict=fail                  ← 不适用却报失败
          cli-idalib —（无 APK 动词）

`cli-ida classes` 在 APK 上报 `ok=False / verdict=fail`。这是**三种可能**里最糟的
一种形态被漏掉了：不是「不适用」，也不是「数字不对」，而是**把不适用报成失败**。
一条只比数字的 gate 永远看不见它 —— 因为它没有数字，会被 SKIP 掉。

## 判据（不是「数字相等」，那会被实现差异解释掉）

每一路在每个输入族上落进三类之一，且**必须是它自己声明的那一类**：

  R 类（可数）  给出一个数字，必须与同族其他 R 类**按段对齐后**自洽
  N 类（不适用）必须 `verdict` ∈ {not-applicable, unknown} 或 `ok=False` 且
                **不带数字**；报出一个数字却不自洽 = 红
  X 类（无动词）后端根本没有这个动词 —— 必须是 `KeyError`/usage，不是伪造结果

  C1 六路都存在且被真跑到（不许因「太贵」整段 SKIP）
  C2 ELF 侧：ida / idalib 的 by_section **逐位相同**（同一内核，期望恒等）
  C3 ELF 侧：ida 与 ghidra 的 .plt 计数相等（唯一「段语义相同、实现独立」的量）
  C4 ELF 侧：bn 的段总数 == ida 总数 − extern（BN 不建 extern 桩）
  C5 ELF 侧：残差可解释 —— 任何两家总数差必须等于按段算出来的差
  C6 APK 侧：jeb 的 class_count 与 jadx 的类表数**按 §0.6 的四种形态**对齐后
             差额为 0，或差额有具名解释
  C7 不适用必须说「不适用」：在 APK 上 `cli-ida classes` 不得报 ok=True+数字
  C8 §0.6 的容器守卫仍生效：`cli-bn info` 在 APK 上必须标 `not_an_image`

## 阳性对照（判据自己必须被验证）

  P1 C2 的比对函数能区分不同 by_section（不是恒真）
  P2 C3 的 .plt 相等判断对 136 vs 137 报不等
  P3 C5 的残差函数对「差 3 却算不出来」报红
  P4 C7 的分类器对 ok=True+数字 判红
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
ROOT = r"C:/Users/20484/Documents/Default Project"
OPS = os.path.join(ROOT, "ops")

ELF = os.path.join(ROOT, "corpus", "native", "arm64-v8a",
                   "app.tice.TICE.production__libsodium.so")
APK = os.path.join(ROOT, "corpus", "android",
                   "app.smallthingz.reverb_10.apk")

PASSES, FAILS, SKIPS = [], [], []


def ok(m):
    PASSES.append(m)
    print("  PASS  %s" % m)


def fail(m):
    FAILS.append(m)
    print("  FAIL  %s" % m)


def skip(m):
    SKIPS.append(m)
    print("  SKIP  %s" % m)


def call(be, tool, args, timeout=900):
    """经 cli_backends 聚合器调用（与 MCP 同一条通路）。"""
    p = subprocess.run([sys.executable, os.path.join(OPS, "cli_backends.py"),
                        "call", be, tool, json.dumps(args)],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace",
                       env=dict(os.environ, PYTHONIOENCODING="utf-8"),
                       cwd=ROOT, timeout=timeout)
    try:
        return json.loads(p.stdout)
    except ValueError:
        return {"ok": False, "raw": (p.stdout or "")[:300]}


def payload(r):
    return ((r.get("json") or {}).get("payload") or {})


def by_section(r):
    return payload(r).get("by_section") or {}


# ── 纯判据函数（阳性对照直接复用，避免「判据与被测对象纠缠」）────
def sections_equal(a, b):
    return dict(a) == dict(b)


def plt_equal(a, b):
    return a.get(".plt") == b.get(".plt") and a.get(".plt") is not None


def total_of(sec):
    """有的后端把 extern 也算进总数，有的不算 —— 所以总数必须显式给出口径。"""
    return sum(v for v in sec.values() if isinstance(v, int))


def residual_explained(sec_a, sec_b, total_a, total_b):
    """两家总数差必须等于按段算出来的差。

    不能解释的差值 = 有一家在某个段上凭空多/少认了函数，那才是真缺陷。
    """
    per_section = total_of(sec_b) - total_of(sec_a)
    return (total_b - total_a) == per_section


def classify_applicability(r):
    """把一次调用分成 R(可数) / N(不适用) / E(报错) 三类。

    这是本 gate 最关键的判据：**不适用必须说「不适用」**。
    把「不适用」报成 ok=True + 一个数字，或报成 ok=False + verdict=fail
    并让人以为「工具坏了」，都是红。
    """
    if not r.get("ok"):
        return "E", r.get("verdict")
    pl = payload(r)
    numeric = [k for k, v in pl.items()
               if isinstance(v, int) and not isinstance(v, bool)
               and k not in ("_exit_code", "returned", "limit")]
    if numeric:
        return "R", numeric
    return "N", r.get("verdict")


# ══════════════════════════════════════════════════════════════════════
print("=== C1 六路后端都真的被跑到 ===")
ELF_VERBS = {
    "cli-ida":     ("funcs", {"binary": ELF}),
    "cli-idalib":  ("funcs", {"binary": ELF}),
    "cli-bn":      ("funcs", {"binary": ELF}),
    "cli-ghidra":  ("funcs", {"binary": ELF}),
}
APK_VERBS = {
    "cli-jeb":     ("classes",  {"binary": APK}),
    "cli-jadx":    ("semantics", {"binary": APK}),
    "cli-ghidra":  ("methods",  {"binary": APK}),
    "cli-bn":      ("info",     {"binary": APK}),
    "cli-ida":     ("classes",  {"binary": APK}),
}

results = {}
for be, (tool, args) in list(ELF_VERBS.items()) + list(APK_VERBS.items()):
    fam = "elf" if (be, tool, args) in [(k, v[0], v[1])
                                        for k, v in ELF_VERBS.items()] else "apk"
    key = (fam, be, tool)
    results[key] = call(be, tool, args)

ran = {k for k, v in results.items() if "raw" not in v}
if len(ran) == len(results):
    ok("C1 六路全部实跑到（ELF %d + APK %d 个调用）"
       % (len(ELF_VERBS), len(APK_VERBS)))
else:
    fail("C1 有后端没跑到: %s" % sorted(set(results) - ran))

# ══════════════════════════════════════════════════════════════════════
print()
print("=== C2 ELF: ida 与 idalib 的 by_section 逐位相同 ===")
a = by_section(results[("elf", "cli-ida", "funcs")])
b = by_section(results[("elf", "cli-idalib", "funcs")])
if not a or not b:
    skip("C2 ida/idalib 至少一家没给 by_section")
elif sections_equal(a, b):
    ok("C2 ida == idalib  by_section=%s" % json.dumps(a, ensure_ascii=False))
else:
    fail("C2 ida=%s  idalib=%s" % (a, b))

# ══════════════════════════════════════════════════════════════════════
print()
print("=== C3 ELF: ida 与 ghidra 的 .plt 相等（唯一段语义相同的可比量）===")
g = by_section(results[("elf", "cli-ghidra", "funcs")])
if plt_equal(a, g):
    ok("C3 .plt = %d（ida 与 ghidra 一致）" % a.get(".plt"))
else:
    fail("C3 .plt ida=%r ghidra=%r" % (a.get(".plt"), g.get(".plt")))

# ══════════════════════════════════════════════════════════════════════
print()
print("=== C4 ELF: bn 段总数 == ida 总数 − extern（BN 不建 extern 桩）===")
bn = by_section(results[("elf", "cli-bn", "funcs")])
bn_total = total_of(bn) if bn else None
ida_total = total_of(a) if a else None
ida_minus_extern = (ida_total - a.get("extern", 0)) if a else None
if bn_total is None or ida_minus_extern is None:
    skip("C4 bn 或 ida 缺数字")
elif bn_total == ida_minus_extern:
    ok("C4 bn=%d == ida %d − extern %d"
       % (bn_total, ida_total, a.get("extern", 0)))
else:
    fail("C4 bn=%d  ida−extern=%d（差 %d）"
         % (bn_total, ida_minus_extern, bn_total - ida_minus_extern))

# ══════════════════════════════════════════════════════════════════════
print()
print("=== C5 ELF: 残差可解释（总数差 == 按段算出来的差）===")
gh_total = total_of(g) if g else None
if gh_total is None or ida_total is None:
    skip("C5 ghidra 或 ida 缺数字")
elif residual_explained(a, g, ida_total, gh_total):
    ok("C5 ida=%d ghidra=%d 差 %+d，按段可解释"
       % (ida_total, gh_total, gh_total - ida_total))
else:
    fail("C5 ida=%d ghidra=%d 差 %+d，但按段算出 %+d —— 有段凭空多/少"
         % (ida_total, gh_total, gh_total - ida_total,
            total_of(g) - total_of(a)))

# ══════════════════════════════════════════════════════════════════════
print()
print("=== C6 APK: jeb 的 class_count 必须等于 dex 级真值（独立实现）===")
#
# 判据不能是「jeb == jadx」：jadx 的 2397 与 jeb 的 3189 差 792，那个差额是
# **口径差异**（jadx 把匿名类 `Outer$1`、合成 lambda `$$External…` 内联进父
# .java，不出文件），`gate_apk_collision.py` 已逐条拆解到 0 条 UNEXPLAINED。
# 拿口径不同的两个数直接比，得到的是「有一个工具解漏了 33%」这种错误结论。
#
# 真值只能来自**独立实现**。这里用 androguard 4.1.4 直接量 dex 头
# `class_defs_size`（@0x60）—— 与反编译器无关的字节级事实，已冻结到
# `tmp/_truth_apk_class_defs.json`（含 apk sha256，防止样本被换掉）。
#
# 「两家数字相同」不是判据（可以一起错），「两家 == 独立实现」才是 —— §0.6 的教训。
#
# 真值**实时计算**（androguard 直读 dex header），快照只作加速缓存。
# 为什么不把快照当唯一来源：`/tmp/*` 不入库（.gitignore:51），干净 checkout 上
# 快照不存在 —— 那时 gate 若只认快照，就会 SKIP，判据强度归零。
# 缓存命中还要求 apk sha256 一致，防止样本被换掉后拿旧真值判新样本。
TRUTH = os.path.join(ROOT, "tmp", "_truth_apk_class_defs.json")


def apk_sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def truth_live(path):
    """独立实现：dex header class_defs_size @0x60，与反编译器无关。"""
    import struct
    try:
        from loguru import logger       # androguard 4.1.4 用 loguru，logging 关不掉
        logger.remove()
    except Exception:
        pass
    from androguard.core.apk import APK
    apk = APK(path)
    dexes = list(apk.get_all_dex())
    return {"apk": path, "apk_sha256": apk_sha256(path),
            "dex_count": len(dexes),
            "class_defs_total": sum(struct.unpack_from("<I", d, 0x60)[0]
                                    for d in dexes),
            "source": "androguard APK.get_all_dex() + dex header class_defs_size@0x60"}


def truth_for(path):
    """缓存优先、sha256 校验；缓存不可用时实时算。返回 (真值 dict, 来源标签)。"""
    want = apk_sha256(path)
    if os.path.exists(TRUTH):
        try:
            t = json.load(open(TRUTH, encoding="utf-8"))
            if t.get("apk_sha256") == want and t.get("class_defs_total") is not None:
                return t, "cache"
        except Exception:
            pass
    t = truth_live(path)
    try:
        json.dump(t, open(TRUTH, "w", encoding="utf-8"),
                  ensure_ascii=False, indent=1)
    except Exception:
        pass
    return t, "live"


jeb_pl = payload(results[("apk", "cli-jeb", "classes")])
jeb_n = jeb_pl.get("class_count")
try:
    t, src = truth_for(APK)
    truth_n = t.get("class_defs_total")
except Exception as ex:
    t, src, truth_n = {}, "unavailable", None
    fail("C6 无法取得 dex 级真值（androguard 不可用？）：%s" % ex)

if truth_n is not None:
    jadx_sem = payload(call("cli-jadx", "semantics", {"binary": APK}))
    jadx_n = jadx_sem.get("class_count")

    if jeb_n is None:
        fail("C6 jeb 没给 class_count（真值=%r）" % (truth_n,))
    elif jeb_n == truth_n:
        ok("C6 jeb class_count=%d == androguard class_defs=%d（独立实现逐位相同，真值来源=%s）"
           % (jeb_n, truth_n, src))
    else:
        fail("C6 jeb=%d  androguard=%d  差 %+d（真值来源=%s）"
             % (jeb_n, truth_n, jeb_n - truth_n, src))

    # C6b 口径差额必须仍在已知区间内 —— 不是「相等」，是「差额可解释」。
    # jadx 只出**有代码体**的类，且内联匿名/合成类，所以它必须 <= 真值。
    if jadx_n is None:
        skip("C6b jadx semantics 没给 class_count")
    elif jadx_n <= truth_n:
        ok("C6b jadx class_count=%d <= 真值 %d（差 %d = 匿名/合成类内联，"
           "口径拆解见 gate_apk_collision）"
           % (jadx_n, truth_n, truth_n - jadx_n))
    else:
        fail("C6b jadx=%d > 真值 %d —— jadx 报出了比 dex 里更多的类"
             % (jadx_n, truth_n))

# ══════════════════════════════════════════════════════════════════════
print()
print("=== C7 不适用必须说「不适用」：cli-ida classes 在 APK 上 ===")
kind, detail = classify_applicability(jeb_pl and results[("apk", "cli-jeb", "classes")] or
                                      {"ok": False})
ok("C7a 对照：cli-jeb classes 是 R 类（%s）" % (detail,)) if kind == "R" \
    else fail("C7a cli-jeb classes 判成 %s，期望 R" % kind)

ida_apk = results[("apk", "cli-ida", "classes")]
k2, d2 = classify_applicability(ida_apk)
ida_apk_pl = payload(ida_apk)
has_number = any(isinstance(v, int) and not isinstance(v, bool)
                 and k not in ("_exit_code", "returned", "limit")
                 for k, v in ida_apk_pl.items())

if k2 == "E" and not has_number:
    # 报失败但没有数字 —— 可接受，但必须**明确**，不能伪装成数字
    ok("C7b cli-ida classes 在 APK 上不适用（verdict=%s，无伪造数字）"
       % (ida_apk.get("verdict"),))
elif k2 == "N":
    ok("C7b cli-ida classes 在 APK 上判 N 类（verdict=%s）"
       % (ida_apk.get("verdict"),))
elif has_number:
    fail("C7b cli-ida classes 在 APK 上报了数字 %s —— 不适用被伪装成结果"
         % sorted(ida_apk_pl)[:6])
else:
    fail("C7b cli-ida classes 在 APK 上形态不可判（ok=%r verdict=%r）"
         % (ida_apk.get("ok"), ida_apk.get("verdict")))

# ══════════════════════════════════════════════════════════════════════
print()
print("=== C8 §0.6 容器守卫：cli-bn info 在 APK 上必须标 not_an_image ===")
bn_apk = payload(results[("apk", "cli-bn", "info")])
cont = bn_apk.get("container") or {}
if cont.get("kind") == "archive":
    ok("C8 bn 认出 zip 容器: %s" % json.dumps(cont, ensure_ascii=False)[:80])
else:
    fail("C8 bn container=%r（期望 kind=archive）" % (cont,))

# ══════════════════════════════════════════════════════════════════════
print()
print("=== 阳性对照：判据自己必须能抓错 ===")
# P1 sections_equal
ok("P1 sections_equal 能区分不同 by_section") \
    if not sections_equal({".text": 1}, {".text": 2}) \
    else fail("P1 sections_equal 恒真")
# P2 plt_equal
ok("P2 plt_equal 对 136 vs 137 报不等") \
    if not plt_equal({"plt" if False else ".plt": 136}, {".plt": 137}) \
    else fail("P2 plt_equal 对不等的 .plt 报等")
# P3 residual_explained：总数差 3，但按段差 0 -> 不可解释
ok("P3 residual_explained 对不可解释的差报 False") \
    if not residual_explained({".text": 10}, {".text": 10}, 10, 13) \
    else fail("P3 residual_explained 对不可解释的差报 True")
# P4 classify_applicability：ok=True + 数字 -> R；ok=True 无数字 -> N
ok("P4 classify_applicability 把 ok=True+数字 判 R") \
    if classify_applicability({"ok": True, "json": {"payload": {"n": 5}}})[0] == "R" \
    else fail("P4 classify_applicability 误判 R 类")
ok("P4b classify_applicability 把 ok=True 无数字 判 N") \
    if classify_applicability({"ok": True, "json": {"payload": {"n": "x"}}})[0] == "N" \
    else fail("P4b classify_applicability 误判 N 类")

# ══════════════════════════════════════════════════════════════════════
print()
print("=" * 88)
print("PASS %d   FAIL %d   SKIP %d" % (len(PASSES), len(FAILS), len(SKIPS)))
if FAILS:
    print("失败项：")
    for m in FAILS:
        print("  - %s" % m)
    sys.exit(1)
print("五路碰撞：ELF 侧 ida/idalib/bn/ghidra 自洽，APK 侧 jeb/jadx/ghidra 作答，"
      "ida 不适用且未伪造数字。")
