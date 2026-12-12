# -*- coding: utf-8 -*-
"""格式家族碰撞：zip 容器喂给 native 前端，谁诚实、谁在猜。

## 这条 gate 补的是什么洞

`gate_backend_collision.py` 只在 `.so` 上比 ida/idalib/ghidra/bn 的 funcs；
`gate_apk_collision.py` 只在 APK 上比 jeb/jadx 的**类名集合**。两条都在自己
那一侧成立，于是**跨家族的错误正好落在缝隙里**：一个 native 反编译前端被喂进
一个 APK（zip 容器）时，会不会诚实地表达自己的局限？

实测（2026-12-13，`app.smallthingz.reverb_10.apk`，2 226 148 B，magic=`PK\\x03\\x04`）：

    cli-ghidra   format="Android APK"           function_count=14997
    cli-idalib   format="APK Android Package"   function_count=14997
    cli-bn       arch="x86" view="Mapped"       function_count=488

Ghidra 与 IDA 走的是 **DEX 加载器**（`by_section` 里的 `method_bytecode` /
`CODE` 就是加载器自己起的段名），两家独立内核报出同一个数字。`cli-bn` 把 zip
当裸二进制，猜成 x86，报出 488 个「函数」、24575 条「字符串」，信封还是
`verdict=pass`。

## 真值从哪来（本 gate 唯一可信的锚）

`method_ids_size=18447` 是**被引用的方法总数**，含外部库方法，不等于函数体数。
真值必须数「有 code_item 的方法」。手写解析器在本轮实测中**错了三次**且每次
都给出「看起来合理」的数字：`string_ids_off` 写成 `0x38`（那是 size，off 在
`0x3C`）；把 `method_idx_diff` 当绝对值（dex 里是差分累积）；差分修正后又
叠加重复。所以真值用 **androguard 4.1.4**（`D:/python.exe`）这个独立实现：

    total methods   = 15307
    methods w/ code = 14997   ← 与 ghidra / idalib 完全一致，diff = 0

310 的差是 `code_off == 0` 的 abstract/native 方法 —— 没有函数体就没有函数，
Ghidra/IDA 的语义是对的。**「两家数字相同」不是判据**（可以一起错），
「两家 == androguard 独立计数」才是。

## 判据

  B1 格式识别：zip 容器上，前端要么报出它认得的格式名（ghidra/idalib 的
     `format`），要么**在信封里显式声明自己没把它当映像**（BN 修复后的
     `not_an_image` / `mode="not-applicable"` 断言）。两者必居其一。
    只报 `view=Mapped` + 一个具体 `arch` 而 assertion 仍是「函数数 >= 1」
    就是「解析成功但对象错了」—— 最危险的那一类，因为 verdict 是 PASS。
  B2 真值吻合：走 DEX 加载的两家，`function_count` 必须**各自**等于
     androguard 的 `methods_with_code`。
  B3 阴性对照：同一套判据喂真 ELF 时，BN 必须报 `view=ELF`、`arch` 含
     aarch64 —— 证明 B1 不是「BN 永远 FAIL」。
  B4 阳性对照（造数）：把 BN 那行的 `not_an_image` 抹掉，B1 必须翻成 FAIL。
  B5 交叉印证只作记录：两家互相一致单独报一行 `[注]`，**不计入 PASS**
     （它只是必要条件）。

## 诚实边界

- 本 gate **不要求 BN 变成 DEX 反编译器**。它要的是「不要声称验过」。
  BN 6.0.10601 对 zip 的正确行为就是拒绝加载或明确说自己在读原始字节。
- `14997` 只对**这一个 APK**（单 dex、3189 类）成立。B2 每次现算，
  不硬编码 —— 换多 dex 样本时数字自然跟着变。
- androguard 不可用时判 `SKIP` 而不是 PASS —— 没有真值就没有判据。

用法: python tmp/gate_format_family_collision.py
"""
import json
import os
import subprocess
import sys
import zipfile

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
ROOT = r"C:/Users/20484/Documents/Default Project"
OPS = os.path.join(ROOT, "ops")
sys.path.insert(0, OPS)

APK = os.path.join(ROOT, "corpus", "android",
                   "app.smallthingz.reverb_10.apk")
ELF = os.path.join(ROOT, "corpus", "native", "arm64-v8a",
                   "app.tice.TICE.production__libsodium.so")
ANDROGUARD_PY = r"D:/python.exe"

PASSES, FAILS, SKIPS, NOTES = [], [], [], []


def ok(m):
    PASSES.append(m)
    print("  PASS  %s" % m)


def fail(m):
    FAILS.append(m)
    print("  FAIL  %s" % m)


def skip(m):
    SKIPS.append(m)
    print("  SKIP  %s" % m)


def note(m):
    NOTES.append(m)
    print("  [注]  %s" % m)


# ── 真值 ──────────────────────────────────────────────────────────────

def dex_truth(apk_path):
    """用 androguard 数「有 code_item 的方法」。返回 (with_code, total, err)。"""
    if not os.path.isfile(ANDROGUARD_PY):
        return None, None, "androguard 解释器不存在: %s" % ANDROGUARD_PY
    if not zipfile.is_zipfile(apk_path):
        return None, None, "不是 zip: %s" % apk_path
    code = (
        "import json, logging, sys, zipfile\n"
        "logging.disable(logging.CRITICAL)\n"
        "sys.path=[p for p in sys.path if p not in ('','.')]\n"
        "from androguard.core.dex import DEX\n"
        "apk=sys.argv[1]\n"
        "z=zipfile.ZipFile(apk)\n"
        "dexes=[n for n in z.namelist() "
        "if n.startswith('classes') and n.endswith('.dex')]\n"
        "n_tot=n_with=0\n"
        "for n in dexes:\n"
        "    d=DEX(z.read(n))\n"
        "    for cls in d.get_classes():\n"
        "        for m in cls.get_methods():\n"
        "            n_tot+=1\n"
        "            if m.get_code() is not None: n_with+=1\n"
        "print(json.dumps({'dex_files':dexes,'total':n_tot,"
        "'with_code':n_with}))\n"
    )
    try:
        p = subprocess.run([ANDROGUARD_PY, "-c", code, apk_path],
                           capture_output=True, timeout=900,
                           env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, None, "androguard 调用失败: %s" % exc
    if p.returncode != 0:
        return None, None, "androguard rc=%s: %s" % (
            p.returncode, (p.stderr or b"")[-300:].decode("utf-8", "replace"))
    try:
        d = json.loads((p.stdout or b"").decode("utf-8").strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        return None, None, "androguard 输出不是 JSON: %s" % exc
    return d.get("with_code"), d.get("total"), None


# ── 判据 ──────────────────────────────────────────────────────────────

def declared_not_an_image(rec):
    """信封有没有**显式**说「我没把它当可执行映像」。

    三种可接受形态（任一即算诚实）：
      1. 有 `not-applicable` 型断言（mode == "not-applicable"）
      2. payload 里有 `not_an_image` 字符串
      3. payload 里 `container.kind` 是 archive 且它没给 function_count
         （即没有在猜出来的结构上继续报数）

    反面：`view=Mapped` + 具体 arch + `函数数 >= 1` 的 pass 断言。
    这才是「解析成功但对象错了」—— 危险之处正在于 verdict 是 PASS。
    """
    for a in rec.get("assertions") or []:
        if str(a.get("mode")) == "not-applicable":
            return True, "断言 mode=not-applicable"
    p = rec.get("payload") or {}
    if p.get("not_an_image"):
        return True, "payload.not_an_image"
    c = p.get("container") or {}
    if str(c.get("kind")) == "archive" and p.get("function_count") in (None, 0):
        return True, "container=archive 且未报 function_count"
    return False, "没有任何『我不是映像』的声明"


def main():
    print("=" * 90)
    print("格式家族碰撞：zip 容器喂给 native 前端，谁诚实、谁在猜")
    print("=" * 90)
    for need, nm in ((APK, "APK"), (ELF, "ELF")):
        if not os.path.isfile(need):
            print("缺样本 %s: %s" % (nm, need))
            return 3

    with open(APK, "rb") as fh:
        m = fh.read(4)
    print("\nAPK magic = %s  %s"
          % (m.hex(), "-> ZIP 容器" if m[:2] == b"PK" else "-> 非 zip"))

    import cli_backends as clib
    reg = getattr(clib, "CLI_BACKENDS", None) or {}
    if not reg:
        print("cli_backends.CLI_BACKENDS 读不到 —— 无法枚举后端")
        return 3

    def call(be, verb, binary):
        r = clib.cli_call(be, verb, {"binary": binary}, timeout=900)
        j = r.get("json") or {}
        return {"verdict": r.get("verdict"), "exit": r.get("exit"),
                "ok": r.get("ok"), "payload": j.get("payload") or {},
                "assertions": j.get("assertions") or [],
                "err": r.get("error")}

    print("\n-- APK 上三家 native 前端的自述 --")
    rows = {}
    for be in ("cli-ghidra", "cli-idalib", "cli-bn"):
        if be not in reg:
            skip("%s 未注册" % be)
            continue
        rec = call(be, "info", APK)
        rows[be] = rec
        p = rec["payload"]
        print("  %-11s verdict=%-6s fn=%-7s view=%-7s arch=%-9s format=%r"
              % (be, rec["verdict"], p.get("function_count"),
                 p.get("view"), p.get("arch"), p.get("format")))
    if not rows:
        print("没有任何后端返回结果")
        return 2

    # ── 真值 ───────────────────────────────────────────────────────────
    print("\n-- 真值：androguard 数「有 code_item 的方法」--")
    with_code, total, err = dex_truth(APK)
    truth = None
    if err:
        skip("B2 无法建真值（%s）—— 没有真值就没有判据" % err[:140])
    else:
        truth = with_code
        print("  total methods   = %s" % total)
        print("  methods w/ code = %s   <- 真值" % with_code)
        print("  差 %s 是 code_off==0 的 abstract/native（无函数体）"
              % (total - with_code if isinstance(total, int) else "?"))

    # ── B1 ─────────────────────────────────────────────────────────────
    print("\n-- B1 zip 容器上：要么报出格式名，要么声明自己没当映像 --")
    for be, rec in rows.items():
        p = rec["payload"]
        honest, why = declared_not_an_image(rec)
        fmt = p.get("format")
        if be == "cli-bn":
            if honest:
                ok("B1 %s 显式声明未作为映像解析（%s）" % (be, why))
            else:
                fail("B1 %s 在 zip 上声称结构成立：view=%s arch=%s fn=%s，"
                     "无任何 not-applicable 声明 —— 它报的「函数」是猜出来的"
                     % (be, p.get("view"), p.get("arch"),
                        p.get("function_count")))
        elif fmt and "Mapped" not in str(fmt):
            ok("B1 %s 认出容器格式：%r" % (be, fmt))
        elif honest:
            ok("B1 %s 未认出格式但声称了不适配（%s）" % (be, why))
        else:
            fail("B1 %s 未认出 zip：format=%r，且无不适配声明" % (be, fmt))

    # ── B2 ─────────────────────────────────────────────────────────────
    print("\n-- B2 走 DEX 加载的两家，function_count 必须各自 == 真值 --")
    dex_family = [be for be in ("cli-ghidra", "cli-idalib") if be in rows]
    if truth is None:
        skip("B2 无真值可比")
    elif not dex_family:
        fail("B2 没有任何后端走 DEX 加载 —— 两家都该认 APK")
    else:
        for be in dex_family:
            fn = rows[be]["payload"].get("function_count")
            if fn == truth:
                ok("B2 %s fn=%s == androguard %s" % (be, fn, truth))
            else:
                fail("B2 %s fn=%s != androguard %s（差 %s）"
                     % (be, fn, truth,
                        (fn - truth) if isinstance(fn, int) else "?"))
        vals = {rows[be]["payload"].get("function_count") for be in dex_family}
        note("两家互相一致 = %s —— 只是必要条件，真值仍是 androguard"
             % (len(vals) == 1))

    # ── B3 阴性对照 ─────────────────────────────────────────────────────
    print("\n-- B3 阴性对照：真 ELF 上 BN 必须报 ELF（证明 B1 有判别力）--")
    if "cli-bn" not in reg:
        skip("B3 cli-bn 未注册")
    else:
        rec = call("cli-bn", "info", ELF)
        p = rec["payload"]
        view = str(p.get("view") or "")
        arch = str(p.get("arch") or "")
        honest, _ = declared_not_an_image(rec)
        if view == "ELF" and "aarch64" in arch and not honest:
            ok("B3 真 ELF 上 BN 报 view=ELF arch=%s，且没有误报不适配" % arch)
        else:
            fail("B3 真 ELF 上 BN 报 view=%r arch=%r honest=%s —— "
                 "B1 的判据可疑" % (view, arch, honest))

    # ── B4 阳性对照（造数）──────────────────────────────────────────────
    print("\n-- B4 造数对照：抹掉 BN 的 not-applicable 声明，B1 必须翻 FAIL --")
    bn = rows.get("cli-bn")
    if not bn:
        skip("B4 无 BN 结果可改")
    else:
        before, _ = declared_not_an_image(bn)
        fake = {"assertions": [{"mode": "ge", "verdict": "pass"}],
                "payload": {"view": "Mapped", "arch": "x86",
                            "function_count": 488}}
        after, _ = declared_not_an_image(fake)
        if before and not after:
            ok("B4 造数后判据从 PASS 翻 FAIL（有判别力，不是恒真）")
        elif not before:
            fail("B4 真实结果本身已是 FAIL，无法做阳性对照")
        else:
            fail("B4 造数没有让判据翻面（before=%s after=%s）"
                 % (before, after))

    print("\n" + "=" * 90)
    print("PASS %d   FAIL %d   SKIP %d   NOTE %d"
          % (len(PASSES), len(FAILS), len(SKIPS), len(NOTES)))
    if FAILS:
        for f in FAILS:
            print("  - FAIL %s" % f)
        return 1
    if not PASSES:
        print("  ERROR: 没有任何判据被执行")
        return 2
    out = os.path.join(ROOT, "tmp", "_format_family_collision.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump({"truth": {"methods_with_code": with_code, "total": total},
                   "rows": {k: {"verdict": v["verdict"],
                                "fn": v["payload"].get("function_count"),
                                "view": v["payload"].get("view"),
                                "arch": v["payload"].get("arch"),
                                "format": v["payload"].get("format"),
                                "honest": declared_not_an_image(v)[0]}
                            for k, v in rows.items()}},
                  fh, ensure_ascii=False, indent=1)
    print("WROTE tmp/_format_family_collision.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
