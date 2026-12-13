#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: `cli-jeb disasm` 的判据与操作数渲染。

## 为什么需要这条 gate

2026-12-12 修 JEB 时发现 `disasm` 有两个独立缺陷，而且**都没有任何 gate**：

1. **target 传类名 → 静默降级**。`disasm` 要的是方法签名；传类时
   `_resolve_item` 回 `ICodeClass`，它没有 `getInstructions()`，
   异常被塞进 `p["disasm_err"]` 后继续往下跑，信封标 `partial / exit=2`。
   它不是"没验完"，是**调用方把参数给错了** —— 工具没坏、样本也没问题。
   而修的时候第一版用了 `assert_not_applicable`，那是**恒 pass**
   （`ops/recli.py:889` 的实现就是 `verdict="pass"`），语义是「工具结构上
   不适用于该样本」（GoReSym 对非 Go、de4dot 对非 .NET）。用它去标"参数给错"，
   等于把「一行输出都没有」报成 `verdict=pass` —— 下游按信封门控就放行了。

2. **指令只有助记符，操作数全丢**。`IInstruction.toString()` 在 Dalvik 指令上
   只回 `const/16` / `invoke-virtual`；带操作数的是
   `format(Object context)`（[apidoc] IInstruction.md 原文 "Format the
   instruction for printing"，context 用于把字符串/方法名解析成明文）。
   旧代码用 `toString()`，于是反汇编"成功"但没有任何可读操作数，
   而判据只看 `len(instructions) >= 1` —— 空壳通过。

## 判据

  J1  方法签名 → `verdict=pass`，且每条指令**都带操作数**
      （判据是「指令里出现空格」而不是「不等于助记符」：JEB 的 format()
      在无操作数指令上只回助记符，`move-result-object v0` 那种是带操作数的）
  J2  类 target → `verdict=fail`（**不是** pass，不是 partial），且
      payload 给出 `candidate_methods`（把"你给错了"变成可执行提示）
  J3  抽象/native 方法（有 `reason`、无指令）→ `not_applicable`（恒 pass 但是**有理由**），
      不是 unknown —— 结构上没有方法体，这是结论
  J4  真不知道（无 reason、无 err）→ `unknown`，不能落到 pass
  J5  渲染降级（有指令但 `render_warning`）→ `unknown`，不能算 pass

J2/J3/J4/J5 是「同一段代码的四个分支必须给出四个不同结论」——
把任意两个合并，就有一个真实情形会被错标。这在 2026-12-12 实际发生过（J2 被
写成 not_applicable = pass）。

## 阳性/阴性对照

纯函数 `assert_disasm` 用假 payload 直接测，不跑 JEB（9 s/次），因此每个分支
都能造到。另有一条**真跑**的用例（J1 的真实产出）证明假 payload 的形态没编错。
变异体在 `tmp/mut/run_mutants_jeb.py`：把 J2 改回 `assert_not_applicable`、
把渲染改回 `toString()`，都必须让本 gate FAIL。

用法: python tmp/gate_jeb_disasm.py
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = sys.executable or "python"
OPS = os.path.join(ROOT, "ops")

APK = os.path.join(ROOT, "corpus", "android", "app.smallthingz.reverb_10.apk")
APK_SHA = "2b6ce6924ada3f1dc83c62bc299b610cafd037e492f1dc291e5cb2c32f298699"
CLS = "android.support.v4.app.INotificationSideChannel"
METH = "Landroid/support/v4/app/INotificationSideChannel;-><clinit>()V"

PASS = []
FAIL = []


def ok(name, detail=""):
    PASS.append(name)
    print("  PASS  %-46s %s" % (name, detail))


def bad(name, detail=""):
    FAIL.append(name)
    print("  FAIL  %-46s %s" % (name, detail))


def load_jb():
    """把 ops/jeb-batch.py 当模块导入（它没有 main 时的副作用，只有 stdout 重设）。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "jeb_batch_under_test", os.path.join(OPS, "jeb-batch.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, OPS)
    spec.loader.exec_module(mod)
    return mod


class FakeEv(object):
    """最小 Evidence 替身：只记录 (claim, verdict) 供断言。"""

    def __init__(self):
        self.rows = []

    def record(self, claim, observed, expect, mode=None, verdict=None):
        self.rows.append((claim, verdict, observed))
        return verdict

    def assert_count(self, actual, minimum, claim):
        v = "pass" if actual >= minimum else "fail"
        self.rows.append((claim, v, actual))
        return v

    def assert_unknown(self, claim, why):
        self.rows.append((claim, "unknown", why))
        return "unknown"

    def assert_not_applicable(self, claim, why):
        # 与 ops/recli.py:889 真实实现同语义：恒 pass，理由进 observed
        self.rows.append((claim, "pass", why))
        return "pass"

    def verdict_of(self, claim):
        for c, v, _ in self.rows:
            if c == claim:
                return v
        return None


def real_disasm(target, limit=8):
    """真跑一次 cli-jeb disasm，返回信封 dict。"""
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    r = subprocess.run(
        [PY, os.path.join(OPS, "cli_backends.py"), "call", "cli-jeb", "disasm",
         json.dumps({"binary": APK, "target": target, "limit": limit},
                    ensure_ascii=False)],
        capture_output=True, cwd=ROOT, env=env, timeout=900)
    out = (r.stdout or b"").decode("utf-8", "replace")
    i = out.find("{")
    if i < 0:
        raise RuntimeError("无 JSON：rc=%s out=%r err=%r"
                           % (r.returncode, out[:400],
                              (r.stderr or b"")[-400:]))
    return json.loads(out[i:])


def main():
    print("== 0) 前置 ==")
    if not os.path.isfile(APK):
        print("  SKIP  目标 APK 不在场：%s" % APK)
        print("\nGATE 0 = SKIP")
        return 2
    import hashlib
    h = hashlib.sha256(open(APK, "rb").read()).hexdigest()
    if h != APK_SHA:
        bad("目标 APK sha256", "%s != %s" % (h[:16], APK_SHA[:16]))
    else:
        ok("目标 APK sha256", h[:16])

    jb = load_jb()
    fn = getattr(jb, "assert_disasm", None)
    if not callable(fn):
        bad("assert_disasm 存在", "缺失 —— 判据又回到 main() 里了")
        print("\nGATE 1 = FAIL")
        return 1
    ok("assert_disasm 存在")

    # ── 1) 四个分支：假 payload（不跑 JEB）──────────────────────────────
    print("\n== 1) 分支判据（假 payload，纯函数）==")

    # J2: 类 target
    ev = FakeEv()
    fn(ev, {"ok": True, "applicable": False, "target_kind": "class",
            "disasm_err": "disasm 需要**方法**签名，不能传 class",
            "candidate_methods": [METH],
            "instructions": []})
    v = ev.verdict_of("指令可取")
    if v == "fail":
        ok("J2 类target -> fail", "verdict=%s" % v)
    else:
        bad("J2 类target -> fail",
            "verdict=%s（应为 fail；pass 会把「没产出」读成「通过」）" % v)

    # J3: 抽象/native，有 reason
    ev = FakeEv()
    fn(ev, {"ok": True, "target_kind": "method", "instructions": [],
            "reason": "abstract method: no body"})
    v = ev.verdict_of("指令可取")
    if v == "pass":
        ok("J3 无body -> not_applicable", "verdict=%s" % v)
    else:
        bad("J3 无body -> not_applicable", "verdict=%s" % v)

    # J4: 真不知道
    ev = FakeEv()
    fn(ev, {"ok": True, "target_kind": "method", "instructions": []})
    v = ev.verdict_of("指令可取")
    if v == "unknown":
        ok("J4 空的且无理由 -> unknown", "verdict=%s" % v)
    else:
        bad("J4 空的且无理由 -> unknown",
            "verdict=%s（落到 pass 就是静默吞掉）" % v)

    # J5: 渲染降级
    ev = FakeEv()
    fn(ev, {"ok": True, "target_kind": "method",
            "instructions": ["const/16", "return-void"],
            "render_warning": "所有 2 条指令都没有操作数"})
    v = ev.verdict_of("操作数已渲染")
    if v == "unknown":
        ok("J5 渲染降级 -> unknown", "verdict=%s" % v)
    else:
        bad("J5 渲染降级 -> unknown", "verdict=%s" % v)

    # J1 的正向：有指令且带操作数
    ev = FakeEv()
    fn(ev, {"ok": True, "target_kind": "method",
            "instructions": ["const/16 v0, #24", "return-void"],
            "instruction_count": 2})
    v1 = ev.verdict_of("至少 1 条指令")
    v2 = ev.verdict_of("操作数已渲染")
    if v1 == "pass" and v2 == "pass":
        ok("J1 有操作数 -> pass", "%s/%s" % (v1, v2))
    else:
        bad("J1 有操作数 -> pass", "%s/%s" % (v1, v2))

    # 空列表 + ok=True 不能算 pass（负对照：assert_count(0,1) 必须 fail）
    ev = FakeEv()
    fn(ev, {"ok": True, "target_kind": "method", "instructions": []})
    if ev.verdict_of("至少 1 条指令") is None:
        ok("负对照 空列表不产生「至少1条」pass")
    else:
        bad("负对照 空列表不产生「至少1条」pass",
            "空列表却断言了条数")

    # ── 2) 真跑一次，证明假 payload 形态没编错 ─────────────────────────
    print("\n== 2) 真跑 J1（方法签名，一次 JEB ≈9s）==")
    try:
        env = real_disasm(METH, limit=8)
    except Exception as exc:
        bad("真跑方法签名", "异常：%s" % (str(exc)[:120]))
        env = None
    if env:
        j = env.get("json") or {}
        pl = j.get("payload") or {}
        ins = pl.get("instructions") or []
        if env.get("verdict") == "pass" and env.get("exit") == 0:
            ok("J1 真跑 verdict", "pass/exit=0")
        else:
            bad("J1 真跑 verdict",
                "verdict=%s exit=%s" % (env.get("verdict"), env.get("exit")))
        # 每条**带操作数**的指令都得有操作数：零操作数指令（`return-void`/
        # `nop` 等，由 payload 的 bare_rows 计数）不算失败。第一版这里写的是
        # `" " not in s`，把 `return-void` 判成失败 —— 是 gate 的判据错，不是代码错。
        bare_rows = pl.get("bare_rows")
        gt = pl.get("operand_ground_truth")
        with_space = len([s for s in ins if " " in s.strip()])
        expect_space = len(ins) - (bare_rows or 0)
        if ins and with_space >= expect_space:
            ok("J1 真跑 带操作数的行都有操作数",
               "n=%d 带操作数=%d bare=%s gt=%s"
               % (len(ins), with_space, bare_rows, gt))
        else:
            bad("J1 真跑 带操作数的行都有操作数",
                "n=%d 带操作数=%d 期望>=%d bare=%s"
                % (len(ins), with_space, expect_space, bare_rows))
        if gt == "getOperands":
            ok("J1 判据取自 getOperands 真值", gt)
        else:
            print("  NOTE  operand_ground_truth=%s（退回助记符表启发式）" % gt)
        # const-string 必须解析成明文，而不是 index
        cs = [s for s in ins if "const-string" in s]
        if cs and all("," in s and len(s.split(",")[-1].strip()) > 2
                      for s in cs):
            ok("J1 const-string 解析成明文", cs[0][:58])
        elif cs:
            bad("J1 const-string 解析成明文", cs[0][:58])
        else:
            print("  NOTE  本次取样里没有 const-string，跳过明文断言")

    # ── 3) 真跑一次类 target，J2 端到端 ───────────────────────────────
    print("\n== 3) 真跑 J2（类 target，一次 JEB ≈9s）==")
    try:
        env = real_disasm(CLS)
    except Exception as exc:
        bad("真跑类target", "异常：%s" % (str(exc)[:120]))
        env = None
    if env:
        j = env.get("json") or {}
        pl = j.get("payload") or {}
        if env.get("verdict") == "fail" and env.get("exit") == 1:
            ok("J2 真跑 verdict", "fail/exit=1")
        else:
            bad("J2 真跑 verdict",
                "verdict=%s exit=%s（应为 fail/1）"
                % (env.get("verdict"), env.get("exit")))
        cands = pl.get("candidate_methods") or []
        if cands:
            ok("J2 给候选方法", cands[0][:58])
        else:
            bad("J2 给候选方法", "空 —— 「你给错了」没有变成可执行提示")

    print("\nPASS %d  FAIL %d" % (len(PASS), len(FAIL)))
    print("\nGATE 1 = %s" % ("PASS" if not FAIL else "FAIL"))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
