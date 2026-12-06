#!/usr/bin/env python3
"""gate: capa 驱动必须能把 capa 10.x 的 `rules`-only 输出解析成命中能力。

背景（2026--12-06，WannaCry 样本暴露）：capa 10.0.0 的 `-j` 输出只有
{meta, rules}，`rules` 里装的就是**已命中的**规则，没有 `capabilities` 键。
旧驱动只读 `capabilities`，于是在 WannaCry 上报
    rule_count=39 / capability_count=0
—— 39 条命中被整体丢弃，而且表现为「成功但没能力」这种看起来正常的结论。

**关键设计**：A/B 两段直接 import `ops/triage-batch.py` 的
`capa_parse_hits()` —— 不复制实现。2026-12-06 第一版 gate 复制了一份解析
函数来测合成 JSON，结果改驱动时 gate 看不见，M2 变异因此漏检。
测同一个东西，必须 import 同一个东西。

三段：
  A 阳性对照：capa 10 形状的合成 JSON（3 条有 matches、1 条没有）
     必须解析出恰好 3 条能力，且不含那条无 matches 的。
  B 旧形状兼容：capa <10 的 {capabilities:{scope:{rule:[{matches:...}]}}}
     必须解析出同样的能力集合。
  C 真实样本端到端：WannaCry 必须 capability_count >= 30（实测 39），
     且必须含 `encrypt data using AES` 与 `create service`。
     C 段依赖 corpus/... 在场；不在场记 SKIP 不记 FAIL。
"""
import importlib.util
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "ops", "triage-batch.py")
SAMPLE = os.path.join(ROOT, "corpus", "malware", "quarantine-20261206",
                      "sample.EXE")
PY = sys.executable or "python"

FAILS = []
SKIPS = []


def ok(msg):
    print("  PASS  %s" % msg)


def fail(msg):
    FAILS.append(msg)
    print("  FAIL  %s" % msg)


def skip(msg):
    SKIPS.append(msg)
    print("  SKIP  %s" % msg)


def load_parse_hits():
    """从驱动源码里取 capa_parse_hits —— 被 gate 的就是被生产用的。"""
    spec = importlib.util.spec_from_file_location("_tb_under_test", DRIVER)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_tb_under_test"] = mod
    spec.loader.exec_module(mod)
    fn = getattr(mod, "capa_parse_hits", None)
    if fn is None:
        raise SystemExit("FAIL  驱动里没有 capa_parse_hits()，gate 无法引用"
                         "同一份实现")
    return fn


def case_a(parse_hits):
    print("\n[A] capa 10 形状 (rules-with-matches)")
    synthetic = {"meta": {"version": "10.0.0"}, "rules": {
        "encrypt data using AES": {"meta": {"attack": [
            {"technique": "Obfuscated Files or Information"}]},
            "matches": [[{"address": 1}]]},
        "create service": {"meta": {"attack": [{"technique": "Create or Modify System Process"}]},
                           "matches": [[{"address": 2}]]},
        "encode data using XOR": {"meta": {"attack": []}, "matches": [[{"address": 3}]]},
        "contain loop": {"meta": {"attack": []}, "matches": []},
    }}
    caps, atk, shape, n_rules = parse_hits(synthetic)
    if caps == ["encrypt data using AES", "create service", "encode data using XOR"]:
        ok("3 条有 matches 的被收，无 matches 的 contain loop 被排除")
    else:
        fail("规则集不符: %r" % (caps,))
    if "Obfuscated Files or Information" in atk and "Create or Modify System Process" in atk:
        ok("ATT&CK 从 rules[*].meta.attack 取到 2 条")
    else:
        fail("ATT&CK 未取到: %r" % (atk,))
    if shape == "rules-with-matches":
        ok("output_shape=rules-with-matches")
    else:
        fail("output_shape 异常: %r" % (shape,))
    if n_rules == 4:
        ok("rule_count=4（含未命中的那条）")
    else:
        fail("rule_count=%r，期望 4" % (n_rules,))


def case_b(parse_hits):
    print("\n[B] capa <10 旧形状 (capabilities)")
    synthetic = {"meta": {"version": "9.0.0"}, "capabilities": {
        "file": {"encrypt data using AES": [{"matches": [1], "attack": [
            {"technique": "Obfuscated Files or Information"}]}],
                 "contain loop": [{"matches": []}]},
    }}
    caps, atk, shape, n_rules = parse_hits(synthetic)
    if caps == ["encrypt data using AES"]:
        ok("命中收成 1 条，空 matches 被排除")
    else:
        fail("旧形状解析不符: %r" % (caps,))
    if atk == ["Obfuscated Files or Information"]:
        ok("旧形状 ATT&CK 取到 1 条")
    else:
        fail("旧形状 ATT&CK 不符: %r" % (atk,))
    if shape == "capabilities":
        ok("output_shape=capabilities")
    else:
        fail("旧形状 output_shape 异常: %r" % (shape,))


def case_c():
    print("\n[C] 真实样本端到端 (WannaCry)")
    if not os.path.isfile(SAMPLE):
        skip("样本不在场: %s" % SAMPLE)
        return
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([PY, DRIVER, "capa", SAMPLE],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=1800, env=env)
    try:
        d = json.loads(r.stdout)
    except Exception as e:
        fail("驱动输出不是 JSON: %s | %s" % (e, (r.stdout or "")[:200]))
        return
    n = d.get("capability_count")
    caps = d.get("capabilities") or []
    shape = d.get("output_shape")
    if shape == "rules-with-matches":
        ok("output_shape=%s" % shape)
    else:
        fail("output_shape 异常: %r" % (shape,))
    if isinstance(n, int) and n >= 30:
        ok("capability_count=%d (>=30)" % n)
    else:
        fail("capability_count=%r，期望 >=30" % (n,))
    for want in ("encrypt data using AES", "create service"):
        if want in caps:
            ok("含 %r" % want)
        else:
            fail("缺 %r（共 %d 条）" % (want, len(caps)))


def main():
    print("gate: capa rules-only 输出")
    print("driver: %s" % DRIVER)
    parse_hits = load_parse_hits()
    case_a(parse_hits)
    case_b(parse_hits)
    case_c()
    print("\n%s" % ("=" * 60))
    if FAILS:
        print("FAIL (%d)" % len(FAILS))
        for f in FAILS:
            print("  - %s" % f)
        return 1
    print("PASS  (%d skipped)" % len(SKIPS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
