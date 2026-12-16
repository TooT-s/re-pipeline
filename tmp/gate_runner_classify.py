# -*- coding: utf-8 -*-
"""runner 的 classify() 判据 —— AGENTS.md §0.7 ① 的那条，第一次有 gate 守。

为什么必须有：`classify()` 是**所有 61 条 gate 的唯一出口**。它判错的形态不是
「报错」，而是把绿的记成 RED（假红）或把没判出来的记成绿（假绿）—— 两者在台账里
都只是一个词，没有任何其它信号。2026-12-13 实测它把
`四象限：8 个 case，失败 0 个 -> PASS` 判成 RED（R5 只看子串「失败」在不在），
而修法 `_zero_count` / `_nz_count` 当时只有一句「七例自检 7/7」写在 commit
message 里，**没有脚本、没有 gate、重跑不出来**。本文件就是把它补成可重跑的判据。

判据三条：
  C1 每个 case 的 status 必须等于期望（逐例，不作整体断言）
  C2 覆盖数 >= 12 —— 防「只留几条好过的」把分母做小
  C3 每个 case 的 verdict 片段不许为空 —— 空 verdict 等于「判了但说不出为什么」

阴性对照（必须 RED / SKIP-ONLY / CRASH 的）与阳性对照（必须 GREEN 的）同场：
`--mutate zero-substring` 把 `_zero_count`/`_nz_count` 换成旧的字面子串判断，
C1 必须在 case `r5-zero-fail` 上变红。没有这个变异体，「判据能区分新旧」是未验证的声明。
"""
import re
import sys
import types

sys.stdout.reconfigure(encoding="utf-8")

RUNNER = "tmp/run_all_gates.py"

# R1 的触发词（与 runner 里那条正则同源）。回显被测输入前必须先遮掉。
_MASK = re.compile(r"未被杀|未被正确处理|未被捕获|不够格|\*\*不符\*\*")

# (name, rc, stdout, 期望 status)  —— 期望值全部来自实际见过的 gate 输出形态
CASES = [
    # ── R5：第一列最后一个判定行。这里就是 §0.7 ① 的原始 bug ──
    ("r5-zero-fail", 0, "四象限：8 个 case，失败 0 个 -> PASS\n", "GREEN"),
    ("r5-nonzero-fail", 1, "四象限：8 个 case，失败 3 个 -> PASS\n", "RED"),
    ("r5-zero-skip", 0, "PASS 0   FAIL 0\n", "SKIP-ONLY"),
    # ── R2：带数字的汇总行，三种形态 ──
    ("r2-pass-fail", 0, "PASS 5   FAIL 0   SKIP 2\n", "GREEN"),
    ("r2-has-fail", 1, "PASS 4   FAIL 1   SKIP 0\n", "RED"),
    ("r2-words", 0, "11 passed, 0 failed, 2 skipped\n", "GREEN"),
    ("r2-slash", 0, "11/11 passed, 0 failed\n", "GREEN"),
    # ── rc 与汇总行矛盾：rc 非零就是没跑完，不许因为字面 PASS 而绿 ──
    ("r2-rc-nonzero", 1, "PASS 5   FAIL 0\n", "RED"),
    # ── R1：自检自陈没抓到，优先于任何正面字面 ──
    ("r1-beats-pass", 0, "变异体未被杀\nPASS 9   FAIL 0\n", "RED"),
    # ── R4：正面结语 ──
    ("r4-selfcheck-ok", 0, "自检通过\n", "GREEN"),
    # ── R6：什么都没判出来 —— 不许算绿 ──
    ("r6-nothing", 0, "just some log lines\nmore log\n", "CRASH"),
    ("r6-empty", 0, "", "CRASH"),
    # ── 小写汇总行：`.mjs` 判据（gate_auto_update*）印的是 `pass=` / `fail=` ──
    # 2026-12-16 实测：只认大写时，真 RED 被判成 **CRASH**，于是「我改坏了
    # 代码」与「环境坏了」在报表上完全等价 —— 本仓明令禁止的语义混淆。
    # 阳性：小写 RED 必须 RED；阴性：小写 GREEN 仍 GREEN（re.I 不放宽判定）。
    ("r2-lower-green", 0, "GATE PASS  pass=632 fail=0\n", "GREEN"),
    ("r2-lower-red", 1, "GATE FAIL  pass=616 fail=2\n  - 某条断言\n", "RED"),
    ("r2-lower-red-rc0", 0, "GATE FAIL  pass=620 fail=4\n", "RED"),
    ("r5-lower-fail", 1, "某节：fail=3 条\n", "RED"),
    # ── 解释器错配：CRASH 的正确含义 ──
    # 2026-12-16：7 条 gate 需要 `D:/python.exe`（unicorn / mcp），
    # 而 GATE_PY 只映射了 3 条 → 另 4 条在默认 fast 档长期显示 CRASH。
    # CRASH 的语义是「判据根本没跑」，它**不能**与 RED 混同，
    # 也不能被算进「本轮 GREEN」的分母。这里锁住三件事：
    #   ① ModuleNotFoundError 的 traceback 没有结论行 → 必须 CRASH
    #   ② 同一 gate 换对解释器后印出 PASS n FAIL 0 → 必须 GREEN
    #   ③ 两者不能都被归成 RED（那会把「环境坏了」说成「代码坏了」）
    ("crash-no-module", 1,
     "Traceback (most recent call last):\n"
     '  File "tmp/gate_sturb_golden.py", line 24, in <module>\n'
     "ModuleNotFoundError: No module named 'unicorn'\n", "CRASH"),
    ("green-after-python-fix", 0,
     "PASS 8   FAIL 0   （召回 hit=7/7）\n", "GREEN"),
]


def load_classify(mutate=None):
    """从 runner 源码里取 classify（连它依赖的 re 一起），不执行 runner 主体。"""
    src = open(RUNNER, encoding="utf-8").read()
    start = src.index("def classify(rc, out):")
    end = src.index("\nrows = []", start)
    body = src[start:end]
    if mutate == "zero-substring":
        # 旧实现：只看「失败」在不在。这是 §0.7 ① 修掉的形态。
        body = re.sub(r"def _zero_count\(s\):.*?return all\(int\(h\.group\(1\)\) == 0 for h in hits\)",
                      "def _zero_count(s):\n        return False", body, flags=re.S)
        body = re.sub(r"def _nz_count\(s\):.*?return None$",
                      "def _nz_count(s):\n        return 1 if '失败' in s or 'FAIL' in s else None",
                      body, flags=re.S | re.M)
    mod = types.ModuleType("runner_classify")
    mod.__dict__["re"] = re
    exec(compile(body, RUNNER, "exec"), mod.__dict__)
    return mod.classify


def run(mutate=None):
    classify = load_classify(mutate)
    checks = []
    for name, rc, out, want in CASES:
        got, why = classify(rc, out)
        # 回显 verdict 时必须遮掉 R1 的触发词。
        # 本 gate 的 case 数据里故意带着「变异体未被杀」这类串（那是被测输入），
        # 原样打出来会让**外层 runner 的 R1** 把本 gate 判成 RED —— 实测踩过：
        # `--only runner_classify` 得到 `RED / PASS C1 r1-beats-pass -> RED got RED / 变异体未被杀`。
        # 门禁自己伪造了被测对象的症状，等于门禁在撒谎。
        shown = _MASK.sub("<R1-TRIGGER>", (why or ""))
        checks.append(("C1 %-16s -> %-9s" % (name, want), got == want,
                       "got %s / %s" % (got, shown[:60])))
    checks.append(("C2 case 数 >= 12", len(CASES) >= 12, "n=%d" % len(CASES)))
    empty = [n for n, rc, out, want in CASES
             if not (classify(rc, out)[1] or "").strip()]
    checks.append(("C3 verdict 非空", not empty, "空=%s" % (empty or "无")))
    return checks


def main():
    tag = "production"
    for i, a in enumerate(sys.argv[1:]):
        if a == "--mutate":
            tag = sys.argv[i + 2]
    checks = run(tag if tag != "production" else None)
    bad = 0
    for name, ok, detail in checks:
        if not ok:
            bad += 1
        print("  %-4s %-38s %s" % ("PASS" if ok else "FAIL", name, detail))
    print("\nPASS %d   FAIL %d   （模式=%s）" % (len(checks) - bad, bad, tag))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
