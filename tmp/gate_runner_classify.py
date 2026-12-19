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
import os
import re
import subprocess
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


def _changed_checks():
    """`_git_changed()` 判据 —— 它是 `--changed` 唯一的输入源。

    ## 为什么单独守它

    同一段代码里的第三段曾经写成 `subprocess.run(["ls-files", "--others", ...])`
    ——**少了 `"git"` 前缀**，每次都 `FileNotFoundError`，又被 `except Exception: pass`
    吃掉。于是「未跟踪的新文件从不进入改动集」这件事没有任何迹象：
    `_git_changed("HEAD")` 返回 4 个文件，真实未跟踪候选 471 个。

    在这个白名单式 .gitignore 的工作区里，那等于**新写的插件、新加的 gate
    改了也不会被 `--changed` 选中** —— 门禁静默失效，而报表上一片正常。

    判据三条：
      G1 源码里不存在「不带 git 前缀的子命令」
      G2 行为：`_GIT_ERRORS` 调用后必须为空（任何一种收集失败都要显形）
      G3 行为：返回值必须严格多于「已跟踪修改数」（未跟踪分支真的贡献了条目）
    """
    src = open(RUNNER, encoding="utf-8").read()
    checks = []

    # G1 静态：每条 git 调用都必须经由 _git()，且 _git 里带 "git" 前缀。
    #
    # 必须先去掉注释再匹配 —— `run_all_gates.py` 里那行带缺陷的历史写法
    # 就写在注释里（「这里曾经写成 subprocess.run([\"ls-files\", ...])」），
    # 直接正则会在注释上命中，判据于是自己造出一个假 RED。实测踩过一次。
    code = "\n".join(re.sub(r"#.*$", "", ln) for ln in src.split("\n"))
    bare = re.findall(r'subprocess\.run\(\s*\["(?!(?:git|python|node)\b)([a-z\-]+)"', code)
    bare = [b for b in bare if b in ("ls-files", "diff", "show", "log", "status")]
    checks.append(("G1 没有裸 git 子命令（必须带 git 前缀）",
                   not bare, "发现=%s" % (bare or "无")))
    checks.append(("G1 _git() 存在且带 git 前缀",
                   'subprocess.run(["git"] + list(args)' in src,
                   "见 _git() 实现"))

    # G2/G3 行为：从源码里抽 _git / _git_changed 真跑一遍。
    try:
        # 必须从 `_TRACKED_ONLY_DIRS` 起切 —— `_GIT_ERRORS` 在它之后，
        # 从后者起切会漏掉 _git_changed 依赖的模块级常量（实测 NameError）。
        start = src.index("_TRACKED_ONLY_DIRS = (")
        end = src.index("if ONLY:")
        frag = src[start:end]
    except ValueError as exc:
        checks.append(("G2 能取到 _git_changed 片段", False, str(exc)))
        return checks
    ns = {"os": os, "subprocess": subprocess,
          "ROOT": os.path.dirname(os.path.dirname(os.path.abspath(RUNNER)))}
    exec(compile(frag, RUNNER, "exec"), ns)
    # 被测函数自己抛也算结论：必须变成 FAIL，而不是让门禁崩掉。
    # 「门禁崩了」与「门禁判红」在台账上都是 rc!=0，但只有后者说得清是哪条断了。
    try:
        touched = ns["_git_changed"]("HEAD")
    except Exception as exc:
        checks.append(("G2 _git_changed 不得抛异常", False,
                       "%s: %s" % (type(exc).__name__, str(exc)[:80])))
        return checks
    errs = ns.get("_GIT_ERRORS") or []

    checks.append(("G2 收集过程零失败（_GIT_ERRORS 为空）", not errs,
                   "errs=%s" % (errs[:2] or "无")))

    tracked = set()
    for cmd in (["diff", "--name-only", "HEAD"], ["diff", "--cached", "--name-only"]):
        r = subprocess.run(["git"] + cmd, cwd=ns["ROOT"],
                           capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        tracked |= {ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()}
    extra = touched - tracked
    # ★ 这条判据必须能区分「收集能力坏了」与「工作区里本来就干净」（2026-12-19）。
    #
    # 原实现断言 `len(touched) > len(tracked)`，隐含前提是**工作区里存在未跟踪文件**。
    # 2026-12-19 把 440 条未跟踪噪音清干净（该入库的入库、该忽略的加规则）之后，
    # touched 与 tracked 同时变成 0，`0 > 0` 为假 —— 门禁判红，
    # 而 `_git_changed` 本身**没有任何问题**。这是判据绑了外部可变状态：
    # 用户整理干净工作树反而把门禁打红。
    #
    # 正确的判据分两种情形：
    #   · 有未跟踪文件 → 必须严格多于已跟踪修改（原断言，能力验证）；
    #   · 没有未跟踪文件 → 这条无从验证，如实标「本轮无未跟踪文件可验证」，
    #     而不是判红、也不是判绿。**判绿会掩盖收集能力真的坏掉**。
    untracked_all = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=ns["ROOT"], capture_output=True, text=True,
        encoding="utf-8", errors="replace")
    untracked_list = [ln.strip() for ln in (untracked_all.stdout or "").splitlines() if ln.strip()]
    if untracked_list:
        checks.append(("G3 未跟踪分支真的贡献了条目（返回值 > 已跟踪修改）",
                       len(touched) > len(tracked),
                       "touched=%d tracked=%d extra=%d"
                       % (len(touched), len(tracked), len(extra))))
    else:
        # 没有可验证的输入：既不算通过也不算失败，单独一档说明。
        checks.append(("G3 未跟踪分支真的贡献了条目（返回值 > 已跟踪修改）",
                       None, "本轮工作区无未跟踪文件（已入库/已忽略），该能力无从验证"))
    # 只要工作区里存在未跟踪的 plugins/ 源文件，它就必须出现在改动集里 ——
    # 这正是「新写插件改了不被选中」那个症状的直接反面。
    r = subprocess.run(["git", "ls-files", "--others", "--exclude-standard"],
                       cwd=ns["ROOT"], capture_output=True, text=True,
                       encoding="utf-8", errors="replace")
    plug = [ln.strip() for ln in (r.stdout or "").splitlines()
            if ln.strip().startswith("plugins/")]
    if plug:
        miss = [p for p in plug if p not in touched]
        checks.append(("G3 未跟踪的 plugins/ 源文件全部进入改动集",
                       not miss, "漏=%d 例 %s" % (len(miss), miss[:2])))
    else:
        checks.append(("G3 未跟踪的 plugins/ 源文件全部进入改动集", True,
                       "本轮无未跟踪 plugins/（已入库），跳过"))
    _chg_region = src[src.index("_GIT_ERRORS = []"):src.index("if ONLY:")]
    checks.extend([
        ("G4 不再有 except Exception: pass 吞掉收集失败",
         "except Exception:\n        pass" not in _chg_region,
         "已改为记录到 _GIT_ERRORS"),
        ("G4 --changed 会把收集失败打出来",
         "_GIT_ERRORS:" in src and "改动集收集有失败项" in src,
         "_GIT_ERRORS 已接到选择说明之前"),
    ])
    return checks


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
    # G* 与 classify 无关（它守的是 classify 的**输入来源**），放在 mutate 分支之外：
    # 变异体只改 classify，不该让 G* 跟着变红或变绿。
    checks.extend(_changed_checks())
    return checks


def main():
    tag = "production"
    for i, a in enumerate(sys.argv[1:]):
        if a == "--mutate":
            tag = sys.argv[i + 2]
    checks = run(tag if tag != "production" else None)
    bad = 0
    skipped = 0
    for name, ok, detail in checks:
        # 三态：True=通过，False=失败，None=无从验证（例如工作区里没有
        # 未跟踪文件时「未跟踪分支确实贡献了条目」这条）。
        #
        # 把 None 计入 FAIL 会让「用户把工作树整理干净」变成门禁红灯；
        # 计入 PASS 又会掩盖收集能力真的坏掉。所以单独一档，既不算过也不算败，
        # 并在汇总里显式报数 —— 未执行的不是绿。
        if ok is None:
            skipped += 1
            print("  %-4s %-38s %s" % ("SKIP", name, detail))
            continue
        if not ok:
            bad += 1
        print("  %-4s %-38s %s" % ("PASS" if ok else "FAIL", name, detail))
    tail = "\nPASS %d   FAIL %d" % (len(checks) - bad - skipped, bad)
    if skipped:
        tail += "   SKIP %d（无从验证，不算通过）" % skipped
    print(tail + "   （模式=%s）" % tag)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
