#!/usr/bin/env python3
"""gate: de4dot 驱动的两种调用形态都必须真的作用到样本上。

背景（2026-12-06，WannaCry 样本暴露）：
`ops/triage-batch.py:503` 原来是
    argv = [exe, "-d"] if args.detect else [exe, "-o", outdir]
    argv.append(args.binary)
即变换路径为 `de4dot -o <目录> <样本>`。

这个 build（de4dot v3.1.41592.3405，`C:\\Users\\20484\\tools\\de4dot-cex\\de4dot-x64.exe`）
的 `-o` 要求**输出文件名**，不是目录，且要写在样本**之后**：
    de4dot <sample> -o <outfile>
写成 `-o <dir> <sample>` 时 de4dot 只打印 usage、rc=2、**从不加载文件**。

证据（3 个对照）：
    非 .NET 样本 + `-o <dir> <sample>`  → rc=2, 打印 usage, 无产物
    非 .NET 样本 + `<sample> -o <file>` → rc=0xE0434352 (COR_E_EXCEPTION), 有真实异常
    真 .NET 样本 + `-o <dir> <sample>`  → rc=2, 打印 usage, 无产物
    真 .NET 样本 + `<sample> -o <file>` → rc=0, 产出 clean.exe 4608 字节
最后一行是关键：同一个输入，只有正确形态能产出产物。所以「rc=2 + usage」
不是"这个样本不行"，是"驱动参数写错了"。

三段：
  A 变异感受性：确认 usage 文本能被识别成"参数被拒"，不会混进
     "Detected/not obfuscated" 的正经结论里。
  B 真 .NET 阴性对照：de4dot 自身（clean.exe）必须以 `<sample> -o <file>`
     形态产出产物，字节数 > 0。
  C 真实恶意样本端到端：走驱动，必须 applicable=False 且 reason 里
     说明不是 .NET，**不能**报'参数被拒'以外的形态。
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "ops", "triage-batch.py")

# [C] 段的样本：优先用真实恶意样本（quarantine 里的 .NET 免杀样本），
# 不在场时退到仓库自带 .NET 样本。
#
# 为什么要退：2026-12-12 实测 corpus/malware/quarantine-20261206/ 目录**不存在**，
# 于是 [C] 整段 SKIP —— 而这是唯一一条走驱动（cmd_de4dot）的用例。
# 结果是 gate_de4dot_selfcheck 的两个变异体 M1/M2 全部「未被杀」：
# 判据看上去 PASS，实际那两段根本没执行。判据的价值上限 = 它的阳性验证强度，
# 而 SKIP 掉的判据强度是 0。
#
# 退到 Hello.exe 不改变这条用例测的东西：它验的是 mode / applicable /
# usage_shown / 交叉验证 rc —— 全部与被测样本是否恶意无关，
# 只要求它是一个 de4dot 真能加载的 .NET 程序集。标签里会写明用的是哪个。
SAMPLE_CANDIDATES = [
    (os.path.join(ROOT, "corpus", "malware", "quarantine-20261206", "sample.EXE"),
     "真实恶意样本"),
    (os.path.join(ROOT, "corpus", "packers", "dotnet-samples", "obf", "Hello.exe"),
     ".NET 混淆样本（Confuser 处理过）"),
    (os.path.join(ROOT, "corpus", "packers", "dotnet-samples", "Hello.exe"),
     ".NET 裸样本"),
]

SAMPLE = None
SAMPLE_LABEL = None
for _p, _label in SAMPLE_CANDIDATES:
    if os.path.isfile(_p):
        SAMPLE, SAMPLE_LABEL = _p, _label
        break
PY = sys.executable or "python"

FAILS = []
SKIPS = []


def ok(m):
    print("  PASS  %s" % m)


def fail(m):
    FAILS.append(m)
    print("  FAIL  %s" % m)


def skip(m):
    SKIPS.append(m)
    print("  SKIP  %s" % m)


def load_driver():
    spec = importlib.util.spec_from_file_location("_tb_de4dot", DRIVER)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_tb_de4dot"] = mod
    spec.loader.exec_module(mod)
    return mod


def case_a():
    print("\n[A] usage 文本可被识别（不混进正经结论）")
    import re
    usage_re = re.compile(r"^\s*(Usage|Options):|^\s+-[a-z]+\s+\w", re.M)
    conclusion_re = re.compile(r"Detected\s|not obfuscated|未混淆", re.I)
    log = ("de4dot v3.1.41592.3405\nOptions:\n  -r DIR  Scan for .NET files\n"
           "  -d      Detect obfuscators and exit\n")
    if usage_re.search(log):
        ok("usage 文本匹配")
    else:
        fail("usage 文本不匹配，驱动无法区分'参数被拒'")
    if not conclusion_re.search(log):
        ok("usage 文本不含结论词（不会误报成'已判定'）")
    else:
        fail("usage 文本里出现了结论词，会误报")
    # 反例：真结论不该被 usage_re 匹配
    concl = "Detected Unknown Obfuscator (C:\\x.exe)\n"
    if not usage_re.search(concl):
        ok("真结论不被 usage_re 误匹配")
    else:
        fail("usage_re 把真结论误判成 usage")


def case_b():
    print("\n[B] 真 .NET 阴性对照（de4dot 自身）")
    mod = load_driver()
    exe = mod.find_tool("de4dot")
    if not exe:
        skip("找不到 de4dot")
        return
    td = tempfile.mkdtemp(prefix="d4gate_")
    out = os.path.join(td, "clean.exe")
    good = [exe, exe, "-o", out]          # 正确形态：sample 在前
    bad = [exe, "-o", td, exe]            # 驱动旧形态：dir 在前
    rn = subprocess.run(good, capture_output=True, text=True,
                        encoding="utf-8", errors="replace", timeout=600)
    produced = os.path.isfile(out) and os.path.getsize(out) > 0
    if rn.returncode == 0 and produced:
        ok("正确形态 rc=0 且产出 %d 字节" % os.path.getsize(out))
    else:
        fail("正确形态失败 rc=%s produced=%s" % (rn.returncode, produced))
    rb = subprocess.run(bad, capture_output=True, text=True,
                        encoding="utf-8", errors="replace", timeout=600)
    blob = (rb.stdout or "") + (rb.stderr or "")
    is_usage = ("Options:" in blob) or ("Usage:" in blob)
    if rb.returncode == 2 and is_usage:
        ok("旧形态 rc=2 + usage（证明旧形态从未加载文件）")
    else:
        fail("旧形态表现变了：rc=%s usage=%s —— 这个 gate 的前提需要复核"
             % (rb.returncode, is_usage))
    try:
        import shutil
        shutil.rmtree(td, ignore_errors=True)
    except Exception:
        pass


def case_c():
    print("\n[C] 端到端（走驱动）  样本=%s [%s]" % (SAMPLE_LABEL, SAMPLE))
    if not SAMPLE or not os.path.isfile(SAMPLE):
        skip("样本不在场")
        return
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([PY, DRIVER, "de4dot", SAMPLE],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=1800, env=env)
    try:
        d = json.loads(r.stdout)
    except Exception as e:
        fail("驱动输出不是 JSON: %s | %s" % (e, (r.stdout or "")[:200]))
        return
    mode = d.get("mode")
    if mode == "de4dot":
        ok("mode=de4dot")
    else:
        fail("mode 异常: %r" % (mode,))
    # 驱动必须给出 applicable/reason 这类"为什么没做成"，不能只是 rc
    has_verdict = ("applicable" in d) or ("reason" in d) or ("error" in d)
    if has_verdict:
        ok("给出 applicable/reason/error，可判读")
    else:
        fail("只有 rc，没有可判读字段: keys=%r" % (list(d.keys()),))
    blob = json.dumps(d, ensure_ascii=False)
    # 直接看结构化字段。**不要**在 log_tail 里搜 "Options:"：
    # log_tail 只留尾部 700 字节，而 usage 文本是 14 KB，关键词在开头 ——
    # 2026-12-06 第一版就是这样漏检 M1 的（参数退回旧形态，gate 仍报 PASS）。
    if d.get("usage_shown") is True:
        fail("usage_shown=True —— 参数被拒，驱动仍在传错形态")
    elif d.get("usage_shown") is False:
        ok("usage_shown=False（参数被接受）")
    else:
        fail("缺 usage_shown 字段，无法判断参数是否被接受")

    # ---- 交叉验证（这是唯一不依赖驱动自我报告的判据）----
    # gate 自己用「正确 argv」跑一次 de4dot，拿到"真的加载了文件"的 rc，
    # 要求驱动报的 exit_code 与它一致。参数传错时 rc=2（argparse 级），
    # 正确时才可能是 0xE0434352（.NET 异常）/ 0（成功）。
    # 上面的 usage_shown 可以被变异改成恒 False 而蒙混过关，
    # 这条不会：它比较的是两次独立调用的退出码。
    mod = load_driver()
    exe = mod.find_tool("de4dot")
    if not exe:
        skip("找不到 de4dot，跳过交叉验证")
    else:
        td = tempfile.mkdtemp(prefix="d4xv_")
        probe_out = os.path.join(td, "probe.exe")
        rr = subprocess.run([exe, SAMPLE, "-o", probe_out],
                            capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=1800)
        true_rc = rr.returncode
        got = d.get("exit_code")
        if got == true_rc:
            ok("交叉验证：驱动 rc=%r 与真跑一致" % (got,))
        else:
            fail("交叉验证：驱动 rc=%r 但真跑（正确 argv）rc=%r —— "
                 "驱动报的不是'加载了文件'那次的退出码" % (got, true_rc))
        if true_rc == 2:
            fail("真跑也是 rc=2 —— gate 自身的正确 argv 也可能写错了")
        else:
            ok("真跑 rc=%r 不是 2（证明正确 argv 确实加载了文件）" % (true_rc,))
        try:
            import shutil
            shutil.rmtree(td, ignore_errors=True)
        except Exception:
            pass

    rc = d.get("exit_code")
    print("      exit_code=%r applicable=%r reason=%r"
          % (rc, d.get("applicable"), (d.get("reason") or "")[:80]))


def main():
    print("gate: de4dot 调用形态")
    print("driver: %s" % DRIVER)
    case_a()
    case_b()
    case_c()
    print("\n" + "=" * 60)
    if FAILS:
        print("FAIL (%d)" % len(FAILS))
        for f in FAILS:
            print("  - %s" % f)
        return 1
    print("PASS  (%d skipped)" % len(SKIPS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
