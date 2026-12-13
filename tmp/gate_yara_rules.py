#!/usr/bin/env python3
"""gate: yara 驱动必须区分「规则集编不过」与「跑完了没命中」。

背景（2026-12-06，WannaCry 样本暴露）：
拿 `Yara-Rules/rules` 整库去扫时，yara-x 的 stderr 有 14015 行 / 1565 个
error（`include "./webshells/..." not found in any of the include directories`），
stdout 是 0 行。旧驱动把 stdout 当命中、把 rc!=0 当"扫描失败"，于是报

    hit_count=0  exit_code=1

—— 与"跑完了但没命中"完全无法区分，而这正是「没有规则命中」这种
**看起来正常的结论**。规则集编不过时，命中数根本没有意义。

三段：
  A 整库 → unknown：必须报 rule_errors/missing_includes，
     绝不能给出 hit_count 作为结论。
  B 子目录（crypto）→ pass：hit_count>0，rule_errors=0，
     且必须含 'RijnDael_AES'。**这条同时是 A 的对照**：同一个样本，
     换规则集从"编不过"变成"有命中"，证明 A 的 unknown 不是样本性质。
  C 子目录（capabilities）→ pass：hit_count>0，含 'win_registry'。
     C 与 B 测不同规则族，避免"A 的失败只是因为某个规则集坏了"。
  D 只有语法错误、**没有**缺 include 的构造规则集 → 仍须 unknown。
     A 段里 missing_includes=1440 非零，会把 `n_err or n_missing_inc`
     这个「或」的 n_err 分支遮住 —— 2026-12-06 的 M2 变异
     （n_err 恒 0）因此漏检。D 用 tmp/yara_broken/（1 个好规则 +
     1 个语法错规则，missing_includes=0）单独压 n_err 分支。
"""
import importlib.util
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "ops", "triage-batch.py")
RULES = r"C:\Users\20484\tools\yara-rules"

# 每一段用**它自己那条规则真正需要的**样本，而不是全 gate 共用一个。
#
# 2026-12-12 实测：原实现四段共用一个 SAMPLE =
# `corpus/malware/quarantine-20261206/sample.EXE`，那个目录**不存在**，
# 于是 A/B/C/D 全部 SKIP —— gate 报「PASS (4 skipped)」，
# 而 gate_yara_selfcheck 的 M1/M2 两个变异体因此「未被杀」。
# 判据的价值上限 = 它的阳性验证强度，SKIP 掉的判据强度是 0。
#
# 现在：
#   - A（整库 → 必须 unknown）与 D（只有语法错 → 必须 unknown）
#     验的是**规则集健康度**，与样本内容无关，只要是个能跑的文件即可；
#     D 段更彻底 —— 规则集和样本都由本段自己造。
#   - B（crypto → 必须命中 RijnDael_AES）需要样本里真有 AES Te0 表/S-box。
#     实测 putty.exe / 7z2408-x64.exe / Hello.exe 都**没有**（它们用
#     ChaCha/BLAKE2/MD5），所以本段自造一个含 Te0[0..1] 与 sbox[0..31] 的
#     最小 PE。这不是"为了让 gate 变绿而挑样本"：规则 RijnDael_AES 的
#     $c0 就是那 8 个字节，样本必须含它才可能命中，这是规则的**定义**。
#   - C（capabilities → 必须命中 win_registry + win_files_operation）
#     规则条件是 `"advapi32.dll" nocase and 1 of ($c*)` 与
#     `"kernel32.dll" nocase and 3 of ($c*)`。实测 putty.exe 满足
#     （registry 5/6、files 8/11）。
def _pick(*rels):
    for rel in rels:
        p = os.path.join(ROOT, rel.replace("/", os.sep))
        if os.path.isfile(p):
            return p
    return None


# A/D 段：任何存在的可执行样本都行（它们只验规则集，不验命中）
SAMPLE_ANY = _pick("corpus/malware/quarantine-20261206/sample.EXE",
                   "corpus/windows/putty.exe",
                   "corpus/windows/7z2408-x64.exe")
# C 段：必须含 advapi32.dll + Reg* 与 kernel32.dll + 3×文件 API
SAMPLE_CAP = _pick("corpus/malware/quarantine-20261206/sample.EXE",
                   "corpus/windows/putty.exe",
                   "corpus/windows/7z2408-x64.exe")
# B 段：含 AES Te0/S-box —— 由 case_b() 自己造，这里只留作路径占位
SAMPLE_AES = os.path.join(ROOT, "tmp", "aes_probe.exe")

BROKEN = os.path.join(ROOT, "tmp", "yara_broken")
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


def run_driver(rules, sample=None):
    sample = sample or SAMPLE_ANY
    if not sample:
        return None, "没有可用样本"
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    r = subprocess.run([PY, DRIVER, "yara", sample, "--rules", rules],
                       capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=3600, env=env)
    try:
        return json.loads(r.stdout), None
    except Exception as e:
        return None, "%s | %s" % (e, (r.stdout or "")[:300])


def case_a():
    print("\n[A] 整库规则集 → 必须 unknown（不允许把 hit_count 当结论）")
    if not SAMPLE_ANY:
        skip("没有可用的可执行样本")
        return
    if not os.path.isdir(RULES):
        skip("规则库不在场: %s" % RULES)
        return
    d, err = run_driver(RULES)
    if err:
        fail("驱动输出不可解析: %s" % err)
        return
    ne = d.get("rule_errors") or 0
    mi = d.get("missing_includes") or 0
    if ne or mi:
        ok("报出 rule_errors=%d missing_includes=%d" % (ne, mi))
    else:
        fail("整库却没报出规则错误 —— 说明这类失败仍会被当成'没命中'")
    if d.get("error"):
        ok("给出 error 说明")
    else:
        fail("没有 error 字段，下游看不出规则集坏了")


def case_b():
    print("\n[B] crypto 子目录 → pass 且含 RijnDael_AES")
    # 规则 RijnDael_AES 的 $c0 就是 AES Te0 表首两个 32-bit 字
    # (A5 63 63 C6 84 7C 7C F8)，RijnDael_AES_CHAR 是 S-box 前 32 字节。
    # 库里现有的真 PE 都没有这些常量（putty 用 ChaCha/BLAKE2/MD5，
    # 7z 用自研 SHA-256），所以本段**自造**一个含它们的样本 —— 无外部依赖。
    import struct
    os.makedirs(os.path.dirname(SAMPLE_AES), exist_ok=True)
    buf = bytearray(0x400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    aes_te0 = bytes.fromhex("A56363C6847C7CF8")
    aes_sbox = bytes.fromhex("637C777BF26B6FC53001672BFED7AB76"
                             "CA82C97DFA5947F0ADD4A2AF9CA472C0")
    buf[0x200:0x200 + len(aes_te0)] = aes_te0
    buf[0x220:0x220 + len(aes_sbox)] = aes_sbox
    with open(SAMPLE_AES, "wb") as f:
        f.write(bytes(buf))
    sub = os.path.join(RULES, "crypto")
    if not os.path.isdir(sub):
        skip("crypto 规则不在场")
        return
    d, err = run_driver(sub, SAMPLE_AES)
    if err:
        fail("驱动输出不可解析: %s" % err)
        return
    n = d.get("hit_count") or 0
    names = " ".join(d.get("hits") or [])
    if (d.get("rule_errors") or 0) == 0:
        ok("rule_errors=0")
    else:
        fail("crypto 子目录居然有规则错误: %r" % d.get("rule_errors"))
    if n > 0:
        ok("hit_count=%d" % n)
    else:
        fail("hit_count=0 —— 这条是 A 段的对照，必须非零")
    if "RijnDael_AES" in names:
        ok("命中 RijnDael_AES")
    else:
        fail("未命中 RijnDael_AES，实际: %r" % (d.get("hits"),))


def case_c():
    print("\n[C] capabilities 子目录 → pass 且含 win_registry")
    if not SAMPLE_CAP:
        skip("没有满足 capabilities 前提的样本")
        return
    sub = os.path.join(RULES, "capabilities")
    if not os.path.isdir(sub):
        skip("capabilities 规则不在场")
        return
    d, err = run_driver(sub, SAMPLE_CAP)
    if err:
        fail("驱动输出不可解析: %s" % err)
        return
    n = d.get("hit_count") or 0
    names = " ".join(d.get("hits") or [])
    if n > 0:
        ok("hit_count=%d" % n)
    else:
        fail("hit_count=0")
    for want in ("win_registry", "win_files_operation"):
        if want in names:
            ok("命中 %s" % want)
        else:
            fail("未命中 %s，实际: %r" % (want, d.get("hits")))


def case_d():
    print("\n[D] 只有语法错误、无缺 include → 仍须 unknown")
    if not SAMPLE_ANY:
        skip("没有可用的可执行样本")
        return
    # 自己造规则集，不依赖 gate 树外的 fixture。
    # 2026-12-06：第一版把 BROKEN 指向 <ROOT>/tmp/yara_broken，自检在临时树里
    # 跑时该目录不存在 → case D 直接 SKIP → M2 变异永远抓不到。
    # 判据依赖的输入必须由判据自己生产。
    import tempfile
    td = tempfile.mkdtemp(prefix="yara_broken_")
    with open(os.path.join(td, "ok.yar"), "w", encoding="utf-8") as f:
        f.write('rule good_one {\n  strings:\n    $a = "This program cannot"\n'
                '  condition:\n    $a\n}\n')
    with open(os.path.join(td, "bad.yar"), "w", encoding="utf-8") as f:
        f.write('rule broken_rule {\n  strings:\n    $a = "x\n  condition:\n'
                '    $a and\n}\n')
    try:
        d, err = run_driver(td)
    finally:
        import shutil
        shutil.rmtree(td, ignore_errors=True)
    if err:
        fail("驱动输出不可解析: %s" % err)
        return
    ne = d.get("rule_errors") or 0
    mi = d.get("missing_includes") or 0
    if ne > 0:
        ok("rule_errors=%d" % ne)
    else:
        fail("rule_errors=0 —— 语法错没被数到（A 段被 missing_includes 遮住了）")
    if mi == 0:
        ok("missing_includes=0（正是本段要的隔离条件）")
    else:
        fail("missing_includes=%d，D 段失去隔离意义" % mi)
    if d.get("error"):
        ok("给出 error 说明")
    else:
        fail("没有 error 字段")


def main():
    print("gate: yara 规则集健康度")
    print("driver: %s" % DRIVER)
    case_a()
    case_b()
    case_c()
    case_d()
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
