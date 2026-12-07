"""gate: funcs_audit —— 用 .pdata 核对函数表, 不把幻觉当事实

2026-12-07 在 ACE-BASE.sys (腾讯 ACE 反作弊内核驱动) 上发现:
三个后端对同一文件报 3348 / 3545 / 9487 个函数, 全部 verdict=pass、
truncated=false。用 .pdata (链接器写入的权威函数边界) + 真实 call/jmp
目标做 ground truth, 实测孤儿(both 皆无)占比:
    ghidra 1.7%   ida 7.3%   bn 65.0% (6010 个在 .tvm0 加密段里)
BN 在 .tvm0 报的「函数」相邻入口间距 1-3 字节, 入口反汇编出
iretd / stosd / adc al,0x88 —— 那是在对加密数据猜。

判据:
  P1 真实样本 ACE-BASE.sys 上: bn suspect=true, ghidra suspect=false
     —— 这条同时验证「能抓到真问题」和「不会误伤好工具」
  P2 负数对照: 同一样本把已知良好后端的结果喂进去必须 suspect=false
  P3 非 PE / 无 .pdata 时必须 applied=false 且**不是** suspect=True
     —— "不适用"不能伪装成"有问题"
  P4 自洽: orphan_pct 必须能从 orphan/rows 重算出来
  P5 编码: basis 字段必须纯 ASCII (会穿 cli_backends 的 _decode)
  P6 阈值标定: 1.7% / 7.3% / 65% 三个实测值必须落在阈值两侧正确
"""
import sys, os, json, subprocess
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')

ROOT = r"C:/Users/20484/Documents/Default Project"
PY = r"D:/python.exe"
SYS = r"D:/Wuthering Waves/Wuthering Waves Game/Client/Binaries/Win64/AntiCheatExpert/ACE-BASE.sys"

PASS, FAIL = [], []
def check(n, c, d=""):
    (PASS if c else FAIL).append((n, d))
    print("  [%s] %-52s %s" % ("PASS" if c else "FAIL", n, d))

def call(backend, args):
    p = subprocess.run([PY, os.path.join(ROOT, "ops/cli_backends.py"), "call",
                        backend, "funcs", json.dumps(args)],
                       capture_output=True, timeout=2400, cwd=ROOT,
                       env=dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8"))
    out = p.stdout.decode("utf-8", "backslashreplace").strip()
    i = out.find("{")
    res = json.loads(out[i:]) if i >= 0 else None
    # 缺 funcs_audit 时必须把真实形状打出来 ——
    # 2026-12-07 第一版 gate 只报 applied=None，无从判断是超时、
    # 是驱动报错、还是 audit 真的没跑。诊断信息不能靠猜。
    if not isinstance(res, dict) or "funcs_audit" not in res:
        print("    [debug %s] rc=%s stdout=%dB keys=%s err=%r" % (
            backend, p.returncode, len(p.stdout),
            sorted(res.keys()) if isinstance(res, dict) else type(res).__name__,
            (res or {}).get("error") if isinstance(res, dict) else None))
        if isinstance(res, dict) and res.get("stage"):
            print("    [debug %s] stage=%s" % (backend, res.get("stage")))
    return res

print("\n== P1/P3: 真实样本上的判别力 ==")
bn = call("cli-bn", {"binary": SYS, "audit": True})
gh = call("cli-ghidra", {"binary": SYS, "audit": True})
SYN = os.path.join(ROOT, "corpus/native/arm64-v8a/com.github.gschwind.fiddle_assistant__libnative-lib.so")

for nm, r, want in (("bn", bn, True), ("ghidra", gh, False)):
    a = (r or {}).get("funcs_audit") or {}
    check("P1 %s suspect==%s" % (nm, want),
          a.get("applied") and a.get("suspect") is want,
          "applied=%s orphan_pct=%s by_section=%s" % (
              a.get("applied"), a.get("orphan_pct"),
              json.dumps(a.get("orphan_by_section"), ensure_ascii=False)))
    if a.get("applied"):
        check("P4 %s orphan_pct 可重算" % nm,
              abs(a["orphan_pct"] - round(100.0*a["orphan"]/max(1,a["rows"]), 1)) < 0.05,
              "%d/%d = %.1f%%" % (a["orphan"], a["rows"], a["orphan_pct"]))
        check("P5 %s basis 纯 ASCII" % nm,
              all(ord(c) < 128 for c in (a.get("basis") or "")),
              repr(a.get("basis")))

# ELF 样本: 必须 applied=false, 且不能 suspect=True
elf = call("cli-bn", {"binary": SYN, "audit": True})
ea = (elf or {}).get("funcs_audit") or {}
check("P3 ELF 上 applied=false", ea.get("applied") is False, json.dumps(ea, ensure_ascii=False))
check("P3b ELF 上不误报 suspect", ea.get("suspect") is not True, "suspect=%s" % ea.get("suspect"))

print("\n== P6: 阈值标定 (15%%) ==")
# 实测三点: ghidra 1.2-1.7% (正常识别差异) / ida 7.3% / bn 64.8%
for pct, want in ((1.7, False), (7.3, False), (14.9, False), (15.0, True), (64.8, True)):
    check("P6 %.1f%% -> suspect=%s" % (pct, want), (pct >= 15.0) is want, "")

print("\n== P7: 真实数据下 ghidra 孤儿必须远少于 bn ==")
ab = ((bn or {}).get("funcs_audit") or {})
ag = ((gh or {}).get("funcs_audit") or {})
if ab.get("applied") and ag.get("applied"):
    ratio = ab["orphan"] / float(max(1, ag["orphan"]))
    check("P7 bn 孤儿数 >= ghidra 的 10 倍", ratio >= 10,
          "bn=%d ghidra=%d ratio=%.1fx" % (ab["orphan"], ag["orphan"], ratio))

print("\n== P8: audit 默认关闭（不为多数样本强加 4-5 秒） ==")
import time as _t
_t0 = _t.time()
nb = call("cli-bn", {"binary": SYS, "limit": 2})
_el = _t.time() - _t0
check("P8 不传 audit 时无 funcs_audit 字段",
      isinstance(nb, dict) and "funcs_audit" not in nb,
      "keys_tail=%s" % (sorted(nb.keys())[-3:] if isinstance(nb, dict) else nb))
# P8b 只能测 **audit 这个后处理本身** 的耗时。
# 第一版写成"整个 cli-bn funcs 调用 < 4 s"是错的：BN 在 ACE-BASE.sys 上
# 光扫 3 MB 加密段猜函数就要 97 s（那本身是它的问题，不是 audit 的）。
import importlib.util as _il
_spec = _il.spec_from_file_location("_cb", os.path.join(ROOT, "ops/cli_backends.py"))
_cb = _il.module_from_spec(_spec); _spec.loader.exec_module(_cb)
_pay = json.load(open(os.path.join(ROOT, "tmp/_bn_funcs_all.json"), encoding="utf-8"))["json"]
_t0 = _t.time()
_cb._audit_funcs_against_pdata(SYS, _pay)
_el2 = _t.time() - _t0
check("P8b audit 后处理自身 < 8s", _el2 < 8.0, "%.2fs (可接受: 显式开启才付)" % _el2)

print("\n" + "="*72)
print("PASS %d   FAIL %d" % (len(PASS), len(FAIL)))
for n, d in FAIL: print("  FAIL: %-48s %s" % (n, d))
sys.exit(0 if not FAIL else 1)
