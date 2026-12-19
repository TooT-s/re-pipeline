# -*- coding: utf-8 -*-
"""sturb 判据的四象限回归：每一种前提组合都必须落到正确的 verdict。"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.stdout.reconfigure(encoding="utf-8")

# --root 允许在变异副本上跑（tmp/gate_sturb_verdict_selfcheck.py 用）
for _i, _a in enumerate(sys.argv):
    if _a == "--root" and _i + 1 < len(sys.argv):
        ROOT = os.path.abspath(sys.argv[_i + 1])

PY = "D:/python.exe"
UC = os.path.join(ROOT, "ops", "uc-batch.py")
NATIVE = os.path.join(os.path.dirname(HERE), "corpus", "native", "arm64-v8a")
GOLD = os.path.join(os.path.dirname(HERE), "frax", "phase3", "decoded",
                    "lib", "arm64-v8a", "libsaasCorePlayer.so")

CASES = [
    # tag, 期望 verdict, 期望 rc, args
    ("A 无混淆（数据表复制）", "pass", 0,
     ["--envelope", "sturb",
      os.path.join(NATIVE, "com.akansh.fileserversuit__libandroidndkgif.so")]),
    ("B 极小库/无槽位", "pass", 0,
     ["--envelope", "sturb",
      os.path.join(NATIVE, "com.greenart7c3.nostrsigner__libtorexec.so")]),
    ("C 金标准（有环有串）", "pass", 0, ["--envelope", "sturb", GOLD]),
    ("D filter 不匹配", "pass", 0,
     ["--envelope", "--filter", "ZZZ_NOMATCH", "sturb", GOLD]),
    ("E filter 匹配", "pass", 0,
     ["--envelope", "--filter", "license", "sturb", GOLD]),
    ("F 有槽位无环（真阴性）", "pass", 0,
     ["--envelope", "sturb",
      os.path.join(NATIVE, "com.github.tmo1.sms_ie__libsodium.so")]),
    # G/H：有解密环但没解出串 -> 默认 unknown，穷举后应降到 not_applicable
    ("G 有环未解出（默认）", "partial", 2,
     ["--envelope", "sturb",
      os.path.join(NATIVE, "com.greenart7c3.nostrsigner__libtor.so")]),
    ("H 有环未解出（穷举）", "pass", 0,
     ["--envelope", "--sturb-exhaustive", "sturb",
      os.path.join(NATIVE, "com.greenart7c3.nostrsigner__libtor.so")]),
]


def run(args):
    p = subprocess.run([PY, UC] + args, capture_output=True, cwd=ROOT)
    out = p.stdout.decode("utf-8", "replace")
    dec, objs, i = json.JSONDecoder(), [], 0
    while i < len(out):
        while i < len(out) and out[i] not in "{[":
            i += 1
        if i >= len(out):
            break
        try:
            o, j = dec.raw_decode(out, i)
            objs.append(o)
            i = j
        except Exception:
            i += 1
    env = [o for o in objs if isinstance(o, dict) and "assertions" in o]
    return p.returncode, (env[-1] if env else None)


# R133: a native crash is not a verdict. uc-batch.py:161 documents that unicorn can die with
# 0xC0000005 below the Python layer, where try/except cannot reach it. Counting that as FAIL would
# report "the verdict is wrong" when the truth is "the tool crashed" — and would also make the gate
# itself flaky (measured once in the default tier). These rc values mean "no decidable answer".
CRASH_RC = {3221225477, -1073741819, 0xC0000005, 3221225725, -1073741571}  # access violation / stack


def main():
    bad = unknown = 0
    for tag, want_v, want_rc, args in CASES:
        rc, env = run(args)
        v = env.get("verdict") if env else "?"
        if rc in CRASH_RC or (rc != want_rc and rc < 0):
            # no decidable verdict: the tool died. Reported, never silently dropped.
            unknown += 1
            print("[%s] %-26s verdict=%-8s rc=%-12d (期望 %s/%d)  "
                  "工具崩溃，无可判定结论 -> unknown"
                  % ("UNKN", tag, v, rc, want_v, want_rc))
            continue
        ok = (v == want_v and rc == want_rc)
        if not ok:
            bad += 1
        print("[%s] %-26s verdict=%-8s rc=%-2d (期望 %s/%d)"
              % ("PASS" if ok else "FAIL", tag, v, rc, want_v, want_rc))
        if env:
            for a in env["assertions"]:
                print("        [%-7s] %s" % (a["verdict"], a["claim"]))
    # unknown is reported separately and does NOT flip the gate green: a crash run is
    # inconclusive, so the gate must refuse to certify it (exit 2, like other UNKNOWN gates).
    print("\n四象限：%d 个 case，失败 %d 个，崩溃 %d 个 -> %s"
          % (len(CASES), bad, unknown,
             "PASS" if bad == 0 and unknown == 0 else ("UNKNOWN" if bad == 0 else "FAIL")))
    if bad:
        return 1
    return 2 if unknown else 0


if __name__ == "__main__":
    sys.exit(main())
