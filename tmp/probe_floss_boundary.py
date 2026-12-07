# -*- coding: utf-8 -*-
"""检验 triage-hard 的 floss 判据 `sim_total==0 and discovered<10 -> unknown`
在「本来就小」的合法 PE 上会不会反向误伤。

风险形状：一个小 exe 真的只有 5 个函数，floss 完整跑完、确实没有栈串，
但 discovered<10 → 被判 unknown。这跟它修的那个缺陷是**同一个错的反面**：
一个是"没跑起来说成没内容"，一个是"真没内容说成没跑起来"。

判据要分开的东西：
  discovered 小  + 可执行节也小  → 合理（Binary 本来就这么点代码）
  discovered 小  + 可执行节巨大  → 可疑（4.75 MB/函数，就是 DiskGenius）
所以比值才是判据，绝对值不是。
"""
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8")

PY = r"D:\python.exe"
OPS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "ops")

SAMPLES = [
    ("tiny-dotnet-Hello", r"corpus\packers\dotnet-samples\Hello.exe"),
    ("tiny-Confuser",     r"corpus\packers\tools\Confuser.CLI.exe"),
    ("tiny-TELock",       r"corpus\packers\dataset-pe\TELock__telock_AltStreamDump.exe"),
    ("tiny-Exe32pack",    r"corpus\packers\dataset-pe\Exe32pack__exe32pack_AddInUtil.exe"),
    ("medium-7z",         r"corpus\windows\7z2408-x64.exe"),
    ("large-notepad++",   r"corpus\windows\notepad++-portable.zip"),
]


def call(binary, timeout=900):
    r = subprocess.run(
        [PY, os.path.join(OPS, "triage-batch.py"), "floss", binary, "--json"],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=timeout)
    try:
        return json.loads(r.stdout), r.returncode
    except Exception:
        return {"_raw": r.stdout[-500:], "_err": r.stderr[-500:]}, r.returncode


def main():
    print("%-20s %10s %8s %10s %10s %8s %s" % (
        "样本", "字节", "函数", "static", "可执行B", "B/函数", "verdict"))
    print("-" * 100)
    out = []
    for name, p in SAMPLES:
        if not os.path.exists(p):
            print("%-20s (缺失)" % name)
            continue
        sz = os.path.getsize(p)
        try:
            d, rc = call(p)
        except subprocess.TimeoutExpired:
            print("%-20s %10d  TIMEOUT" % (name, sz))
            continue
        pay = d.get("json") if isinstance(d.get("json"), dict) else d
        # floss 三维
        def n_of(key):
            v = pay.get(key)
            if isinstance(v, list):
                return len(v)
            if isinstance(v, int):
                return v
            return None
        disc = n_of("discovered") or n_of("function_count")
        st = n_of("static_strings")
        if st is None and isinstance(pay.get("strings"), dict):
            st = n_of(pay["strings"].get("static_strings"))
        # 可执行节大小
        ex = pay.get("exec_bytes") or pay.get("executable_bytes")
        if ex is None:
            secs = pay.get("sections") or []
            if isinstance(secs, list):
                ex = sum(s.get("vsize", 0) for s in secs
                         if isinstance(s, dict) and s.get("exec"))
        ratio = (ex / disc) if (ex and disc) else None
        out.append(dict(name=name, sz=sz, disc=disc, st=st, ex=ex, ratio=ratio,
                        verdict=d.get("verdict"), rc=rc))
        print("%-20s %10d %8s %10s %10s %8s %s" % (
            name, sz, disc, st, ex,
            ("%.0f" % ratio) if ratio else "-", d.get("verdict")))

    print("\n=== 判据检验：discovered<10 的样本里，可执行节是否也小？ ===")
    small = [r for r in out if (r["disc"] or 0) < 10 and r["disc"] is not None]
    if not small:
        print("本轮没有 discovered<10 的样本 —— 无法证伪该阈值")
    for r in small:
        big_code = (r["ex"] or 0) > 1_000_000
        print("  %-20s discovered=%-4s 可执行=%-10s → %s" % (
            r["name"], r["disc"], r["ex"],
            "★ 误伤：代码很大却说'没跑起来'" if big_code else
            "阈值判 unknown 合理（代码本来就少）" if not big_code else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
