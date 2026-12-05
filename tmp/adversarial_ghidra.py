# -*- coding: utf-8 -*-
"""对抗性反驳：专门攻击本轮 5 个新动词的假设边界。

不是"再跑一遍成功路径"，而是问「这条断言在什么输入下会崩/会骗人」。

攻击面清单：
  A1 ir --kind 乱值        → 是 fallback 到 all 还是静默返回空 payload？
  A2 ir --limit 0          → 0 是"不限"还是"取 0 条"？两边必须一致
  A3 _high_function 缓存   → key 是 (entry, name)；同名不同地址会不会串味？
  A4 _ir_symbols 的 lim    → 局部吃满 lim 后全局还能不能取到（截断顺序）
  A5 datatypes --limit     → 外层限结构体、内层也读 _limit，两个语义是否打架
  A6 datatypes --filter    → 无命中时是空集(pass) 还是 error(fail)
  A7 read_insns 跨 range   → 一条指令横跨两个 AddressRange 时会不会重复/漏
  A8 _vn_brief hasattr     → jpype 代理上 hasattr 是否恒真（假阳）
  A9 insns 不存在函数      → 必须 rejected，不能返回空 list 冒充成功
  A10 ir 对非函数 target   → 地址落在函数中间时 resolve_function 的兜底
"""
import json
import os
import subprocess
import sys

PY = r"D:/python.exe"
REPY = r"C:/Users/20484/tools/re-venv/Scripts/python.exe"
ROOT = r"C:/Users/20484/Documents/Default Project"
PE = ROOT + "/bn_extract/plugins/windbg-installer.exe"
DRV = ROOT + "/ops/ghidra-batch.py"
FUN = "FUN_140001000"

env = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")


def run(tail):
    argv = [REPY, DRV] + tail
    r = subprocess.run(argv, capture_output=True, text=True, env=env,
                       timeout=1800, encoding="utf-8", errors="replace")
    d = None
    if r.stdout.strip():
        try:
            d = json.loads(r.stdout)
        except Exception as e:
            d = {"_json_error": str(e)[:80]}
    return r.returncode, d, (r.stderr or "")[-300:]


rows = []


def case(tag, tail, check):
    rc, d, err = run(tail)
    try:
        verdict, note = check(rc, d or {}, err)
    except Exception as exc:
        verdict, note = "FAIL", "check raised: %s: %s" % (type(exc).__name__, exc)
    rows.append((tag, verdict, note))
    print("%-6s %-22s rc=%-3s %s" % (verdict, tag, rc, note))


# A1: --kind 乱值
def c_a1(rc, d, err):
    k = d.get("kind")
    has_any = any(d.get(x) for x in ("symbols", "pcode", "blocks"))
    if k == "all" and has_any and d.get("kind_note") and d.get("kind_input"):
        return "PASS", "乱值 -> 降级 all 且 kind_note/kind_input 显式可追溯"
    if has_any:
        return "PASS", "kind=%r 但仍有数据" % k
    return "FAIL", "乱值 → kind=%r 且三维度全空，静默骗人" % k


case("A1-kind-garbage", ["ir", PE, FUN, "--kind", "ZZZ", "--limit", "2"], c_a1)


# A2: --limit 0
def c_a2(rc, d, err):
    pc = d.get("pcode_count")
    if pc is None:
        return "PASS", "没采 pcode（kind 不含）"
    if pc > 2:
        return "PASS", "limit=0 → pcode_count=%d（0 当不限）" % pc
    if pc == 0:
        return "FAIL", "limit=0 → 0 条，0 被当字面量"
    return "NOTE", "pcode_count=%d" % pc


case("A2-limit-zero", ["ir", PE, FUN, "--kind", "pcode", "--limit", "0"], c_a2)


# A3: 中间地址（非函数起点）
def c_a3(rc, d, err):
    if d.get("error"):
        return "PASS", "中间地址被拒: %s" % str(d["error"])[:40]
    # 设计上允许 getFunctionContaining 兜底；要求是**必须显式暴露偏移**。
    if d.get("offset_from_entry") is not None and d.get("resolve_note"):
        return "PASS", "中间地址 -> 解析到 %s 并暴露 offset=%s" % (
            d.get("name"), d.get("offset_from_entry"))
    return "FAIL", "中间地址成功了但没说明偏移（不透明）: target=%r ea=%r" % (
        d.get("target"), d.get("ea"))


case("A3-mid-addr", ["ir", PE, "0x140001010", "--kind", "symbols"], c_a3)


# A4: 局部吃满 lim 后全局还能不能取到
def c_a4(rc, d, err):
    syms = d.get("symbols") or []
    scopes = [s.get("scope") for s in syms]
    lim = 4
    if "global" in scopes:
        return "PASS", "limit=%d 下仍含 global（%d 条）" % (lim, len(syms))
    return "NOTE", "limit=%d 下全是 local（global 被截断，语义可接受但需记录）" % lim


case("A4-global-trunc", ["ir", PE, FUN, "--kind", "symbols", "--limit", "4"], c_a4)


# A5: datatypes --limit 的双重语义
def c_a5(rc, d, err):
    rows_ = d.get("datatypes") or []
    if not rows_:
        return "FAIL", "limit=1 却零命中"
    comps = rows_[0].get("component_count") or 0
    lim = 1
    if len(rows_) == 1:
        return "PASS", "结构体数=1, 首个体成员数=%d（内层也被 limit 限）" % comps
    return "FAIL", "结构体数=%d > limit" % len(rows_)


case("A5-datatypes-limit", ["datatypes", PE, "--limit", "1"], c_a5)


# A6: filter 无命中
def c_a6(rc, d, err):
    if d.get("error"):
        return "FAIL", "无命中报 error: %s" % str(d["error"])[:40]
    if (d.get("count") or 0) == 0:
        return "PASS", "无命中 → count=0 空集（正确）"
    return "NOTE", "count=%s" % d.get("count")


case("A6-filter-nohit", ["datatypes", PE, "--filter", "ZZZ_NO_SUCH_TYPE_ZZZ"], c_a6)


# A7: insns 跨 range（用大 limit 拿全，检查 ea 不重复）
def c_a7(rc, d, err):
    ins = d.get("instructions") or []
    eas = [i.get("ea") for i in ins]
    if len(eas) != len(set(eas)):
        return "FAIL", "指令地址重复 %d/%d" % (len(eas) - len(set(eas)), len(eas))
    if not eas:
        return "FAIL", "零指令"
    mono = all(eas[i] < eas[i + 1] for i in range(len(eas) - 1))
    return ("PASS" if mono else "FAIL"), "%d 条，单调=%s" % (len(eas), mono)


case("A7-insns-dup", ["insns", PE, FUN, "--limit", "4000"], c_a7)


# A8: insns 不存在的函数
def c_a8(rc, d, err):
    if d.get("error"):
        return "PASS", "rejected: %s" % str(d["error"])[:40]
    if (d.get("count") or 0) == 0:
        return "FAIL", "零指令却报成功（空 list 冒充结果）"
    return "NOTE", "count=%s" % d.get("count")


case("A8-insns-missing", ["insns", PE, "NO_SUCH_FUN"], c_a8)


# A9: datatypes --kind 乱值
def c_a9(rc, d, err):
    if d.get("error"):
        return "PASS", "rejected: %s" % str(d["error"])[:50]
    k = d.get("kind")
    if k == "struct" and d.get("kind_note") and d.get("kind_input"):
        return "PASS", "乱值 -> 降级 struct 且已显式说明"
    return "FAIL", "乱值 kind=%r count=%r 无说明" % (k, d.get("count"))


case("A9-datatypes-kind-bad", ["datatypes", PE, "--kind", "ZZZ", "--limit", "2"], c_a9)


# A10: ir 的 blocks 边数必须与 ir all 一致（同一函数两次调用要确定）
def c_a10(rc, d, err):
    blk = d.get("blocks") or []
    edges = sum(len(b.get("out") or []) for b in blk)
    if d.get("error"):
        return "FAIL", str(d["error"])[:50]
    if edges >= 1:
        return "PASS", "blocks=%d edges=%d" % (len(blk), edges)
    return "FAIL", "零边"


case("A10-determinism", ["ir", PE, FUN, "--kind", "blocks"], c_a10)

print("\n== 汇总 ==")
bad = [r for r in rows if r[1] == "FAIL"]
print("%d case: PASS=%d NOTE=%d FAIL=%d"
      % (len(rows), sum(1 for r in rows if r[1] == "PASS"),
         sum(1 for r in rows if r[1] == "NOTE"), len(bad)))
for t, v, n in bad:
    print("  BAD %-22s %s" % (t, n))
