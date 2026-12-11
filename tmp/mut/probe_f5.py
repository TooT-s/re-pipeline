# -*- coding: utf-8 -*-
"""F5 探针：QuotaStop 的 stop_reason 必须是单一真源，且四类来源各自正确。

阳性对照：真限流必须报 quota / secondary_limit，不能被报成 invalid。
阴性对照：5xx 不能被报成 quota（那会让人去等 reset，而上游其实挂了）。
"""
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import gh_batch_lib as L

CASES = [
    # (label, kwargs, want_stop_reason, want_is_rate_limit)
    ("主限流 403+ra",   dict(action="quota", status=403, retry_after_ms=90000), "quota", True),
    ("429",            dict(action="quota", status=429), "quota", True),
    ("二级限流 403",     dict(action="retry", status=403), "secondary_limit", True),
    ("上游 503",        dict(action="retry", status=503), "upstream", False),
    ("上游 500",        dict(action="retry", status=500), "upstream", False),
    ("422 语法",        dict(action="invalid", status=422), "invalid", False),
    ("404",            dict(action="notfound", status=404), "notfound", False),
    ("403 非限流",      dict(action="fail", status=403), "fail", False),
    ("legacy 无 action", dict(), "quota", True),
]

fails = 0
print("%-16s %-16s %-16s %s" % ("用例", "stop_reason", "is_rate_limit", "判定"))
print("-" * 66)
for label, kw, want_sr, want_rl in CASES:
    e = L.QuotaStop("msg", **kw)
    got_sr, got_rl = e.stop_reason, e.is_rate_limit
    ok = (got_sr == want_sr and got_rl == want_rl)
    fails += 0 if ok else 1
    print("%-16s %-16s %-16s %s" % (label, got_sr, got_rl, "PASS" if ok else
                                    "FAIL want=(%s,%s)" % (want_sr, want_rl)))

print()
print("=== 旧判据 '限流' in str(exc) 的错判统计 ===")
msgs = {
    "5xx": ("上游 503，可退避重试（retry）", dict(action="retry", status=503)),
    "真限流": ("被限流，90 秒后可重试", dict(action="quota", status=403)),
    "二级": ("二级限流（并发/频率），降低并发后重试（retry）", dict(action="retry", status=403)),
    "422": ("查询语法被拒绝: Search text is required（invalid）", dict(action="invalid", status=422)),
}
wrong = 0
for label, (msg, kw) in msgs.items():
    e = L.QuotaStop(msg, **kw)
    old = "quota" if "限流" in str(e) else "invalid"
    new = e.stop_reason
    same = (old == new)
    if not same:
        wrong += 1
    print("  %-6s 旧=%-10s 新=%-14s %s" % (label, old, new, "一致" if same else "**旧错**"))
print()
print("旧判据在 %d/%d 个用例上给出错误结论" % (wrong, len(msgs)))
sys.exit(0 if fails == 0 else 1)
