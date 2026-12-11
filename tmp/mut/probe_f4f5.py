# -*- coding: utf-8 -*-
"""F4（--ref 静默失效）与 F5（quota 猜测）的探针。"""
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import gh_batch_lib as L

print("=== F4: archive_url 带不同 ref ===")
for ref in (None, "v1.2.0", "main", "abc123"):
    print("  ref=%-8r -> %s" % (ref, L.archive_url("o/r", ref)))
print("  codeload ref=None ->", L.codeload_url("o/r", None))
print("  codeload ref=v1    ->", L.codeload_url("o/r", "v1"))

print()
print("=== F5: QuotaStop.action / is_rate_limit ===")
cases = [
    ("quota", dict(action="quota")),
    ("retry(5xx)", dict(action="retry")),
    ("invalid(422)", dict(action="invalid")),
    ("notfound", dict(action="notfound")),
    ("fail", dict(action="fail")),
    ("legacy无action", dict()),
]
for label, kw in cases:
    e = L.QuotaStop("msg", **kw)
    print("  %-14s action=%-9r is_rate_limit=%s → stop_reason=%r"
          % (label, e.action, e.is_rate_limit,
             "quota" if e.is_rate_limit else (e.action or "quota")))

print()
print("=== F5 反向：旧判据 '限流' in str(exc) 会怎么错 ===")
for label, kw, msg in (("5xx风暴", dict(action="fail"), "上游 503，可退避重试（fail）"),
                       ("真限流", dict(action="quota"), "API 速率限制（60/小时）"),
                       ("语法错", dict(action="invalid"), "422 无法处理的实体（invalid）")):
    e = L.QuotaStop(msg, **kw)
    old = "quota" if "限流" in str(e) else "invalid"
    new = "quota" if e.is_rate_limit else (e.action or "quota")
    print("  %-8s 旧判据=%-8s 新判据=%-8s %s"
          % (label, old, new, "一致" if old == new else "**旧判据错了**"))
