# -*- coding: utf-8 -*-
"""未完成项核对：逐条验证摘要里记为 open 的条目当前真实状态。"""
import glob
import importlib.util
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ops"))
import cli_backends as C  # noqa: E402

res = {}


def sec(k, v):
    res[k] = v
    print("[%-22s] %s" % (k, v))


# 1) uc-batch 动词面
spec = importlib.util.spec_from_file_location(
    "uc", os.path.join(ROOT, "ops", "uc-batch.py"))
try:
    uc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(uc)
    sec("uc.VERBS", list(getattr(uc, "VERBS", [])))
except Exception as e:
    sec("uc.VERBS", "ERR %s" % e)

# 2) cli_backends 自检
try:
    sc = C.selfcheck()
    ok = sc.get("ok") if isinstance(sc, dict) else None
    bad = []
    if isinstance(sc, dict):
        for n, v in (sc.get("backends") or {}).items():
            if isinstance(v, dict) and v.get("consistent") is False:
                bad.append(n)
    sec("selfcheck", {"ok": ok, "inconsistent": bad})
except Exception as e:
    sec("selfcheck", "ERR %s" % e)

# 3) 总动词数
tot = sum(len(v["verbs"]) for v in C.CLI_BACKENDS.values())
sec("verbs_total", tot)

# 4) tmp 下所有 patch_*.py（判断哪些可能没执行）
patches = sorted(os.path.basename(p) for p in
                 glob.glob(os.path.join(ROOT, "tmp", "patch_*.py")))
sec("tmp_patches", len(patches))

# 5) 关键产物是否存在
for f in ("reports/saascoreplayer-crypto-sls.md",
          "tmp/sturb_deobf.json", "tmp/sturb_batch.json",
          "tmp/crypto_const_all.json"):
    p = os.path.join(ROOT, f)
    sec("exists:" + os.path.basename(f),
        os.path.getsize(p) if os.path.isfile(p) else "MISSING")

# 6) jeb code-unit 守卫是否在位
jb = io.open(os.path.join(ROOT, "ops", "jeb-batch.py"),
             encoding="utf-8").read()
sec("jeb_cu_guard", "_NEED_CU" in jb)

# 7) uc_batch_lib 关键函数面
lib = io.open(os.path.join(ROOT, "ops", "uc_batch_lib.py"),
              encoding="utf-8").read()
for name in ("def apply_relocs", "def install_stubs", "def emulate(",
             "max_writes", "wild_pages", "STUB_BASE", "_hmac_alloc"):
    sec("lib:" + name, name in lib)

print()
print(json.dumps(res, ensure_ascii=False, indent=1)[:200])
