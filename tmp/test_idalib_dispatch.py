# -*- coding: utf-8 -*-
"""实测 cli_backends.cli-idalib 的**真实派发**：不看台账，看 argv 与进程结果。

覆盖三类：
  1. _argv_for 拼装：位置参数顺序、--apply 布尔、--limit 0 不被吞
  2. 真跑：info（元信息）/ funcs --limit 2（列表）/ decompile（要 target）
  3. 负向：传驱动没有的 flag 必须被注册表拒绝（这是 F-02 的核心防线）
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ops"))
import importlib

cb = importlib.import_module("cli_backends")

BIN = r"bn_extract\plugins\windbg-installer.exe"
results = []


def show(label, ok, detail=""):
    results.append((label, ok, detail))
    print("%-46s %s  %s" % (label, "PASS" if ok else "FAIL", detail))


# ---- 1) argv 拼装 ----
try:
    a = cb._argv_for("cli-idalib", "info", {"binary": BIN})
    show("argv info", a[-1].endswith("windbg-installer.exe") and "info" in a, " ".join(a[-3:]))
except Exception as exc:
    show("argv info", False, repr(exc))

try:
    a = cb._argv_for("cli-idalib", "decompile",
                     {"binary": BIN, "target": "0x140001000", "limit": 0})
    # --limit 0 必须发出去（审计 F-05：0 是合法值）
    has0 = "--limit" in a and a[a.index("--limit") + 1] == "0"
    show("argv limit=0 不被吞", has0, " ".join(a[-6:]))
except Exception as exc:
    show("argv limit=0 不被吞", False, repr(exc))

try:
    a = cb._argv_for("cli-idalib", "patch",
                     {"binary": BIN, "target": "0x140001000",
                      "bytes": "9090", "apply": True})
    show("argv --apply 布尔", "--apply" in a, " ".join(a[-5:]))
except Exception as exc:
    show("argv --apply 布尔", False, repr(exc))

# ---- 2) 负向：驱动没有的 flag ----
for bad in ("min_size", "idat", "decl"):
    try:
        cb._argv_for("cli-idalib", "info", {"binary": BIN, bad: 1})
        show("拒绝非法 flag %s" % bad, False, "居然通过了")
    except ValueError as exc:
        show("拒绝非法 flag %s" % bad, True, str(exc)[:60])

# ---- 3) 真跑三个动词 ----
for verb, extra in (("info", {}),
                    ("funcs", {"limit": 2}),
                    ("decompile", {"target": "0x140001000"})):
    args = {"binary": BIN}
    args.update(extra)
    try:
        argv = cb._argv_for("cli-idalib", verb, args)
    except Exception as exc:
        show("dispatch %s" % verb, False, "argv: %r" % (exc,))
        continue
    try:
        p = subprocess.run(argv, capture_output=True, timeout=600,
                           env=dict(os.environ, PYTHONUTF8="1",
                                    PYTHONIOENCODING="utf-8"))
        out = p.stdout.decode("utf-8", "replace")
        try:
            doc = json.loads(out)
        except Exception:
            show("dispatch %s" % verb, False,
                 "非 JSON rc=%d out[:120]=%r" % (p.returncode, out[:120]))
            continue
        if verb == "info":
            # 真实字段: format/bitness/compiler/start_ip/min_ea/max_ea/path/
            #           hashes/hashes_computed/function_count/name_count/ok/_host
            ok = bool(doc.get("format")) and (doc.get("function_count") or 0) > 0
            hs = doc.get("hashes") or {}
            show("dispatch info", bool(ok),
                 "%s / funcs=%s / sha256=%s / computed=%s"
                 % (doc.get("format"), doc.get("function_count"),
                    str(hs.get("sha256"))[:12], doc.get("hashes_computed")))
        elif verb == "funcs":
            ok = isinstance(doc.get("functions"), list) and len(doc["functions"]) <= 2
            show("dispatch funcs --limit 2", bool(ok),
                 "n=%s" % (len(doc.get("functions") or []),))
        else:
            # 真实字段是 pseudocode（不是 text）
            txt = doc.get("pseudocode") or ""
            ok = "sub_140001000" in txt and len(txt) > 200
            show("dispatch decompile", bool(ok),
                 "%d chars / %s" % (len(txt), doc.get("name")))
    except Exception as exc:
        show("dispatch %s" % verb, False, repr(exc)[:100])

print("\n%d/%d pass" % (sum(1 for r in results if r[1]), len(results)))
sys.exit(0 if all(r[1] for r in results) else 1)
