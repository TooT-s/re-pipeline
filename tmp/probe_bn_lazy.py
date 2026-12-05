# -*- coding: utf-8 -*-
"""验证 BN: update_analysis_and_wait() 对不同动词是否是必需的。

假设: strings / sections / segments / relocs / data / mem-read / info 这些
只读动词不需要完整自动分析, 只要 bn.load() + bv 就够; 只有 funcs / decompile /
xrefs / callers / callees / ssa / mlil / cfg / defuse 等才需要。

若成立, 给 bn-batch.py 加 --no-analysis 让只读动词跳过 388 s 的等待。
"""
import os
import sys
import time

# BN 每次启动会打插件过期横幅, 而且会 **阻塞等回车**
# ("Press enter to continue...")。驱动里靠 stdin 关闭避开, 探针同样处理。
try:
    sys.stdin.close()
except Exception:
    pass

sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\bn_personal\python")
import binaryninja as bn  # noqa: E402

SAMPLE = r"samples\_libs\mcp_unlocked__libcore.so"

t0 = time.time()
loaded = bn.load(SAMPLE, update_analysis=False)
t_load = time.time() - t0
print("load_only: %.2fs" % t_load)

probe = {}
t0 = time.time()
probe["strings_count"] = len(list(loaded.strings))
probe["strings_time"] = round(time.time() - t0, 2)

t0 = time.time()
probe["sections"] = len(list(loaded.sections))
probe["segments"] = len(list(loaded.segments))
probe["data_vars"] = len(list(loaded.data_vars))
probe["symbols"] = len(list(loaded.symbols))
probe["no_analysis_meta"] = round(time.time() - t0, 2)

t0 = time.time()
probe["functions_before"] = len(list(loaded.functions))
probe["functions_before_time"] = round(time.time() - t0, 2)

print("=== before full analysis ===")
for k, v in probe.items():
    print("  %-24s %s" % (k, v))

t0 = time.time()
loaded.update_analysis_and_wait()
t_analysis = time.time() - t0
after = {
    "analysis_time": round(t_analysis, 2),
    "functions_after": len(list(loaded.functions)),
    "strings_after": len(list(loaded.strings)),
    "symbols_after": len(list(loaded.symbols)),
}
print("=== after full analysis ===")
for k, v in after.items():
    print("  %-24s %s" % (k, v))

gain = after["functions_after"] - probe["functions_before"]
print("\nfunctions gained by analysis: %d" % gain)
print("strings unchanged: %s" % (after["strings_after"] == probe["strings_count"]))
print("VERDICT: lazy readers =",
      [k for k in ("strings_count", "sections", "segments", "relocs", "data_vars")
       if isinstance(probe.get(k), int) and probe[k] > 0])
