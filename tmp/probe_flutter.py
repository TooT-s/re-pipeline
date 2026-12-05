"""找出样本里最"像被扁平化"的函数: 块多、单块指令少、分发目标多。
先在 ELF 上确认 IDA 能把 ARM64 libapp.so 分析起来。"""
import sys, os, io, json, shutil, tempfile, warnings
sys.path.insert(0, r"D:\Lib\site-packages")
warnings.filterwarnings("ignore")
import idapro  # noqa: F401
idapro.enable_console_messages(False)
import ida_hexrays as hx, ida_domain, ida_funcs, ida_range

srcs = {
    "libapp_flutter": r"17sui\raw\lib_arm64-v8a_libapp.so",
    "libflutter": r"17sui\raw\lib_arm64-v8a_libflutter.so",
}
out = {}
for label, rel in srcs.items():
    src = os.path.abspath(rel)
    if not os.path.isfile(src):
        out[label] = {"error": "missing"}
        continue
    dst = os.path.join(tempfile.gettempdir(), "deob_" + label + os.path.splitext(src)[1])
    shutil.copyfile(src, dst)
    try:
        db = ida_domain.Database.open(dst, save_on_close=False)
    except Exception as e:
        out[label] = {"open_error": "%s: %s" % (type(e).__name__, str(e)[:120])}
        continue
    funcs = []
    for f in db.functions.get_all():
        try:
            funcs.append((f.size(), f.start_ea))
        except Exception:
            pass
    funcs.sort(reverse=True)
    out[label] = {"func_count": len(funcs),
                  "top_sizes": [s for s, _ in funcs[:8]],
                  "arch": str(getattr(db, "architecture", "?")),
                  "hexrays": bool(hx.init_hexrays_plugin())}
    db.close()
print(json.dumps(out, indent=2, ensure_ascii=False))
