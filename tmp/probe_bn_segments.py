import sys, os
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import importlib.util

spec = importlib.util.spec_from_file_location(
    "bnb", r"C:\Users\20484\Documents\Default Project\ops\bn-batch.py")
bnb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bnb)

bn, hint = bnb.load_bn(verbose=False)
if bn is None:
    print("LOAD FAIL:", hint); sys.exit(1)
bv = bn.load(r"C:\Windows\System32\notepad.exe", update_analysis=False)
bv.update_analysis_and_wait()

seg = bv.segments
print("type(bv.segments) =", type(seg).__name__)
print("len =", len(seg))
first = list(seg)[0] if not hasattr(seg, "items") else list(seg.values())[0]
print("first type =", type(first).__name__)
for attr in ("name", "start", "end", "readable", "writable", "executable"):
    try:
        print("  %-12s = %r" % (attr, getattr(first, attr)))
    except Exception as e:
        print("  %-12s ERR %s" % (attr, type(e).__name__))

print("--- sections ---")
sec = bv.sections
print("type(bv.sections) =", type(sec).__name__, "len =", len(sec))

print("--- via bnb._pairs ---")
try:
    pr = bnb._pairs(bv.segments)
    print("pairs len =", len(pr), "first name =", pr[0][0] if pr else None)
except Exception as e:
    import traceback; traceback.print_exc()
bv.file.close()
