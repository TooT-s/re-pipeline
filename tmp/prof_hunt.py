import cProfile, pstats, io, sys, os
sys.path.insert(0, r"C:\Users\20484\Documents\Default Project\ops")
import uc_batch_lib as L
p = r"C:\Users\20484\Documents\Default Project\frax\phase3\decoded\lib\arm64-v8a\libflutter.so"
e = L.Elf(p)
pr = cProfile.Profile(); pr.enable()
st = sorted(set(list(e.syms.values()) + list(e.recover_eh())))[:40]
for a in st:
    try: L.emulate(e, a, [], 4000, trace_cap=0)
    except Exception: pass
pr.disable()
s = io.StringIO(); pstats.Stats(pr, stream=s).sort_stats("tottime").print_stats(10)
print(s.getvalue())
