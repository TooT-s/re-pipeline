import sys, json, os
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')
import importlib.util
spec = importlib.util.spec_from_file_location('g', 'tmp/gate_shell_apk.py')
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)

dex = json.load(open('tmp/_calib_alldex.json'))
tot = {}
for r in dex:
    tot[r['apk']] = tot.get(r['apk'], 0) + r['zs']
biz = {r['apk']: r for r in json.load(open('tmp/_calib_biz60.json', encoding='utf-8'))}
rows = []
for apk, zs in tot.items():
    b = biz.get(apk)
    if not b: continue
    rows.append((apk, zs, b['cls'], b['cls'] / (zs / 1e6)))
vals = sorted(r[3] for r in rows)
print('corpus cls/MB  n=%d  min %.1f  p05 %.1f  median %.1f  max %.1f'
      % (len(vals), vals[0], vals[len(vals)//20], vals[len(vals)//2], vals[-1]))

for tag, apk in (('SHELL', g.SHELL_APK), ('YXT', r'C:\Users\20484\Downloads\yxt_android5.70.300..apk')):
    try:
        d = g.cli('cli-jeb', 'classes', {'binary': apk, 'limit': 0, 'timeout': 1800})
        p = g.payload(d)
        integ = g.dex_integrity(apk) if hasattr(g, 'dex_integrity') else None
        zs = sum(e['file_size'] for e in g.dex_entries(apk)) if isinstance(g.dex_entries(apk)[0], dict) else None
        if zs is None:
            import zipfile
            with zipfile.ZipFile(apk) as z:
                zs = sum(z.getinfo(n).file_size for n in z.namelist()
                         if n.endswith('.dex') and n.count('/') == 0)
        cls = p.get('class_count') or 0
        print('%-6s cls=%6d dexMB=%8.2f cls/MB=%8.1f  (阈 100: %s)'
              % (tag, cls, zs/1e6, cls/(zs/1e6), 'FAIL' if cls/(zs/1e6) < 100 else 'pass'))
    except Exception as e:
        print(tag, 'ERR', e)
