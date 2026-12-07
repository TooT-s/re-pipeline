import sys, glob, os, json
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')
import importlib.util
spec = importlib.util.spec_from_file_location('g', 'tmp/gate_shell_apk.py')
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)

def biz(names, pkg):
    if not pkg: return []
    return [n for n in names if n.startswith(pkg + '.')
            and not n.startswith(pkg + '.R$') and n != pkg + '.R'
            and not n.endswith('.BuildConfig')]

files = sorted(glob.glob('corpus/android/*.apk'))
# 抽样: 每 6 个取 1 个 + 已知三个
pick = files[::6] + [g.CTRL_APK, g.MULTI_APK, g.SHELL_APK]
seen = set(); rows = []
for apk in pick:
    if apk in seen: continue
    seen.add(apk)
    d = g.cli('cli-jeb', 'classes', {'binary': apk, 'limit': 0, 'timeout': 900})
    p = g.payload(d)
    du = p.get('dex_units') or []
    unit = du[0]['unit'] if du else ''
    names = p.get('classes') or []
    n = len(biz(names, unit))
    rows.append((os.path.basename(apk), unit, len(names), len(du), n))
    print('%-46s unit=%-32s cls=%5d ndex=%d biz=%3d' % (os.path.basename(apk)[:46], unit, len(names), len(du), n), flush=True)
json.dump(rows, open('tmp/_calib_biz.json','w'), ensure_ascii=False, indent=1)
print('sampled=%d  biz==0 的 %d 个' % (len(rows), sum(1 for r in rows if r[4]==0)))
