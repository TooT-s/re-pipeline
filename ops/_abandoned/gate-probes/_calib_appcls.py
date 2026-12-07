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

rows = []
for apk in sorted(glob.glob('corpus/android/*.apk')):
    d = g.cli('cli-jadx', 'app-classes', {'binary': apk, 'limit': 0, 'timeout': 900})
    p = g.payload(d)
    pkg = str(p.get('package') or '')
    names = [c.get('name') for c in (p.get('classes') or [])]
    b = biz(names, pkg)
    rows.append((os.path.basename(apk), pkg, p.get('matched'), len(b), d.get('verdict')))
json.dump(rows, open('tmp/_calib_appcls.json', 'w'), ensure_ascii=False, indent=1)
zero = [r for r in rows if r[3] == 0]
print('n=%d  biz==0 的 %d 个' % (len(rows), len(zero)))
for r in zero: print('   %-44s matched=%-4s biz=0' % (r[0][:44], r[2]))
print('matched 分布: min=%s median=%s' % (min(r[2] or 0 for r in rows),
      sorted(r[2] or 0 for r in rows)[len(rows)//2]))
d = g.cli('cli-jadx', 'app-classes', {'binary': g.SHELL_APK, 'limit': 0})
p = g.payload(d)
doms = [c.get('name') for c in (p.get('classes') or [])]
print('SHELL matched=%s biz=%d names=%s' % (p.get('matched'),
      len(biz(doms, str(p.get('package') or ''))), doms))
