import sys, glob, os, json
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')
import importlib.util
spec = importlib.util.spec_from_file_location('g', 'tmp/gate_shell_apk.py')
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)

def biz(names, pkg):
    if not pkg: return 0
    return len([n for n in names if n.startswith(pkg + '.')
                and not n.startswith(pkg + '.R$') and n != pkg + '.R'
                and not n.endswith('.BuildConfig')])

man = {r[0]: (r[1], r[2]) for r in json.load(open('tmp/_calib_main.json', encoding='utf-8'))}
rows = []
for apk in sorted(glob.glob('corpus/android/*.apk')):
    b = os.path.basename(apk)
    d = g.cli('cli-jeb', 'classes', {'binary': apk, 'limit': 0, 'timeout': 900})
    p = g.payload(d)
    du = p.get('dex_units') or []
    unit = du[0]['unit'] if du else ''
    pkg = man.get(b, ('', ''))[0]
    names = p.get('classes') or []
    rows.append(dict(apk=b, unit=unit, pkg=pkg, ndex_zip=len(g.dex_entries(apk)),
                     ndeu=len(du), cls=len(names), biz_unit=biz(names, unit), biz_pkg=biz(names, pkg)))
    r = rows[-1]
    print('%-44s unit==pkg=%-5s ndex %d/%d cls=%5d biz(unit)=%4d biz(pkg)=%4d'
          % (b[:44], unit == pkg, r['ndeu'], r['ndex_zip'], r['cls'], r['biz_unit'], r['biz_pkg']), flush=True)
json.dump(rows, open('tmp/_calib_biz60.json', 'w'), ensure_ascii=False, indent=1)
print('unit==pkg: %d/%d' % (sum(1 for r in rows if r['unit'] == r['pkg']), len(rows)))
print('biz(unit)==0: %d 个；其中 unit==pkg 的 %d 个'
      % (sum(1 for r in rows if r['biz_unit'] == 0),
         sum(1 for r in rows if r['biz_unit'] == 0 and r['unit'] == r['pkg'])))
print('dex 数不一致(ndeu != ndex_zip): %d 个' % sum(1 for r in rows if r['ndeu'] != r['ndex_zip']))
print('min biz(pkg)=%d' % min(r['biz_pkg'] for r in rows if r['pkg']))
