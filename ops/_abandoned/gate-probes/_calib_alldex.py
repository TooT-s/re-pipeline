import sys, os, glob, json
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')
import importlib.util
spec = importlib.util.spec_from_file_location('g', 'tmp/gate_shell_apk.py')
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)
rows = []
for apk in sorted(glob.glob('corpus/android/*.apk')):
    ents = g.dex_entries(apk)
    for j, e in enumerate(ents):
        try:
            h = g.dex_header(apk, e)
        except Exception as ex:
            print('ERR', os.path.basename(apk), e, ex); continue
        rows.append(dict(apk=os.path.basename(apk), i=j, entry=e,
                         ra=h['ratio_legal'], bpm=h['bytes_per_method'],
                         m=h['method_ids'], cd=h['class_defs'], zs=h['zip_file_size']))
json.dump(rows, open('tmp/_calib_alldex.json','w'), indent=1)
ras=[r['ra'] for r in rows]; bpms=[r['bpm'] for r in rows if r['m']>0]
print('n_dex=%d (来自 %d 个 APK)' % (len(rows), len(set(r['apk'] for r in rows))))
print('rA  min %.3f  max %.3f' % (min(ras), max(ras)))
print('bpm min %.1f  max %.1f' % (min(bpms), max(bpms)))
print('rA<0.50 的条目:', [(r['apk'], r['entry'], round(r['ra'],3), r['m'], round(r['bpm'])) for r in rows if r['ra']<0.50])
print('bpm>500 的条目:', [(r['apk'], r['entry'], round(r['ra'],3), r['m'], round(r['bpm'])) for r in rows if r['m']>0 and r['bpm']>500])
print('m==0 的条目数:', sum(1 for r in rows if r['m']==0))
low=sorted(rows, key=lambda r: r['ra'])[:6]
for r in low: print('  low rA: %-40s %-14s rA=%.3f bpm=%.0f m=%d' % (r['apk'][:40], r['entry'], r['ra'], r['bpm'], r['m']))
