import sys, json
sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')
rows = json.load(open('tmp/_calib_alldex.json'))
rows_m = [r for r in rows if r['m'] > 0]
top = sorted(rows_m, key=lambda r: -r['bpm'])[:6]
for r in top:
    print('bpm=%7.1f  %-44s %-14s rA=%.3f m=%5d zip=%d' % (r['bpm'], r['apk'][:44], r['entry'], r['ra'], r['m'], r['zs']))
print('--- 按 APK 首个 dex 的 bpm:')
first = [r for r in rows if r['i'] == 0]
fb = sorted(first, key=lambda r: -r['bpm'])[:3]
for r in fb:
    print('  %-44s %-12s bpm=%.1f rA=%.3f m=%d' % (r['apk'][:44], r['entry'], r['bpm'], r['ra'], r['m']))
