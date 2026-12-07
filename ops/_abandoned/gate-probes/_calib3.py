import json
rows = [r for r in json.load(open('tmp/_calib_alldex.json')) if r['m'] > 0]
for lo, hi in ((0,50),(50,1000),(1000,5000),(5000,10**9)):
    s = [r for r in rows if lo <= r['m'] < hi]
    if not s: continue
    print('m in [%6d,%7d)  n=%2d  bpm max %7.1f  rA min %.3f' % (
        lo, hi, len(s), max(r['bpm'] for r in s), min(r['ra'] for r in s)))
big = [r for r in rows if r['m'] >= 1000]
print('m>=1000: n=%d  bpm max %.1f  (%s %s)  rA min %.3f' % (
    len(big), max(r['bpm'] for r in big),
    max(big, key=lambda r: r['bpm'])['apk'], max(big, key=lambda r: r['bpm'])['entry'],
    min(r['ra'] for r in big)))
allr = [r['ra'] for r in rows]
print('rA 全体: min %.3f  p01 %.3f' % (min(allr), sorted(allr)[0]))
