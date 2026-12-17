"""重启后验收：面板 local 列必须是磁盘真值，而不是 upstreams.json 的旧快照。

退出码：0 = 运行期已加载修复且全部吻合；2 = 运行期仍是旧模块（需要重启）。
"""
import sys, json, urllib.request
sys.stdout.reconfigure(encoding='utf-8')

PORT = sys.argv[sys.argv.index('--port') + 1] if '--port' in sys.argv else '12107'
URL = f'http://127.0.0.1:{PORT}/api/dsh-auto-update/audit'

req = urllib.request.Request(URL, data=b'{"force":true}',
                             headers={'Content-Type': 'application/json'}, method='POST')
d = json.loads(urllib.request.urlopen(req, timeout=400).read())
rows = {r['name']: r for r in d['rows']}

EXPECT = {
    'dsh-connect-workbuddy': '5.40.2', 'dsh-connect-trae': '4.19.22',
    'dsh-context': '0.96.0', 'dsh-cost-meter': '1.9.118',
    'dsh-mnemon': '0.5.69', 'dsh-mobile': '0.9.17',
    'dshmarket': '1.88.3', 'dsh-connect-doubao': '0.8.5',
}

bad = []
for name, want in EXPECT.items():
    got = rows.get(name, {}).get('local')
    ok = str(got) == str(want)
    print(f"{'PASS' if ok else 'FAIL'}  {name:26s} panel={str(got):10s} disk={want}")
    if not ok:
        bad.append(name)

print()
if bad:
    print(f"VERDICT 需要重启：{len(bad)} 行仍报旧版本（运行期是旧模块）")
    sys.exit(2)
print(f"VERDICT PASS：{len(EXPECT)} 行全部报磁盘真值，运行期已加载修复")
