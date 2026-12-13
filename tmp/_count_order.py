import os
import sys, os, re, subprocess
sys.stdout.reconfigure(encoding='utf-8')

def count_at(rev):
    try:
        src = subprocess.run(['git','show','%s:tmp/run_all_gates.py'%rev],
                             capture_output=True, text=True, encoding='utf-8').stdout
    except Exception as e:
        return 'n/a'
    if not src: return 'absent'
    lines = src.splitlines()
    lo = next((i for i,l in enumerate(lines) if l.startswith('ORDER = ')), None)
    hi = next((i for i,l in enumerate(lines) if l.startswith('seen, todo')), None)
    if lo is None or hi is None: return 'parse-fail'
    ns = {}
    try:
        exec('\n'.join(lines[lo:hi]), ns)
    except Exception:
        return 'exec-fail'
    order = list(ns['ORDER'])
    return len(dict.fromkeys(order))

revs = subprocess.run(['git','log','--format=%h','-12','--','tmp/run_all_gates.py'],
                      capture_output=True, text=True).stdout.split()
for r in revs:
    subj = subprocess.run(['git','log','-1','--format=%s',r],capture_output=True,
                          text=True,encoding='utf-8').stdout.strip()[:46]
    print('  %-9s ORDER=%-6s %s' % (r, count_at(r), subj))
print()
n = count_at('HEAD')
on_disk = len([f for f in os.listdir('tmp') if f.startswith('gate_') and f.endswith('.py')])
print('working tree ORDER =', n, ' on-disk gate_*.py =', on_disk,
      ' 一致' if n == on_disk else ' 不一致（要么 ORDER 漏项，要么盘上多文件）')
