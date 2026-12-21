#!/usr/bin/env python
"""Adversarial tests for ops/probe_guard.py — does the guard itself lie?

A guard that is wrong is worse than no guard: silent-empty results would be
"verified" and 84-sample runs would be wasted. So the guard gets the same
treatment it applies to probes: known-answer cases first, then mutations
that must break it.

Three failure modes a guard can have, and the cases that detect each:

  FALSE NEGATIVE  a broken probe passes        -> guard is useless
  FALSE POSITIVE  a healthy probe is rejected  -> guard blocks real work
  MISREPORT       the verdict is right but the stated reason is wrong
                  -> a human reading it "fixes" a non-problem

Run:  python ops/test_probe_guard.py
Exit: 0 all cases behaved, 1 a case regressed.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import probe_guard as G   # noqa: E402

PY = sys.executable or 'python'
results = []


def case(name, expect_ok, fetch, expect_spec, **kw):
    """Run one guarded_probe and compare its verdict to the expectation."""
    _, rep = G.guarded_probe('t-' + name, fetch, [('s', expect_spec)],
                             verbose=False, **kw)
    got = rep.ok
    good = (got == expect_ok)
    results.append((name, good, f'expected ok={expect_ok} got ok={got}'))
    print(f'  [{"OK  " if good else "WRONG"}] {name:<46} '
          f'ok={got} (want {expect_ok})')
    if not good:
        for f in rep.findings:
            print(f'          {f}')
    return rep


print('=' * 76)
print('1. FALSE NEGATIVES — a broken probe must not pass')
print('=' * 76)

# 1.1 the kuna end-vs-size bug
case('wrong size field (end, not size)', False,
     lambda p: [{'addr': 1, 'end': None}] * 5,
     G.Expect(min_rows=1, size_field='size', require_size=True),
     stability=False)

# 1.2 silent empty at a high page limit
case('silent empty (0 rows)', False,
     lambda p: [],
     G.Expect(min_rows=10), stability=False)

# 1.3 a count that swings between identical calls
_state = {'n': 0}


def _unstable(_p):
    _state['n'] += 1
    return [{}] * (5 if _state['n'] % 2 else 50)


case('unstable count between calls', False, _unstable,
     G.Expect(min_rows=1), stability=True)

# 1.4 size present but never positive (probe read the wrong key that
#     happens to exist, e.g. 'size' on a row where it is always 0)
case('size always 0 (key exists, never measured)', False,
     lambda p: [{'size': 0}] * 20,
     G.Expect(min_rows=1, size_field='size', require_size=True),
     stability=False)

# 1.5 fetch raises: must not pass
def _raises(_p):
    raise RuntimeError('backend died')


case('fetch raises', False, _raises,
     G.Expect(min_rows=1), stability=False)

# 1.6 fetch returns None
case('fetch returns None', False, lambda p: None,
     G.Expect(min_rows=1), stability=False)

# 1.7 more rows than the stated maximum
case('rows exceed stated max', False,
     lambda p: [{'size': 10}] * 100,
     G.Expect(min_rows=1, max_rows=50, size_field='size'),
     stability=False)

print()
print('=' * 76)
print('2. FALSE POSITIVES — a healthy probe must not be rejected')
print('=' * 76)

# 2.1 normal healthy result
case('healthy probe', True,
     lambda p: [{'size': 100 + i} for i in range(20)],
     G.Expect(min_rows=1, size_field='size', require_size=True),
     stability=True)

# 2.2 a tool legitimately finding nothing, and that being allowed
case('empty allowed (min_rows=0)', True,
     lambda p: [],
     G.Expect(min_rows=0), stability=False)

# 2.3 a probe whose rows have no size field at all, and none is required
case('no size field, size not required', True,
     lambda p: [{'name': 'a'}, {'name': 'b'}],
     G.Expect(min_rows=1), stability=False)

# 2.4 fragmented rows: noisy but legitimate (warn, not fail)
case('fragmented rows warn but pass', True,
     lambda p: [{'size': 4}] * 30,
     G.Expect(min_rows=1, size_field='size'),
     stability=False)

# 2.5 exactly at min_rows
case('exactly min_rows', True,
     lambda p: [{'size': 50}] * 5,
     G.Expect(min_rows=5, size_field='size'), stability=False)

# 2.6 exactly at max_rows
case('exactly max_rows', True,
     lambda p: [{'size': 50}] * 50,
     G.Expect(min_rows=1, max_rows=50, size_field='size'),
     stability=False)

print()
print('=' * 76)
print('3. MISREPORT — verdict right, reason must also be right')
print('=' * 76)


def check_reason(name, rep, needle):
    """The failing finding must actually mention the cause."""
    text = ' '.join(f'{f.check} {f.detail}' for f in rep.findings)
    good = needle in text
    results.append((name, good, f'reason contains {needle!r}: {good}'))
    print(f'  [{"OK  " if good else "WRONG"}] {name:<46} needle={needle!r}')
    if not good:
        print(f'          findings: {text[:200]}')


rep = case('reason: wrong size field', False,
           lambda p: [{'addr': 1, 'end': 2}] * 3,
           G.Expect(min_rows=1, size_field='size', require_size=True),
           stability=False)
check_reason('  names the missing field', rep, "'size' missing")

rep = case('reason: silent empty', False, lambda p: [],
           G.Expect(min_rows=7), stability=False)
check_reason('  names the expected minimum', rep, '7')

rep = case('reason: unstable', False, _unstable,
           G.Expect(min_rows=1), stability=True)
check_reason('  names instability', rep, 'moved between identical calls')

print()
print('=' * 76)
print('4. GUARD-LEVEL: is the guard itself detectable when broken?')
print('=' * 76)

# 4.1 disable check_schema -> the wrong-field case must stop failing
src_path = os.path.join(HERE, 'probe_guard.py')
src = open(src_path, encoding='utf-8').read()


def run_mutant(mutate_from, mutate_to, tag):
    tmp = tempfile.mkdtemp(prefix=f'_pg_{tag}_')
    try:
        dst = os.path.join(tmp, 'probe_guard.py')
        open(dst, 'w', encoding='utf-8').write(
            src.replace(mutate_from, mutate_to, 1))
        r = subprocess.run([PY, dst, 'selfcheck'], capture_output=True,
                           text=True, encoding='utf-8', errors='replace',
                           timeout=300)
        return r.returncode, (r.stdout or '') + (r.stderr or '')
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)


for tag, anchor, name in [
        ('m1', 'def check_schema(rows, expect, report):\n',
         'M1 disable check_schema'),
        ('m2', 'def check_nonempty(rows, expect, report):\n',
         'M2 disable check_nonempty'),
        ('m3', 'def check_stable(fetch, path, first_count, report, tolerance=0.0):\n',
         'M3 disable check_stable')]:
    rc, out = run_mutant(anchor, anchor + '    return  # mutant\n', tag)
    caught = out.count('CAUGHT')
    good = rc != 0 and caught < 3
    results.append((name, good, f'rc={rc} caught={caught}/3'))
    print(f'  [{"OK  " if good else "WRONG"}] {name:<46} '
          f'rc={rc} caught={caught}/3 (must be <3)')

print()
print('=' * 76)
bad = [r for r in results if not r[1]]
print(f'test_probe_guard: {len(results) - len(bad)}/{len(results)} cases correct')
for name, _, detail in bad:
    print(f'  WRONG: {name}  ({detail})')
print('VERDICT:', 'GREEN' if not bad else 'RED')
sys.exit(0 if not bad else 1)
