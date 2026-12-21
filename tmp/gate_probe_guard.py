#!/usr/bin/env python3
"""gate: every probe must prove itself before its numbers are used.

Why this gate exists
--------------------
During the packer-matrix work six measurement bugs produced wrong published
conclusions, and every one of them was a probe that returned plausible data
meaning something other than what the summary assumed:

  - coding for `end` when the tool reports `size`  -> real=0 for all 84 rows
  - using /find_functions for Ghidra (no size)      -> real=0 for all rows
  - counting rows without checking their sizes      -> ranked the noisiest
                                                       tool first
  - a high page limit returning 0 rows with verdict=pass
  - an unquoted heredoc injecting a Windows path into Python source

`ops/probe_guard.py` makes those failures loud. This gate holds it to that
promise, and refuses to let the guard rot into a no-op:

  A. selfcheck GREEN      - the guard's own three historical bugs are caught
                            and a healthy probe is not falsely rejected
  B. real-bug repro       - a probe reading the wrong field on a real binary
                            is rejected, and the same probe reading the right
                            field is accepted (positive control)
  C. M1 mutation          - disable check_schema -> A/B must go RED
  D. M2 mutation          - disable check_nonempty -> silent-empty must go RED
  E. M3 control           - unmutated -> GREEN

A gate whose mutants all survive is not a gate. M1/M2 must each make it red.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
GUARD = os.path.join(ROOT, 'ops', 'probe_guard.py')
PY = sys.executable or 'python'
KUNA = r'C:\Users\20484\tools\kuna\kuna.exe'
SAMPLE = os.path.join(ROOT, 'corpus', 'packers', 'dataset-pe',
                      'NEG__ADInsight.exe')

results = []


def record(name, ok, detail=''):
    results.append((name, ok, detail))
    print(f'  [{"PASS" if ok else "FAIL"}] {name}' + (f'  {detail}' if detail else ''))


def run(argv, timeout=600, env_extra=None):
    env = dict(os.environ, PYTHONIOENCODING='utf-8')
    if env_extra:
        env.update(env_extra)
    return subprocess.run(argv, capture_output=True, text=True,
                          encoding='utf-8', errors='replace',
                          timeout=timeout, env=env)


def section_a():
    print('A. probe_guard selfcheck (the three historical bugs must be caught)')
    r = run([PY, GUARD, 'selfcheck'], timeout=300)
    out = (r.stdout or '') + (r.stderr or '')
    ok = r.returncode == 0 and 'selfcheck: GREEN' in out
    caught = out.count('CAUGHT')
    record('A selfcheck GREEN', ok, f'rc={r.returncode} caught={caught}/3')
    return ok


def section_a2():
    """The adversarial suite: does the guard itself lie?

    selfcheck only proves the three original bugs are caught. This runs the
    full suite, which also checks for FALSE POSITIVES (a healthy probe being
    rejected) and MISREPORTS (right verdict, wrong reason). It found a real
    false negative the first time it was written: a probe returning None was
    recorded as `unknown`, so `ok` stayed True and a dead backend looked like
    a passing probe.
    """
    print('A2. adversarial suite (22 cases incl. false-positive control)')
    suite = os.path.join(ROOT, 'ops', 'test_probe_guard.py')
    if not os.path.isfile(suite):
        record('A2 adversarial suite present', False, 'ops/test_probe_guard.py missing')
        return False
    r = run([PY, suite], timeout=600)
    out = (r.stdout or '') + (r.stderr or '')
    ok = r.returncode == 0 and 'VERDICT: GREEN' in out
    m = [l for l in out.splitlines() if 'cases correct' in l]
    record('A2 adversarial suite GREEN', ok,
           (m[0].strip() if m else f'rc={r.returncode}'))
    return ok


def section_b():
    """A real probe with the wrong field must be rejected; the right one kept."""
    print('B. real binary: wrong size field rejected, right field accepted')
    script = r'''
import json, subprocess, sys
sys.path.insert(0, {ops!r})
from probe_guard import guarded_probe, Expect
K = {kuna!r}; S = {sample!r}

def wrong(path):
    r = subprocess.run([K, 'functions', path, '--json'], capture_output=True,
                       text=True, encoding='utf-8', errors='replace', timeout=300)
    d = json.loads(r.stdout)
    return [{{'addr': f.get('address'), 'end': f.get('end')}}
            for f in (d.get('functions') or [])]

def right(path):
    r = subprocess.run([K, 'functions', path, '--json'], capture_output=True,
                       text=True, encoding='utf-8', errors='replace', timeout=300)
    d = json.loads(r.stdout)
    return [{{'addr': f.get('address'), 'size': f.get('size')}}
            for f in (d.get('functions') or [])]

exp = Expect(min_rows=1, size_field='size', require_size=True)
_, bad = guarded_probe('wrong', wrong, [(S, exp)], verbose=False, stability=False)
_, good = guarded_probe('right', right, [(S, exp)], verbose=False, stability=False)
print('WRONG_REJECTED' if not bad.ok else 'WRONG_ACCEPTED')
print('RIGHT_ACCEPTED' if good.ok else 'RIGHT_REJECTED')
'''.format(ops=os.path.join(ROOT, 'ops'), kuna=KUNA, sample=SAMPLE)

    r = run([PY, '-c', script], timeout=900)
    out = (r.stdout or '') + (r.stderr or '')
    wrong_ok = 'WRONG_REJECTED' in out
    right_ok = 'RIGHT_ACCEPTED' in out
    record('B1 wrong field rejected', wrong_ok)
    record('B2 right field accepted (control)', right_ok)
    return wrong_ok and right_ok


def _mutant(mutate_from, mutate_to, tag):
    """Copy the repo's ops/probe_guard.py, apply one textual mutation,
    and run the selfcheck against the mutant."""
    tmp = tempfile.mkdtemp(prefix=f'_mut_guard_{tag}_')
    try:
        dst = os.path.join(tmp, 'probe_guard.py')
        src = open(GUARD, encoding='utf-8').read()
        if mutate_from not in src:
            return None, f'mutation anchor not found: {mutate_from[:40]!r}'
        open(dst, 'w', encoding='utf-8').write(
            src.replace(mutate_from, mutate_to, 1))
        r = run([PY, dst, 'selfcheck'], timeout=300)
        out = (r.stdout or '') + (r.stderr or '')
        return r.returncode, out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def section_c():
    print('C. M1: disable check_schema -> the wrong-field case must survive')
    rc, out = _mutant(
        'def check_schema(rows, expect, report):\n',
        'def check_schema(rows, expect, report):\n    return  # M1\n',
        'm1')
    if rc is None:
        record('C M1 mutation applies', False, out)
        return False
    # with schema disabled the wrong-field case is no longer caught
    caught = out.count('CAUGHT')
    ok = rc != 0 or caught < 3
    record('C M1 makes selfcheck RED', ok,
           f'rc={rc} caught={caught}/3 (must drop below 3)')
    return ok


def section_d():
    print('D. M2: disable check_nonempty -> the silent-empty case must survive')
    rc, out = _mutant(
        'def check_nonempty(rows, expect, report):\n',
        'def check_nonempty(rows, expect, report):\n    return  # M2\n',
        'm2')
    if rc is None:
        record('D M2 mutation applies', False, out)
        return False
    caught = out.count('CAUGHT')
    ok = rc != 0 or caught < 3
    record('D M2 makes selfcheck RED', ok,
           f'rc={rc} caught={caught}/3 (must drop below 3)')
    return ok


def section_e():
    print('E. M3 control: unmutated guard must stay GREEN')
    r = run([PY, GUARD, 'selfcheck'], timeout=300)
    ok = r.returncode == 0 and 'selfcheck: GREEN' in (r.stdout or '')
    record('E control GREEN', ok)
    return ok


def main():
    print('gate_probe_guard: probes must prove themselves before their '
          'numbers are trusted')
    print()
    a = section_a()
    a2 = section_a2()
    b = section_b()
    c = section_c()
    d = section_d()
    e = section_e()

    # The mutations must be *observably* worse than the control: if M1/M2
    # still come out green the guard has no teeth and this gate is red.
    passed = sum(1 for _, ok, _ in results if ok)
    total = len(results)
    print()
    print(f'gate_probe_guard: {passed}/{total} checks passed')
    verdict = 'GREEN' if (a and a2 and b and c and d and e) else 'RED'
    print(f'gate_probe_guard: {verdict}')
    return 0 if verdict == 'GREEN' else 1


if __name__ == '__main__':
    sys.exit(main())
