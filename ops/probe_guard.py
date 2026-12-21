#!/usr/bin/env python
"""probe_guard — make a measurement prove itself before it is trusted.

Every bug in the packer-matrix session had the same shape: a probe returned
plausible-looking data that meant something other than what the summary
assumed. `end` vs `size` produced real=0 for 84 samples; counting rows
without checking their meaning ranked the noisiest tool first; a high limit
returned zero rows with verdict=pass.

This module makes those failures impossible to miss. A probe declares what
it expects and every expectation is checked before a row is written:

    from probe_guard import guarded_probe, Expect

    rows, report = guarded_probe(
        name='kuna', fetch=lambda p: fetch_kuna(p),
        samples=[(path, Expect(min_rows=1, unit='functions', size_field='size'))],
    )
    if not report.ok:
        raise SystemExit(report.render())

The four checks, each able to fail on its own:

  schema   every value the probe reads exists (no silent .get() -> None)
  nonempty a tool that should find something found something
  range    counts are within the stated bounds (a huge limit is not a hint)
  stable   re-running the same request returns the same count
  unit     `size` is present and measured, not 0-for-everything

A probe that cannot answer is `unknown`, never `0`.
"""
import json
import statistics
import time


class Expect:
    """What a single (tool, sample) result must look like to be trusted."""

    __slots__ = ('min_rows', 'unit', 'size_field', 'require_size',
                 'max_rows', 'note')

    def __init__(self, min_rows=0, unit='rows', size_field=None,
                 require_size=False, max_rows=None, note=''):
        self.min_rows = min_rows        # below this -> suspicious
        self.unit = unit                # what a "row" means here
        self.size_field = size_field    # name of the size key, if any
        self.require_size = require_size
        self.max_rows = max_rows
        self.note = note


class Finding:
    __slots__ = ('level', 'check', 'detail')

    def __init__(self, level, check, detail):
        self.level = level      # fail | warn | unknown
        self.check = check
        self.detail = detail

    def __repr__(self):
        return f'{self.level}:{self.check}:{self.detail}'


class Report:
    def __init__(self, name):
        self.name = name
        self.findings = []
        self.rows = 0
        self.started = time.time()

    def add(self, level, check, detail):
        self.findings.append(Finding(level, check, detail))

    def fail(self, check, detail):
        self.add('fail', check, detail)

    def warn(self, check, detail):
        self.add('warn', check, detail)

    def unknown(self, check, detail):
        self.add('unknown', check, detail)

    @property
    def ok(self):
        return not any(f.level == 'fail' for f in self.findings)

    def render(self):
        lines = [f'probe_guard: {self.name}  rows={self.rows}  '
                 f'{time.time() - self.started:.1f}s',
                 f'  verdict: {"PASS" if self.ok else "FAIL"}']
        for f in self.findings:
            lines.append(f'    [{f.level:<7}] {f.check:<10} {f.detail}')
        return '\n'.join(lines)


# ── the checks ────────────────────────────────────────────────────────────

def check_schema(rows, expect, report):
    """The probe's declared fields must actually exist in the rows."""
    if not rows:
        report.unknown('schema', 'no rows to inspect')
        return
    sample = rows[0]
    if expect.size_field and expect.size_field not in sample:
        report.fail('schema',
                    f"size field {expect.size_field!r} missing; "
                    f"row keys are {sorted(sample)[:8]}")
    if expect.require_size:
        sizes = [r.get(expect.size_field) for r in rows
                 if expect.size_field]
        measured = [s for s in sizes if isinstance(s, (int, float)) and s > 0]
        if not measured:
            report.fail('schema',
                        f'{expect.size_field!r} present but never > 0 '
                        f'across {len(sizes)} rows (probe read the wrong key?)')
        elif len(measured) < len(sizes) * 0.5:
            report.warn('schema',
                        f'only {len(measured)}/{len(sizes)} rows have a '
                        f'positive {expect.size_field}')


def check_nonempty(rows, expect, report):
    """A tool that should find something must not report zero."""
    n = len(rows)
    if n == 0 and expect.min_rows > 0:
        report.fail('nonempty',
                    f'0 {expect.unit} but at least {expect.min_rows} expected '
                    f'({expect.note or "no note"})')
    elif n == 0:
        report.unknown('nonempty', f'0 {expect.unit}; allowed for this sample')


def check_range(rows, expect, report):
    """A count outside the stated bounds is a probe bug, not a result."""
    n = len(rows)
    if expect.max_rows is not None and n > expect.max_rows:
        report.fail('range',
                    f'{n} {expect.unit} exceeds the stated max '
                    f'{expect.max_rows}; the page limit is probably being '
                    f'silently truncated or duplicated')


def check_stable(fetch, path, first_count, report, tolerance=0.0):
    """The same request must return the same count twice.

    A tool whose row count moves between identical calls cannot be measured
    by a single sample, and a probe that hides that is reporting noise as
    data.
    """
    try:
        again = fetch(path)
    except Exception as exc:
        report.unknown('stable', f'second call raised {type(exc).__name__}')
        return
    n2 = len(again) if again is not None else 0
    if first_count == 0 and n2 == 0:
        return                      # both empty: nothing to compare
    if abs(n2 - first_count) > tolerance * max(first_count, 1):
        report.fail('stable',
                    f'count moved between identical calls: '
                    f'{first_count} then {n2}')
    else:
        report.warn('stable',
                    f'count reproduced ({first_count} == {n2})')


def check_distribution(rows, expect, report, tiny_threshold=16):
    """Report the size histogram so a rank cannot be read off raw counts.

    Counting rows without knowing their sizes is exactly how the first
    matrix ranked the noisiest tool first. This makes the split visible in
    the report even when nothing fails.
    """
    if not expect.size_field:
        return
    sizes = [r.get(expect.size_field) for r in rows
             if isinstance(r.get(expect.size_field), (int, float))]
    if not sizes:
        return
    tiny = sum(1 for s in sizes if s < tiny_threshold)
    med = statistics.median(sizes)
    pct = tiny / len(sizes)
    msg = (f'{len(sizes)} sized, tiny(<{tiny_threshold}B)={tiny} '
           f'({pct:.0%}), median={med}')
    if pct > 0.6:
        report.warn('distribution',
                    msg + ' -- most rows are fragments; raw count is misleading')
    else:
        report.warn('distribution', msg)


# ── the wrapper ───────────────────────────────────────────────────────────

def guarded_probe(name, fetch, samples, verbose=True, stability=True):
    """Run `fetch(path)` over samples, verifying each result before use.

    samples: list of (path, Expect). Returns (rows_by_path, Report).
    A sample whose checks fail is recorded in the report and its rows are
    returned as None so downstream code cannot average a broken number.
    """
    report = Report(name)
    out = {}
    for path, expect in samples:
        try:
            rows = fetch(path)
        except Exception as exc:
            report.fail('fetch', f'{path}: {type(exc).__name__}: {exc}')
            out[path] = None
            continue
        if rows is None:
            # A probe that cannot produce rows has not measured anything.
            # Recording this as `unknown` let `ok` stay True, so a dead
            # backend would have been reported as a passing probe -- the
            # false-negative this guard exists to prevent. It is a failure.
            report.fail('fetch', f'{path}: probe returned None')
            out[path] = None
            continue
        report.rows += len(rows)
        before = len(report.findings)
        check_nonempty(rows, expect, report)
        check_range(rows, expect, report)
        check_schema(rows, expect, report)
        check_distribution(rows, expect, report)
        if stability and len(rows) > 0:
            check_stable(fetch, path, len(rows), report)
        if any(f.level == 'fail' for f in report.findings[before:]):
            out[path] = None        # refuse to publish a number we distrust
        else:
            out[path] = rows
    if verbose:
        print(report.render())
    return out, report


def selfcheck():
    """Prove the checks fire. Run this before trusting any probe output.

    Each case below is one of the bugs from the packer-matrix session,
    reduced to a stub probe. A guard that does not catch them is worthless.
    """
    cases = []

    # 1. wrong size field: the kuna `end`-vs-`size` bug
    def wrong_field(_p):
        return [{'address': 0x100, 'end': None} for _ in range(5)]
    _, rep = guarded_probe(
        'case-wrong-size-field', wrong_field,
        [('x', Expect(size_field='size', require_size=True, min_rows=1))],
        verbose=False, stability=False)
    cases.append(('wrong size field', not rep.ok))

    # 2. silent empty: the high-limit -> 0 rows quirk
    def silent_empty(_p):
        return []
    _, rep = guarded_probe(
        'case-silent-empty', silent_empty,
        [('x', Expect(min_rows=10))], verbose=False, stability=False)
    cases.append(('silent empty', not rep.ok))

    # 3. unstable tool: count moves between identical calls
    state = {'n': 0}

    def unstable(_p):
        state['n'] += 1
        return [{}] * (5 if state['n'] % 2 else 50)
    _, rep = guarded_probe(
        'case-unstable', unstable,
        [('x', Expect(min_rows=1))], verbose=False, stability=True)
    cases.append(('unstable count', not rep.ok))

    # 4. healthy probe must pass (the positive control)
    def healthy(_p):
        return [{'size': 100 + i} for i in range(20)]
    _, rep = guarded_probe(
        'case-healthy', healthy,
        [('x', Expect(min_rows=1, size_field='size', require_size=True))],
        verbose=False, stability=True)
    cases.append(('healthy passes (control)', rep.ok))

    ok = True
    for name, caught in cases:
        tag = 'CAUGHT' if caught else 'MISSED'
        if name.startswith('healthy'):
            tag = 'PASSED' if caught else 'FALSE-ALARM'
        print(f'  [{tag:<11}] {name}')
        if name.startswith('healthy'):
            ok = ok and caught
        else:
            ok = ok and caught
    print(f'\nselfcheck: {"GREEN" if ok else "RED"}')
    return 0 if ok else 1


if __name__ == '__main__':
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == 'selfcheck':
        raise SystemExit(selfcheck())
    print(__doc__)
