#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_envelope_semantics 的自证伪器 —— 证明那 30 条判据真的会红

为什么必须有它：`gate_envelope_semantics.py` 全绿只能说明「当前实现满足
当前断言」，不能说明断言**有分辨力**。一个恒绿的 gate 和一个恒红的 gate
一样可疑 —— 这正是本工作区反复踩到的形态（gate 自己写坏，13 条全红而
CLI 手工跑是对的）。

做法：把 `ops/recli.py` 复制一份、按预设的缺陷形态逐个改坏，然后用
`RELCLI_DIR` 把 gate 指向坏副本，要求 gate **必须失败**。任何一个变异
存活 = 对应判据没有分辨力 = 判据本身要重写。

9 个变异体，全部实际覆盖 `record()` / `verdict` / `_compare()` 的真实分支：
  M1 不认识的 verdict 落成 pass      -> 应被 A3 杀死
  M2 空断言集判 pass                -> 应被 C1 杀死
  M3 fail 被多数 pass 冲掉          -> 应被 C3 杀死
  M4 only_notes 失效               -> 应被 C2 杀死
  M5 矛盾守卫失效                   -> 应被 D1 杀死
  M6 ge 不剥前缀                    -> 应被 B1 杀死
  M7 error 不算 fail                -> 应被 C8 杀死（故 C8 必须绕过归一化）
  M8 unknown 不再拉 partial         -> 应被 C4 杀死
  M9 未知 mode 当成立               -> 应被 B7 杀死

用法: python tmp/gate_envelope_mutations.py
输出: 每个变异体一行 KILLED/SURVIVED；有存活 → exit 1。
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE = os.path.join(ROOT, 'tmp', 'gate_envelope_semantics.py')
SRC = os.path.join(ROOT, 'ops', 'recli.py')

MUTANTS = [
    ('M1 不认识的 verdict 落成 pass', 'A3',
     '            else:\n'
     '                # 不认识 -> 不能当通过\n'
     '                verdict = "unknown"',
     '            else:\n'
     '                verdict = "pass"'),
    ('M2 空断言集判 pass', 'C1',
     '            return "partial"\n        if "unknown" in vs:',
     '            return "pass"\n        if "unknown" in vs:'),
    ('M3 fail 被多数 pass 冲掉', 'C3',
     '        if "fail" in vs or "error" in vs:\n            return "fail"',
     '        if "fail" in vs or "error" in vs:\n'
     '            return "pass" if vs.count("pass") > 5 else "fail"'),
    ('M4 only_notes 失效', 'C2',
     '        if self.only_notes():\n            return "partial"',
     '        if False:\n            return "partial"'),
    ('M5 矛盾守卫失效', 'D1',
     '            if not _compare(observed, expect, mode):\n'
     '                verdict = "fail"\n                claim =',
     '            if False:\n                verdict = "fail"\n                claim ='),
    ('M7 error 不算 fail', 'C8',
     '        if "fail" in vs or "error" in vs:\n            return "fail"',
     '        if "fail" in vs:\n            return "fail"'),
    ('M8 unknown 不再拉 partial', 'C4',
     '        if "unknown" in vs:\n            return "partial"',
     '        if False:\n            return "partial"'),
    ('M9 未知 mode 当成立', 'B7',
     '    except Exception:\n        return False\n    return False',
     '    except Exception:\n        return False\n    return True'),
    # M10：自动认领的起点退回「已登记的最高序号」。
    # 这是 2026-12-13 修掉的真实缺陷：机制在位、判据有、20 个变异体全杀，
    # 而 `timing.timed_out` 仍然恒 False —— 因为没有任何变异体碰这条路径。
    # 在「先跑后端、再建 Evidence」的顺序下 `seq > after_seq` 不成立，
    # 待认领的 run 被当成陈旧数据丢掉。H2/H4 必须因此变红。
    ('M10 自动认领起点退回当前序号', 'H2',
     '        self._birth_seq = _last_claim_seq()',
     '        self._birth_seq = _current_run_seq()'),
]


def derive_verdict_path_mutants(cb_orig):
    """G 组变异体：把「每条失败路径都带 verdict」这条契约破坏掉。

    label 以 'cb:' 开头 —— 主循环据此把改动写进 cli_backends.py 副本，
    而不是 recli.py。两个文件都放进同一个 RELCLI_DIR，sys.path 一起解析。
    """
    out = []
    # G1-G4 一并失效：_fail 不再塞 verdict（回到修复前的形状）
    anchor = '           "verdict": "fail", "error": error}'
    if anchor in cb_orig:
        out.append(('cb:G1-G4 失败路径丢 verdict', 'G1', anchor,
                    '           "error": error}'))
    # G4 单独：超时不再标 partial（部分证据被当成没有）
    pt = '                    partial=True,'
    if pt in cb_orig:
        out.append(('cb:G4 超时不标 partial', 'G4', pt,
                    '                    partial=False,'))
    return out


def derive_primitive_mutants(orig):
    """F 组变异体：把其余原语的三分法破坏掉。anchor 从源码切片。"""
    out = []

    # F1：目录分支的递归遍历退化成浅层 listdir
    walk = '            for dirpath, _dirnames, filenames in os.walk(path):\n'
    if walk in orig:
        out.append(('F1 assert_file 目录退化浅层', 'F1', walk,
                    '            for dirpath, _dirnames, filenames in [(path, 0, '
                    'os.listdir(path) if os.path.isdir(path) else [])]:\n'))

    # F3：不存在路径从 unknown 变 fail（把"没建立前提"报成"结论是坏的"）
    miss = ('        if not os.path.isfile(path):\n'
            '            return self.record(claim, "missing: %s" % path, '
            '"file exists", verdict="unknown")')
    if miss in orig:
        out.append(('F3 不存在路径报成 fail', 'F3', miss,
                    miss.replace('verdict="unknown"', 'verdict="fail"')))

    # F5/F7：驱动自身异常降级成 unknown（jadx 缺 import time 那个病）
    nocrash = ('        return self.record("驱动未崩溃", detail,\n'
               '                           "no exception", mode="notequal", '
               'verdict="fail")')
    if nocrash in orig:
        out.append(('F5 驱动自身异常降级 unknown', 'F5', nocrash,
                    nocrash.replace('verdict="fail"', 'verdict="unknown"')))

    # F7：unhandled 前缀判定失效
    unh = '        if fatal.startswith("unhandled:") and tb:'
    if unh in orig:
        out.append(('F7 unhandled 判定失效', 'F7', unh,
                    '        if False and tb:'))

    # F12：theirs=0 时除以 0（去掉守卫）
    zdiv = ('        if not theirs:\n'
            '            return self.record(claim, "other=0", ">0", '
            'verdict="unknown")')
    if zdiv in orig:
        out.append(('F12 对照为 0 去掉守卫', 'F12', zdiv, '        pass'))

    # F6：None 分支被删除（None 与真异常混同）
    nonebr = ('        if exc is None:\n'
              '            return self.record(\n'
              '                "驱动未崩溃", "assert_no_crash(None) —— '
              '调用点写错：本函数只在 except 块内调用",\n'
              '                "an exception instance", mode="notequal", '
              'verdict="fail")')
    if nonebr in orig:
        out.append(('F6 None 与真异常混同', 'F6', nonebr, '        pass'))

    return out


def derive_truncation_mutants(orig):
    """E1-E3 的变异体：把 _derive_truncated 改回「一经设置就锁死」的旧形态。

    旧形态的原文是：
        if self._truncated is not None:
            return
    在修复后已不存在，所以这里的 anchor **从当前源码构造**，不硬编码历史文本。
    """
    out = []
    # E1/E2：去掉「每次重算」，改回早退 —— 一个可以覆盖的 total 就锁死
    a = orig.find('        self._truncated_derived = None\n')
    if a > 0:
        # 在 _derive_truncated 内部插入一个「已设置就早退」的总闸
        marker = '        self._truncated_derived = None\n        if self._total is None'
        if marker in orig:
            out.append((
                'E1 推导锁死首值（旧形态）', 'E1',
                marker,
                '        if getattr(self, "_locked", False):\n'
                '            return\n'
                '        self._locked = True\n'
                '        self._truncated_derived = None\n        if self._total is None'))
    # E3/E4：显式槽位失效（显式值被推导值覆盖）
    prop = ('        if self._truncated_explicit is not None:\n'
            '            return self._truncated_explicit\n'
            '        return self._truncated_derived')
    if prop in orig:
        out.append((
            'E3 显式 truncated 失效', 'E3',
            prop,
            '        return self._truncated_derived'))
    # E5：两数不齐时默认 False
    # 源码实际顺序是「先清空、再判缺、直接 return」：
    #     self._truncated_derived = None
    #     if self._total is None or self._returned is None:
    #         return
    # 第一版把这个顺序写反了（把赋值放进 if 体内），anchor 因此不匹配，
    # E5 变异体被静默跳过 —— 变异测试自己也会静默漏项。
    guard = ('        self._truncated_derived = None\n'
             '        if self._total is None or self._returned is None:\n'
             '            return')
    if guard in orig:
        out.append((
            'E5 未知默认成 False', 'E5',
            guard,
            '        self._truncated_derived = None\n'
            '        if self._total is None or self._returned is None:\n'
            '            self._truncated_derived = False\n            return'))
    return out


def derive_m6(orig):
    """M6 的 anchor 从 recli.py 本体切出来 —— 正则字面量里 backslash 的层数
    在「源码 → 字符串 → 正则」三段里各变一次，硬编码必然出错（第一版就错了：
    ANCHOR-MISS）。切片则完全绕开转义层。"""
    a = orig.find('            m = _re.match(')
    b = orig.find('            if not m:', a)
    if a < 0 or b <= a:
        return None
    return ('M6 ge 不剥前缀（旧 float 逻辑）', 'B1',
            orig[a:b], '            m = None\n')


def main():
    orig = open(SRC, encoding='utf-8').read()
    cb_src = os.path.join(ROOT, 'ops', 'cli_backends.py')
    cb_orig_full = open(cb_src, encoding='utf-8').read()
    sys.stdout.reconfigure(encoding='utf-8')
    tmpdir = tempfile.mkdtemp(prefix='recli_mut_')
    mut = os.path.join(tmpdir, 'recli.py')
    mut_cb = os.path.join(tmpdir, 'cli_backends.py')
    rows = []
    try:
        m6 = derive_m6(orig)
        extra = (([m6] if m6 else []) + derive_truncation_mutants(orig)
                 + derive_primitive_mutants(orig)
                 + derive_verdict_path_mutants(cb_orig_full))
        for label, caught_by, old, new in (MUTANTS + extra):
            # 'cb:' 前缀 = 该变异体作用于 cli_backends.py
            on_cb = label.startswith('cb:')
            body = cb_orig_full if on_cb else orig
            if old not in body:
                # ANCHOR-MISS 必须算失败：静默跳过等于"这个缺陷不再被检验"，
                # 与存活同罪。第一版就是这样漏掉了 E5。
                rows.append((label, caught_by, 'ANCHOR-MISS', None))
                continue
            # 两份副本都要在同一天目录里：gate 把 RELCLI_DIR 插进 sys.path[0]，
            # 只放 recli.py 时 cli_backends 仍从 ops/ 解析 -> 变异无效。
            open(mut, 'w', encoding='utf-8').write(
                body.replace(old, new, 1) if not on_cb else orig)
            open(mut_cb, 'w', encoding='utf-8').write(
                cb_orig_full.replace(old, new, 1) if on_cb else cb_orig_full)
            env = dict(os.environ)
            env['RELCLI_DIR'] = tmpdir
            env['PYTHONIOENCODING'] = 'utf-8'
            p = subprocess.run([sys.executable, '-u', GATE],
                               capture_output=True, env=env, timeout=600)
            out = p.stdout.decode('utf-8', 'replace')
            m = re.search(r'PASS (\d+)\s+FAIL (\d+)', out)
            nf = int(m.group(2)) if m else -1
            rows.append((label, caught_by,
                         'KILLED' if (p.returncode == 1 and nf > 0) else 'SURVIVED',
                         nf))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    print('%-32s %-6s %-14s %s' % ('mutant', 'by', 'result', 'nFAIL'))
    print('-' * 72)
    survived = 0
    for label, by, res, nf in rows:
        print('%-32s %-6s %-14s %s' % (label[:31], by, res,
                                       '?' if nf is None else nf))
        if res != 'KILLED':
            survived += 1
    print('-' * 72)
    print('KILLED %d   SURVIVED %d   (共 %d 个变异体)'
          % (len(rows) - survived, survived, len(rows)))
    if survived:
        print('\n存活的变异体说明对应判据没有分辨力，必须重写那条断言：')
        for label, by, res, _ in rows:
            if res != 'KILLED':
                print('   %s (期望被 %s 抓住)' % (label, by))
        return 1
    print('\n对照重跑 gate_envelope_semantics（未变异）应当仍然全 PASS：')
    p = subprocess.run([sys.executable, '-u', GATE], capture_output=True,
                       env={**os.environ, 'PYTHONIOENCODING': 'utf-8'}, timeout=600)
    tail = [l for l in p.stdout.decode('utf-8', 'replace').splitlines()
            if l.startswith('PASS ')]
    print('   ' + (tail[-1] if tail else '<no summary>'))
    return 0 if p.returncode == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
