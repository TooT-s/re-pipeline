#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate: recli 的断言原语与聚合语义 —— 48 个 gate 共同踩的那块地板

为什么要有这个 gate：`ops/recli.py` 的 `record()` / `_compare()` / `verdict`
不是一个普通模块，它是**全栈判据的原语**。所有 48 个 `tmp/gate_*.py` 的结论，
最终都由 `a["verdict"] == "pass"` 这一行决定。原语错 → 上面每个 gate 的 "PASS"
都失去依据，而且**看起来完全正常**（数字合理、无报错）。

本 gate 用**已知真值的输入**直接打原语，不经过任何后端：
输入与期望是我手算的，任何一条不成立都是原语错，不是环境错。

分四组：
  A 判定归一化   —— 不认识的 verdict 绝不能变成 pass
  B 比较器       —— ge/match/contains 的边界；自由文本与数字混写
  C 聚合         —— fail/unknown/空集/纯 note 的传播，以及互相覆盖
  D 自相矛盾     —— 显式 pass 但比较结果为假，必须降级

用法: python tmp/gate_envelope_semantics.py
输出: 每条 PASS/FAIL/SKIP，最后一行汇总；任何 FAIL → exit 1。

__doc__ 里这张表就是判据本身：
  A1 verdict="error"            → fail    (不能落进 pass)
  A2 verdict="PARTIAL"          → unknown (大小写无关；partial 归 partial)
  A3 verdict="garbage_xyz"      → unknown (不认识降级，且 claim 里留痕)
  A4 verdict="ok"               → pass
  A5 verdict="False"            → fail
  A6 verdict=<非字符串 1>       → unknown
  B1 ge  ">=1 rules loaded", 812 → pass  (自由文本前缀数字)
  B2 ge  ">=1", 0                → fail  (真下界)
  B3 ge  ">=1", None             → fail  (比较器兜底 False；由 assert_count 转 unknown)
  B4 match "a.c", "abc"          → pass
  B5 match "z", "abc"            → fail
  C1 空断言集                     → partial + exit 2
  C2 只有 note                    → partial + exit 2
  C3 一条 fail + 9 条 pass        → fail  (fail 不被多数的 pass 冲掉)
  C4 一条 unknown + 9 条 pass     → partial
  C5 一条 error + 一条 pass       → fail
  C6 一条 not-applicable          → pass  (不适用是已建立的结论，不是没验)
  C7 note + 一条真断言 pass       → pass  (note 不污染真断言)
  D1 显式 pass + equal 比较为假   → fail  (自相矛盾不能通过)
  D2 显式 pass + mode="recorded"  → pass  (中文说明不可比较，不算矛盾)
  D3 显式 pass + mode="note"      → pass  (同上)
  D4 显式 pass + not-applicable   → pass
  E1 cap(3,3) 再 cap(3348,3)      → truncated 必须变 True（不锁死首值）
  E2 cap(5,5) 再 cap(7,7)         → truncated 仍 False
  E3 truncated(True) 后 cap(5,5)   → True（显式压过推导）
  E4 cap(5,5) 后 truncated(False)  → False
  E5 cap(None,3)                  → None（未知，不是 False）
  E6 envelope.caps.truncated 与属性一致
  F1  assert_file 目录递归（浅层空、深层有文件）→ pass
  F2  空目录 → fail          F3  路径不存在 → unknown
  F4  0 字节文件 → fail      F5  驱动自身异常 → fail
  F6  assert_no_crash(None) 必须与真异常可区分
  F7  fatal=unhandled+tb → fail   F8  fatal=环境问题 → unknown
  F9  payload 非 dict → unknown
  F10/F11 两引擎漂移 5%/50%（容差 20%）→ pass/fail
  F12/F13 对照为 0 或未知 → unknown
  G1  usage 路径带 verdict=fail
  G2/G3 spawn(FileNotFound / OSError) 带 verdict=fail
  G4  timeout 路径带 verdict=fail 且保留 partial 证据
  H1  没有 run 时 timed_out=False
  H2  run_backend 登记的超时被自动认领
  H3  认领取走语义（一次 run 只归一个信封，防假超时）
  H4  正常结束的 run 也进 limitations
  H5  手工 note_run(runs=[...]) 仍有效
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# RELCLI_DIR 让变异测试能把本 gate 指向一份**改坏了的** recli 副本，
# 用来证明这些判据真的会红 —— 一个恒绿的 gate 和恒红的 gate 一样可疑。
sys.path.insert(0, os.environ.get('RELCLI_DIR') or os.path.join(ROOT, 'ops'))

from recli import Evidence, _compare          # noqa: E402

RESULTS = []


def check(tag, got, want, basis, detail=''):
    ok = (got == want)
    RESULTS.append((tag, ok, basis))
    print('[%s] %-52s got=%-9r want=%r  %s'
          % ('PASS' if ok else 'FAIL', tag, got, want, detail))
    return ok


def ev():
    return Evidence(provider='gate', provider_version='0', operation='semantics')


def run_all():
    print('=== A 判定归一化：不认识的 verdict 绝不能变成 pass ===')
    for tag, raw, want in (
            ('A1 verdict="error" 不能当通过', 'error', 'fail'),
            ('A2 verdict="PARTIAL" 大小写无关', 'PARTIAL', 'unknown'),
            ('A3 不认识的判定降级 unknown', 'garbage_xyz', 'unknown'),
            ('A4 verdict="ok" 是 pass 的同义词', 'ok', 'pass'),
            ('A5 verdict="False" 是 fail', 'False', 'fail'),
            ('A6 非字符串 verdict 不能当通过', 1, 'unknown')):
        e = ev()
        e.record('probe', 'x', 'x', verdict=raw)
        # 读**单条断言**的判定，不是聚合结果 —— 聚合会把 unknown 再折成
        # partial，拿聚合值比 'unknown' 永远不等。这是本 gate 自己第一版
        # 犯的错（3 条假 FAIL），也正说明「生成判据的脚本本身也要被证伪」。
        got = e._assertions[0]['verdict']
        check(tag, got, want,
              'Evidence.record(verdict=%r) -> 该断言的 verdict' % (raw,))
    # A3 必须留痕，否则降级是静默的
    e = ev()
    e.record('probe', 'x', 'x', verdict='garbage_xyz')
    claim = e._assertions[0]['claim']
    check('A3b 降级必须在 claim 里留痕（不能静默）',
          '未识别判定' in claim and 'unknown' in claim, True,
          'claim 含「未识别判定 … 已降级为 unknown」')

    print('\n=== B 比较器边界 ===')
    check('B1 ge: 自由文本前缀数字（capa 812 条规则）',
          _compare(812, '>=1 rules loaded', 'ge'), True,
          '_compare(812, ">=1 rules loaded", "ge")')
    check('B2 ge: 真下界 0 >= 1 为假',
          _compare(0, '>=1', 'ge'), False, '_compare(0, ">=1", "ge")')
    check('B3 ge: None 不抛异常、兜底 False',
          _compare(None, '>=1', 'ge'), False, '_compare(None, ">=1", "ge")')
    check('B3b ge: 严格 > 与 >=  区别（1 > 1 为假）',
          _compare(1, '>1', 'ge'), False, '_compare(1, ">1", "ge")')
    check('B3c ge: 严格 > （2 > 1 为真）',
          _compare(2, '>1', 'ge'), True, '_compare(2, ">1", "ge")')
    check('B4 match: 正则命中', _compare('abc', 'a.c', 'match'), True,
          '_compare("abc", "a.c", "match")')
    check('B5 match: 未命中', _compare('abc', 'z', 'match'), False,
          '_compare("abc", "z", "match")')
    check('B6 notequal: 不等为真', _compare(1, 2, 'notequal'), True,
          '_compare(1, 2, "notequal")')
    check('B7 未知 mode 不能当成立', _compare(1, 1, 'no_such_mode'), False,
          '_compare(1, 1, "no_such_mode") 必须 False（宁可 fail 不可假 pass）')
    check('B8 equal: 类型不同即不等（1 vs "1"）',
          _compare(1, '1', 'equal'), False, '_compare(1, "1", "equal")')

    print('\n=== C 聚合：fail/unknown/空集/纯 note 的传播 ===')
    e = ev()
    check('C1 空断言集不得判 pass', (e.verdict, e.exit_code), ('partial', 2),
          '无任何断言 = 什么都没验')

    e = ev()
    e.assert_note('elapsed', '1.0s')
    check('C2 只有 note 型断言不得判 pass', (e.verdict, e.exit_code), ('partial', 2),
          'assert_note 恒 pass 但只记录，不计证据强度')

    e = ev()
    for _ in range(9):
        e.assert_count(5, 1, 'bulk')
    e.assert_count(0, 1, 'the only real failure')
    check('C3 一条 fail 不被 9 条 pass 冲掉', (e.verdict, e.exit_code), ('fail', 1),
          '9 pass + 1 fail')

    e = ev()
    for _ in range(9):
        e.assert_count(5, 1, 'bulk')
    e.assert_unknown('前提未建立', 'backend 没起来')
    check('C4 一条 unknown 把整条拉成 partial',
          (e.verdict, e.exit_code), ('partial', 2), '9 pass + 1 unknown')

    e = ev()
    e.record('boom', 'x', 'x', verdict='error')
    e.assert_count(5, 1, 'fine')
    check('C5 error 与 fail 同权', (e.verdict, e.exit_code), ('fail', 1),
          '1 error + 1 pass')

    e = ev()
    e.assert_not_applicable('GoReSym 对非 Go 样本', 'no valid pclntab found')
    check('C6 单独一条 not-applicable 判 pass（不适用是已建立的结论）',
          (e.verdict, e.exit_code), ('pass', 0),
          'assert_not_applicable -> 恒 pass, mode=not-applicable')

    e = ev()
    e.assert_note('elapsed', '1.0s')
    e.assert_count(5, 1, 'real')
    check('C7 note 不污染真断言（note + 1 真断言 = pass）',
          (e.verdict, e.exit_code), ('pass', 0), 'note + pass')

    # C8 必须**绕过 record() 的归一化**直接注入 —— record() 把 "error" 归一成
    # "fail"，所以聚合里的 `or "error" in vs` 经公开 API 不可达。它现在确实是
    # 防御性死代码，但聚合层必须能独立承受 "error"：一旦有人改掉归一化，
    # 未识别的 error 会静默落进最后的 `return "pass"`。
    # 变异测试 M7（删掉 `or "error" in vs`）就是被这条抓住的。
    e = ev()
    e._assertions.append({'claim': 'injected error', 'mode': 'recorded',
                          'expect': 'x', 'observed': 'x', 'verdict': 'error'})
    check('C8 聚合层独立承受裸 error（不经归一化）',
          (e.verdict, e.exit_code), ('fail', 1),
          '直接向 _assertions 注入 verdict="error"，绕过 record() 归一化')

    # ── E caps.truncated 的时序：一经设置不得锁死 ──────────────────────
    # 实测缺陷：_truncated 只有一个字段且 _derive_truncated() 开头
    # `if self._truncated is not None: return`，于是 cap(3,3) 把它写成 False
    # 之后，cap(3348,3) 完全失效 —— 信封报 returned=3/total=3348/truncated=False，
    # 一句**确定但错误**的话。false 比 null 更坏：null 会让人去查，false 不会。
    print('\n=== E caps.truncated 时序（一经设置不得锁死） ===')
    e = ev()
    e.cap(3, 3)
    first = e._truncated
    e.cap(3348, 3)
    check('E1 total 变大后 truncated 必须重算（不能锁死首值）',
          (first, e._truncated), (False, True),
          'cap(3,3) 再 cap(3348,3) —— 第二次 returned=3 < total=3348')

    e = ev()
    e.cap(5, 5)
    e.cap(7, 7)
    check('E2 反向也不锁死（两次都不截断时仍是 False）',
          e._truncated, False, 'cap(5,5) 再 cap(7,7)')

    e = ev()
    e.truncated(True)
    e.cap(5, 5)
    check('E3 显式 truncated(True) 压过推导（过滤不是截断）',
          e._truncated, True,
          '驱动明知在 limit 处断了，count<total 也可能是 name/kind 过滤')

    e = ev()
    e.cap(5, 5)
    e.truncated(False)
    check('E4 显式 truncated(False) 也压过推导',
          e._truncated, False, 'cap(5,5) 本身也不截断，显式 False 应保持')

    e = ev()
    e.cap(None, 3)
    check('E5 两数不齐时必须是 None（未知），不能默认 False',
          e._truncated, None, 'cap(None, 3) —— total 未知')

    e = ev()
    e.cap(3348, 3)
    check('E6 信封里 caps.truncated 与属性一致',
          e.envelope()['caps']['truncated'], True,
          'envelope()[caps][truncated] 必须反映真实值')

    print('\n=== F 其余原语：三分法不许塌 ===')
    import tempfile
    import shutil
    _d = tempfile.mkdtemp(prefix='evsem_')
    try:
        # assert_file: 目录分支必须递归 —— jadx 的 5169 个 .java 曾因
        # 只看 os.listdir 浅层被误报成 missing，verdict 被拉成 partial。
        deep = os.path.join(_d, 'deep', 'a', 'b')
        os.makedirs(deep)
        open(os.path.join(deep, 'X.java'), 'w').write('class X{}')
        e = ev()
        check('F1 assert_file 目录递归（浅层空但有深层文件）',
              (e.assert_file(os.path.join(_d, 'deep'), 'dir'), e.verdict),
              (True, 'pass'), 'os.walk 递归计数，不是 os.listdir')

        empty = os.path.join(_d, 'empty')
        os.makedirs(empty)
        e = ev()
        check('F2 空目录 -> fail（产物该有却没有）',
              (e.assert_file(empty, 'dir'), e.verdict), (False, 'fail'),
              'files=0 and total=0')

        e = ev()
        check('F3 路径不存在 -> unknown（前提没建立，不是结论）',
              (e.assert_file(os.path.join(_d, 'nope'), 'x'), e.verdict),
              (False, 'partial'), '不存在 ≠ 内容是坏的')

        zf = os.path.join(_d, 'zero.bin')
        open(zf, 'w').close()
        e = ev()
        check('F4 0 字节文件 -> fail', (e.assert_file(zf, 'f'), e.verdict),
              (False, 'fail'), 'size == 0')
    finally:
        shutil.rmtree(_d, ignore_errors=True)

    # assert_no_crash / assert_driver_fatal: 驱动自身缺陷必须 fail，不能混进 unknown。
    # 这是 2026-12-06 jadx 缺 import time 每次必崩却被判 partial 的那个病。
    e = ev()
    e.assert_no_crash(NameError("name 'time' is not defined"), payload={})
    check('F5 驱动自身异常 -> fail（不是 unknown）',
          (e.verdict, e._assertions[0]['observed']),
          ('fail', "NameError: name 'time' is not defined"),
          '我们自己的代码崩了，不是被测对象的性质')

    e = ev()
    e.assert_no_crash(None, payload={})
    check('F6 assert_no_crash(None) 必须与真异常可区分',
          ('调用点写错' in e._assertions[0]['observed'], e.verdict), (True, 'fail'),
          '传 None 说明正常路径也走进了本函数；报 "NoneType: None" 会误导排查')

    e = ev()
    e.assert_driver_fatal({'fatal': 'unhandled: boom',
                           'traceback': 'File "x.py", line 1\n  y'})
    check('F7 fatal=unhandled+tb -> fail', e.verdict, 'fail',
          'unhandled 前缀 + traceback = 驱动崩了')

    e = ev()
    e.assert_driver_fatal({'fatal': 'idalib 不可用'})
    check('F8 fatal=环境问题 -> unknown（不是 fail）', e.verdict, 'partial',
          '前提没建立，不能算驱动缺陷')

    e = ev()
    e.assert_driver_fatal('notadict')
    check('F9 payload 非 dict -> unknown', e.verdict, 'partial',
          '拿不到结论 ≠ 结论是坏的')

    # assert_cross_engine: 引擎间计数一致性
    e = ev()
    check('F10 两引擎 5% 漂移（容差 20%）-> pass',
          e.assert_cross_engine(105, 100, 0.20, 'x'), True, 'drift 5%')
    e = ev()
    check('F11 两引擎 50% 漂移（容差 20%）-> fail',
          e.assert_cross_engine(150, 100, 0.20, 'x'), False, 'drift 50%')
    e = ev()
    check('F12 对照引擎报 0 -> unknown（不能去除，会 ZeroDivision）',
          e.assert_cross_engine(10, 0, 0.20, 'x'), False, 'theirs=0')
    e = ev()
    check('F13 任一引擎未知 -> unknown',
          e.assert_cross_engine(None, 100, 0.20, 'x'), False, 'mine=None')

    print('\n=== G 聚合层失败形态：verdict 必须每条路径都有 ===')
    # 契约是「调用方可按 verdict 门控」。原先只有正常路径 out 有 verdict，
    # 4 条提前返回（usage/timeout/spawn×2）全无 —— 调用方在异常路径上
    # r["verdict"] 直接 KeyError，或 r.get("verdict") 恒假把超时当没超时。
    import cli_backends as cb

    r = cb.cli_call('cli-bn', 'nosuchverb_zzz', {}, timeout=5)
    check('G1 usage 路径带 verdict=fail',
          (r.get('stage'), r.get('verdict'), r.get('ok')),
          ('usage', 'fail', False), '未知动词')

    # spawn 失败：用一个必然不存在的解释器名字走 not found
    orig_run = cb.subprocess.run
    try:
        def _boom(*a, **k):
            raise FileNotFoundError(2, 'No such file or directory')
        cb.subprocess.run = _boom
        r = cb.cli_call('cli-bn', 'funcs', {'binary': 'x', 'limit': 1}, timeout=5)
        check('G2 spawn(FileNotFound) 带 verdict=fail',
              (r.get('stage'), r.get('verdict')), ('spawn', 'fail'),
              '找不到可执行文件')

        def _oserr(*a, **k):
            raise OSError(13, 'Permission denied')
        cb.subprocess.run = _oserr
        r = cb.cli_call('cli-bn', 'funcs', {'binary': 'x', 'limit': 1}, timeout=5)
        check('G3 spawn(OSError) 带 verdict=fail',
              (r.get('stage'), r.get('verdict')), ('spawn', 'fail'),
              '权限等其他 OSError')

        # timeout：构造 TimeoutExpired 并带部分输出，验证字段不丢
        import subprocess as _sp
        def _to(*a, **k):
            raise _sp.TimeoutExpired(cmd='x', timeout=5,
                                     output=b'{"partial": 1}',
                                     stderr=b'line1\nline2\n')
        cb.subprocess.run = _to
        r = cb.cli_call('cli-bn', 'funcs', {'binary': 'x', 'limit': 1}, timeout=5)
        check('G4 timeout 路径带 verdict=fail 且保留部分证据',
              (r.get('stage'), r.get('verdict'), r.get('partial'),
               r.get('partial_stdout_bytes'), bool(r.get('partial_json'))),
              ('timeout', 'fail', True, 14, True),
              'partial_json 来自超时前的 stdout，不能冒充完整结果')
    finally:
        cb.subprocess.run = orig_run

    print('\n=== H 信封自动认领 run（timed_out 不再依赖手工 note_run） ===')
    # 病理: `timing.timed_out` 的唯一来源是 note_run()，而它是**手动的** ——
    # 全仓 11 个驱动里 7 个从没调用过（2026-12-08 实测 count=0）。
    # 后果不是"少一条 note"，而是 timed_out 恒 False，「跑了但超时」与
    # 「跑完了、结果为空」在证据上完全等价。
    # 修法: run_backend 自己登记，Evidence 构造时自动认领。
    from recli import BackendRun, _register_run, take_last_run

    take_last_run()          # 清掉可能残留的
    e = ev()
    check('H1 没有 run 时 timed_out=False（不能凭空说超时）',
          e._timed_out, False, '未登记任何 run')

    take_last_run()
    _register_run(BackendRun(['x'], -1, '', '', 1000.0, timed_out=True))
    e = ev()
    # 认领发生在 envelope() 落盘前，不是构造时 —— 构造时还不知道这次操作
    # 跑过哪些 run。判据因此看**信封**，不看构造瞬间的私有字段：
    # 原来的写法 `(e._timed_out, len(e._limitations))` 把「实现细节的时机」
    # 当成了契约，2026-12-13 修好自动认领后它反而恒红。
    env_h2 = e.envelope()
    check('H2 run_backend 登记的超时被自动认领',
          (env_h2['timing']['timed_out'], len(env_h2['limitations'])), (True, 1),
          'timed_out=True 必须自动进信封，不需要驱动手工 note_run')

    env_h3 = ev().envelope()
    check('H3 认领是取走语义（一次 run 只归一个信封）',
          (env_h3['timing']['timed_out'], len(env_h3['limitations'])), (False, 0),
          '否则上一次的 timed_out=True 会渗进下一个无关信封 = 假超时，比漏记更坏')

    take_last_run()
    _register_run(BackendRun(['x'], 0, 'ok', '', 500.0, timed_out=False))
    env_h4 = ev().envelope()
    check('H4 正常结束的 run 也进 limitations（供对账）',
          (env_h4['timing']['timed_out'], len(env_h4['limitations'])), (False, 1),
          'exit=0 duration=0.5s timed_out=False')

    # 手工 note_run 仍然优先，且能带重试序列
    take_last_run()
    _register_run(BackendRun(['x'], -1, '', '', 1000.0, timed_out=True))
    e = ev()
    r1 = BackendRun(['x'], 0xC0000005, '', '', 194000.0, timed_out=False)
    r2 = BackendRun(['x'], -2, '', '', 600000.0, timed_out=True)
    e.note_run(r2, runs=[r1, r2])
    check('H5 手工 note_run(runs=[...]) 仍有效（重试序列不被自动认领覆盖）',
          ('共 2 次尝试' in ' '.join(e._limitations), e._timed_out),
          (True, True), '两次尝试合计 794s —— 194s+600s 那次对账')

    print('\n=== D 自相矛盾：显式 pass 但比较结果为假 ===')
    e = ev()
    e.record('lie', 1, 2, mode='equal', verdict='pass')
    check('D1 显式 pass 与 equal 比较矛盾 → fail', e.verdict, 'fail',
          'record(observed=1, expect=2, mode=equal, verdict=pass)')
    check('D1b 矛盾必须在 claim 里留痕',
          '矛盾' in e._assertions[0]['claim'], True, 'claim 含「矛盾」')

    e = ev()
    e.record('说明文字', '产物已落盘', '期望落盘', mode='recorded', verdict='pass')
    check('D2 mode=recorded（中文说明不可比较）不算矛盾', e.verdict, 'pass',
          'mode=recorded 没有可比较的真值对')

    e = ev()
    e.assert_note('elapsed', '1.0s')
    e.assert_count(1, 1, 'real')
    check('D3 note + 真 pass 仍是 pass（note 不触发矛盾判定）',
          e.verdict, 'pass', 'note 与 recorded 均无真值对')

    e = ev()
    e.assert_not_applicable('x', 'why')
    check('D4 not-applicable 不触发矛盾判定', e.verdict, 'pass',
          'mode=not-applicable 无真值对')


def summarize():
    npass = sum(1 for x in RESULTS if x[1] is True)
    nfail = sum(1 for x in RESULTS if x[1] is False)
    print('\n' + '=' * 84)
    print('PASS %d   FAIL %d' % (npass, nfail))
    print('=' * 84)
    if nfail:
        print('\n未通过的判据：')
        for tag, ok, basis in RESULTS:
            if ok is False:
                print('  [FAIL] %s\n         basis: %s' % (tag, basis))
    return 1 if nfail else 0


if __name__ == '__main__':
    # gate 崩溃（未捕获异常）与「判据失败」必须分开报告：
    # 崩溃时退出码也是 1，但**没有 PASS/FAIL 汇总行**，下游若只看退出码
    # 会以为是判据失败，实际是 gate 自己坏了（本工作区反复踩到的形态）。
    # 所以捕获一切异常并记成明确的 FAIL。
    try:
        run_all()
    except Exception:
        import traceback
        tb = traceback.format_exc()
        RESULTS.append(('gate 自身崩溃（未捕获异常）', False, tb.strip().splitlines()[-1]))
        print('[FAIL] %-52s %s' % ('gate 自身崩溃（未捕获异常）',
                                   tb.strip().splitlines()[-1]))
        print('        basis: 完整 traceback 见下')
        print(tb)
    sys.exit(summarize())
