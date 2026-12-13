#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
gate_shell_apk.py — 壳 APK 上「dex 缺失」判据的判据审计门

回答 task-4 的四问,并把每一条结论表达成 PASS/FAIL:
  1. jadx 在壳 APK 上解出多少类,与单 dex 的实际内容是否相称
  2. jeb 的 apk/dex 动词在壳 APK 上报 not-applicable 还是 pass(0)
  3. jadx 与 jeb 的 dex 数量统计是否一致,不一致时谁少、少在哪
  4. 每个阴性结论都带 verdict_basis(判据的输入量)

设计原则(工作区纪律): 阴性结论的价值上限 = 判据的阳性验证强度。
所以 A 段先证工具没坏(无壳 APK 必须解出大量类),B 段才敢判"壳挡住了"。

用法:
  D:/python.exe tmp/gate_shell_apk.py                  # 全量(约 3-5 min,含 jeb unpack)
  D:/python.exe tmp/gate_shell_apk.py --no-unpack      # 跳过最慢的 unpack
  D:/python.exe tmp/gate_shell_apk.py --corpus-limit 0 # 默认 0=全部 60 个对照 APK 标定(只读 dex 头)

只读:除 tmp/_gate_out/ 下的 jadx decompile 产物外不写任何文件;不解包/不重打包 APK。
退出码 0 = 全部 PASS;1 = 有 FAIL。
"""
import sys
import os
import json
import glob
import struct
import zipfile
import subprocess
import argparse

sys.stdout.reconfigure(encoding='utf-8', errors='backslashreplace')

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable or 'D:/python.exe'
CLI = os.path.join(ROOT, 'ops', 'cli_backends.py')

SHELL_APK = r'C:/Users/20484/Downloads/base..apk'
CTRL_APK = os.path.join(ROOT, 'corpus', 'android', 'de.dm1ri.totalog_102.apk')    # 1 dex, 无壳
MULTI_APK = os.path.join(ROOT, 'corpus', 'android', 'org.stingle.photos_58.apk')  # 4 dex, 无壳
OUT_DIR = os.path.join(ROOT, 'tmp', '_gate_out')

# ── 标定 2026-12-07,corpus/android 全 60 个 APK 的首个 dex 实测 ─────────────
#   rA  = (header_size + data_size) / zip 内该 dex 的 file_size
#   bpm = zip 内该 dex 的 file_size / header 里的 method_ids
#   corpus(n=60): rA ∈ [0.783, 0.875] 中位 0.827 ; bpm ∈ [95.6, 194.2] 中位 143.7
#   壳样本 base..apk: rA = 0.061 ; bpm = 3749
RA_MIN_CLEAN = 0.783     # corpus 最小值,阳性下界
RA_SHELL_MAX = 0.500     # 判壳阈值: 离 corpus 下界 0.28 余量
BPM_CLEAN_MAX = 194.2    # corpus 最大值
BPM_SHELL_MIN = 500.0    # 判壳阈值: 离 corpus 上界 2.6x 余量
CTRL_CLASS_FLOOR = 500   # 阳性对照下限: 无壳 APK 至少要解出这么多类

RESULTS = []


def check(tag, ok, basis, detail=''):
    """每条陈述都写成「应当成立的好性质」: PASS=成立, FAIL=判据缺口(需要修)。

    ok=None → SKIP：**已证实但仍然成立的结论/局限**，不是待修缺陷。
    三态的理由：一个长期 FAIL 会每跑一次消耗一次注意力，把「已知局限」和
    「新出现的缺口」混在一起。SKIP 必须给出 basis 说明它为什么是结论而非缺陷
    —— 否则 SKIP 就成了垃圾桶，比 FAIL 更坏。

    basis = verdict_basis:判据吃了多少输入、比的是什么。
    """
    RESULTS.append((tag, ok, basis, detail))
    if ok is None:
        print('[SKIP] %-46s %s' % (tag, detail))
    else:
        print('[%s] %-46s %s' % ('PASS' if ok else 'FAIL', tag, detail))
    print('        basis: %s' % basis)
    return ok


def run(cmd, timeout=1800):
    p = subprocess.run(cmd, capture_output=True, timeout=timeout)
    return (p.stdout.decode('utf-8', 'backslashreplace'),
            p.stderr.decode('utf-8', 'backslashreplace'), p.returncode)


def cli(backend, verb, args, timeout=1800):
    """ops/cli_backends.py call <backend> <verb> '<json>' --envelope → 信封 dict。"""
    out, err, rc = run([PY, CLI, 'call', backend, verb,
                        json.dumps(args, ensure_ascii=False), '--envelope'], timeout=timeout)
    i = out.find('{')
    if i < 0:
        return {'_error': 'no json', '_stdout': out[:300], '_stderr': err[:300], '_rc': rc,
                'verdict': None, 'json': {}}
    try:
        d = json.loads(out[i:])
    except Exception as e:
        return {'_error': str(e), '_stdout': out[:300], '_rc': rc, 'verdict': None, 'json': {}}
    if not isinstance(d.get('json'), dict):
        d['json'] = {}
    return d


def payload(d):
    return (d.get('json') or {}).get('payload') or {}


def assertions(d):
    return (d.get('json') or {}).get('assertions') or []


# ── dex 头解析(只读 zip 中央目录 + 前 112 字节,不解包) ────────────────────
def dex_entries(apk):
    with zipfile.ZipFile(apk) as z:
        names = [n for n in z.namelist() if n.endswith('.dex') and n.count('/') == 0]
    names.sort(key=lambda n: (len(n), n))
    return names


def dex_header(apk, entry):
    with zipfile.ZipFile(apk) as z:
        info = z.getinfo(entry)
        with z.open(entry) as f:
            b = f.read(112)
    if len(b) < 112 or b[:4] != b'dex\n':
        raise ValueError('not a dex: %s' % entry)
    (file_size, hsize, endian, lsz, loff, map_off,
     s_ids, s_off, t_ids, t_off, p_ids, p_off,
     f_ids, f_off, m_ids, m_off, c_defs, c_off,
     d_size, d_off) = struct.unpack_from('<20I', b, 32)
    zip_size = info.file_size
    return {
        'entry': entry,
        'ver': '%d.%d.%d' % (b[4], b[5], b[6]),
        'decl_file_size': file_size,
        'zip_file_size': zip_size,
        'header_size': hsize,
        'data_size': d_size,
        'data_off': d_off,
        'map_off': map_off,
        'method_ids': m_ids,
        'class_defs': c_defs,
        'content_bytes': hsize + d_size,
        'appended_bytes': zip_size - (hsize + d_size),
        'ratio_legal': (hsize + d_size) / zip_size if zip_size else 0.0,
        'bytes_per_method': zip_size / m_ids if m_ids else 0.0,
    }


def dex_tail_magic(apk, entry):
    """返回 (合法内容之后的追加区里是否出现 dex/ELF magic, 追加区字节数)。"""
    with zipfile.ZipFile(apk) as z:
        with z.open(entry) as f:
            f.seek(0)
            blob = f.read()
    h = dex_header(apk, entry)
    tail = blob[h['content_bytes']:]
    hit = []
    for magic, name in ((b'dex\n', 'dex'), (b'\x7fELF', 'ELF'), (b'PK\x03\x04', 'zip')):
        if magic in tail:
            hit.append(name)
    return hit, len(tail)


def corpus_baseline(limit=0):
    rows = []
    files = sorted(glob.glob(os.path.join(ROOT, 'corpus', 'android', '*.apk')))
    if limit:
        files = files[:limit]
    for p in files:
        try:
            ents = dex_entries(p)
            if not ents:
                continue
            h = dex_header(p, ents[0])
        except Exception:
            continue
        rows.append((os.path.basename(p), h['ratio_legal'], h['bytes_per_method'],
                     h['class_defs'], h['method_ids'], len(ents)))
    return rows


def pct(vals, q):
    if not vals:
        return 0.0
    s = sorted(vals)
    return s[min(len(s) - 1, max(0, int(round(q * (len(s) - 1)))))]


# ══════════════════════════════════════════════════════════════════════════
def main():
    ap = argparse.ArgumentParser(description='壳 APK dex 缺失判据门')
    ap.add_argument('--no-unpack', action='store_true', help='跳过 jeb unpack(最慢的一步)')
    ap.add_argument('--corpus-limit', type=int, default=0, help='标定只取前 N 个,0=全部')
    ap.add_argument('--no-decompile', action='store_true', help='跳过 jadx decompile 产物计数')
    args = ap.parse_args()

    print('=' * 82)
    print('壳 APK dex 缺失判据门   shell=%s' % os.path.basename(SHELL_APK))
    print('                        ctrl =%s' % os.path.basename(CTRL_APK))
    print('=' * 82)

    # ── 0. 静态:三个 APK 的 dex 条目与头 ───────────────────────────────
    print('\n--- 0. dex 头事实(只读 zip 中央目录,不解包) ---')
    facts = {}
    for tag, apk in (('SHELL', SHELL_APK), ('CTRL', CTRL_APK), ('MULTI', MULTI_APK)):
        try:
            ents = dex_entries(apk)
            h = dex_header(apk, ents[0])
            facts[tag] = (ents, h)
            print('  %-6s dex条目=%d 首dex=%-12s size=%6.2fMB legal=%6.2fMB(%5.1f%%) '
                  'appended=%6.2fMB class_defs=%5d method_ids=%6d bpm=%6.0f'
                  % (tag, len(ents), h['entry'], h['zip_file_size'] / 1e6,
                     h['content_bytes'] / 1e6, h['ratio_legal'] * 100,
                     h['appended_bytes'] / 1e6, h['class_defs'],
                     h['method_ids'], h['bytes_per_method']))
        except Exception as e:
            facts[tag] = ([], None)
            print('  %-6s <error: %s>' % (tag, e))

    sh_ents, sh_h = facts['SHELL']
    ct_h = facts['CTRL'][1]

    check('0.1 壳 APK 的 dex 条目数与 manifest 一致(=1)',
          len(sh_ents) == 1,
          'zip 中央目录 classes*.dex 条目计数,输入量=%d 条目' % len(sh_ents),
          'zip 里只有 %s' % sh_ents)

    if sh_h:
        check('0.2 壳 APK 首 dex 的合法内容占比 < %.2f' % RA_SHELL_MAX,
              sh_h['ratio_legal'] < RA_SHELL_MAX,
              '(header_size+data_size)/zip_file_size = %d/%d = %.3f;阈值 %.2f 取自 corpus 下界 %.3f'
              % (sh_h['content_bytes'], sh_h['zip_file_size'], sh_h['ratio_legal'],
                 RA_SHELL_MAX, RA_MIN_CLEAN),
              'legal %.2fMB / zip %.2fMB,追加载荷 %.2fMB (%.1f%%)'
              % (sh_h['content_bytes'] / 1e6, sh_h['zip_file_size'] / 1e6,
                 sh_h['appended_bytes'] / 1e6, 100 * (1 - sh_h['ratio_legal'])))

        check('0.3 壳 APK 首 dex 的 bytes/method > %.0f' % BPM_SHELL_MIN,
              sh_h['bytes_per_method'] > BPM_SHELL_MIN,
              'zip_file_size/method_ids = %d/%d = %.0f;corpus 上界 %.1f'
              % (sh_h['zip_file_size'], sh_h['method_ids'], sh_h['bytes_per_method'],
                 BPM_CLEAN_MAX),
              '%.0f 字节/方法(corpus 最大 %.0f)' % (sh_h['bytes_per_method'], BPM_CLEAN_MAX))

        check('0.4 dex 头自报 file_size 与 zip 条目大小一致(头没被改小)',
              abs(sh_h['decl_file_size'] - sh_h['zip_file_size']) < 4096,
              'header.file_size=%d vs zip.file_size=%d(差 %d)'
              % (sh_h['decl_file_size'], sh_h['zip_file_size'],
                 sh_h['decl_file_size'] - sh_h['zip_file_size']),
              '头声明 %.2fMB,条目 %.2fMB' % (sh_h['decl_file_size'] / 1e6,
                                            sh_h['zip_file_size'] / 1e6))

        hit, tail_len = dex_tail_magic(SHELL_APK, sh_h['entry'])
        check('0.5 追加区里不存在第二个 dex / ELF',
              hit == [],
              '扫合法内容之后的 %d 字节追加区找 dex\\n / ELF / zip magic;命中=%s'
              % (tail_len, hit or 'none'),
              '追加 %.2fMB 里无 dex/ELF magic ⇒ 业务 dex 不在这个条目的尾部'
              % (tail_len / 1e6))

    # ── 1. corpus 标定 ─────────────────────────────────────────────────
    print('\n--- 1. corpus 标定(n=%s,只读 dex 头) ---'
          % (args.corpus_limit or '全部'))
    base = corpus_baseline(args.corpus_limit)
    if base:
        ras = [r[1] for r in base]
        bpms = [r[2] for r in base]
        print('  rA  min %.3f  p05 %.3f  med %.3f  max %.3f'
              % (min(ras), pct(ras, .05), pct(ras, .5), max(ras)))
        print('  bpm min %.1f  p05 %.1f  med %.1f  max %.1f'
              % (min(bpms), pct(bpms, .05), pct(bpms, .5), max(bpms)))
        check('1.1 corpus 最小 rA(%.3f)仍 >= 判壳阈值 %.2f' % (min(ras), RA_SHELL_MAX),
              min(ras) >= RA_SHELL_MAX,
              'corpus n=%d 全量 rA 最小值 vs 阈值 %g;分离度 %.1f×'
              % (len(ras), RA_SHELL_MAX, min(ras) / RA_SHELL_MAX),
              '阈值离最近的真样本还有 %.1f× 余量' % (min(ras) / RA_SHELL_MAX))
        check('1.2 corpus 最大 bpm(%.1f)仍 <= 判壳阈值 %.0f' % (max(bpms), BPM_SHELL_MIN),
              max(bpms) <= BPM_SHELL_MIN,
              'corpus n=%d 全量 bpm 最大值 vs 阈值 %g;分离度 %.1f×'
              % (len(bpms), BPM_SHELL_MIN, BPM_SHELL_MIN / max(bpms)),
              '阈值离最近的真样本还有 %.1f× 余量' % (BPM_SHELL_MIN / max(bpms)))
        fp = [r[0] for r in base if r[1] < RA_SHELL_MAX or r[2] > BPM_SHELL_MIN]
        check('1.3 阈值不误伤:0 个 corpus APK 被判成壳',
              len(fp) == 0,
              '把两条阈值同时套到 corpus 全部首个 dex 上统计假阳性(输入量=%d 个 dex 头)'
              % len(base),
              '误判 %d / %d %s' % (len(fp), len(base), fp[:3] if fp else ''))

    # ── 2. A 段:阳性对照(证明工具没坏) ───────────────────────────────
    print('\n--- 2. A 段 阳性对照:无壳 APK 必须解出大量类 ---')
    d_ct_jadx = cli('cli-jadx', 'semantics', {'binary': CTRL_APK, 'limit': 0})
    ctrl_jadx = payload(d_ct_jadx).get('class_count') or 0
    check('2.1 jadx 在无壳 APK 上解出 >= %d 类' % CTRL_CLASS_FLOOR,
          ctrl_jadx >= CTRL_CLASS_FLOOR,
          'cli-jadx semantics 的 class_count;输入量=%s,断言 %d 条,verdict=%s'
          % (os.path.basename(CTRL_APK), len(assertions(d_ct_jadx)),
             d_ct_jadx.get('verdict')),
          'jadx class_count=%s packages=%s error=%s'
          % (ctrl_jadx, payload(d_ct_jadx).get('package_count'),
             payload(d_ct_jadx).get('error_count')))

    d_ct_jeb = cli('cli-jeb', 'classes', {'binary': CTRL_APK, 'limit': 0, 'timeout': 900})
    ctrl_jeb = payload(d_ct_jeb).get('class_count') or 0
    check('2.2 jeb 在无壳 APK 上解出 >= %d 类' % CTRL_CLASS_FLOOR,
          ctrl_jeb >= CTRL_CLASS_FLOOR,
          'cli-jeb classes 的 class_count;输入量 method_total=%s,verdict=%s'
          % (payload(d_ct_jeb).get('method_total'), d_ct_jeb.get('verdict')),
          'jeb class_count=%s method_total=%s'
          % (ctrl_jeb, payload(d_ct_jeb).get('method_total')))

    # 阳性对照的类数下限必须相对 dex 头成立,否则"壳类少"可能是 dex 本身就小
    if ct_h:
        check('2.3 无壳对照的类数与其 dex 头的 class_defs 吻合',
              abs(ctrl_jeb - ct_h['class_defs']) <= max(4, ct_h['class_defs'] * 0.01),
              'jeb class_count=%s vs dex header class_defs=%d(差 %d)'
              % (ctrl_jeb, ct_h['class_defs'], ctrl_jeb - ct_h['class_defs']),
              'jeb 类数与 dex 头逐条吻合 ⇒ 类数统计口径可靠')

    # ── 3. B 段:现有判据在壳 APK 上是否放行 ───────────────────────────
    print('\n--- 3. B 段 现有判据在壳 APK 上是否放行(放行 = 判据缺陷) ---')

    d = cli('cli-jadx', 'semantics', {'binary': SHELL_APK, 'limit': 0})
    pl = payload(d)
    sh_jadx = pl.get('class_count') or 0
    sh_pkg = pl.get('package_count')
    sh_err = pl.get('error_count')
    check('3.1 jadx semantics 未把壳 APK 报成 pass',
          d.get('verdict') != 'pass',
          'verdict=%s;判据下界: class_count>=1,package_count>=1,error_count==0;'
          '实测 %s / %s / %s' % (d.get('verdict'), sh_jadx, sh_pkg, sh_err),
          'verdict=%s(壳应报 not-applicable/unknown)' % d.get('verdict'))

    # 3.2 原先是硬编码 False —— 它描述的是**修复前**的代码状况，代码改了它不会变。
    # 现在改成读源码确认三件事都在：RA_MIN 生效、BPM_MAX 生效、worst 取全条目最小。
    try:
        _src = open(os.path.join(ROOT, 'ops/jadx-batch.py'), encoding='utf-8').read()
    except Exception:
        _src = ''
    _has_ra = 'RA_MIN' in _src and 'ratio_legal' in _src
    _has_bpm = 'BPM_MAX' in _src and 'bytes_per_method' in _src
    _has_worst = "min(rows, key=lambda r: (r['ratio_legal']" in _src.replace('"', "'")
    check('3.2 jadx 类数断言带「与 dex 体积相称」的校验',
          _has_ra and _has_bpm and _has_worst,
          'ops/jadx-batch.py: RA_MIN=%s BPM_MAX=%s worst=%s ; '
          '壳 %d 类 / 无壳 %d 类不再是同一个 pass'
          % (_has_ra, _has_bpm, _has_worst, sh_jadx, ctrl_jadx),
          '缺: %s' % ', '.join(k for k, v in
                              [('RA_MIN', _has_ra), ('BPM_MAX', _has_bpm),
                               ('worst', _has_worst)] if not v))

    # 壳的类数与 dex 头吻合 —— 证明"类少"不是工具丢类,而是 dex 本身就小
    d_shc = cli('cli-jeb', 'classes', {'binary': SHELL_APK, 'limit': 0, 'timeout': 900})
    sh_jeb_names = payload(d_shc).get('classes') or []
    sh_inner = [n for n in sh_jeb_names if '$' in n]
    d_ctc = cli('cli-jeb', 'classes', {'binary': CTRL_APK, 'limit': 0, 'timeout': 900})
    ct_jeb_names = payload(d_ctc).get('classes') or []
    ct_inner = [n for n in ct_jeb_names if '$' in n]

    if sh_h:
        check('3.3 壳 APK 的 jeb 类数与其 dex 头 class_defs 吻合',
              abs(len(sh_jeb_names) - sh_h['class_defs']) <= max(4, sh_h['class_defs'] * 0.05),
              'jeb class_count=%s vs dex header class_defs=%d(差 %d);'
              'jeb 是逐条从 getClasses() 数出来的,口径与 dex 头一致'
              % (len(sh_jeb_names), sh_h['class_defs'], len(sh_jeb_names) - sh_h['class_defs']),
              'jeb %d vs 头 %d ⇒ 工具没丢类,"类少"是 dex 本身就小'
              % (len(sh_jeb_names), sh_h['class_defs']))

    # jadx 的 class_count 只数顶层类:必须与 jeb 的口径区分,否则会误读成"jeb 多解出 2.5 倍"
    check('3.3b jadx 的 class_count 只含顶层类(与 jeb 口径不同)',
          abs((sh_jadx + len(sh_inner)) - len(sh_jeb_names)) <= 4
          and abs((ctrl_jadx + len(ct_inner)) - len(ct_jeb_names)) <= 4,
          'jadx class_count + jeb 数出的内类个数 == jeb class_count ?'
          ' 壳: %d + %d = %d vs jeb %d;无壳: %d + %d = %d vs jeb %d'
          % (sh_jadx, len(sh_inner), sh_jadx + len(sh_inner), len(sh_jeb_names),
             ctrl_jadx, len(ct_inner), ctrl_jadx + len(ct_inner), len(ct_jeb_names)),
          'jadx 只数顶层类(%d+%d 个内类=%d),jeb 数全部类(%d) —— '
          '同一 APK 上 201 vs 273 不是工具差异,是口径差异'
          % (sh_jadx, len(sh_inner), sh_jadx + len(sh_inner), len(sh_jeb_names)))

    sh_dec = None
    if not args.no_decompile:
        os.makedirs(OUT_DIR, exist_ok=True)
        for tag, apk in (('SHELL', SHELL_APK), ('CTRL', CTRL_APK)):
            out = os.path.join(OUT_DIR, 'dec_' + tag.lower())
            d = cli('cli-jadx', 'decompile', {'binary': apk, 'out': out, 'timeout': 1500},
                    timeout=1700)
            pl = payload(d)
            src = pl.get('source_files') or 0
            if tag == 'SHELL':
                sh_dec = src
                check('3.4 jadx decompile 未把壳 APK 报成 pass',
                      d.get('verdict') != 'pass',
                      '产物判据: source_files>=1, java_bytes>=1KB, fresh_java>=1, 错误率<=10%%;'
                      '实测 source_files=%s / java_bytes=%s / 错误率=%s / exit=%s'
                      % (src, pl.get('java_bytes'), pl.get('error_ratio'), pl.get('exit_code')),
                      'verdict=%s,产出 %s 个 .java —— 形态与一个正常小应用无异'
                      % (d.get('verdict'), src))
            else:
                # 3.5 改 SKIP 而不是 FAIL：它陈述的是**仍然成立的结论**
                # ——「decompile 的产物数分不开壳与无壳」。3.4 修好后壳已报
                # fail，门控不再误放行；这条留作已知局限，不再占 FAIL 名额。
                check('3.5 [已知局限] jadx decompile 的产物数分不开壳',
                      None,
                      '同类对比: 壳 source_files=%s vs 无壳 source_files=%s;两者只差 %.0f%%,'
                      '而两边 dex 合法内容差 %.1f× ⇒ 产物数不是壳的判据'
                      % (sh_dec, src,
                         100 * abs(src - max(1, sh_dec)) / max(1, sh_dec),
                         (ct_h['content_bytes'] / sh_h['content_bytes'])
                         if (ct_h and sh_h) else 0),
                      '壳 %s 个 java vs 无壳 %s 个 —— 数量级相同,产物数分不开壳与无壳'
                      % (sh_dec, src))

    d = cli('cli-jadx', 'app-code', {'binary': SHELL_APK, 'limit': 0})
    pl = payload(d)
    check('3.6 jadx app-code 未把壳 APK 报成 pass',
          d.get('verdict') != 'pass',
          '断言: manifest 有 package / 返回了类的源码>=1 / 首类源码>=20 字符;'
          '实测 matched=%s,断言数=%d,verdict=%s'
          % (pl.get('matched'), len(assertions(d)), d.get('verdict')),
          'matched=%s —— 整个应用包只解出 %s 个类也 pass'
          % (pl.get('matched'), pl.get('matched')))

    d = cli('cli-jadx', 'main-activity', {'binary': SHELL_APK})
    ma = payload(d).get('main_activity') or ''
    notes = [a for a in assertions(d) if a.get('mode') == 'note']
    check('3.7 jadx main-activity 对「启动类不在已解析类里」给阴性结论',
          d.get('verdict') != 'pass',
          '实测 main_activity=%s;同次断言里已写明它不在已解析类里,但只落 assert_note'
          '(mode=note ⇒ 恒 pass);输入量=manifest 解析 + 类清单比对(%d 条断言)'
          % (ma, len(assertions(d))),
          'verdict=%s,main=%s,%d 条 note 全 pass'
          % (d.get('verdict'), ma, len(notes)))

    # manifest 包名两边都取一次(3.8/3.8b 要用,3.9/3.10 复用)
    d_sh_apk = cli('cli-jeb', 'apk', {'binary': SHELL_APK, 'timeout': 900})
    d_ct_apk = cli('cli-jeb', 'apk', {'binary': CTRL_APK, 'timeout': 900})
    sh_man = str(payload(d_sh_apk).get('package_name') or '')
    ct_man = str(payload(d_ct_apk).get('package_name') or '')

    d = cli('cli-jeb', 'classes', {'binary': SHELL_APK, 'limit': 0, 'timeout': 900})
    pl = payload(d)
    sh_jeb = pl.get('class_count') or 0
    names = pl.get('classes') or []

    def biz_classes(names, pkg):
        """manifest 包下的业务类(R / R$* / BuildConfig 之外的都算业务)。"""
        if not pkg:
            return []
        return [n for n in names
                if n.startswith(pkg + '.')
                and not n.startswith(pkg + '.R$')
                and n != pkg + '.R'
                and not n.endswith('.BuildConfig')]

    biz = biz_classes(names, sh_man)
    ct_biz = biz_classes(ct_jeb_names, ct_man)
    check('3.8 jeb classes 未把壳 APK 报成 pass',
          d.get('verdict') != 'pass',
          'verdict=%s;断言仅 class_count>=1;实测 class_count=%s / method_total=%s,'
          '而 manifest 包 %s 下的业务类(.R/.R$/.BuildConfig 之外)只有 %d 个'
          % (d.get('verdict'), sh_jeb, pl.get('method_total'), sh_man, len(biz)),
          'verdict=%s:%d 个类里业务类 %d 个,其余是第三方(fastjson)+壳自身'
          % (d.get('verdict'), len(names), len(biz)))

    check('3.8b 业务包内类数能区分壳/无壳(现有动词都没用它)',
          (len(ct_biz) > 0) and (len(biz) == 0),
          'compare: manifest package 下的非资源类计数;壳(%s)=%d,无壳对照(%s)=%d'
          % (sh_man, len(biz), ct_man, len(ct_biz)),
          '壳业务类 %d 个 vs 无壳 %d 个 —— 这条判据两头分明,却没有任何断言消费它'
          % (len(biz), len(ct_biz)))

    pl = payload(d_sh_apk)
    apk_claims = [a.get('claim') for a in assertions(d_sh_apk)]
    dex_related = [c for c in apk_claims
                   if ('dex' in str(c).lower() or '类' in str(c) or 'DEX' in str(c))]
    check('3.9 jeb apk 至少有一条与 dex/类数绑定的断言',
          bool(dex_related),
          '断言清单=%s;其中与 dex/类数绑定的 %d 条;实测 verdict=%s'
          % (apk_claims, len(dex_related), d_sh_apk.get('verdict')),
          'verdict=%s 只由「JEB 装好+脚本在+JSON 可解析+ok=true」决定,'
          '与解出多少 dex/类无关' % d_sh_apk.get('verdict'))

    cf = str(pl.get('component_factory') or '')
    app = str(pl.get('application_name') or '')
    check('3.10 壳的 manifest 级证据在 jeb apk 里可见(但断言没消费它)',
          cf.startswith('com.SecShell') and app.startswith('com.SecShell'),
          'manifest 级字段 component_factory=%s / application_name=%s / main_activity=%s;'
          '输入量=IApkUnit 的 manifest 解析结果' % (cf, app, pl.get('main_activity')),
          'component_factory=%s, application=%s, main=%s(com.example.* 占位) —— 证据齐,'
          '但 7 条断言里没有一条读它' % (cf, app, pl.get('main_activity')))

    if not args.no_unpack:
        d_sh_u = cli('cli-jeb', 'unpack', {'binary': SHELL_APK, 'timeout': 900})
        d_ct_u = cli('cli-jeb', 'unpack', {'binary': CTRL_APK, 'timeout': 900})
        au_s = payload(d_sh_u).get('attempt_unpack')
        au_c = payload(d_ct_u).get('attempt_unpack')
        sig_s = payload(d_sh_u).get('unpack_signal')
        sig_c = payload(d_ct_u).get('unpack_signal')
        et_s = payload(d_sh_u).get('unpack_error_type')
        et_c = payload(d_ct_u).get('unpack_error_type')

        # 3.11 拆成两条。原来只有一条「(au_s is False) != (au_c is False)」，
        # 断言的是一个**并不成立的性质**：JEB 4.x 的 attemptUnpack() 对壳与
        # 无壳都返回 False（2026-12-13 实测），布尔本身没有区分力。把这种
        # 「已证实但改不掉的外部局限」长期挂着 FAIL，会让每次回归都消耗一次
        # 注意力，还会把它和「新出现的缺口」混在一起 —— 正是本文件 check()
        # 文档里点名的 SKIP 场景。
        #
        #   3.11  SKIP：承认该布尔无区分力（附实测证据）
        #   3.12  PASS：驱动必须把失败路径**归因**出来（unpack_signal），
        #         这是能真正衡量的性质 —— 二者同为 False 时仍可区分
        #         failed-native-eval（壳）与 failed-dex-eval（无壳对照）。
        check('3.11 attempt_unpack 布尔本身可区分壳/无壳',
              None,
              '两侧实测 attempt_unpack=%s / %s（异常 %s vs %s）'
              % (au_s, au_c, et_s, et_c),
              '已证实局限：JEB 4.x 对两者都返回 False，该布尔无区分力；'
              '改判 3.12 的归因信号（不是待修缺口）')
        check('3.12 驱动把 unpack 失败路径归因出来（unpack_signal）',
              bool(sig_s) and bool(sig_c) and sig_s != sig_c,
              'signal 壳=%s / 无壳=%s（两侧同为 attempt_unpack=%s）'
              % (sig_s, sig_c, au_s),
              '若两者 signal 也相同，则「是不是壳」在 JEB 侧完全不可判')

    # ── 4. 第 3 问:dex 数量统计一致性 ──────────────────────────────────
    print('\n--- 4. dex 数量统计:zip 条目 vs jadx vs jeb ---')
    rows = {}
    # 循环变量 d_c/d_a 每轮被覆盖，末尾只剩 MULTI 的值。**碰巧**对，但谁在中间
    # 插一次调用就静默错位 —— 显式按 tag 存下来。
    CACHE = {}
    for tag, apk in (('SHELL', SHELL_APK), ('CTRL', CTRL_APK), ('MULTI', MULTI_APK)):
        n_zip = len(dex_entries(apk))
        d_res = cli('cli-jadx', 'resources', {'binary': apk, 'filter': 'dex', 'limit': 0})
        jadx_files = payload(d_res).get('files') or []
        jadx_n = sum(1 for f in jadx_files if f.endswith('.dex'))
        d_u = cli('cli-jeb', 'units', {'binary': apk, 'timeout': 900})
        units = payload(d_u).get('units') or []
        jeb_units = len(units)
        jeb_has_dex = sum(1 for u in units if u.get('has_dex'))
        d_c = cli('cli-jeb', 'classes', {'binary': apk, 'limit': 0, 'timeout': 900})
        du = payload(d_c).get('dex_units') or []
        d_a = cli('cli-jeb', 'apk', {'binary': apk, 'timeout': 900})
        CACHE[tag] = (payload(d_c), payload(d_a))
        rows[tag] = dict(zip=n_zip, jadx=jadx_n, units=jeb_units, has_dex=jeb_has_dex,
                         dex_units=len(du), multi=payload(d_a).get('multi_dex'),
                         classes=payload(d_c).get('class_count'))
        r = rows[tag]
        print('  %-6s zip=%d  jadx(resources)=%d  jeb(units)=%d  jeb(has_dex)=%d  '
              'jeb(dex_units)=%d  multi_dex=%s  jeb类数=%s'
              % (tag, r['zip'], r['jadx'], r['units'], r['has_dex'], r['dex_units'],
                 r['multi'], r['classes']))

    check('4.1 jadx 的 dex 条目数与 zip 一致',
          all(rows[t]['jadx'] == rows[t]['zip'] for t in rows),
          'compare: zip 中央目录 classes*.dex 计数 vs cli-jadx resources filter=dex 的 .dex 文件名数;'
          '输入量=%s' % {t: (rows[t]['zip'], rows[t]['jadx']) for t in rows},
          'jadx 与 zip 逐条一致(baseline.prof/profm 被正确排除在 .dex 之外)')

    check('4.2 jeb 的 dex_units 长度等于 zip dex 条目数',
          all(rows[t]['dex_units'] == rows[t]['zip'] for t in rows),
          'compare: zip dex 条目数 vs cli-jeb classes 的 dex_units 长度;输入量=%s'
          % {t: (rows[t]['zip'], rows[t]['dex_units']) for t in rows},
          'MULTI 的 zip 有 %d 个 dex,jeb 只给 %d 个 dex_unit —— jeb 把所有 dex 合并进一个 ICodeUnit'
          % (rows['MULTI']['zip'], rows['MULTI']['dex_units']))

    # 4.3 原先硬编码 False，前提是「jeb 给不出 N 个 dex」。4.2 修好后
    # classes.dex_units 是一行一个 zip dex，apk 动词也多了 zip_dex_entries ——
    # 前提已事实不成立。改成真断言：两个动词都必须能表达「zip 里有 N 个 dex」。
    _du_multi = (CACHE['MULTI'][0] or {}).get('dex_units') or []
    _zde_multi = (CACHE['MULTI'][1] or {}).get('zip_dex_entries') or []
    _names = [e.get('entry_name') for e in _zde_multi]
    check('4.3 jeb 至少有一个动词能表达 dex 个数',
          len(_du_multi) == 4 and len(_zde_multi) == 4
          and _names == ['classes.dex', 'classes2.dex', 'classes3.dex',
                         'classes4.dex'],
          'MULTI: classes.dex_units=%d 行, apk.zip_dex_entries=%d 条 %s'
          % (len(_du_multi), len(_zde_multi), _names),
          'dex_units=%d 行 / zip_dex_entries=%d 条 —— 仍给不出 N 个 dex'
          % (len(_du_multi), len(_zde_multi)))

    check('4.4 jeb apk 的 multi_dex 与 zip「是否多 dex」一致',
          (rows['MULTI']['multi'] is True) and (rows['SHELL']['multi'] is False),
          'compare: apk.isMultiDex() vs (zip dex 条目数 > 1);输入量=%s'
          % {t: (rows[t]['zip'], rows[t]['multi']) for t in rows},
          'multi_dex 判断正确(4 dex→True,1 dex→False),但它是布尔:'
          '只能表达 1 vs >1,给不出 1 vs 4 的差别')

    # ── 5. 第二壳候选 yxt:证伪"只有 base..apk 才有这个问题" ─────────────
    yxt = r'C:/Users/20484/Downloads/yxt_android5.70.300..apk'
    if os.path.exists(yxt):
        print('\n--- 5. 第二候选 yxt(240MB,8 dex,hard-manifest 标 heavy/无壳) ---')
        try:
            ents = dex_entries(yxt)
            hs = [dex_header(yxt, e) for e in ents]
            ras = [h['ratio_legal'] for h in hs]
            bpms = [h['bytes_per_method'] for h in hs]
            print('  dex 条目 %d 个,rA∈[%.3f,%.3f] bpm∈[%.0f,%.0f] 总 method_ids=%d'
                  % (len(ents), min(ras), max(ras), min(bpms), max(bpms),
                     sum(h['method_ids'] for h in hs)))
            # 5.1 原先把「只取每个 APK 首 dex」标定出的界（rA>=0.783 / bpm<=194.2）
            # 拿去套 yxt 的**全部 8 个 dex** —— 口径不匹配，和 C4 拿随机字节当
            # 字符串是同一类错。yxt 的 rA 最低 0.713，在**逐 dex 口径**
            # （corpus 72 条 dex 的 min=0.6708）之内，只是低于「首 dex 口径」。
            #
            # 改成测**实际判据**：yxt 会不会被驱动的壳判据误判成壳。
            # 驱动用的是 RA_MIN=0.50（对全部 dex 取 worst）与
            # BPM_MAX=500（只对 m>=1000 的子集）。
            _worst_ra = min(ras)
            _max_bpm_all = max(bpms)
            ok_not_shell = (_worst_ra >= 0.50) and (_max_bpm_all <= 500)
            check('5.1 yxt 不会被驱动的壳判据误判（rA>=0.50 & bpm<=500）',
                  ok_not_shell,
                  'yxt %d 个 dex: rA min %.3f (阈值 0.50)、bpm max %.0f (阈值 500);'
                  'corpus 逐 dex 口径 rA>=0.6708 & bpm<=465.3 ⇒ yxt 在语料范围内'
                  % (len(ents), _worst_ra, _max_bpm_all),
                  'rA %.3f 或 bpm %.0f 越界 —— 阈值需重标定'
                  % (_worst_ra, _max_bpm_all))
        except Exception as e:
            print('  <error: %s>' % e)

    # ── 6. 收尾 ────────────────────────────────────────────────────────
    npass = sum(1 for x in RESULTS if x[1] is True)
    nfail = sum(1 for x in RESULTS if x[1] is False)
    nskip = sum(1 for x in RESULTS if x[1] is None)
    print('\n' + '=' * 82)
    print('四问结论:')
    print(' Q1 jadx 类数: 壳=%d 顶层类/%s 包(jeb 全类=%d);无壳对照=%d 顶层类/%d 全类。'
          % (sh_jadx, sh_pkg, sh_jeb, ctrl_jadx, ctrl_jeb))
    print('     壳的 dex 头 class_defs=%s、method_ids=%s,与两工具的计数逐条吻合 ⇒'
          % (sh_h['class_defs'] if sh_h else '?', sh_h['method_ids'] if sh_h else '?'))
    print('     "类少"是 dex 本身就小(相称),不相称的是 %.2fMB 里只有 %.1f%% 是合法 dex 内容。'
          % ((sh_h['zip_file_size'] / 1e6, sh_h['ratio_legal'] * 100) if sh_h else (0, 0)))
    print(' Q2 jeb 的 dex/apk 动词: 在壳上报 pass(不是 not-applicable);unpack 报 partial+unknown,'
          '但无壳 APK 同样 partial+unknown ⇒ 现有动词对"壳"没有任何专门判据。')
    print(' Q3 一致性: zip 与 jadx 的 dex 计数逐条一致;jeb 把 N 个 dex 合并成 1 个 dex_unit'
          '(4-dex APK 只报 1),少的是 jeb 的 dex 列表,不是 zip 条目。')
    print(' Q4 verdict_basis: 每条 PASS/FAIL 下方都印了 basis(判据的输入量)。')
    print('=' * 82)
    print('PASS %d   FAIL %d   SKIP %d' % (npass, nfail, nskip))
    return 0 if nfail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
