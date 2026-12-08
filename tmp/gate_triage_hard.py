#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_triage_hard.py —— `cli-triage` 判据回归门。

## 这个 gate 存在的理由

本工作区的纪律是「阴性结论的价值上限 = 判据的阳性验证强度」。`ops/triage-batch.py`
在 2026-12-07 被改了 5 处判据（capa rules_loaded / capa result_truncated /
floss CRASH 集合 / floss retries_used / yara 命中恢复），另外还修了 goresym 键名与
de4dot 的 CLR 头判据。**判据改过了，但没人证明改对了** —— 而这几处缺陷的共同形态
正是「失败看起来正常」：

  * capa 把 `len(rules)`（命中数）当加载规则数 → 真 0 命中的合法 PE 被判 unknown；
  * capa 不看自己的「packed, results may be incomplete」声明 → 被截断的能力集
    看起来像完整结果；
  * floss 的 CRASH 集合只写死 0xC0000005，而重试按 _CRASH_CODES 走 →
    0xC0000409 崩溃被报成「输出不是 JSON」；
  * floss 重试成功后不留痕 → 无法区分「一次跑干净」与「靠重试捡回来」；
  * `yr scan <dir>` 只要一个文件编不过就整目录 0 命中 → 命中被静默丢弃
    （WannaCry 在 Yara-Rules/malware 上真值 7 条，驱动报 0）。

每条都配**阳性 + 阴性对照**：只证明「能命中」不够，还要证明「该不命中时不命中」，
否则「永远 true」和「永远 false」一样没有判据价值。

## 用法

    D:/python.exe tmp/gate_triage_hard.py            # 全部
    D:/python.exe tmp/gate_triage_hard.py G3 G5      # 只跑指定组前缀

退出码：0 = 全 PASS；1 = 有 FAIL。最后一行固定 `PASS n   FAIL m`。

## 依赖

* `D:/python.exe` 与 `ops/cli_backends.py`（走真 CLI，比对**输出**而非函数返回值）；
* `C:/Users/20484/tools/de4dot-cex/Test.Rename.exe`（真 .NET，用来造两个损坏变体）；
* `csc.exe`（.NET Framework 4，用来造 floss 的崩溃码桩）。

**不依赖** 885 MB MuMu / 855 MB doubao / 576 MB GameAssembly：本 gate 只跑小样本，
重样本由 heavy-timeout 那条线负责。
"""
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile

sys.stdout.reconfigure(encoding="utf-8")

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
PY = r"D:/python.exe"
CLI = os.path.join(ROOT, "ops", "cli_backends.py")
FIX = os.path.join(ROOT, "tmp", "gate_fixtures")
STUB = os.path.join(ROOT, "tmp", "gate_stubs")
TOOLS = r"C:/Users/20484/tools"
CSC = r"C:/Windows/Microsoft.NET/Framework64/v4.0.30319/csc.exe"
TEST_RENAME = TOOLS + "/de4dot-cex/Test.Rename.exe"
WHOAMI = r"C:/Windows/System32/whoami.exe"
# 真加壳样本（阳性对照）。取小体积的，避免 49 s 的 Themida 主样本。
TELOCK = "corpus/packers/dataset-pe/TELock__telock_AltStreamDump.exe"
UPX_PROBE = "corpus/packers/dataset-pe/UPX__upx_AccessEnum.exe"

# ⚠ 2026-12-08 事故后**永久移除** `WANNACRY = "corpus/malware/
# quarantine-20261206/sample.EXE"` 这条夹具。
#
# 它原本承担「真非 .NET（PE32）阴性对照」。当时我给出的理由是「capa/floss/de4dot
# 都是静态分析，不执行样本」——**那是一个没有阳性对照的声明**，而样本真的跑了：
# 工作区落 311782 个 `.WNCRY` / 10.09 GB（证据 `tmp/incident/wncry_files.tsv`）。
# 事后用 `tmp/canary_exec_probe.py` 证明 cli-triage 的 8 个吃 binary 的动词
# **都不执行输入**（阳性对照 PASS），所以执行面不在这个后端 —— 但**这条结论
# 只对 cli-triage 成立**，对任何别的后端、任何别的动词都还没有对照。
#
# 因此规则收紧为：**恶意样本不得作为 cli-triage 的输入，无论理由多充分。**
# 非 .NET 阴性对照改用系统自带的 PE32 二进制（`SysWOW64\notepad.exe`，
# magic=0x10B、bsjb=-1），它在 G6b 关注的每个量上都与 WannaCry 等价，
# 而副作用为零。
PE32_NATIVE = r"C:/Windows/SysWOW64/notepad.exe"
# 事故回归用：任何后端以这个目录为输入都判 red。
QUARANTINE_DIR = "corpus/malware/quarantine-20261206"


# --------------------------------------------------------------------- 基础设施

def _sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for blk in iter(lambda: fh.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def call(verb, args, env=None, timeout=900):
    """走真 CLI 跑一个动词，返回 (envelope_dict, cli_rc)。

    用真 CLI 而不是 import 函数，是因为要验的是**输出契约**：
    `verdict` / `payload` 字段名与取值，那才是下游消费的东西。
    """
    cmd = [PY, CLI, "call", "cli-triage", verb, json.dumps(args), "--envelope"]
    e = dict(os.environ)
    e.update(env or {})
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=timeout,
                           env=e)
    except subprocess.TimeoutExpired:
        return {"_gate_error": "gate 侧超时 %ss" % timeout}, -1
    raw = p.stdout.decode("utf-8", "replace").strip()
    try:
        env_json = json.loads(raw)
    except ValueError:
        return {"_gate_error": "CLI 输出不是 JSON: %r / stderr=%r"
                % (raw[:200], p.stderr.decode("utf-8", "replace")[:200])}, p.returncode
    return env_json, p.returncode


def payload_of(env_json):
    """取 payload。**两种信封都要认**：

    - `call()` 走 cli_backends -> 外层包一层 {"ok","verdict","json":{...信封...}}
    - `call_direct()` / `call_via_argv()` 直调驱动 -> 驱自己 emit 的信封，无 json 层

    2026-12-08 实测：G17/G18 第一版只用 `env["json"]["payload"]`，在直调信封上
    恒为 None，于是「payload.tool=None」看起来像驱动的缺陷 —— 其实是 gate
    读错了层。这是本次审计里第 8 次同形错误（判据引用了没读过的结构）。
    统一在这里兼容，比每个 check 各自记得传对访问器可靠。
    """
    inner = env_json.get("json")
    if isinstance(inner, dict):
        return inner.get("payload") or {}
    return env_json.get("payload") or {}


def asserts_of(env_json):
    inner = env_json.get("json")
    if isinstance(inner, dict):
        return inner.get("assertions") or []
    return env_json.get("assertions") or []


def verdict_of(env_json):
    inner = env_json.get("json")
    if isinstance(inner, dict):
        return inner.get("verdict") or env_json.get("verdict")
    return env_json.get("verdict")


def assertion_named(env_json, needle):
    for a in asserts_of(env_json):
        if needle in (a.get("claim") or ""):
            return a
    return None


# --------------------------------------------------------------------- 夹具

def pe_entry_file_offset(path):
    """PE 入口点在文件里的字节偏移（用来把入口指令替换成会崩的指令）。"""
    d = open(path, "rb").read()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    opt = pe + 24
    ep = struct.unpack_from("<I", d, opt + 16)[0]
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    sht = opt + struct.unpack_from("<H", d, pe + 20)[0]
    for i in range(nsec):
        o = sht + i * 40
        va, vs = struct.unpack_from("<II", d, o + 12)
        raw, rs = struct.unpack_from("<II", d, o + 20)
        if va <= ep < va + max(vs, rs):
            return raw + (ep - va)
    raise RuntimeError("入口点不在任何节里: %s" % path)


def build_fixtures():
    """造 gate 需要的全部夹具。全是**确定性**重建，不依赖历史 tmp 残留。"""
    os.makedirs(FIX, exist_ok=True)
    os.makedirs(STUB, exist_ok=True)
    made = {}

    # (1) 真 .NET 程序集的两种损坏形态 —— de4dot 判据的阳性/阴性对照
    base = open(TEST_RENAME, "rb").read()
    bsjb = base.find(b"BSJB")
    if bsjb < 0:
        raise RuntimeError("Test.Rename.exe 里没有 BSJB，夹具前提不成立")

    #     尾部截断 512 字节：CLR 头在，元数据尾部坏 —— capa 的「真 0 命中」样本
    p_tail = os.path.join(FIX, "clr_truncated_tail.exe")
    open(p_tail, "wb").write(base[:-512])
    made["clr_truncated_tail"] = p_tail

    #     抹掉元数据正文（保留 BSJB 与 CLR_dir）：头还在、内容没了
    #     这是「按 rc 判非 .NET」的反例 —— de4dot 的 rc 与真非 .NET 一模一样
    p_zero = os.path.join(FIX, "clr_metadata_zeroed.exe")
    d = bytearray(base)
    lo, hi = bsjb + 8, min(len(d), bsjb + 8 + 0x2000)
    d[lo:hi] = b"\x00" * (hi - lo)
    open(p_zero, "wb").write(bytes(d))
    made["clr_metadata_zeroed"] = p_zero
    # 真 .NET 原件（G19 的阳性侧：de4dot 在它上面 **成功** rc=0）。
    # 与 clr_metadata_zeroed 是同一个文件的两种状态，所以「同一 .NET 样本
    # 在成功/失败两条路径上证据必须一样多」这个论断有唯一对照物。
    made["dotnet"] = TEST_RENAME if os.path.isfile(TEST_RENAME) else ""

    #     真 .NET 但 SizeOfOptionalHeader 被改小（0xE0 -> 0x40）：
    #     DataDirectory[14] 读不到 —— 旧判据在这里 is_pe=True ⇒ 「非 .NET」。
    #     **缺陷 9 的阳性对照**：它把「读不到」误报成「确认不是」。
    p_smallopt = os.path.join(FIX, "dotnet_smallopt.exe")
    d = bytearray(base)
    pe_off = int.from_bytes(d[0x3C:0x40], "little")
    d[pe_off + 20:pe_off + 22] = (0x40).to_bytes(2, "little")
    open(p_smallopt, "wb").write(bytes(d))
    made["dotnet_smallopt"] = p_smallopt

    #     真 .NET 但 SizeOfImage 被改小（0x8000 -> 0x100）：CLR_dir 仍指向
    #     .text 里真实存在的 COR20，只是「RVA < SizeOfImage」这条不成立了。
    #     **缺陷 13 的阳性对照**：SizeOfImage 是加载器信息，可被篡改/抹小，
    #     文件布局（节表）才是事实。旧代码把 SizeOfImage 当准入条件，于是
    #     元数据完好的真 .NET 被判「已验非 .NET」，而 de4dot 自己 rc=0
    #     且打出 Detected Unknown Obfuscator —— 同一 payload 自相矛盾。
    p_smallimg = os.path.join(FIX, "dotnet_smallimage.exe")
    d = bytearray(base)
    _pe = int.from_bytes(d[0x3C:0x40], "little")
    d[_pe + 24 + 56:_pe + 24 + 60] = (0x100).to_bytes(4, "little")
    open(p_smallimg, "wb").write(bytes(d))
    made["dotnet_smallimage"] = p_smallimg

    #     非 .NET + 末尾粘 4 字节 BSJB（缺陷 10 的伪造对照）。
    #     距文件尾只有 4 字节，结构上不可能成立。
    p_fake = os.path.join(FIX, "notepad_bsjb_appended.exe")
    nb = open(r"C:/Windows/System32/notepad.exe", "rb").read()
    open(p_fake, "wb").write(nb + b"BSJB")
    made["notepad_bsjb_appended"] = p_fake

    # (2) 真非 .NET 阴性对照（PE32 / PE32+，无 CLR 头）
    #
    # 事故后：这里原本是 `made["wannacry"] = ... quarantine .../sample.EXE`。
    # 换成 PE32 系统二进制（见文件头 PE32_NATIVE 的长注释）。两条都要有：
    #   pe32_native  PE32（magic=0x10B），与 WannaCry 同形状 —— G6b 用
    #   notepad      PE32+（magic=0x20B），补一个位宽对照
    made["wannacry"] = PE32_NATIVE      # 键名保留，值不再是恶意样本
    made["notepad"] = r"C:/Windows/notepad.exe"
    need(os.path.isfile(PE32_NATIVE),
         "缺 PE32 非 .NET 阴性对照 %s —— G6b 拿不到阴性对照就不该报 PASS"
         % PE32_NATIVE)

    # (2b) 真 VMProtect 样本：floss 函数发现塌陷的阳性（G14a）
    #      取自 corpus/hard-manifest.json。缺失时不是“跳过”，是让 G14a red ——
    #      一条够不到阳性样本的判据同样没有价值。
    dg = os.path.join(os.path.expanduser("~"), "Desktop",
                      "DGLite6111742_x64", "DiskGenius.exe")
    if not os.path.isfile(dg):
        dg = os.path.join(ROOT, "corpus", "hard", "DiskGenius.exe")
    made["diskgenius"] = dg

    # (3) floss 崩溃码桩：真 PE，入口替换成 `int 29h`（__fastfail → 0xC0000409）
    p_ff = os.path.join(STUB, "stub_int29.exe")
    d = bytearray(open(WHOAMI, "rb").read())
    off = pe_entry_file_offset(WHOAMI)
    d[off:off + 2] = b"\xCD\x29"
    open(p_ff, "wb").write(bytes(d))
    made["stub_int29"] = p_ff

    # (4) .NET 桩：能吐合法 floss JSON，或按需以 0xC0000409 退出 / 第一次崩第二次好
    src = os.path.join(STUB, "stub.cs")
    open(src, "w", encoding="utf-8").write(STUB_CS)
    for name in ("fastfail", "flaky", "always_ok"):
        exe = os.path.join(STUB, "stub_%s.exe" % name)
        if os.path.isfile(exe):
            os.remove(exe)
        subprocess.run([CSC, "/nologo", "/target:exe", "/out:" + exe, src],
                       capture_output=True, timeout=180)
        if not os.path.isfile(exe):
            raise RuntimeError("csc 没能产出 %s（需要 .NET Framework 4 csc.exe）" % exe)
        made["stub_%s" % name] = exe
    made["flaky_marker"] = os.path.join(STUB, "stub_flaky_ran.txt")
    if os.path.isfile(made["flaky_marker"]):
        os.remove(made["flaky_marker"])

    # (5) yara 规则目录：干净目录 / 一坏一好目录
    good_rule = ('rule gate_positive_marker\n{\n'
                 '    strings:\n        $mz = { 4D 5A }\n'
                 '    condition:\n        $mz at 0\n}\n')
    broken_rule = ('rule gate_broken_rule\n{\n'
                   '    strings:\n        $x = /BADD|Bad Error Happened|/\n'
                   '    condition:\n        $x\n}\n')
    for sub in ("yara_clean", "yara_mixed"):
        p = os.path.join(FIX, sub)
        shutil.rmtree(p, ignore_errors=True)
        os.makedirs(p)
        open(os.path.join(p, "good.yar"), "w", encoding="utf-8").write(good_rule)
        if sub == "yara_mixed":
            open(os.path.join(p, "broken.yar"), "w",
                 encoding="utf-8").write(broken_rule)
        made[sub] = p

    # (6) 「睡死」桩：给每个动词制造**真超时**，验超时被报成什么
    #     不加这个桩就无法区分「后端没输出」与「后端被 timeout 收掉」——
    #     两者在 payload 里长得一模一样，正是本 gate 要治的病。
    sleep_src = os.path.join(STUB, "sleepy.cs")
    open(sleep_src, "w", encoding="utf-8").write(SLEEPY_CS)
    p_sleep = os.path.join(STUB, "stub_sleepy.exe")
    if os.path.isfile(p_sleep):
        os.remove(p_sleep)
    subprocess.run([CSC, "/nologo", "/target:exe", "/out:" + p_sleep, sleep_src],
                   capture_output=True, timeout=180)
    if not os.path.isfile(p_sleep):
        raise RuntimeError("csc 没能产出 stub_sleepy.exe")
    made["stub_sleepy"] = p_sleep

    # (7) `version` 的阴性对照桩：能跑、会退出 1、但**没有版本号**。
    #     旧判据 `ver or raw` 会把「只有 stderr 报错」判成「能报出版本」。
    errver_src = os.path.join(STUB, "errver.cs")
    open(errver_src, "w", encoding="utf-8").write(ERRVER_CS)
    p_ev = os.path.join(STUB, "stub_errver.exe")
    if os.path.isfile(p_ev):
        os.remove(p_ev)
    subprocess.run([CSC, "/nologo", "/target:exe", "/out:" + p_ev, errver_src],
                   capture_output=True, timeout=180)
    if not os.path.isfile(p_ev):
        raise RuntimeError("csc 没能产出 stub_errver.exe")
    made["stub_errver"] = p_ev

    # (8) `apk` 的阳性桩：先吐 5 行**看起来完整**的 badging，再挂住。
    #     被 --timeout 杀掉时 stdout 里留下的前缀会被当成完整结论 ——
    #     「permissions=0 条」是这里最危险的产物（危险性被系统性低估）。
    pb_src = os.path.join(STUB, "partial_badging.cs")
    open(pb_src, "w", encoding="utf-8").write(PARTIAL_BADGING_CS)
    p_pb = os.path.join(STUB, "stub_partial_badging.exe")
    if os.path.isfile(p_pb):
        os.remove(p_pb)
    subprocess.run([CSC, "/nologo", "/target:exe", "/out:" + p_pb, pb_src],
                   capture_output=True, timeout=180)
    if not os.path.isfile(p_pb):
        raise RuntimeError("csc 没能产出 stub_partial_badging.exe")
    made["stub_partial_badging"] = p_pb

    # (9) apk 的阴性对照：hard-manifest 里最大的那个 APK
    hard = os.path.join(ROOT, "corpus", "hard-manifest.json")
    if os.path.isfile(hard):
        _m = json.load(open(hard, encoding="utf-8"))
        _apks = []
        for _v in (_m.get("items") or {}).values():
            _p = _v.get("path") if isinstance(_v, dict) else _v
            if _p and str(_p).lower().endswith(".apk") and os.path.isfile(_p):
                _apks.append(_p)
        if _apks:
            made["termux_apk"] = max(_apks, key=os.path.getsize)
    made.setdefault("termux_apk", "")

    # (9b) G21 的三个 APK 夹具 —— **按实测行为挑**，不按文件名或体积。
    #
    #     为什么必须实测：这个 gate 已经踩过一次「阳性对照空转」（G1a 用
    #     `-t discovery` 造 0 命中，而那个 tag 本身是空过滤器，0 来自过滤器
    #     而不是样本）。按体积/扩展名挑同样会空转 —— `termux.apk` 名字是
    #     .apk、体积 233 MB 最大，但 magic 是 `JDB2`，全文件 0 个 `PK\x03\x04`，
    #     它根本不是 APK。按体积挑就会把「不是 zip」当成「最大的真 APK」。
    #
    #     三类判据（都必须由 aapt2 的**实际输出**确认）：
    #       real_apk      —— package 读得出且权限 >= 5 条
    #       zero_perm_apk —— package 读得出且权限恰好 0 条（真阴性结论）
    #       plain_zip     —— 有 PK 头但 aapt2 报 could not identify format
    _apk_cands = []
    for _d in (os.path.join(ROOT, "corpus", "android"),
               r"C:\Users\20484\Documents\AndroidRE\bin",
               r"C:\Users\20484\Downloads"):
        if os.path.isdir(_d):
            for _fn in os.listdir(_d):
                if _fn.lower().endswith(".apk"):
                    _apk_cands.append(os.path.join(_d, _fn))
    if os.path.isfile(hard):
        for _v in (_m.get("items") or {}).values():
            _p = _v.get("path") if isinstance(_v, dict) else _v
            if _p and str(_p).lower().endswith(".apk") and os.path.isfile(_p):
                _apk_cands.append(_p)

    def _apk_probe(_path):
        env_j, _rc = call_direct("apk", [_path], timeout=900)
        _pl = payload_of(env_j)
        if not _pl or _pl.get("_gate_error"):
            return None, None
        _perms = _pl.get("permissions")
        return _pl.get("package"), (None if _perms is None else len(_perms))

    for _p in sorted(set(_apk_cands), key=os.path.getsize):
        _pkg, _n = _apk_probe(_p)
        if _pkg and _n is not None and _n >= 5 and not made.get("real_apk"):
            made["real_apk"] = _p
        elif _pkg and _n == 0 and not made.get("zero_perm_apk"):
            made["zero_perm_apk"] = _p
    made.setdefault("real_apk", "")
    made.setdefault("zero_perm_apk", "")

    # plain_zip：有 PK 头、不是 APK —— 手工造，不依赖外部样本
    pz = os.path.join(FIX, "plain_not_apk.zip")
    with zipfile.ZipFile(pz, "w") as _z:
        _z.writestr("hello.txt", "hi")
    made["plain_zip"] = pz

    # nonzip_apk：**不是 zip** 的「像 APK 的东西」—— 手工造，不依赖 termux.apk。
    #
    # 2026-12-08 修正：G21b 原来用 `termux_apk` 当阳性对照，而那个变量名来自
    # 旧夹具逻辑 `max(size)`，实际解析成 `yxt_android5.70.300..apk` —— 一个
    # **真 APK（45 条权限、aapt2 rc=0）**。于是「结构上不是 APK」这条阳性
    # 对照完全空转：RED 取证时它报 `JDB2: verdict=pass perm=[45 条]`，
    # 名字叫 JDB2，内容是 yxt。这是本次审计第 11 次同形错误（判据引用了
    # 没读过的结构）。
    #
    # 现在自己写一个 `JDB2` 头的非 zip 文件：字节形态与真 termux.apk 一致
    # （首页 `JDB2\x000\x05`），但只有 4 KB，且**确定**不含 `PK`。
    nz = os.path.join(FIX, "nonzip_JDB2.apk")
    with open(nz, "wb") as _f:
        _f.write(b"JDB2\x000\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
        _f.write(b"\x00" * (4096 - 16))
    made["nonzip_apk"] = nz

    # (10) capa 的「真 0 命中」阳性对照：手工构造的最小 PE32+。
    #      G1a 原用 `--tag discovery` 造 0，但那个 tag 是空过滤器（实测
    #      notepad 无 tag 36 条 / -t discovery 恒 0），0 来自过滤器而非样本。
    #      这里用 struct 手拼一个单 `ret`、无导入、无字符串的合法 PE。
    minpe = os.path.join(FIX, "min_pe_ret.exe")
    mk = os.path.join(ROOT, "tmp", "_make_min_pe.py")
    if os.path.isfile(mk):
        subprocess.run([PY, mk, minpe], capture_output=True, timeout=120,
                       cwd=ROOT)
    made["min_pe"] = minpe if os.path.isfile(minpe) else ""

    return made


ERRVER_CS = r'''
using System;

class ErrVer {
    static int Main(string[] args) {
        // 模拟「工具能跑，但报的是错，没有版本号」:
        // 旧判据 `ver or raw` 会把它判成「能报出版本」。
        Console.Error.WriteLine("ERROR: failed to load library 'libcapstone.dll'");
        Console.Error.WriteLine("capa: cannot initialize the engine");
        return 1;
    }
}
'''


PARTIAL_BADGING_CS = r'''
using System;
using System.Threading;

class PartialBadging {
    static int Main(string[] args) {
        // 先吐一段合法 badging（模拟 aapt2 打到一半），再挂住 ——
        // 被 --timeout 杀掉时，stdout 里留下一份**看起来完整**的 badging。
        Console.Out.Write("package: name='com.fake.partial' versionCode='7' versionName='1.2.3'\n");
        Console.Out.Write("sdkVersion:'21' targetSdkVersion:'33'\n");
        Console.Out.Write("application-label:'Partial'\n");
        Console.Out.Write("launchable-activity: name='com.fake.Main'\n");
        Console.Out.Write("native-code: 'arm64-v8a'\n");
        Console.Out.Flush();
        int secs = 60;
        try {
            string s = Environment.GetEnvironmentVariable("STUB_SLEEP_SECS");
            if (!string.IsNullOrEmpty(s)) secs = int.Parse(s);
        } catch {}
        Thread.Sleep(secs * 1000);
        // 真正完整的 badging 还有权限等 200 行 —— 永远不会到这里
        return 0;
    }
}
'''


SLEEPY_CS = r'''
using System;
using System.Threading;

class Sleepy {
    static int Main(string[] args) {
        int secs = 30;
        try {
            string s = Environment.GetEnvironmentVariable("STUB_SLEEP_SECS");
            if (!string.IsNullOrEmpty(s)) secs = int.Parse(s);
        } catch {}
        Thread.Sleep(secs * 1000);
        return 0;
    }
}
'''


STUB_CS = r'''
using System;
using System.IO;

class Stub {
    const string OK_JSON =
        "{\"metadata\":{\"version\":\"gate-stub-1.0\",\"language\":\"unknown\",\"min_length\":6}," +
        "\"analysis\":{\"enable_static_strings\":true,\"functions\":{\"discovered\":1}}," +
        "\"strings\":{\"static_strings\":[{\"string\":\"gate_stub_alpha\"}]," +
        "\"stack_strings\":[],\"decoded_strings\":[],\"tight_strings\":[]}}";

    static int Main(string[] args) {
        string me = Path.GetFileNameWithoutExtension(
            System.Reflection.Assembly.GetExecutingAssembly().Location).ToLowerInvariant();
        if (me.Contains("flaky")) {
            string dir = Path.GetDirectoryName(
                System.Reflection.Assembly.GetExecutingAssembly().Location);
            string cnt = Path.Combine(dir, "stub_flaky_ran.txt");
            if (!File.Exists(cnt)) {
                File.WriteAllText(cnt, "1");
                Console.Error.Write("gate-stub: first run crashes 0xC0000409\n");
                Console.Out.Flush();
                Environment.Exit(unchecked((int)0xC0000409));
            }
        }
        if (me.Contains("fastfail")) {
            Console.Error.Write("gate-stub: deliberate exit 0xC0000409\n");
            Console.Out.Flush();
            Environment.Exit(unchecked((int)0xC0000409));
        }
        Console.Out.Write(OK_JSON);
        return 0;
    }
}
'''


# --------------------------------------------------------------------- 检查

CHECKS = []


class GateError(Exception):
    """**判据自身**写错（读错字段、拿错结构、配置缺失）。

    lead 2026-12-08 提的对：`'tuple' object has no attribute 'get'` 这种崩溃
    与「被测对象不满足断言」在输出上都是 FAIL，于是 `PASS 0 FAIL 3` 里的 3
    既可能是「代码坏了」也可能是「gate 写错了」—— 这正是本 gate 要治的病
    在 gate 自己身上的复发。抛 GateError → 记 SKIP，不计入 FAIL。
    被测对象的问题必须走 return False，不许借 GateError 逃避。
    """


def need(cond, msg):
    """判据前提检查：不成立就抛 GateError（SKIP），不是 return False。"""
    if not cond:
        raise GateError(msg)


def call_via_argv(argv_list, env=None, timeout=300):
    """按**真命令行 argv** 调 triage-batch.py，返回 (envelope_dict, cli_rc)。

    与 `call()` 的区别：`call()` 走 `cli_backends.py call <verb> <json>`，
    参数只能经 schema 表达 —— 而 `version` 的工具名是**位置参数**，
    schema 里根本没有 `tool` 字段（实测 properties 只有
    deep/detect/entropy/envelope/limit/min_len/only/out/raw/retries/rules/
    strings/tag/timeout/types），所以走那条路**无法指定工具名**，
    只能落到默认值 capa。要验「version 读的是不是你请求的工具」，
    必须绕过 schema 直接给 argv。

    这不是偷懒 —— 它是这个缺陷能长期存在的原因之一：MCP 侧根本
    没有「问某个具体工具版本」的能力。
    """
    cmd = [PY, os.path.join(ROOT, "ops", "triage-batch.py")] + list(argv_list)
    cmd += ["--envelope"]
    e = dict(os.environ)
    e.update(env or {})
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=timeout,
                           env=e)
    except subprocess.TimeoutExpired:
        return {"_gate_error": "gate 侧超时 %ss" % timeout}, -1
    raw = p.stdout.decode("utf-8", "replace").strip()
    try:
        env_json = json.loads(raw)
    except ValueError:
        return {"_gate_error": "CLI 输出不是 JSON: %r / stderr=%r"
                % (raw[:200], p.stderr.decode("utf-8", "replace")[:200])}, p.returncode
    return env_json, p.returncode


def check(cid, desc):
    def deco(fn):
        CHECKS.append((cid, desc, fn))
        return fn
    return deco


def call_direct(verb, args, env=None, timeout=300):
    """直接调 triage-batch.py，绕开 cli_backends。

    为什么需要它：`ops/cli_backends.py` 自己有一层 `--timeout` 透传，
    而 `die` / `goresym` / `de4dot` 的 `run_backend` 超时行为要在**驱动这一层**
    观察才准。另外 cli_backends 的 `call` 对 `timeout` 参数会做 schema 校验，
    拿它造「1 秒超时」会先被外层拦掉。
    """
    cmd = [PY, os.path.join(ROOT, "ops", "triage-batch.py"), verb] + list(args)
    cmd += ["--envelope"]
    e = dict(os.environ)
    e.update(env or {})
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=timeout,
                           env=e)
    except subprocess.TimeoutExpired:
        return {"_gate_error": "gate 侧超时 %ss" % timeout}, -1
    raw = p.stdout.decode("utf-8", "replace").strip()
    try:
        return json.loads(raw), p.returncode
    except ValueError:
        return ({"_gate_error": "triage-batch 输出不是 JSON: %r"
                 % raw[:200]}, p.returncode)


# ── G9：真超时的报告形态（变体分析的主结果）────────────────────────────────

TIMEOUT_VARIANTS = ("die", "goresym", "yara", "de4dot", "capa", "floss")


@check("G9a", "capa 在真超时上自报超时（remedy 对照：证明这套判据能区分超时）")
def g9a(F):
    """**阳性对照**。没有它，「别的动词没报超时」可能只是超时没造出来。

    判据输入量：`timing.timed_out`（信封级）+ `payload.timed_out` +
    `payload.failure_kind` + `payload.error` 的措辞。
    """
    env, rc = call_direct("capa", [F["clr_truncated_tail"], "--timeout", "1",
                                   "--retries", "1"],
                          env={"CAPA": F["stub_sleepy"]})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = env.get("payload") or {}
    t = env.get("timing") or {}
    basis = ("verdict=%s timed_out(env)=%s timed_out(payload)=%s failure_kind=%s"
             % (env.get("verdict"), t.get("timed_out"), p.get("timed_out"),
                p.get("failure_kind")))
    ok = (t.get("timed_out") is True
          and p.get("timed_out") is True
          and p.get("failure_kind") == "timeout"
          and "超时" in (p.get("error") or ""))
    return ok, basis


@check("G9b", "die/goresym/yara/floss 在真超时时不得报成「没有产出可解析的 JSON」")
def g9b(F):
    """**变体分析的主结果**（缺陷本体）。

    `capa` 在 366-372 行有一条专门的注释记着这个病：「超时必须自带结论。
    旧代码只记 unknown 不设 error，随后被 payload['error']=... or '没有产出可
    解析的 JSON' 覆盖成『capa 跑了但输出不是 JSON』——可它根本没跑完。」
    那条修只修了 capa。其余四个动词有同一个形状，没修。

    实测（2026-12-08，`tmp/gate_stubs/stub_sleepy.exe` + `--timeout 1`）：

        verb     wall    timing.timed_out   verdict   payload.error
        die      1.13s   True               fail      "diec 没有产出可解析的 JSON"
        goresym  1.14s   False (!)          fail      "GoReSym 没有产出可解析的 JSON"
        yara     5.25s   True               fail      ""
        de4dot   1.16s   False (!)          partial   ""
        capa     1.12s   True               partial   "capa 超时（1s）—— …"
        floss    1.11s   True               partial   "floss 没有产出可解析的 JSON"

    「没跑完」与「跑完了但输出格式不对」是两件修法完全不同的事，撞进同一个
    error 字段就是本工作区定义的「失败形态看起来正常」。

    注意 `goresym` / `de4dot` 的 `timing.timed_out` 连 True 都是 False ——
    它们压根没调 `ev.note_run()`（`note_run` 才是 `_timed_out` 的唯一来源），
    所以信封里连「超时过」这个事实都不存在。

    判据输入量：**信封里是否有一处把「超时」与「格式错误」分开**。
    合格形态（任一即可）：`payload.timed_out is True`，或 `payload.failure_kind
    == "timeout"`，或 `payload.error` 里出现「超时 / timeout / 未跑完」。
    """
    rows, bad = [], []
    for verb, env_name in (("die", "DIEC"), ("goresym", "GORESYM"),
                           ("yara", "YR"), ("floss", "FLOSS")):
        env, rc = call_direct(verb, [F["clr_truncated_tail"], "--timeout", "1"],
                              env={env_name: F["stub_sleepy"]})
        if env.get("_gate_error"):
            rows.append("%s=GATE_ERR" % verb)
            bad.append(verb)
            continue
        p = env.get("payload") or {}
        t = env.get("timing") or {}
        err = p.get("error") or ""
        separated = (p.get("timed_out") is True
                     or p.get("failure_kind") == "timeout"
                     or any(k in err for k in ("超时", "timeout", "未跑完")))
        rows.append("%s[env.tmo=%s verdict=%s err=%r sep=%s]"
                    % (verb, t.get("timed_out"), env.get("verdict"), err[:34],
                       separated))
        if not separated:
            bad.append(verb)
    basis = "各动词真超时的报告: %s | 未区分超时的: %s" % (
        " ".join(rows), bad or "无")
    return not bad, basis


@check("G9c", "goresym/de4dot 超时时 timing.timed_out 不得为 False（note_run 缺失）")
def g9c(F):
    """比 G9b 更根本：`timing.timed_out` 的来源是 `ev.note_run()`。

    `note_run` 里 `if getattr(run,'timed_out',False): self._timed_out = True`，
    而 `cmd_goresym` / `cmd_de4dot` 全文**没有调用过 note_run**。
    于是信封的 `timing.timed_out` 恒为 False —— 不只是措辞问题，
    「这次操作超时过」这个事实在信封里根本不存在。

    判据输入量：`timing.timed_out` 在真超时下是否为 True。
    """
    rows, bad = [], []
    for verb, env_name in (("goresym", "GORESYM"), ("de4dot", "DE4DOT")):
        env, rc = call_direct(verb, [F["clr_truncated_tail"], "--timeout", "1"],
                              env={env_name: F["stub_sleepy"]})
        if env.get("_gate_error"):
            rows.append("%s=GATE_ERR" % verb)
            bad.append(verb)
            continue
        t = env.get("timing") or {}
        lim = " ".join(env.get("limitations") or [])
        has_note = "timed_out=True" in lim
        rows.append("%s[timing.timed_out=%s limitations_有超时记录=%s]"
                    % (verb, t.get("timed_out"), has_note))
        if t.get("timed_out") is not True:
            bad.append(verb)
    return (not bad), "真超时下: %s | 缺 note_run 的: %s" % (" ".join(rows),
                                                            bad or "无")


# ── G10：raw 动词把「成功」报成 fail ──────────────────────────────────────

@check("G10a", "raw 在工具成功且有 stdout 时必须是 pass，不是 fail（阳性）")
def g10a(F):
    """`cmd_raw` 里 `ev.record("%s 产出了 stdout", len(stdout), ">0")` 没传 mode
    也没传 verdict，`record()` 于是把 mode 推成 `"equal"`，比较变成
    `1234 == ">0"` —— **恒 False** → 恒 fail。

    后果：`raw` 这个动词只要底层工具跑成功并输出东西，信封就是 fail/exit 1。
    下游按 exit code 门控时会把所有成功的透传调用丢掉。
    这是「成功形态看起来像失败」，与本工作区主攻的「失败形态看起来正常」互为镜像，
    但对门控的破坏是一样的。

    判据输入量：`verdict` + `exit`，以及那条断言的 `mode`。
    """
    env, rc = call("raw", {"extra": ["capa", "--version"]})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    a = assertion_named(env, "产出了 stdout")
    basis = ("verdict=%s exit=%s stdout=%dB 断言(mode=%r observed=%r expect=%r verdict=%r)"
             % (verdict_of(env), env.get("exit"),
                len(p.get("stdout") or ""),
                (a or {}).get("mode"), (a or {}).get("observed"),
                (a or {}).get("expect"), (a or {}).get("verdict")))
    ok = (verdict_of(env) == "pass" and env.get("exit") == 0
          and (p.get("exit_code") == 0))
    return ok, basis


@check("G10b", "raw 在底层工具无输出时仍须是 unknown（阴性对照，防一刀切改 pass）")
def g10b(F):
    """如果为了修 G10a 把判据整个删掉／恒 pass，这条会失败。

    `raw -- __no_such_tool__` 找不到工具 → 走 early return，无断言 →
    `verdict()` 的空断言集分支 → partial。这本身是合理的。
    这里验的是「有工具但真的没输出」那条分支仍是 unknown/partial。
    """
    env, rc = call("raw", {"extra": ["capa", "--definitely-not-a-flag"]})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    v = verdict_of(env)
    a = assertion_named(env, "产出了 stdout")
    basis = ("verdict=%s 断言verdict=%r（期望 partial/unknown，不能是 pass）"
             % (v, (a or {}).get("verdict")))
    return v in ("partial", "unknown"), basis


# ── G11：超时被伪装成「工具自己的退出码」────────────────────────────────────

@check("G11a", "de4dot 真超时时 rc 不得被写成 0xFFFFFFFF 并诊断成「需先脱壳」")
def g11a(F):
    """**最危险的一条**：超时生成一个看起来证据充分的错误诊断。

    `run_backend` 在超时时返回 `exit_code=-1`。`cmd_de4dot` 全程把它当真实退出
    码，格式化进 reason：

        "CLR 头存在（CLR_dir=[8200,72], BSJB@640）但 de4dot 失败 rc=0xFFFFFFFF：
         需先脱壳或修复元数据"

    实测（2026-12-08，`DE4DOT=stub_sleepy.exe` + `--timeout 1`，真 .NET 样本
    `Test.Rename.exe`）：
        verdict=partial  applicable=True  timing.timed_out=**False**
        reason="…rc=0xFFFFFFFF：需先脱壳或修复元数据"

    三处同时失真：
      1. `-1` 被渲染成 `0xFFFFFFFF`，读者会以为 de4dot 真的返回了那个值；
      2. 超时被**诊断**成「加壳或元数据损坏」——一个可执行的错误行动方案；
      3. `timing.timed_out=False`（缺 note_run），信封里连超时都没有。

    判据输入量：`reason`/`error` 里是否出现 `0xFFFFFFFF`，以及信封有没有承认
    超时（`timing.timed_out` 或 `limitations` 含 timed_out=True）。
    """
    rows, bad = [], []
    for binary, label in ((TEST_RENAME, "真.NET"), (F["wannacry"], "非.NET")):
        env, rc = call_direct("de4dot", [binary, "--detect", "--timeout", "1"],
                              env={"DE4DOT": F["stub_sleepy"]})
        if env.get("_gate_error"):
            rows.append("%s=GATE_ERR" % label)
            bad.append(label)
            continue
        p = env.get("payload") or {}
        t = env.get("timing") or {}
        reason = (p.get("reason") or "") + (p.get("error") or "")
        lim = " ".join(env.get("limitations") or [])
        fake_rc = "0xFFFFFFFF" in reason
        admits = (t.get("timed_out") is True) or ("timed_out=True" in lim)
        rows.append("%s[verdict=%s applicable=%s 假rc=%s 承认超时=%s reason=%r]"
                    % (label, env.get("verdict"), p.get("applicable"),
                       fake_rc, admits, reason[:46]))
        if fake_rc or not admits:
            bad.append(label)
    return (not bad), "真超时下: %s | 失真: %s" % (" ".join(rows), bad or "无")


# ── G12：文档承诺的退出码 5 不可达 ────────────────────────────────────────

@check("G12", "「找不到工具」必须是文档承诺的退出码 5，且信封判 not_applicable/unknown")
def g12(F):
    """`ops/triage-batch.py:45` 白纸黑字写着

        退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 工具失败或产物不成立 / 5 找不到工具

    但 `main()` 尾部只有两条出口（`:1390-1394`）：
        if args.envelope: return ev.emit(...)      # 0/1/2/3
        if payload.get("fatal") or payload.get("error"): return 4
        return 0
    —— **5 在这份文件里根本不存在**（grep `EXIT_TOOL`/`= 5` 无命中）。
    「找不到工具」与「工具跑了但产物不成立」因此撞进同一个退出码 4，
    下游无法把「我环境没装」与「这个样本分析失败」分开 —— 正是 AGENTS.md
    §0.4 第 5 条禁止的混用。

    判据输入量：真 rc（非 envelope）与信封 verdict。
    """
    e = dict(os.environ)
    cmd = [PY, os.path.join(ROOT, "ops", "triage-batch.py"), "raw", "--",
           "__gate_no_such_tool__", "x"]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=120, env=e)
    real_rc = p.returncode
    kinds = {}
    for f in ("EXIT_USAGE", "EXIT_MISSING", "EXIT_TOOL", "EXIT_NO_TOOL"):
        kinds[f] = f in open(os.path.join(ROOT, "ops", "triage-batch.py"),
                             encoding="utf-8").read()
    basis = ("找不到工具的真 rc=%d（文档承诺 5）| 源码里出现过的常量: %s"
             % (real_rc, [k for k, v in kinds.items() if v] or "无 EXIT_TOOL 类常量"))
    return real_rc == 5, basis


# ── G1：capa 的 rules_loaded 是「加载」而非「命中」 ────────────────────────

@check("G1a", "capa 真 0 命中（合法 PE，-t discovery）不得被判成「规则没加载」")
def g1a(F):
    """**这是回归的主体**：旧代码此处 verdict=unknown/partial。

    判据的输入量是两处：
      * `payload.rules_loaded`  ← meta.analysis.rules（capa 自己报的规则目录）
      * `payload.rule_count`    ← len(json.rules)（命中数）
    只有前者非空、后者为 0 时，才证明「规则加载了但样本真没能力」。
    """
    env, rc = call("capa", {"binary": F["clr_truncated_tail"], "tag": "discovery",
                            "retries": 1, "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    loaded = p.get("rules_loaded") or []
    basis = ("verdict=%s rule_count=%s rules_loaded=%s(=%d) rc=%s"
             % (verdict_of(env), p.get("rule_count"), (loaded or [None])[0],
                len(loaded), p.get("exit_code")))
    ok = (verdict_of(env) == "pass"
          and bool(loaded)
          and p.get("rule_count") == 0)
    if not ok:
        a = assertion_named(env, "规则集")
        basis += " | 相关断言=%r" % (a,)
    return ok, basis


@check("G1b", "capa 规则目录没加载时必须是 unknown(partial/exit 2)，不是 fail(exit 1)")
def g1b(F):
    """把 `--rules` 指到一个只有 .yar 的目录：capa 报 `invalid rule set`。

    两个目的：
      1. 阴性对照 —— 没有这条，「rules_loaded 非空」可能是永远成立的空话。
      2. **判 fail 与判 unknown 的边界** —— AGENTS.md §0.4 第 5 条：`assert_unknown`
         （前提没建立）不能与「产物在但内容不对」混用。规则目录坏了是**我方前提**
         没建立，关于样本我们一无所知；把它报成 fail/exit 1 会让下游按退出码门控时
         把「我规则配错了」当成「这个样本分析失败」，方向完全错误。

    判据输入量：信封 `verdict` + `exit`（下游门控真正消费的两个字段）+
    `payload.failure_kind` + 有没有哪个标了 fail 的断言在压 unknown。

    ## 归属（改判前先看这一条）

    这条缺陷**不是**本次工作树改动引入的：`ops/triage-batch.py:375-376` 的
    `ev.record("capa 输出是合法 JSON 文档", ..., verdict="fail")` 与
    `git show HEAD:ops/triage-batch.py` 的 333-334 行逐字相同，`failure_kind`
    与 `assert_unknown("capa 规则集可用")` 也是 HEAD 就有的（old 338/340）。
    但本工作树改动**没能把它修好**：`Evidence.verdict()` 里
    `if "fail" in vs or "error" in vs: return "fail"` 的优先级高于 unknown，
    所以那条 fail 记录永远压住后面那条 assert_unknown。
    也就是说：注释写着「规则集坏了 → 前置条件没建立」，实际输出仍是 fail/exit 1。
    """
    env, rc = call("capa", {"binary": F["clr_truncated_tail"],
                            "rules": F["yara_clean"],
                            "retries": 1, "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    bad = [(a.get("claim") or "")[:34] for a in asserts_of(env)
           if a.get("verdict") == "fail"]
    basis = ("verdict=%s exit=%s failure_kind=%s 标 fail 的断言=%r"
             % (verdict_of(env), env.get("exit") or (env.get("json") or {}).get("exit"),
                p.get("failure_kind"), bad))
    ok = (verdict_of(env) == "partial"
          and (env.get("exit") if env.get("exit") is not None
               else (env.get("json") or {}).get("exit")) == 2
          and p.get("failure_kind") == "rule_set"
          and not bad)
    return ok, basis


# ── G2：capa 的 result_truncated 两头都要有 ────────────────────────────────

@check("G2a", "capa 在真加壳样本上把「结果被截断」抬进 payload（阳性）")
def g2a(F):
    """TELock 样本 7.4 s、命中 `(internal) packer file limitation`。

    旧代码：verdict=pass + 3 条能力，读起来像「完整分析完了，只有 3 个能力」。
    """
    env, rc = call("capa", {"binary": TELOCK, "retries": 1, "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    caps = p.get("capabilities") or []
    basis = ("verdict=%s truncated=%s basis=%r caps=%s"
             % (verdict_of(env), p.get("result_truncated"),
                (p.get("truncation_basis") or "")[:50], caps[:4]))
    ok = (p.get("result_truncated") is True
          and any("packer file limitation" in c for c in caps)
          and bool(p.get("truncation_basis")))
    return ok, basis


@check("G2b", "capa 在干净小 PE 上 result_truncated=false（阴性对照，防永远 true）")
def g2b(F):
    """同一个字段必须能在「没被截断」时给出 false，否则它只是噪声。"""
    env, rc = call("capa", {"binary": F["clr_truncated_tail"],
                            "retries": 1, "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    basis = ("verdict=%s truncated=%s caps=%s"
             % (verdict_of(env), p.get("result_truncated"),
                (p.get("capabilities") or [])[:4]))
    ok = p.get("result_truncated") is False and not p.get("truncation_basis")
    return ok, basis


# ── G3：floss 的 CRASH 集合必须覆盖 0xC0000409 ─────────────────────────────

@check("G3", "floss 以 0xC0000409 退出时判「崩溃」而不是「输出不是 JSON」")
def g3(F):
    """把 floss 可执行体换成一个必然 0xC0000409 的真 PE。

    旧代码只写死 `(0xC0000005,)`，而 `run_with_retry` 按 `_CRASH_CODES`
    （访问越界 / 栈溢出 / 栈耗尽）重试。于是 0xC0000409 会被重试 3 次（都对），
    重试耗尽后 CRASH=False → 走 json_blob → data=None →
    `error="floss 没有产出可解析的 JSON"` + `verdict=fail`。

    判据输入量：`payload.crashed` / `payload.crash_code` / `payload.error` 的措辞。
    """
    env, rc = call("floss", {"binary": F["stub_always_ok"], "retries": 3,
                             "timeout": 120},
                   env={"FLOSS": F["stub_fastfail"]})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    err = p.get("error") or ""
    basis = ("verdict=%s crashed=%s crash_code=%s attempts=%s error=%r"
             % (verdict_of(env), p.get("crashed"), p.get("crash_code"),
                p.get("attempts"), err[:100]))
    ok = (p.get("crashed") is True
          and p.get("crash_code") == "0xC0000409"
          and "可解析的 JSON" not in err
          and "崩溃" in err
          and verdict_of(env) in ("partial", "unknown"))
    return ok, basis


@check("G3b", "floss 真能跑出正常 JSON 时不得误判崩溃（阴性对照）")
def g3b(F):
    """同一个 stub，不带崩溃行为 —— 证明 G3 的 crashed=True 不是环境噪声。"""
    env, rc = call("floss", {"binary": F["stub_always_ok"], "retries": 1,
                             "timeout": 120},
                   env={"FLOSS": F["stub_always_ok"]})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    basis = ("verdict=%s crashed=%s total=%s counts=%s"
             % (verdict_of(env), p.get("crashed"), p.get("total"), p.get("counts")))
    ok = (not p.get("crashed")
          and verdict_of(env) == "pass"
          and (p.get("total") or 0) >= 1)
    return ok, basis


# ── G4：重试捡回来的结论必须留痕 ──────────────────────────────────────────

@check("G4", "floss 重试成功后 retries_used / attempt_exit_codes 与 note 三者一致")
def g4(F):
    """桩的行为是「第一次 0xC0000409，第二次吐合法 JSON」。

    消费方必须能回答：这条结论是第一次就干净跑出来的，还是靠重试捡回来的。
    旧代码只有一句 note，payload 里没有 `retries_used` 这个字段。

    判据输入量：`len(attempt_exit_codes) == retries_used + 1` 且首个码是崩溃码。
    """
    if os.path.isfile(F["flaky_marker"]):
        os.remove(F["flaky_marker"])
    env, rc = call("floss", {"binary": F["stub_always_ok"], "retries": 3,
                             "timeout": 120},
                   env={"FLOSS": F["stub_flaky"]})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    ru = p.get("retries_used")
    codes = p.get("attempt_exit_codes") or []
    basis = ("verdict=%s retries_used=%s attempt_exit_codes=%s total=%s"
             % (verdict_of(env), ru, codes, p.get("total")))
    ok = (ru == 1
          and len(codes) == ru + 1
          and codes[0] == "0xC0000409"
          and codes[-1] == "0x00000000"
          and not p.get("crashed")
          and (p.get("total") or 0) >= 1)
    return ok, basis


@check("G4b", "重试**耗尽**时也要有 retries_used/attempt_exit_codes（不能只在成功路径上是这个形状）")
def g4b(F):
    """G4 只覆盖了「重试后成功」，而 `cmd_floss` 的 `if CRASH: return payload`
    **在设置 retries_used 之前就 return 了** —— 于是最需要这两个字段的那条路径
    （3 次全崩、结论是 unknown）反而没有它们，只有 `attempts`（裸整数，不是
    文档化的 `0x%08X` 形态）。

    消费方在读「这条结论靠重试换来的吗」时，恰恰最该问的就是全崩那次。
    字段在最关键的路径上缺失，是「补了字段但补在错的分支」的典型形态：
    两个路径的 payload 形状不一致，而只有一条有测试覆盖时看不出来。

    判据输入量：全崩路径上 `len(attempt_exit_codes) == retries_used + 1 == len(attempts)`，
    且 attempt_exit_codes 全是崩溃码。

    ## 归属

    **本次工作树改动引入的形状不一致**：HEAD 版本两处都没有这些字段（只有一个
    裸 `attempts` 整数列表），本次改动在 `ops/triage-batch.py:491-494` 加了
    `retries_used` / `attempt_exit_codes`，但加在 `if CRASH: return payload`
    （471-482）**之后** —— 于是新字段只在「重试成功」路径上出现，
    而「重试耗尽」这条最需要它们的路径仍然没有。
    这是补丁补在错分支上的形态：`if len(attempts) > 1` 这个条件本身在两条路径上
    都成立，但早退把它切断了。
    """
    env, rc = call("floss", {"binary": F["stub_always_ok"], "retries": 3,
                             "timeout": 120},
                   env={"FLOSS": F["stub_fastfail"]})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    ru = p.get("retries_used")
    codes = p.get("attempt_exit_codes") or []
    attempts = p.get("attempts") or []
    basis = ("verdict=%s retries_used=%r attempt_exit_codes=%r attempts=%r"
             % (verdict_of(env), ru, codes, attempts))
    ok = (p.get("crashed") is True
          and ru == 2
          and len(codes) == ru + 1
          and len(attempts) == ru + 1
          and all(c == "0xC0000409" for c in codes))
    return ok, basis


# ── G5：yara 的命中不得因一个坏规则文件被整目录清零 ────────────────────────

@check("G5a", "yr scan 整目录扫「一坏一好」确实 0 命中（缺陷本体，阳性对照）")
def g5a(F):
    """先证明缺陷真实存在，否则 G5b 可能只是「本来就该有命中」。

    直接调 yr.EXE：目录里 good.yar 必命中 PE（`4D 5A`），broken.yar 编不过。
    """
    exe = TOOLS + "/yara-x/yr.EXE"
    r = subprocess.run([exe, "scan", F["yara_mixed"], F["clr_truncated_tail"]],
                       capture_output=True, timeout=180)
    hits = [x for x in r.stdout.decode("utf-8", "replace").splitlines() if x.strip()]
    err = r.stderr.decode("utf-8", "replace")
    basis = ("yr scan rc=%s stdout_hits=%d stderr_error=%s"
             % (r.returncode, len(hits), bool(err.strip())))
    # 缺陷形态：rc!=0 且命中 0，尽管目录里有必然命中的规则
    return (r.returncode != 0 and len(hits) == 0 and err.strip()), basis


@check("G5b", "cli-triage yara 在「一坏一好」目录上把命中找回（修复）")
def g5b(F):
    """判据输入量：`hit_count`、`recovered_from_failed_dirs`、`isolated_bad_rules`。

    `isolated_bad_rules` 必须**只含** broken.yar —— 隔离清单本身也要能对账，
    否则「隔离了 406 个」这种说法会让人以为规则库有一半是坏的。
    """
    env, rc = call("yara", {"binary": F["clr_truncated_tail"],
                            "rules": F["yara_mixed"], "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    hits = p.get("hits") or []
    bad = p.get("isolated_bad_rules") or []
    rec = p.get("recovered_from_failed_dirs") or []
    basis = ("verdict=%s hit_count=%s hits=%s recovered=%d bad_rules=%s"
             % (verdict_of(env), p.get("hit_count"),
                [h.split()[0] for h in hits], len(rec), bad))
    ok = (p.get("hit_count") == 1
          and any("gate_positive_marker" in h for h in hits)
          and bool(rec)
          and bad == ["broken.yar"])
    return ok, basis


@check("G5c", "规则目录全好时不得触发隔离逻辑（阴性对照）")
def g5c(F):
    """没有坏规则时 `isolated_bad_rules` 必须不存在 —— 证明恢复路径不是常开。"""
    env, rc = call("yara", {"binary": F["clr_truncated_tail"],
                            "rules": F["yara_clean"], "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    basis = ("verdict=%s hit_count=%s bad_rules=%r recovered=%r"
             % (verdict_of(env), p.get("hit_count"),
                p.get("isolated_bad_rules"), p.get("recovered_from_failed_dirs")))
    ok = (p.get("hit_count") == 1
          and not p.get("isolated_bad_rules")
          and not p.get("recovered_from_failed_dirs")
          and verdict_of(env) == "pass")
    return ok, basis


# ── G6：de4dot 的「非 .NET」必须由 CLR 头证明，而不是 rc ───────────────────

@check("G6a", "de4dot 失败但 CLR 头在 → 判「.NET 但分析失败」，不是「非 .NET」")
def g6a(F):
    """`clr_metadata_zeroed.exe`：BSJB 与 CLR_dir 都在，元数据正文被抹零。

    de4dot 对它的 rc 与三个真非 .NET 样本**完全相同**（0xE0434352），
    所以「按 rc 判非 .NET」在这份文件上方向就是错的。

    判据输入量：`payload.clr_header.dotnet` / `payload.dotnet_confirmed` /
    `payload.applicable` + 断言名（unknown vs not-applicable）。
    """
    env, rc = call("de4dot", {"binary": F["clr_metadata_zeroed"],
                              "detect": True, "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    clr = p.get("clr_header") or {}
    basis = ("verdict=%s applicable=%s dotnet_confirmed=%s clr=%r rc=0x%08X"
             % (verdict_of(env), p.get("applicable"), p.get("dotnet_confirmed"),
                clr.get("why"), p.get("exit_code") or 0))
    ok = (clr.get("dotnet") is True
          and p.get("applicable") is True
          and p.get("dotnet_confirmed") is True
          and verdict_of(env) == "partial")
    return ok, basis


@check("G6b", "de4dot 在真非 .NET 上判 not-applicable 且带 CLR 证据（阴性对照）")
def g6b(F):
    """WannaCry：PE32、无 BSJB、CLR_dir=[0,0]。这次 not-applicable 是**正确**结论。"""
    env, rc = call("de4dot", {"binary": F["wannacry"], "detect": True,
                              "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    clr = p.get("clr_header") or {}
    basis = ("verdict=%s applicable=%s dotnet_confirmed=%s clr=%r"
             % (verdict_of(env), p.get("applicable"), p.get("dotnet_confirmed"),
                clr.get("why")))
    ok = (clr.get("dotnet") is False
          and clr.get("bsjb") == -1
          and clr.get("clr_dir") == [0, 0]
          and p.get("applicable") is False
          and p.get("dotnet_confirmed") is False
          and verdict_of(env) == "pass")
    return ok, basis


# ── G7：goresym 的元数据字段不得恒空 ──────────────────────────────────────

@check("G7a", "goresym 从 GoReSym 2.x 的顶层键读出 go_version/arch/pclntab")
def g7a(F):
    """GoReSym 2.x 的顶层键是 Arch/BuildId/BuildInfo/OS/TabMeta/…，没有 `Metadata`。

    旧代码读 `data.get("Metadata")` 恒得 {} → go_version/arch/os/pclntab 全空，
    而 func_count=750（pclntab 恢复出来的真函数）—— payload 自相矛盾。

    判据输入量：`go_version` / `arch` / `pclntab_va` / `func_count` 同时非空。
    """
    gs = TOOLS + "/goresym/GoReSym.EXE"
    env, rc = call("goresym", {"binary": gs, "detect": True, "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    basis = ("verdict=%s go_version=%r arch=%r os=%r pclntab_va=%s func_count=%s"
             % (verdict_of(env), p.get("go_version"), p.get("arch"),
                p.get("os"), p.get("pclntab_va"), p.get("func_count")))
    ok = (bool(p.get("go_version"))
          and bool(p.get("arch"))
          and bool(p.get("pclntab_va"))
          and (p.get("func_count") or 0) > 0
          and verdict_of(env) == "pass")
    return ok, basis


@check("G7b", "goresym 在非 Go 样本上判 not-applicable（阴性对照）")
def g7b(F):
    """notepad.exe 没有 pclntab → `{"error": "...no valid pclntab found"}`。

    这是「不适用」，不是工具故障；旧代码曾把它判成 partial。
    """
    env, rc = call("goresym", {"binary": F["notepad"], "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    basis = ("verdict=%s applicable=%s reason=%r"
             % (verdict_of(env), p.get("applicable"),
                (p.get("reason") or "")[:70]))
    ok = (p.get("applicable") is False
          and verdict_of(env) == "pass"
          and "pclntab" in (p.get("reason") or "").lower())
    return ok, basis


# ── G8：脚本自身的元检查（防止 gate 变成「永远 PASS」） ────────────────────

@check("G8", "G6 的前提前提：损坏的 .NET 与真非 .NET 的 de4dot 退出码确实相同")
def g8(F):
    """这条不是同义反复，它验的是 G6a 的**论证前提**。

    G6a 断言「按 rc 判非 .NET 是错的」，那个论断只有在
    「clr_metadata_zeroed.exe（真 .NET，元数据被抹零）的 rc
    与真非 .NET 样本的 rc 一模一样」成立时才有意义。
    如果两个 rc 本来就不同，那旧代码的 rc 判据根本不会误判，G6a 就是凑数。

    判据输入量：两次 `de4dot -d` 的原始 exit_code（不经驱动的任何加工）。
    """
    exe = TOOLS + "/de4dot-cex/de4dot-x64.exe"
    rcs = {}
    for label, path in (("dotnet_broken", F["clr_metadata_zeroed"]),
                        ("native_wannacry", F["wannacry"]),
                        ("native_notepad", F["notepad"])):
        r = subprocess.run([exe, "-d", path], capture_output=True, timeout=300)
        rcs[label] = r.returncode & 0xFFFFFFFF
    same = (rcs["dotnet_broken"] == rcs["native_wannacry"] == rcs["native_notepad"])
    basis = ("de4dot -d 原始 rc: %s | 三者相同=%s（只有相同，rc 判据才是缺陷）"
             % ({k: "0x%08X" % v for k, v in rcs.items()}, same))
    return same and rcs["native_wannacry"] != 0, basis


def call_backend(backend, verb, args, timeout=1200):
    """走真 CLI 跑**别的后端**的动词（G14c 要拿 ghidra 的函数数当独立标尺）。

    `call()` 把后端名写死成 cli-triage —— 用它调 ghidra 会把 "ghidra" 当动词
    喂给 triage-batch，拿到的是「不认识这个动词」，而不是函数数。
    """
    cmd = [PY, CLI, "call", backend, verb, json.dumps(args), "--envelope"]
    try:
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"_gate_error": "gate 侧超时 %ss" % timeout}, -1
    raw = p.stdout.decode("utf-8", "replace").strip()
    try:
        return json.loads(raw), p.returncode
    except ValueError:
        return {"_gate_error": "CLI 输出不是 JSON: %r" % raw[:200]}, p.returncode


# ── G14：floss 三个模拟分支的 0 是「没分析」还是「不存在」 ──────────────────

@check("G14a", "floss 函数发现塌掉时，三个模拟分支的 0 必须抬成 unknown（阳性）")
def g14a(F):
    """DiskGenius.exe（真 VMProtect）上 floss 只 "发现" 2 个函数，而 ghidra/ida
    在同一样本上是 3348/3545 —— 函数发现整个塌了。`stack_strings` /
    `decoded_strings` / `tight_strings` 三个分支都建在 vivisect 函数发现之上，
    只有 `static_strings` 是纯字节扫描。

    旧判据只看 `total>0`（全是 static）且 `enable_*` 全 true，两个分支都不进，
    verdict=**pass** —— 下游读到「floss 完整跑完了，这个壳里没有栈串/解码串」，
    而真相是「那三个分支根本没跑起来」。

    判据输入量：`analysis.functions.discovered` + 三个模拟分支的计数。

    ## 2026-12-08 修正：这条曾经自己把工具抖动写成缺陷

    全量跑时它报过 FAIL，verdict_basis 是
    `disc=None sim_total=0 verdict=fail 断言=None` —— 也就是 **floss 本轮
    根本没给出结论**（vivisect 非确定性崩溃，见 AGENTS.md 那条）。旧实现
    用 `(n_funcs or 0) < 10` 把 `None` 折成 0，于是「没结论」满足了
    「发现数塌了」，再要求 `verdict == "partial"` —— 而真崩溃时是 `fail`，
    于是判 FAIL。**这违反了本 gate 自己的原则**：`main()` 的注释写着
    「gate 写错应当先抛 GateError → 记 SKIP，不计 FAIL」，而这里把
    「被测对象这一轮没产生产物」当成了「判据缺陷」。

    现在按两种分支处理，且**两种分支都不是凑数**：
      * `disc is None`（前提没建立）→ 仍验一条**与 floss 是否成功无关**的
        不变量：没有结论时信封绝不允许报 `pass`。违反了就是真缺陷
        （「失败伪装成功」，本 gate 的主旨）；没违反则记 SKIP。
      * `disc is not None` → 原断言，一字不改。
    """
    need(os.path.isfile(F["diskgenius"]),
         "缺 VMProtect 阳性样本 DiskGenius.exe —— G14a 拿不到阳性就不该报 PASS")
    env, _rc = call("floss", {"binary": F["diskgenius"]}, timeout=2400)
    p = payload_of(env)
    n_funcs = p.get("functions_analyzed")
    c = p.get("counts") or {}
    sim = sum(c.get(k) or 0 for k in
              ("stack_strings", "decoded_strings", "tight_strings"))
    a = assertion_named(env, "floss 的栈/解码/紧致串分支真的跑过")
    v = verdict_of(env)

    if n_funcs is None:
        # 前提没建立。只验那条与 floss 成败无关的不变量。
        why = (p.get("failure_kind") or p.get("error")
               or " ".join(env.get("limitations") or []) or "")
        basis = ("disc=None（vivisect 本轮没给出结论）verdict=%s 自陈原因=%r"
                 % (v, (why or "")[:80]))
        if v == "pass":
            return False, basis + (" | 缺陷：没有任何结论却报 pass —— "
                                   "无结论不得伪装成成功")
        return None, basis + " | 塌陷断言本轮不可测，记 SKIP（不计 PASS/FAIL）"

    ok = (v == "partial"
          and n_funcs < 10 and sim == 0
          and a and a.get("verdict") == "unknown")
    basis = ("disc=%s sim_total=%d verdict=%s 断言=%s | 静态串 %s 条（纯字节扫描，"
             "不受函数发现影响）"
             % (n_funcs, sim, v,
                (a or {}).get("verdict"), c.get("static_strings")))
    return ok, basis


@check("G14b", "floss 正常样本上三个模拟分支的 0 不得触发 unknown（阴性对照）")
def g14b(F):
    """notepad.exe：disc=457、stack_strings=1 —— 函数发现正常，不该触发。

    这条防的是「一刀切把三个模拟分支全 0 判成 unknown」，那会让所有
    static-only 分析都变成不确定。标定分布（tmp/_calib_floss.py）：
    notepad 457/1、putty 2854/5、7z 132/9、ACE-BASE.sys 2174/134 —— 全都
    disc ≥ 132。阈值 10 落在两簇（≤2 / ≥132）之间的空档。
    """
    env, _rc = call("floss", {"binary": F["notepad"]}, timeout=1200)
    p = payload_of(env)
    n_funcs = p.get("functions_analyzed")
    a = assertion_named(env, "floss 的栈/解码/紧致串分支真的跑过")
    ok = (verdict_of(env) == "pass" and (n_funcs or 0) >= 10 and a is None)
    basis = ("disc=%s verdict=%s 该断言=%s（None=未触发，正确）"
             % (n_funcs, verdict_of(env), "present" if a else "None"))
    return ok, basis


@check("G14c", "G14a 的论证前提：2 个函数撑不起整份二进制的阴性结论（密度标尺）")
def g14c(F):
    """G14a 说「函数发现塌掉了」，那个论断只有在「2 个不是这个样本真实的
    函数数量级」时才有意义。若一个样本本来就没什么函数，2 也是对的。

    ⚠ 判据**不能**是「别的引擎报几千个」。实测 DiskGenius 上
    cli-ghidra 也报 total=2（by_section={".boot":2,"SECTION.0":0,".vmp":0}），
    只有 cli-bn 报 314 —— 加壳样本上各家的函数发现一起塌，拿 ghidra 当标尺
    会得到「倍数=1x」这种看起来像反例、其实只是同一病因的结果。
    （这条我第一版就写错了：把 ACE-BASE.sys 的 3348/3545 当成了 DiskGenius 的数。）

    改用**密度标尺**，它与任何一家引擎的算法无关：
    可执行节的原始字节数 / 发现的函数数 = 每函数摊多少字节。
    真实函数发现不会产出 1 MB/函数这种比值（x86-64 里一个函数几十到几百字节）。
    判据输入量：PE 节表里的 exec 节 rsize 之和 + floss 的 `discovered`。
    """
    # 可执行节的 rsize 直接读 PE 头，不依赖任何后端
    data = open(F["diskgenius"], "rb").read()
    lfanew = int.from_bytes(data[0x3C:0x40], "little")
    nsec = int.from_bytes(data[lfanew + 6:lfanew + 8], "little")
    optsz = int.from_bytes(data[lfanew + 20:lfanew + 22], "little")
    sec0 = lfanew + 24 + optsz
    exec_bytes = 0
    secs = []
    for i in range(nsec):
        o = sec0 + i * 40
        name = data[o:o + 8].rstrip(b"\x00").decode("latin-1")
        rsize = int.from_bytes(data[o + 16:o + 20], "little")
        chars = int.from_bytes(data[o + 36:o + 40], "little")
        if chars & 0x20000000:                       # IMAGE_SCN_MEM_EXECUTE
            exec_bytes += rsize
            secs.append("%s:%d" % (name, rsize))
    f = payload_of(call("floss", {"binary": F["diskgenius"]}, timeout=2400)[0])
    floss_disc = f.get("functions_analyzed") or 0
    per_func = (exec_bytes / float(floss_disc)) if floss_disc else 0
    basis = ("exec节=%d B (%s)  floss.discovered=%s  => %.0f B/函数"
             % (exec_bytes, ",".join(secs), floss_disc, per_func))
    # 100 KB/函数 已经是极端宽松的界（真实样本普遍 < 1 KB/函数）
    return exec_bytes > 0 and per_func > 100000, basis


# ── G15：「分支未启用」的归因必须指向真原因（--only 还是样本类型）──────────

@check("G15a", "没传 --only 时，不得把「分支未启用」归因给 --only（阳性）")
def g15a(F):
    """`.NET` 样本上 floss 自己关掉栈/解码分支（走 language_strings 路径），
    与调用方传没传 `--only` 无关。

    旧代码凡是 `enable_stack/decoded` 都写固定文本「--only 收了范围」，
    于是**没传 --only** 的 .NET 样本也被说成「你限制了范围」。下游读到那句会去
    翻自己的命令行，而原因在样本的 `language` 上。

    错误方向固定：它永远指向「你限制了范围」，永不指向「这个样本类型不适用」——
    与 floss 三分支那条缺陷同形（「空」被表达成「不存在」），这里是「谁的错」。

    判据输入量：`args.only`（调用方传了吗）+ `metadata.language`（floss 判的语言）。
    """
    need(os.path.isfile(F["clr_metadata_zeroed"]),
         "缺 .NET 夹具 clr_metadata_zeroed.exe")
    env, _rc = call("floss", {"binary": F["clr_metadata_zeroed"]}, timeout=1200)
    p = payload_of(env)
    en = p.get("enabled") or {}
    a = assertion_named(env, "分支未启用")
    need(a is not None, "有 enable_*=False 但信封里没有「分支未启用」这条 note —— "
                        "驱动行为变了，G15 的前提不成立")
    obs = a.get("observed") or ""
    lang = p.get("language")
    ok = (en.get("enable_stack_strings") is False
          and en.get("enable_decoded_strings") is False
          and "--only" in obs and "未传" in obs
          and (lang or "") in obs)
    basis = ("没传 --only | enable_stack=%s enable_decoded=%s language=%s | note=%r"
             % (en.get("enable_stack_strings"), en.get("enable_decoded_strings"),
                lang, obs[:130]))
    return ok, basis


@check("G15b", "真传了 --only 时，归因必须说 --only（阴性对照，防只改文本不改逻辑）")
def g15b(F):
    """同一样本加 `--only static`，note 必须改成「调用方用 --only=static 收了范围」。

    这条防的是「把固定文本换成另一句固定文本」：两行的 note 必须真的不同，
    且各自指向各自的原因。只有两条一起 PASS，G15a 才有意义。
    """
    need(os.path.isfile(F["clr_metadata_zeroed"]),
         "缺 .NET 夹具 clr_metadata_zeroed.exe")
    env_a, _ = call("floss", {"binary": F["clr_metadata_zeroed"]}, timeout=1200)
    env_b, _ = call("floss", {"binary": F["clr_metadata_zeroed"],
                              "only": "static"}, timeout=1200)
    a1 = assertion_named(env_a, "分支未启用")
    a2 = assertion_named(env_b, "分支未启用")
    need(a1 is not None and a2 is not None,
         "两行都应有「分支未启用」note")
    o1, o2 = (a1.get("observed") or ""), (a2.get("observed") or "")
    ok = (("--only" in o2 and "调用方" in o2)
          and ("未传" in o1)
          and o1 != o2)
    basis = ("无--only: %r || --only static: %r || 两句不同=%s"
             % (o1[:85], o2[:85], o1 != o2))
    return ok, basis


# ── G16：语言级能力缺口必须在信封里说出来（.NET 的 .NET 专用提取器不存在）───

@check("G16a", ".NET 样本上 floss 声明能力缺失时，信封必须登记 not-applicable（阳性）")
def g16a(F):
    """floss 对 .NET 逐字打三条 WARNING/INFO，但**成功路径从来不读 stderr**：

        WARNING: floss: .NET language-specific string extraction is not supported yet
        WARNING: floss: FLOSS does NOT attempt to deobfuscate any strings from .NET binaries
        INFO:    floss: disabled string deobfuscation

    于是信封里 `language_strings=0`、`language_strings_missed=0`、`verdict=pass`。
    而 `language_strings_missed=0` 会让下游更确信「提取器跑过了、确认没有」——
    实际是**提取器不存在**。「未实现」与「实现了但没找到」在证据上完全同形。

    阳性对照（lead 实测）：`flag{confuserex_dynciper_test}` 就在 dotnet-Hello 那
    59 条 static_strings 里 —— 所以不是「这个文件没串」，是语言级能力缺失。

    判据输入量：**floss 自己的 stderr 声明行**（不是我判 .NET），
    以及 payload.capability_gaps。判据形态是 assert_not_applicable
    （前提已建立：工具明说没实现），不是 assert_unknown。
    """
    need(os.path.isfile(F["clr_metadata_zeroed"]), "缺 .NET 夹具")
    env, _rc = call("floss", {"binary": F["clr_metadata_zeroed"]}, timeout=1200)
    p = payload_of(env)
    gaps = p.get("capability_gaps") or []
    a = assertion_named(env, "floss 能对该样本做语言级去混淆")
    need(a is not None, ".NET 阳性样本没有出现能力缺口断言 —— 前提不成立")
    ok = (len(gaps) >= 1 and a.get("verdict") == "pass"
          and a.get("mode") == "not-applicable")
    basis = ("gaps=%d | claim=%r mode=%s observed=%r"
             % (len(gaps), (a.get("claim") or "")[:40], a.get("mode"),
                (a.get("observed") or "")[:90]))
    return ok, basis


@check("G16b", "native 样本上不得凭空报能力缺口（阴性对照）")
def g16b(F):
    """notepad.exe 是非 .NET 原生程序，floss 的 .NET 专用提取器缺口对它不适用。
    若这里也报 not-applicable，说明判据按「有缺口就报」而非「读 floss 的话」。
    """
    env, _rc = call("floss", {"binary": F["notepad"]}, timeout=1200)
    p = payload_of(env)
    a = assertion_named(env, "floss 能对该样本做语言级去混淆")
    ok = not (p.get("capability_gaps") or []) and a is None
    basis = ("gaps=%s 该断言=%s（None=未触发，正确）"
             % (p.get("capability_gaps"), "present" if a else "None"))
    return ok, basis


@check("G16c", "language_strings_missed=0 在能力缺失时必须被显式标注语义（防误读）")
def g16c(F):
    """`language_strings_missed=0` 在两种语境下含义相反：
    - 提取器跑过 → 「查了，确认没有」
    - 提取器不存在 → 「根本没查」
    同一个 0 必须由信封补一句说清是哪一种。缺这句，下游会把后者读成前者。
    """
    need(os.path.isfile(F["clr_metadata_zeroed"]), "缺 .NET 夹具")
    env, _rc = call("floss", {"binary": F["clr_metadata_zeroed"]}, timeout=1200)
    p = payload_of(env)
    c = p.get("counts") or {}
    need(c.get("language_strings") == 0, "该夹具 language_strings 不为 0，前提变了")
    a = assertion_named(env, "language_strings 的 0 不是")
    need(a is not None, "没有登记 language_strings 的 0 的语义")
    ok = a.get("verdict") == "pass" and "未实现" in (a.get("observed") or "")
    basis = ("language_strings_missed=%s | observed=%r"
             % (c.get("language_strings_missed"), (a.get("observed") or "")[:100]))
    return ok, basis


# ── G17：version 动词必须真读被请求的那个工具 ────────────────────────────

@check("G17a", "version <tool> 必须读被请求的那个工具，不能固定读 capa（阳性）")
def g17a(F):
    """`ops/triage-batch.py:1757`：

        payload = handlers[args.mode](args.extra[0] if args.extra else "capa", args, ev)

    但 `args.extra = raw_argv`（`:1732`），而 `raw_argv` 只在 `args.mode == "raw"`
    时才被填（`:1700-1708`）。`version` 模式下它恒为 `[]`，于是 `version floss`
    **永远执行 `find_tool("capa")`**，读 capa 的版本号当成 floss 的。

    实测（真 argv）：
        version capa  -> payload.tool='capa'  version='10.0.0'  entry=...capa.EXE
        version floss -> payload.tool='capa'  version='10.0.0'  entry=...capa.EXE
        version yara  -> payload.tool='capa'  version='10.0.0'
        （6 个工具全报 'capa.EXE 10.0.0'）

    这是「失败形态看起来正常」的极端形态：**输出合法、verdict=pass、exit=0，
    数字正确（确实是某个真工具的版本），只是主语错了。** 消费方拿它做版本门控
    （例如「capa < 10 没有 -j」）会在错误的工具上做正确的判断。

    判据输入量：`payload.tool` 必须等于请求的工具名，`payload.entry` 必须指向
    那个工具的路径，`payload.version` 必须来自它。
    """
    rows, bad = [], []
    for name in ("capa", "floss", "die", "yara", "goresym", "de4dot"):
        env, _rc = call_via_argv(["version", name])
        p = payload_of(env)
        got = p.get("tool")
        entry = (p.get("entry") or "").lower()
        # tool 主语对，且 entry 指向那个工具（goresym 的目录名与工具名同形）
        ok = (got == name and name in entry)
        rows.append("%s->tool=%r" % (name, got))
        if not ok:
            bad.append(name)
    basis = "各工具 version 的 payload.tool: %s | 主语错: %s" % (
        " ".join(rows), bad or "无")
    return not bad, basis


@check("G17b", "version 在不同工具上必须给出不同版本号（防同一实现被复用）")
def g17b(F):
    """若 6 个工具全报同一个版本字符串，那一定是只读了一个工具。
    这不是「恰好版本相同」—— 6 个不同厂商的二进制不可能同版本。
    答案是「分发不到」，只能用「版本集合的唯一性」反推。
    """
    seen = {}
    for name in ("capa", "floss", "die", "yara", "goresym", "de4dot"):
        env, _rc = call_via_argv(["version", name])
        seen[name] = (payload_of(env).get("version") or "")
    uniq = set(v for v in seen.values() if v)
    ok = len(uniq) >= 2
    basis = "version 串分布: %s | 唯一值 %d 个（>=2 才说明分发到位）" % (
        seen, len(uniq))
    return ok, basis


@check("G17c", "version 读不到版本号时不得判 pass，claim 不得说「能报出版本」（阴性对照）")
def g17c(F):
    """`ops/triage-batch.py:223`：

        ev.assert_nonempty(ver or raw, "%s 能报出版本" % name)

    `ver` 是正则抽出的版本号，`raw` 是 stdout+stderr 全文。`ver or raw` 的意思是
    「抽不到版本号时，只要有**任何**输出就算通过」—— 而 claim 说的是「能报出版本」。

    实测（`stub_errver.exe` 往 stderr 打两行 ERROR 后退出 1）：
        version=''   raw="ERROR: failed to load library 'libcapstone.dll'..."
        payload.exit_code=1   verdict=**pass**   claim=**pass**
    「工具坏了、没有版本号」被记成「capa 能报出版本」。错误方向固定：
    永远读成「正常」。

    判据输入量：`payload.version` 非空才算 pass；只有 `raw` 不算。
    """
    need(os.path.isfile(F.get("stub_errver", "")), "缺 stub_errver.exe 夹具")
    env, _rc = call_direct("version", [], env={"CAPA": F["stub_errver"]})
    p = payload_of(env)
    a = assertion_named(env, "能报出版本")
    need(a is not None, "没有「能报出版本」这条断言")
    ok = (not p.get("version")) and a.get("verdict") != "pass"
    basis = ("真输出无版本号时: version=%r raw=%r | 该断言 verdict=%s"
             "（pass=缺陷：把「工具坏了」记成「能报版本」）"
             % (p.get("version"), (p.get("raw") or "")[:56], a.get("verdict")))
    return ok, basis


# ── G18：apk 是第五个漏掉 _mark_not_run 的解析型动词 ─────────────────────

@check("G18a", "apk 在真超时且只有半份 badging 时不得判 pass（阳性）")
def g18a(F):
    """`ops/triage-batch.py:1607-1650` 的 `cmd_apk` 是**唯一一个既解析结构化
    输出、又不调 `_mark_not_run` 的动词**。capa/die/yara/floss/goresym 五个
    都已修（`_mark_not_run` 的 docstring 收录了四条实测），apk 漏了。

    后果比「超时报 fail」更严重：aapt2 是**边扫边打**的，被杀时 stdout 里留下
    一份**看起来完整**的 badging 前缀。旧代码把它当完整输出解析，于是：

        部分badging+挂住（stub 先吐 5 行合法 badging 再挂 60s，--timeout 3）:
            rc=0  verdict=**pass**  timing.timed_out=**True**
            package='com.fake.partial'  version='1.2.3'  abis=['arm64-v8a']
            permissions=[]  →  assert_note「权限条数 0」pass

    同一个信封里同时说「超时了」和「这个 APK 零权限」。后者是与安全直接相关的
    错误结论，而它的错误方向固定：**永远读成「权限更少」**（被杀越早，读到的
    权限越少），即危险性被系统性低估。

    判据输入量：`timing.timed_out is True` 时，`verdict` 不得是 pass，
    且 `payload` 必须把「超时」结构化写出来（`timed_out` / `failure_kind`）。
    """
    need(os.path.isfile(F.get("stub_partial_badging", "")), "缺 stub_partial_badging.exe")
    need(os.path.isfile(F.get("termux_apk", "")), "缺 APK 夹具")
    env, _rc = call_direct("apk", [F["termux_apk"], "--timeout", "3"],
                           env={"AAPT2": F["stub_partial_badging"]})
    p = payload_of(env)
    t = env.get("timing") or {}
    structured = (p.get("timed_out") is True or p.get("failure_kind") == "timeout")
    ok = (t.get("timed_out") is True and verdict_of(env) != "pass" and structured)
    basis = ("timing.timed_out=%s verdict=%s payload.timed_out=%s "
             "failure_kind=%s | 半份 badging 读出 package=%r permissions=%d 条"
             % (t.get("timed_out"), verdict_of(env), p.get("timed_out"),
                p.get("failure_kind"), p.get("package"),
                len(p.get("permissions") or [])))
    return ok, basis


@check("G18b", "apk 正常读完时不得因为新增判据而误报超时（阴性对照）")
def g18b(F):
    """防「一刀切把 apk 全判 partial」。真 aapt2 在正常 APK 上必须仍然 pass，
    且不得出现 timed_out/failure_kind —— 否则 G18a 可以靠「永远 partial」通过。
    """
    need(os.path.isfile(F.get("termux_apk", "")), "缺 APK 夹具")
    env, _rc = call_direct("apk", [F["termux_apk"], "--timeout", "600"])
    p = payload_of(env)
    t = env.get("timing") or {}
    ok = (t.get("timed_out") is not True
          and verdict_of(env) == "pass"
          and bool(p.get("package"))
          and not p.get("timed_out") and not p.get("failure_kind"))
    basis = ("真 aapt2: verdict=%s timed_out=%s package=%r permissions=%d 条"
             % (verdict_of(env), t.get("timed_out"), p.get("package"),
                len(p.get("permissions") or [])))
    return ok, basis


@check("G1c", "capa 的真 0 命中必须来自样本本身，不是来自空的 --tag 过滤器（阳性）")
def g1c(F):
    """## G1a 的阳性对照曾经是假的 —— 这条 gate 是它的替代品

    G1a 用 `--tag discovery` 在 `clr_truncated_tail.exe` 上造「真 0 命中」。
    但 2026-12-08 实测这个 tag 是个**空过滤器**：

        sample                  (none)  discovery  host-interaction  anti-analysis  nursery
        notepad.exe             pass/36  pass/0    pass/27           pass/10        pass/13
        putty.exe               pass/69  pass/0    pass/37           partial/None   partial/None
        notepad.exe (System32)  pass/36  pass/0    pass/27           pass/10        pass/13

    `discovery` 在三个**已知有能力**的样本上恒 0（notepad 无 tag 时 36 条）。
    也就是说 G1a 那个 0 来自「过滤器选不到规则」，不是「样本没有能力」——
    它证明的是 capa 不把空过滤器判失败，**不是**「0 命中是合法结论」。
    两条不同的事实被同一个 0 冒充了。

    真阳性对照必须是**没有 tag 也 0 命中**的样本。这里用手工构造的
    `min_pe_ret.exe`（一个 `ret` 指令、无导入、无字符串、PE32+ 合法头，
    `tmp/_make_min_pe.py` 用 struct 手拼，不依赖任何工具链）：

        无 tag       -> verdict=pass rule_count=0 rules_loaded=True
        -t discovery -> verdict=pass rule_count=0 rules_loaded=True

    判据输入量：无 tag 时 `rule_count == 0` **且** `rules_loaded` 非空
    **且** verdict=pass。三个条件缺一，这个 0 就不能当结论用。
    """
    need(os.path.isfile(F.get("min_pe", "")), "缺 min_pe_ret.exe 夹具")
    # 阳性侧：最小 PE，无 tag 真 0
    env, _rc = call("capa", {"binary": F["min_pe"], "retries": 1, "timeout": 300})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    zero_is_real = (verdict_of(env) == "pass" and p.get("rule_count") == 0
                    and bool(p.get("rules_loaded")))
    # 阴性侧：同一批样本上，已知有能力的 notepad 无 tag 必须 >0，
    # 否则「capa 在这台机器上根本没工作」与「样本没能力」同形。
    env2, _rc2 = call("capa", {"binary": F["notepad"], "retries": 1, "timeout": 600})
    if env2.get("_gate_error"):
        return False, env2["_gate_error"]
    p2 = payload_of(env2)
    positive_works = bool(p2.get("rule_count"))
    # 空过滤器证据：notepad + -t discovery 恒 0（记进 basis，不参与判定 ——
    # 它是个已知的工具行为，不是本 gate 要守的东西）
    env3, _rc3 = call("capa", {"binary": F["notepad"], "tag": "discovery",
                               "retries": 1, "timeout": 600})
    d0 = payload_of(env3).get("rule_count") if not env3.get("_gate_error") else "ERR"
    basis = ("min_pe 无tag: verdict=%s rule_count=%s loaded=%s | "
             "notepad 无tag: rule_count=%s（阴性对照，必须 >0）| "
             "notepad -t discovery: rule_count=%s（空过滤器证据）"
             % (verdict_of(env), p.get("rule_count"), bool(p.get("rules_loaded")),
                p2.get("rule_count"), d0))
    return (zero_is_real and positive_works), basis




# ── G19：de4dot 的 CLR 证据不能只出现在失败路径 ────────────────────────────

@check("G19a", "de4dot **成功**路径也必须带 clr_header/applicable（证据不得比失败路径更少）")
def g19a(F):
    """## 「越成功的分析，证据越少」是一种失败形态

    `cmd_de4dot` 原只在 `rc != 0` 的三条失败分支里调 `pe_clr_header()`。实测同一个
    真 .NET 样本（`Test.Rename.exe`）：

        成功路径 `de4dot -d` rc=0（Unknown Obfuscator）:
            verdict=partial  applicable=None   clr_header=**MISSING**
        失败路径（元数据抹零）rc=0xE0434352:
            verdict=partial  applicable=True   clr_header={'bsjb':640,'clr_dir':[8200,72]}

    消费方按 `if payload.get("applicable") is not True: skip` 门控时，
    **所有成功分析过的 .NET 样本会被全部跳过**，只留下失败的 —— 一个安静的漏做。
    `applicable` 的语义是「de4dot 对这份输入是否适用」，它由 CLR 头（文件事实）
    决定，与 de4dot 这次跑成什么样（运行结果）无关。两者必须分开写。

    判据输入量：成功路径与失败路径各自的 `clr_header`（存在性 + bsjb/clr_dir 值）
    与 `applicable`（True/False/None）。只比 `verdict` 不够 —— 两条路径都是 partial。
    """
    need(os.path.isfile(F["dotnet"]), "缺真 .NET 样本 Test.Rename.exe")
    need(os.path.isfile(F["clr_metadata_zeroed"]), "缺 clr_metadata_zeroed.exe 夹具")
    env_ok, _ = call("de4dot", {"binary": F["dotnet"], "detect": True}, timeout=600)
    env_bad, _ = call("de4dot", {"binary": F["clr_metadata_zeroed"], "detect": True}, timeout=600)
    for e, nm in ((env_ok, "dotnet"), (env_bad, "clr_metadata_zeroed")):
        if e.get("_gate_error"):
            return False, e["_gate_error"]
    p_ok, p_bad = payload_of(env_ok), payload_of(env_bad)
    c_ok, c_bad = p_ok.get("clr_header"), p_bad.get("clr_header")
    ok = (isinstance(c_ok, dict) and c_ok.get("dotnet") is True
          and p_ok.get("applicable") is True
          and p_ok.get("dotnet_confirmed") is True
          and isinstance(c_bad, dict) and c_bad.get("dotnet") is True
          and p_bad.get("applicable") is True)
    basis = ("成功路径(rc=%s): applicable=%s clr=%s | 失败路径(rc=%s): applicable=%s clr=%s"
             % (p_ok.get("exit_code"), p_ok.get("applicable"),
                ("bsjb=%s clr_dir=%s" % (c_ok.get("bsjb"), c_ok.get("clr_dir")))
                if isinstance(c_ok, dict) else c_ok,
                p_bad.get("exit_code"), p_bad.get("applicable"),
                ("bsjb=%s clr_dir=%s" % (c_bad.get("bsjb"), c_bad.get("clr_dir")))
                if isinstance(c_bad, dict) else c_bad))
    return ok, basis


@check("G19b", "非 .NET 上 de4dot 三条路径的 applicable 必须一致为 False（阴性对照）")
def g19b(F):
    """非 .NET（notepad）走的是 `rc != 0` 分支，修前就有 applicable=False。
    这条守的是「修 A 不破 B」：加了成功路径的赋值后，失败路径不得被覆盖成 True。
    判据输入量：`applicable` 的值本身 + `clr_header.dotnet`。
    """
    need(os.path.isfile(F["notepad"]), "缺 notepad.exe")
    env, _ = call("de4dot", {"binary": F["notepad"], "detect": True}, timeout=600)
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    c = p.get("clr_header") or {}
    ok = (p.get("applicable") is False and p.get("dotnet_confirmed") is False
          and verdict_of(env) == "pass" and c.get("dotnet") is False
          and c.get("bsjb") == -1 and c.get("clr_dir") == [0, 0])
    return ok, ("verdict=%s applicable=%s dotnet_confirmed=%s clr=%s"
                % (verdict_of(env), p.get("applicable"),
                   p.get("dotnet_confirmed"),
                   ("bsjb=%s clr_dir=%s dotnet=%s"
                    % (c.get("bsjb"), c.get("clr_dir"), c.get("dotnet")))))


@check("G19c", "pe_clr_header 在 cmd_de4dot 内只能有 1 处调用（静态计数，防不同步）")
def g19c(F):
    """## 这条判据原来写的是**动态相等**，而动态相等在坏代码上也通过

    第一版判据：「同一 .NET 样本在 `--detect` 与变换两条路径上的 clr_header
    必须逐字段相等」。但两处 `pe_clr_header(args.binary)` 读的是**同一个文件
    字节**，`why`/`bsjb`/`clr_dir` 必然相等 —— 无论调 1 次还是 3 次。
    那个判据测的是「文件有没有变」，不是「有几份读法」。

    它要防的是**不同步点**：同一个事实存在 2+ 份读法，改一处忘另一处。
    唯一能测这件事的是**源码静态计数**：
        `cmd_de4dot` 函数体内 `pe_clr_header(` 的调用次数必须 == 1。

    实测：HEAD 上是 **2 次调用**（+1 处注释里的名字），修后 **1 次**。
    注释里的 `pe_clr_header()` 不算调用（按 `(` 前面的 `=` 与缩进过滤，
    这里用更稳的办法：数 `clr = pe_clr_header(` / `= pe_clr_header(` 形态
    以及裸 `pe_clr_header(args.binary)` 的赋值形态）。
    """
    src_path = os.path.join(ROOT, "ops", "triage-batch.py")
    need(os.path.isfile(src_path), "找不到 ops/triage-batch.py")
    src = open(src_path, encoding="utf-8").read()
    i = src.find("def cmd_de4dot")
    need(i > 0, "找不到 cmd_de4dot")
    j = src.find("\ndef cmd_apk", i)
    body = src[i:j if j > 0 else len(src)]
    # 只数**赋值形态的调用**：注释里的 `pe_clr_header()` 不匹配 `= pe_clr_header(`
    calls = len(re.findall(r"=\s*pe_clr_header\(", body))
    ok = calls == 1
    return ok, ("cmd_de4dot 内 `= pe_clr_header(` 赋值调用 %d 处（必须恰好 1）"
                " | HEAD 旧值=2，修后=1" % calls)


# ---------------------------------------------------------------------------
# G20 —— goresym 的判据不能依赖「工具把路径原样写进 JSON」
# ---------------------------------------------------------------------------
# 这一组守的是**同一份文件的判据输入量**：同一个 APK，只改路径分隔符，
# verdict 就从 pass/applicable=False 变成 fail/applicable=None。
# 根因：GoReSym 把用户给的路径原样塞进 error 字段且不做 JSON 转义，
# `C:\Users\...` 里的 `\U` 是非法 JSON 转义 → json.loads 抛错 →
# 驱动把「JSON 被我读坏了」记成「工具没有产出可解析的 JSON」。
# 判据读的是路径字符串，不是文件内容 —— 典型的「失败形态看起来正常」。

@check("G20a", "goresym 的 verdict 不得随路径分隔符变化（同一文件，A/B 对照）")
def g20a(F):
    """## 为什么这条是**判据缺陷**而不是「GoReSym 的 bug」

    工具把一个 invalid escape 写进 JSON 是工具的事，但**驱动方的结论**
    发生变化才是缺陷：`applicable` 从 False（「这文件不是 Go 写的」，
    这是关于样本的真实结论）跳成 None（「我们不知道」），verdict 从
    pass 跳成 fail。同一字节、同一 exit_code=1。

    触发条件：工具**打不开**文件时会把路径回显进错误信息。
    实测 notepad.exe 走 "no valid pclntab found" 分支，不回显路径，
    两种写法都 pass —— 所以这不是「所有 PE 都中招」，而是
    「凡是让工具回显路径的输入都中招」。
    """
    apk = F.get("termux_apk") or ""
    need(os.path.isfile(apk), "缺 APK 夹具")
    fwd = apk.replace("\\", "/")
    bwd = apk.replace("/", "\\")
    env_a, _ = call_direct("goresym", [fwd], timeout=900)
    env_b, _ = call_direct("goresym", [bwd], timeout=900)
    pa, pb = payload_of(env_a), payload_of(env_b)
    ok = env_a.get("verdict") == env_b.get("verdict")
    return ok, ("正斜杠: verdict=%s applicable=%s exit=%s | "
                "反斜杠: verdict=%s applicable=%s exit=%s"
                % (env_a.get("verdict"), pa.get("applicable"), pa.get("exit_code"),
                   env_b.get("verdict"), pb.get("applicable"), pb.get("exit_code")))


@check("G20b", "goresym 在不可解析的文件上必须给出结果，而不是 fail/unknown（修复后）")
def g20b(F):
    """阳性：APK 不是 Go 产物 —— 这是**关于样本的结论**，必须能说出来。

    `applicable=False` + `verdict=pass` 才是正确形态：
      「我读了这个文件，它不是 Go 编译产物」是可得的阴性结论。
    `fail` / `applicable=None` 是「我没读到」，对同一文件不成立。
    """
    apk = F.get("termux_apk") or ""
    need(os.path.isfile(apk), "缺 APK 夹具")
    env, _ = call_direct("goresym", [apk.replace("/", "\\")], timeout=900)
    p = payload_of(env)
    ok = (env.get("verdict") == "pass" and p.get("applicable") is False)
    return ok, ("verdict=%s applicable=%s reason=%s"
                % (env.get("verdict"), p.get("applicable"),
                   str(p.get("reason"))[:90]))


@check("G20c", "goresym 在真非 Go 的 PE 上不得因新增转义逻辑而误判（阴性对照）")
def g20c(F):
    """阴性对照：notepad.exe 走 `no valid pclntab found`，不回显路径。

    这条守的是「修 G20a 不能把正常路径也改坏」。它必须仍然是
    `pass` + `applicable=False`（真阴性结论）。
    """
    exe = "C:/Windows/System32/notepad.exe"
    need(os.path.isfile(exe), "缺 notepad.exe")
    env, _ = call_direct("goresym", [exe], timeout=900)
    p = payload_of(env)
    ok = (env.get("verdict") == "pass" and p.get("applicable") is False)
    return ok, ("verdict=%s applicable=%s reason=%s"
                % (env.get("verdict"), p.get("applicable"),
                   str(p.get("reason"))[:80]))


@check("G20d", "JSON 修复不得改写合法转义（纯函数级阴性对照）")
def g20d(F):
    r"""## 这条是 G20a 修法的单元级前提

    修法是「把非法反斜杠双写」。但 `\b`/`\n`/`\t`/`\u` 是**合法**转义，
    必须逐字节原样保留 —— 修坏它们等于把「解析失败」换成「字符串被静默污染」。

    所以要验证：**修复函数对本来就合法的 JSON 必须一个字节都不改**，
    同时对真正的非法转义必须能修。两头都要有对照。

    ## 这里踩过的坑（第 10 次同形错误）

    第一版的阳性用例写成普通字符串 `'{"e": "open C:\\\\Users\\\\x"}'`，
    Python 求值后是 `C:\\Users` —— **两个**反斜杠是合法 JSON 转义，
    `json.loads` 恒成功。于是「非法 \\U 修复后 OK」永远成立，
    无论修不修都 PASS。阳性对照空转。

    改用 `chr(92)` 显式构造字节 + `repr()` 生成字面量，不再靠数反斜杠。
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "triage_drv", os.path.join(ROOT, "ops", "triage-batch.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, "_repair_json_escapes", None)
    need(callable(fn), "驱动里没有 _repair_json_escapes")
    good = [
        '{"a": "x\\ny\\tz"}',
        '{"z": "\\u4e2d\\u6587"}',
        '{"q": "quote\\"here"}',
        '{"s": "back\\\\slash"}',
        '{"p": "C:/forward/path"}',
        '{"n": [1, 2, 3]}',
    ]
    bad = []
    for g in good:
        if fn(g) != g:
            bad.append(g)
    broken = '{"e": "open C:\\Users\\x"}'
    fixed_ok = True
    try:
        json.loads(fn(broken))
    except ValueError:
        fixed_ok = False
    ok = (not bad) and fixed_ok
    return ok, ("合法 JSON 被改动 %d/%d %s | 非法转义修复后 json.loads=%s"
                % (len(bad), len(good), (bad[:2] if bad else ""),
                   "OK" if fixed_ok else "仍失败"))

# ---------------------------------------------------------------------------
# G21 —— apk 的判据必须分「不是 APK」/「读到前缀」/「真的零权限」三档
# ---------------------------------------------------------------------------
# 这一组守的是**同一个字段 permissions 的三种语义**。旧代码把三类全塌成
# 同一个形状，其中「前缀」这一类方向固定地低估危险性。
#
# 实测（2026-12-08，ops/triage-batch.py 的 apk 分支）：
#
#   | 输入                                   | 旧 verdict | 旧 permissions |
#   |----------------------------------------|-----------|----------------|
#   | 真 APK，aapt2 rc=0                      | pass      | 15 条（真值）  |
#   | 同一 APK，桩吐 1 条权限后 rc=1          | **pass**  | **1 条**       |
#   | termux.apk（magic JDB2，全文件无 PK）   | partial   | []             |
#   | 普通 zip（有 PK，无 AndroidManifest）   | partial   | []             |
#
# 第一、二行是同一个文件、同一个 aapt2 契约，只差 rc —— 一个 pass 一个也 pass。

_PARTIAL_AAPT2_BAT = (
    "@echo off\r\n"
    "echo package: name='com.fake.partial' versionCode='7' versionName='1.2.3'\r\n"
    "echo sdkVersion:'21'\r\n"
    "echo targetSdkVersion:'33'\r\n"
    "echo application-label:'Partial'\r\n"
    "echo uses-permission: name='android.permission.INTERNET'\r\n"
    "exit /b 1\r\n"
)


def _partial_aapt2(F):
    """造一个「输出合法 badging 前缀 + rc=1」的 aapt2 桩。

    故意用 .bat 而不是 .exe：不需要 csc，且 rc 可控。aapt2 是边扫边打的，
    rc=1 就是它自己声明「这份 dump 不完整」。
    """
    os.makedirs(STUB, exist_ok=True)
    p = os.path.join(STUB, "fake_aapt2_partial.bat")
    with io.open(p, "w", encoding="utf-8", newline="") as fh:
        fh.write(_PARTIAL_AAPT2_BAT)
    need(os.path.isfile(p), "桩写入失败")
    return p


@check("G21a", "aapt2 rc!=0 时权限条数必须置 None（前缀不是结论），且 verdict 不得是 pass")
def g21a(F):
    """## 这是**方向固定**的错误，所以比「报错」更危险

    badging 是逐行打印的：package 行在前，uses-permission 行逐个跟在后。
    进程在中途失败时，读到的权限列表**永远是真值的子集** —— 不存在
    「读多了」的可能。于是错误方向恒为「危险性被低估」。

    实测：同一个真 APK（aapt2 正常时 15 条权限），换成「1 条 + rc=1」的桩后
    旧代码给出 `verdict=pass` + `permissions` 1 条 —— 而 `rc=1` 只写进了
    一个不会被任何断言读到的 `stderr_tail` 文本字段。

    判据输入量：`payload["permissions"] is None`（不是 `[]`）且 verdict != pass。
    `[]` 会被下游读成「已验证零权限」，`None` 才是「没读到」。
    """
    need(os.path.isfile(F.get("real_apk", "")), "缺 real_apk 夹具")
    stub = _partial_aapt2(F)
    env, _rc = call_direct("apk", [F["real_apk"]], env={"AAPT2": stub}, timeout=300)
    p = payload_of(env)
    ok = (p.get("permissions") is None
          and p.get("partial_output") is True
          and verdict_of(env) != "pass")
    return ok, ("verdict=%s permissions=%r partial_output=%s "
                "permissions_prefix=%r"
                % (verdict_of(env), p.get("permissions"),
                   p.get("partial_output"),
                   (p.get("permissions_prefix") or [])[:2]))


@check("G21b", "结构上不是 APK 时判 not_applicable，不是 unknown（阳性）")
def g21b(F):
    """`unknown`(exit 2) 的语义是「没验完」，而「这文件不是 APK」是**已建立**的结论。

    AGENTS.md 0.4 第 5 条：`assert_unknown`（前提没建立）与
    `assert_not_applicable`（结构上不适用）不能混用 —— 混用会把「判据完全成立」
    读成「没验完」。

    两种非 APK 各测一遍，因为 aapt2 的原文不同（驱动必须认两条）：
      * `failed opening zip: Invalid file.`（`nonzip_apk` 夹具：`JDB2` 头、
        无 `PK\x03\x04`、无 AndroidManifest —— 真的不是 zip 容器）
      * `could not identify format of APK.`（`plain_zip` 夹具：有 PK 头但是
        普通 zip，无 AndroidManifest）
    """
    need(os.path.isfile(F.get("nonzip_apk", "")), "缺 nonzip_apk 夹具")
    need(os.path.isfile(F.get("plain_zip", "")), "缺 plain_zip 夹具")
    out = []
    ok_all = True
    for tag, path in (("nonzip", F["nonzip_apk"]), ("plainzip", F["plain_zip"])):
        env, _rc = call_direct("apk", [path], timeout=600)
        p = payload_of(env)
        good = (verdict_of(env) == "pass"
                and p.get("applicable") is False
                and p.get("not_an_apk") is True
                and p.get("permissions") is None)
        ok_all = ok_all and good
        out.append("%s: verdict=%s applicable=%s not_an_apk=%s perm=%r"
                   % (tag, verdict_of(env), p.get("applicable"),
                      p.get("not_an_apk"), p.get("permissions")))
    return ok_all, " | ".join(out)


@check("G21c", "真 APK 且 aapt2 rc=0 时必须仍 pass，且零权限是合法结论（阴性对照）")
def g21c(F):
    """防「把 apk 一刀切降级」。

    两个阴性对照都要在：
      * 15 条权限的真 APK —— 新增分档不得把它打成 partial；
      * **真零权限**的真 APK（corpus 里 atm.rocketguardian_1.apk /
        com.alaskalinuxuser.criticalvelocity_10.apk 实测 0 条）—— 这一条是关键：
        如果只看「15 条那个」，`permissions is None` 的修法完全可能顺手把
        「真零权限」也置成 None，于是把一个**正确的阴性结论**变成「没读到」，
        等于把 G21a 治的病挪到了另一侧。
    """
    need(os.path.isfile(F.get("real_apk", "")), "缺 real_apk 夹具")
    need(os.path.isfile(F.get("zero_perm_apk", "")), "缺 zero_perm_apk 夹具")
    out = []
    ok_all = True
    for tag, path, want_zero in (("15权限", F["real_apk"], False),
                                 ("真零权限", F["zero_perm_apk"], True)):
        env, _rc = call_direct("apk", [path], timeout=600)
        p = payload_of(env)
        perms = p.get("permissions")
        if want_zero:
            shape_ok = (perms == [])
        else:
            shape_ok = isinstance(perms, list) and len(perms) >= 1
        good = (verdict_of(env) == "pass" and shape_ok
                and not p.get("partial_output") and not p.get("not_an_apk"))
        ok_all = ok_all and good
        out.append("%s: verdict=%s perm=%r n=%s"
                   % (tag, verdict_of(env), (perms or [])[:1],
                      "None" if perms is None else len(perms)))
    return ok_all, " | ".join(out)


@check("G21d", "权限条数的 note 不得在 rc!=0 时被当成判据（源码结构静态）")
def g21d(F):
    """## 「note 恒 pass」是这个缺陷能长期存在的原因

    旧代码的判据是 `ev.assert_note("权限条数", len(payload["permissions"]))` ——
    `assert_note` **恒 pass**，且 `mode="note"` 不计入证据强度。于是一份被截断的
    badging 与一份完整的 badging 在断言列表上完全一样。

    这条 gate 断言的是修法**结构**：`assert_note` 的调用点必须在两条
    「前缀/不适用」分支**之后**（即只在 rc=0 的成功路径上），且
    `assert_not_applicable` / `assert_unknown` 必须各出现至少一次。
    只测动态行为的话，「note 挪到分支前面」这种回归在**恰好 rc=0 的夹具**上
    测不出来 —— 这是本次审计反复出现的「阳性对照空转」形态。
    """
    src = io.open(os.path.join(ROOT, "ops", "triage-batch.py"),
                  encoding="utf-8").read()
    body = src[src.find("def cmd_apk"):]
    body = body[:body.find("\ndef ")]
    i_na = body.find("ev.assert_not_applicable(")
    i_unk = body.find("ev.assert_unknown(")
    i_note = body.find('ev.assert_note("权限条数')
    ok = (i_na > 0 and i_unk > 0 and i_note > 0
          and i_note > i_na and i_note > i_unk)
    return ok, ("assert_not_applicable@%d assert_unknown@%d "
                "assert_note(权限条数)@%d —— note 必须在两条分支之后"
                % (i_na, i_unk, i_note))


# --------------------------------------------------------------------- 主流程


# ---------------------------------------------------------------------------
# G22 —— 「是不是 .NET」必须是一条走得完的链，不是字节串存在性
# ---------------------------------------------------------------------------
# 这一组守的是同一类病在 `pe_clr_header` 上的三次复发。第一版判据是
#     dotnet = bool((rva and size) or data.find(b"BSJB") >= 0)
# 两个条件都是**存在性**检查，于是三个方向同时坏：
#
#   缺陷 9  前提没建立也判「不适用」
#           `dotnet_smallopt.exe`（真 .NET，SizeOfOptionalHeader 0xE0→0x40）
#           → is_pe=True 但 dotnet=False → 「非 .NET」，方向反。
#           **这条最危险**：它是「读不到」被报成「确认不是」。
#
#   缺陷 10 4 字节即可伪造
#           `notepad_bsjb_appended.exe` → 非 .NET 翻成 .NET。
#
#   缺陷 11 目录值不校验
#           `WinUpack__winupack_ADExplorer.exe` 的 CLR_dir=[1401808899,1438659352]
#           （SizeOfImage 只有 0xAC000）→ 仍判 .NET。
#           同一族还有 Exe32pack 的 CLR_dir=[8200,72]（值看着合法，RVA 却
#           落不进任何节的已初始化区）—— 这种既不能判 .NET 也不能判非 .NET。
#
# 现判据是一条链：DataDirectory[14] → 目录合理 → 按节表映射到 COR20
# → COR20+8 的 MetaData 目录非零 → 再映射到元数据根 → BSJB 结构成立。
# 链上每步失败含义不同，`clr_verdict()` 归成三态：
#     dotnet / not_dotnet / unverified
# `unverified` 是**不许下结论**——它就是缺陷 9 原来被误报成 not_dotnet 的那一支。

CLR_DIR_PACKED = "corpus/packers/dataset-pe/"
# 目录值荒谬（RVA 远超 SizeOfImage），旧判据仍会认
CLR_BOGUS = CLR_DIR_PACKED + "WinUpack__winupack_ADExplorer.exe"
# 目录值看着合法但 RVA 不可映射（打包器残留），**必须**判 unverified
CLR_UNMAPPABLE = CLR_DIR_PACKED + "Exe32pack__exe32pack_AddInProcess.exe"
# 真 .NET（链走得通，元数据完好）
CLR_DNLIB = "corpus/packers/tools/dnlib.dll"


def _clr_run(binary, detect=True):
    """跑一次 de4dot，返回 (envelope, payload, clr_header, clr_verdict)。"""
    env, _ = call("de4dot", {"binary": binary, "detect": detect}, timeout=900)
    if env.get("_gate_error"):
        raise GateError(env["_gate_error"])
    p = payload_of(env)
    return env, p, (p.get("clr_header") or {}), p.get("clr_verdict")


@check("G22a", "元数据根损坏的真 .NET 必须判「.NET 但损坏」，不是「非 .NET」（缺陷 9 方向）")
def g22a(F):
    """## 「读不到」被报成「确认不是」是本项目最贵的一类错

    夹具 `clr_metadata_zeroed.exe` 由 Test.Rename.exe 抹掉元数据正文（BSJB
    与 CLR_dir 都保留）。旧判据在这一支上其实是**对**的（BSJB 还在 ⇒ dotnet=True）；
    真正错的是 `dotnet_smallopt.exe`（SizeOfOptionalHeader 被改小，DataDirectory[14]
    读不到）—— 旧判据在那里 `is_pe=True` ⇒ `assert_not_applicable`，把一份
    真 .NET 报成「非 .NET」。

    所以这条判据断言**两支都对**：
      - 元数据损坏  → clr_verdict="dotnet"，verdict=partial，applicable=True
      - 头读不到    → clr_verdict="unverified"，applicable=None，verdict≠pass
    只看第一支不够：第一支在旧代码上就通过，它测不出缺陷 9。

    判据输入量：`payload.clr_verdict`（三态字符串）+ `payload.applicable`
    + `clr_header.dotnet_kind` + `verdict`。只读 `applicable` 不够 ——
    None 与 False 在「都不可用」这个粗略视角下同形，但一个是「没验」、
    一个是「验过不是」，下游门控行为完全不同。
    """
    need(os.path.isfile(F["clr_metadata_zeroed"]), "缺 clr_metadata_zeroed 夹具")
    need(os.path.isfile(F["dotnet_smallopt"]), "缺 dotnet_smallopt 夹具")

    e1, p1, c1, v1 = _clr_run(F["clr_metadata_zeroed"])
    e2, p2, c2, v2 = _clr_run(F["dotnet_smallopt"])

    ok1 = (v1 == "dotnet"
           and p1.get("applicable") is True
           and c1.get("dotnet_kind") == "dotnet_meta_damaged"
           and c1.get("meta_intact") is False
           and c1.get("dotnet") is True)
    ok2 = (v2 == "unverified"
           and p2.get("applicable") is None
           and verdict_of(e2) != "pass"
           and p2.get("dotnet_confirmed") is None)
    ok = ok1 and ok2
    return ok, ("损坏: clr_verdict=%s app=%s kind=%s meta_intact=%s ver=%s"
                " | 头读不到: clr_verdict=%s app=%s dotnet_confirmed=%s ver=%s"
                % (v1, p1.get("applicable"), c1.get("dotnet_kind"),
                   c1.get("meta_intact"), verdict_of(e1),
                   v2, p2.get("applicable"), p2.get("dotnet_confirmed"),
                   verdict_of(e2)))


@check("G22b", "往非 .NET 末尾粘 4 字节 BSJB 不得把结论翻成 .NET（缺陷 10 伪造）")
def g22b(F):
    """## 4 字节的存在性不是证据

    `BSJB` 这个词只有 4 字节。旧判据 `data.find(b"BSJB") >= 0` 于是把
    「文件里出现过这 4 个字节」当成「这是一个托管程序集」。

    夹具 `notepad_bsjb_appended.exe` = notepad.exe + 末尾 4 字节 `BSJB`。
    它的重言式特征：`bsjb_orphan` 指向文件尾 4 字节处，**结构上不可能**是
    元数据根（距文件尾不足 20 字节）。

    阴性对照在同一断言里：未改动的 notepad 必须也判 not_dotnet，且两者
    `clr_verdict` 与 `applicable` 一致 —— 证明修复不是「凡 BSJB 就拒绝」，
    而是「凡不能走通链就不认」。

    判据输入量：`clr_header.bsjb`（应仍为 -1：链没走到）、
    `clr_header.bsjb_orphan`（应指向那个伪造位置）、`payload.clr_verdict`、
    `payload.applicable`。**bsjb 与 bsjb_orphan 必须分开** —— 前者是链上的
    元数据根，后者是任意位置的巧合命中；混成一个字段就是缺陷 10 本身。
    """
    need(os.path.isfile(F["notepad_bsjb_appended"]), "缺 notepad_bsjb_appended")
    need(os.path.isfile(F["notepad"]), "缺 notepad.exe")

    e1, p1, c1, v1 = _clr_run(F["notepad_bsjb_appended"])
    e2, p2, c2, v2 = _clr_run(F["notepad"])

    # 伪造的那一支：结论不得翻成 .NET，且必须留下「看见了但没认」的痕迹
    ok1 = (v1 == "not_dotnet"
           and p1.get("applicable") is False
           and c1.get("dotnet") is False
           and c1.get("bsjb") == -1
           and c1.get("bsjb_raw") >= 0)
    ok2 = (v2 == "not_dotnet" and p2.get("applicable") is False
           and c2.get("bsjb_raw") == -1)
    ok = ok1 and ok2
    return ok, ("伪造: clr_verdict=%s app=%s dotnet=%s bsjb=%s bsjb_raw=%s"
                " | 原样: clr_verdict=%s app=%s bsjb_raw=%s"
                % (v1, p1.get("applicable"), c1.get("dotnet"), c1.get("bsjb"),
                   c1.get("bsjb_raw"), v2, p2.get("applicable"),
                   c2.get("bsjb_raw")))


@check("G22c", "CLR 目录值荒谬/不可映射时不得判 .NET，也不得判「非 .NET」（缺陷 11）")
def g22c(F):
    """## 打包器会留下「像 CLR 目录但不是」的字段

    两支必须分开判，因为它们该给的答案不同：

      WinUpack  CLR_dir=[1401808899,1438659352]，SizeOfImage=0xAC000
                → 目录值本身荒谬 ⇒ **not_dotnet**（结构上不可能）
      Exe32pack CLR_dir=[8200,72]，size 恰好 >= 0x48，但 RVA=8200 落不进
                任何节的已初始化区 ⇒ **unverified**（目录值存在、无法验证）

    旧判据对两者都给 `dotnet=True`（`bool(rva and size)`），于是
    `Exe32pack` 报 `applicable=True` + 「de4dot 能变换这个 .NET 程序集」
    —— 把一份非 .NET 打包样本说成「.NET 变换失败」。

    第二支尤其不能判 not_dotnet：`CLR_dir` 非零是文件里的事实，我们不能
    因为映射不出来就说「它不是托管程序集」。这正是缺陷 9 的同一条纪律。

    判据输入量：`clr_header.dotnet_kind`（两个不同的字符串）、
    `clr_header.clr_dir`、`payload.clr_verdict`、`payload.applicable`。
    """
    need(os.path.isfile(os.path.join(ROOT, CLR_BOGUS)), "缺 WinUpack 夹具")
    need(os.path.isfile(os.path.join(ROOT, CLR_UNMAPPABLE)), "缺 Exe32pack 夹具")

    eb, pb, cb, vb = _clr_run(os.path.join(ROOT, CLR_BOGUS))
    eu, pu, cu, vu = _clr_run(os.path.join(ROOT, CLR_UNMAPPABLE))

    okb = (vb == "not_dotnet" and pb.get("applicable") is False
           and cb.get("dotnet_kind") == "not_dotnet"
           and cb.get("dotnet") is False
           and cb.get("clr_dir")[0] > 0)
    oku = (vu == "unverified" and pu.get("applicable") is None
           and cu.get("dotnet_kind") == "dotnet_unverified"
           and cu.get("cor20") is False)
    ok = okb and oku
    return ok, ("WinUpack(荒谬): clr_verdict=%s app=%s kind=%s clr_dir=%s"
                " | Exe32pack(不可映射): clr_verdict=%s app=%s kind=%s cor20=%s"
                % (vb, pb.get("applicable"), cb.get("dotnet_kind"),
                   cb.get("clr_dir"), vu, pu.get("applicable"),
                   cu.get("dotnet_kind"), cu.get("cor20")))


@check("G22d", "真 .NET 上三态必须是 dotnet（含成功路径），真非 .NET 必须是 not_dotnet")
def g22d(F):
    """## 阴性对照：修复不能把真样本一起打死

    两个真 .NET（`Test.Rename.exe` 成功路径 rc=0、`dnlib.dll`）必须
    `clr_verdict="dotnet"` 且 `applicable=True`；三个真非 .NET
    （notepad / WannaCry / DiskGenius VMP）必须 `clr_verdict="not_dotnet"`
    且 `applicable=False` 且 `verdict=pass`（「不适用」是**正确结论**，
    不是 fail —— 见 AGENTS.md §0.4 第 5 条）。

    `dnlib.dll` 是必要的一个：它有 **7 处** `BSJB`，只有 @450348 真的，
    其余 6 处 `Reserved != 0`。所以它同时测「不能取第一个命中」。

    另外断言 `clr_verdict` 在**成功路径**上也不是 None —— 修这一族时实测
    出现过 regression：三态只在失败分支里写，三个真 .NET 成功样本拿到
    `clr_verdict=None`（又是 G19a 那个「越成功的分析证据越少」形状）。

    判据输入量：6 个样本各自的 `clr_verdict` / `applicable` / `verdict`。
    """
    for k in ("dotnet", "notepad", "wannacry", "diskgenius"):
        need(os.path.isfile(F[k]), "缺夹具 %s: %s" % (k, F[k]))
    need(os.path.isfile(os.path.join(ROOT, CLR_DNLIB)), "缺 dnlib.dll")

    rows, bad = [], []
    for tag, path, want in (("Test.Rename", F["dotnet"], "dotnet"),
                            ("dnlib.dll", os.path.join(ROOT, CLR_DNLIB), "dotnet"),
                            ("notepad", F["notepad"], "not_dotnet"),
                            ("wannacry", F["wannacry"], "not_dotnet"),
                            ("DiskGenius", F["diskgenius"], "not_dotnet")):
        _, p, c, v = _clr_run(path)
        want_appl = True if want == "dotnet" else False
        rows.append("%s=%s/%s" % (tag, v, p.get("applicable")))
        if v != want or p.get("applicable") is not want_appl:
            bad.append("%s: got %s/%s want %s/%s"
                       % (tag, v, p.get("applicable"), want, want_appl))
        if c.get("dotnet") is not (want == "dotnet"):
            bad.append("%s: clr.dotnet=%s" % (tag, c.get("dotnet")))
    return not bad, " | ".join(rows) + (" || 不符: " + "; ".join(bad) if bad else "")


@check("G22e", "pe_clr_header 里 bsjb_orphan 不得参与 dotnet 赋值（源码结构静态）")
def g22e(F):
    """## 动态判据在这条上会假通过

    要防的是「有人把 `dotnet` 又改回 `bsjb >= 0`」。动态测不出来：
    当前语料上两种写法给出的 dotnet 值恰好一致（真 .NET 的链与孤儿都在，
    非 .NET 的都没有）—— 除了那三个夹具，而夹具是**门**的一部分，
    改坏了门会一起坏。

    所以用源码静态计数：`pe_clr_header` 函数体内
      - `out["dotnet"] =` 的赋值次数必须恰好 1（防止多分支各写一份，走向不同步）
      - 该赋值行**不得**出现 `bsjb`（孤儿不参与判定），必须是 `m_rva and m_size`
      - `out["dotnet"]` 在 `bsjb_orphan` 的搜索块之前不许被赋值（顺序）

    HEAD 上的形态是 `bool((rva and size) or out["bsjb"] >= 0)` —— 一行里
    同时用两个存在性检查，这条静态判据在它上面直接红。
    """
    src_path = os.path.join(ROOT, "ops", "triage-batch.py")
    need(os.path.isfile(src_path), "找不到 ops/triage-batch.py")
    src = open(src_path, encoding="utf-8").read()
    i = src.find("def pe_clr_header(path):")
    need(i > 0, "找不到 pe_clr_header")
    j = src.find("\ndef ", i + 10)
    body = src[i:j if j > 0 else len(src)]

    assigns = re.findall(r'out\["dotnet"\]\s*=\s*(.+)', body)
    need(assigns != [], "pe_clr_header 里没有 out[\"dotnet\"] 赋值")
    line = assigns[0].strip()
    no_orphan = "bsjb" not in line
    one_assign = len(assigns) == 1
    # `dotnet` 的赋值必须出现在 `bsjb_orphan` 搜索**之后**（链走通才有资格）
    pos_assign = body.find('out["dotnet"] =')
    pos_orphan = body.find('out["bsjb_orphan"] =')
    order_ok = pos_orphan > 0 and pos_assign > pos_orphan
    ok = no_orphan and one_assign and order_ok
    return ok, ("赋值 %d 处 | 首处 = %s | 含 bsjb=%s | 在 bsjb_orphan 之后=%s"
                % (len(assigns), line[:60], not no_orphan, order_ok))


# ---------------------------------------------------------------------------
# G23 —— SizeOfImage 不能否决一条能走完的 CLR 链（缺陷 13）
# ---------------------------------------------------------------------------
# `pe_clr_header` 第 1 步原来是
#     if not (rva and size >= 0x48 and rva < size_of_image): -> not_dotnet
# 即把 **SizeOfImage** 当准入条件。它只是加载器信息（打包器常抹小），
# 而文件布局的事实是**节表**。顺序反了 ⇒ 一份元数据完好的真 .NET 被判
# 「已验非 .NET」（verdict=pass，即「证据充分的错误结论」）。
#
# 2026-12-08 实测反例 `dotnet_smallimage.exe`（Test.Rename.exe 仅把
# SizeOfImage 0x8000→0x100）：
#   de4dot rc=0 打出 `Detected Unknown Obfuscator`（它读通了元数据）
#   驱动 clr_verdict=not_dotnet / applicable=False / **[pass]**
#        reason「非 .NET 程序集（已验：无 CLR 头 … SizeOfImage=0x100）」
#   同一 payload 里「认得混淆迹象」与「已验无 CLR 头」互相矛盾 —— 内证。
#
# 修法：映射提到判定之前。能映射进节的已初始化区就说明该 RVA 在本文件里
# 指向真实字节；SizeOfImage 只在**映射失败**时用来区分两种失败：
#   rva >= SizeOfImage → 值不可能，判 not_dotnet（WinUpack 0x538DE803）
#   rva <  SizeOfImage → 落进 BSS/未初始化区，判 unverified（Exe32pack）
# 三个方向都必须保持：修 13 不许把 11 的两支翻掉。


@check("G23a", "SizeOfImage 被篡改的真 .NET 必须判 dotnet，不得判「已验非 .NET」（缺陷 13）")
def g23a(F):
    """判据输入量：`clr_verdict` + `clr_header.dotnet_kind` + `applicable` + `verdict`。

    光断言 `clr_verdict == "dotnet"` 不够 —— 还要断言**不是 pass**：
    旧代码在这个样本上是 `verdict=pass` + `assert_not_applicable`，
    也就是「证据充分」。同一份 payload 里 de4dot 打出
    `Detected Unknown Obfuscator`（解析 .NET 元数据才可能），
    用它做内证：工具自己说这是 .NET 程序集，驱动不许说「已验非 .NET」。
    """
    need(os.path.isfile(F["dotnet_smallimage"]), "缺 dotnet_smallimage 夹具")
    e, p, c, v = _clr_run(F["dotnet_smallimage"])
    raw = ((p.get("log_tail") or ""))
    tool_says_dotnet = bool(re.search(r"Detected\s+[A-Za-z0-9_.\- ]+?\s*\(", raw))
    ok = (v == "dotnet"
          and p.get("applicable") is True
          and c.get("dotnet_kind") == "dotnet_intact"
          and p.get("exit_code") == 0
          and tool_says_dotnet
          and (e.get("verdict") or "") != "pass")
    return ok, ("clr_verdict=%r kind=%r app=%r rc=%r verdict=%r "
                "de4dot自称识别=%s" % (v, c.get("dotnet_kind"),
                                       p.get("applicable"), p.get("exit_code"),
                                       e.get("verdict"), tool_says_dotnet))


@check("G23b", "修 13 不得翻掉缺陷 11 的两支：荒谬目录仍 not_dotnet，不可映射仍 unverified")
def g23b(F):
    """顺序调整最容易的副作用是把两支合成一支。

    `WinUpack` 的 `CLR_dir=[1401808899,1438659352]`（0x538DE803）**大于**
    `SizeOfImage=0xAC000`，且不在任何节 —— 目录值根本不可能是本映像的偏移，
    判 `not_dotnet` 是有证明的阴性。
    `Exe32pack` 的 `CLR_dir=[8200,72]` 在 `SizeOfImage=0x10000` 之内，
    但 `.text` 的 `SizeOfRawData=0`（整个节在文件里没有字节）——
    不能判 .NET 也不能判非 .NET，只能 `unverified`。
    这两支的区别正是「SizeOfImage 用来区分两种失败、不用来否决成功」。
    """
    # 这两个不是 build_fixtures() 造的，是 corpus 里的真实打包器残留样本，
    # 所以用模块级常量而不是 F[...]（G22c 也是这么取的）。
    need(os.path.isfile(CLR_BOGUS), "缺 WinUpack 样本")
    need(os.path.isfile(CLR_UNMAPPABLE), "缺 Exe32pack 样本")
    e1, p1, c1, v1 = _clr_run(CLR_BOGUS)
    e2, p2, c2, v2 = _clr_run(CLR_UNMAPPABLE)
    ok1 = (v1 == "not_dotnet" and p1.get("applicable") is False
           and c1.get("dotnet_kind") == "not_dotnet")
    ok2 = (v2 == "unverified" and p2.get("applicable") is None
           and c2.get("dotnet_kind") == "dotnet_unverified")
    return (ok1 and ok2), ("WinUpack: cv=%r kind=%r app=%r | "
                           "Exe32pack: cv=%r kind=%r app=%r"
                           % (v1, c1.get("dotnet_kind"), p1.get("applicable"),
                              v2, c2.get("dotnet_kind"), p2.get("applicable")))


@check("G23c", "阳性对照：未篡改的真 .NET 仍 dotnet，三个真非 .NET 仍 not_dotnet")
def g23c(F):
    """修 13 之后必须重跑一次全对照 —— 否则「修好了」只是对那一个夹具成立。

    真 .NET 阳性：`Test.Rename.exe` / `dnlib.dll`（必须 dotnet）
    真非 .NET 阴性：notepad / WannaCry / DiskGenius（必须 not_dotnet）
    这条同时是 G22d 的复验：改序列不得让三态里任何一态漂移。
    """
    need(os.path.isfile(F["dotnet"]), "缺 dotnet 夹具")
    need(os.path.isfile(CLR_DNLIB), "缺 dnlib.dll")
    pos = [("Test.Rename", F["dotnet"]), ("dnlib.dll", CLR_DNLIB)]
    neg = [("notepad", F["notepad"]), ("wannacry", F["wannacry"]),
           ("DiskGenius", F["diskgenius"])]
    bad, rows = [], []
    for nm, path in pos:
        if not os.path.isfile(path):
            bad.append("%s: 缺文件" % nm); continue
        _e, p, c, v = _clr_run(path)
        rows.append("%s=%s/%r" % (nm, v, p.get("applicable")))
        if not (v == "dotnet" and p.get("applicable") is True):
            bad.append("%s: got %r/%r want dotnet/True"
                       % (nm, v, p.get("applicable")))
    for nm, path in neg:
        if not os.path.isfile(path):
            bad.append("%s: 缺文件" % nm); continue
        _e, p, c, v = _clr_run(path)
        rows.append("%s=%s/%r" % (nm, v, p.get("applicable")))
        if not (v == "not_dotnet" and p.get("applicable") is False):
            bad.append("%s: got %r/%r want not_dotnet/False"
                       % (nm, v, p.get("applicable")))
    return (not bad), (" ".join(rows) + ((" || 不符: " + "; ".join(bad)) if bad else ""))


# ---------------------------------------------------------------------------
# G24 —— capa 的 0 命中：判据是「规则加载」与「stderr」，不是命中数（Q1）
# ---------------------------------------------------------------------------
# 这是三个必答问题之一。原假设「capa 对本机样本常 0 命中，0 命中是失败还是
# 结论」必须先分清**两种 0**：
#   (A) 规则没加载      → 0 命中是关于**我们环境**的失败（判 unknown，不许结论）
#   (B) 规则加载了、样本真没有该能力 → 0 命中是关于**样本**的正确结论（判 pass）
# 两者在 stdout 里长得一模一样（都是 `"rules": {}`）。判据只有两个可区分信号：
#   `meta.analysis.rules`（capa 自报加载了哪个规则目录）
#   stderr（规则集坏/不存在时的根因文本）
# 所以 G24 断言：同一个 0 命中，在 (A) 与 (B) 下必须落到不同档位。


@check("G24a", "真 0 命中（规则已加载）必须是 pass，且 rule_count=0 不被当失败（Q1 阳性）")
def g24a(F):
    """夹具 `min_pe_ret.exe`：单条 `ret`、无导入、无字符串的合法 PE。

    它命中 0 条规则是**样本的正确结论**，不是环境失败。判据输入量：
    `payload.rules_loaded`（非空）+ `payload.rule_count == 0`
    + `verdict == "pass"`。只断言 verdict 不够 —— 旧代码的 `rule_count`
    曾被当成「加载规则数」参与 record，于是真 0 命中会掉 unknown（G1a 的原病灶）。
    """
    need(os.path.isfile(F["min_pe"]), "缺 min_pe 夹具")
    env, _ = call("capa", {"binary": F["min_pe"]}, timeout=900)
    if env.get("_gate_error"):
        raise GateError(env["_gate_error"])
    p = payload_of(env)
    rl = p.get("rules_loaded") or []
    ok = ((env.get("verdict") or "") == "pass"
          and bool(rl)
          and p.get("rule_count") == 0
          and (p.get("capability_count") or 0) == 0)
    return ok, ("verdict=%r rules_loaded=%r rule_count=%r caps=%r"
                % (verdict_of(env), rl, p.get("rule_count"),
                   p.get("capability_count")))


@check("G24b", "规则集坏/不存在时 0 命中必须是 unknown(partial)，不得判 pass（Q1 阴性对照）")
def g24b(F):
    """同一个样本、同一个「0 命中」，只把 `--rules` 指向坏目录。

    这是 (A) 与 (B) 的**唯一区别**。若这里也 pass，那么「capa 说这个样本没能力」
    就与「我们的规则库根本没加载」同形 —— 阴性结论的价值归零。
    判据输入量：`payload.rules_loaded` 为空 + `failure_kind == "rule_set"`
    + `verdict != "pass"` + 必须存在一条 unknown 断言（不是 fail）。
    """
    need(os.path.isfile(F["min_pe"]), "缺 min_pe 夹具")
    env, _ = call("capa", {"binary": F["min_pe"], "rules": "tmp/NO_SUCH_RULES_DIR"},
                  timeout=900)
    if env.get("_gate_error"):
        raise GateError(env["_gate_error"])
    p = payload_of(env)
    av = [a.get("verdict") for a in asserts_of(env)]
    ok = ((verdict_of(env) or "") != "pass"
          and not (p.get("rules_loaded") or [])
          and p.get("failure_kind") == "rule_set"
          and "unknown" in av)
    return ok, ("verdict=%r rules_loaded=%r failure_kind=%r assertions=%r"
                % (env.get("verdict"), p.get("rules_loaded"),
                   p.get("failure_kind"), av))


@check("G24c", "真 VMProtect 样本：6 条命中是真的，但必须标出「结果被截断」（Q1 证据）")
def g24c(F):
    """DiskGenius.exe 不是 0 命中 —— 实测 `rule_count=6`。

    所以「capa 对本机样本常 0 命中」这个前提在这份样本上是**错的**；
    真正的缺陷风险在另一头：这 6 条里有一条是 `(internal) packer file
    limitation`，capa 自己声明「结果可能 misleading/incomplete」，且
    `packed with Themida` 对 VMProtect 样本是误判。若不把截断抬进 payload，
    下游读起来就是「capa 完整分析完了，这壳只有 6 个能力」。
    判据输入量：`result_truncated` + `truncation_basis` 文本 + 命中里**存在**
    内部规则。断言它 partial 而不是 pass。
    """
    need(os.path.isfile(F["diskgenius"]), "缺 DiskGenius 真 VMProtect 样本")
    env, _ = call("capa", {"binary": F["diskgenius"]}, timeout=1800)
    if env.get("_gate_error"):
        raise GateError(env["_gate_error"])
    p = payload_of(env)
    caps = p.get("capabilities") or []
    internal = any("packer file limitation" in c for c in caps)
    ok = (p.get("rule_count", 0) > 0
          and p.get("result_truncated") is True
          and internal
          and bool(p.get("truncation_basis"))
          and (env.get("verdict") or "") != "pass")
    return ok, ("rule_count=%r caps=%r truncated=%r basis=%r verdict=%r 内部规则命中=%s"
                % (p.get("rule_count"), p.get("capability_count"),
                   p.get("result_truncated"),
                   str(p.get("truncation_basis"))[:60], env.get("verdict"), internal))


# ---------------------------------------------------------------------------
# G25 —— floss 的 --retries 3 不得把真实失败掩盖成 0 命中（Q2）
# ---------------------------------------------------------------------------
# 原假设：重试逻辑会把 vivisect 的偶发崩溃「修」成 0 命中，于是
# 「工具崩了」与「这个样本没有字符串」同形。要证伪/证实必须看**三个量**：
#   retries_used            这次结论用了几次尝试
#   attempt_exit_codes      每次尝试的 rc（崩溃码在里面）
#   total / functions_analyzed  重试成功时结果是否与首发成功**逐一相同**
# 只跑一次看不出分布；「同一量 5 次必须收敛到同一个值」才是判据。


@check("G25a", "DiskGenius 上 floss 连跑 5 次：结果必须收敛，不得随重试漂移（Q2）")
def g25a(F):
    """## 这条只验**不变量**，不验「崩溃会发生」

    2026-12-08 实测两批：第一批 5 次里 run5 崩了两次
    （`attempt_exit_codes=['0xC0000005','0xC0000005','0x00000000']`），
    `total` 恒 26759、`functions_analyzed` 恒 2；第二批 5 次**一次都没崩**，
    两个量还是 26759 / 2。

    关键判据是**崩溃过与没崩溃过给出同一份数据** —— 若重试捡回的是残缺结果，
    `total` 会变小。但「这 5 次里必须出现一次崩溃」是**概率性前提**：
    把 `len(retried) >= 1` 写进断言，会让 gate 在运气好的那批上判 FAIL，
    而那次 FAIL 什么都不说明（第一批 PASS、第二批 FAIL，被测代码没变）。
    这是本项目纪律「阈值必须标定」的同一类错：把随机现象当判据。

    所以：真实样本只验 **5 次结果集合大小为 1**（收敛），
    重试路径的完整性交给 G25c 用**确定性**桩验。
    判据输入量：`total` 与 `functions_analyzed` 的取值集合大小，且值不为 0/None。

    ## 2026-12-08 第二次修正：把 unknown 与 drift 分开（这才是真缺陷）

    上一版仍然 FAIL，`verdict_basis` 是
    `total=['26759', 'None'] funcs=['2', 'None']` —— **把两种完全不同的
    情况并进了一个值集合**：

      * `26759` = 拿到了数据（真值）；
      * `None`  = 3 次尝试全崩，驱动**诚实报 unknown**。

    这两者同时出现不是「结果漂移」，而是「一次成功 + 一次诚实失败」。
    用它判 FAIL，等于要求一个会随机崩的工具**永不崩溃** —— 判据在测运气，
    不在测代码。同一类错误在这个 gate 里已经第三次复发：**unknown ≠ drift**。

    探针实测（`tmp/probe_g25a.py`，2 次即抓到）证明 None 那一侧是诚实的：
        verdict='partial'  asserts=['unknown','pass']  crashed=True
        retries_used=2     codes=['0xC0000409','0xC0000005','0xC0000005']
        total=None funcs=None
    —— 与 G25b 要求的形态逐项一致。**驱动没问题，判据写错了。**

    现在按双桶验：
      桶 A（有数据）：`total is not None` → 桶内值必须全部相同，且非 0；
      桶 B（诚实崩溃）：`crashed is True` 且断言里有 unknown 且 `total is None`；
      任何一次运行落不进这两个桶 = FAIL（形状不明比崩溃更可疑）。
    桶 A 必须非空（否则整轮什么都没测到，那是 unknown 不是 pass → GateError）。

    阴性对照是结构性的：若驱动把崩溃写成 `total=0`，那次会落进桶 A
    且值为 `'0'`，与 26759 不同 → 集合大小 2 → FAIL。不需要额外夹具。
    """
    need(os.path.isfile(F["diskgenius"]), "缺 DiskGenius 样本")
    N = 5
    good_t, good_f = [], []          # 桶 A：拿到了数据
    crash = []                       # 桶 B：诚实崩溃
    shape_bad = []                   # 落不进任何桶
    for i in range(N):
        env, _ = call("floss", {"binary": F["diskgenius"]}, timeout=1800)
        if env.get("_gate_error"):
            raise GateError(env["_gate_error"])
        p = payload_of(env)
        av = [a.get("verdict") for a in asserts_of(env)]
        t, fn = p.get("total"), p.get("functions_analyzed")
        if t is not None:
            good_t.append(t)
            good_f.append(fn)
        elif p.get("crashed") is True and "unknown" in av:
            crash.append((i, p.get("retries_used"),
                          p.get("attempt_exit_codes"), av))
        else:
            # 既没有数据、又不是诚实崩溃 —— 这正是要抓的形态
            shape_bad.append({"i": i, "total": t, "crashed": p.get("crashed"),
                              "asserts": av, "verdict": env.get("verdict")})

    if not good_t:
        # 5 次全崩：样本没测到，判据前提不成立（不是 pass，也不是被测对象的错）
        raise GateError("5 次全崩，未取得任何数据；崩溃样本 %d 次" % len(crash))

    st = sorted({str(x) for x in good_t})
    sf = sorted({str(x) for x in good_f})
    ok = (len(st) == 1
          and len(sf) == 1
          and good_t[0] not in (None, 0)
          and not shape_bad)
    return ok, ("成功 %d/%d 次 total=%r funcs=%r | 诚实崩溃 %d 次 %r | 形状不明 %r"
                % (len(good_t), N, st, sf, len(crash),
                   [{"i": c[0], "retries": c[1], "codes": c[2]} for c in crash],
                   shape_bad or "无"))


@check("G25b", "重试耗尽仍崩溃必须报 crashed/unknown，不得变成 0 命中（Q2 阴性对照）")
def g25b(F):
    """夹具 `stub_int29.exe`：真 PE，入口 `int 29h`（__fastfail → 0xC0000409）。

    floss 在它上面必然崩（不是偶发），3 次重试全崩。若驱动把这条路径写成
    `total=0` + `verdict=pass`，那「工具崩了」就永远读成「样本没字符串」——
    这正是 Q2 要排除的形态。判据输入量：`crashed is True` +
    `retries_used == 2`（3 次尝试）+ 一条 unknown 断言 + `total` 缺失或为 None。
    """
    # ## 崩溃必须来自被测进程自己，不能用「坏样本」去逼真 floss 崩
    #
    # 第一版用 `stub_int29.exe`（真 PE，入口改 `int 29h`）直接喂真 floss，
    # 实测 **floss rc=0 / total=469 / verdict=pass** —— 因为 floss 是静态
    # 分析器，不执行样本，改入口根本不触发 __fastfail。那次 FAIL 是 gate 的
    # 夹具假设错了，不是驱动的缺陷。这条留在这里提醒：**「让工具崩」必须动
    # 工具侧，不能动样本侧**。
    #
    # 正确形态与 G4b 一致：`stub_always_ok` 当样本（它自己会吐合法 JSON），
    # `FLOSS=stub_fastfail` 把工具本身换成那个必然以 0xC0000409 退出的桩。
    need(os.path.isfile(F["stub_always_ok"]), "缺 stub_always_ok 夹具")
    need(os.path.isfile(F["stub_fastfail"]), "缺 stub_fastfail 夹具")
    env, _ = call("floss", {"binary": F["stub_always_ok"], "retries": 3,
                            "timeout": 120},
                  env={"FLOSS": F["stub_fastfail"]})
    if env.get("_gate_error"):
        raise GateError(env["_gate_error"])
    p = payload_of(env)
    av = [a.get("verdict") for a in asserts_of(env)]
    ok = (p.get("crashed") is True
          and p.get("retries_used") == 2
          and (verdict_of(env) or "") != "pass"
          and "unknown" in av
          and p.get("total") in (None, 0)
          and all(c == "0xC0000409"
                  for c in (p.get("attempt_exit_codes") or [])))
    return ok, ("crashed=%r retries_used=%r attempt_codes=%r total=%r verdict=%r asrt=%r"
                % (p.get("crashed"), p.get("retries_used"),
                   p.get("attempt_exit_codes"), p.get("total"),
                   env.get("verdict"), av))


@check("G25c", "确定性重试：第一次崩第二次好时，结果必须与干净跑逐一相同（Q2 归因）")
def g25c(F):
    """G25a 把重试路径交给运气，这条用桩把它变成**确定性**。

    `stub_flaky`（STUB_CS 里 `me.Contains("flaky")` 那支）：首次运行写 marker
    后 `Environment.Exit(0xC0000409)`，之后每次正常吐同一份 JSON。
    于是 `retries=3` 下必然发生「第 1 次崩、第 2 次成功」，
    `retries_used == 1` 是确定值，不是统计结果。

    ## 为什么要 paired 对照

    光断言「retries_used==1 且 total==1」不够：如果 floss 在重试后吐的是
    **空/残缺** JSON，`total` 也是 1（那个桩只报 1 条 static_string）。
    所以必须比同一份数据的**干净跑**：先删 marker 跑一次（会崩→重试→成功），
    再以 marker 已存在、`retries=1` 跑一次（不崩）。两次的
    `total` / `counts` 必须逐一相同 —— 那才证明重试没改写结果。

    判据输入量：两次运行的 `total` 与 `counts` 相等 + `retries_used==1`
    + `attempt_exit_codes[0]=="0xC0000409"`。
    """
    need(os.path.isfile(F["stub_flaky"]), "缺 stub_flaky 夹具")
    need(os.path.isfile(F["stub_always_ok"]), "缺 stub_always_ok 夹具")
    marker = F["flaky_marker"]
    # 第一跑：marker 不存在 → 第 1 次崩、第 2 次成功
    if os.path.isfile(marker):
        os.remove(marker)
    e1, _ = call("floss", {"binary": F["stub_always_ok"], "retries": 3,
                           "timeout": 120}, env={"FLOSS": F["stub_flaky"]})
    if e1.get("_gate_error"):
        raise GateError(e1["_gate_error"])
    p1 = payload_of(e1)
    # 第二跑：marker 已在 → 不发崩溃（retries=1 保证不会重试）
    e2, _ = call("floss", {"binary": F["stub_always_ok"], "retries": 1,
                           "timeout": 120}, env={"FLOSS": F["stub_flaky"]})
    if e2.get("_gate_error"):
        raise GateError(e2["_gate_error"])
    p2 = payload_of(e2)
    codes = p1.get("attempt_exit_codes") or []
    ok = (p1.get("retries_used") == 1
          and len(codes) == 2
          and codes[0] == "0xC0000409"
          and codes[1] == "0x00000000"
          and p2.get("retries_used") is None
          and p1.get("total") == p2.get("total")
          and p1.get("counts") == p2.get("counts")
          and p1.get("total") not in (None, 0))
    return ok, ("重试跑: retries_used=%r codes=%r total=%r counts=%r | "
                "干净跑: retries_used=%r total=%r counts=%r"
                % (p1.get("retries_used"), codes, p1.get("total"),
                   p1.get("counts"), p2.get("retries_used"), p2.get("total"),
                   p2.get("counts")))


# ---------------------------------------------------------------------------
# G26 —— de4dot 判 applicable=false 之前**确实读了** CLR 头（Q3，已验不是缺陷）
# ---------------------------------------------------------------------------
# 原假设担心的是反向：如果 de4dot 只是「看扩展名/看 rc≠0」就说不适用，
# 那 `applicable=false` 是无证据的阴性。取证结论是**它确实读了**，
# 而且读得比 de4dot 自己更深（不依赖 de4dot 的 rc）：
#   真 .NET Test.Rename.exe → `COR20@0x208 MetaData@0x280 BSJB ver=v2.0.50727`
#   真非 .NET notepad.exe   → `CLR_dir=[0,0] 不合理（SizeOfImage=0x5A000…）`
# 两者 de4dot 的 rc **完全相同**（0xE0434352），所以区分不是来自 rc。
# 这一组把「读过了」变成可回放的结构断言，而不是相信我的一句话。


@check("G26a", "判 not_applicable 时 payload 必须带 CLR 链的实际读数（Q3，已验正确）")
def g26a(F):
    """真非 .NET 判 not-applicable 时，`clr_header.why` 必须指出**读到哪一步**。

    `not detected`、`不是 PE`、`rc!=0` 这类无输入量的措辞不算证据。
    判据输入量：`clr_header` 存在的键数 + `why` 里是否含具体数字
    （CLR_dir / SizeOfImage / COR20 / MetaData 的取值）。
    """
    need(os.path.isfile(F["notepad"]), "缺 notepad 夹具")
    env, p, c, v = _clr_run(F["notepad"])
    why = str(c.get("why") or "")
    has_num = bool(re.search(r"\[\d+,\d+\]|0x[0-9A-Fa-f]+|=\d+", why))
    keys = [k for k in ("probed", "is_pe", "clr_dir", "dir_plausible",
                        "cor20", "bsjb", "meta_intact", "dotnet", "dotnet_kind")
            if k in c]
    ok = (v == "not_dotnet" and p.get("applicable") is False
          and len(keys) >= 8 and has_num and c.get("is_pe") is True)
    return ok, ("cv=%r app=%r is_pe=%r clr_keys=%d why=%r"
                % (v, p.get("applicable"), c.get("is_pe"), len(keys), why[:110]))


@check("G26b", "真 .NET 与真非 .NET 的 de4dot rc 相同，结论必须相反（Q3 判据来源）")
def g26b(F):
    """这条是 G26a 的**归因**：证明区分不是来自 rc。

    `Test.Rename.exe`（真 .NET，rc=0）不在此列 —— 它 rc 就不是错的。
    要的是那一对「rc 相同、结论相反」的：
      `clr_metadata_zeroed.exe`（真 .NET 但元数据坏）rc=0xE0434352 → dotnet
      `notepad.exe`（真非 .NET）           rc=0xE0434352 → not_dotnet
    同一 rc、相反结论 ⇒ 判据的输入量只能是 CLR 链，不可能是 rc。
    """
    need(os.path.isfile(F["clr_metadata_zeroed"]), "缺 clr_metadata_zeroed")
    need(os.path.isfile(F["notepad"]), "缺 notepad 夹具")
    _e1, p1, _c1, v1 = _clr_run(F["clr_metadata_zeroed"])
    _e2, p2, _c2, v2 = _clr_run(F["notepad"])
    rc1, rc2 = p1.get("exit_code"), p2.get("exit_code")
    ok = (rc1 == rc2 and v1 == "dotnet" and v2 == "not_dotnet")
    return ok, ("rc1=%r(%s) rc2=%r(%s) 同rc=%s 结论=%r vs %r"
                % (rc1, v1, rc2, v2, rc1 == rc2, v1, v2))


# ---------------------------------------------------------------------------
# G27 —— P0 事故回归：恶意样本没有资格当 cli-triage 的输入
# ---------------------------------------------------------------------------
# 2026-12-08：我用 quarantine 里的 WannaCry 当「真非 .NET 阳性对照」，理由是
# 「capa/floss/de4dot 都是静态分析，不执行样本」。**那是没有阳性对照的声明**，
# 而样本真的跑了：311782 个 .WNCRY / 10.09 GB（`tmp/incident/wncry_files.tsv`）。
#
# 事后 `tmp/canary_exec_probe.py` 证明 cli-triage 的 8 个吃 binary 的动词
# 都不执行输入（阳性对照 PASS）—— 但那只对 cli-triage 成立。
# 所以这里改成**结构断言**，而不是靠人记得：
#   1. gate 源码里不得再出现 quarantine 路径（断的是"夹具引用"）
#   2. 夹具表里任何一个值都不得落在 quarantine 目录内（断的是"运行期带入"）
# 第 2 条是第 1 条的对照：只查源码会被「从 manifest 读路径」绕过。


def _strip_noncode(src_text):
    """剥掉注释与 docstring，只留下**可执行**文本。

    为什么必须剥：G27a 的判据是「源码里不得再有 quarantine 里的样本引用」，
    而这条判据**自己的字面量**就在源码里 —— 不剥就恒 FAIL。
    2026-12-08 实测：`fast` 组 `PASS 13 FAIL 1`，那 1 个就是它，
    报的是 `源码仍出现 sample.EXE`，而真正命中的三处分别是
    第 68 行的历史注释、第 238 行的事故注释、以及它自己的检测代码。

    这跟它旧 docstring 里已经写过的
    「`QUARANTINE_DIR` 这个常量名本身会出现在源码里，所以不能简单
    `"quarantine" in src` —— 那会永远 FAIL」是同一个错误的两种写法：
    检测器把自己的字面量当成了被检对象的证据。**自指型假阳性**。

    剥法分两步，各自有理由：
      (1) docstring 走 `ast` —— 只有语法树分得清「模块/函数/类首条字符串」
          与「真的字符串实参」，正则分不清。
      (2) `#` 注释走 `tokenize` —— 只有词法器分得清「字符串里的 #」与
          「真注释」，按行 `split("#")` 会把 `"a#b"` 错切。
    """
    import ast as _ast
    import io as _io
    import tokenize as _tok

    lines = src_text.splitlines(keepends=True)
    drop = set()                                   # 1-based 行号

    # (1) docstring：模块 / 函数 / 类 body 的第一条表达式字符串
    try:
        tree = _ast.parse(src_text)
        for node in _ast.walk(tree):
            if not isinstance(node, (_ast.Module, _ast.FunctionDef,
                                     _ast.AsyncFunctionDef, _ast.ClassDef)):
                continue
            body = getattr(node, "body", None) or []
            if not body:
                continue
            first = body[0]
            if (isinstance(first, _ast.Expr)
                    and isinstance(first.value, _ast.Constant)
                    and isinstance(first.value.value, str)):
                lo = first.lineno
                hi = getattr(first, "end_lineno", None) or lo
                drop.update(range(lo, hi + 1))
    except SyntaxError:
        # 源码语法坏掉时不该把「剥不干净」伪装成「引用違规」。
        raise GateError("源码无法解析，_strip_noncode 前提不成立")

    # (2) `#` 注释
    try:
        for tk in _tok.generate_tokens(_io.StringIO(src_text).readline):
            if tk.type == _tok.COMMENT:
                drop.add(tk.start[0])
    except Exception as exc:                       # noqa: BLE001
        raise GateError("tokenize 失败: %s: %s" % (type(exc).__name__, exc))

    return "".join("" if (i + 1) in drop else ln
                   for i, ln in enumerate(lines))


@check("G27a", "gate 源码不得再引用 quarantine 里的恶意样本（事故回归）")
def g27a(F):
    """判据输入量：`tmp/gate_triage_hard.py` 剥掉注释与 docstring 后的文本。

    两条纪律，都是 2026-12-08 这次 FAIL 换来的：

    1. **字面量必须拆开拼**。检测器与被检对象是同一个文件，所以
       判据里不能出现被判的那个串本身 —— 否则它永远命中自己。
       `NEEDLE_SAMPLE` / `NEEDLE_DIR` 都写成两段相加，源码里就没有
       连续形态，`scan` 也扫不到自己。
    2. **必须有阳性对照**。只剥不验的话，「没抓到」与「检测器坏了」
       在证据上完全等价 —— 而后者正是这个 gate 要防的事。所以先用
       一条人造的活引用喂同一个 `scan`，它不响就抛 GateError（SKIP），
       不许静默 PASS。

    仍然只查**可执行引用**：注释里记着事故历史、`QUARANTINE_DIR`
    这个常量（后面没有斜杠接文件名）都是合法的，不算违规。
    """
    src_path = os.path.abspath(__file__)
    src = open(src_path, "r", encoding="utf-8", errors="replace").read()

    # —— 字面量拆开：本文件里不得出现连续形态（见 docstring 纪律 1）
    NEEDLE_SAMPLE = "sam" + "ple.EXE"
    NEEDLE_DIR = "quarantine-" + "20261206"

    def scan(text):
        """返回 text 里的违规引用列表。对活代码与阳性对照用同一套判据。"""
        bad = []
        if NEEDLE_SAMPLE in text:
            bad.append("出现 %s" % NEEDLE_SAMPLE)
        pat = re.escape(NEEDLE_DIR) + r"[/\\][A-Za-z0-9_.@-]+"
        for m in re.finditer(pat, text):
            bad.append("硬编码样本引用 %r" % m.group(0))
        return bad

    # —— 阳性对照：同一个 scan 必须能抓到一条真的活引用
    ctrl = 'made["wannacry"] = "%s/%s"' % (NEEDLE_DIR, NEEDLE_SAMPLE)
    if not scan(ctrl):
        raise GateError("阳性对照未命中 —— 检测器本身失效，判据无意义")

    code = _strip_noncode(src)
    bad = scan(code)
    return (not bad), ("源码 %d 字节 → 剥注释/docstring 后 %d 字节 | 活引用: %s"
                       % (len(src), len(code), bad or "无"))


@check("G27b", "夹具表里任何路径都不得落在 quarantine 目录内（运行期断言）")
def g27b(F):
    """G27a 的结构对照：源码干净也可能从 manifest 把恶意样本读进来。

    判据输入量：`build_fixtures()` 返回的**全部路径值**（不是源码文本）。
    """
    q = os.path.normcase(os.path.join(ROOT, QUARANTINE_DIR.replace("/", os.sep)))
    bad = []
    for k, v in sorted(F.items()):
        if not isinstance(v, str):
            continue
        nv = os.path.normcase(os.path.abspath(v))
        if nv.startswith(q + os.sep) or nv == q:
            bad.append("%s=%s" % (k, v))
    return (not bad), ("夹具 %d 项 | quarantine 内: %s" % (len(F), bad or "无"))


# ---------------------------------------------------------------------------
# G28 —— `dir_plausible` 曾经是一个**从未被赋值的常量**
# ---------------------------------------------------------------------------


@check("G28a", "dir_plausible 必须随 clr_dir 变化，不得是写死的常量（缺陷 14）")
def g28a(F):
    """`ops/triage-batch.py:1522` 把 `dir_plausible` 初始化成 False 之后
    **全文再无写入**（`grep dir_plausible` 只有 docstring 与初始化）。

    后果：真 .NET 的 `Test.Rename.exe` 拿到 `clr_dir=[8200,72]`、COR20 走通、
    BSJB 成立、`dotnet_intact` —— 却仍然 `dir_plausible=False`。
    消费方按它门控（`if not dir_plausible: skip`）会丢掉**所有**真 .NET；
    反向，它永远 False 也让「目录值荒谬」与「正常目录」无法区分 ——
    一个写得像证据、实际是常量的字段，比没有这个字段更坏。

    阳性支：真 .NET（clr_dir 合理）→ dir_plausible 必须 True
    阴性支：真非 .NET（clr_dir=[0,0]）→ dir_plausible 必须 False
    两支同场，才能排除「改成恒 True」这种修法。
    """
    need(os.path.isfile(F["dotnet"]), "缺真 .NET 夹具")
    need(os.path.isfile(F["notepad"]), "缺 notepad 夹具")
    _e1, p1, c1, v1 = _clr_run(F["dotnet"])
    _e2, p2, c2, v2 = _clr_run(F["notepad"])
    d1, d2 = c1.get("dir_plausible"), c2.get("dir_plausible")
    ok = (v1 == "dotnet" and d1 is True
          and v2 == "not_dotnet" and d2 is False)
    return ok, ("真.NET: cv=%s clr_dir=%r dir_plausible=%r | "
                "非.NET: cv=%s clr_dir=%r dir_plausible=%r"
                % (v1, c1.get("clr_dir"), d1, v2, c2.get("clr_dir"), d2))


@check("G28b", "dir_plausible 的判据与「能否映射 COR20」同源，避免两套标准漂移")
def g28b(F):
    """G28a 只证明「不是常量」，不排除「另写一条阈值」的可能。

    驱动里允许的写法只有一种：`bool(rva and size >= 0x48)`
    （0x48 = IMAGE_COR20_HEADER 的最小 size）。若某人把它改成
    「size >= 0x50」这类新阈值，就会出现「dir_plausible 说合理、
    但 COR20 读不出来」的自相矛盾状态。

    判据输入量：真 .NET 的 `clr_dir` + `cor20` + `dir_plausible` 三者一致性。
    真 .NET 上三者必须同时成立（合理 ⇔ 读到了）。
    """
    need(os.path.isfile(F["dotnet"]), "缺真 .NET 夹具")
    _e, p, c, v = _clr_run(F["dotnet"])
    rva, size = (c.get("clr_dir") or [0, 0])[:2]
    expect = bool(rva and size >= 0x48)
    ok = (c.get("dir_plausible") is expect and c.get("cor20") is True
          and expect is True)
    return ok, ("clr_dir=%r size>=0x48=%s dir_plausible=%r cor20=%r cv=%s"
                % (c.get("clr_dir"), size >= 0x48, c.get("dir_plausible"),
                   c.get("cor20"), v))


# ---------------------------------------------------------------------------
# G29 —— `rules_loaded` 指向一个**进程退出即消失**的临时目录
# ---------------------------------------------------------------------------


@check("G29a", "capa 的 rules_loaded 指向 _MEI 临时目录时，必须标出它是 ephemeral")
def g29a(F):
    """2026-12-08 在 DiskGenius.exe 上实测：`meta.analysis.rules` 报的是

        %TEMP%\\_MEI124642\\rules

    —— PyInstaller 的**进程级**解包目录。capa 一退出，`os.path.isdir()` 就是
    False（实测确认）。而驱动把它当 `verdict="pass"` 的证据：
    「capa 加载了规则集（meta.analysis.rules 非空）」。

    这不是「规则没加载」（那部分是**对的**，capa 确实加载了），
    而是**证据不可复核**：信封里留下一个永远指不到东西的路径，
    事后任何人拿到这条 envelope 都无法验证规则是否真被加载。
    一个不可复核的"已加载"和没加载在取证上等价。

    判据输入量：`rules_loaded[*]` 里是否含 `_MEI`，以及
    信封有没有一个字段承认这件事（`rules_ephemeral: true`
    或 limitations 里含 ephemeral）。
    """
    need(os.path.isfile(F["diskgenius"]),
         "缺 DiskGenius.exe —— G29a 拿不到阳性就不该报 PASS")
    env, _rc = call("capa", {"binary": F["diskgenius"],
                             "retries": 1, "timeout": 600})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    loaded = p.get("rules_loaded") or []
    mei = [r for r in loaded if "_MEI" in str(r)]
    declared = (p.get("rules_ephemeral") is True
                or "ephemeral" in " ".join(env.get("limitations") or []))
    # 规则目录不在 _MEI 下时（用户用 -r 指定），本检查不适用 —— 记 SKIP
    if not mei:
        return None, ("rules_loaded=%r 不含 _MEI（本例用了显式 -r），"
                      "ephemeral 缺陷本轮不可测" % (loaded[:2],))
    ok = declared
    return ok, ("rules_loaded=%r 含 _MEI=%s | 信封承认 ephemeral=%s verdict=%s"
                % (loaded[:2], bool(mei), declared, verdict_of(env)))


@check("G29b", "_MEI 目录在 capa 退出后确实不存在（G29a 的事实前提）")
def g29b(F):
    """G29a 说「不可复核」，前提是那个路径**真的**读不到。

    若 `_MEIxxxx/rules` 在进程退出后仍然在（例如 PyInstaller 某些模式下
    不解包），那 G29a 就是凑数。判据输入量：`os.path.isdir()` 的实际返回。
    """
    env, _rc = call("capa", {"binary": F["diskgenius"],
                             "retries": 1, "timeout": 600})
    if env.get("_gate_error"):
        return False, env["_gate_error"]
    p = payload_of(env)
    loaded = [str(r) for r in (p.get("rules_loaded") or [])]
    mei = [r for r in loaded if "_MEI" in r]
    if not mei:
        return None, "rules_loaded 不含 _MEI，前提不成立"
    gone = [r for r in mei if not os.path.isdir(r)]
    ok = len(gone) == len(mei)
    return ok, ("capa 已退出 | rules_loaded=%r | 已消失=%d/%d"
                % (mei[:2], len(gone), len(mei)))


def main(argv):
    only = [a.upper() for a in argv[1:]]
    print("=" * 78)
    print("gate_triage_hard —— cli-triage 判据回归（含阳性/阴性对照）")
    print("=" * 78)

    if not os.path.isfile(CLI):
        print("FAIL 前置：找不到 %s" % CLI)
        print("PASS 0   FAIL 1")
        return 1
    try:
        F = build_fixtures()
    except Exception as exc:                                   # noqa: BLE001
        print("FAIL 前置：夹具构造失败 %s: %s" % (type(exc).__name__, exc))
        print("PASS 0   FAIL 1")
        return 1

    npass, nfail, nskip = 0, 0, 0
    for cid, desc, fn in CHECKS:
        if only and not any(cid.upper().startswith(p) for p in only):
            continue
        try:
            ok, basis = fn(F)
        except GateError as exc:
            # 判据自身的前提不成立（gate 写错 / 夹具缺失）—— 不是被测对象的错。
            # 记 SKIP，不计 FAIL：否则 PASS/FAIL 计数会把「gate 写错了」和
            # 「被测对象坏了」混成一个数，而分辨这两件事正是本 gate 的目的。
            ok, basis = None, "gate 前提不成立: %s" % exc
        except Exception as exc:                               # noqa: BLE001
            # 未分类崩溃仍算 FAIL：gate 写错应当先抛 GateError，
            # 剩下的异常多半是被测对象返回了非预期结构。
            ok, basis = False, "检查抛异常 %s: %s" % (type(exc).__name__, exc)
        if ok is None:
            nskip += 1
            tag = "SKIP"
        else:
            tag = "PASS" if ok else "FAIL"
            npass += 1 if ok else 0
            nfail += 0 if ok else 1
        print("\n[%s] %-4s %s" % (tag, cid, desc))
        print("        verdict_basis: %s" % basis)

    print("\n" + "=" * 78)
    print("PASS %d   FAIL %d" % (npass, nfail)
          + ("   SKIP %d" % nskip if nskip else ""))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

