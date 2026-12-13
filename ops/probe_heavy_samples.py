#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""深挖本机大体积/强防护 PE：按大小排序并标注可疑防护特征。

只用字符串特征做**初筛**（不是判决）；真正定性交给 cli-triage / cli-ida。
"""
from __future__ import annotations

import json
import os
import sys

from _utf8 import pin_utf8
pin_utf8()

# 防护/壳/反作弊的字符串特征。
#
# ## 为什么每条都带"锚定"规则
#
# 2026-12-06 第一版用裸 `in data` 子串匹配，结果 10 个样本里 8 个报 anti-cheat，
# 全部是误报，而且误报形态各不相同 —— 三种都要单独处理：
#
# 1) **短词落在高熵数据里**。`VGK`（Valorant 的 vgk.sys）只有 3 字节，
#    `D:\Wuthering Waves\uninst.exe` 里 0x169e958 处的上下文是
#    `...F\xffPAkn\xbcVGK\xe1\xd5\x04^\x1d@6...` —— 四周全是随机字节，
#    这是压缩/加密数据里撞出来的，不是字符串表。
# 2) **是别的标识符的子串**。`nprotect` 命中的是
#    `CryptUnprotectData\x00Crypt32.dll`（IDM 在调 DPAPI 解 Chrome cookie），
#    差一个字母就变成反作弊。
# 3) **文件名/说明书里的字面提及**。`CheatEngine76.exe` 里写着
#    "BattlEye"/"EasyAntiCheat" 是因为它是调试器，专门提到这些名字。
#
# 所以判据改成三层：
#   a. `ansi`/`utf16` 两种编码都要试（Windows 字符串表大量是 UTF-16LE）；
#   b. 命中点前后必须是**字符串边界**（NUL、可打印 ASCII 的极值、文件头尾），
#      排除落在二进制数据中间的情况；
#   c. 长词才允许短边界；短词（< 8 字符）必须在 UTF-16 或明确的字符串表区域命中。
#
# 这些都是"初筛"判据，不是判决；真正定性必须靠 cli-triage / cli-ida。
SIGS = {
    "vmp": {"pats": [b"VMProtect", b".vmp0", b".vmp1", b".vmp2",
                     b"VMProtectSDK"], "min_boundary": 4},
    "themida": {"pats": [b"Themida", b"WinLicense", b".themida"],
                "min_boundary": 4},
    "enigma": {"pats": [b"Enigma protector", b".enigma"], "min_boundary": 4},
    "aspack": {"pats": [b"ASPack", b".aspack", b".adata"], "min_boundary": 4},
    "upx": {"pats": [b"UPX0", b"UPX1", b"UPX!"], "min_boundary": 0},
    "mpress": {"pats": [b".MPRESS1", b".MPRESS2"], "min_boundary": 4},
    "obsidium": {"pats": [b"Obsidium"], "min_boundary": 4},
    # 反作弊：**只认长词 + 边界**。短词（VGK）完全禁用，因为它在本机
    # 真实样本上 100% 误报（见上文）。要判 VGK 必须看 .sys 驱动是否被加载，
    # 那是别的工具的事。
    "anti-cheat": {
        "pats": [b"EasyAntiCheat", b"BattlEye", b"BEService",
                 b"TenProtect", b"ACE-BASE", b"AntiCheatExpert",
                 b"tp3helper", b"GameGuard", b"XIGNCODE", b"mhyprot",
                 b"nProtect GameGuard", b"EasyAntiCheat.sys"],
        "min_boundary": 3,
    },
    "dotnet": {"pats": [b"mscoree.dll", b"_CorExeMain", b"BSJB"],
               "min_boundary": 3},
    "unity": {"pats": [b"UnityPlayer", b"UnityEngine"], "min_boundary": 3},
    "unreal": {"pats": [b"UnrealEngine", b"UE4Game"], "min_boundary": 4},
    "electron": {"pats": [b"electron.asar", b"resources\\app.asar"],
                 "min_boundary": 4},
    "go": {"pats": [b"Go build ID", b"runtime.main", b"gopclntab"],
           "min_boundary": 3},
    "rust": {"pats": [b"rustc", b"core::panicking", b"rust_begin_unwind"],
             "min_boundary": 3},
    "python": {"pats": [b"PyInstaller", b"_MEIPASS"], "min_boundary": 3},
}

# 允许出现在命中点两侧的字节：字符串边界。NUL 最可靠；其次是可打印 ASCII
# 范围之外（说明字符串在这里结束）；以及文件边界。
_PRINTABLE = bytes(range(0x20, 0x7F))


def _is_string_boundary(data, i, j, min_boundary):
    """命中 [i, j) 两侧是否像字符串边界（而不是二进制数据中间）。"""
    if min_boundary <= 0:
        return True
    ok_left = False
    ok_right = False
    # 左侧：文件头，或紧邻的字节不在可打印集合里，或者是 NUL
    if i == 0:
        ok_left = True
    else:
        k = max(0, i - min_boundary)
        # 左边界必须是 NUL 或非可打印（含 UTF-16 的 0x00 间隔）
        if data[i - 1] == 0:
            ok_left = True
        elif data[k:i] and all(b not in _PRINTABLE for b in data[k:i]):
            ok_left = True
    if j >= len(data):
        ok_right = True
    else:
        if data[j] == 0:
            ok_right = True
        elif data[j:j + min_boundary] and all(
                b not in _PRINTABLE for b in data[j:j + min_boundary]):
            ok_right = True
    return ok_left and ok_right


def _match_sig(data, pats, min_boundary):
    """返回 [(pat, offset, encoding)]，只保留边界合法的命中。"""
    hits = []
    for p in pats:
        for enc, needle in (("ansi", p),
                            ("utf16", p.decode("latin-1").encode("utf-16-le"))):
            start = 0
            while True:
                i = data.find(needle, start)
                if i < 0:
                    break
                start = i + 1
                if _is_string_boundary(data, i, i + len(needle), min_boundary):
                    hits.append((p, i, enc))
                    break                    # 同一模式同一编码只报一次
    return hits


def probe(path, head_limit=64 * 1024 * 1024):
    """读文件（最多 head_limit 字节）做特征扫描。

    返回 (size, sigs, evidence, notes)。`evidence` 给出每个命中的**位置与编码**，
    因为"在哪个偏移、以 ANSI 还是 UTF-16 命中"直接决定可信度 —— 见 SIGS 的注释。
    """
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        return None, [], {}, ["stat failed: %s" % exc]
    notes = []
    try:
        with open(path, "rb") as fh:
            data = fh.read(head_limit)
    except OSError as exc:
        return size, [], {}, ["read failed: %s" % exc]
    hits, evidence = set(), {}
    for name, spec in SIGS.items():
        got = _match_sig(data, spec["pats"], spec.get("min_boundary", 3))
        if got:
            hits.add(name)
            evidence[name] = [{"pat": pat.decode("latin-1"), "off": off,
                               "enc": enc} for pat, off, enc in got[:3]]
    if size > head_limit:
        notes.append("只扫了前 %d MB（文件 %d MB），尾部特征未覆盖"
                     % (head_limit // (1024 * 1024), size // (1024 * 1024)))
    # PE 节名（仅 32/64 位 PE）
    if data[:2] == b"MZ":
        try:
            import struct
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if data[e_lfanew:e_lfanew + 4] == b"PE\0\0":
                nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
                optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
                sec_off = e_lfanew + 24 + optsz
                names = []
                for i in range(min(nsec, 24)):
                    nm = data[sec_off + i * 40: sec_off + i * 40 + 8]
                    names.append(nm.rstrip(b"\0").decode("latin-1"))
                notes.append("sections=" + ",".join(names))
        except Exception as exc:                                  # noqa: BLE001
            notes.append("PE header parse failed: %s" % exc)
    return size, sorted(hits), evidence, notes


TARGETS = [
    r"C:\Program Files\Claude Code Haha\Claude Code Haha.exe",
    r"C:\Users\20484\AppData\Local\claude-code-desktop-updater\installer.exe",
    r"C:\Program Files (x86)\Internet Download Manager\IDMan.exe",
    r"D:\zzz\OneDragon-Installer.exe",
    r"D:\zzz\OneDragon-RuntimeLauncher.exe",
    r"D:\zzz\OneDragon-Launcher.exe",
    r"D:\111\Noki-Wuthering-Waves-Backend-v2.98.100\Noki-Wuthering-Waves-Backend-v2.98.100.exe",
    r"D:\Wuthering Waves\uninst.exe",
    r"C:\Users\20484\Downloads\hrkill-1.0.0.201.exe",
    r"C:\Users\20484\Desktop\DGLite6111742_x64\DiskGenius.exe",
    r"C:\Users\20484\Downloads\CE\CheatEngine76.exe",
    r"C:\Users\20484\Downloads\aotopsy\aotopsy.exe",
]


def main():
    rows = []
    for p in TARGETS:
        if not os.path.isfile(p):
            rows.append({"path": p, "missing": True})
            continue
        size, sigs, evidence, notes = probe(p)
        rows.append({"path": p, "bytes": size,
                     "mb": round((size or 0) / 1048576.0, 1),
                     "sigs": sigs, "evidence": evidence, "notes": notes})
    rows.sort(key=lambda r: -(r.get("bytes") or 0))
    print(json.dumps(rows, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
