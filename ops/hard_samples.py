#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""难度样本清单：VMP / 商业壳 / 超重 / 内存怪兽。

不复制文件（最大 885 MB），只把**绝对路径 + sha256 + 指纹**记进
`corpus/hard-manifest.json`。这样 `corpus/` 仍然只有 F-Droid 那批开源样本，
难度样本是「引用」而不是「副本」—— 磁盘上原位置删了，manifest 会报 missing。

用法：
    python ops/hard_samples.py index      # 重新指纹并写 manifest
    python ops/hard_samples.py stat       # 只读盘点，不写
    python ops/hard_samples.py verify     # 重算 sha256，抓被替换/损坏

设计约束（AGENTS.md §0.4）：
  - **阴性要有阳性对照**：`kind` 里的 VMP/壳 标签是「字符串或节名命中」，
    不是「确认为 X」。指纹部分只报命中的**依据**（sections / strings），
    由人判断。
  - **只读扫描**：不安装、不下载、不执行任何样本。
"""
import hashlib
import json
import os
import sys
import time
import zipfile

sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFEST = os.path.join(ROOT, "corpus", "hard-manifest.json")

# ---- 候选：绝对路径 -> 预期难度类别（人工标注，非探测结果）----
# 类别只是「为什么把它放进来」，真正的判据在 fingerprint() 里。
CANDIDATES = {
    # VMP：用户 m12493 明确要的「商业壳」
    r"C:\Users\20484\Downloads\hrkill-1.0.0.201.exe": "vmp",
    r"C:\Users\20484\Desktop\DGLite6111742_x64\DiskGenius.exe": "vmp",
    # 商业壳 APK：梆梆（libDexHelper），34 个 .so 只有 1 个 dex
    r"C:\Users\20484\Downloads\base..apk": "apk-shell",
    # 超重：安装器 / 大 APK / IL2CPP DLL
    r"C:\Users\20484\Downloads\Programs\MuMu-setup-mumu15-V15.5.5.5100-0820175128.exe": "heavy",
    r"C:\Users\20484\Downloads\Programs\doubao_work_desktop_doutui_hw_dbwork_aigjx_fx6h6x_windows_v2037019_2e4b_1795176119.exe": "heavy",
    r"C:\Users\20484\Downloads\yxt_android5.70.300..apk": "heavy",
    r"C:\Users\20484\Documents\AndroidRE\bin\termux.apk": "heavy",
    r"D:\miHoYo Launcher\games\ZenlessZoneZero Game\GameAssembly.dll": "heavy",
    # 反作弊内核驱动：PE subsystem=native，非标准段 .tvm0
    r"D:\Wuthering Waves\Wuthering Waves Game\Client\Binaries\Win64\AntiCheatExpert\ACE-BASE.sys": "kernel-anticheat",
    r"D:\Wuthering Waves\Wuthering Waves Game\Client\Binaries\Win64\AntiCheatExpert\ACE-CORE.sys": "kernel-anticheat",
    r"D:\Wuthering Waves\Wuthering Waves Game\Client\Binaries\Win64\AntiCheatExpert\ACE-Base64.dll": "anticheat",
    # 病毒样本隔离库（只读，永不执行）
    os.path.join(ROOT, "corpus", "malware", "quarantine-20261206", "sample.EXE"): "malware",
}

# 壳特征：APK 侧
APK_SHELLS = {
    "libjiagu.so": "360", "libjiagu_art.so": "360", "libjiagu_ls.so": "360",
    "libDexHelper.so": "Bangcle", "libDexHelper-x86.so": "Bangcle",
    "libSecShell.so": "Bangcle", "libsecexe.so": "Bangcle",
    "libnesec.so": "NetEase", "libnqshield.so": "NQ",
    "libshella.so": "Tencent", "libshellx.so": "Tencent", "libshell.so": "Tencent",
    "libexec.so": "ijiami", "libexecmain.so": "ijiami",
    "libmobisec.so": "Alibaba", "libsgmain.so": "Alibaba",
    "libbaiduprotect.so": "Baidu",
    "libkwscmm.so": "Kiwi", "libkwscr.so": "Kiwi",
}
# 壳特征：PE 节名（小写比较）
# 2026-12-07 修正：VMProtect 的节名**不总是** .vmp0/.vmp1/.vmp2 ——
# 实测 DiskGenius.exe 用的是 `.vmp`（无数字）+ `.boot`，并且**把 7 个节的
# 名字清成全空格**。旧表只认带数字的三种，于是这个真 VMP 样本被判成
# `shells=[]`，也就是「没加壳」。这是本项目最不能接受的一类错：
# 阴性结论靠的是检测器恰好没匹配到，而不是文件真的干净。
PE_SECTIONS = {
    ".vmp": "VMProtect", ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".vmp2": "VMProtect", "vmp": "VMProtect",
    ".themida": "Themida", ".winlice": "WinLicense",
    ".enigma1": "Enigma", ".enigma2": "Enigma",
    ".aspack": "ASPack", ".adata": "ASPack",
    ".upx0": "UPX", ".upx1": "UPX", "upx0": "UPX", "upx1": "UPX",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".packed": "generic", ".perplex": "Perplex", ".mew": "MEW", ".fsg": "FSG",
    ".boot": "VMProtect",   # VMP 的引导节（DiskGenius 实测）
}
PE_STRINGS = [
    (b"VMProtect", "VMProtect"), (b"Themida", "Themida"),
    (b"WinLicense", "WinLicense"), (b"Enigma protector", "Enigma"),
    (b"ASProtect", "ASProtect"), (b"Obsidium", "Obsidium"),
    (b"MoleBox", "MoleBox"), (b"BoxedApp", "BoxedApp"),
]


def sha256_file(path, bufsize=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(bufsize)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def pe_fingerprint(path):
    """返回 {nsec, ep_rva, sections:[...], shells:[...], shell_basis:[...]}

    ⚠ 2026-12-07 两个自身缺陷，都是「失败看起来像成功」：

    1. **SizeOfOptionalHeader 读 4 字节（应为 2）**。COFF 头布局是
       machine(2) nsec(2) timestamp(4) ptrSymtab(4) nSym(4) **optSize(2)**
       chars(2)；读 4 字节会把 Characteristics 当高位拼进来 —— 典型 exe 的
       chars=0x0022，于是 optSize 从 0xF0 变成 0x2200F0=2228464。sec_tab
       随之飞到文件尾之外，13 个节一个都没解析出来，但函数照样返回
       `sections: []` / `shells: []` —— 看起来是「这个文件没加壳」。
       实测 DiskGenius.exe：`nsec=13` 却 `sections=[]`，页面上是一行干净的
       `shells=[]`。

    2. **PE32 分支 `int.from_bytes(...)[:2]`** —— int 不可下标，抛
       TypeError，被 `except` 吞成 `{"error": "pe parse: 'int' object is not
       subscriptable"}`。而 PE32 恰好是这份清单里唯一的两个 VMP 目标
       （hrkill / sample.EXE）。PE32 与 PE32+ 的 Subsystem 都在
       OptionalHeader+68（0x44），不需要分支。

    3. 2 MB 只够读节表，**不够**做「字符串特征」全文件扫描。所以
       `shell_basis` 为空**不能**推出「没加壳」；返回值必须带
       `strings_scanned_bytes`，让调用方知道这个阴性结论的覆盖率。
    """
    try:
        with open(path, "rb") as f:
            head = f.read(0x1000)          # 够读 DOS+PE+COFF
            if len(head) < 0x40 or head[:2] != b"MZ":
                return {"error": "not MZ"}
            pe_off = int.from_bytes(head[0x3C:0x40], "little")
            if head[pe_off:pe_off + 4] != b"PE\0\0":
                return {"error": "no PE sig at 0x%x" % pe_off}
            coff = pe_off + 4
            machine = int.from_bytes(head[coff:coff + 2], "little")
            nsec = int.from_bytes(head[coff + 2:coff + 4], "little")
            opt_size = int.from_bytes(head[coff + 16:coff + 18], "little")  # 2 字节
            magic = int.from_bytes(head[coff + 20:coff + 22], "little")
            # Subsystem 在 PE32 / PE32+ 都在 OptionalHeader+68
            subsystem = int.from_bytes(head[coff + 20 + 68:coff + 20 + 70], "little")
            ep = int.from_bytes(head[coff + 20 + 16:coff + 20 + 20], "little")
            sec_tab = coff + 20 + opt_size
            need = sec_tab + nsec * 40
            f.seek(0)
            head = f.read(max(need, 2 << 20))
    except Exception as e:
        return {"error": "pe parse: %s" % str(e)[:60]}
    if nsec <= 0 or nsec > 96:
        return {"error": "nsec=%d (packed header?)" % nsec}
    if need > len(head):
        # 节表被截断 —— 绝不能返回空 sections 让调用方读成「没壳」
        return {"error": "section table truncated: need %d, have %d"
                         % (need, len(head)), "nsec": nsec}
    secs, shells, basis = [], set(), []
    erased = 0
    for i in range(nsec):
        o = sec_tab + i * 40
        if o + 40 > len(head):
            break
        name = head[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize = int.from_bytes(head[o + 8:o + 12], "little")
        vaddr = int.from_bytes(head[o + 12:o + 16], "little")
        rsize = int.from_bytes(head[o + 16:o + 20], "little")
        chars = int.from_bytes(head[o + 36:o + 40], "little")
        exec_ = bool(chars & 0x20000000)
        secs.append({"name": name, "vsize": vsize, "rva": vaddr,
                     "rsize": rsize, "exec": exec_})
        # 节名被清空（全空格）是加壳器的常见做法：让人看不出哪节是壳。
        # 单独计数，因为它本身不指向某个具体壳，但「13 个节里 7 个没名字」
        # 是一个必须报出来的信号。
        if name.strip() == "" and name != "":
            erased += 1
        key = name.strip().lower()
        if key in PE_SECTIONS:
            shells.add(PE_SECTIONS[key])
            basis.append("section=%s" % name.strip())
    if erased:
        basis.append("erased_section_names=%d/%d" % (erased, len(secs)))
    for sig, label in PE_STRINGS:
        if sig in head:
            shells.add(label)
            basis.append("string=%s" % sig.decode())
    return {
        "machine": hex(machine), "magic": hex(magic),
        "subsystem": subsystem, "nsec": nsec, "ep_rva": ep,
        "sections": secs, "shells": sorted(shells), "shell_basis": basis,
        # 阴性结论的覆盖率：字符串特征只扫了这么多字节，不是全文件
        "strings_scanned_bytes": len(head),
        "sections_parsed": len(secs),
    }


def apk_fingerprint(path):
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    except Exception as e:
        return {"error": "zip: %s" % str(e)[:60]}
    shells, basis, n_so, dex = set(), [], 0, []
    for n in names:
        base = os.path.basename(n)
        low = base.lower()
        if n.startswith("lib/") and low.endswith(".so"):
            n_so += 1
            if base in APK_SHELLS:
                shells.add(APK_SHELLS[base])
                basis.append("so=%s" % base)
        elif low.endswith(".dex"):
            dex.append(base)
    return {"entries": len(names), "n_so": n_so, "dex": dex,
            "shells": sorted(shells), "shell_basis": basis}


def fingerprint(path):
    low = path.lower()
    out = {"bytes": os.path.getsize(path),
           "ext": os.path.splitext(low)[1]}
    if low.endswith((".apk", ".xapk", ".apks")):
        out["fmt"] = "apk"
        out.update(apk_fingerprint(path))
    else:
        with open(path, "rb") as f:
            magic = f.read(2)
        if magic == b"MZ":
            out["fmt"] = "pe"
            out.update(pe_fingerprint(path))
        else:
            out["fmt"] = "unknown"
    return out


def build():
    items, missing = {}, []
    for path, kind in sorted(CANDIDATES.items()):
        ap = os.path.abspath(path)
        if not os.path.exists(ap):
            missing.append(ap)
            print("MISSING  %s" % ap)
            continue
        t0 = time.time()
        size = os.path.getsize(ap)
        # 大文件也算全量 sha256 —— 判据建立在被替换的二进制上是最贵的错误
        sha = sha256_file(ap)
        el = time.time() - t0
        fp = fingerprint(ap)
        key = os.path.basename(ap) + "@" + sha[:12]
        items[key] = {"path": ap, "kind": kind, "sha256": sha,
                      "bytes": size, "fingerprint": fp,
                      "ts": int(time.time())}
        tag = ",".join(fp.get("shells") or []) or "-"
        print("%9.1f MB  %-22s %-28s %-16s sha256 %.3fs"
              % (size / 1e6, kind, os.path.basename(ap)[:28], tag, el))
    payload = {"updated": int(time.time()), "root": ROOT,
               "note": "路径是绝对引用，不是副本。删了原文件 verify 会报 missing。",
               "items": items, "missing": missing}
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=1)
    print("\n wrote %s  (%d items, %d missing)"
          % (MANIFEST, len(items), len(missing)))
    return 0 if not missing else 3


def stat():
    if not os.path.exists(MANIFEST):
        print("no manifest; run `index` first")
        return 2
    d = json.load(open(MANIFEST, encoding="utf-8"))
    print("manifest updated %s, %d items"
          % (time.strftime("%Y-%m-%d %H:%M", time.localtime(d["updated"])),
             len(d["items"])))
    for k, v in d["items"].items():
        ok = os.path.exists(v["path"])
        print("  %-8s %-22s %10.1f MB  %s"
              % ("OK" if ok else "GONE", v["kind"], v["bytes"] / 1e6,
                 v["path"]))
    return 0


def verify():
    d = json.load(open(MANIFEST, encoding="utf-8"))
    bad = 0
    for k, v in d["items"].items():
        if not os.path.exists(v["path"]):
            print("MISSING   %s" % v["path"]); bad += 1; continue
        got = sha256_file(v["path"])
        if got != v["sha256"]:
            print("CHANGED   %s\n          want %s\n          got  %s"
                  % (v["path"], v["sha256"], got)); bad += 1
        else:
            print("OK        %s" % os.path.basename(v["path"]))
    print("\n%d/%d verified, %d bad" % (len(d["items"]) - bad, len(d["items"]), bad))
    return 0 if bad == 0 else 1


def gate():
    """判据门禁：每一条阴性结论都必须有阳性对照。

    2026-12-07 我在这份脚本上自己犯了两个「失败看起来像成功」的错
    （optSize 读 4 字节 / PE32 不可下标），两个都输出过干净的 `shells: []`。
    所以这里检查的不是「有没有找到壳」，而是「解析到底有没有真的跑起来」。
    """
    ok = bad = 0

    def chk(name, cond, detail=""):
        nonlocal ok, bad
        if cond:
            ok += 1; print("  [PASS] %-52s %s" % (name, detail))
        else:
            bad += 1; print("  [FAIL] %-52s %s" % (name, detail))

    print("== P1 每个 PE 的节必须全部解析出来（不许静默返回空 sections） ==")
    for path in CANDIDATES:
        ap = os.path.abspath(path)
        if not os.path.exists(ap):
            continue
        with open(ap, "rb") as f:
            if f.read(2) != b"MZ":
                continue
        fp = pe_fingerprint(ap)
        if "error" in fp:
            chk("P1 %s 可解析" % os.path.basename(ap)[:30], False, fp["error"])
            continue
        chk("P1 %s sections==nsec" % os.path.basename(ap)[:30],
            fp["sections_parsed"] == fp["nsec"],
            "%d/%d" % (fp["sections_parsed"], fp["nsec"]))

    print("\n== P2 PE32（非 PE32+）必须能解析 —— 两个 VMP 目标都是 PE32 ==")
    n_pe32 = 0
    for path in CANDIDATES:
        ap = os.path.abspath(path)
        if not os.path.exists(ap):
            continue
        with open(ap, "rb") as f:
            if f.read(2) != b"MZ":
                continue
        fp = pe_fingerprint(ap)
        if fp.get("magic") == "0x10b":
            n_pe32 += 1
            chk("P2 PE32 %s 无 error" % os.path.basename(ap)[:30],
                "error" not in fp, fp.get("error", "ok"))
    chk("P2 清单里确实存在 PE32 样本（否则这条判据没被测到）",
        n_pe32 > 0, "n_pe32=%d" % n_pe32)

    print("\n== P3 阳性对照：人造 PE 里放 VMProtect 字符串必须命中 ==")
    import tempfile
    import shutil
    tmpd = tempfile.mkdtemp(prefix="hsgate-")

    def synth_pe(secname, payload=b""):
        """手拼一个最小 PE32+：1 个节，节表在 0x138，原始数据在 0x200。"""
        buf = bytearray()
        buf += b"MZ" + b"\0" * 0x3A
        buf += (0x40).to_bytes(4, "little")            # e_lfanew
        buf += b"PE\0\0"
        assert len(buf) == 0x44
        buf += (0x8664).to_bytes(2, "little")          # Machine
        buf += (1).to_bytes(2, "little")               # NumberOfSections
        buf += b"\0" * 12                              # TimeDateStamp/PtrSym/nSym
        buf += (0xE0).to_bytes(2, "little")            # SizeOfOptionalHeader
        buf += (0x22).to_bytes(2, "little")            # Characteristics
        assert len(buf) == 0x58
        opt = bytearray(0xE0)
        opt[0x00:0x02] = (0x20B).to_bytes(2, "little")  # Magic = PE32+
        opt[0x10:0x14] = (0x1000).to_bytes(4, "little")  # AddressOfEntryPoint
        opt[0x44:0x46] = (2).to_bytes(2, "little")       # Subsystem = WINDOWS_GUI
        buf += opt
        assert len(buf) == 0x138
        assert len(buf) == 0x138, hex(len(buf))
        sec = bytearray(40)
        sec[0:8] = secname.encode().ljust(8, b"\0")[:8]
        sec[0x08:0x0C] = (0x1000).to_bytes(4, "little")  # VirtualSize
        sec[0x0C:0x10] = (0x1000).to_bytes(4, "little")  # VirtualAddress
        sec[0x10:0x14] = (0x200).to_bytes(4, "little")   # SizeOfRawData
        sec[0x14:0x18] = (0x200).to_bytes(4, "little")   # PointerToRawData
        sec[0x24:0x28] = (0x60000020).to_bytes(4, "little")  # code|exec|read
        buf += sec
        assert len(buf) == 0x160
        buf += b"\0" * (0x200 - len(buf))
        buf += payload
        buf += b"\0" * max(0, 0x2000 - len(buf))
        return bytes(buf)

    pos = os.path.join(tmpd, "vmp_positive.exe")
    with open(pos, "wb") as f:
        f.write(synth_pe(".vmp0", b"VMProtect"))
    fpp = pe_fingerprint(pos)
    chk("P3 人造 .vmp0 节名命中", "VMProtect" in (fpp.get("shells") or []),
        str(fpp.get("shells")))
    chk("P3 人造 VMProtect 字符串命中",
        any("VMProtect" in b for b in (fpp.get("shell_basis") or [])),
        str(fpp.get("shell_basis")))

    print("\n== N1 阴性对照：无壳的 PE 不许报壳 ==")
    neg = os.path.join(tmpd, "clean.exe")
    with open(neg, "wb") as f:
        f.write(synth_pe(".text", b"\x90" * 16))
    fpn = pe_fingerprint(neg)
    chk("N1 干净 PE 的 shells 为空", not (fpn.get("shells") or []),
        str(fpn.get("shells")))
    chk("N1 但它确实解析出了 1 个节",
        fpn.get("sections_parsed") == 1, str(fpn.get("sections_parsed")))

    print("\n== P4 阴性结论必须带覆盖率，否则「没壳」和「没扫到」不可区分 ==")
    chk("P4 strings_scanned_bytes 存在且 > 0",
        (fpp.get("strings_scanned_bytes") or 0) > 0,
        str(fpp.get("strings_scanned_bytes")))

    print("\n== P5 真实样本回归：这两个命中必须钉住 ==")
    # 2026-12-07 实测的两个真形，任何一个失效都说明检测表又缩回去了。
    dg = r"C:\Users\20484\Desktop\DGLite6111742_x64\DiskGenius.exe"
    if os.path.exists(dg):
        f = pe_fingerprint(dg)
        chk("P5 DiskGenius 的 .vmp 节必须判 VMProtect",
            "VMProtect" in (f.get("shells") or []),
            "shells=%s basis=%s" % (f.get("shells"), f.get("shell_basis")))
        # 13 个节里有 7 个名字是全空格 —— 这是加壳器抹名字，不是解析失败
        chk("P5 DiskGenius 报出节名被抹掉的数量",
            any("erased_section_names" in b
                for b in (f.get("shell_basis") or [])),
            str([b for b in (f.get("shell_basis") or [])
                 if "erased" in b]))
        chk("P5 DiskGenius 13 个节全部解析",
            f.get("sections_parsed") == 13, str(f.get("sections_parsed")))
    else:
        print("  [SKIP] DiskGenius 不在盘上")

    hr = r"C:\Users\20484\Downloads\hrkill-1.0.0.201.exe"
    if os.path.exists(hr):
        f = pe_fingerprint(hr)
        # 2026-12-07 更正：旧检测器把 hrkill 判成 VMProtect 是**误报**。
        # 它真正的壳是 UPX —— 节名 UPX0/UPX1 + 偏移 0x3e0 有 `UPX!` 魔数。
        # 旧检测器在打包后的随机字节里撞到 `.vmp0` 字符串就报了 VMP。
        chk("P5 hrkill 判 UPX（不是 VMProtect）",
            "UPX" in (f.get("shells") or [])
            and "VMProtect" not in (f.get("shells") or []),
            "shells=%s basis=%s" % (f.get("shells"), f.get("shell_basis")))
        with open(hr, "rb") as fh:
            chk("P5 hrkill 确有 UPX! 魔数（阳性对照）",
                b"UPX!" in fh.read(0x1000), "checked first 4 KiB")
    else:
        print("  [SKIP] hrkill 不在盘上")

    shutil.rmtree(tmpd, ignore_errors=True)
    print("\n" + "=" * 72)
    print("PASS %d   FAIL %d" % (ok, bad))
    return 0 if bad == 0 else 1


def main(argv):
    cmd = (argv[1] if len(argv) > 1 else "stat").lower()
    if cmd == "index":
        return build()
    if cmd == "stat":
        return stat()
    if cmd == "verify":
        return verify()
    if cmd == "gate":
        return gate()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
