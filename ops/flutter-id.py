#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Flutter 构建指纹 —— 抄 craft-anything / REA 的字段,自己实现,顺手修掉它们共同的硬伤。

为什么要自己写:
  craft-anything 的 android-flutter-identify 与 REA 的 identify-flutter-build 对同一 APK
  给出**逐字节一致**的 snapshot hash,说明算法是确定的、不难抄;但两者都栽在同一处:
  APK 的 ZIP 头 bit0(加密位)被国产加固/重打包工具乱设时,craft 直接
  "unsupported ZIP feature: ... is encrypted" 全 skip。本实现做**宽容解析**,照样读出 ELF。

抄来的字段(craft 与 REA 的交集,实测一致):
  snapshot_hash       32 字符 ASCII,位于 _kDart*SnapshotData 头 +0x14  ← 决定 aotopsy/blutter 能不能解析
  snapshot kind       +0x0c,3 = FullAOT(Dart 2.14+ 编号)
  header length       +0x04
  features            +0x34,NUL 结尾(compress-pointers / null-safety / arm64 …)
  per-ABI sha256      绑定证据用(见 ops/revidence.ps1 的 subject 字段)
  build_id            .note.gnu.build-id

不抄的部分:它们都**不**还原类/函数(自己的 limitations 里写明),symbol 级重建仍归 aotopsy。

用法:
    D:\\python.exe -X utf8 ops\\flutter-id.py <apk> [--json] [--extract <dir>]

输出:每个 ABI 一行 + 一份归一化 JSON(可直接进 evidence 台账)。
"""

try:
    from _utf8 import pin_utf8 as _pin_utf8
except ImportError:  # 以模块方式导入时 ops/ 不在 sys.path
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from _utf8 import pin_utf8 as _pin_utf8
_pin_utf8()

import hashlib
import json
import os
import struct
import sys
import zipfile
import zlib

DATA_SYMBOLS = (
    "_kDartVmSnapshotData",
    "_kDartIsolateSnapshotData",
    "_kDartVmSnapshotInstructions",
    "_kDartIsolateSnapshotInstructions",
)
DATA_MAGIC = 0xDCDCF5F5


# ── 宽容 ZIP ────────────────────────────────────────────────────────────────

def read_entry_tolerant(zf, info):
    """优先正常读;ZIP 头 bit0 谎报加密时,手工解压本地头。

    这才是本次真正的增量:spec 说 bit0=1 就是加密,craft 因此放弃;
    但真实世界(尤其国产重打包)这个位是脏的,数据其实没加密。
    """
    try:
        return zf.read(info.filename)
    except (RuntimeError, NotImplementedError):
        pass

    with open(zf.filename, "rb") as fh:
        fh.seek(info.header_offset)
        head = fh.read(30)
        if len(head) < 30 or head[:4] != b"PK\x03\x04":
            raise ValueError("bad local header for %s" % info.filename)
        namelen = struct.unpack_from("<H", head, 26)[0]
        extralen = struct.unpack_from("<H", head, 28)[0]
        method = struct.unpack_from("<H", head, 8)[0]
        fh.seek(info.header_offset + 30 + namelen + extralen)
        raw = fh.read(info.compress_size)

    if method == 0:
        return raw
    if method == 8:                       # deflate → raw inflate (-15)
        return zlib.decompressobj(-15).decompress(raw)
    raise ValueError("unsupported compression method %d" % method)


# ── ELF ─────────────────────────────────────────────────────────────────────

def elf_facts(data):
    """返回 {symbols, build_id} —— 只认 ELF32/64 小端(Android 全小端)。"""
    if data[:4] != b"\x7fELF":
        raise ValueError("not an ELF")
    ei_class = data[4]
    if ei_class == 2:                     # ELF64
        e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
        e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
        e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
        e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
        fmt = "<IIQQQQIIQQ"
        sym_fmt = "<IBBHQQ"
        sym_size = 24
    elif ei_class == 1:                   # ELF32
        e_shoff = struct.unpack_from("<I", data, 0x20)[0]
        e_shentsize = struct.unpack_from("<H", data, 0x2E)[0]
        e_shnum = struct.unpack_from("<H", data, 0x30)[0]
        e_shstrndx = struct.unpack_from("<H", data, 0x32)[0]
        fmt = "<IIIIIIIIII"
        sym_fmt = "<IIIBBH"
        sym_size = 16
    else:
        raise ValueError("unknown ELF class %d" % ei_class)

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        fields = struct.unpack_from(fmt, data, off)
        if ei_class == 2:
            name, typ, flags, addr, soff, size, link, info, align, ent = fields
        else:
            name, typ, flags, addr, soff, size, link, info, align, ent = fields
        sections.append({"name_off": name, "type": typ, "addr": addr,
                         "off": soff, "size": size, "link": link})

    strtab = sections[e_shstrndx]
    for s in sections:
        start = strtab["off"] + s["name_off"]
        end = data.find(b"\0", start)
        s["name"] = data[start:end].decode("latin-1")

    by_name = {s["name"]: s for s in sections}
    out = {"symbols": {}, "build_id": None, "machine_arch": ei_class}

    bid = by_name.get(".note.gnu.build-id")
    if bid and bid["size"] >= 20:
        raw = data[bid["off"]:bid["off"] + bid["size"]]
        # namesz descsz type | "GNU\0" | desc
        namesz, descsz, _ = struct.unpack_from("<III", raw, 0)
        desc_off = 12 + ((namesz + 3) // 4) * 4
        out["build_id"] = raw[desc_off:desc_off + descsz].hex()

    dynsym = by_name.get(".dynsym")
    dynstr = by_name.get(".dynstr")
    if dynsym and dynstr:
        n = dynsym["size"] // sym_size
        for i in range(n):
            off = dynsym["off"] + i * sym_size
            if ei_class == 2:
                st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(sym_fmt, data, off)
            else:
                st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(sym_fmt, data, off)
            if st_name == 0:
                continue
            start = dynstr["off"] + st_name
            end = data.find(b"\0", start)
            name = data[start:end].decode("latin-1")
            if name in DATA_SYMBOLS:
                out["symbols"][name] = {"addr": st_value, "size": st_size}
    return out


def snapshot_header(data, va):
    """_kDart*SnapshotData 头:magic / length / kind / hash(ASCII+0x14) / features(+0x34)。"""
    if va + 0x34 > len(data):
        return None
    magic, length = struct.unpack_from("<II", data, va)
    kind = struct.unpack_from("<I", data, va + 0x0C)[0]
    hash_ascii = data[va + 0x14: va + 0x34].decode("latin-1", "replace")
    tail = data[va + 0x34: va + 0x34 + 512]
    end = tail.find(b"\0")
    features = tail[:end if end >= 0 else len(tail)].decode("latin-1", "replace")
    return {
        "magic": "0x%08x" % magic,
        "magic_valid": magic == DATA_MAGIC,
        "length": length,
        "kind": kind,
        "snapshot_hash": hash_ascii.strip(),
        "features": features.strip(),
    }


# ── 主流程 ──────────────────────────────────────────────────────────────────

def main(argv):
    if not argv:
        print(__doc__)
        return 2
    apk = argv[0]
    as_json = "--json" in argv
    extract_dir = None
    if "--extract" in argv:
        extract_dir = argv[argv.index("--extract") + 1]

    if not os.path.isfile(apk):
        print("not a file: %s" % apk, file=sys.stderr)
        return 2

    zf = zipfile.ZipFile(apk)
    entries = {}
    for info in zf.infolist():
        if info.filename.endswith(("libapp.so", "libflutter.so")) and "/lib/" in "/" + info.filename:
            parts = info.filename.split("/")
            if len(parts) >= 3 and parts[0] == "lib":
                entries.setdefault(parts[1], {})[parts[2]] = info

    result = {
        "subject": {"path": os.path.abspath(apk), "bytes": os.path.getsize(apk)},
        "format": "apk",
        "flutter_detected": bool(entries),
        "abis": {},
        "limitations": [
            "snapshot_hash 只说明快照格式/引擎,不说明 Dart 版本;版本请用 aotopsy meta 判定",
            "类与函数的重建不在本工具范围(那个是 aotopsy 36k 函数级的活)",
            "features 串取自主 data 段的头,若 OEM 定制引擎改了头布局可能读空",
        ],
        "tolerant_zip": [],
    }

    with open(apk, "rb") as fh:
        fh.seek(0)
        result["subject"]["sha256"] = hashlib.sha256(fh.read()).hexdigest()

    for abi, libs in sorted(entries.items()):
        rec = {}
        for key, info in sorted(libs.items()):
            try:
                blob = read_entry_tolerant(zf, info)
            except Exception as exc:                      # noqa: BLE001
                rec[key] = {"error": str(exc), "zip_flag_bits": "0x%04x" % info.flag_bits}
                continue
            # 记录是否走了宽容路径:bit0 被置位但我们读出来了
            if info.flag_bits & 0x1:
                result["tolerant_zip"].append(
                    "%s 报加密位(flag=0x%04x)但实际可解 —— 本工具已忽略该位" % (info.filename, info.flag_bits))
            digest = hashlib.sha256(blob).hexdigest()
            item = {"path": info.filename, "bytes": len(blob), "sha256": digest}
            try:
                facts = elf_facts(blob)
                item["build_id"] = facts["build_id"]
                item["symbols"] = facts["symbols"]
                snap = {}
                for sym in ("_kDartVmSnapshotData", "_kDartIsolateSnapshotData"):
                    if sym in facts["symbols"]:
                        snap[sym] = snapshot_header(blob, facts["symbols"][sym]["addr"])
                if snap:
                    item["snapshot"] = snap
                    hashes = {v["snapshot_hash"] for v in snap.values() if v}
                    item["snapshot_hash"] = hashes.pop() if len(hashes) == 1 else sorted(hashes)
                    kinds = {v["kind"] for v in snap.values() if v}
                    item["snapshot_kind"] = kinds.pop() if len(kinds) == 1 else sorted(kinds)
                    item["features"] = next((v["features"] for v in snap.values() if v and v["features"]), "")
            except Exception as exc:                      # noqa: BLE001
                item["elf_error"] = str(exc)
            if extract_dir:
                os.makedirs(extract_dir, exist_ok=True)
                out = os.path.join(extract_dir, "%s-%s" % (abi, key))
                with open(out, "wb") as w:
                    w.write(blob)
                item["extracted_to"] = out
            rec[key] = item
        result["abis"][abi] = rec

    zf.close()

    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    if not entries:
        print("no Flutter payload (lib/*/libapp.so) found")
        return 1
    print("APK   : %s" % result["subject"]["path"])
    print("sha256: %s" % result["subject"]["sha256"])
    for abi, rec in result["abis"].items():
        print("\n[%s]" % abi)
        for key, item in rec.items():
            if "error" in item:
                print("  %-12s ERROR %s" % (key, item["error"]))
                continue
            print("  %-12s %10d B  build_id=%s" % (key, item["bytes"], item["build_id"]))
            if item.get("snapshot_hash"):
                print("  %-12s snapshot_hash=%s  kind=%s" % ("", item["snapshot_hash"], item.get("snapshot_kind")))
            if item.get("features"):
                print("  %-12s features=%s" % ("", item["features"][:120]))
    if result["tolerant_zip"]:
        print("\n宽容解析:")
        for line in result["tolerant_zip"]:
            print("  - " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
