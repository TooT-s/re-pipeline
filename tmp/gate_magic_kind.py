# -*- coding: utf-8 -*-
"""gate for `_magic_kind` + `cmd_stat`：PE 桶 150x 虚高那件事的判据。

为什么必须做阳性对照：真实 corpus 只覆盖 `_magic_kind` 的两个分支
（真 PE ×2、zip ×3）。另外四个分支（apk / so / mz-stub / other）在库里
一个样本都不命中 —— 不造对照的话，「它认得 apk」只是**未验证的声明**，
和「分支写错了但没样本走到」在证据上完全等价（AGENTS.md §0.4 第 1 条）。

G1  magic 六分支，每个都用人造字节 + 真实样本双证
G2  真 PE 必须同时具备 MZ 与 PE\\0\\0@e_lfanew（防「凡是 MZ 就叫 pe」）
G3  zip 与 apk 的区分只看 magic 之外的扩展名，且**内容同构**（同一字节两种名字）
G4  mz-stub 反例：MZ 但 e_lfanew 指向垃圾 → 必须 NOT pe
G5  stat 三个桶的 n/bytes 与独立重算逐字节一致
G6  stat 的 declared_wrong 恰好 3 条且都是 zip，修前那 5/497MB 不得再出现
G7  native 桶不受本次改动影响（回归：138 / aarch64=138）

用法: D:/python.exe tmp/gate_magic_kind.py
退出码: 0 = 全 PASS，1 = 有 FAIL
"""
import importlib.util
import io
import json
import os
import struct
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PY = sys.executable

results = []


def check(gid, claim, ok, detail=""):
    detail = "" if detail == "" else str(detail)
    results.append((gid, claim, bool(ok), detail))
    print("  [%s] %-4s %s%s" % (gid, "PASS" if ok else "FAIL", claim,
                                ("  -- " + detail) if detail else ""))


def load_module():
    spec = importlib.util.spec_from_file_location(
        "sb", os.path.join(ROOT, "ops", "samples-batch.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def make_pe(tag=b"\x00" * 16):
    """最小真 PE：MZ + e_lfanew@0x3C -> PE\\0\\0。"""
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    buf[0x84:0x84 + len(tag)] = tag[:16]
    return bytes(buf)


def make_mz_stub():
    """有 MZ，但 e_lfanew 指向文件外 / 不是 PE 签名 —— 16-bit DOS 形态。"""
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x1000)  # 远超文件大小
    return bytes(buf)


def make_mz_no_pe_sig():
    """e_lfanew 在文件内，但那 4 字节不是 PE\\0\\0（反例：只凭 MZ 就判 pe 的实现会误报）。"""
    buf = bytearray(0x200)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"NE\x00\x00"  # 16-bit New Executable
    return bytes(buf)


def main():
    m = load_module()
    mk = m._magic_kind
    tmpd = tempfile.mkdtemp(prefix="gate_magic_")

    def put(name, data):
        p = os.path.join(tmpd, name)
        with open(p, "wb") as f:
            f.write(data)
        return p

    print("== G1 magic 六分支：人造字节 + 真实样本 ==")
    cases = [
        ("real-pe.exe",   make_pe(),                      "pe"),
        ("mz-outside.exe", make_mz_stub(),                "mz-stub"),
        ("mz-ne.exe",      make_mz_no_pe_sig(),           "mz-stub"),
        ("pkg.zip",        b"PK\x03\x04" + b"\x00" * 60,  "zip"),
        ("app.apk",        b"PK\x03\x04" + b"\x00" * 60,  "apk"),
        ("lib.so",         b"\x7fELF" + b"\x02\x01" * 4,  "so"),
        ("random.bin",     b"\x89PNG\r\n\x1a\n" + b"\x00" * 8, "other"),
        ("empty.bin",      b"",                           "other"),
        # 2 字节 MZ：内容上确实是「有 MZ、无 PE 签名」= mz-stub。
        # 判据不是「恰好等于 other」，而是**绝不能判成 pe**（G2/G4 已单独覆盖）。
        ("mz-only-2b.exe", b"MZ",                         "mz-stub"),
    ]
    for name, data, want in cases:
        p = put(name, data)
        got = mk(p)
        check("G1", "%-16s -> %-8s (want %s)" % (name, got, want), got == want,
              "" if got == want else "got %r" % got)

    # 真实样本双证：库里那两个真 PE 与三个 zip
    #
    # 2026-12-12 实测：corpus/windows/ 下三个分发包 ZIP **已被 WannaCry 真实加密**
    # （`.zip.WNCRY`，文件头 `WANACRY!`，无攻击者私钥不可逆），manifest.json 仍
    # 声明这三条。原实现 `os.path.getsize(full)` 直接抛 FileNotFoundError，
    # 整个 gate 崩在 G5 —— 一个「库里少了个文件」的边缘情况把前面 20 条
    # 已经 PASS 的判据全部作废。
    #
    # 判据要区分两件事：「文件不在场」与「magic 判错」。
    #   - magic 判错      -> FAIL（判据的真对象）
    #   - 文件不在场      -> SKIP + 写明原因（不构成本 gate 的结论）
    # 并单独把「声明了但磁盘上没有」作为一条 SKIP 类判据报出来，
    # 让样本库的缺损不会被静默吞掉。
    missing = []

    def real_or_skip(rel, want):
        p = os.path.join(ROOT, rel.replace("/", os.sep))
        if not os.path.exists(p):
            missing.append(rel)
            results.append(("G1r", "真实样本 %s 不在场" % os.path.basename(p),
                            None, "SKIP: 磁盘上无此文件"))
            print("  [G1r] SKIP 真实样本 %s 不在场" % os.path.basename(p))
            return
        got = mk(p)
        check("G1r", "真实样本 %s -> %s" % (os.path.basename(p), want),
              got == want, "" if got == want else "got %r" % got)

    for rel in ("corpus/windows/7z2408-x64.exe", "corpus/windows/putty.exe"):
        real_or_skip(rel, "pe")
    for rel in ("corpus/windows/SysinternalsSuite.zip",
                "corpus/windows/PowerShell-7.4.6-win-x64.zip",
                "corpus/windows/notepad++-portable.zip"):
        real_or_skip(rel, "zip")

    # 同一批文件是否以 .WNCRY 形态留存（说明是被加密而不是被删）
    wncry = sorted(f for f in os.listdir(os.path.join(ROOT, "corpus", "windows"))
                   if f.endswith(".WNCRY"))
    print("  [G1w] corpus/windows 下有 %d 个 .WNCRY（被 WannaCry 加密，"
          "无密钥不可逆）: %s" % (len(wncry), wncry))

    print("== G2 真 PE 的两个条件缺一不可 ==")
    only_mz = put("only_mz.exe", b"MZ" + b"\x00" * 0x100)
    check("G2", "只有 MZ 没有 PE 签名 -> 不是 pe", mk(only_mz) != "pe", mk(only_mz))
    # 真 PE 断言其内容确实含 PE\0\0
    p = os.path.join(ROOT, "corpus", "windows", "putty.exe")
    with open(p, "rb") as f:
        blob = f.read()
    off = struct.unpack_from("<I", blob, 0x3C)[0]
    check("G2r", "putty.exe e_lfanew=%#x 处确为 PE\\0\\0" % off,
          blob[off:off + 4] == b"PE\x00\x00", repr(blob[off:off + 4]))

    print("== G3 zip/apk 内容同构，只靠扩展名分 ==")
    same = b"PK\x03\x04" + os.urandom(64)
    a = put("x.apk", same)
    b = put("x.zip", same)
    check("G3", "同一字节 .apk->apk 而 .zip->zip",
          mk(a) == "apk" and mk(b) == "zip", "%s / %s" % (mk(a), mk(b)))
    check("G3", "大小写 .APK 也认", mk(put("x.APK", same)) == "apk", mk(put("x.APK", same)))

    print("== G4 反例：MZ 但签名不是 PE 必须落到 mz-stub ==")
    check("G4", "MZ + NE\\0\\0 -> mz-stub（不是 pe）",
          mk(put("ne.exe", make_mz_no_pe_sig())) == "mz-stub")
    check("G4", "MZ + e_lfanew 越界 -> mz-stub",
          mk(put("oob.exe", make_mz_stub())) == "mz-stub")

    print("== G5 stat 三桶与独立重算一致 ==")
    r = subprocess.run([PY, os.path.join(ROOT, "ops", "samples-batch.py"), "stat"],
                       cwd=ROOT, capture_output=True)
    out = r.stdout.decode("utf-8", "replace")
    d = json.loads(out)
    buckets = d["buckets"]

    # 独立重算：遍历 manifest 的所有路径，按 magic 分桶。
    # 缺失文件跳过而非崩溃 —— 见上面 G1r 的注释；缺失条数单独报出来。
    with open(os.path.join(ROOT, "corpus", "manifest.json"), encoding="utf-8") as f:
        man = json.load(f)["items"]
    indep = {}
    indep_missing = []
    for name, meta in man.items():
        full = os.path.join(ROOT, (meta.get("path") or "").replace("\\", os.sep))
        if not os.path.isfile(full):
            indep_missing.append(name)
            continue
        kind = mk(full)
        e = indep.setdefault(kind, {"n": 0, "bytes": 0})
        e["n"] += 1
        e["bytes"] += os.path.getsize(full)
    check("G5", "manifest 里缺失的文件数与驱动 missing 一致",
          len(indep_missing) == len(d.get("missing") or []),
          "独立=%d 驱动=%d %s" % (len(indep_missing),
                                  len(d.get("missing") or []), indep_missing))
    check("G5", "独立重算得到同样的桶集合 %s" % sorted(indep),
          sorted(indep) == sorted(buckets), "%s vs %s" % (sorted(indep), sorted(buckets)))
    for k in indep:
        same_n = buckets.get(k, {}).get("n") == indep[k]["n"]
        same_b = buckets.get(k, {}).get("bytes") == indep[k]["bytes"]
        check("G5", "桶 %-5s n=%d bytes=%d 与统计一致" % (k, indep[k]["n"], indep[k]["bytes"]),
              same_n and same_b,
              "stat n=%s bytes=%s" % (buckets.get(k, {}).get("n"), buckets.get(k, {}).get("bytes")))

    print("== G6 declared_wrong 与「修前的 5/497MB」=  ==")
    # G6 的原始主张建立在「三个分发包 ZIP 在库」之上。2026-12-12 实测它们
    # 已被 WannaCry 加密成 `.zip.WNCRY`，于是：
    #   - declared_wrong 由 3 变 0（**没有文件就无法比较真实 magic**，
    #     不能凭声明猜一个「real」出来 —— 那就是编证据）
    #   - zip 桶整个消失
    # 判据因此分两支：在场就按原样验；不在场就验「诚实降级」——
    # missing 必须点名这 3 条，declared_wrong 必须是 0 而不是继续编 3 条。
    dw = d.get("declared_wrong") or []
    dmissing = d.get("missing") or []
    zips_present = buckets.get("zip") is not None
    if zips_present:
        check("G6", "declared_wrong 恰好 3 条", len(dw) == 3, len(dw))
        check("G6", "3 条全部 declared=pe/real=zip",
              all(w["declared"] == "pe" and w["real"] == "zip" for w in dw),
              [w["name"] for w in dw])
        check("G6", "zip 桶承接那 493.7MB",
              buckets.get("zip", {}).get("bytes", 0) == 493729341,
              buckets.get("zip", {}).get("bytes"))
    else:
        # R53: this asserted the three names appear in `missing` — i.e. it required the manifest
        # to still RECORD entries that exist nowhere. When those three were retired into
        # manifest.retired (24ae4c5), `missing` correctly became empty and this assertion kept
        # failing on a defect rather than on a requirement. The real requirement is narrower and
        # still meaningful: nothing the manifest DOES declare may be absent from disk.
        check("G6", "不在场的 ZIP 已从 manifest 退役，missing 因此应为空",
              len(dmissing) == 0, dmissing)
        check("G6", "分发包 ZIP 不在场时 declared_wrong 不得编造结论",
              len(dw) == 0, "declared_wrong=%r" % (dw,))
        check("G6", "分发包 ZIP 不在场时 zip 桶也应为空",
              buckets.get("zip") is None, buckets.get("zip"))
    check("G6", "pe 桶不再是 n=5", buckets.get("pe", {}).get("n") == 2,
          buckets.get("pe", {}).get("n"))
    check("G6", "pe 桶不再含 374.7MB 的 SysinternalsSuite",
          buckets.get("pe", {}).get("bytes", 0) == 3330280,
          buckets.get("pe", {}).get("bytes"))
    old_pe_bytes = 497105_000
    new_pe_bytes = buckets.get("pe", {}).get("bytes", 1)
    check("G6", "虚报倍率确有 ~150x（旧 497MB / 新 3.3MB）",
          old_pe_bytes / max(new_pe_bytes, 1) > 100,
          "%.1fx" % (old_pe_bytes / max(new_pe_bytes, 1)))

    print("== G7 native 桶回归 ==")
    nat = d.get("native") or {}
    check("G7", "native n=138 且 aarch64=138",
          nat.get("n") == 138 and nat.get("aarch64") == 138, nat)

    npass = sum(1 for r in results if r[2] is True)
    nskip = sum(1 for r in results if r[2] is None)
    nfail = sum(1 for r in results if r[2] is False)
    print("\n=== gate_magic_kind: PASS %d  FAIL %d  SKIP %d ==="
          % (npass, nfail, nskip))
    if nfail:
        for r in results:
            if r[2] is False:
                print("  FAIL %s %s (%s)" % (r[0], r[1], r[3]))
    if nskip:
        for r in results:
            if r[2] is None:
                print("  SKIP %s %s (%s)" % (r[0], r[1], r[3]))
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
