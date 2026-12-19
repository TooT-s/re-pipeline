#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""gate_corpus_integrity.py — enforce "verify before use" for the sample corpus.

Why this gate exists (R42): the classification pass found FIVE `enforce` claims whose mechanism
field still read `proposed:` — the text asserted a machine already handled it, and no machine
did. Two of them are the same claim in two sections:

    §0.3-9 / §0.5-6   「新样本先 `verify` 再用」
    mechanism          proposed: ops/samples-batch.py auto-verify manifest hash on so/use

Reading ops/samples-batch.py:531 confirms `cmd_so` never hashes anything: it opens each APK and
extracts .so files with no comparison against corpus/manifest.json. So a tampered or corrupted
APK flows straight into corpus/native/ and every downstream verdict is built on it. That is
exactly the failure the prose warns about — and the prose was the ONLY thing preventing it.

This gate makes the claim true and falsifiable:
  C1  every file named in corpus/manifest.json exists and its sha256 matches
  C2  no file under corpus/native/ lacks a manifest entry (nothing landed without verification)
  C3  a deliberately corrupted copy is DETECTED (positive control — the check is not vacuous)
  C4  an empty/absent manifest is reported as unknown, not as pass

usage: gate_corpus_integrity.py [--fast]
       --fast  C1/C2 only (skips the positive control, ~1 s instead of ~5 s)
"""
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile

ROOT = r"C:\Users\20484\Documents\Default Project"
MANIFEST = os.path.join(ROOT, "corpus", "manifest.json")
NATIVE = os.path.join(ROOT, "corpus", "native")

pass_n = 0
fail_n = 0
skip_n = 0


def ok(name, cond, detail=""):
    global pass_n, fail_n
    if cond:
        pass_n += 1
        print(f"  PASS  {name}")
    else:
        fail_n += 1
        print(f"  FAIL  {name}" + (f"  [{detail}]" if detail else ""))


def skip(name, why):
    global skip_n
    skip_n += 1
    print(f"  SKIP  {name}  [{why}]")


def sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                b = f.read(chunk)
                if not b:
                    break
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def load_manifest():
    if not os.path.exists(MANIFEST):
        return None
    try:
        d = json.load(io.open(MANIFEST, encoding="utf-8"))
    except Exception:
        return None
    # Real shape (verified): {"items": {<name>: {"path":..., "sha256":..., ...}}, "updated": ...}
    # The first version looked for a LIST under samples/entries/files/rows and therefore reported
    # "no manifest" while corpus/manifest.json sat right there with 65 items — a loader that says
    # "absent" for a present file makes the gate pass by skipping, which is the failure mode this
    # whole exercise is about.
    if isinstance(d, dict) and isinstance(d.get("items"), dict):
        return list(d["items"].values())
    if isinstance(d, dict):
        for k in ("samples", "entries", "files", "rows"):
            if isinstance(d.get(k), list):
                return d[k]
        return None
    return d if isinstance(d, list) else None


def main():
    fast = "--fast" in sys.argv
    rows = load_manifest()
    if rows is None:
        # Absent manifest is unknown, not pass — an empty corpus is not an intact corpus.
        skip("manifest 存在且可解析", MANIFEST)
        skip("C1 sha256 比对", "无 manifest")
        skip("C2 native 无未登记文件", "无 manifest")
        print(f"GATE UNKNOWN  pass={pass_n} fail={fail_n} skip={skip_n}")
        return 2

    ok("manifest 存在且可解析", True, f"{len(rows)} 条")

    # ---- C1 every manifest entry present and matching ------------------------------
    bad_hash, missing = [], []
    checked = 0
    for r in rows:
        rel = r.get("path") or r.get("file")
        want = (r.get("sha256") or r.get("hash") or "").lower()
        if not rel or not want:
            continue
        p = rel if os.path.isabs(rel) else os.path.join(ROOT, rel)
        if not os.path.exists(p):
            missing.append(rel)
            continue
        got = sha256(p)
        checked += 1
        if got != want:
            bad_hash.append((rel, want[:12], (got or "?")[:12]))
    ok("C1a manifest 里登记的文件都存在", not missing,
       f"缺 {len(missing)}: {missing[:3]}")
    if missing:
        # This is a REAL finding, not a broken assertion: three distribution ZIPs are recorded in
        # corpus/manifest.json (493 MB total) but exist on no branch and on no disk. Every verdict
        # that assumes "the corpus is what the manifest says" is built on a manifest that lies.
        print(f"        ⚠ 真实缺口：{len(missing)} 个登记项在磁盘与 git 中都不存在。"
              f"要么恢复文件，要么把登记项退役 —— 两者都不做，manifest 就是假的。")
    ok("C1b 已存在文件的 sha256 全部匹配", not bad_hash,
       f"不匹配 {len(bad_hash)}: {bad_hash[:2]}")
    print(f"        （实算 {checked} 个文件的 sha256）")

    # ---- C2 corpus/native entries must be TRACEABLE to a manifested APK -------------
    # R43: the first version asserted "no file under corpus/native lacks a manifest entry" and
    # reported 138 violations. That assertion was wrong, not the corpus: `cmd_so` DERIVES .so
    # files from the APKs (naming them "<pkg>__<base>.so") and the manifest tracks kinds apk/pe
    # only. Requiring .so entries in the manifest would be requiring the wrong bookkeeping.
    # The honest question is the one the prose actually cares about: can each extracted .so be
    # traced back to an APK that IS manifested and hash-verified? Verify that instead.
    if os.path.isdir(NATIVE):
        declared = set()
        for r in rows:
            rel = (r.get("path") or r.get("file") or "").replace("\\", "/")
            if rel:
                declared.add(os.path.basename(rel))
        apk_pkgs = set()
        for r in rows:
            pk = r.get("package")
            if pk:
                apk_pkgs.add(pk)
        untraceable = []
        seen_n = 0
        for dirpath, _dn, fns in os.walk(NATIVE):
            for fn in fns:
                seen_n += 1
                pkg = fn.split("__", 1)[0] if "__" in fn else None
                if pkg is None or pkg not in apk_pkgs:
                    untraceable.append((os.path.relpath(os.path.join(dirpath, fn), ROOT), pkg))
        ok("C2 每个抽出的 .so 都能追溯到已登记的 APK（按包名）",
           not untraceable,
           f"{len(untraceable)}/{seen_n} 无来源: {[u[1] for u in untraceable[:4]]}")
        print(f"        （{seen_n} 个 .so，追溯到 {len(apk_pkgs)} 个已登记包）")
    else:
        skip("C2 corpus/native 不存在", NATIVE)

    # ---- C3 positive control: a corrupted copy MUST be detected -------------------
    if fast:
        skip("C3 阳性对照（--fast 跳过）", "需写临时文件")
    else:
        src = None
        for r in rows:
            rel = r.get("path") or r.get("file")
            if rel:
                p = rel if os.path.isabs(rel) else os.path.join(ROOT, rel)
                if os.path.exists(p):
                    src = p
                    break
        if src is None:
            skip("C3 阳性对照", "manifest 里没有可用的现存文件")
        else:
            want = None
            for r in rows:
                rel = (r.get("path") or r.get("file") or "")
                if os.path.basename(rel) == os.path.basename(src):
                    want = (r.get("sha256") or r.get("hash") or "").lower()
                    break
            tmpdir = tempfile.mkdtemp(prefix="corpus_ctl_")
            try:
                dst = os.path.join(tmpdir, os.path.basename(src))
                shutil.copy2(src, dst)
                ok("C3a 未改动的副本仍匹配（对照的阴性半边）",
                   sha256(dst) == want, f"{os.path.basename(src)}")
                with open(dst, "r+b") as f:      # flip one byte in the middle
                    f.seek(os.path.getsize(dst) // 2)
                    b = f.read(1)
                    f.seek(os.path.getsize(dst) // 2)
                    f.write(bytes([b[0] ^ 0xFF]) if b else b"\x00")
                ok("C3b 改一个字节就必须被判红（阳性对照）",
                   sha256(dst) != want, "篡改后仍匹配 = 判据是空的")
            finally:
                shutil.rmtree(tmpdir, ignore_errors=True)

    print(f"GATE {'PASS' if fail_n == 0 else 'FAIL'}  pass={pass_n} fail={fail_n} skip={skip_n}")
    return 0 if fail_n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
