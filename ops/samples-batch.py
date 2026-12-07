# -*- coding: utf-8 -*-
"""
样本库构建器（CLI）。把一个「逆向样本集合」变成可检索、可复现、带哈希的语料库。

## 为什么要它

逆向工具链（ida / jeb / bn / jadx / ghidra / unidbg / uc）的**判据质量取决于样本面**。
2026-12-05 的教训：CFF（控制流扁平化）判据在单个样本上调不出来，造出阳性对照才
发现 `ops/ida-batch.py` 里 `m_goto` 的 `d` 是 `mop_z`、33 条边全丢——**没有足够样本
和对照，错误判据看起来完全正常**。所以样本库不是"下点文件"，是判据的基准面。

## 动词

    index   从 F-Droid 镜像拉索引 → 本地 JSON（可缓存、可离线复查）
    plan    按条件（ABI / 体积 / native code / 权限）筛出待下载清单
    fetch   按 plan 下载 APK，校验 sha256，落到 corpus/android/
    exe     下载 Windows PE 样本（PE 面：NSIS/UPX/.NET/Go/Rust 各有不同特征）
    so      从已下载 APK 里抽 native .so，按 ABI 分目录
    stat    盘点本地样本库（体积 / 哈希 / 缺失）
    verify  对库里每个样本跑 sha256 比对，报告损坏

## 设计约束（都是踩过的坑）

1. **索引走清华镜像**。`f-droid.org` 与 `d.apkpure.com` 在本机直连均 20 s 超时
   （2026-12-06 实测），`mirrors.tuna.tsinghua.edu.cn/fdroid/repo/` 6.1 s 拿到 79 MB
   索引、5094 个应用、2996 个含 native code。
2. **必须校验 sha256**。索引里每个版本都带 `hashType=sha256` 与 `hash`，下载完立刻
   比对——镜像/中间层篡改在逆向语料里是致命的（判据会建立在被替换的二进制上）。
3. **断点续传**。大 APK（30 MB 级）在慢链路上会断；用 `.part` 文件 + HTTP Range，
   完成后再改名。中断后重跑同一命令继续。
4. **幂等**。已存在且哈希正确的样本直接 skip，不重下。
5. **不落无名文件**。文件名固定为 `<包名>_<versionCode>.apk`，与索引 `apkName` 一致，
   这样 `stat`/`verify` 能纯离线重建整个库的账。

## 数据形状

`corpus/fdroid-index.json`   索引缓存（含 apps / packages）
`corpus/plan.json`           待下载清单
`corpus/manifest.json`       已下载样本的真账：path / sha256 / bytes / package / abi / ts
`corpus/android/`            APK
`corpus/native/<abi>/`       抽出的 .so
`corpus/windows/`            PE 样本
"""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import struct
import sys
import time
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, EXIT_USAGE, EXIT_PASS, EXIT_FAIL, AUTHORITY_ARTIFACT, UsageParser)

VERBS = ("index", "plan", "fetch", "exe", "so", "stat", "verify")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CORPUS = os.path.join(ROOT, "corpus")

MIRRORS = (
    "https://mirrors.tuna.tsinghua.edu.cn/fdroid/repo/",
    "https://mirrors.bfsu.edu.cn/fdroid/repo/",
    "https://f-droid.org/repo/",
)

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) samples-batch/1.0"

# PE 样本：每个都代表一种不同的编译器/打包器特征，覆盖逆向工具的真实分支。
# 只收**体积可控且公开直链**的；每一项 (名字, URL, 说明)。
PE_SAMPLES = (
    ("notepad++-portable.zip",
     "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7.4/npp.8.7.4.portable.x64.zip",
     "MSVC C++，大量 native 代码，NSIS 安装器另有 APK 类似的资源段"),
    ("7z2408-x64.exe",
     "https://www.7-zip.org/a/7z2408-x64.exe",
     "极简 C/C++，无 CRT 依赖，适合做最小 PE 基线"),
    ("putty.exe",
     "https://the.earth.li/~sgtatham/putty/latest/w64/putty.exe",
     "MinGW/GCC 编译，静态链接，反汇编风格与 MSVC 明显不同"),
    ("SysinternalsSuite.zip",
     "https://download.sysinternals.com/files/SysinternalsSuite.zip",
     "微软签名工具集，多数带 PDB 符号，适合验证符号恢复路径"),
    ("PowerShell-7.4.6-win-x64.zip",
     "https://github.com/PowerShell/PowerShell/releases/download/v7.4.6/PowerShell-7.4.6-win-x64.zip",
     ".NET 9 单文件，托管/非托管混合，测 de4dot / dnSpy 路径"),
)


# ---------------------------------------------------------------- 基础设施

def _ensure(d):
    os.makedirs(d, exist_ok=True)
    return d


def _http_get(url, timeout=60, headers=None):
    """返回 response 对象（调用方负责 read）。延迟 import 以便 envelope 模式下不炸。"""
    import urllib.request
    h = {"User-Agent": UA}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    return urllib.request.urlopen(req, timeout=timeout)


def _sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            b = fh.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _download(url, dst, expect_sha=None, expect_size=None, timeout=120, resume=True):
    """
    带 Range 续传的下载。返回 dict(ok, bytes, sha256, resumed, error)。
    先写 `<dst>.part`，校验通过才 rename —— 中断永远不留半个"看起来正常"的文件。
    """
    part = dst + ".part"
    have = os.path.getsize(part) if (resume and os.path.exists(part)) else 0
    if expect_size and have > expect_size:
        os.remove(part)
        have = 0

    headers = {"Range": "bytes=%d-" % have} if have else {}
    resumed = bool(have)
    try:
        r = _http_get(url, timeout=timeout, headers=headers)
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc),
                "bytes": have, "resumed": resumed}

    # 服务器不认 Range 就会从 0 开始重发
    if have and getattr(r, "status", 200) == 200:
        have = 0
        resumed = False

    mode = "ab" if have else "wb"
    got = have
    try:
        with open(part, mode) as fh:
            while True:
                b = r.read(1 << 20)
                if not b:
                    break
                fh.write(b)
                got += len(b)
    except Exception as exc:
        return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc),
                "bytes": got, "resumed": resumed}
    finally:
        try:
            r.close()
        except Exception:
            pass

    if expect_size and got != expect_size:
        return {"ok": False, "error": "size %d != expected %d" % (got, expect_size),
                "bytes": got, "resumed": resumed}

    sha = _sha256_file(part)
    if expect_sha and sha.lower() != expect_sha.lower():
        os.remove(part)
        return {"ok": False, "error": "sha256 %s != expected %s" % (sha[:16], expect_sha[:16]),
                "bytes": got, "resumed": resumed, "sha256": sha}

    if os.path.exists(dst):
        os.remove(dst)
    os.replace(part, dst)
    return {"ok": True, "bytes": got, "sha256": sha, "resumed": resumed}


def _load_json(path, default=None):
    if not os.path.exists(path):
        return default
    with io.open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _save_json(path, obj):
    _ensure(os.path.dirname(path))
    tmp = path + ".tmp"
    with io.open(tmp, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


# ---------------------------------------------------------------- manifest
#
# 2026-12-06 真实事故：`fetch` 与 `exe` 两个进程并行跑，各自在开始时读了
# manifest（10 条 APK），结束时整份写回 —— `exe` 用「10 APK + 5 PE」覆盖了
# `fetch` 刚写进去的 60 APK。磁盘上有 60 个文件，manifest 里只剩 10 条，
# 于是 `verify` 只校验 15 个、另外 50 个永远不会被发现损坏。
#
# 这不是"偶尔的竞态"，是**默认行为**：任何两个 samples-batch 进程同时跑都会
# 静默丢账。修法两条，缺一不可：
#   1. 写回前重读磁盘上的 manifest 做 merge（本次新增的键优先）
#   2. 用独占锁文件串行化「读-改-写」，否则 merge 本身也有窗口
#
# 锁用 O_CREAT|O_EXCL 的 `<manifest>.lock`；持有时间只有毫秒级。
# 拿不到锁时等一下（默认 30 s），仍拿不到就明确报错 —— 静默跳过写回会把
# 上面那个 bug 变成"偶尔丢几条"，更难查。

_LOCK_TIMEOUT = 30.0


def _lock_path(manifest_path):
    return manifest_path + ".lock"


class _ManifestLock(object):
    def __init__(self, manifest_path, timeout=_LOCK_TIMEOUT):
        self.path = _lock_path(manifest_path)
        self.timeout = timeout
        self.fd = None

    def __enter__(self):
        import time as _t
        deadline = _t.time() + self.timeout
        while True:
            try:
                self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(self.fd, str(os.getpid()).encode())
                return self
            except FileExistsError:
                # 陈旧锁：持有者已死（pid 不在）或超过 10 分钟，直接清掉
                try:
                    if _t.time() - os.path.getmtime(self.path) > 600:
                        os.remove(self.path)
                        continue
                    pid = int(open(self.path).read().strip() or 0)
                    if pid and not _pid_alive(pid):
                        os.remove(self.path)
                        continue
                except Exception:
                    pass
                if _t.time() > deadline:
                    raise RuntimeError(
                        "manifest 被另一个进程锁住超过 %.0fs: %s"
                        % (self.timeout, self.path))
                _t.sleep(0.05)

    def __exit__(self, *exc):
        try:
            if self.fd is not None:
                os.close(self.fd)
        except Exception:
            pass
        try:
            os.remove(self.path)
        except Exception:
            pass
        return False


def _pid_alive(pid):
    """只在 Windows 上真查；查不到就当活着（宁可等，不要误删别人的锁）。"""
    try:
        if os.name == "nt":
            import ctypes
            k = ctypes.windll.kernel32
            h = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not h:
                return False
            k.CloseHandle(h)
            return True
        os.kill(pid, 0)
        return True
    except Exception:
        return True


def manifest_update(manifest_path, new_items, load_json=_load_json, save_json=_save_json):
    """
    原子地把 new_items 并进 manifest —— 重读、合并、写回全在锁内完成。
    这是**唯一**允许写 manifest 的路径；直接调 `_save_json` 会重现丢账。
    """
    with _ManifestLock(manifest_path):
        cur = load_json(manifest_path, {"items": {}})
        if not isinstance(cur, dict):
            cur = {"items": {}}
        items = cur.get("items")
        if not isinstance(items, dict):
            items = {}
        items.update(new_items)
        cur["items"] = items
        cur["updated"] = int(time.time())
        save_json(manifest_path, cur)
    return items


def _is_elf(data):
    return data[:4] == b"\x7fELF"


def _is_elf64_aarch64(path):
    """只读前 20 字节判 ELF 类别/机器。"""
    with open(path, "rb") as fh:
        h = fh.read(20)
    if len(h) < 20 or h[:4] != b"\x7fELF":
        return False
    ei_class = h[4]
    e_machine = struct.unpack_from("<H", h, 18)[0]
    return ei_class == 2 and e_machine == 183  # ELFCLASS64, EM_AARCH64


# ---------------------------------------------------------------- 动词

def cmd_index(e, args, ev):
    """拉 F-Droid 索引到本地缓存。已存在且足够新则跳过。"""
    dst = os.path.join(CORPUS, "fdroid-index.json")
    if os.path.exists(dst) and not args.force:
        age = time.time() - os.path.getmtime(dst)
        if age < args.max_age_hours * 3600:
            d = _load_json(dst)
            ev.assert_note("索引已缓存", "%s，%.1f 小时前，%d 个应用"
                           % (os.path.basename(dst), age / 3600, len(d.get("packages") or {})))
            return _emit({"verb": "index", "cached": True, "path": dst,
                          "apps": len(d.get("packages") or {})}, args, ev)

    last = None
    for base in ([args.mirror] if args.mirror else list(MIRRORS)):
        url = base.rstrip("/") + "/index-v1.json"
        try:
            sys.stderr.write("拉取 %s ...\n" % url)
            r = _http_get(url, timeout=args.timeout)
            raw = r.read()
            r.close()
            d = json.loads(raw)
            if not d.get("packages"):
                raise ValueError("索引里没有 packages")
            _save_json(dst, d)
            ev.assert_count(len(d["packages"]), 1000, "索引应用数（应 >1000）")
            ev.assert_note("索引来源", url)
            return _emit({"verb": "index", "cached": False, "path": dst,
                          "bytes": len(raw), "apps": len(d["packages"]),
                          "mirror": url}, args, ev)
        except Exception as exc:
            last = "%s -> %s: %s" % (url, type(exc).__name__, exc)
            sys.stderr.write("  失败: %s\n" % last)
            continue

    ev.assert_unknown("索引可下载", last or "所有镜像均失败")
    return _emit({"verb": "index", "error": last or "all mirrors failed"}, args, ev)


def cmd_plan(e, args, ev):
    """按条件筛出待下载清单（纯离线，读 index 缓存）。"""
    idx = _load_json(os.path.join(CORPUS, "fdroid-index.json"))
    if not idx:
        ev.assert_unknown("索引已缓存", "先跑 `samples-batch.py index`")
        return _emit({"verb": "plan", "error": "no index; run index first"}, args, ev)

    pkgs = idx["packages"]
    # index-v1 的 `apps` 是 **list**（每项含 packageName），不是 dict。
    # 2026-12-06 实测：直接 .get() 会 AttributeError。
    _a = idx.get("apps") or []
    apps = ({x.get("packageName"): x for x in _a if isinstance(x, dict)}
            if isinstance(_a, list) else _a)
    want_abi = [a for a in (args.abi or "").split(",") if a]
    rows = []
    for name, vers in pkgs.items():
        if not vers:
            continue
        v = vers[0]
        if not v.get("apkName"):
            continue
        if args.native_only and not v.get("nativecode"):
            continue
        if want_abi and not any(a in (v.get("nativecode") or []) for a in want_abi):
            continue
        size = v.get("size") or 0
        if size < args.min_size or size > args.max_size:
            continue
        if args.min_sdk and (v.get("minSdkVersion") or 0) < args.min_sdk:
            continue
        rows.append({
            "package": name,
            "apk": v["apkName"],
            "size": size,
            "sha256": v.get("hash"),
            "versionName": v.get("versionName"),
            "versionCode": v.get("versionCode"),
            "abi": v.get("nativecode") or [],
            "minSdk": v.get("minSdkVersion"),
            "src": v.get("srcname"),
            "summary": (apps.get(name) or {}).get("summary") or "",
        })

    # 缺 size 的排后面；同体积优先 native + 多 ABI（覆盖面更大）
    rows.sort(key=lambda r: (-len(r["abi"]), r["size"]))
    picked = rows[:args.limit]
    total = sum(r["size"] for r in picked)

    _save_json(os.path.join(CORPUS, "plan.json"),
               {"generated": int(time.time()), "count": len(picked),
                "total_bytes": total, "items": picked})

    ev.assert_count(len(picked), 1, "筛选出待下载样本")
    if len(rows) > args.limit:
        ev.assert_note("清单被 limit 截断", "候选 %d -> 取 %d" % (len(rows), args.limit))
    ev.assert_note("待下载总量", "%.1f MB / %d 个" % (total / 1e6, len(picked)))

    return _emit({"verb": "plan", "candidates": len(rows), "picked": len(picked),
                  "total_bytes": total,
                  "items": [{"package": r["package"], "apk": r["apk"],
                             "size": r["size"], "abi": r["abi"]} for r in picked]},
                 args, ev)


def cmd_fetch(e, args, ev):
    """按 plan.json 下载 APK，逐个校验 sha256。幂等：已存在且哈希对就跳过。"""
    plan = _load_json(os.path.join(CORPUS, "plan.json"))
    if not plan:
        ev.assert_unknown("plan.json 存在", "先跑 `plan`")
        return _emit({"verb": "fetch", "error": "no plan; run plan first"}, args, ev)

    outdir = _ensure(os.path.join(CORPUS, "android"))
    mpath = os.path.join(CORPUS, "manifest.json")
    base = (args.mirror or MIRRORS[0]).rstrip("/") + "/"

    items = plan["items"][:args.limit or len(plan["items"])]
    got = skipped = failed = 0
    total_bytes = 0
    errors = []
    staged = {}          # 本进程新增/更新的条目，最后一次性原子并入

    for i, it in enumerate(items, 1):
        dst = os.path.join(outdir, it["apk"])
        if os.path.exists(dst) and not args.force:
            sha = _sha256_file(dst)
            if not it.get("sha256") or sha.lower() == it["sha256"].lower():
                staged[it["apk"]] = {
                    "path": os.path.relpath(dst, ROOT), "sha256": sha,
                    "bytes": os.path.getsize(dst), "package": it["package"],
                    "kind": "apk", "abi": it.get("abi") or [],
                    "ts": int(time.time())}
                skipped += 1
                sys.stderr.write("[%d/%d] skip %s\n" % (i, len(items), it["apk"]))
                continue
            sys.stderr.write("[%d/%d] 哈希不符，重下 %s\n" % (i, len(items), it["apk"]))

        sys.stderr.write("[%d/%d] %s (%.1f MB)\n"
                         % (i, len(items), it["apk"], (it.get("size") or 0) / 1e6))
        r = _download(base + it["apk"], dst,
                      expect_sha=it.get("sha256"),
                      expect_size=it.get("size") or None,
                      timeout=args.timeout)
        if r.get("ok"):
            got += 1
            total_bytes += r.get("bytes") or 0
            staged[it["apk"]] = {
                "path": os.path.relpath(dst, ROOT), "sha256": r["sha256"],
                "bytes": r["bytes"], "package": it["package"],
                "kind": "apk", "abi": it.get("abi") or [],
                "ts": int(time.time())}
        else:
            failed += 1
            errors.append({"apk": it["apk"], "error": r.get("error")})
            sys.stderr.write("    失败: %s\n" % r.get("error"))
        # 边下边落账，但走原子 merge —— 进程被 kill 也不丢已完成的条目
        if staged and (got + skipped) % args.flush_every == 0:
            manifest_update(mpath, staged)
            staged = {}

    if staged:
        manifest_update(mpath, staged)
    ev.assert_count(got + skipped, 1, "至少拿到 1 个样本")
    ev.assert_note("下载账", "新下载 %d / 跳过 %d / 失败 %d，共 %.1f MB"
                   % (got, skipped, failed, total_bytes / 1e6))
    if failed:
        ev.assert_note("部分样本失败（不致命，可重跑续传）", "%d 个" % failed)

    return _emit({"verb": "fetch", "downloaded": got, "skipped": skipped,
                  "failed": failed, "bytes": total_bytes, "errors": errors[:20]},
                 args, ev)


def cmd_exe(e, args, ev):
    """下载 Windows PE 样本（每个代表一种编译器/打包器特征）。"""
    outdir = _ensure(os.path.join(CORPUS, "windows"))
    mpath = os.path.join(CORPUS, "manifest.json")

    rows = []
    got = skipped = failed = 0
    staged = {}
    for name, url, note in PE_SAMPLES:
        if args.only and args.only.lower() not in name.lower():
            continue
        dst = os.path.join(outdir, name)
        if os.path.exists(dst) and not args.force:
            sha = _sha256_file(dst)
            staged[name] = {"path": os.path.relpath(dst, ROOT),
                            "sha256": sha, "bytes": os.path.getsize(dst),
                            "kind": "pe", "note": note, "ts": int(time.time())}
            skipped += 1
            rows.append({"name": name, "skipped": True, "bytes": os.path.getsize(dst)})
            continue

        sys.stderr.write("下载 %s ...\n" % name)
        r = _download(url, dst, timeout=args.timeout)
        if r.get("ok"):
            got += 1
            staged[name] = {"path": os.path.relpath(dst, ROOT),
                            "sha256": r["sha256"], "bytes": r["bytes"],
                            "kind": "pe", "note": note,
                            "url": url, "ts": int(time.time())}
            rows.append({"name": name, "bytes": r["bytes"], "sha256": r["sha256"][:16]})
        else:
            failed += 1
            sys.stderr.write("  失败: %s\n" % r.get("error"))
            rows.append({"name": name, "error": r.get("error")})

    if staged:
        manifest_update(mpath, staged)
    ev.assert_count(got + skipped, 1, "至少拿到 1 个 PE 样本")
    ev.assert_note("PE 样本", "新下载 %d / 跳过 %d / 失败 %d" % (got, skipped, failed))
    return _emit({"verb": "exe", "downloaded": got, "skipped": skipped,
                  "failed": failed, "items": rows}, args, ev)


def cmd_so(e, args, ev):
    """从已下载 APK 里抽 native .so，按 ABI 落到 corpus/native/<abi>/。"""
    adir = os.path.join(CORPUS, "android")
    if not os.path.isdir(adir):
        ev.assert_unknown("APK 目录存在", "先跑 `fetch`")
        return _emit({"verb": "so", "error": "no corpus/android; run fetch first"}, args, ev)

    abis = {a: _ensure(os.path.join(CORPUS, "native", a))
            for a in (args.abi.split(",") if args.abi else ["arm64-v8a"])}
    want = set(abis)

    apks = sorted(f for f in os.listdir(adir) if f.lower().endswith(".apk"))
    rows = []
    total = 0
    dup = 0
    for apk in apks[:args.limit or len(apks)]:
        p = os.path.join(adir, apk)
        try:
            with zipfile.ZipFile(p) as z:
                for info in z.infolist():
                    m = re.match(r"^lib/([^/]+)/(.+\.so)$", info.filename)
                    if not m or m.group(1) not in want:
                        continue
                    abi, base = m.group(1), m.group(2)
                    # 同名不同包会互相覆盖：前缀包名保唯一
                    pkg = apk.rsplit("_", 1)[0]
                    dst = os.path.join(abis[abi], "%s__%s" % (pkg, base))
                    if os.path.exists(dst) and not args.force:
                        dup += 1
                        continue
                    with z.open(info) as src, open(dst, "wb") as out:
                        shutil.copyfileobj(src, out)
                    sz = os.path.getsize(dst)
                    total += sz
                    rows.append({"apk": apk, "abi": abi, "so": base,
                                 "bytes": sz,
                                 "aarch64": _is_elf64_aarch64(dst)})
        except Exception as exc:
            sys.stderr.write("跳过 %s: %s\n" % (apk, exc))
            continue

    ev.assert_count(len(rows) + dup, 1, "至少抽出 1 个 .so")
    n64 = sum(1 for r in rows if r["aarch64"])
    ev.assert_note("抽取结果", "%d 个新 .so（其中 AArch64 %d 个）/ 已存在 %d，共 %.1f MB"
                   % (len(rows), n64, dup, total / 1e6))
    return _emit({"verb": "so", "extracted": len(rows), "existed": dup,
                  "aarch64": n64, "bytes": total,
                  "items": rows[:args.show]}, args, ev)


def _magic_kind(path):
    """按真实 magic 判类型，不信扩展名、不信 manifest 的 `kind`。

    2026-12-08 发现：`cmd_exe` 把 5 个 PE_SAMPLES 一律写 `"kind": "pe"`，
    但其中 3 个是**分发包**（notepad++-portable.zip / SysinternalsSuite.zip /
    PowerShell-7.4.6-win-x64.zip），`stat` 又完全信这个字段 —— 于是报
    `pe n=5 / 497.1 MB`，真相是 2 个真 PE / 3.3 MB：计数虚高 2.5x，
    体积虚高约 150x。这就是「报的量不是要报的量」的同一形态。

    返回 'pe' / 'apk' / 'zip' / 'so' / 'other'。
    """
    try:
        with open(path, "rb") as f:
            head = f.read(8)
    except OSError:
        return "other"
    if head[:4] == b"PK\x03\x04":
        # APK 也是 zip：看有没有 AndroidManifest.xml 才能定，但解压太贵。
        # 这里只区分「压缩包」与「可执行」，扩展名只用来在 zip 内细分。
        return "apk" if str(path).lower().endswith(".apk") else "zip"
    if head[:2] == b"\x7fE":
        return "so"
    if head[:2] == b"MZ":
        # MZ 之后 PE 头偏移在 0x3C，读到 'PE\0\0' 才是真 PE；
        # 16-bit DOS stub 只有 MZ 没有 PE 签名，单独标出来。
        try:
            with open(path, "rb") as f:
                f.seek(0x3C)
                off = int.from_bytes(f.read(4), "little")
                f.seek(off)
                if f.read(4) == b"PE\x00\x00":
                    return "pe"
        except OSError:
            pass
        return "mz-stub"
    return "other"


def cmd_stat(e, args, ev):
    """纯离线盘点：不需要重算哈希，只读磁盘（按 magic 判类型）。

    **不读 manifest 的 `kind`**：那个字段是入库时的声明，可能写错
    （见 `_magic_kind` 的注释）。断言用真实 magic，而不是声明 —— 否则
    「库里有多少 PE」这个问题会得到一个虚高 150 倍的答案。
    """
    mpath = os.path.join(CORPUS, "manifest.json")
    manifest = _load_json(mpath, {"items": {}}) or {"items": {}}
    items = manifest.get("items") or {}

    buckets = {}
    declared_wrong = []
    missing = []
    for name, meta in items.items():
        full = os.path.join(ROOT, meta.get("path") or "")
        declared = meta.get("kind") or ("apk" if name.lower().endswith(".apk") else "other")
        if not os.path.exists(full):
            b = buckets.setdefault(declared, {"n": 0, "bytes": 0, "missing": 0})
            b["missing"] += 1
            missing.append(name)
            continue
        real = _magic_kind(full)
        if real != declared:
            declared_wrong.append({"name": name, "declared": declared, "real": real,
                                   "bytes": os.path.getsize(full)})
        b = buckets.setdefault(real, {"n": 0, "bytes": 0, "missing": 0})
        b["n"] += 1
        b["bytes"] += os.path.getsize(full)

    # 顺带扫 native 目录（它不进 manifest）
    natdir = os.path.join(CORPUS, "native")
    nat = {"n": 0, "bytes": 0, "aarch64": 0}
    if os.path.isdir(natdir):
        for base, _, fs in os.walk(natdir):
            for f in fs:
                if not f.endswith(".so"):
                    continue
                fp = os.path.join(base, f)
                nat["n"] += 1
                nat["bytes"] += os.path.getsize(fp)
                if _is_elf64_aarch64(fp):
                    nat["aarch64"] += 1

    ev.assert_count(sum(b["n"] for b in buckets.values()) + nat["n"], 1, "库里至少 1 个样本")
    if missing:
        ev.assert_note("manifest 有但磁盘缺失", "%d 个: %s"
                       % (len(missing), ", ".join(missing[:5])))
    if declared_wrong:
        # 声明与真实不符是**必须报出来**的：它是上一次统计失真的根因。
        ev.assert_note(
            "manifest 的 kind 与真实 magic 不符",
            "%d 个: %s" % (len(declared_wrong),
                           ", ".join("%s(声明 %s/实为 %s)"
                                     % (w["name"], w["declared"], w["real"])
                                     for w in declared_wrong[:5])))

    return _emit({"verb": "stat", "corpus": os.path.relpath(CORPUS, ROOT),
                  "buckets": buckets, "native": nat, "missing": missing[:20],
                  "declared_wrong": declared_wrong}, args, ev)


def cmd_verify(e, args, ev):
    """重算每个样本的 sha256，与 manifest 比对，报告损坏/篡改。"""
    mpath = os.path.join(CORPUS, "manifest.json")
    manifest = _load_json(mpath, {"items": {}}) or {"items": {}}
    items = manifest.get("items") or {}
    if not items:
        ev.assert_unknown("manifest 非空", "先跑 `fetch` / `exe`")
        return _emit({"verb": "verify", "error": "empty manifest"}, args, ev)

    ok = bad = gone = 0
    problems = []
    t0 = time.time()
    for name, meta in items.items():
        full = os.path.join(ROOT, meta.get("path") or "")
        if not os.path.exists(full):
            gone += 1
            problems.append({"name": name, "problem": "missing"})
            continue
        sha = _sha256_file(full)
        if meta.get("sha256") and sha.lower() != meta["sha256"].lower():
            bad += 1
            problems.append({"name": name, "problem": "sha256 mismatch",
                             "expect": meta["sha256"][:16], "got": sha[:16]})
        else:
            ok += 1

    ev.assert_count(ok, 1, "至少 1 个样本哈希正确")
    if bad:
        ev.assert_eq(bad, 0, "被篡改/损坏的样本数")
    if gone:
        ev.assert_note("文件缺失（可重跑 fetch/exe 补回）", "%d 个" % gone)

    return _emit({"verb": "verify", "ok": ok, "bad": bad, "gone": gone,
                  "elapsed_s": round(time.time() - t0, 2),
                  "problems": problems[:20]}, args, ev)


# ---------------------------------------------------------------- 输出

def _emit(res, args, ev):
    if args.out:
        d = os.path.dirname(os.path.abspath(args.out))
        if d:
            os.makedirs(d, exist_ok=True)
        with io.open(args.out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(res, ensure_ascii=False, indent=2))
        sys.stderr.write("wrote %s\n" % args.out)

    if not args.envelope:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return EXIT_PASS if not (res.get("error") or res.get("fatal")) else 4
    return ev.emit(res, raw=args.raw)


def main():
    ap = UsageParser(prog="samples-batch",
                     description="逆向样本库构建器（F-Droid 镜像 + PE 直链，带 sha256 校验）")
    ap.add_argument("verb", choices=list(VERBS))
    ap.add_argument("--out")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--mirror", default="")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--max-age-hours", dest="max_age_hours", type=float, default=24.0)
    # plan
    ap.add_argument("--abi", default="arm64-v8a")
    ap.add_argument("--native-only", dest="native_only", action="store_true")
    ap.add_argument("--min-size", dest="min_size", type=int, default=0)
    ap.add_argument("--max-size", dest="max_size", type=int, default=60_000_000)
    ap.add_argument("--min-sdk", dest="min_sdk", type=int, default=0)
    # so / exe
    ap.add_argument("--show", type=int, default=20)
    ap.add_argument("--only", default="")
    ap.add_argument("--flush-every", dest="flush_every", type=int, default=5,
                    help="fetch: 每 N 个样本把账目原子并入 manifest（防进程被杀丢账）")
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    _ensure(CORPUS)
    ev = Evidence(provider="samples-batch", provider_version="1.0",
                  operation=args.verb, subject="corpus",
                  authority=AUTHORITY_ARTIFACT)

    handlers = {"index": cmd_index, "plan": cmd_plan, "fetch": cmd_fetch,
                "exe": cmd_exe, "so": cmd_so, "stat": cmd_stat,
                "verify": cmd_verify}
    try:
        return handlers[args.verb](None, args, ev)
    except SystemExit:
        raise
    except Exception as exc:
        import traceback
        payload = {"verb": args.verb, "fatal": "unhandled: %s: %s"
                   % (type(exc).__name__, exc),
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_no_crash(exc, payload)
        if args.envelope:
            return ev.emit(payload, raw=args.raw)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 4


if __name__ == "__main__":
    sys.exit(main())
