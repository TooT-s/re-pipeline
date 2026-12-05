"""re_upgrade 的离线自测：不联网、不等配额，直接用注入的传输层验状态机。

为什么需要它：2026-12-03 匿名 GitHub 配额（60/小时）在盘点时用光，
13 个工具同时返回 403。当时的实现把 403 写进缓存并把 latest 置 None，
于是下一次运行把「已是最新」读成「上游没有版本」——一次网络故障被固化成了
永久结论。修完之后必须能证明修好了，而配额 40 分钟后才重置。
所以把网络那一层换成假的，直接测决策，而不是等时钟。

跑法：D:/python.exe ops/test_re_upgrade.py        （退出码 0 = 全过）
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import re_upgrade as U                                          # noqa: E402

FAILS = []


def check(name, got, want):
    ok = got == want
    print(("  pass  " if ok else "  FAIL  ") + name)
    if not ok:
        print(f"        got={got!r} want={want!r}")
        FAILS.append(name)


# ── 1. decide_state：六种状态各一条，含两个曾经混淆的 ──────────────────────
print("decide_state")


def ds(exists=True, loc="1.0", src="probe", rem=None):
    return U.decide_state(exists, loc, src, rem or {})


check("没装 → missing（不是 outdated）",
      ds(exists=False, loc=None, src="未安装", rem={"version": "2.0"}), "missing")
check("装了/远端更新 → outdated",
      ds(loc="1.0", rem={"version": "2.0"}), "outdated")
check("装了/远端同版 → current",
      ds(loc="2.0", rem={"version": "2.0"}), "current")
check("装了/远端更旧 → current（不上演降级）",
      ds(loc="2.0", rem={"version": "1.0"}), "current")
check("装了/这次 403 → unchecked（不是 current?）",
      ds(loc="1.0", rem={"version": None, "error": "HTTP 403"}), "unchecked")
check("装了/上游确实没版本 → current?（是结论）",
      ds(loc="1.0", rem={"version": None, "error": None}), "current?")
check("装了/本地版本问不出但远端有 → unknown",
      ds(loc=None, rem={"version": "2.0"}), "unknown")


# ── 2. 403 不得污染缓存：失败时代码必须保留旧的成功记录 ────────────────────
print("\n缓存不被 403 覆盖（模拟 remote_latest 返回 error）")
CALLS = []


def fake_remote_fail(tool, token=None, api_ok=True):
    CALLS.append(tool.get("name"))
    return {"version": None, "asset_url": None, "asset_name": None,
            "note": "GitHub 匿名配额耗尽（60 次/小时）", "error": "403 配额耗尽"}


def fake_remote_ok(tool, token=None, api_ok=True):
    CALLS.append(tool.get("name"))
    return {"version": "9.9.9", "asset_url": None, "asset_name": None,
            "note": "GitHub ok", "error": None}


import tempfile                                              # noqa: E402
from pathlib import Path                                      # noqa: E402

tmp = Path(tempfile.mkdtemp(prefix="re_upgrade_test_"))
U.CACHE = tmp / "cache.json"
U.STATE = tmp / "state.json"
U.MANIFEST = tmp / "manifest.json"

# 造一个最小 manifest：一个真存在的"工具"（用 python 自己当被测二进制）
import json                                                   # noqa: E402

manifest = {"tools": [
    {"name": "faketool", "kind": "github", "path": sys.executable,
     "version_cmd": [sys.executable, "-c",
                     "print('faketool 1.0.0')"],
     "version_regex": r"faketool\s+([0-9][0-9.]*)",
     "upstream": "example/faketool"},
]}
U.MANIFEST.write_text(json.dumps(manifest), encoding="utf-8")

_real_check_parser = type("A", (), {})


def run_check(refresh=True):
    a = _real_check_parser()
    a.only = None
    a.refresh = refresh
    a.max_age = U.DEFAULT_MAX_AGE
    a.json = True
    # 拦住配额探测，否则它会因为真实配额=0 而把 refresh 关掉
    U._gh_quota = lambda token: None
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        U.cmd_check(a)
    return json.loads(buf.getvalue())["rows"]


U.remote_latest = fake_remote_ok
rows = run_check()
r = rows[0]
check("第一次成功：state=outdated", r["state"], "outdated")
check("第一次成功：latest 落盘", r["latest"], "9.9.9")

U.remote_latest = fake_remote_fail
rows = run_check()
r = rows[0]
# 这一次会沿用到上次的 9.9.9，所以 state 仍是 outdated —— 结论没变，
# 只是 note 要说明它是沿用的。真正必须变的是「下次会不会重新查」。
check("第二次 403：结论沿用（state=outdated）", r["state"], "outdated")
check("第二次 403：沿用上次的 latest", r["latest"], "9.9.9")
check("第二次 403：note 说明是沿用的", "沿用" in r["note"], True)
saved = json.loads(U.CACHE.read_text(encoding="utf-8"))
check("第二次 403：缓存里 old at 仍在", bool(saved["faketool"].get("at")), True)
check("第二次 403：缓存里 latest 未被清空",
      saved["faketool"].get("latest"), "9.9.9")
check("第二次 403：缓存里记下 last_error",
      bool(saved["faketool"].get("last_error")), True)

# 没有任何旧结果可沿用时，403 必须落成 unchecked —— 这才是"版本不明"的真身。
print("\n无旧结果时 403 → unchecked")
(cache_now := json.loads(U.CACHE.read_text(encoding="utf-8")))
cache_now["faketool"].pop("latest", None)
U.CACHE.write_text(json.dumps(cache_now), encoding="utf-8")
rows = run_check()
check("无旧结果 + 403 → unchecked", rows[0]["state"], "unchecked")
check("无旧结果 + 403 → latest 为空", rows[0]["latest"], None)

# ── 3. 恢复后必须重新查，不能因为缓存里 at 很新就跳过 ───────────────────────
print("\n403 记录不得被当成有效缓存")
U.remote_latest = fake_remote_ok
CALLS.clear()
rows = run_check(refresh=False)          # 故意不 --refresh：仍应重新联网
check("带 last_error 的记录会被重查", CALLS, ["faketool"])
check("重查成功后 last_error 被清掉",
      "last_error" in json.loads(U.CACHE.read_text(encoding="utf-8"))["faketool"],
      False)
check("重查后 state 回到 outdated", rows[0]["state"], "outdated")


# ── 4. asset 守卫：不能把 ARM64/C 库当成 x86_64 CLI ────────────────────────
print("\nasset 架构/组件守卫")
tool = {"allow_component": False}
check("拒 aarch64", U._asset_ok("yara-x-capi-v1.25.0-aarch64-pc-windows-msvc.zip", tool), False)
check("拒 capi", U._asset_ok("yara-x-capi-v1.25.0-x86_64-pc-windows-msvc.zip", tool), False)
check("拒 32 位", U._asset_ok("tool-win32-x86.zip", tool), False)
check("拒源码包", U._asset_ok("Source code (zip)", tool), False)
check("收 x86_64", U._asset_ok("yara-x-v1.25.0-x86_64-pc-windows-msvc.zip", tool), True)

# ── 5. 版本比较：v 前缀/日期/两段式 ────────────────────────────────────────
print("\nvkey / is_newer")
check("v1.2 vs 1.10 → 1.10 新", U.is_newer("1.10", "v1.2"), True)
check("6.2.4 vs 6.2.6 → 4 不新于 6", U.is_newer("6.2.4", "6.2.6"), False)
check("同版不算新", U.is_newer("1.5.7", "1.5.7"), False)
check("日期快照可比", U.is_newer("2026.08.15", "2026.05.27"), True)

# ── 6. atom 兜底：配额耗尽时仍能出结论，且不能把预发布当目标 ──────────────
# 背景：匿名配额 60 次/小时，一次 check 就是 23 次。靠 API 意味着每两轮就
# 有一次全表变"未查成"。releases.atom / tags.atom 是网页端点，不计配额。
print("\natom 兜底（_atom_pick）")
check("有稳定版不挑预发布",
      U._atom_pick(["v4.0.0-alpha.2", "v4.0.0-alpha.1", "v3.2.0"], {}), "v3.2.0")
check("只有预发布时才用预发布",
      U._atom_pick(["v4.0.0-alpha.1"], {}), "v4.0.0-alpha.1")
check("丢弃 db/main 这类无版本标签",
      U._atom_pick(["db", "db_extra", "current-database", "Beta"], {}), None)
check("日期型快照取最大",
      U._atom_pick(["2026.05.27", "2026.04.20", "2025.08.19"], {}), "2026.05.27")
check("空输入不崩", U._atom_pick([], {}), None)

# ── 7. API 全挂时，remote_latest 必须靠 atom 拿到版本 ──────────────────────
# 这一条是 atom 通道真正要证明的东西：模拟 403 之后，ver 仍然有值，
# 且 error 必须为 None —— 拿到了数据就不是"没查成"。
# 注意：上面为了测缓存把 U.remote_latest 换成了假函数，这里必须拿一份
# **未被替换的**模块副本 + 真实 manifest，否则测的是假的自己。
print("\nAPI 403 时 atom 兜底（remote_latest）")
import importlib.util                                         # noqa: E402
_spec = importlib.util.spec_from_file_location(
    "re_upgrade_fresh", str(Path(__file__).resolve().parent / "re_upgrade.py"))
_F = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_F)
_F._gh = lambda url, token=None: {"__http__": 403, "__rl_remaining__": 0}
_FT = {t["name"]: t for t in _F.load_manifest()["tools"]}
_r = _F.remote_latest(_FT["floss"], "")
check("floss 靠 atom 拿到稳定版 3.2.0（不是 alpha）", _r["version"], "3.2.0")
check("拿到数据时 error 必须为空", _r["error"], None)
check("note 标明走的是 atom 不计配额通道", "atom" in (_r["note"] or ""), True)
# 反向：feed 有内容但没有版本标签 = 结论（上游确实没有），不是"没查成"。
_r2 = _F.remote_latest(_FT["die"], "")
check("DIE 无版本标签时 version 为空", _r2["version"], None)
check("DIE 无版本标签时 error 也为空（这是结论不是故障）", _r2["error"], None)

# ── 8. date-scheme 必须读包内快照号，不能用 mtime ──────────────────────────
# 实测事故：解压 2026.05.27 的快照后 mtime=2026.08.15，本地看起来比上游新，
# "该升级"被读成"已最新"。这类假阴性比误报危险得多。
print("\ndate-scheme 不用 mtime")
import tempfile as _tf                                            # noqa: E402
_d = _tf.mkdtemp()
_notes = os.path.join(_d, "release-notes.md")
with open(_notes, "w", encoding="utf-8") as _f:
    _f.write("<!-- 2026.05.27 -->\n\n# May 2026: Small hotfix release\n")
_fake = os.path.join(_d, "fake.exe")
with open(_fake, "wb") as _f:
    _f.write(b"MZ")
_t = {"name": "x64dbg", "version_scheme": "date", "path": _fake,
      "date_from": _notes}
_v, _src = U.local_version(_t)
check("从 release-notes 读到 2026.05.27", _v, "2026.05.27")
check("来源标明 release-notes", _src, "release-notes")
# 把 mtime 改到未来，证明它不再起作用
os.utime(_fake, (2_000_000_000, 2_000_000_000))
_v2, _ = U.local_version(_t)
check("改 mtime 不影响版本判定", _v2, "2026.05.27")

# ── 6. 平台守卫：本机是 Windows，Linux/macOS 的包一个都不能装 ─────────────
# 活证据：mandiant/GoReSym 的 asset_regex `GoReSym.*\.zip$` 先命中的是
# `GoReSym-linux.zip`。旧守卫只查架构不查 OS，它整条通过；当时没装坏纯属
# 运气 —— 那个 zip 里没有同名 `GoReSym.EXE`，落地阶段才拦下。换个仓库只要
# 两边同名，一键升级就会把能跑的工具换成跑不起来的 ELF/PE。
print("\n平台守卫（Windows 主机，用真实上游资产名）")
_tool_none = {}
# 必须拒：明确标注了别的 OS
for _n in ("GoReSym-linux.zip",
           "GoReSym-mac.zip",                       # 第一版只写了 macOS/darwin，漏的就是这个
           "floss-v3.2.0-linux.zip",
           "floss-v3.2.0-macos.zip",
           "yara-x-v1.25.0-x86_64-apple-darwin.tar.gz",
           "yara-x-v1.25.0-x86_64-unknown-linux-gnu.tar.gz",
           "radare2-6.2.6-android-aarch64.tar.gz",
           "radare2-6.2.6-uefi-x86_64.efi",
           "radare2-6.2.6-filc.tar.xz",
           "radare2-6.2.6-wasi-api.zip",
           "jadx-gui-1.5.7-mac-x86_64.dmg",
           "uv-aarch64-apple-darwin.tar.gz",
           "uv-arm-unknown-linux-musleabihf.tar.gz"):
    check("拒非 Windows: " + _n, U._asset_ok(_n, _tool_none), False)
# 必须收：Windows 的四种叫法都见过（windows / w64 / w32 / win），
# 以及完全没写平台的通用包
for _n in ("GoReSym-windows.zip",
           "floss-v3.2.0-windows.zip",
           "yara-x-v1.25.0-x86_64-pc-windows-msvc.zip",
           "radare2-6.2.6-w64.zip",
           "radare2-6.2.6-w32.zip",
           "jadx-1.5.7.zip",
           "jadx-gui-1.5.7-win.zip",
           "uv-x86_64-pc-windows-msvc.zip",
           "tool-1.2.3.zip"):
    check("收 Windows/无平台: " + _n, U._asset_ok(_n, _tool_none), True)
# 平台与架构同时判时，架构仍不能让 aarch64 的 Windows 包过关
check("aarch64 的 windows 包仍拒",
      U._asset_ok("yara-x-v1.25.0-aarch64-pc-windows-msvc.zip", _tool_none), False)

# ── 7. 备份与 staging：失败的运行不该留下任何痕迹 ───────────────────────────
# 旧实现在 _find_member 之前就无条件备份，于是"zip 里没有目标文件、什么都没换"
# 的一次失败运行也在磁盘上留下 .bak —— 事后分不清哪份备份对应哪次真实替换。
print("\n延迟备份 + staging 清理")
import shutil as _sh                                            # noqa: E402
import tempfile as _tf2                                         # noqa: E402
import zipfile as _zf                                           # noqa: E402
from pathlib import Path as _P                                  # noqa: E402

_root = _P(_tf2.mkdtemp())


def _reset_case():
    _sh.rmtree(_root / "case", ignore_errors=True)
    (_root / "case" / "tool").mkdir(parents=True)
    (_root / "case" / "tool" / "x.exe").write_bytes(b"OLD")


def _names():
    return sorted(p.name for p in (_root / "case" / "tool").iterdir())


# 首次安装：目标不存在，不是错误
_sh.rmtree(_root / "case", ignore_errors=True)
(_root / "case" / "tool").mkdir(parents=True)
_b, _w = U._backup_before_replace(str(_root / "case" / "tool" / "x.exe"))
check("首次安装不算备份失败", _b, None)
check("首次安装给出「无需备份」理由", "无需备份" in _w, True)

# 目标存在 → 生成备份
_reset_case()
_b, _w = U._backup_before_replace(str(_root / "case" / "tool" / "x.exe"))
check("有旧文件时生成 .bak", bool(_b) and _w == "", True)

# 失败的安装（zip 里没有同名成员）不得留下 .bak
_reset_case()
_wrong = _root / "case" / "wrong.zip"
with _zf.ZipFile(_wrong, "w") as _z:
    _z.writestr("GoReSym", b"ELF")          # 只有无扩展名的 ELF，没有 x.exe
_t = {"name": "boot", "path": str(_root / "case" / "tool" / "x.exe"),
      "kind": "github"}
_ok, _msg = U._install_tool(
    _t, {"version": "9.9.9", "asset_url": _wrong.as_uri(),
         "asset_name": "wrong.zip"}, True)
_after = _names()
check("zip 无同名成员时安装失败", _ok, False)
check("失败的安装不留下 .bak",
      any(".bak-" in _n for _n in _after), False)
check("失败的安装不改动原文件",
      (_root / "case" / "tool" / "x.exe").read_bytes(), b"OLD")

# 成功的替换：恰好 1 个 .bak，staging 只留本次 zip
_reset_case()
_right = _root / "case" / "right.zip"
with _zf.ZipFile(_right, "w") as _z:
    _z.writestr("pkg/x.exe", b"NEW")
    _z.writestr("pkg/readme.txt", b"hi")
_ok, _msg = U._install_tool(
    _t, {"version": "9.9.9", "asset_url": _right.as_uri(),
         "asset_name": "right.zip"}, True)
_after = _names()
check("成功替换", _ok, True)
check("成功替换恰好 1 个 .bak",
      len([_n for _n in _after if ".bak-" in _n]), 1)
check("新文件已落地",
      (_root / "case" / "tool" / "x.exe").read_bytes(), b"NEW")
_stage = _root / "case" / "tool" / ".re_upgrade-staging"
_left = sorted(p.name for p in _stage.iterdir()) if _stage.exists() else []
check("staging 只留本次 zip（解压树被清掉）", _left, ["boot-9.9.9-right.zip"])

# ── 9. check --only 不得抹掉没查的行 + upgrade 的退出码 ────────────────────
# 两个真实缺陷的回归钉：
#  a) `check --only die` 曾把整表 state 覆盖成 1 行（23 → 1），之后
#     `upgrade --all` 全变成「状态里没有 latest」。state 是整表快照，
#     --only 只该替换它查到的那几行。
#  b) `current?`（查到了、但上游没有可比版本号：闭源 GUI 授权、atom 无版本
#     标签）曾被当成「没查过 → 去跑 check」，那条提示是个死循环，而且
#     rc 恒为 1，批量升级的退出码永远不可能是 0。
print("\ncheck --only 合并 + upgrade 退出码")

_two = {"tools": [
    {"name": "alpha", "kind": "github", "path": sys.executable,
     "version_cmd": [sys.executable, "-c", "print('alpha 1.0.0')"],
     "version_regex": r"alpha\s+([0-9][0-9.]*)", "upstream": "example/alpha"},
    {"name": "beta", "kind": "github", "path": sys.executable,
     "version_cmd": [sys.executable, "-c", "print('beta 1.0.0')"],
     "version_regex": r"beta\s+([0-9][0-9.]*)", "upstream": "example/beta"},
]}
U.MANIFEST.write_text(json.dumps(_two), encoding="utf-8")
U.remote_latest = fake_remote_ok
U.CACHE.write_text("{}", encoding="utf-8")
U.STATE.write_text("{}", encoding="utf-8")


class _A:
    pass


def _check_args(only=None):
    a = _A()
    a.only = only
    a.refresh = True
    a.max_age = U.DEFAULT_MAX_AGE
    a.json = True
    return a


def _run_check_rows(only=None):
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = U.cmd_check(_check_args(only))
    return json.loads(buf.getvalue())["rows"], rc


rows, _ = _run_check_rows()
check("全量 check 落 2 行", len(rows), 2)

rows, rc = _run_check_rows(only="alpha")
check("--only alpha 返回 1 行", len(rows), 1)
# check 的 rc 是"有没有可升级项"，不是"跑成功没成功"。alpha 在 fake_remote_ok
# 下是 1.0.0 -> 9.9.9，所以 rd=1 才是对的。这里钉住的是**语义**：rc 只看本次
# 查到的那一行，不受 state 里另外那行影响（beta 同样是 outdated，无法区分，
# 所以另造一个只有 alpha 过期的场景来验，见下）。
check("--only alpha 因 alpha 过期 → rc=1", rc, 1)

# rc 只由本次查到的行决定：state 里另存一个 outdated 的 beta，而这次只查
# alpha、且 alpha 是最新的 —— rc 必须是 0，否则 `check --only X` 就没法用来
# 判断单个工具的状态。
def fake_remote_current(tool, token=None, api_ok=True):
    CALLS.append(tool.get("name"))
    return {"version": "1.0.0", "asset_url": None, "asset_name": None,
            "note": "GitHub ok", "error": None}


_st = json.loads(U.STATE.read_text(encoding="utf-8"))
for _r in _st["rows"]:
    if _r["name"] == "beta":
        _r["state"] = "outdated"
        _r["local"] = "0.9.0"
        _r["latest"] = "2.0.0"
U.STATE.write_text(json.dumps(_st), encoding="utf-8")
U.remote_latest = fake_remote_current
U.CACHE.write_text("{}", encoding="utf-8")
rows, rc = _run_check_rows(only="alpha")
check("另存的 beta 过期不影响 --only alpha 的 rc", rc, 0)
check("alpha 自身判定为 current", rows[0]["state"], "current")
_saved = json.loads(U.STATE.read_text(encoding="utf-8"))["rows"]
check("合并后 beta 的 outdated 没被覆盖",
      [r["state"] for r in _saved if r["name"] == "beta"], ["outdated"])
_saved = json.loads(U.STATE.read_text(encoding="utf-8"))["rows"]
check("--only 后 state 仍保留 2 行（不抹掉 beta）", len(_saved), 2)
check("--only 后 beta 还在",
      sorted(r["name"] for r in _saved), ["alpha", "beta"])


def _upgrade_args(all_=True, yes=True, names=None):
    a = _A()
    a.all = all_
    a.yes = yes
    a.names = names
    return a


def _run_upgrade(**kw):
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = U.cmd_upgrade(_upgrade_args(**kw))
    return rc, buf.getvalue()


# 两行都是 current?（有 local、无 latest）→ 都跳过，rc 必须是 0
_st = json.loads(U.STATE.read_text(encoding="utf-8"))
for _r in _st["rows"]:
    _r["state"] = "current?"
    _r["latest"] = None
    _r["note"] = "闭源，只做版本提示"
U.STATE.write_text(json.dumps(_st), encoding="utf-8")

rc, out = _run_upgrade()
check("current? 全跳过时 rc=0", rc, 0)
check("跳过时带出原因", "无法比对版本" in out, True)
check("不再提示「没查过最新版」", "没查过最新版" in out, False)

# 真·没有 latest 且不是 current? → 仍必须 rc=1（别把两者合并）
_st = json.loads(U.STATE.read_text(encoding="utf-8"))
_st["rows"][0]["state"] = "missing"
U.STATE.write_text(json.dumps(_st), encoding="utf-8")
rc, out = _run_upgrade(names=[_st["rows"][0]["name"]], all_=False)
check("真没 latest 时 rc=1", rc, 1)
check("真没 latest 时提示去 check", "先跑" in out, True)

# --all 不带 --yes 必须拒绝
rc, out = _run_upgrade(all_=True, yes=False)
check("--all 无 --yes 拒绝", rc, 2)

print()
if FAILS:
    print(f"FAILED {len(FAILS)}: {FAILS}")
    sys.exit(1)
print("全部通过")
