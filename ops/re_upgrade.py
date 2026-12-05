#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ops/re_upgrade.py —— 逆向工具链的**版本检测 + 一键升级**。

为什么要它
----------
这套栈里有 20+ 个外部工具，来源很杂：GitHub Releases（capa/FLOSS/radare2/
kuna/jadx/apktool/YARA-X/x64dbg/GoReSym）、PyPI（frida/objection）、choco
（jadx 有时走这个）、uv tool（pyghidra-mcp/semble/wireshark-mcp）、以及
"买了装在固定目录、只能手工换"的商业件（IDA / Binary Ninja / JEB）。

`ops/mcp-version-audit.ps1` 只覆盖 **MCP 服务器**这一层（它读 overall-mcp 的
registry）。本文件覆盖 **CLI 工具**那一层，两者互补、互不重叠。

设计约束（都是踩过的坑）
------------------------
1. **只读检测 vs 写入升级必须分开**：`check` 不碰磁盘，`upgrade` 必须先备份再动。
   一键升级最容易干的事就是把一个能用的工具换成装不上的新版。
2. **比较版本号而不是比字符串**：`1.5.5` vs `1.5.10` 字符串比较是错的；
   tag 里有 `v`/`V` 前缀、`-rc1` 后缀、日期形态（`20261028.0.3`）都要吃掉。
3. **GitHub 匿名限额 60/h**：结果落盘缓存，`--max-age` 内不重复请求；
   一次失败不能把整张表判成"最新"（写成 `unknown` 而不是 `up-to-date`）。
4. **有 asset 才算能自动装**：只有 tag 没有二进制附件的仓库（如 JEB 的
   自研工具）只能提示"去官网换"，不能假装能一键。
5. **Windows 上"替换正在运行的 exe"会失败**：所有升级都先下到 staging、
   校验（zip 完整性 / 可执行性）、再原子替换，失败回滚。

用法
----
    python ops/re_upgrade.py check                # 全部检查（用缓存）
    python ops/re_upgrade.py check --refresh      # 强制联网
    python ops/re_upgrade.py check --only capa,floss
    python ops/re_upgrade.py upgrade capa         # 只升一个
    python ops/re_upgrade.py upgrade --all --yes  # 全升（危险，需 --yes）
    python ops/re_upgrade.py list                 # 清单与本地状态

manifest 在 ops/tools.manifest.json（本文件旁边），每条记录：
    name / kind / path / version_cmd / version_regex / upstream / asset_regex /
    install / note
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

# 本机控制台是 GBK(cp936)，而本文件会打 ✓/✗/→ —— 不重配就会
# UnicodeEncodeError: 'gbk' codec can't encode character '\u2713'。
# 必须在任何输出之前做，且 errors="replace" 兜住更罕见的字符。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")   # type: ignore[attr-defined]
    except (AttributeError, ValueError, OSError):
        pass

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "tools.manifest.json"
CACHE = HERE / ".re_upgrade_cache.json"
STATE = HERE / ".re_upgrade_state.json"
STAGING = HERE / ".upgrade-staging"

UA = {"User-Agent": "dsh-re-upgrade", "Accept": "application/vnd.github+json"}
DEFAULT_MAX_AGE = 6 * 3600          # 6 小时


# ── 版本号比较 ──────────────────────────────────────────────────────────────

_VER_RX = re.compile(r"(\d+(?:\.\d+)*)")


def vkey(s: str) -> tuple:
    """把任意版本串折成可比较的元组。

    处理：`v1.2.3` / `1.2.3-rc1` / `v3.2.0-0-g69e8ea2` / `20261028.0.3`。
    取第一段数字串切成 int 元组；后缀里的预发布标记排在正式版**之前**
    （1.2.3-rc1 < 1.2.3），因为预发布不是"更新"。
    """
    if not s:
        return (0,)
    s = s.strip().lstrip("vV")
    m = _VER_RX.search(s)
    if not m:
        return (0,)
    parts = tuple(int(x) for x in m.group(1).split(".") if x.isdigit())
    pre = -1 if re.search(r"(rc|alpha|beta|dev|pre)", s, re.I) else 0
    return parts + (pre,)


def is_newer(remote: str, local: str) -> bool:
    return vkey(remote) > vkey(local)


# ── manifest ────────────────────────────────────────────────────────────────

def load_manifest() -> dict:
    if not MANIFEST.exists():
        return {"tools": []}
    with open(MANIFEST, encoding="utf-8") as f:
        return json.load(f)


def _load_json(p: Path, default):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save_json(p: Path, obj) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)


def _ago(ts) -> str:
    """把上次成功查询的时间说成人话，用于「沿用 X 前查到的版本」。"""
    if not ts:
        return "早先"
    d = max(0, time.time() - float(ts))
    if d < 3600:
        return f"{int(d // 60)} 分钟前"
    if d < 86400:
        return f"{int(d // 3600)} 小时前"
    return f"{int(d // 86400)} 天前"


# ── 本地版本 ────────────────────────────────────────────────────────────────

def local_version(tool: dict) -> tuple[str | None, str]:
    """返回 (版本, 来源说明)。探测不到就返回 (None, 原因)。

    **绝不**拿文件时间当版本号 —— 那会把"很久没动"误报成"很旧"，
    也会把"刚下载但版本没变"误报成"已最新"。
    """
    explicit = tool.get("local_version")
    if explicit:
        return str(explicit), "manifest"

    # 日期型版本（x64dbg 的 snapshot 只发日期、没有语义版本）。
    #
    # **不要用 mtime**：解压出来的文件 mtime 是"解压那一刻"，不是"哪个快照"。
    # 实测 2026.12.03 升级时解压了 2026.05.27 的快照，mtime 折算成 2026.08.15，
    # 于是本地看起来比上游还新 —— 直接把"该升级"读成"已最新"，是最危险的一类
    # 假阴性。上游自己会在包里带 release-notes.md，首行就是 `<!-- 2026.05.27 -->`，
    # 读它才是读"这是哪个快照"。
    if tool.get("version_scheme") == "date":
        notes = tool.get("date_from")
        if notes:
            p = Path(notes)
            if p.exists():
                try:
                    head = p.read_text(encoding="utf-8", errors="replace")[:4000]
                except OSError:
                    head = ""
                m = re.search(r"(\d{4}\.\d{2}\.\d{2})", head)
                if m:
                    return m.group(1), "release-notes"
        return None, "date-scheme 但没读到快照日期（manifest 补 date_from）"

    # pip / uv tool 装的包：问的是**包元数据**，不是 exe 自报。
    # frida 就是活证据：`frida --version` 报 17.25.2（frida 核心），
    # 而我们要升的是 frida（同号）但 frida-tools 是另一个包(14.13.2)
    # —— 拿错对象会把"最新"判成"超前"。
    if tool.get("kind") == "uvtool" and tool.get("package"):
        # uv tool 装在 uv 自己的 venv 里，D:\python.exe 看不见，必须问 uv。
        uv = tool.get("uv") or shutil.which("uv") or \
            r"C:\Users\20484\.local\bin\uv.EXE"
        try:
            p = subprocess.run([uv, "tool", "list"], capture_output=True,
                               timeout=120, stdin=subprocess.DEVNULL)
            raw = (p.stdout or b"").decode("utf-8", "replace")
            m = re.search(rf"^{re.escape(tool['package'])}\s+v([0-9][0-9.]*)",
                          raw, re.MULTILINE)
            if m:
                return m.group(1), "uv-tool"
            return None, "未安装（uv tool list 里没有）"
        except Exception as exc:                             # noqa: BLE001
            return None, f"uv tool list 失败: {type(exc).__name__}"

    if tool.get("kind") == "pypi" and tool.get("package"):
        py = tool.get("python") or r"D:\python.exe"
        code = (f"import importlib.metadata as m;print(m.version({tool['package']!r}))")
        try:
            p = subprocess.run([py, "-c", code], capture_output=True,
                               timeout=60, stdin=subprocess.DEVNULL)
            out = (p.stdout or b"").decode("utf-8", "replace").strip()
            if p.returncode == 0 and out and _VER_RX.search(out):
                return out, "pkg-meta"
            return None, "未安装"
        except Exception as exc:                             # noqa: BLE001
            return None, f"元数据探测失败: {type(exc).__name__}"

    argv = tool.get("version_cmd")
    if argv:
        try:
            p = subprocess.run(argv, capture_output=True, timeout=30,
                               stdin=subprocess.DEVNULL,
                               env={**os.environ, "PYTHONUTF8": "1",
                                    "PYTHONIOENCODING": "utf-8"})
            raw = (p.stdout or b"").decode("utf-8", "replace") + \
                  (p.stderr or b"").decode("utf-8", "replace")
            rx = tool.get("version_regex")
            if rx:
                m = re.search(rx, raw, re.MULTILINE)
                if m:
                    return (m.group(1) if m.groups() else m.group(0)), "cmd"
            else:
                m = _VER_RX.search(raw)
                if m:
                    return m.group(1), "cmd"
        except Exception as exc:                             # noqa: BLE001
            return None, f"version_cmd failed: {type(exc).__name__}"

    # PE 版本资源是可信的次选（不是文件时间）
    path = tool.get("path")
    if path and os.path.exists(path):
        try:
            import pefile  # type: ignore
            pe = pefile.PE(path, fast_load=True)
            fv = None
            for fi in getattr(pe, "FileInfo", []) or []:
                for entry in fi:
                    if getattr(entry, "Key", b"") == b"FileVersion":
                        fv = entry.StringTable
                        break
            if fv:
                for st in fv.values():
                    for k, v in st.entries.items():
                        if k == b"FileVersion":
                            return v.decode("utf-8", "replace"), "pe"
        except Exception:                                    # noqa: BLE001
            pass
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"(Get-Item -LiteralPath '{path}').VersionInfo.FileVersion"],
                capture_output=True, timeout=20)
            txt = (out.stdout or b"").decode("utf-8", "replace").strip()
            if txt and _VER_RX.search(txt):
                return _VER_RX.search(txt).group(1), "pe"
        except Exception:                                    # noqa: BLE001
            pass
    return None, "探测不到（manifest 里补 local_version）"


# ── 远端最新版 ──────────────────────────────────────────────────────────────

def _gh(url: str, token: str | None) -> dict | list | None:
    h = dict(UA)
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        # 把配额剩余也带出来：403 有可能是"这个仓库没有"，
        # 也有可能是"匿名 60 次/小时用光了"，而两者的处置完全不同。
        out = {"__http__": e.code}
        try:
            out["__rl_remaining__"] = int(e.headers.get("X-RateLimit-Remaining"))
            out["__rl_reset__"] = int(e.headers.get("X-RateLimit-Reset"))
        except (TypeError, ValueError):
            pass
        return out
    except Exception:                                        # noqa: BLE001
        return None


# ── atom 兜底通道：不消耗 GitHub API 配额 ───────────────────────────────────
# 背景：匿名配额 60 次/小时，一次 23 个工具的 check 就是 23 次，两轮就跑光。
# 而 github.com/<repo>/releases.atom 是**网页**端点，走的是 CDN，不计入
# api.github.com 的 core 配额 —— 实测连续抓 15 个仓库仍是 200。
#
# 但 feed 和 API 有三处语义差异，必须显式处理，否则兜底会给出**错**的结论：
#   1. releases.atom **包含预发布**，而 API 的 releases/latest 排除它。
#      活证据：mandiant/flare-floss 的 atom 第一条是 v4.0.0-alpha.2，
#      而 latest 是 3.2.0 —— 直接取第一条会让本机 3.2.0 被误报成"该升到 alpha"。
#   2. releases.atom 只有标题，**没有 asset 列表** —— 所以只能判版本，
#      不能据此一键下载。asset_url 仍要留给 API 轮次去取。
#   3. 没有 release 的仓库要在 tags.atom 里找，而 tag 是**字典序**排的
#      （Detect-It-Easy 的 "db" 分支标签会排在版本标签前面），必须按版本序挑。
_ATOM_URL = "https://github.com/{full}/{kind}.atom"
_PRE_RX = re.compile(r"(rc\d|[-_.](alpha|beta|dev|pre|nightly|snapshot))", re.I)
_ENTRY_RX = re.compile(r"<entry>(.*?)</entry>", re.S)
_TITLE_RX = re.compile(r"<title>(.*?)</title>", re.S)
_UPDATED_RX = re.compile(r"<updated>(.*?)</updated>", re.S)


def _atom_entries(full: str, kind: str = "releases") -> list[dict] | None:
    """读 GitHub atom feed，返回 [{title, updated}]。**不消耗 API 配额**。

    kind: `releases` 或 `tags`。

    返回值区分三件事 —— 这三个在旧实现里被合并成"空列表"，导致 de4dot
    （有 feed 但没有任何 release/tag）被误报成"配额耗尽，没查成"：
      · None  → 这个 feed 打不开（404 / 断网 / 被墙）—— **没查到**
      · []    → feed 打开了，但里面没有任何条目 —— **上游确实没有** (结论)
      · [...] → 有内容

    兜底通道坏了只应该退回"没查到"，不应该让整个 check 崩掉。
    """
    url = _ATOM_URL.format(full=full, kind=kind)
    req = urllib.request.Request(url, headers={"User-Agent": UA["User-Agent"]})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            xml = r.read().decode("utf-8", "replace")
    except Exception:                                        # noqa: BLE001
        return None
    out = []
    for body in _ENTRY_RX.findall(xml):
        mt = _TITLE_RX.search(body)
        if not mt:
            continue
        mu = _UPDATED_RX.search(body)
        out.append({"title": _unxml(mt.group(1)).strip(),
                    "updated": (mu.group(1).strip() if mu else "")})
    return out


def _unxml(s: str) -> str:
    return (s.replace("&lt;", "<").replace("&gt;", ">")
             .replace("&quot;", '"').replace("&#39;", "'").replace("&amp;", "&"))


def _atom_pick(titles: list[str], tool: dict) -> str | None:
    """从一串 tag 标题里挑出"该拿来跟本地比"的那一个。

    先按版本序取最大，再做**预发布降级**：只要有稳定版，就不拿预发布当目标。
    这一步不能省 —— vkey() 认为 4.0.0-alpha.2 > 3.2.0（预发布排在**同号**正式版
    之前，但比低一档的正式版新），所以排序本身挑不出"该不该升 alpha"，
    必须靠语义判断：用户装的是稳定版，默认不追预发布。
    """
    scored = []
    for t in titles:
        k = vkey(t)
        if k == (0,):
            continue                        # "db" / "main" 这类无版本标签
        scored.append((k, t))
    if not scored:
        return None
    scored.sort(reverse=True)
    stable = [t for _, t in scored if not _PRE_RX.search(t)]
    return stable[0] if stable else scored[0][1]


def _gh_reason(code, token: str | None) -> str:
    """把 HTTP 码翻译成"为什么没查到"，让 note 能直接读。"""
    if code == 403:
        if token:
            return "GitHub 403（token 权限不足或配额耗尽）"
        return "GitHub 匿名配额耗尽（60 次/小时），授权后为 5000 次/小时"
    if code == 429:
        return "GitHub 限流（429）"
    if code in (500, 502, 503, 504):
        return f"GitHub 服务端错误（HTTP {code}）"
    if code == 404:
        return "GitHub 仓库或资源不存在（404）"
    return f"GitHub HTTP {code}"


def _gh_quota(token: str | None) -> dict | None:
    """查 GitHub 配额。/rate_limit **不计入** core 配额，可以放心先问一句。

    返回 {limit, remaining, used, reset}，查不到则 None（网络不通时宁可
    当作"配额未知"继续跑，也不要因为探测失败就整个降级成离线）。
    """
    j = _gh("https://api.github.com/rate_limit", token)
    if not isinstance(j, dict) or "__http__" in j:
        return None
    core = (j.get("resources") or {}).get("core") or {}
    if "remaining" not in core:
        return None
    return {"limit": core.get("limit"), "remaining": core.get("remaining"),
            "used": core.get("used"), "reset": core.get("reset")}


# 架构/组件/平台守卫。asset_regex 只回答"这个文件是这个工具的吗"，
# 不回答"这文件能在这台机器上跑吗"。这三件事分开判：
#   · 拒绝非本机架构：aarch64 / arm64 / armv7 / i686 / 32 位 x86(无 x86_64 时)
#   · 拒绝明显不是 CLI 的组件：capi(给 C 程序嵌的库) / .pdb(调试符号)
#     / .nupkg / .msi(可选，先不拒) 
#   · 拒绝源码包：Source code (zip|tar.gz) —— GitHub 自动挂的，永远不该下
#   · **拒绝非本机平台**：linux / darwin / macos / freebsd。
#     活证据：mandiant/GoReSym 的 asset_regex `GoReSym.*\.zip$` 先命中的是
#     `GoReSym-linux.zip`。旧实现只查架构，linux 包全过——本机是 Windows，
#     装上去就是一个跑不起来的 ELF。当时逃过一劫纯属运气：那个 zip 里没有
#     同名 `GoReSym.EXE`，落地阶段 _find_member 找不到文件才拦下。换个仓库
#     只要两边同名，一键升级就会把能跑的工具换成废文件。
_ARCH_BAD = re.compile(r"aarch64|arm64|armv7|arm-|i[3-6]86|win32|"
                       r"x86[_-](?!64)|32bit", re.I)
_ARCH_GOOD = re.compile(r"x86[_-]64|amd64|x64", re.I)
_COMP_BAD = re.compile(r"capi|\.pdb$|\.nupkg$|source\s*code|\.sha256$", re.I)
# 本机是 Windows。判据**不是**"匹配到别的系统就拒"，而是反过来：
# 一旦出现明确的非 Windows 系统标记、且没有任何 Windows 标记 → 拒。
# 为什么反过来：逐个排除会漏（第一版只写了 linux/darwin/macos，实测
# mandiant/GoReSym 立刻漏过 `GoReSym-mac.zip`）。而 Windows 的叫法同样杂乱，
# 实测本机这几个上游就有四种：windows / w64 / pc-windows-msvc / win。
_OS_BAD = re.compile(
    r"(?<![a-z])(linux|darwin|macos|mac|apple|freebsd|openbsd|netbsd|"
    r"solaris|illumos|android|iphoneos|ios|wasi|filc|uefi|musl|gnu|"
    r"redox|haiku)(?![a-z])", re.I)
_OS_GOOD = re.compile(
    r"(?<![a-z])(windows|win64|win32|win|w64|w32)(?![a-z])", re.I)
# 本机平台。留成常量而不是硬编码 True，是为了这个守卫能被测试替换。
HOST_OS = "windows"


def _asset_ok(name: str, tool: dict) -> bool:
    """这个 asset 能不能装到本机并真的跑起来。默认策略 = 保守。"""
    if not name:
        return False
    if _COMP_BAD.search(name):
        return False
    # 只有明确声明"这个工具的产物就是给嵌入用的库"时才允许 capi 类
    if tool.get("allow_component"):
        return True
    if _ARCH_BAD.search(name):
        return False
    # 平台守卫：名字里写了别的 OS、又没写本机 OS → 拒。
    # 两个都写（"foo-win-linux.zip"）时不拒，交给落地阶段按文件名判断。
    if HOST_OS == "windows" and _OS_BAD.search(name) and not _OS_GOOD.search(name):
        return False
    # 名称里既没写架构也没写平台 → 大概率是通用 zip，允许；
    # 但只要写了架构，就必须是 x64（上面已经拒了非 x64）。
    return True


def remote_latest(tool: dict, token: str | None = None,
                  api_ok: bool = True) -> dict:
    """查远端最新版。返回 {version, asset_url, asset_name, note, error}。

    `error` 区分两种"没有版本"：
      · error=None 且 version=None  → 问到了，**上游确实没有可比的版本**
        （manual 类、upstream 没发 release、tag 里没版本号）。
      · error="..."                 → 没问到（403 配额耗尽 / 网络不通 / 5xx）。
    这两件事在下游必须分开：前者是结论，后者只是这次没查成，
    不能因为一次 403 就把"已是最新"改写成"版本不明"。

    `api_ok=False`：已知 GitHub API 配额为 0，别去打 api.github.com，
    直接走 atom 网页 feed（不计配额）。PyPI/manual 分支与配额无关，照常查。
    """
    kind = tool.get("kind", "")
    out = {"version": None, "asset_url": None, "asset_name": None,
           "note": "", "error": None}

    if kind in ("pypi", "uvtool"):
        pkg = tool.get("package")
        suffix = f"（uv tool upgrade {pkg}）" if kind == "uvtool" else ""
        try:
            with urllib.request.urlopen(
                    f"https://pypi.org/pypi/{pkg}/json", timeout=20) as r:
                j = json.loads(r.read().decode("utf-8"))
            out["version"] = j["info"]["version"]
            out["note"] = f"PyPI {pkg}{suffix}"
        except Exception as exc:                             # noqa: BLE001
            out["note"] = f"PyPI 查询失败: {type(exc).__name__}"
            out["error"] = out["note"]
        return out

    if kind == "manual":
        out["note"] = tool.get("note") or "人工升级（无自动通道）"
        return out

    upstream = tool.get("upstream")
    if not upstream:
        out["note"] = "无 GitHub 上游坐标"
        return out

    slug = re.sub(r"^https?://(www\.)?github\.com/", "", upstream).rstrip("/")
    slug = re.sub(r"\.git$", "", slug)
    parts = slug.split("/")
    if len(parts) < 2:
        out["note"] = f"上游坐标看不懂: {upstream}"
        return out
    full = f"{parts[0]}/{parts[1]}"

    rel = _gh(f"https://api.github.com/repos/{full}/releases/latest", token) \
        if api_ok else {"__http__": 403, "__rl_remaining__": 0}
    tag = None
    if isinstance(rel, dict) and "__http__" not in rel:
        tag = rel.get("tag_name")
        assets = rel.get("assets") or []
        rx = tool.get("asset_regex")
        if rx:
            # 光靠 asset_regex 会挑错架构/挑错组件：实测 VirusTotal/yara-x 的
            # `yara-x-.*windows.*\.zip$` 同时命中 capi(C 库) 与 aarch64(ARM64)，
            # 装上去就是一个"装好了但跑不起来"的包 —— 比装不上更难查。
            # 因此在这里做**架构/组件/平台守卫**，正则只负责"这个 asset 是这工具吗"。
            cands = [a for a in assets
                     if re.search(rx, a.get("name", ""), re.I)]
            matched = list(cands)
            cands = [a for a in cands if _asset_ok(a.get("name", ""), tool)]
            if cands:
                out["asset_url"] = cands[0].get("browser_download_url")
                out["asset_name"] = cands[0].get("name")
            elif matched:
                # 正则命中了、但全被守卫拒掉 —— 这是**要看见**的事件，
                # 否则一键升级会在没有下载地址时只报"上游没有对应平台的 asset"，
                # 而真实原因是守卫起了作用。旧实现下面那行无条件
                # `out["note"] = f"GitHub {full} releases/latest"` 会把它覆盖掉，
                # 于是拒绝记录永久丢失（GoReSym 挑中 linux 包时就是这样）。
                names = ", ".join(a.get("name", "") for a in matched[:6])
                out["note"] = (f"{full}: asset_regex 命中的都被架构/组件/平台守卫拒了"
                               f"（候选: {names}）")
        # 只在上面没写下更有信息量的诊断时才补默认说明
        if not out.get("note"):
            out["note"] = f"GitHub {full} releases/latest"
    else:
        # API 这条走不通（无 release / 配额耗尽 / 5xx / 断网）。
        # 先退到 atom 网页 feed —— 它不计入 api.github.com 配额，
        # 所以配额用尽时仍能给出结论，而不是让 17 个工具齐刷刷变"未查成"。
        # 只有 atom 也给不出任何版本时，才按原来的错误路径报"没查成"。
        got_atom = False
        saw_feed = False        # 读到过可用的 feed = 证据；读不到 = 没证据
        for kind, why in (("releases", "releases.atom（不计配额）"),
                          ("tags", "tags.atom（不计配额）")):
            entries = _atom_entries(full, kind)
            if entries is None:
                continue                       # 这个 feed 打不开，换下一个
            saw_feed = True
            picked = _atom_pick([e["title"] for e in entries], tool)
            if picked:
                tag = picked
                out["note"] = f"GitHub {full} {why}"
                got_atom = True
                break
        if not got_atom and saw_feed:
            # feed 读到了、但里面没有任何带版本号的标签（Detect-It-Easy 的
            # db/db_extra/current-database、de4dot 的空 feed）。
            # 这是**结论**，不是故障：上游确实没有可比的版本。
            # 报成"配额耗尽"会把一次本来就能下的判断说成没查成，
            # 下次还得重查、还得再问一遍同样的问题。
            out["note"] = f"GitHub {full} atom feed 无带版本号的标签"
            return out
        if not got_atom:
            code = rel.get("__http__") if isinstance(rel, dict) else "?"
            out["note"] = f"GitHub {full} 不可用（HTTP {code}）"
            out["error"] = _gh_reason(code, token)
            return out

    if tag:
        if tool.get("tag_regex"):
            m = re.search(tool["tag_regex"], tag)
            if m:
                out["version"] = m.group(1) if m.groups() else m.group(0)
        if not out.get("version"):
            cleaned = re.sub(r"^[vV]", "", tag).strip()
            # `Ghidra_12.2_build` / `kuna-v1.1004` 这类：取第一段像版本的数字串
            m = _VER_RX.search(cleaned)
            out["version"] = m.group(1) if m else None
            if not m:
                out["note"] += "；tag 里没有版本号"
    return out


# ── check ───────────────────────────────────────────────────────────────────

def decide_state(exists: bool, loc, src: str, rem: dict) -> str:
    """把一个工具归类成六种状态之一。**纯函数**，不用网络也不用磁盘。

    分开的理由（每一条都对应一次实际踩过的误判）：
      missing     包根本没装 —— 不是 outdated，否则"清单里可选但没装的东西"
                  会挤进可升级列表。
      outdated    本地有版本、远端有版本、远端更新。
      current     本地有版本、远端版本不比本地新。
      unchecked   **这次没查成**（403 配额 / 网络断 / 5xx），且手上没有任何
                  可沿用的旧结果。它会随下一次运行而改变，不能和 current?
                  混为一谈。
      current?    问到了，但上游确实没有可比的版本（manual 类、没发 release、
                  tag 里没有版本号）。这是结论，不会自己变。
      unknown     装了但本地版本问不出来。

    注意：`rem.error` 存在但 `rem.version` 也有（从上次成功结果沿用）时，
    这里仍按 version 判成 outdated/current —— 那条结论五分钟前还成立，
    藏起来只会让用户错过真该升的东西；note 里会写明它是沿用的。
    这条规则由 test_re_upgrade.py 钉住。
    """
    installed = exists and src not in ("未安装", "探测不到（manifest 里补 local_version）")
    if not exists or src == "未安装":
        return "missing"
    if installed and loc and rem.get("version"):
        return "outdated" if is_newer(rem["version"], loc) else "current"
    if installed and loc and rem.get("error"):
        return "unchecked"
    if installed and loc:
        return "current?"
    if rem.get("version") and not loc:
        return "unknown"
    return "unknown"


def cmd_check(args) -> int:
    man = load_manifest()
    tools = man.get("tools") or []
    if args.only:
        want = {x.strip() for x in args.only.split(",")}
        tools = [t for t in tools if t.get("name") in want]

    cache = _load_json(CACHE, {})
    # 读一次旧 state：`--only` 时要用它把没查的行补回来（见文末合并逻辑）。
    prev_rows = _load_json(STATE, {}).get("rows") or []
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    now = time.time()
    rows = []

    # 先探一次配额（/rate_limit 不计费）。不探就开跑的结果是：13 个工具各花
    # 一次 403，报出 13 条互不相干的错误，而真相只有一个 —— 配额是 0。
    #
    # 配额为 0 时**不再整表离线**：只有 api.github.com 这条路断了，
    # atom 网页 feed 和 PyPI 都不计 GitHub 配额，仍然能给出真结论。
    # 整表离线会把本来能查的 17 个工具一起冻住，等于让兜底通道白写。
    quota = _gh_quota(token)
    api_ok = True
    if quota and quota.get("remaining") == 0 and not args.only:
        reset = quota.get("reset") or 0
        wait = max(0, int(reset - now))
        print(f"! GitHub API 配额已用尽（{quota.get('used')}/{quota.get('limit')}，"
              f"{wait // 60} 分钟后重置）。"
              f"改走 atom 网页 feed（不计配额）+ PyPI。", file=sys.stderr)
        print("  授权（GITHUB_TOKEN）后配额为 5000 次/小时。", file=sys.stderr)
        api_ok = False

    for t in tools:
        name = t.get("name")
        if not name:
            continue
        path = t.get("path")
        exists = bool(path and os.path.exists(path)) if path else True
        loc, src = local_version(t) if exists else (None, "未安装")

        c = cache.get(name) or {}
        # 「缓存里有这条」不等于「这条可用」：一次 403 也会写进 at，
        # 若只看 at，下一次就会把 latest=None 当成"上游没有版本"报出去，
        # 把一次网络故障固化成永久结论。有 last_error 的记录一律视为不可用。
        usable = bool(c.get("at")) and not c.get("last_error")
        fresh = (not args.refresh) and usable and \
                (now - c["at"] < (args.max_age or DEFAULT_MAX_AGE))
        if fresh:
            rem = {"version": c.get("latest"), "asset_url": None,
                   "asset_name": None, "note": c.get("note", "") + " [cache]",
                   "error": None}
        else:
            rem = remote_latest(t, token, api_ok=api_ok)
            if rem.get("error"):
                # 这次"没查成"不等于"上游没有版本"。把上一次查到的结论留用，
                # 否则一次 403 就会把 17 个工具从「已是最新」改写成「版本不明」，
                # 用户看到的是工具变差了，实际只是配额用完了。
                if c.get("latest") and not rem.get("version"):
                    rem["version"] = c["latest"]
                    rem["note"] = (f"{rem['note']}；沿用 {_ago(c.get('at'))} "
                                   f"查到的 {c['latest']}")
                cache[name] = dict(c)          # 失败不覆盖旧的成功记录
                cache[name]["last_error"] = rem["error"]
                cache[name]["last_error_at"] = now
            else:
                entry = {"at": now, "latest": rem.get("version"),
                         "note": rem.get("note", "")}
                # 有 asset 的地址也缓存，upgrade 时省一次 API 调用。
                #
                # atom 通道只给版本、**拿不到 asset 列表**，所以不能拿"这次没
                # 拿到"去覆盖上次 API 轮次拿到的下载地址 —— 否则走一次兜底，
                # 整表 auto 就从 yes 变 no，一键升级全失效。地址只在**新的**
                # API 结果里出现时才替换，否则沿用旧的。
                if rem.get("asset_url"):
                    entry["asset_url"] = rem["asset_url"]
                    entry["asset_name"] = rem["asset_name"]
                elif c.get("asset_url"):
                    entry["asset_url"] = c["asset_url"]
                    entry["asset_name"] = c.get("asset_name")
                cache[name] = entry
        if not rem.get("asset_url") and c.get("asset_url"):
            rem["asset_url"] = c["asset_url"]
            rem["asset_name"] = c.get("asset_name")

        state = decide_state(exists, loc, src, rem)
        rows.append({
            "name": name, "kind": t.get("kind"), "path": path,
            "local": loc, "local_src": src,
            "latest": rem.get("version"), "state": state,
            "auto": bool(rem.get("asset_url")) or t.get("kind") in ("pypi", "uvtool"),
            "note": rem.get("note", ""), "asset_url": rem.get("asset_url"),
            "install": t.get("install"),
        })

    _save_json(CACHE, cache)

    order = {"outdated": 0, "unchecked": 1, "missing": 2, "current?": 3,
             "unknown": 4, "current": 5}
    rows.sort(key=lambda r: (order.get(r["state"], 9), r["name"] or ""))

    if args.json:
        print(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                          "rows": rows}, ensure_ascii=False, indent=1))
    else:
        w = max([len(r["name"]) for r in rows] + [4])
        print(f"{'tool'.ljust(w)}  {'local':<22} {'latest':<18} {'state':<9} auto  note")
        print("-" * (w + 82))
        for r in rows:
            print(f"{r['name'].ljust(w)}  {str(r['local'] or '-'):<22} "
                  f"{str(r['latest'] or '-'):<18} {r['state']:<9} "
                  f"{'yes' if r['auto'] else 'no ':>4}  {r['note'][:44]}")
        od = [r for r in rows if r["state"] == "outdated"]
        ms = [r for r in rows if r["state"] == "missing"]
        un = [r for r in rows if r["state"] in ("unknown", "current?")]
        uc = [r for r in rows if r["state"] == "unchecked"]
        print(f"\n共 {len(rows)}：outdated {len(od)}，missing {len(ms)}，"
              f"版本不明 {len(un)}，未查成 {len(uc)}")
        if uc:
            # unchecked 不是故障，是"这次没问到"。分开报，免得跟真问题混在一起。
            why = (uc[0].get("note") or "").split("；")[0]
            print(f"  （未查成的 {len(uc)} 个沿用上次结果，原因：{why}）")
        if od:
            print("\n可升级：")
            for r in od:
                how = "一键" if r["auto"] else "人工"
                print(f"  {r['name']:<16} {r['local']} -> {r['latest']}  [{how}]")

    # `check --only X` 只查了 X 这一行，但 state 是**整表**的快照 ——
    # 直接 {"rows": rows} 落盘会把没查的 22 个工具一起抹掉，下一次
    # upgrade --all 就全变成「状态里没有 latest」。实测过：跑一次
    # `check --only die` 后 rows 从 23 条掉到 1 条。
    # 所以按名字合并：本次查到的覆盖旧的，没查的原样留下。
    #
    # 退出码只按**本次查到的**行算：`check --only die` 的 rc 不该受另外
    # 22 个工具里某个 outdated 的影响，否则脚本没法用它判"这一行怎么样"。
    checked_rows = list(rows)
    if args.only:
        fresh_names = {r["name"] for r in rows}
        kept = [r for r in (prev_rows or [])
                if r.get("name") not in fresh_names]
        merged = rows + kept
        merged.sort(key=lambda r: (order.get(r["state"], 9), r["name"] or ""))
        rows = merged
    _save_json(STATE, {"at": time.time(), "rows": rows})
    return 1 if any(r["state"] == "outdated" for r in checked_rows) else 0


# ── upgrade ─────────────────────────────────────────────────────────────────

def _download(url: str, dest: Path) -> bool:
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        req = urllib.request.Request(url, headers={"User-Agent": UA["User-Agent"]})
        with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:
            shutil.copyfileobj(r, f)
        return dest.stat().st_size > 0
    except Exception as exc:                                 # noqa: BLE001
        print(f"  下载失败: {type(exc).__name__}: {exc}", file=sys.stderr)
        return False


def _staging_for(path: str) -> Path:
    """
    暂存目录必须落在**目标文件所在的目录里**，有两个硬理由：

    1. **杀软按路径信任**。实测火绒 TrustRegion 只信任 `C:\\Users\\20484\\tools`
       这类目录；在工作区 `ops\\.extract_test\\kuna.exe` 写入 58 MB 后文件 2 秒内
       消失（写入时大小正确，之后被杀），同一字节写进 `tools\\` 下则稳稳存活。
       暂存在工作区 = 解压出来的 exe 被 AV 删掉 → 后面"zip 里明明有 kuna.exe
       但解压树里没有"这种看起来像解压 bug 的怪现象。
    2. **原子替换要求同卷**。os.replace 跨卷会失败(EXDEV)；把暂存放在目标
       同级就永远同卷。
    """
    if path:
        parent = os.path.dirname(os.path.abspath(path))
        if os.path.isdir(parent):
            return Path(parent) / ".re_upgrade-staging"
    return STAGING


def _holders(name: str, package: str = "") -> list:
    """找出正在运行、且 exe 路径里带这个工具名的进程 pid。

    这不是"猜"：uv tool upgrade 的失败信息只给 `os error 32 另一个程序正在使用
    此文件`，不带进程。而这类工具多半就是**我们自己挂着的 MCP 服务**
    （semble / wireshark-mcp 都是），把它们列出来，用户才知道该停哪个。
    """
    pids = []
    try:
        import psutil
    except ImportError:
        return pids
    pats = [x for x in (name, package) if x]
    for p in psutil.process_iter(["pid", "exe", "cmdline"]):
        try:
            if p.pid == os.getpid():
                continue
            hay = ((p.info.get("exe") or "") + " " +
                   " ".join(p.info.get("cmdline") or []))
            low = hay.lower()
            if any(pt.lower() in low for pt in pats):
                # 排除"名字恰好是子串"的误报：要求路径里出现 Scripts\<name>.exe
                # 或 \tools\<name>\ 这类真实安装位置
                if (f"scripts\\{name}.exe" in low or f"scripts/{name}.exe" in low
                        or f"\\tools\\{name}\\" in low or f"/tools/{name}/" in low
                        or f"\\bin\\{name}.exe" in low or f"/bin/{name}.exe" in low):
                    pids.append(p.pid)
        except Exception:                                        # noqa: BLE001
            continue
    return pids


def _install_tool(tool: dict, rem: dict, yes: bool) -> tuple[bool, str]:
    """执行一个工具的实际升级。返回 (成功, 说明)。"""
    name = tool["name"]
    kind = tool.get("kind")
    path = tool.get("path")

    # 1) PyPI / uv tool：交给包管理器，最安全
    if kind in ("pypi", "uvtool"):
        pkg = tool.get("package")
        argv = tool.get("upgrade_cmd") or (
            ["uv", "tool", "upgrade", pkg] if kind == "uvtool"
            else [sys.executable, "-m", "pip", "install", "-U", pkg]
        )
        if not yes:
            return False, f"需要 --yes 才执行: {' '.join(argv)}"

        # 先看有没有进程正拿着这个工具的 exe。uv tool upgrade 在替换
        # Scripts\<name>.exe 时会失败于 os error 32（文件被占用），报出来是
        # "Failed to upgrade X"，完全看不出真正原因是"MCP 服务还在跑"。
        # semble / wireshark-mcp 就是这种状态：它们是本会话挂着的 MCP 服务。
        busy = _holders(name, pkg)
        if busy:
            pids = ", ".join(str(p) for p in busy[:4])
            return False, (f"{pkg} 正在被进程 {pids} 使用（多半是本会话的 MCP 服务），"
                           f"uv 无法替换它的 exe。停掉这些进程或重启 DSH 后再升级；"
                           f"也可以先 `pip install -U {pkg}` 到 site-packages 让下次启动生效")
        p = subprocess.run(argv, capture_output=True, timeout=600)
        ok = p.returncode == 0
        out = (p.stdout or b"").decode("utf-8", "replace")
        err = (p.stderr or b"").decode("utf-8", "replace")
        tail = (out or err).strip().splitlines()
        msg = tail[-1] if tail else f"exit {p.returncode}"

        # pip 的退出码不可信：升级 frida 时它打印了
        #   "Attempting uninstall: frida / Found existing installation: frida 17.25.2 /
        #    Uninstalling frida-17.25.2 /   Successfully uninstalled frida-17.25.2"
        # 后跟一行以 "  from C:\...\Temp\pip-uninstall-xxx\frida.exe" 开头的续行，
        # 退出码非 0，但**包实际已经是 17.30.1**。所以升级后必须回头用
        # local_version() 复核磁盘上的真版本，而不是拿 exit code 当结论。
        if not ok:
            # local_version 返回 (版本, 来源说明)，顺序不能反。
            got, _src = local_version(tool)
            want = rem.get("version")
            if got and (not want or not is_newer(want, got)):
                return True, (f"{got}（pip 报错但复核已是目标版本；原始输出: "
                              f"{msg[:120]}）")
        return ok, msg

    # 2) 有 asset：下到 staging、校验、原子替换
    url = rem.get("asset_url")
    if not url:
        return False, "无下载地址（" + (rem.get("note") or "上游没有对应平台的 asset") + "）"

    asset = rem.get("asset_name") or os.path.basename(url)
    # 暂存目录跟着目标走（见 _staging_for 的注释：AV 按路径信任 + os.replace 要同卷）
    stage = _staging_for(path)
    stage.mkdir(parents=True, exist_ok=True)
    dl = stage / f"{name}-{rem.get('version') or 'new'}-{asset}"
    print(f"  下载 {asset} ...")
    if not _download(url, dl):
        return False, "下载失败"

    # zip 必须能完整打开（截断的 zip 是最常见的"装完就坏"原因）
    if dl.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(dl) as z:
                bad = z.testzip()
                if bad:
                    return False, f"zip 损坏于 {bad}"
        except zipfile.BadZipFile as exc:
            return False, f"不是有效 zip: {exc}"

    if not yes:
        return False, f"已下载到 {dl}，需要 --yes 才替换安装"

    # 备份**推迟到确认要替换的那一刻**（见下面 _backup_before_replace）。
    # 旧实现在这里就无条件备份，结果：一次因"zip 里没有 GoReSym.EXE"而
    # 失败收场的运行，也在磁盘上留下了一份 .bak —— 什么都没换，却凭空多出
    # 一个备份文件，事后分不清哪份备份对应哪次真实替换。

    # 解压/落地
    try:
        if dl.suffix.lower() == ".zip":
            # 先完整解压到临时目录再动手：截断的 zip 能通过 testzip 但 extract
            # 到一半会炸，那时目标目录已经被写脏了。
            staged = stage / f"{name}-x"
            if staged.exists():
                shutil.rmtree(staged, ignore_errors=True)
            with zipfile.ZipFile(dl) as z:
                z.extractall(staged)
            # AV 可能在 extractall 之后、我们找文件之前把刚解出的 exe 吃掉。
            # 不在这里断言"解压成功"，而是让 _find_member 的缺失分支报出
            # 它**当时**看到的真实文件列表 —— 那才是可诊断的证据。

            # 模式 B：整棵树安装（radare2 这类 803 个文件的发行包）。
            # 单文件替换模型在这里必错：exe 依赖同目录的 dll/插件目录。
            if tool.get("install_mode") == "tree":
                # 把本次要装的版本号带进去，铺完后写进 dest/VERSION，
                # 否则固定目录模式下"装的是哪版"就没有任何持久记录了
                tool = dict(tool, _latest=rem.get("version"))
                return _install_tree(tool, staged, path, yes)

            want = os.path.basename(path) if path else None
            if want:
                hit = _find_member(staged, want)
                if not hit:
                    members = [str(p.relative_to(staged)) for p in staged.rglob("*")
                               if p.is_file()][:8]
                    return False, (f"zip 里没有 {want}（实际: {members}）；"
                                   f"已解压到 {staged}，未改动 {path}")
                bak, why = _backup_before_replace(path)
                if bak is None:
                    return False, f"备份失败，拒绝继续: {why}"
                ok, msg = _replace_running(hit, path, bak)
                if ok:
                    _sweep_stage(stage, keep=dl)
                return ok, msg
            return True, f"已解压到 {staged}（manifest 未给 path，未自动落地）"
        if path:
            bak, why = _backup_before_replace(path)
            if bak is None:
                return False, f"备份失败，拒绝继续: {why}"
            ok, msg = _replace_running(dl, path, bak)
            if ok:
                _sweep_stage(stage, keep=dl)
            return ok, msg
        return True, f"已下载 {dl}"
    except OSError as exc:
        return False, f"落地失败: {exc}"


def _install_tree(tool: dict, staged: Path, path: str, yes: bool):
    """
    整树安装：把 `staged/<顶层目录>` 铺到 `tool["install_dir"]`。

    为什么必须整树：radare2 的 zip 有 803 个文件，r2.exe 依赖同目录的 dll 与
    plugins/ 子目录；只换 exe 会得到一个启动即报错的半残安装。同理，目录名带
    版本的发行包（radare2-6.2.6-w64）如果每次新建目录，manifest 的 path 就会
    指向上一版 —— 所以这里落成**固定目录**（install_dir），版本信息只留在
    VERSION 文件里，path 不用跟着改。
    """
    name = tool["name"]
    dest = Path(tool.get("install_dir") or "")
    if not str(dest):
        return False, "install_mode=tree 但 manifest 没给 install_dir"

    # zip 顶层目录：只有一个就取它，多个就整体铺
    tops = [p for p in staged.iterdir()]
    src = tops[0] if len(tops) == 1 and tops[0].is_dir() else staged

    if not yes:
        return False, f"已解压到 {src}，需要 --yes 才铺到 {dest}"

    old = None
    if dest.exists():
        old = Path(str(dest) + f".old-{time.strftime('%Y%m%d-%H%M%S')}")
        try:
            os.replace(dest, old)        # 改名而不是删：保留回滚点
        except OSError as exc:
            return False, f"旧目录无法让位（有进程占用？）: {exc}"

    try:
        shutil.copytree(src, dest)
    except OSError as exc:
        # 新目录没铺成 → 旧目录必须回来，否则等于把工具删了
        if old is not None:
            try:
                if dest.exists():
                    shutil.rmtree(dest, ignore_errors=True)
                os.replace(old, dest)
            except OSError:
                return False, f"安装失败且回滚也失败，旧版在 {old}: {exc}"
        return False, f"安装失败（已回滚）: {exc}"

    # 记一版版本号，供下次核对（发行版目录名不再带版本，这里就是唯一来源）
    try:
        (dest / "VERSION").write_text(
            str(tool.get("_latest") or "") + "\n", encoding="utf-8")
    except OSError:
        pass

    msg = f"已安装到 {dest}"
    if old is not None:
        msg += f"（旧版留在 {old}，确认可用后删）"
    _sweep_stage(staged.parent, keep=None)
    return True, msg


def _backup_before_replace(path: str) -> tuple[str | None, str]:
    """
    在真正要替换之前才备份，返回 (备份路径, 说明)。

    三条语义，缺一条都会在事后造成混乱：
      · 目标不存在（首次安装）→ (None, "首次安装，无需备份")：**不是错误**。
        调用方只把"备份该做但做不成"当失败，所以这里必须能和失败区分开。
      · 目标存在且备份成功 → (bak, "")
      · 目标存在但备份失败 → (None, 原因)：调用方据此拒绝替换。
        宁可这次不升，也不能在没有回滚点的情况下覆盖一个能用的工具。

    延迟备份的理由见调用处的注释（失败的运行不该留下备份）。
    """
    if not path or not os.path.exists(path):
        return None, "首次安装，无需备份"
    bak = f"{path}.bak-{time.strftime('%Y%m%d-%H%M%S')}"
    try:
        shutil.copy2(path, bak)
    except OSError as exc:
        return None, str(exc)
    return bak, ""


def _sweep_stage(stage: Path, keep: Path | None = None) -> None:
    """
    替换成功后清掉 staging 里的解压树与旧包，只留本次的 zip。

    不清的代价是实测出来的：goresym 反复试装的几次里，staging 攒下
    `goresym-x/` 解压树和多个版本的 zip，目录越滚越大；而 staging 就建在
    **工具目录内部**（`<tool>\\.re_upgrade-staging`），会被工具自己的
    `rglob`/索引扫到——semble 那次就是被 `ops/.upgrade-staging` 里的
    material.min.js 污染了搜索结果。留下本次的 zip 是为了出事时能手工重放。
    """
    try:
        for child in stage.iterdir():
            if keep is not None and child.resolve() == keep.resolve():
                continue
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
            else:
                try:
                    child.unlink()
                except OSError:
                    pass
    except OSError:
        pass                      # 清理失败不该让已经成功的替换报错


def _replace_running(src, dst, bak):
    """
    把一个**可能正在运行**的可执行文件换掉。

    Windows 上 os.replace 对运行中的 exe 报 WinError 5(拒绝访问) —— 实测 uv
    就是这个状态(它托管着 pyghidra-mcp / semble / wireshark-mcp)。但 Windows
    允许**重命名**运行中的 exe(只有删除/覆盖被拒)，所以退路是:
        旧文件改名成 .old-<ts>  →  新文件落到原名  →  下次启动就用新的
    旧文件在进程退出后才能删，这里不强删，留作出事时的回滚点。
    """
    try:
        os.replace(src, dst)
        return True, f"已替换 {dst}（旧版备份 {bak}）"
    except PermissionError:
        pass
    except OSError as exc:
        return False, f"替换失败: {exc}"

    aside = f"{dst}.old-{time.strftime('%Y%m%d-%H%M%S')}"
    try:
        os.replace(dst, aside)
    except OSError as exc:
        return False, f"{dst} 被占用且无法改名: {exc}"
    try:
        shutil.copy2(src, dst)
    except OSError as exc:
        # 新文件没落成 → 立刻把旧文件改回去，不能留下一个空位
        try:
            os.replace(aside, dst)
        except OSError:
            pass
        return False, f"旧文件已让位但新文件落地失败（已回滚）: {exc}"
    return True, (f"已替换 {dst}（旧文件被占用，改名到 {os.path.basename(aside)}；"
                  f"进程重启后生效，确认无误可删）")


def _find_member(root: Path, filename: str):
    """
    在解压树里找到要安装的那个文件。上游常把 exe 埋在 `foo-v1.2/bar.exe`，
    所以不能只看根目录 —— 但也不能只用 rglob()[0]，多架构的包会有多个同名
    文件（`win64/yr.exe` 与 `win32/yr.exe`），随便挑一个就是装错架构。
    优先选路径里**没有** win32/x86/arm 字样的那个。
    """
    cands = [p for p in root.rglob(filename) if p.is_file()]
    if not cands:
        return None
    if len(cands) == 1:
        return cands[0]
    good = [p for p in cands
            if not re.search(r"win32|x86\b|arm|aarch|i[3-6]86", str(p), re.I)]
    pool = good or cands
    # 同一架构多个候选时取最浅的（`yr.exe` 优于 `bin/win64/yr.exe` 之外的杂乱副本）
    return sorted(pool, key=lambda p: len(p.parts))[0]


def cmd_upgrade(args) -> int:
    man = load_manifest()
    tools = {t["name"]: t for t in (man.get("tools") or []) if t.get("name")}
    rows = {r["name"]: r for r in _load_json(STATE, {}).get("rows", [])}

    names = list(tools) if args.all else [x.strip() for x in (args.names or [])]
    if not names:
        print("用法: re_upgrade.py upgrade <name>[,<name>] | --all --yes", file=sys.stderr)
        return 2
    if args.all and not args.yes:
        print("--all 必须配 --yes（批量替换工具风险高）", file=sys.stderr)
        return 2

    rc = 0
    for n in names:
        t = tools.get(n)
        if not t:
            print(f"✗ {n}: manifest 里没有这个工具", file=sys.stderr)
            rc = 1
            continue
        r = rows.get(n) or {}
        if r.get("state") == "current":
            print(f"= {n}: 已是最新（{r.get('local')}）")
            continue
        # `current?` = 查过了，但上游拿不到可比的版本号（闭源 GUI 授权、atom
        # feed 没有版本标签、只提示不替换）。这类工具**永远**不会有 latest，
        # 所以不能走下面"没查过 → 去 check"的分支：照它说的跑完 check 再回来
        # 还是同一句提示，且 rc 恒为 1 —— 用户没法区分"真没查"和"查不到"，
        # 批量升级的退出码也就永远不可能是 0。当成明确的 skip（rc 不变），
        # 并把上游为什么没有版本号原样带出来。
        if r.get("state") == "current?":
            why = r.get("note") or "上游无可比版本号"
            print(f"– {n}: 跳过（无法比对版本：{why}）")
            continue
        rem = {"version": r.get("latest"), "asset_url": r.get("asset_url"),
               "asset_name": None, "note": r.get("note", "")}
        if not rem["version"]:
            print(f"? {n}: 状态里没有 latest，先跑 `check --only {n}`")
            rc = 1
            continue
        print(f"→ {n}: {r.get('local') or '(未装)'} -> {rem['version']}")
        ok, msg = _install_tool(t, rem, args.yes)
        print(("  ✓ " if ok else "  ✗ ") + msg)
        if ok:
            # 别名同步：kuna 装好后 k2.exe 必须同字节，否则两个入口版本不一致，
            # 而"哪个入口被火绒放行"是按路径记的 —— 少同步一个就是下次少一个可用入口。
            for twin in (t.get("mirror_to") or []):
                try:
                    shutil.copy2(t["path"], twin)
                    print(f"  ↳ 已同步别名 {twin}")
                except OSError as exc:
                    print(f"  ↳ 别名同步失败 {twin}: {exc}")
                    rc = 1
        if not ok:
            rc = 1
    return rc


def cmd_list(args) -> int:
    man = load_manifest()
    for t in man.get("tools") or []:
        p = t.get("path") or ""
        ex = "✓" if (not p or os.path.exists(p)) else "✗"
        print(f"{ex} {t.get('name',''):<14} {t.get('kind',''):<8} "
              f"{(t.get('upstream') or t.get('package') or '-'):<42} {p}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(prog="re_upgrade", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")

    c = sub.add_parser("check", help="检测更新（只读）")
    c.add_argument("--only", help="逗号分隔的工具名")
    c.add_argument("--refresh", action="store_true", help="忽略缓存强制联网")
    c.add_argument("--max-age", type=int, default=DEFAULT_MAX_AGE, help="缓存秒数")
    c.add_argument("--json", action="store_true")
    c.set_defaults(fn=cmd_check)

    u = sub.add_parser("upgrade", help="升级（写入）")
    u.add_argument("names", nargs="*")
    u.add_argument("--all", action="store_true")
    u.add_argument("--yes", action="store_true", help="真的动手")
    u.set_defaults(fn=cmd_upgrade)

    l = sub.add_parser("list", help="列出 manifest 与本地存在性")
    l.set_defaults(fn=cmd_list)

    args = ap.parse_args()
    if not getattr(args, "fn", None):
        ap.print_help()
        return 2
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
