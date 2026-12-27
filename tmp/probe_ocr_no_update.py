#!/usr/bin/env python
"""ocr 自升级防护的两臂判据（§6.2.1「3 PR（CI）」与 2026-12-27 补充条款的强制点）。

═══════════ 在防什么 ═══════════

`@alibaba-group/open-code-review` 的启动器 `bin/ocr.js` 自带一个**后台自升级器**：

    89: if (!process.env.OCR_NO_UPDATE) {
    92:   const cooldownMs = (parseInt(process.env.OCR_UPDATE_INTERVAL,10) || 18) * 60*1000;
    97:   const mt = fs.statSync(tsFile).mtimeMs;       # tsFile = ~/.opencodereview/last-update-check
    98:   if (Date.now() - mt < cooldownMs) shouldCheck = false;
   103:   if (shouldCheck) spawn(process.execPath, [updateScript], {detached:true, stdio:"ignore", ...})

而 `scripts/update.js` 的 `main()` **第一行**就是 `touchTimestamp()`（写/触
`last-update-check`），随后联网查 registry，若上游版本更高就
`spawnSync("npm", ["i","-g", pkg@latest], {shell: IS_WINDOWS})` —— 在 Windows 上
`shell:true`，所以**会真的执行 npm 全局安装**。

2026-12-27 实测后果：它把本机全局安装改到一半卡住，留下 `.ocr-<rand>` 改名件、
正牌 `ocr.cmd` 消失 → 下一次调用直接「找不到 ocr 命令」，层 3 Standards 轴
整条消失。**闸门不许边跑边换自己。**

═══════════ 四路证据 ═══════════

  S 静态：`bin/ocr.js` 里那个 `if (!process.env.OCR_NO_UPDATE)` 守卫还在。
    上游一旦改名/改机制，这一路先红 —— 否则后面几路的「没有副作用」可能是
    因为机制根本不存在了。
  W 仓库侧：`scripts/gate_ocr.py` 与 `.github/workflows/pipeline-standards.yml`
    都显式设 `OCR_NO_UPDATE`（闸门与 CI 各自守自己那一层）。
  M 机器侧：用户级环境变量 `OCR_NO_UPDATE=1`（覆盖人在终端里直接敲 `ocr` 的情况；
    CI 上不适用，如实标 n/a —— n/a 不等于通过，W 那一路在 CI 上仍然有效）。
  A 行为两臂（真跑启动器，副作用全部隔离在临时目录）：
    * 臂 A（防护开着，冷却已过）：`last-update-check` **不出现** → 守卫真的生效；
    * 臂 B（防护关掉，冷却已过，PATH 上放 npm 垫片）：`last-update-check`
      **出现** → 机制本来是活的。
    两臂缺一不可：只有 A 会绿的时候，「守卫生效」与「启动器根本没走那条路」
    无法区分（§0.4：没有阳性对照，「工具说不是 X」与「工具坏了」等价）。

副作用隔离：`USERPROFILE`（Windows 上 `os.homedir()` 的来源）指向临时目录，
所以 `~/.opencodereview` 落在临时目录里；PATH 前置一个只写标记的 `npm.cmd`，
即使臂 B 走到安装那一步也只会打标记、不会真装。

用法：python tmp/probe_ocr_no_update.py
退出码：0 全过 / 1 有任一路失败。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LAUNCHER_TAIL = Path("node_modules") / "@alibaba-group" / "open-code-review" / "bin" / "ocr.js"
GUARD = "if (!process.env.OCR_NO_UPDATE)"


def _find_launcher() -> Path | None:
    """定位 bin/ocr.js。

    两条路：`ocr` shim 所在目录的上一级（Windows 是 %APPDATA%\\npm），
    以及 `npm root -g` 的输出。都找不到就返回 None（判红，不猜）。
    """
    cands: list[Path] = []
    shim = shutil.which("ocr")
    if shim:
        # <prefix>/ocr.cmd → <prefix>/node_modules/@alibaba-group/.../bin/ocr.js
        cands.append(Path(shim).resolve().parent / LAUNCHER_TAIL)
    try:
        out = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=60,
                             shell=(os.name == "nt")).stdout.strip()
        if out:
            cands.append(Path(out) / "@alibaba-group" / "open-code-review" / "bin" / "ocr.js")
    except (OSError, subprocess.SubprocessError):
        pass
    for c in cands:
        if c.is_file():
            return c
    return None


def arm_static(launcher: Path) -> tuple[bool, str]:
    src = launcher.read_text(encoding="utf-8", errors="replace")
    if GUARD not in src:
        return False, (f"{launcher} 里找不到守卫 {GUARD!r} —— 上游改了自升级机制，"
                       f"本判据与 OCR_NO_UPDATE 那套前提失效，必须重新实测")
    return True, f"守卫在：{GUARD}"


def arm_repo() -> tuple[bool, str]:
    gate = (ROOT / "scripts" / "gate_ocr.py").read_text(encoding="utf-8", errors="replace")
    wf = (ROOT / ".github" / "workflows" / "pipeline-standards.yml").read_text(
        encoding="utf-8", errors="replace")
    probs = []
    if "OCR_NO_UPDATE" not in gate:
        probs.append("scripts/gate_ocr.py 未设 OCR_NO_UPDATE")
    if "OCR_NO_UPDATE" not in wf:
        probs.append(".github/workflows/pipeline-standards.yml 未设 OCR_NO_UPDATE")
    return (not probs), ("闸门与 CI 都设了 OCR_NO_UPDATE" if not probs else "；".join(probs))


def arm_machine() -> tuple[bool, str, bool]:
    """返回 (ok, 说明, 是否适用)。"""
    if os.environ.get("CI"):
        return True, "n/a —— CI 上无用户级环境变量，由 W 路（workflow）代表", False
    if os.name == "nt":
        out = subprocess.run(
            ["pwsh", "-NoProfile", "-Command",
             "[Environment]::GetEnvironmentVariable('OCR_NO_UPDATE','User')"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=60).stdout.strip()
    else:
        out = subprocess.run(["bash", "-lc", 'grep -h OCR_NO_UPDATE ~/.profile ~/.bashrc 2>/dev/null'],
                             capture_output=True, text=True, encoding="utf-8",
                             errors="replace", timeout=60).stdout
    if "1" not in out:
        return False, ("用户级 OCR_NO_UPDATE 未设（或不是 1）—— 人在终端里直接敲 ocr "
                       "仍会触发自升级。设："
                       "[Environment]::SetEnvironmentVariable('OCR_NO_UPDATE','1','User')"), True
    return True, "用户级 OCR_NO_UPDATE=1", True


def _run_launcher(launcher: Path, home: Path, node_env: dict) -> None:
    """跑一次启动器（等价于 `ocr --version`），副作用全部落在临时 HOME 里。"""
    subprocess.run([_node(), str(launcher), "--version"],
                   capture_output=True, text=True, encoding="utf-8", errors="replace",
                   timeout=120, env=node_env)


def _node() -> str:
    return shutil.which("node") or "node"


def arm_behaviour(launcher: Path) -> tuple[bool, str]:
    """两臂：防护开着不写时间戳；防护关掉写时间戳（阳性对照）。"""
    probs: list[str] = []
    with tempfile.TemporaryDirectory(prefix="ocrprobe-", ignore_cleanup_errors=True) as td:
        home = Path(td) / "home"
        home.mkdir()
        bindir = Path(td) / "bin"
        bindir.mkdir()
        marker = Path(td) / "npm-was-called.txt"
        # npm 垫片：只写标记，绝不真装。臂 B 若走到安装那一步会被它接住。
        (bindir / "npm.cmd").write_text(
            f'@echo off\r\necho called>> "{marker}"\r\nexit /b 0\r\n', encoding="ascii")

        base_env = {**os.environ,
                    "USERPROFILE": str(home),   # Windows: os.homedir() 的来源
                    "HOME": str(home),
                    "PATH": str(bindir) + os.pathsep + os.environ.get("PATH", ""),
                    # 冷却置 0：否则「上次检查」的新鲜度会让两臂都跳过
                    "OCR_UPDATE_INTERVAL": "0"}
        state = home / ".opencodereview"
        ts = state / "last-update-check"

        # ── 臂 A：OCR_NO_UPDATE=1 → 不写时间戳 ──────────────────────────
        env_a = {**base_env, "OCR_NO_UPDATE": "1"}
        _run_launcher(launcher, home, env_a)
        time.sleep(2.0)          # 启动器是 detached spawn，给子进程落地的时间
        if ts.exists():
            probs.append(f"臂 A 失败：OCR_NO_UPDATE=1 却仍写了 {ts.name} —— 守卫没生效")

        # ── 臂 B：去掉 OCR_NO_UPDATE → 时间戳必须出现（阳性对照）────────
        for leftover in (ts, state / "update.lock"):
            try:
                leftover.unlink()
            except FileNotFoundError:
                pass
        env_b = {k: v for k, v in base_env.items() if k != "OCR_NO_UPDATE"}
        _run_launcher(launcher, home, env_b)
        deadline = time.time() + 20
        while time.time() < deadline and not ts.exists():
            time.sleep(0.5)
        if not ts.exists():
            probs.append("臂 B 失败：去掉 OCR_NO_UPDATE 后仍无 last-update-check —— "
                         "机制可能根本不跑，臂 A 的『没有』就无法归因于守卫（缺阳性对照）")
        note = f"臂A(OCR_NO_UPDATE=1) 无时间戳；臂B(未设) 时间戳出现={ts.exists()}"
        if marker.exists():
            note += "；npm 被垫片接住（未真装）"
            # 清掉标记，避免下一轮误读
            try:
                marker.unlink()
            except FileNotFoundError:
                pass
    return (not probs), (note if not probs else "；".join(probs))


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    launcher = _find_launcher()
    rows: list[tuple[str, bool, str]] = []
    if launcher is None:
        print("[FAIL] 找不到 bin/ocr.js（ocr 未全局安装，或 npm root -g 不可用）",
              file=sys.stderr)
        return 1
    print(f"启动器：{launcher}")

    ok, msg = arm_static(launcher)
    rows.append(("S 静态守卫", ok, msg))
    ok, msg = arm_repo()
    rows.append(("W 仓库侧", ok, msg))
    ok, msg, applicable = arm_machine()
    rows.append(("M 机器侧" + ("" if applicable else "（不适用）"), ok, msg))
    ok, msg = arm_behaviour(launcher)
    rows.append(("A 行为两臂", ok, msg))

    bad = 0
    for name, ok, msg in rows:
        print(f"  {'[PASS]' if ok else '[FAIL]'} {name}: {msg}")
        bad += 0 if ok else 1

    print()
    if bad:
        print(f"失败：{bad} 路未通过 —— 自升级防护不完整，层 3 可能被换掉自己",
              file=sys.stderr)
        return 1
    print("全部通过：静态守卫在、仓库与 CI 都设了 OCR_NO_UPDATE、机器级已设、"
          "行为两臂（防护开→无副作用 / 防护关→有副作用）都成立")
    return 0


if __name__ == "__main__":
    sys.exit(main())
