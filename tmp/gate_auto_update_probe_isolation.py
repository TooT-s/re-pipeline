"""门禁：auto-update 的诊断探针必须「可隔离 + 自证来源」。

## 这条判据守的是什么

`plugins/dsh-auto-update` 用一个诊断探针把「这一代代码是否被加载、bridge 是否
挂上」写进 `~/.dsh/auto-update/bridge-probe.json`。它存在的理由很硬：宿主替换
已装包的 JS 模块代需要重启，所以必须有一条能区分「代码没加载」与「代码加载了
但 webServer 拿不到」的证据。

但它原先有两个缺陷，合起来在 2026-12-22 的 DSH 0.3.0 升级核查中造成了一次
**完整误诊**：读到的 `hasInject:false` 被当成「0.3.0 删掉了 ctx.inject」，
而真实宿主上 `POST /api/dsh-auto-update/status` 返回 200，bridge 一直是通的。

  1. **路径写死**：任何一次 smoke 都会覆盖真实宿主的证据。
  2. **不自证来源**：`smoke.mjs` 用的是假 ctx（没有 inject / webServer），
     它写下的 `hasInject:false` 只反映测试替身不完整，却在文件里与宿主写的
     一字不差。

被判据钉住的契约：

  · 探针路径可由 `DSH_AU_PROBE_FILE` 重定向；
  · 探针内容带 `origin`，取值 `host` / `test`，由是否设置了该环境变量决定；
  · `smoke.mjs` **必须**设置 `DSH_AU_PROBE_FILE`，否则它就会污染宿主证据。

## 为什么不能只 grep 源码

「源码里有 `origin` 这个字符串」不等于「smoke 真的走临时路径」。所以本门禁用
**行为对照**：在一个子进程里用假 ctx 跑 apply()，分别在不设/设置
`DSH_AU_PROBE_FILE` 两种条件下，断言探针落点与 `origin` 取值。源码 grep 只作为
附加的静态检查。

## 阳性对照

本门禁自带一个变异体：把 `PROBE_FILE` 改回写死路径后，测试必须变红
（`--mutate hardcoded-path`）。只跑绿不跑红的判据等于没写。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PLUGIN = Path(__file__).resolve().parent.parent / "plugins" / "dsh-auto-update"
INDEX = PLUGIN / "index.js"
SMOKE = PLUGIN / "smoke.mjs"

NODE = shutil.which("node") or r"C:\Program Files\nodejs\node.exe"

# 一个最小的假 ctx：只提供 apply() 不炸所需的东西，刻意**不给** inject/webServer,
# 因为「服务缺失时插件不得整体失败」本身也是被测契约的一部分。
HARNESS = r"""
import { writeFileSync, mkdirSync } from 'node:fs'
import { dirname } from 'node:path'

const mod = await import(process.argv[2])
const logs = []
const mk = (tag) => ({ info: (m) => logs.push(`info[${tag}] ${m}`), warn: (m) => logs.push(`warn[${tag}] ${m}`) })
const ctx = {
  tools: { register: () => () => {} },
  logger: Object.assign((tag) => mk(tag), { info: (m) => logs.push(m), warn: (m) => logs.push(m) }),
  effect: (fn) => { fn(); return () => {} },
  get: () => null,
}
await mod.apply(ctx, { enabled: false, githubBudgetPerRun: 0 })
console.log(JSON.stringify({ logs }))
"""


def run_probe(env_overrides: dict[str, str]) -> dict:
    """在子进程里跑一次 apply()，读回它写下的探针文件。

    **子进程的 homedir 被重定向到临时目录**：门禁不能污染它要保护的那份宿主证据。
    `os.homedir()` 在 Windows 上读 `USERPROFILE`，在 POSIX 上读 `HOME`，所以两者
    都改掉，默认落点就会变成 `<tmp>/.dsh/auto-update/bridge-probe.json`，
    既测了真实的默认解析逻辑，又一行都不碰真实宿主文件。
    """
    with tempfile.TemporaryDirectory() as tmp:
        harness = Path(tmp) / "harness.mjs"
        harness.write_text(HARNESS, encoding="utf-8")
        probe_file = Path(tmp) / "probe.json"
        fake_home = Path(tmp) / "home"
        fake_home.mkdir()

        env = dict(os.environ)
        env.pop("DSH_AU_PROBE_FILE", None)
        # 子进程输出含中文（插件的 warn/info 是中文）。Windows 默认 GBK 会让
        # subprocess 的读线程抛 UnicodeDecodeError 并吞掉真实输出，所以既显式
        # 声明 UTF-8 编码，也让子进程按 UTF-8 写。
        env["PYTHONIOENCODING"] = "utf-8"
        env["USERPROFILE"] = str(fake_home)
        env["HOME"] = str(fake_home)
        env.update(env_overrides)
        if "DSH_AU_PROBE_FILE" in env_overrides:
            env["DSH_AU_PROBE_FILE"] = str(probe_file)
            env_overrides = {**env_overrides, "DSH_AU_PROBE_FILE": str(probe_file)}

        proc = subprocess.run(
            [NODE, str(harness), INDEX.as_uri()],
            capture_output=True, text=True, timeout=180, env=env,
            encoding="utf-8", errors="replace",
        )
        result = {"exit": proc.returncode, "stderr": proc.stderr[-800:]}

        target = probe_file if "DSH_AU_PROBE_FILE" in env_overrides else (
            fake_home / ".dsh" / "auto-update" / "bridge-probe.json"
        )
        result["probe_path"] = str(target)
        result["probe_exists"] = target.exists()
        if target.exists():
            try:
                result["probe"] = json.loads(target.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                # 只捕「文件读不出来」与「JSON 坏掉」两种，不再用 Exception+Ble001 掩盖一切。
                # 别的异常（如内存错误、编程错误）必须冒泡，否则判据会把真故障当成
                # 「探针文件格式问题」静默吞掉（AGENTS.md §6.2「禁止降级」）。
                result["probe_error"] = str(exc)
        # 宿主真实文件必须原封不动：记下它的 mtime，供调用方断言未被改写。
        real = Path(os.path.expanduser("~")) / ".dsh" / "auto-update" / "bridge-probe.json"
        try:
            result["host_probe_mtime"] = real.stat().st_mtime_ns
        except OSError:
            result["host_probe_mtime"] = None
        return result


def _host_probe_stamp():
    """真实宿主探针文件的 (mtime, size)；不存在则 None。用来断言门禁没污染它。"""
    real = Path(os.path.expanduser("~")) / ".dsh" / "auto-update" / "bridge-probe.json"
    try:
        st = real.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return None


def check() -> list[str]:
    """返回失败原因列表；空列表 = 通过。"""
    failures: list[str] = []

    for f, label in ((INDEX, "index.js"), (SMOKE, "smoke.mjs")):
        if not f.exists():
            failures.append(f"{label} 不存在：{f}")
    if failures:
        return failures

    index_src = INDEX.read_text(encoding="utf-8", errors="replace")
    smoke_src = SMOKE.read_text(encoding="utf-8", errors="replace")

    # --- 静态契约 ---------------------------------------------------------
    if "DSH_AU_PROBE_FILE" not in index_src:
        failures.append("index.js 未读取 DSH_AU_PROBE_FILE —— 探针路径不可重定向")
    if not re.search(r"origin\s*:", index_src):
        failures.append("index.js 的探针未写入 origin —— 宿主与测试写的证据无法分辨")
    # `origin` 只回答「有没有设环境变量」，不回答「这一进程是不是宿主」。
    # 实测踩到：一个不带该变量的插桩脚本写了 origin:'host' 后退出，留下的文件
    # 与宿主写的一模一样。所以写者身份也必须落盘。
    for field in ("execPath", "ppid"):
        if not re.search(rf"{field}\s*:", index_src):
            failures.append(f"index.js 的探针未写入 {field} —— 无法反查写者是否仍在")
    if "DSH_AU_PROBE_FILE" not in smoke_src:
        failures.append("smoke.mjs 未设置 DSH_AU_PROBE_FILE —— 它会覆盖真实宿主的探针证据")

    # --- 行为契约：不设环境变量 -> 写默认路径且 origin=host ----------------
    host_before = _host_probe_stamp()
    no_env = run_probe({})
    if no_env["exit"] != 0:
        failures.append(f"未设 DSH_AU_PROBE_FILE 时 apply() 失败：{no_env.get('stderr','')[:400]}")
    elif not no_env["probe_exists"]:
        failures.append(f"未写探针文件：{no_env['probe_path']}")
    else:
        got = (no_env.get("probe") or {}).get("origin")
        if got != "host":
            failures.append(f"不设环境变量时 origin 应为 'host'，实得 {got!r}")
        # 写者身份必须落盘，否则「这个 pid 早就退出了」无法被读出来。
        probe = no_env.get("probe") or {}
        if not probe.get("execPath"):
            failures.append("探针未记录 execPath —— 无法区分 Electron 宿主与裸 node")
        if probe.get("ppid") is None:
            failures.append("探针未记录 ppid —— 无法反查写者是否仍在")
        if "bridge-probe.json" not in no_env["probe_path"]:
            failures.append(f"默认落点不是 bridge-probe.json：{no_env['probe_path']}")
        if ".dsh" not in no_env["probe_path"] or "auto-update" not in no_env["probe_path"]:
            failures.append(f"默认落点不在 <home>/.dsh/auto-update 下：{no_env['probe_path']}")

    # **门禁不得污染它保护的证据**：真实宿主的探针文件必须没被改写。
    if _host_probe_stamp() != host_before:
        failures.append("门禁改写了真实宿主的 bridge-probe.json —— 判据污染了被测证据")

    # --- 行为契约：设了环境变量 -> 写该路径且 origin=test ------------------
    with_env = run_probe({"DSH_AU_PROBE_FILE": "placeholder"})
    if with_env["exit"] != 0:
        failures.append(f"设置 DSH_AU_PROBE_FILE 时 apply() 失败：{with_env.get('stderr','')[:400]}")
    elif not with_env["probe_exists"]:
        failures.append(f"设置 DSH_AU_PROBE_FILE 后未写到该路径：{with_env['probe_path']}")
    else:
        got = (with_env.get("probe") or {}).get("origin")
        if got != "test":
            failures.append(f"设置环境变量时 origin 应为 'test'，实得 {got!r}")

    return failures


# --------------------------------------------------------------------------
# 变异体：让判据自己证明它会变红
# --------------------------------------------------------------------------
MUTATION_HARDCODED = "hardcoded-path"   # 探针路径不可重定向（修复前的缺陷 1）
MUTATION_NO_ORIGIN = "no-origin"        # 探针不自证来源（修复前的缺陷 2）
MUTATION_NO_WRITER = "no-writer-id"     # 探针不记录写者身份（二次修正前的缺陷 3）
MUTATIONS = (MUTATION_HARDCODED, MUTATION_NO_ORIGIN, MUTATION_NO_WRITER)

_OLD_PATH = (
    "const PROBE_FILE = process.env.DSH_AU_PROBE_FILE\n"
    "    || join(homedir(), '.dsh', 'auto-update', 'bridge-probe.json')"
)
_NEW_PATH = "const PROBE_FILE = join(homedir(), '.dsh', 'auto-update', 'bridge-probe.json')"


def apply_mutation(name: str) -> Path:
    """注入变异体，返回备份路径以便恢复。"""
    if name not in MUTATIONS:
        raise SystemExit(f"unknown mutation {name!r}; known: {', '.join(MUTATIONS)}")
    backup = INDEX.with_suffix(".js.gatebak")
    shutil.copy2(INDEX, backup)
    src = INDEX.read_text(encoding="utf-8")
    if name == MUTATION_HARDCODED:
        # 让 PROBE_FILE 无视环境变量、恒等于宿主路径 —— 即修复前的行为
        new = src.replace(_OLD_PATH, _NEW_PATH)
    elif name == MUTATION_NO_ORIGIN:
        # 去掉 origin 字段 —— 宿主与测试写的证据重新变得无法分辨
        new = src.replace("        origin: PROBE_ORIGIN,\n", "")
    else:
        # 去掉写者身份 —— 「origin:'host' 但写者已退出」重新变得看不出来
        new = src.replace("        execPath: process.execPath,\n", "")
        new = new.replace("        ppid: process.ppid,\n", "")
    if new == src:
        shutil.copy2(backup, INDEX)
        backup.unlink(missing_ok=True)
        raise SystemExit(f"mutation {name!r} did not apply — the guarded code moved; fix the mutation")
    INDEX.write_text(new, encoding="utf-8")
    return backup


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mutate", choices=MUTATIONS, help="先注入变异体再跑，断言必须变红")
    ap.add_argument("--all-mutations", action="store_true",
                    help="逐个跑所有变异体，每个都必须被杀")
    args = ap.parse_args()

    if args.all_mutations:
        survivors = []
        for name in MUTATIONS:
            backup = apply_mutation(name)
            try:
                failures = check()
            finally:
                shutil.copy2(backup, INDEX)
                backup.unlink(missing_ok=True)
            killed = bool(failures)
            print(f"  mutation {name:16} -> {'KILLED' if killed else 'SURVIVED'}"
                  + (f" ({failures[0][:90]})" if failures else ""))
            if not killed:
                survivors.append(name)
        if survivors:
            print(f"\nSURVIVING MUTANTS: {survivors} — 判据无效。")
            print(f"PASS 0  FAIL {len(survivors)}")
            return 1
        print(f"\n所有 {len(MUTATIONS)} 个变异体均被杀。")
        print(f"PASS {len(MUTATIONS)}  FAIL 0")
        return 0

    if args.mutate:
        backup = apply_mutation(args.mutate)
        try:
            failures = check()
        finally:
            shutil.copy2(backup, INDEX)
            backup.unlink(missing_ok=True)
        if failures:
            print(f"RED (expected) under mutation {args.mutate!r}:")
            for f in failures:
                print(f"  - {f}")
            print("\nMUTANT KILLED — 判据能抓到回归。")
            print(f"PASS 0  FAIL {len(failures)}")
            return 0
        print(f"GREEN under mutation {args.mutate!r} — 变异体存活，判据无效。")
        print("PASS 1  FAIL 0")
        return 1

    failures = check()
    if failures:
        print("RED:")
        for f in failures:
            print(f"  - {f}")
        # 汇总行必须能被 runner 的 classify() 识别（R2 形态：带数字的 PASS/FAIL）。
        # 只印中文 "RED:" 会被判成 CRASH，于是「判据跑了且不通过」与
        # 「判据没跑」在报表上等价 —— 本仓库明令禁止的语义混淆。
        print(f"\nPASS 0  FAIL {len(failures)}")
        return 1
    print("GREEN — 探针可隔离，且能自证来源（host / test）。")
    print("\nPASS 3  FAIL 0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
