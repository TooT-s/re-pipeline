#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Android 侧的 headless 驱动 —— apktool / apksigner / adb / frida 收成统一动词 + 证据信封。

为什么必须单独一层，而不是塞进 triage-batch
--------------------------------------------
· **它们是流水线，不是查询**。`apktool d` 的产物是**目录树**，成功判据是
  「smali 数 > 0 且 AndroidManifest.xml 可解析」；拿 exit code 判会把
  「解出来了但重打包会失败」的情况报成成功。
· **adb 的"没设备"是常态**。本机 MuMu 模拟器不常开，`adb devices` 返回空列表
  且 rc=0 —— 这是"环境未就绪"，不是工具故障。判 fail 会让整条链路看起来坏了。
· **frida 会无超时地挂在设备扫描上**。实测 `frida-ls-devices` 在无设备时
  **卡满 60 秒不返回**。必须有硬超时，并把超时记成 unknown。
· **apksigner 的结论是结构化文本**，直接 `json.loads` 一定失败；它的价值在
  「签名方案 v1/v2/v3」与「证书指纹」，要正则抠出来，不是 rc。

MCP 侧一格都没有的能力
----------------------
· apktool 的**反编译 / 重打包闭环**（jadx/DECX 只能读，不能产出可签名的 APK）
· apksigner 的**签名方案与证书指纹**（决定能否重打包、是否是伪造样本）
· adb 的**设备/包/权限清单**（真机侧事实，任何静态工具都没有）
· frida 的**运行时进程与模块清单**（截图之外的唯一动态证据）

用法
----
    D:\\python.exe ops\\android-batch.py version
    ... decode    <apk> [--out DIR] [--no-src] [--force]
    ... build     <dir> [--out APK]
    ... sign      <apk> [--ks FILE --alias A --ks-pass P]
    ... verify    <apk>                        证书/签名方案
    ... devices                                 adb 设备 + frida 设备
    ... packages  [--filter RX]                设备上已安装包
    ... manifest  <apk|package>                静态(aapt2) 或 动态(dumpsys)
    ... frida-ps  [--filter RX]                设备上的进程（硬超时）
    ... raw       -- <工具名> <任意参数>

退出码  0 成功 / 2 用法错 / 3 输入不存在 / 4 工具失败或产物不成立 / 5 找不到工具
        --envelope 后改用证据契约 0 pass / 1 fail / 2 partial|unknown / 3 用法错
"""

import argparse
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recli import (  # noqa: E402
    Evidence, run_backend, require_input,
    EXIT_USAGE, AUTHORITY_ARTIFACT,
    UsageParser,
)

VERBS = ("version", "decode", "build", "sign", "verify",
         "devices", "packages", "manifest", "frida-ps", "raw")
NEEDS_INPUT = ("decode", "build", "sign", "verify")

# ── 工具定位 ────────────────────────────────────────────────────────────────
# 一律走环境变量覆盖 + 候选列表，不写死单一路径：本机 android-sdk 与 MuMu
# 自带 adb 是两套，用户换模拟器时只改 env。
_SDK = os.environ.get("ANDROID_SDK", r"C:\Users\20484\tools\android-sdk")
_BT = os.path.join(_SDK, "build-tools", "34.0.0")

TOOLS = {
    "apktool": {
        "cands": [os.environ.get("APKTOOL", ""),
                  r"C:\Users\20484\tools\apktool.bat"],
        "env": "APKTOOL",
    },
    "apksigner": {
        "cands": [os.environ.get("APKSIGNER", ""),
                  os.path.join(_BT, "apksigner.bat")],
        "env": "APKSIGNER",
    },
    "aapt2": {
        "cands": [os.environ.get("AAPT2", ""), os.path.join(_BT, "aapt2.exe")],
        "env": "AAPT2",
    },
    "adb": {
        "cands": [os.environ.get("ADB", ""),
                  r"C:\MuMuPlayer2\nx_device\15.0\shell\adb.exe",
                  os.path.join(_SDK, "platform-tools", "adb.exe")],
        "env": "ADB",
    },
    "frida": {
        "cands": [os.environ.get("FRIDA", ""), r"D:\Scripts\frida.EXE"],
        "env": "FRIDA",
    },
    "frida-ps": {
        "cands": [os.environ.get("FRIDA_PS", ""), r"D:\Scripts\frida-ps.EXE"],
        "env": "FRIDA_PS",
    },
}

# adb/frida 在"没设备"时会**等**而不是报错。给死的上限，别让它把整条驱动挂住。
DEVICE_TIMEOUT = 25
FRIDA_TIMEOUT = 20


def find_tool(name):
    spec = TOOLS.get(name) or {}
    for c in spec.get("cands") or ():
        if c and os.path.exists(c):
            return c
    hit = shutil.which(name)
    return hit


def _ver_of(exe, args=("--version",), timeout=120):
    if not exe:
        return ""
    r = run_backend([exe] + list(args), timeout=timeout)
    txt = (r.stdout or r.stderr or "").strip()
    return txt.splitlines()[0].strip() if txt else ""


# ── 各动词 ──────────────────────────────────────────────────────────────────

def cmd_version(name, args, ev):
    out = {}
    # 每个工具的版本旗标都不一样：adb/aapt2 用子命令 `version`（aapt2 对
    # `--version` 报 `unknown option '--version'`），其余用 `--version`。
    ver_args = {"adb": ("version",), "aapt2": ("version",)}
    for t in ("apktool", "apksigner", "aapt2", "adb", "frida"):
        exe = find_tool(t)
        if not exe:
            out[t] = {"found": False}
            continue
        v = _ver_of(exe, ver_args.get(t, ("--version",)))
        out[t] = {"found": True, "entry": exe, "version": v}
        ev.assert_note("%s 版本" % t, v or "（不打印版本）")
    return {"mode": "version", "tools": out}


def cmd_decode(name, args, ev):
    exe = find_tool("apktool")
    if not exe:
        return {"mode": "decode", "error": "找不到 apktool（设 APKTOOL）"}
    outdir = args.out or os.path.join(
        os.path.dirname(os.path.abspath(args.binary)),
        os.path.splitext(os.path.basename(args.binary))[0] + "_apktool")
    argv = [exe, "d", args.binary, "-o", outdir]
    if args.force:
        argv.append("-f")
    if args.no_src:
        argv.append("-s")
    run = run_backend(argv, timeout=args.timeout)

    # 产物判据，不是 rc。apktool 常以 rc=0 返回但只写了一半（资源解码失败时）。
    smali_dirs, dex_count, has_manifest = [], 0, False
    manifest_path = os.path.join(outdir, "AndroidManifest.xml")
    if os.path.isdir(outdir):
        for entry in sorted(os.listdir(outdir)):
            if entry.startswith("smali"):
                p = os.path.join(outdir, entry)
                if os.path.isdir(p):
                    n = sum(1 for _r, _d, fs in os.walk(p) for f in fs
                            if f.endswith(".smali"))
                    smali_dirs.append({"dir": entry, "files": n})
                    dex_count += n
        has_manifest = os.path.exists(manifest_path)

    payload = {"mode": "decode", "apk": args.binary, "outdir": outdir,
               "exit_code": run.exit_code, "argv": argv[1:],
               "stderr_tail": (run.stderr or "")[-900:]}
    pkg = None
    if has_manifest:
        try:
            with open(manifest_path, "r", encoding="utf-8", errors="replace") as fh:
                xml = fh.read(4000)
            m = re.search(r'package="([^"]+)"', xml)
            pkg = m.group(1) if m else None
            payload["manifest_package"] = pkg
        except OSError:
            pass
    payload.update({"smali_dirs": smali_dirs, "smali_files": dex_count,
                    "has_manifest": has_manifest})

    if run.timed_out:
        ev.assert_unknown("apktool 解包完成", "超时 %ss" % args.timeout)
    elif has_manifest:
        ev.assert_note("AndroidManifest.xml 已产出", pkg or "(无 package 属性)")
        if not args.no_src:
            ev.assert_count(dex_count, 1, "smali 文件数")
        else:
            ev.assert_note("跳过 smali（--no-src）", "resources only")
    else:
        ev.record("apktool 产出了 AndroidManifest.xml",
                  (run.stderr or "")[-300:] or "no manifest",
                  "AndroidManifest.xml exists", verdict="fail")
    return payload


def cmd_build(name, args, ev):
    exe = find_tool("apktool")
    if not exe:
        return {"mode": "build", "error": "找不到 apktool（设 APKTOOL）"}
    if not os.path.isdir(args.binary):
        return {"mode": "build", "error": "build 的输入必须是 apktool 解出的目录"}
    out = args.out or os.path.join(os.path.dirname(os.path.abspath(args.binary)),
                                   "rebuilt.apk")
    argv = [exe, "b", args.binary, "-o", out]
    run = run_backend(argv, timeout=args.timeout)
    ok = os.path.exists(out) and os.path.getsize(out) > 0
    payload = {"mode": "build", "srcdir": args.binary, "apk": out,
               "exit_code": run.exit_code, "argv": argv[1:],
               "bytes": os.path.getsize(out) if ok else 0,
               "stderr_tail": (run.stderr or "")[-900:]}
    if run.timed_out:
        ev.assert_unknown("apktool 重打包完成", "超时 %ss" % args.timeout)
    elif ok:
        ev.assert_note("重打包产物存在", "%d bytes" % payload["bytes"])
    else:
        ev.record("重打包产物存在", (run.stderr or "")[-300:] or "no apk",
                  "apk exists", verdict="fail")
    return payload


_CERT_RX = {
    "v1": re.compile(r"v1 scheme \(JAR signing\):\s*(\w+)"),
    "v2": re.compile(r"v2 scheme \(APK Signature Scheme v2\):\s*(\w+)"),
    "v3": re.compile(r"v3 scheme \(APK Signature Scheme v3\):\s*(\w+)"),
    "v31": re.compile(r"v3\.1 scheme \(APK Signature Scheme v3\.1\):\s*(\w+)"),
    "v4": re.compile(r"v4 scheme \(APK Signature Scheme v4\):\s*(\w+)"),
}
_DN_RX = re.compile(r"Signer #(\d+) certificate DN:\s*(.+)")
_SHA256_RX = re.compile(r"Signer #(\d+) certificate SHA-256 digest:\s*([0-9a-fA-F]+)")
_KEYALG_RX = re.compile(r"Signer #(\d+) key algorithm:\s*(\S+)")
_KEYSZ_RX = re.compile(r"Signer #(\d+) key size \(bits\):\s*(\d+)")


def _parse_signer(text):
    """apksigner 的结论是纯文本，逐条正则抠；json 一定失败。"""
    schemes = {k: (rx.search(text).group(1) == "true" if rx.search(text) else None)
               for k, rx in _CERT_RX.items()}
    n = 0
    for m in _DN_RX.finditer(text):
        n = max(n, int(m.group(1)))
    signers = []
    for i in range(1, n + 1):
        dn = next((m.group(2).strip() for m in _DN_RX.finditer(text)
                   if int(m.group(1)) == i), None)
        sha = next((m.group(2) for m in _SHA256_RX.finditer(text)
                    if int(m.group(1)) == i), None)
        alg = next((m.group(2) for m in _KEYALG_RX.finditer(text)
                    if int(m.group(1)) == i), None)
        bits = next((int(m.group(2)) for m in _KEYSZ_RX.finditer(text)
                     if int(m.group(1)) == i), None)
        signers.append({"index": i, "cert_dn": dn, "cert_sha256": sha,
                        "key_algorithm": alg, "key_bits": bits})
    return schemes, signers


def cmd_verify(name, args, ev):
    exe = find_tool("apksigner")
    if not exe:
        return {"mode": "verify", "error": "找不到 apksigner（设 APKSIGNER）"}
    argv = [exe, "verify", "--print-certs", "-v", args.binary]
    run = run_backend(argv, timeout=args.timeout)
    text = (run.stdout or "") + (run.stderr or "")
    schemes, signers = _parse_signer(text)
    verified = bool(re.search(r"^Verifies", text, re.M))
    payload = {"mode": "verify", "apk": args.binary, "exit_code": run.exit_code,
               "argv": argv[1:], "verified": verified, "schemes": schemes,
               "signers": signers, "text_head": text[:600]}

    if verified:
        active = [k for k, v in schemes.items() if v]
        ev.assert_note("签名校验通过", "schemes=" + ",".join(active) if active else "none")
        ev.assert_count(len(signers), 1, "签名者数")
        if signers and signers[0].get("cert_sha256"):
            ev.assert_note("证书 SHA-256", signers[0]["cert_sha256"][:32] + "…")
    else:
        # 未签名/校验失败是**结论**（很多测试样本就是未签名），不是工具故障。
        ev.assert_not_applicable("apksigner 校验结论",
                                 (run.stderr or text)[-200:] or "not verified")
        payload["applicable"] = False
    return payload


def _adb(args_list, timeout=DEVICE_TIMEOUT):
    exe = find_tool("adb")
    if not exe:
        return None
    # reap=False：adb 的 server 是**合法常驻**进程。每次调用都把它收掉，下一条
    # adb 命令就要重新拉起 server（额外 1-2 s，且会打断正在进行的 device 会话）。
    # 2026-12-06 在 recli 里加整树回收时，这是唯一需要开例外的后端。
    return run_backend([exe] + args_list, timeout=timeout, reap=False)


def cmd_devices(name, args, ev):
    payload = {"mode": "devices", "adb": None, "frida": None}
    r = _adb(["devices", "-l"])
    if r is None:
        payload["adb"] = {"found": False}
        ev.assert_unknown("adb 可用", "找不到 adb（设 ADB）")
    else:
        lines = [x.strip() for x in (r.stdout or "").splitlines() if x.strip()]
        devs = [x for x in lines[1:] if not x.startswith("*")]
        payload["adb"] = {"found": True, "exit_code": r.exit_code,
                          "devices": devs, "timed_out": r.timed_out}
        if r.timed_out:
            ev.assert_unknown("adb devices 返回", "超时 %ss" % DEVICE_TIMEOUT)
        elif devs:
            ev.assert_count(len(devs), 1, "adb 在线设备数")
        else:
            # 模拟器没开是常态。这是"环境未就绪"，不是 adb 坏了 ——
            # 判 fail 会让整条 Android 链路看起来永久损坏。
            ev.assert_not_applicable("adb 在线设备",
                                     "空列表（模拟器/真机未连接）")

    fp = find_tool("frida-ps")
    if fp:
        rf = run_backend([fp, "-U"], timeout=FRIDA_TIMEOUT)
        # 超时时 stdout 里可能是半截输出，数出来的 "1 个进程" 是假象。
        procs = 0 if rf.timed_out else len(
            [x for x in (rf.stdout or "").splitlines()
             if x.strip() and not x.lower().startswith("pid")])
        payload["frida"] = {"found": True, "exit_code": rf.exit_code,
                            "processes": procs, "timed_out": rf.timed_out}
        if rf.timed_out:
            ev.assert_unknown("frida 设备扫描返回",
                              "超时 %ss（无设备时 frida-ls-devices 会挂住）"
                              % FRIDA_TIMEOUT)
    else:
        payload["frida"] = {"found": False}
    return payload


def cmd_packages(name, args, ev):
    r = _adb(["shell", "pm", "list", "packages", "-f"], timeout=args.timeout)
    if r is None:
        return {"mode": "packages", "error": "找不到 adb（设 ADB）"}
    if r.timed_out:
        ev.assert_unknown("设备上包清单", "超时（无设备或 adb 无响应）")
        return {"mode": "packages", "timed_out": True}
    pkgs = []
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        m = re.match(r"package:(.+)=([\w.]+)$", line)
        if m:
            pkgs.append({"apk": m.group(1), "package": m.group(2)})
    if args.filter:
        rx = re.compile(args.filter, re.I)
        pkgs = [p for p in pkgs if rx.search(p["package"])]
    payload = {"mode": "packages", "exit_code": r.exit_code,
               "count": len(pkgs), "packages": pkgs[:args.limit or 200]}
    if not pkgs and "no devices" in (r.stderr or "").lower():
        ev.assert_not_applicable("设备上包清单", "no devices/emulators found")
        payload["applicable"] = False
    else:
        ev.assert_note("已安装包数", len(pkgs))
    return payload


def cmd_manifest(name, args, ev):
    """静态走 aapt2 badging；给包名则走 dumpsys 拿真机侧 export 状态。"""
    target = args.binary
    looks_pkg = bool(re.fullmatch(r"[A-Za-z][\w.]*(\.[A-Za-z][\w]*)+", target)) \
        and not os.path.exists(target)
    if looks_pkg:
        r = _adb(["shell", "dumpsys", "package", target], timeout=args.timeout)
        if r is None:
            return {"mode": "manifest", "error": "找不到 adb（设 ADB）"}
        if r.timed_out:
            ev.assert_unknown("dumpsys package 返回", "超时")
            return {"mode": "manifest", "package": target, "timed_out": True}
        text = r.stdout or ""
        exported = re.findall(r"^\s+([\w.$]+)\s*$", text, re.M)[:50]
        payload = {"mode": "manifest", "package": target, "source": "dumpsys",
                   "exit_code": r.exit_code,
                   "has_package": ("Package [" in text),
                   "components_sampled": exported,
                   "text_len": len(text)}
        if payload["has_package"]:
            ev.assert_note("设备上存在该包", target)
        else:
            ev.assert_not_applicable("设备上该包", "dumpsys 未找到 Package [%s]" % target)
            payload["applicable"] = False
        return payload

    exe = find_tool("aapt2")
    if not exe:
        return {"mode": "manifest", "error": "找不到 aapt2（设 AAPT2）"}
    r = run_backend([exe, "dump", "badging", target], timeout=args.timeout)
    text = r.stdout or ""
    out = {"mode": "manifest", "apk": target, "source": "aapt2",
           "exit_code": r.exit_code, "text_len": len(text)}
    for key, rx in (("package", r"package: name='([^']+)'"),
                    ("version_name", r"versionName='([^']+)'"),
                    ("version_code", r"versionCode='([^']+)'"),
                    ("sdk_min", r"sdkVersion:'([^']+)'"),
                    ("sdk_target", r"targetSdkVersion:'([^']+)'")):
        m = re.search(rx, text)
        out[key] = m.group(1) if m else None
    out["permissions"] = re.findall(r"uses-permission: name='([^']+)'", text)
    out["features"] = re.findall(r"uses-feature: name='([^']+)'", text)
    out["launchable"] = re.findall(r"launchable-activity: name='([^']+)'", text)
    out["native_code"] = [x.strip().strip("'").strip()
                          for x in re.findall(r"native-code: (\[[^\]]*\]|.+)", text)
                          for x in x.strip("[]").split(",")]
    if r.timed_out:
        ev.assert_unknown("aapt2 badging", "超时")
    elif out["package"]:
        ev.assert_note("包名", out["package"])
        ev.assert_count(len(out["permissions"]), 1, "权限数")
    else:
        ev.record("aapt2 读出包名", (r.stderr or "")[-300:] or "no package",
                  "non-empty", verdict="fail")
    return out


def cmd_frida_ps(name, args, ev):
    exe = find_tool("frida-ps")
    if not exe:
        return {"mode": "frida-ps", "error": "找不到 frida-ps（设 FRIDA_PS）"}
    # -U = USB 设备。无设备时它会挂住，所以这里超时给得很短，且超时记 unknown。
    r = run_backend([exe, "-U"], timeout=FRIDA_TIMEOUT)
    if r.timed_out:
        ev.assert_unknown("frida 进程清单", "超时 %ss（设备扫描无响应）" % FRIDA_TIMEOUT)
        return {"mode": "frida-ps", "timed_out": True,
                "remedy": "确认 frida-server 已在设备上运行，并 `adb devices` 有设备"}
    procs = []
    for line in (r.stdout or "").splitlines():
        line = line.strip()
        if not line or line.lower().startswith("pid") or line.startswith("---"):
            continue
        m = re.match(r"(\d+)\s+(.+)", line)
        if m:
            procs.append({"pid": int(m.group(1)), "name": m.group(2).strip()})
    if args.filter:
        rx = re.compile(args.filter, re.I)
        procs = [p for p in procs if rx.search(p["name"])]
    payload = {"mode": "frida-ps", "exit_code": r.exit_code,
               "count": len(procs), "processes": procs[:args.limit or 200],
               "stderr_tail": (r.stderr or "")[-500:]}
    if procs:
        ev.assert_note("设备进程数", len(procs))
    elif "no devices" in (r.stderr or "").lower() or "unable" in (r.stderr or "").lower():
        ev.assert_not_applicable("frida 进程清单", (r.stderr or "")[-160:])
        payload["applicable"] = False
    else:
        ev.assert_count(len(procs), 1, "设备进程数")
    return payload


def cmd_raw(name, args, ev):
    extra = list(args.extra or [])
    if not extra:
        return {"mode": "raw", "error": "raw 需要 -- <工具名> <参数...>",
                "known": sorted(TOOLS)}
    tool, rest = extra[0], extra[1:]
    exe = find_tool(tool)
    if not exe:
        return {"mode": "raw", "error": "找不到工具 %s" % tool,
                "known": sorted(TOOLS)}
    # raw 可以透传任意工具；adb 的 server 是合法常驻，必须和 _adb() 一致地豁免
    # 整树回收，否则 `raw -- adb shell ...` 会每调用一次就重建 server。
    r = run_backend([exe] + rest, timeout=args.timeout,
                    reap=(tool.lower() != "adb"))
    payload = {"mode": "raw", "tool": tool, "entry": exe, "argv": rest,
               "exit_code": r.exit_code, "stdout": (r.stdout or "")[:6000],
               "stderr_tail": (r.stderr or "")[-1200:],
               "timed_out": r.timed_out}
    if r.timed_out:
        ev.assert_unknown("%s 返回" % tool, "超时 %ss" % args.timeout)
    else:
        ev.assert_note("%s 退出码" % tool, r.exit_code)
    return payload


def main(argv=None):
    raw_argv = []
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "raw":
        if "--" in argv:
            i = argv.index("--")
            raw_argv = argv[i + 1:]
            argv = argv[:i]
        else:
            raw_argv = argv[1:]
            argv = ["raw"]

    ap = UsageParser(prog="android-batch",
                     description="Android 侧 headless 驱动（apktool/apksigner/adb/frida）")
    ap.add_argument("mode", choices=list(VERBS))
    ap.add_argument("binary", nargs="?", default="")
    ap.add_argument("--out", default="", help="decode: 输出目录；build: 产物 apk")
    ap.add_argument("--no-src", action="store_true", help="decode: 只解资源不反编译")
    ap.add_argument("--force", action="store_true", help="decode: 覆盖输出目录")
    ap.add_argument("--filter", default="", help="packages/frida-ps: 正则过滤")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--envelope", action="store_true")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--timeout", type=int, default=1800)
    args = ap.parse_args(argv)
    args.extra = raw_argv

    if args.mode in NEEDS_INPUT and not args.binary:
        print("%s 需要 <apk|dir>" % args.mode, file=sys.stderr)
        return EXIT_USAGE if args.envelope else 2
    if args.mode != "raw" and args.mode in NEEDS_INPUT:
        if not os.path.exists(args.binary):
            print("输入不存在: %s" % args.binary, file=sys.stderr)
            return EXIT_USAGE if args.envelope else 3
        require_input(args.binary, "输入文件")

    ver = _ver_of(find_tool("apktool"), ("--version",)) if args.mode != "version" else ""
    ev = Evidence(provider="android", provider_version=ver, operation=args.mode,
                  subject=args.binary or "android", authority=AUTHORITY_ARTIFACT)

    handlers = {"version": cmd_version, "decode": cmd_decode, "build": cmd_build,
                "sign": cmd_verify, "verify": cmd_verify, "devices": cmd_devices,
                "packages": cmd_packages, "manifest": cmd_manifest,
                "frida-ps": cmd_frida_ps, "raw": cmd_raw}
    try:
        payload = handlers[args.mode](args.mode, args, ev)
    except SystemExit:
        raise
    except Exception as exc:                                 # noqa: BLE001
        import traceback
        payload = {"mode": args.mode, "fatal": "unhandled: %s" % exc,
                   "traceback": traceback.format_exc()[-1500:]}
        ev.assert_no_crash(exc, payload)

    payload.setdefault("_host", "android cli")
    payload["_provider_version"] = ver

    if args.out and args.mode not in ("decode", "build"):
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print("wrote %s" % args.out, file=sys.stderr)
    elif not args.envelope:
        print(json.dumps(payload, ensure_ascii=False, indent=2))

    if args.envelope:
        return ev.emit(payload, raw=args.raw)
    if payload.get("fatal") or payload.get("error"):
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
